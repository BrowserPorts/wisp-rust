use crate::bucket::{
    normalize_batch, Bucket, ConsumeRequest, DosGuard, NormalizedConsume, UniqueBucket,
};
use crate::{DosError, SECOND_MS};
use parking_lot::Mutex;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use wisp_config::{ConfigError, WispServerOptions};

const REDIS_LEASE_DIVISOR: u64 = 20;
const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_000);
const REDIS_IO_TIMEOUT: Duration = Duration::from_millis(500);
pub(crate) const REDIS_MAX_EXACT_INTEGER: u64 = 9_007_199_254_740_991;

pub(crate) const REDIS_CONSUME_SCRIPT: &str = r#"
local count = #KEYS
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local remaining = {}
for i = 1, count do
  local offset = (i - 1) * 3
  local limit = tonumber(ARGV[offset + 1])
  local amount = tonumber(ARGV[offset + 2])
  local window = tonumber(ARGV[offset + 3])
  local values = redis.call('HMGET', KEYS[i], 'tokens', 'updated')
  local tokens = tonumber(values[1]) or limit
  local updated = tonumber(values[2]) or now
  if now > updated then
    tokens = math.min(limit, tokens + ((now - updated) * limit / window))
  end
  if amount > tokens then
    return 0
  end
  remaining[i] = tokens - amount
end
for i = 1, count do
  local offset = (i - 1) * 3
  local window = tonumber(ARGV[offset + 3])
  redis.call('HSET', KEYS[i], 'tokens', remaining[i], 'updated', now)
  redis.call('PEXPIRE', KEYS[i], window * 2)
end
return 1
"#;

const REDIS_UNIQUE_SCRIPT: &str = r#"
if redis.call('SISMEMBER', KEYS[1], ARGV[1]) == 1 then
  return 1
end
if redis.call('SCARD', KEYS[1]) >= tonumber(ARGV[2]) then
  return 0
end
local existed = redis.call('EXISTS', KEYS[1])
redis.call('SADD', KEYS[1], ARGV[1])
if existed == 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[3])
end
return 1
"#;

struct RedisPoolState {
    idle: Vec<redis::Connection>,
    total: usize,
}

pub(crate) struct RedisPoolInner {
    client: redis::Client,
    pub(crate) max_size: usize,
    state: Mutex<RedisPoolState>,
}

#[derive(Clone)]
pub(crate) struct RedisPool {
    pub(crate) inner: Arc<RedisPoolInner>,
}

impl RedisPool {
    fn new(url: &str, max_size: usize) -> Result<Self, DosError> {
        let client = redis::Client::open(url).map_err(DosError::RedisUrl)?;
        Ok(Self {
            inner: Arc::new(RedisPoolInner {
                client,
                max_size,
                state: Mutex::new(RedisPoolState {
                    idle: Vec::new(),
                    total: 0,
                }),
            }),
        })
    }

    fn acquire(&self) -> Option<RedisLease> {
        {
            let mut state = self.inner.state.lock();
            if let Some(connection) = state.idle.pop() {
                return Some(RedisLease {
                    connection: Some(connection),
                    pool: self.clone(),
                    reusable: true,
                });
            }
            if state.total >= self.inner.max_size {
                return None;
            }
            state.total += 1;
        }
        match self
            .inner
            .client
            .get_connection_with_timeout(REDIS_CONNECT_TIMEOUT)
            .and_then(|connection| {
                connection.set_read_timeout(Some(REDIS_IO_TIMEOUT))?;
                connection.set_write_timeout(Some(REDIS_IO_TIMEOUT))?;
                Ok(connection)
            }) {
            Ok(connection) => Some(RedisLease {
                connection: Some(connection),
                pool: self.clone(),
                reusable: true,
            }),
            Err(_) => {
                self.inner.state.lock().total -= 1;
                None
            }
        }
    }
}

struct RedisLease {
    connection: Option<redis::Connection>,
    pool: RedisPool,
    reusable: bool,
}

impl RedisLease {
    fn connection(&mut self) -> &mut redis::Connection {
        self.connection
            .as_mut()
            .expect("Redis lease owns a connection")
    }

    fn discard(&mut self) {
        self.reusable = false;
    }
}

impl Drop for RedisLease {
    fn drop(&mut self) {
        let mut state = self.pool.inner.state.lock();
        if self.reusable {
            if let Some(connection) = self.connection.take() {
                state.idle.push(connection);
            }
        } else {
            state.total = state.total.saturating_sub(1);
        }
    }
}

#[derive(Clone)]
pub(crate) struct RedisGuard {
    pub(crate) pool: RedisPool,
    key_prefix: String,
    hash_tag: String,
    consume_script: redis::Script,
    unique_script: redis::Script,
}

impl RedisGuard {
    pub(crate) fn from_options(options: &WispServerOptions) -> Result<Self, DosError> {
        let url = options
            .redis_rate_limit_url
            .as_deref()
            .expect("validated Redis backend has a URL");
        Ok(Self {
            pool: RedisPool::new(url, 1)?,
            key_prefix: options
                .redis_rate_limit_key_prefix
                .trim_end_matches(':')
                .to_owned(),
            hash_tag: options.redis_rate_limit_hash_tag.clone(),
            consume_script: redis::Script::new(REDIS_CONSUME_SCRIPT),
            unique_script: redis::Script::new(REDIS_UNIQUE_SCRIPT),
        })
    }

    pub(crate) fn key(&self, kind: &str, logical: &str) -> String {
        format!(
            "{}:{{{}}}:{}:{}",
            self.key_prefix,
            self.hash_tag,
            kind,
            hex::encode(logical.as_bytes())
        )
    }

    pub(crate) fn consume(&self, batch: &[NormalizedConsume<'_>], _now: u64) -> bool {
        if batch.is_empty() {
            return true;
        }
        if batch.iter().any(|request| {
            request.limit > REDIS_MAX_EXACT_INTEGER || request.amount > REDIS_MAX_EXACT_INTEGER
        }) {
            return false;
        }
        let mut lease = match self.pool.acquire() {
            Some(lease) => lease,
            None => return false,
        };
        let mut inv = self.consume_script.prepare_invoke();
        for request in batch {
            inv.key(self.key("bucket", request.key));
        }
        for request in batch {
            inv.arg(request.limit)
                .arg(request.amount)
                .arg(request.window_ms);
        }
        match inv.invoke::<i64>(lease.connection()) {
            Ok(1) => true,
            Ok(_) => false,
            Err(_) => {
                lease.discard();
                false
            }
        }
    }

    pub(crate) fn consume_unique(
        &self,
        key: &str,
        value: &str,
        limit: u64,
        window_ms: u64,
        _now: u64,
    ) -> bool {
        if limit > REDIS_MAX_EXACT_INTEGER {
            return false;
        }
        let window_ms = window_ms.max(1);
        let mut lease = match self.pool.acquire() {
            Some(lease) => lease,
            None => return false,
        };
        let result = self
            .unique_script
            .key(self.key("unique", key))
            .arg(value)
            .arg(limit)
            .arg(window_ms)
            .invoke::<i64>(lease.connection());
        match result {
            Ok(1) => true,
            Ok(_) => false,
            Err(_) => {
                lease.discard();
                false
            }
        }
    }
}

pub(crate) enum RedisWork {
    Consume {
        requests: Vec<ConsumeRequest>,
        grants: Vec<(Arc<Mutex<Bucket>>, u64, u64)>,
    },
    Debit {
        seeds: Vec<(Arc<Mutex<Bucket>>, ConsumeRequest)>,
    },
    Unique {
        key: String,
        value: String,
        limit: u64,
        window_ms: u64,
        bucket: Arc<Mutex<UniqueBucket>>,
    },
}

#[derive(Clone)]
pub(crate) struct RedisLeaseClient {
    sender: mpsc::SyncSender<RedisWork>,
}

impl RedisLeaseClient {
    pub(crate) fn start(options: &WispServerOptions) -> Result<Self, DosError> {
        let guard = RedisGuard::from_options(options)?;
        let (sender, receiver) = mpsc::sync_channel::<RedisWork>(1024);
        std::thread::Builder::new()
            .name("wisp-redis-rate-limit".to_owned())
            .spawn(move || redis_worker(guard, receiver))
            .map_err(|error| {
                DosError::Config(ConfigError::Validate(format!(
                    "failed to start Redis rate-limit worker: {error}"
                )))
            })?;
        Ok(Self { sender })
    }

    pub(crate) fn submit(&self, work: RedisWork) -> bool {
        self.sender.try_send(work).is_ok()
    }
}

fn redis_worker(guard: RedisGuard, receiver: mpsc::Receiver<RedisWork>) {
    while let Ok(work) = receiver.recv() {
        match work {
            RedisWork::Consume { requests, grants } => {
                let allowed = normalize_batch(&requests)
                    .is_some_and(|batch| guard.consume(&batch, DosGuard::now_ms()));
                let now = Instant::now();
                for (bucket, amount, window_ms) in grants {
                    let mut bucket = bucket.lock();
                    bucket.lease_pending = false;
                    if allowed {
                        bucket.tokens = bucket.tokens.saturating_add(amount).min(bucket.capacity);
                        bucket.lease_expires = Some(now + redis_lease_ttl(window_ms));
                    }
                }
            }
            RedisWork::Debit { seeds } => {
                for (bucket, request) in seeds {
                    let allowed = normalize_batch(std::slice::from_ref(&request))
                        .is_some_and(|batch| guard.consume(&batch, DosGuard::now_ms()));
                    if !allowed {
                        revoke_seed(&bucket, request.amount);
                    }
                }
            }
            RedisWork::Unique {
                key,
                value,
                limit,
                window_ms,
                bucket,
            } => {
                let allowed =
                    guard.consume_unique(&key, &value, limit, window_ms, DosGuard::now_ms());
                let mut bucket = bucket.lock();
                bucket.pending.remove(&value);
                if allowed {
                    bucket.values.insert(value);
                } else {
                    bucket.denied.insert(value);
                }
            }
        }
    }
}

pub(crate) fn redis_lease(limit: u64, amount: u64) -> u64 {
    let base = limit
        .saturating_div(REDIS_LEASE_DIVISOR)
        .clamp(1, 1024 * 1024);
    base.max(amount).min(limit)
}

pub(crate) fn redis_lease_ttl(window_ms: u64) -> Duration {
    Duration::from_millis(window_ms.saturating_div(20).max(SECOND_MS))
}

pub(crate) fn revoke_seed(bucket: &Mutex<Bucket>, amount: u64) {
    let mut bucket = bucket.lock();
    bucket.tokens = bucket.tokens.saturating_sub(amount);
}

pub(crate) fn submit_debits(
    redis: &RedisLeaseClient,
    seeds: Vec<(Arc<Mutex<Bucket>>, ConsumeRequest)>,
) {
    if redis.submit(RedisWork::Debit {
        seeds: seeds.clone(),
    }) {
        return;
    }
    for (bucket, request) in seeds {
        revoke_seed(&bucket, request.amount);
    }
}
