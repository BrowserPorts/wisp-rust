use crate::redis_backend::{
    redis_lease, redis_lease_ttl, submit_debits, RedisLeaseClient, RedisWork,
};
use crate::{DosError, MINUTE_MS, UNLIMITED};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wisp_config::{RateLimitBackend, WispServerOptions};

/// Upper bound on live entries in each bucket map.
pub(crate) const MAX_BUCKETS: usize = 65_536;
const EVICT_DIVISOR: usize = 16;

/// One token-bucket charge. `limit` is the bucket capacity per `window_ms`
/// (0 is a valid "deny everything" bucket, [`UNLIMITED`] skips the bucket) and
/// `amount` the tokens to take.
#[derive(Debug, Clone)]
pub struct ConsumeRequest {
    pub key: String,
    pub limit: u64,
    pub window_ms: u64,
    pub amount: u64,
}

#[derive(Debug)]
pub(crate) struct NormalizedConsume<'a> {
    pub(crate) key: &'a str,
    pub(crate) limit: u64,
    pub(crate) window_ms: u64,
    pub(crate) amount: u64,
}

pub(crate) fn normalize_batch(reqs: &[ConsumeRequest]) -> Option<Vec<NormalizedConsume<'_>>> {
    let mut grouped = BTreeMap::<&str, NormalizedConsume<'_>>::new();
    for req in reqs.iter().filter(|req| req.limit != UNLIMITED) {
        let window_ms = req.window_ms.max(1);
        if let Some(group) = grouped.get_mut(req.key.as_str()) {
            if group.window_ms != window_ms {
                return None;
            }
            group.limit = group.limit.min(req.limit);
            group.amount = group.amount.saturating_add(req.amount);
        } else {
            grouped.insert(
                req.key.as_str(),
                NormalizedConsume {
                    key: req.key.as_str(),
                    limit: req.limit,
                    window_ms,
                    amount: req.amount,
                },
            );
        }
    }
    Some(grouped.into_values().collect())
}

impl ConsumeRequest {
    pub fn new(key: impl Into<String>, limit: u64, window_ms: u64) -> Self {
        Self {
            key: key.into(),
            limit,
            window_ms,
            amount: 1,
        }
    }

    pub fn with_amount(mut self, amount: u64) -> Self {
        self.amount = amount;
        self
    }
}

#[derive(Debug)]
pub(crate) struct Bucket {
    pub(crate) tokens: u64,
    pub(crate) capacity: u64,
    pub(crate) remainder: u128,
    pub(crate) last_refill: Instant,
    pub(crate) window_ms: u64,
    pub(crate) last_seen: Instant,
    pub(crate) lease_pending: bool,
    pub(crate) lease_expires: Option<Instant>,
    pub(crate) seeded: bool,
}

impl Bucket {
    pub(crate) fn new(limit: u64, window_ms: u64, now: Instant) -> Self {
        Self {
            tokens: limit,
            capacity: limit,
            remainder: 0,
            last_refill: now,
            window_ms,
            last_seen: now,
            lease_pending: false,
            lease_expires: None,
            seeded: false,
        }
    }

    /// Credit the tokens earned since the last refill at this bucket's own rate.
    #[inline]
    pub(crate) fn refill(&mut self, now: Instant) {
        if self.tokens >= self.capacity {
            self.last_refill = now;
            self.remainder = 0;
            return;
        }
        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        if elapsed_ns == 0 {
            return;
        }
        let denominator = u128::from(self.window_ms).saturating_mul(1_000_000);
        let numerator = elapsed_ns
            .saturating_mul(u128::from(self.capacity))
            .saturating_add(self.remainder);
        let refill = numerator / denominator;
        self.remainder = numerator % denominator;
        self.tokens = self
            .tokens
            .saturating_add(refill.min(u128::from(u64::MAX)) as u64)
            .min(self.capacity);
        self.last_refill = now;
    }

    #[inline]
    pub(crate) fn retune(&mut self, limit: u64, window_ms: u64, now: Instant, local_refill: bool) {
        if self.capacity == limit && self.window_ms == window_ms {
            return;
        }
        if local_refill {
            self.refill(now);
        }
        self.capacity = limit;
        self.window_ms = window_ms;
        self.remainder = 0;
        self.last_refill = now;
        self.tokens = self.tokens.min(limit);
    }
}

trait Idle {
    fn last_seen(&self) -> Instant;
}

impl Idle for Bucket {
    fn last_seen(&self) -> Instant {
        self.last_seen
    }
}

fn get_or_insert<T: Idle>(
    map: &DashMap<String, Arc<Mutex<T>>>,
    admission: &Mutex<()>,
    key: &str,
    make: impl FnOnce() -> T,
) -> Arc<Mutex<T>> {
    if let Some(entry) = map.get(key) {
        return entry.value().clone();
    }
    let _admission = admission.lock();
    if let Some(entry) = map.get(key) {
        return entry.value().clone();
    }
    if map.len() >= MAX_BUCKETS {
        evict_idle(map);
    }
    let handle = Arc::new(Mutex::new(make()));
    if map.len() < MAX_BUCKETS {
        map.insert(key.to_owned(), handle.clone());
    }
    handle
}

fn evict_idle<T: Idle>(map: &DashMap<String, Arc<Mutex<T>>>) {
    let target = MAX_BUCKETS / EVICT_DIVISOR;
    let mut seen: Vec<Instant> = map
        .iter()
        .filter(|entry| Arc::strong_count(entry.value()) == 1)
        .map(|entry| entry.value().lock().last_seen())
        .collect();
    if seen.is_empty() {
        return;
    }
    let rank = target.min(seen.len()) - 1;
    let (_, cutoff, _) = seen.select_nth_unstable(rank);
    let cutoff = *cutoff;
    let mut removed = 0;
    map.retain(|_, entry| {
        if removed >= target || Arc::strong_count(entry) > 1 {
            return true;
        }
        if entry.lock().last_seen() <= cutoff {
            removed += 1;
            return false;
        }
        true
    });
}

pub(crate) struct PreparedBucket {
    key: Arc<str>,
    limit: u64,
    window_ms: u64,
    bucket: Arc<Mutex<Bucket>>,
    redis: Option<RedisLeaseClient>,
}

impl PreparedBucket {
    #[inline]
    pub(crate) fn consume(&self, amount: u64) -> bool {
        let now = Instant::now();
        let mut bucket = self.bucket.lock();
        bucket.last_seen = now;
        bucket.retune(self.limit, self.window_ms, now, self.redis.is_none());

        let Some(redis) = self.redis.as_ref() else {
            bucket.refill(now);
            if amount > bucket.tokens {
                return false;
            }
            bucket.tokens -= amount;
            return true;
        };

        if bucket.lease_expires.is_some_and(|expires| expires <= now) {
            bucket.tokens = 0;
            bucket.lease_expires = None;
        }
        let lease = redis_lease(self.limit, amount);
        let mut seed = None;
        if !bucket.seeded {
            bucket.seeded = true;
            if amount <= self.limit {
                bucket.tokens = lease;
                bucket.lease_expires = Some(now + redis_lease_ttl(self.window_ms));
                seed = Some(lease);
            }
        }
        let admitted = amount <= bucket.tokens;
        if admitted {
            bucket.tokens -= amount;
        }
        if !bucket.lease_pending && bucket.tokens <= lease.saturating_div(4) {
            bucket.lease_pending = true;
            drop(bucket);
            let grants = vec![(self.bucket.clone(), lease, self.window_ms)];
            let submitted = redis.submit(RedisWork::Consume {
                requests: vec![
                    ConsumeRequest::new(self.key.as_ref(), self.limit, self.window_ms)
                        .with_amount(lease),
                ],
                grants: grants.clone(),
            });
            if !submitted {
                for (bucket, _, _) in grants {
                    bucket.lock().lease_pending = false;
                }
            }
        } else {
            drop(bucket);
        }
        if let Some(seed) = seed {
            submit_debits(
                redis,
                vec![(
                    self.bucket.clone(),
                    ConsumeRequest::new(self.key.as_ref(), self.limit, self.window_ms)
                        .with_amount(seed),
                )],
            );
        }
        admitted
    }
}

/// Checks and commits a slice of prepared buckets atomically when all of them
/// are in-memory buckets (or falls back to sequential `consume` when Redis
/// leases are active). Zero heap allocations.
#[inline]
pub(crate) fn consume_prepared_all(items: &[(&PreparedBucket, u64)]) -> bool {
    if items.is_empty() {
        return true;
    }
    if items.len() == 1 {
        let (b, amt) = items[0];
        return b.consume(amt);
    }
    if items.iter().any(|(b, _)| b.redis.is_some()) {
        // With Redis leases, refill/debit each prepared bucket directly.
        // We check all first? No, Redis leases only grant locally, so checking
        // in order matches the prior multi-bucket semantics.
        for &(b, amt) in items {
            if !b.consume(amt) {
                return false;
            }
        }
        return true;
    }
    let now = Instant::now();
    // Lock up to 4 buckets on the stack without allocating a Vec.
    let mut guards: [Option<parking_lot::MutexGuard<'_, Bucket>>; 4] = [None, None, None, None];
    debug_assert!(items.len() <= 4);
    let mut admitted = true;
    for (idx, &(pb, amt)) in items.iter().enumerate() {
        let mut g = pb.bucket.lock();
        g.last_seen = now;
        g.retune(pb.limit, pb.window_ms, now, true);
        g.refill(now);
        if amt > g.tokens {
            admitted = false;
        }
        guards[idx] = Some(g);
    }
    if admitted {
        for (idx, &(_, amt)) in items.iter().enumerate() {
            if let Some(g) = guards[idx].as_mut() {
                g.tokens -= amt;
            }
        }
    }
    admitted
}

#[derive(Debug)]
pub(crate) struct UniqueBucket {
    pub(crate) values: HashSet<String>,
    pub(crate) pending: HashSet<String>,
    pub(crate) denied: HashSet<String>,
    pub(crate) window_start: u64,
    pub(crate) window_ms: u64,
    pub(crate) last_seen: Instant,
}

impl Idle for UniqueBucket {
    fn last_seen(&self) -> Instant {
        self.last_seen
    }
}

/// In-memory or Redis-backed token buckets. `consume` reserves all-or-nothing
/// across every request in one batch.
pub struct DosGuard {
    pub(crate) buckets: DashMap<String, Arc<Mutex<Bucket>>>,
    pub(crate) unique: DashMap<String, Arc<Mutex<UniqueBucket>>>,
    bucket_admission: Mutex<()>,
    unique_admission: Mutex<()>,
    pub(crate) ops: AtomicU64,
    redis: Option<RedisLeaseClient>,
}

impl std::fmt::Debug for DosGuard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DosGuard")
            .field(
                "backend",
                &if self.redis.is_some() {
                    "redis"
                } else {
                    "memory"
                },
            )
            .field("bucket_count", &self.buckets.len())
            .field("unique_bucket_count", &self.unique.len())
            .finish()
    }
}

impl DosGuard {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
            unique: DashMap::new(),
            bucket_admission: Mutex::new(()),
            unique_admission: Mutex::new(()),
            ops: AtomicU64::new(0),
            redis: None,
        }
    }

    pub fn from_options(options: &WispServerOptions) -> Result<Self, DosError> {
        options.validate()?;
        crate::set_ipv6_prefix(options.rate_limit_ipv6_prefix);
        match options.rate_limit_backend {
            RateLimitBackend::Memory => Ok(Self::new()),
            RateLimitBackend::Redis => Ok(Self {
                buckets: DashMap::new(),
                unique: DashMap::new(),
                bucket_admission: Mutex::new(()),
                unique_admission: Mutex::new(()),
                ops: AtomicU64::new(0),
                redis: Some(RedisLeaseClient::start(options)?),
            }),
        }
    }

    pub(crate) fn prepare_bucket(
        &self,
        key: String,
        limit: u64,
        window_ms: u64,
    ) -> Option<PreparedBucket> {
        if limit == UNLIMITED {
            return None;
        }
        self.maybe_cleanup();
        let monotonic_now = Instant::now();
        let window_ms = window_ms.max(1);
        let bucket = get_or_insert(&self.buckets, &self.bucket_admission, &key, || {
            Bucket::new(limit, window_ms, monotonic_now)
        });
        Some(PreparedBucket {
            key: Arc::from(key),
            limit,
            window_ms,
            bucket,
            redis: self.redis.clone(),
        })
    }

    pub(crate) fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn consume(&self, reqs: &[ConsumeRequest]) -> bool {
        let Some(batch) = normalize_batch(reqs) else {
            return false;
        };
        if batch.is_empty() {
            return true;
        }
        let monotonic_now = Instant::now();
        if let Some(redis) = &self.redis {
            return self.consume_redis(redis, &batch, monotonic_now);
        }
        self.maybe_cleanup();
        let handles: Vec<_> = batch
            .iter()
            .map(|request| {
                get_or_insert(&self.buckets, &self.bucket_admission, request.key, || {
                    Bucket::new(request.limit, request.window_ms.max(1), monotonic_now)
                })
            })
            .collect();
        let mut buckets: Vec<_> = handles.iter().map(|bucket| bucket.lock()).collect();
        let mut admitted = true;
        for (request, bucket) in batch.iter().zip(buckets.iter_mut()) {
            bucket.last_seen = monotonic_now;
            bucket.retune(request.limit, request.window_ms, monotonic_now, true);
            bucket.refill(monotonic_now);
            if request.amount > bucket.tokens {
                admitted = false;
            }
        }
        if admitted {
            for (request, bucket) in batch.iter().zip(buckets.iter_mut()) {
                bucket.tokens -= request.amount;
            }
        }
        admitted
    }

    pub fn consume_unique(&self, key: &str, val: &str, limit: u64, window_ms: u64) -> bool {
        if limit == UNLIMITED {
            return true;
        }
        let now = Self::now_ms();
        let seen = Instant::now();
        self.maybe_cleanup();
        let window_ms = window_ms.max(1);
        let start = (now / window_ms) * window_ms;
        let bucket = get_or_insert(&self.unique, &self.unique_admission, key, || UniqueBucket {
            values: HashSet::new(),
            pending: HashSet::new(),
            denied: HashSet::new(),
            window_start: start,
            window_ms,
            last_seen: seen,
        });
        let mut b = bucket.lock();
        b.last_seen = seen;
        if b.window_start != start || b.window_ms != window_ms {
            b.values.clear();
            b.pending.clear();
            b.denied.clear();
            b.window_start = start;
            b.window_ms = window_ms;
        }
        if let Some(redis) = &self.redis {
            if b.values.contains(val) || b.pending.contains(val) {
                return true;
            }
            let known = b
                .values
                .len()
                .saturating_add(b.pending.len())
                .saturating_add(b.denied.len());
            if b.denied.contains(val) || known as u64 >= limit {
                return false;
            }
            b.pending.insert(val.to_owned());
            drop(b);
            let submitted = redis.submit(RedisWork::Unique {
                key: key.to_owned(),
                value: val.to_owned(),
                limit,
                window_ms,
                bucket: bucket.clone(),
            });
            if !submitted {
                bucket.lock().pending.remove(val);
            }
            return submitted;
        }
        if !b.values.contains(val) && b.values.len() as u64 >= limit {
            return false;
        }
        b.values.insert(val.to_owned());
        b.window_ms = window_ms;
        (b.values.len() as u64) <= limit
    }

    pub fn clear(&self) {
        self.buckets.clear();
        self.unique.clear();
    }

    fn maybe_cleanup(&self) {
        let ops = self.ops.fetch_add(1, Ordering::Relaxed);
        if !ops.is_multiple_of(4096) {
            return;
        }
        if self.buckets.len() < 1024 && self.unique.len() < 256 {
            return;
        }
        let now = Instant::now();
        let retained = |last_seen: Instant, window_ms: u64| {
            now.saturating_duration_since(last_seen)
                <= Duration::from_millis(window_ms.saturating_mul(2).max(MINUTE_MS))
        };
        if self.buckets.len() >= 1024 {
            self.buckets.retain(|_, bucket| {
                Arc::strong_count(bucket) > 1 || {
                    let bucket = bucket.lock();
                    retained(bucket.last_seen, bucket.window_ms)
                }
            });
        }
        if self.unique.len() >= 256 {
            self.unique.retain(|_, bucket| {
                Arc::strong_count(bucket) > 1 || {
                    let bucket = bucket.lock();
                    retained(bucket.last_seen, bucket.window_ms)
                }
            });
        }
    }

    fn consume_redis(
        &self,
        redis: &RedisLeaseClient,
        batch: &[NormalizedConsume<'_>],
        monotonic_now: Instant,
    ) -> bool {
        self.maybe_cleanup();
        if batch.iter().any(|request| request.amount > request.limit) {
            return false;
        }
        let handles: Vec<_> = batch
            .iter()
            .map(|request| {
                get_or_insert(&self.buckets, &self.bucket_admission, request.key, || {
                    Bucket::new(request.limit, request.window_ms, monotonic_now)
                })
            })
            .collect();
        let mut buckets: Vec<_> = handles.iter().map(|bucket| bucket.lock()).collect();
        let mut admitted = true;
        let mut seeds = Vec::new();
        for ((request, bucket), handle) in batch.iter().zip(buckets.iter_mut()).zip(&handles) {
            bucket.last_seen = monotonic_now;
            bucket.retune(request.limit, request.window_ms, monotonic_now, false);
            if bucket
                .lease_expires
                .is_some_and(|expires| expires <= monotonic_now)
            {
                bucket.tokens = 0;
                bucket.lease_expires = None;
            }
            if !bucket.seeded {
                bucket.seeded = true;
                let lease = redis_lease(request.limit, request.amount);
                bucket.tokens = lease;
                bucket.lease_expires = Some(monotonic_now + redis_lease_ttl(request.window_ms));
                seeds.push((
                    handle.clone(),
                    ConsumeRequest::new(request.key, request.limit, request.window_ms)
                        .with_amount(lease),
                ));
            }
            if bucket.tokens < request.amount {
                admitted = false;
            }
        }
        if admitted {
            for (request, bucket) in batch.iter().zip(buckets.iter_mut()) {
                bucket.tokens -= request.amount;
            }
        }

        let mut requests = Vec::new();
        let mut grants = Vec::new();
        for ((request, bucket), handle) in batch.iter().zip(buckets.iter_mut()).zip(&handles) {
            let lease = redis_lease(request.limit, request.amount);
            if !bucket.lease_pending && bucket.tokens <= lease.saturating_div(4) {
                bucket.lease_pending = true;
                requests.push(
                    ConsumeRequest::new(request.key, request.limit, request.window_ms)
                        .with_amount(lease),
                );
                grants.push((handle.clone(), lease, request.window_ms));
            }
        }
        drop(buckets);
        if !requests.is_empty()
            && !redis.submit(RedisWork::Consume {
                requests,
                grants: grants.clone(),
            })
        {
            for (bucket, _, _) in grants {
                bucket.lock().lease_pending = false;
            }
        }
        if !seeds.is_empty() {
            submit_debits(redis, seeds);
        }
        admitted
    }
}

impl Default for DosGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-connection guard layered on top of a [`DosGuard`].
pub struct ConnectionDosGuard {
    pub(crate) guard: DosGuard,
    strike_state: Mutex<StrikeState>,
}

#[derive(Default)]
struct StrikeState {
    start: Option<Instant>,
    count: u64,
}

impl ConnectionDosGuard {
    pub fn new() -> Self {
        Self {
            guard: DosGuard::new(),
            strike_state: Mutex::new(StrikeState::default()),
        }
    }

    pub fn consume(&self, reqs: &[ConsumeRequest]) -> bool {
        self.guard.consume(reqs)
    }

    pub fn consume_unique(&self, key: &str, val: &str, limit: u64, window_ms: u64) -> bool {
        self.guard.consume_unique(key, val, limit, window_ms)
    }

    pub fn record_datagram_limit(&self, strikes: u64, window_ms: u64) -> bool {
        if strikes == 0 {
            return true;
        }
        let now = Instant::now();
        let mut s = self.strike_state.lock();
        let needs_reset = match s.start {
            None => true,
            Some(start) => now.duration_since(start).as_millis() as u64 > window_ms,
        };
        if needs_reset {
            s.start = Some(now);
            s.count = 0;
        }
        s.count = s.count.saturating_add(1);
        s.count >= strikes
    }

    pub fn clear(&self) {
        self.guard.clear();
        *self.strike_state.lock() = StrikeState::default();
    }
}

impl Default for ConnectionDosGuard {
    fn default() -> Self {
        Self::new()
    }
}
