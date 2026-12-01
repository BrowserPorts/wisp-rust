use crate::types::{ReportErrorType, REPORT_ERROR_TYPE_COUNT};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Emission budget per `(ip_hash, error_type)`: a burst of
/// [`REPORT_BURST`] reports per [`REPORT_WINDOW`], then silence until the
/// window turns over.
pub(crate) const REPORT_WINDOW: Duration = Duration::from_secs(10);
pub(crate) const REPORT_BURST: u32 = 20;
pub(crate) const REPORT_TRACKED_KEYS_PER_SHARD: usize = 1024;

#[derive(Default)]
pub(crate) struct ThrottleShard {
    pub(crate) windows: HashMap<String, (Instant, u32)>,
}

impl ThrottleShard {
    pub(crate) fn admit(&mut self, ip_hash: Option<&str>, now: Instant) -> bool {
        let key = ip_hash.unwrap_or_default();
        if let Some((start, count)) = self.windows.get_mut(key) {
            if now.saturating_duration_since(*start) >= REPORT_WINDOW {
                *start = now;
                *count = 1;
                return true;
            }
            if *count >= REPORT_BURST {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.windows.len() >= REPORT_TRACKED_KEYS_PER_SHARD {
            self.windows
                .retain(|_, (start, _)| now.saturating_duration_since(*start) < REPORT_WINDOW);
        }
        // Still full of live windows (hash churn): let this one through
        // untracked rather than dropping reports from unseen clients.
        if self.windows.len() < REPORT_TRACKED_KEYS_PER_SHARD {
            self.windows.insert(key.to_owned(), (now, 1));
        }
        true
    }
}

static THROTTLE: OnceLock<[Mutex<ThrottleShard>; REPORT_ERROR_TYPE_COUNT]> = OnceLock::new();

pub(crate) fn admit_report(ip_hash: Option<&str>, error_type: ReportErrorType) -> bool {
    let shards = THROTTLE.get_or_init(|| std::array::from_fn(|_| Mutex::default()));
    shards[error_type as usize]
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .admit(ip_hash, Instant::now())
}
