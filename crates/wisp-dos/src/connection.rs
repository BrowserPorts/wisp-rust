use crate::dos_ip_key;
use dashmap::DashMap;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Poll, Waker};

/// Tracks the number of *concurrently live* connections, globally and per
/// (normalized) client IP, and enforces `max_connections` /
/// `max_connections_per_ip`.
#[derive(Debug, Default)]
pub struct ConnectionLimiter {
    global: AtomicU64,
    pub(crate) per_ip: DashMap<String, u64>,
    waiters: Mutex<Vec<Waker>>,
}

impl ConnectionLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active(&self) -> u64 {
        self.global.load(Ordering::Acquire)
    }

    /// Cheap admission pre-check without mutating per-IP state.
    pub fn has_room(&self, client_ip: &str, max_total: u64, max_per_ip: u64) -> bool {
        if max_total != 0 && self.global.load(Ordering::Acquire) >= max_total {
            return false;
        }
        if max_per_ip != 0 {
            let ip = dos_ip_key(client_ip);
            if self
                .per_ip
                .get(&ip)
                .is_some_and(|count| *count >= max_per_ip)
            {
                return false;
            }
        }
        true
    }

    /// Resolves once [`Self::active`] reaches zero.
    pub async fn wait_zero(&self) {
        std::future::poll_fn(|cx| {
            if self.active() == 0 {
                return Poll::Ready(());
            }
            let mut waiters = self.waiters.lock();
            if self.active() == 0 {
                return Poll::Ready(());
            }
            if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
                waiters.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await;
    }

    pub fn try_acquire(
        self: &Arc<Self>,
        client_ip: &str,
        max_total: u64,
        max_per_ip: u64,
    ) -> Option<ConnectionGuard> {
        if max_total == 0 && max_per_ip == 0 {
            self.global.fetch_add(1, Ordering::AcqRel);
            return Some(ConnectionGuard {
                held: Some(HeldConnection {
                    limiter: self.clone(),
                    ip: None,
                }),
            });
        }
        let ip = dos_ip_key(client_ip);
        let mut entry = self.per_ip.entry(ip.clone()).or_insert(0);
        let admitted = if max_per_ip != 0 && *entry >= max_per_ip {
            false
        } else {
            loop {
                let current = self.global.load(Ordering::Acquire);
                if max_total != 0 && current >= max_total {
                    break false;
                }
                if self
                    .global
                    .compare_exchange_weak(
                        current,
                        current.saturating_add(1),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break true;
                }
            }
        };
        if !admitted {
            let empty = *entry == 0;
            drop(entry);
            if empty {
                self.per_ip.remove_if(&ip, |_, count| *count == 0);
            }
            return None;
        }
        *entry += 1;
        Some(ConnectionGuard {
            held: Some(HeldConnection {
                limiter: self.clone(),
                ip: Some(ip),
            }),
        })
    }

    fn release(&self, ip: Option<&str>) {
        if let Some(ip) = ip {
            if let Some(mut e) = self.per_ip.get_mut(ip) {
                *e = e.saturating_sub(1);
                let empty = *e == 0;
                drop(e);
                if empty {
                    self.per_ip.remove_if(ip, |_, v| *v == 0);
                }
            }
        }
        if self.global.fetch_sub(1, Ordering::AcqRel) == 1 {
            let waiters = std::mem::take(&mut *self.waiters.lock());
            for w in waiters {
                w.wake();
            }
        }
    }
}

/// Drop-guard returned by [`ConnectionLimiter::try_acquire`].
pub struct ConnectionGuard {
    held: Option<HeldConnection>,
}

struct HeldConnection {
    limiter: Arc<ConnectionLimiter>,
    ip: Option<String>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(held) = self.held.as_ref() {
            held.limiter.release(held.ip.as_deref());
        }
    }
}
