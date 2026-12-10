//! Limits per API key: requests per minute, and tokens per minute and day.
//!
//! A key is known by a fingerprint, the start of its SHA-256, never by the
//! key itself. Requests are counted as they arrive, in a token bucket that
//! allows a minute's worth at once. Tokens are only known once an answer
//! reports its usage, so they are spent afterwards, and a key that has used
//! up its window is refused until the window turns over. The windows are
//! fixed (this minute, this day), not sliding: simple, and off by at most
//! one window's worth at a boundary.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hyper::HeaderMap;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub requests_per_minute: Option<u32>,
    pub tokens_per_minute: Option<u64>,
    pub tokens_per_day: Option<u64>,
}

impl Limits {
    pub fn any(&self) -> bool {
        self.requests_per_minute.is_some()
            || self.tokens_per_minute.is_some()
            || self.tokens_per_day.is_some()
    }
}

/// key_id is the fingerprint of the API key a request carries, or "none".
pub fn key_id(headers: &HeaderMap) -> String {
    let key = headers
        .get("x-api-key")
        .or_else(|| headers.get("api-key"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            let auth = headers.get(hyper::header::AUTHORIZATION)?.to_str().ok()?;
            let (scheme, token) = auth.split_once(' ')?;
            scheme
                .eq_ignore_ascii_case("bearer")
                .then(|| token.trim().to_string())
        });
    match key {
        Some(k) if !k.is_empty() => {
            let digest = Sha256::digest(k.as_bytes());
            digest[..6].iter().map(|b| format!("{b:02x}")).collect()
        }
        _ => "none".into(),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny { why: String, retry_after: Duration },
}

const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(86_400);
const SHARDS: usize = 16;
/// Keys held per shard before idle ones are forgotten.
const MAX_KEYS: usize = 10_000;

#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    used: u64,
}

impl Window {
    fn at(&mut self, now: Instant, len: Duration) -> &mut Self {
        if now.duration_since(self.start) >= len {
            *self = Window {
                start: now,
                used: 0,
            };
        }
        self
    }
}

struct State {
    bucket: f64,
    refilled: Instant,
    minute: Window,
    day: Window,
    seen: Instant,
}

pub struct Limiter {
    limits: Limits,
    shards: Vec<Mutex<HashMap<String, State>>>,
}

impl Limiter {
    pub fn new(limits: Limits) -> Self {
        Limiter {
            limits,
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }

    fn with<T>(&self, key: &str, now: Instant, f: impl FnOnce(&mut State) -> T) -> T {
        let shard = key
            .bytes()
            .fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize))
            % SHARDS;
        let mut map = self.shards[shard].lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_KEYS && !map.contains_key(key) {
            // Forget keys idle for a day: their windows are over anyway.
            map.retain(|_, s| now.duration_since(s.seen) < DAY);
        }
        let burst = self.limits.requests_per_minute.unwrap_or(0) as f64;
        let s = map.entry(key.to_string()).or_insert(State {
            bucket: burst,
            refilled: now,
            minute: Window {
                start: now,
                used: 0,
            },
            day: Window {
                start: now,
                used: 0,
            },
            seen: now,
        });
        s.seen = now;
        f(s)
    }

    /// check counts one request against key and says whether it may go.
    pub fn check(&self, key: &str, now: Instant) -> Verdict {
        if !self.limits.any() {
            return Verdict::Allow;
        }
        let l = self.limits;
        self.with(key, now, |s| {
            for (limit, window, len, name) in [
                (l.tokens_per_minute, &mut s.minute, MINUTE, "minute"),
                (l.tokens_per_day, &mut s.day, DAY, "day"),
            ] {
                if let Some(limit) = limit {
                    let w = window.at(now, len);
                    if w.used >= limit {
                        return Verdict::Deny {
                            why: format!(
                                "this key used {} of its {limit} tokens per {name}",
                                w.used
                            ),
                            retry_after: len.saturating_sub(now.duration_since(w.start)),
                        };
                    }
                }
            }
            if let Some(rpm) = l.requests_per_minute {
                let rate = rpm as f64 / 60.0;
                s.bucket = (s.bucket + now.duration_since(s.refilled).as_secs_f64() * rate)
                    .min(rpm as f64);
                s.refilled = now;
                if s.bucket < 1.0 {
                    let wait = Duration::from_secs_f64((1.0 - s.bucket) / rate);
                    return Verdict::Deny {
                        why: format!("this key is over its {rpm} requests per minute"),
                        retry_after: wait,
                    };
                }
                s.bucket -= 1.0;
            }
            Verdict::Allow
        })
    }

    /// spend adds an answer's tokens to key's windows.
    pub fn spend(&self, key: &str, tokens: u64, now: Instant) {
        if self.limits.tokens_per_minute.is_none() && self.limits.tokens_per_day.is_none() {
            return;
        }
        self.with(key, now, |s| {
            s.minute.at(now, MINUTE).used += tokens;
            s.day.at(now, DAY).used += tokens;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_per_minute_allow_a_burst_then_refill() {
        let l = Limiter::new(Limits {
            requests_per_minute: Some(3),
            ..Default::default()
        });
        let t = Instant::now();
        for _ in 0..3 {
            assert_eq!(l.check("k", t), Verdict::Allow);
        }
        let Verdict::Deny { retry_after, .. } = l.check("k", t) else {
            panic!("a fourth request in the same instant went through")
        };
        assert!(
            retry_after > Duration::from_secs(19) && retry_after <= Duration::from_secs(20),
            "{retry_after:?}"
        );
        // One request's worth is back after 20 s; other keys are not affected.
        assert_eq!(l.check("k", t + Duration::from_secs(20)), Verdict::Allow);
        assert_eq!(l.check("other", t), Verdict::Allow);
    }

    #[test]
    fn tokens_are_spent_after_the_answer_and_refused_until_the_window_turns() {
        let l = Limiter::new(Limits {
            tokens_per_minute: Some(1000),
            tokens_per_day: Some(1500),
            ..Default::default()
        });
        let t = Instant::now();
        assert_eq!(l.check("k", t), Verdict::Allow);
        l.spend("k", 1200, t + Duration::from_secs(1));
        let Verdict::Deny { why, retry_after } = l.check("k", t + Duration::from_secs(10)) else {
            panic!("over budget went through")
        };
        assert!(
            why.contains("1200 of its 1000 tokens per minute")
                && retry_after == Duration::from_secs(50),
            "{why} {retry_after:?}"
        );
        // Next minute the minute window is fresh, but the day is nearly spent.
        assert_eq!(l.check("k", t + Duration::from_secs(61)), Verdict::Allow);
        l.spend("k", 400, t + Duration::from_secs(62));
        let Verdict::Deny { why, .. } = l.check("k", t + Duration::from_secs(130)) else {
            panic!("over the day budget went through")
        };
        assert!(why.contains("per day"), "{why}");
    }

    #[test]
    fn keys_are_fingerprinted_never_kept() {
        let mut h = HeaderMap::new();
        assert_eq!(key_id(&h), "none");
        h.insert("x-api-key", "sk-ant-secret".parse().unwrap());
        let id = key_id(&h);
        assert_eq!(id.len(), 12);
        assert!(!id.contains("secret"));
        let mut b = HeaderMap::new();
        b.insert("authorization", "Bearer sk-ant-secret".parse().unwrap());
        assert_eq!(
            key_id(&b),
            id,
            "the same key gives the same fingerprint however it is sent"
        );
    }

    #[test]
    fn no_limits_means_no_bookkeeping() {
        let l = Limiter::new(Limits::default());
        for _ in 0..1000 {
            assert_eq!(l.check("k", Instant::now()), Verdict::Allow);
        }
        assert!(l.shards.iter().all(|s| s.lock().unwrap().is_empty()));
    }
}
