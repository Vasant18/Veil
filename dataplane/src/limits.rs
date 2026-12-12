//! Limits per API key: requests per minute, and tokens per minute and day.
//!
//! A key is known by a fingerprint, the start of its SHA-256, never by the
//! key itself, and a request carrying two different keys is refused: the
//! one VEIL counts must be the one the upstream bills.
//!
//! Requests are counted as they arrive, in a token bucket that allows a
//! minute's worth at once. Tokens are only known once an answer reports its
//! usage, so each request reserves an estimate first (its size and its
//! max_tokens), and the answer settles it: the reported usage if there is
//! one, the estimate if not. Requests in flight therefore count, and an
//! answer VEIL cannot read is not free. The windows are fixed (this minute,
//! this day), not sliding: simple, and off by at most one window's worth at
//! a boundary.
//!
//! The table of keys has a hard size. Keys the upstream never accepted go
//! first when it fills, so a flood of made-up keys cannot push out the
//! state of a real one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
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
        self.requests_per_minute.is_some() || self.counts_tokens()
    }

    pub fn counts_tokens(&self) -> bool {
        self.tokens_per_minute.is_some() || self.tokens_per_day.is_some()
    }
}

/// The largest estimate one request may reserve: more than any model's
/// output, small enough that sums of them cannot overflow.
pub const MAX_ESTIMATE: u64 = 1 << 24;

/// query_key refuses a request with a credential in its query string:
/// VEIL counts keys from headers, so one passed this way would go uncounted.
pub fn query_key(query: Option<&str>) -> Result<(), String> {
    for pair in query.unwrap_or("").split(['&', ';']) {
        // Names are compared decoded: "ap%69_key" is api_key to the upstream.
        let raw = pair.split('=').next().unwrap_or("");
        let name = percent_decode(raw)
            .ok_or_else(|| {
                "the query string has a parameter name that does not decode".to_string()
            })?
            .trim()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "key" | "api_key" | "api-key" | "apikey" | "access_token" | "token" | "x-api-key"
        ) {
            return Err(format!(
                "the query string carries a credential ({name}); send it in a header"
            ));
        }
    }
    Ok(())
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// key_id is the fingerprint of the API key a request carries, or "none".
/// Different keys in x-api-key, api-key and Authorization are an error:
/// VEIL would count one while the upstream bills the other.
pub fn key_id(headers: &HeaderMap) -> Result<String, String> {
    let mut keys: Vec<String> = Vec::new();
    for name in ["x-api-key", "api-key"] {
        for v in headers.get_all(name) {
            keys.push(
                v.to_str()
                    .map_err(|_| format!("the {name} header is not text"))?
                    .trim()
                    .to_string(),
            );
        }
    }
    for v in headers.get_all(hyper::header::AUTHORIZATION) {
        let auth = v
            .to_str()
            .map_err(|_| "the Authorization header is not text".to_string())?;
        let token = match auth.split_once(' ') {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim(),
            _ => auth.trim(),
        };
        keys.push(token.to_string());
    }
    keys.retain(|k| !k.is_empty());
    keys.dedup();
    keys.sort();
    keys.dedup();
    match keys.as_slice() {
        [] => Ok("none".into()),
        [k] => {
            let digest = Sha256::digest(k.as_bytes());
            Ok(digest[..6].iter().map(|b| format!("{b:02x}")).collect())
        }
        _ => Err("the request carries more than one API key (in x-api-key, api-key or Authorization); send one".into()),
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
/// Keys held per shard. 16 shards: 160,000 keys in all.
pub const MAX_KEYS: usize = 10_000;
/// A full shard is pruned at most this often, so pruning stays cheap.
const PRUNE_EVERY: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    used: u64,
    reserved: u64,
}

impl Window {
    fn new(now: Instant) -> Self {
        Window {
            start: now,
            used: 0,
            reserved: 0,
        }
    }

    fn at(&mut self, now: Instant, len: Duration) -> &mut Self {
        if now.duration_since(self.start) >= len {
            *self = Window::new(now);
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
    /// The upstream has answered this key with a success at least once.
    verified: bool,
}

struct Shard {
    keys: HashMap<String, State>,
    pruned: Option<Instant>,
}

pub struct Limiter {
    /// Swapped when a new policy comes; a key's state carries over.
    limits: std::sync::RwLock<Limits>,
    shards: Vec<Mutex<Shard>>,
}

/// Reservation is one request's place in its key's token windows. Settle it
/// with the answer's usage; dropped unsettled, it is released unspent.
pub struct Reservation {
    limiter: Arc<Limiter>,
    key: String,
    tokens: u64,
    minute: Instant,
    day: Instant,
    settled: bool,
}

impl Reservation {
    /// settle spends the reported usage, or the estimate if the answer
    /// reported none. verified says the upstream accepted the key.
    pub fn settle(mut self, usage: Option<u64>, verified: bool, now: Instant) {
        self.settled = true;
        let spend = usage.unwrap_or(self.tokens);
        self.limiter.release(
            &self.key,
            self.tokens,
            self.minute,
            self.day,
            spend,
            verified,
            now,
        );
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.settled {
            self.limiter.release(
                &self.key,
                self.tokens,
                self.minute,
                self.day,
                0,
                false,
                Instant::now(),
            );
        }
    }
}

enum Entry<'a> {
    Found(&'a mut State),
    Full,
}

impl Limiter {
    pub fn new(limits: Limits) -> Arc<Self> {
        Arc::new(Limiter {
            limits: std::sync::RwLock::new(limits),
            shards: (0..SHARDS)
                .map(|_| {
                    Mutex::new(Shard {
                        keys: HashMap::new(),
                        pruned: None,
                    })
                })
                .collect(),
        })
    }

    fn with<T>(&self, key: &str, now: Instant, f: impl FnOnce(Entry) -> T) -> T {
        let n = key
            .bytes()
            .fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize))
            % SHARDS;
        let mut shard = self.shards[n].lock().unwrap_or_else(|e| e.into_inner());
        if !shard.keys.contains_key(key) && shard.keys.len() >= MAX_KEYS {
            if shard
                .pruned
                .is_none_or(|t| now.duration_since(t) >= PRUNE_EVERY)
            {
                // Keys the upstream never accepted go first, then any idle a
                // day; a key with tokens in flight stays, or its spend is lost.
                shard.keys.retain(|_, s| {
                    s.minute.reserved + s.day.reserved > 0
                        || (s.verified && now.duration_since(s.seen) < DAY)
                });
                shard.pruned = Some(now);
            }
            if shard.keys.len() >= MAX_KEYS {
                return f(Entry::Full);
            }
        }
        let burst = self.limits().requests_per_minute.unwrap_or(0) as f64;
        let s = shard.keys.entry(key.to_string()).or_insert(State {
            bucket: burst,
            refilled: now,
            minute: Window::new(now),
            day: Window::new(now),
            seen: now,
            verified: false,
        });
        s.seen = now;
        f(Entry::Found(s))
    }

    pub fn limits(&self) -> Limits {
        *self.limits.read().unwrap()
    }

    /// set_limits takes new limits. What each key has used still counts.
    pub fn set_limits(&self, l: Limits) {
        *self.limits.write().unwrap() = l;
    }

    /// check counts one request against key's request rate.
    pub fn check(&self, key: &str, now: Instant) -> Verdict {
        let Some(rpm) = self.limits().requests_per_minute else {
            return Verdict::Allow;
        };
        self.with(key, now, |e| {
            let Entry::Found(s) = e else { return full() };
            let rate = rpm as f64 / 60.0;
            s.bucket =
                (s.bucket + now.duration_since(s.refilled).as_secs_f64() * rate).min(rpm as f64);
            s.refilled = now;
            if s.bucket < 1.0 {
                let wait = Duration::from_secs_f64((1.0 - s.bucket) / rate);
                return Verdict::Deny {
                    why: format!("this key is over its {rpm} requests per minute"),
                    retry_after: wait,
                };
            }
            s.bucket -= 1.0;
            Verdict::Allow
        })
    }

    /// reserve holds an estimated tokens for one request in key's windows.
    /// It is refused while the key's spent and reserved tokens already fill
    /// a window, so one request may run over, but no more start.
    pub fn reserve(
        self: &Arc<Self>,
        key: &str,
        tokens: u64,
        now: Instant,
    ) -> Result<Option<Reservation>, Verdict> {
        let l = self.limits();
        if !l.any() {
            return Ok(None);
        }
        self.with(key, now, |e| {
            let Entry::Found(s) = e else { return Err(full()) };
            for (limit, window, len, name) in [(l.tokens_per_minute, &mut s.minute, MINUTE, "minute"), (l.tokens_per_day, &mut s.day, DAY, "day")] {
                let w = window.at(now, len);
                if let Some(limit) = limit
                    && w.used.saturating_add(w.reserved) >= limit
                {
                    return Err(Verdict::Deny {
                        why: format!("this key has used {} and has {} in flight of its {limit} tokens per {name}", w.used, w.reserved),
                        retry_after: len.saturating_sub(now.duration_since(w.start)),
                    });
                }
            }
            s.minute.reserved = s.minute.reserved.saturating_add(tokens);
            s.day.reserved = s.day.reserved.saturating_add(tokens);
            Ok(Some(Reservation { limiter: self.clone(), key: key.to_string(), tokens, minute: s.minute.start, day: s.day.start, settled: false }))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn release(
        &self,
        key: &str,
        reserved: u64,
        minute: Instant,
        day: Instant,
        spend: u64,
        verified: bool,
        now: Instant,
    ) {
        self.with(key, now, |e| {
            let Entry::Found(s) = e else { return };
            s.verified |= verified;
            for (window, start, len) in [(&mut s.minute, minute, MINUTE), (&mut s.day, day, DAY)] {
                // A window that turned over while the request ran no longer
                // holds its reservation.
                if window.start == start {
                    window.reserved = window.reserved.saturating_sub(reserved);
                }
                let w = window.at(now, len);
                w.used = w.used.saturating_add(spend);
            }
        });
    }
}

fn full() -> Verdict {
    Verdict::Deny {
        why: "VEIL is tracking as many API keys as it can; try again shortly".into(),
        retry_after: PRUNE_EVERY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(per_minute: u64, per_day: u64) -> Arc<Limiter> {
        Limiter::new(Limits {
            tokens_per_minute: Some(per_minute),
            tokens_per_day: Some(per_day),
            ..Default::default()
        })
    }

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
        assert_eq!(l.check("k", t + Duration::from_secs(20)), Verdict::Allow);
        assert_eq!(l.check("other", t), Verdict::Allow);
    }

    #[test]
    fn tokens_are_settled_from_the_answer_and_refused_until_the_window_turns() {
        let l = tokens(1000, 1500);
        let t = Instant::now();
        let r = l.reserve("k", 300, t).unwrap().unwrap();
        r.settle(Some(1200), true, t + Duration::from_secs(1));
        let Err(Verdict::Deny { why, retry_after }) =
            l.reserve("k", 10, t + Duration::from_secs(10))
        else {
            panic!("over budget went through")
        };
        assert!(
            why.contains("used 1200") && retry_after == Duration::from_secs(50),
            "{why} {retry_after:?}"
        );
        // Next minute the minute is fresh, but the day is nearly spent.
        l.reserve("k", 10, t + Duration::from_secs(61))
            .unwrap()
            .unwrap()
            .settle(Some(400), true, t + Duration::from_secs(62));
        let Err(Verdict::Deny { why, .. }) = l.reserve("k", 10, t + Duration::from_secs(130))
        else {
            panic!("over the day went through")
        };
        assert!(why.contains("per day"), "{why}");
    }

    #[test]
    fn requests_in_flight_count_against_the_budget() {
        // Ten requests at once with room for 1000 tokens: the first two
        // reserve 600 each, the rest are refused before they start.
        let l = tokens(1000, 1_000_000);
        let t = Instant::now();
        let held: Vec<_> = (0..10)
            .filter_map(|_| l.reserve("k", 600, t).ok().flatten())
            .collect();
        assert_eq!(held.len(), 2);
        drop(held); // released unspent: the requests failed before an answer
        assert!(
            l.reserve("k", 600, t).is_ok(),
            "an unsettled reservation was not released"
        );
    }

    #[test]
    fn an_answer_with_no_usage_spends_the_estimate() {
        let l = tokens(1000, 1_000_000);
        let t = Instant::now();
        l.reserve("k", 1000, t)
            .unwrap()
            .unwrap()
            .settle(None, true, t);
        assert!(l.reserve("k", 1, t).is_err());
    }

    #[test]
    fn made_up_keys_cannot_push_out_a_real_one() {
        let l = tokens(100, 1_000_000);
        let t = Instant::now();
        l.reserve("real", 10, t)
            .unwrap()
            .unwrap()
            .settle(Some(100), true, t);
        // Flood one shard, then more: unverified keys are pruned to make room.
        let shard_of = |k: &str| {
            k.bytes()
                .fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize))
                % SHARDS
        };
        let target = shard_of("real");
        let mut flooded = 0;
        for i in 0.. {
            let k = format!("junk-{i}");
            if shard_of(&k) != target {
                continue;
            }
            let _ = l.reserve(
                &k,
                1,
                t + Duration::from_secs(2 * flooded / MAX_KEYS as u64),
            );
            flooded += 1;
            if flooded > 3 * MAX_KEYS as u64 {
                break;
            }
        }
        let Err(Verdict::Deny { why, .. }) = l.reserve("real", 1, t + Duration::from_secs(10))
        else {
            panic!("the real key's spend was forgotten")
        };
        assert!(why.contains("used 100"), "{why}");
    }

    #[test]
    fn keys_are_fingerprinted_and_two_keys_are_refused() {
        let mut h = HeaderMap::new();
        assert_eq!(key_id(&h).unwrap(), "none");
        h.insert("x-api-key", "sk-ant-secret".parse().unwrap());
        let id = key_id(&h).unwrap();
        assert_eq!(id.len(), 12);
        let mut b = HeaderMap::new();
        b.insert("authorization", "Bearer sk-ant-secret".parse().unwrap());
        assert_eq!(
            key_id(&b).unwrap(),
            id,
            "the same key gives the same fingerprint however it is sent"
        );
        // The same key twice is fine; two different keys are not.
        h.insert("authorization", "Bearer sk-ant-secret".parse().unwrap());
        assert_eq!(key_id(&h).unwrap(), id);
        h.insert("authorization", "Bearer sk-other".parse().unwrap());
        assert!(key_id(&h).is_err());
    }

    #[test]
    fn huge_numbers_saturate_rather_than_wrap() {
        let l = tokens(1000, 1_000_000);
        let t = Instant::now();
        let a = l.reserve("k", u64::MAX, t).unwrap().unwrap();
        // A wrapped sum would look tiny and let this through.
        assert!(l.reserve("k", u64::MAX, t).is_err());
        a.settle(Some(u64::MAX), true, t);
        assert!(l.reserve("k", 1, t).is_err());
    }

    #[test]
    fn credentials_in_the_query_string_are_refused() {
        assert!(query_key(None).is_ok() && query_key(Some("beta=true&stream=1")).is_ok());
        for q in [
            "key=abc",
            "x=1&API_KEY=abc",
            "access_token=t",
            "ap%69_key=abc",
            "x=1;key=abc",
            "%6B%65%79=abc",
            "bad%zz=1",
            "api+key=1&%20key%20=2",
        ] {
            assert!(query_key(Some(q)).is_err(), "{q}");
        }
    }

    #[test]
    fn no_limits_means_no_bookkeeping() {
        let l = Limiter::new(Limits::default());
        for _ in 0..1000 {
            assert_eq!(l.check("k", Instant::now()), Verdict::Allow);
            assert!(l.reserve("k", 10, Instant::now()).unwrap().is_none());
        }
        assert!(l.shards.iter().all(|s| s.lock().unwrap().keys.is_empty()));
    }
}
