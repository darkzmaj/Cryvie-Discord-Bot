//! Bounded in-memory state for rate and spam tracking. Every map expires entries after a TTL and
//! holds at most `cap` keys, so a flood of distinct users or guilds cannot grow memory without limit.
use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

pub struct TtlMap<K, V> {
    entries: HashMap<K, (Instant, V)>,
    ttl: Duration,
    cap: usize,
}

impl<K: Hash + Eq + Clone, V> TtlMap<K, V> {
    pub fn new(ttl: Duration, cap: usize) -> Self {
        Self { entries: HashMap::new(), ttl, cap: cap.max(1) }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Live value for `key` (expired entries read as absent).
    pub fn get(&self, key: &K, now: Instant) -> Option<&V> {
        self.entries.get(key).filter(|(seen, _)| now.saturating_duration_since(*seen) < self.ttl).map(|(_, v)| v)
    }

    /// Live value for `key`, created with `init` when absent or expired; refreshes its last-seen time.
    pub fn touch(&mut self, key: K, now: Instant, init: impl FnOnce() -> V) -> &mut V {
        let expired = self.entries.get(&key).is_some_and(|(seen, _)| now.saturating_duration_since(*seen) >= self.ttl);
        if expired {
            self.entries.remove(&key);
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.cap {
            self.evict(now);
        }
        let entry = self.entries.entry(key).or_insert_with(|| (now, init()));
        entry.0 = now;
        &mut entry.1
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.entries.remove(key).map(|(_, v)| v)
    }

    /// Drops expired entries; if still full, drops the least recently seen quarter.
    fn evict(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries.retain(|_, (seen, _)| now.saturating_duration_since(*seen) < ttl);
        if self.entries.len() < self.cap {
            return;
        }
        let mut seen: Vec<(Instant, K)> = self.entries.iter().map(|(k, (t, _))| (*t, k.clone())).collect();
        seen.sort_by_key(|(t, _)| *t);
        for (_, key) in seen.into_iter().take((self.cap / 4).max(1)) {
            self.entries.remove(&key);
        }
    }
}

/// Recent events of one key, oldest first.
pub type Events<T> = std::collections::VecDeque<(Instant, T)>;

/// Timestamps of recent events for one key, trimmed to `window` and at most `max` entries.
pub fn record_event<T>(events: &mut std::collections::VecDeque<(Instant, T)>, now: Instant, value: T, window: Duration, max: usize) {
    while events.front().is_some_and(|(t, _)| now.saturating_duration_since(*t) >= window) {
        events.pop_front();
    }
    events.push_back((now, value));
    while events.len() > max.max(1) {
        events.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn expires_entries_after_the_ttl() {
        let mut map = TtlMap::new(Duration::from_secs(10), 100);
        let t0 = Instant::now();
        *map.touch(1, t0, || 0) += 1;
        assert_eq!(map.get(&1, t0 + Duration::from_secs(9)), Some(&1));
        assert_eq!(map.get(&1, t0 + Duration::from_secs(10)), None);
        assert_eq!(*map.touch(1, t0 + Duration::from_secs(11), || 0), 0, "expired value starts over");
    }

    #[test]
    fn never_exceeds_its_cap_under_a_flood_of_keys() {
        let mut map = TtlMap::new(Duration::from_secs(3600), 1000);
        let t0 = Instant::now();
        for key in 0..100_000u64 {
            map.touch(key, t0 + Duration::from_micros(key), || ());
            assert!(map.len() <= 1000);
        }
        assert!(map.get(&99_999, t0 + Duration::from_secs(1)).is_some(), "the newest key survives eviction");
    }

    #[test]
    fn event_windows_are_trimmed_by_time_and_length() {
        let mut events = VecDeque::new();
        let t0 = Instant::now();
        for i in 0..50 {
            record_event(&mut events, t0 + Duration::from_millis(i), (), Duration::from_secs(5), 10);
        }
        assert_eq!(events.len(), 10);
        record_event(&mut events, t0 + Duration::from_secs(60), (), Duration::from_secs(5), 10);
        assert_eq!(events.len(), 1);
    }
}
