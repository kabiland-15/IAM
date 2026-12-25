//! A small bounded cache whose entries expire. Time is passed in, so the tests need no clock.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Duration;

use tokio::time::Instant;

/// How many entries the live-check caches keep. A cache that is full simply stops remembering new answers (the next call
/// asks the IAM service again), so it can never grow without bound and can never be made to forget a good answer early.
pub(crate) const CAPACITY: usize = 10_000;

pub(crate) struct TtlCache<K, V> {
    entries: HashMap<K, (V, Instant)>,
    capacity: usize,
}

impl<K: Eq + Hash, V: Clone> TtlCache<K, V> {
    pub fn new(capacity: usize) -> Self {
        TtlCache {
            entries: HashMap::new(),
            capacity,
        }
    }

    /// The remembered value, unless it has expired (an expired entry is dropped).
    pub fn get(&mut self, key: &K, now: Instant) -> Option<V> {
        match self.entries.get(key) {
            Some((value, expires)) if now < *expires => Some(value.clone()),
            Some(_) => {
                self.entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Remembers `value` for `ttl`. A zero `ttl` remembers nothing.
    pub fn insert(&mut self, key: K, value: V, ttl: Duration, now: Instant) {
        if ttl.is_zero() {
            return;
        }
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            self.entries.retain(|_, (_, expires)| now < *expires);
            if self.entries.len() >= self.capacity {
                return;
            }
        }
        self.entries.insert(key, (value, now + ttl));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn an_entry_lives_for_its_ttl_and_not_longer() {
        let t0 = Instant::now();
        let mut cache = TtlCache::new(10);
        cache.insert("a", 1, 5 * SECOND, t0);
        assert_eq!(cache.get(&"a", t0 + 4 * SECOND), Some(1));
        assert_eq!(cache.get(&"a", t0 + 5 * SECOND), None);
        assert_eq!(
            cache.len(),
            0,
            "an expired entry is dropped when it is looked up"
        );
    }

    #[test]
    fn a_zero_ttl_remembers_nothing() {
        let t0 = Instant::now();
        let mut cache = TtlCache::new(10);
        cache.insert("a", 1, Duration::ZERO, t0);
        assert_eq!(cache.get(&"a", t0), None);
    }

    #[test]
    fn a_full_cache_drops_the_expired_first_and_then_stops_taking_new_entries() {
        let t0 = Instant::now();
        let mut cache = TtlCache::new(2);
        cache.insert("a", 1, SECOND, t0);
        cache.insert("b", 2, 10 * SECOND, t0);
        // full, "a" expired: room is made for "c"
        cache.insert("c", 3, 10 * SECOND, t0 + 2 * SECOND);
        assert_eq!(cache.get(&"c", t0 + 2 * SECOND), Some(3));
        assert_eq!(cache.get(&"b", t0 + 2 * SECOND), Some(2));
        // full and nothing expired: "d" is not remembered, and nothing already held is lost
        cache.insert("d", 4, 10 * SECOND, t0 + 3 * SECOND);
        assert_eq!(cache.get(&"d", t0 + 3 * SECOND), None);
        assert_eq!(cache.len(), 2);
        // an existing key may always be replaced
        cache.insert("b", 20, 10 * SECOND, t0 + 3 * SECOND);
        assert_eq!(cache.get(&"b", t0 + 3 * SECOND), Some(20));
    }
}
