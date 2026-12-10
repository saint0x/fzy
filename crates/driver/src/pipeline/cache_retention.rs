use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompilerCacheLimits {
    pub max_entries: usize,
    pub max_estimated_payload_bytes: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompilerCacheRetention {
    pub retained_entries: usize,
    pub retained_estimated_payload_bytes: usize,
    pub evicted_entries: u64,
    pub evicted_estimated_payload_bytes: u64,
    pub rejected_entries: u64,
    pub rejected_estimated_payload_bytes: u64,
}

impl CompilerCacheRetention {
    pub fn loss_observed(&self) -> bool {
        self.evicted_entries != 0 || self.rejected_entries != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedCompilerCacheRetention {
    pub name: &'static str,
    pub limits: CompilerCacheLimits,
    pub retention: CompilerCacheRetention,
}

#[derive(Debug)]
struct RetainedValue<V> {
    value: V,
    estimated_payload_bytes: usize,
}

#[derive(Debug)]
pub(crate) struct BoundedCompilerCache<K, V> {
    name: &'static str,
    limits: CompilerCacheLimits,
    entries: HashMap<K, RetainedValue<V>>,
    insertion_order: VecDeque<K>,
    retained_estimated_payload_bytes: usize,
    retention: CompilerCacheRetention,
}

impl<K, V> BoundedCompilerCache<K, V>
where
    K: Clone + Eq + Hash,
{
    pub(crate) fn new(
        name: &'static str,
        env_prefix: &'static str,
        default_limits: CompilerCacheLimits,
    ) -> Self {
        let limits = CompilerCacheLimits {
            max_entries: configured_limit(
                &format!("{env_prefix}_MAX_ENTRIES"),
                default_limits.max_entries,
            ),
            max_estimated_payload_bytes: configured_limit(
                &format!("{env_prefix}_MAX_ESTIMATED_PAYLOAD_BYTES"),
                default_limits.max_estimated_payload_bytes,
            ),
        };
        Self {
            name,
            limits,
            entries: HashMap::new(),
            insertion_order: VecDeque::new(),
            retained_estimated_payload_bytes: 0,
            retention: CompilerCacheRetention::default(),
        }
    }

    pub(crate) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.entries.get(key).map(|entry| &entry.value)
    }

    pub(crate) fn insert(&mut self, key: K, value: V, estimated_payload_bytes: usize) -> bool {
        if self.limits.max_entries == 0
            || estimated_payload_bytes > self.limits.max_estimated_payload_bytes
        {
            self.retention.rejected_entries = self.retention.rejected_entries.saturating_add(1);
            self.retention.rejected_estimated_payload_bytes = self
                .retention
                .rejected_estimated_payload_bytes
                .saturating_add(estimated_payload_bytes as u64);
            return false;
        }

        if let Some(previous) = self.entries.remove(&key) {
            self.retained_estimated_payload_bytes = self
                .retained_estimated_payload_bytes
                .saturating_sub(previous.estimated_payload_bytes);
            self.insertion_order.retain(|existing| existing != &key);
        }
        while self.entries.len() >= self.limits.max_entries
            || self
                .retained_estimated_payload_bytes
                .saturating_add(estimated_payload_bytes)
                > self.limits.max_estimated_payload_bytes
        {
            let Some(oldest) = self.insertion_order.pop_front() else {
                break;
            };
            let Some(evicted) = self.entries.remove(&oldest) else {
                continue;
            };
            self.retained_estimated_payload_bytes = self
                .retained_estimated_payload_bytes
                .saturating_sub(evicted.estimated_payload_bytes);
            self.retention.evicted_entries = self.retention.evicted_entries.saturating_add(1);
            self.retention.evicted_estimated_payload_bytes = self
                .retention
                .evicted_estimated_payload_bytes
                .saturating_add(evicted.estimated_payload_bytes as u64);
        }
        self.retained_estimated_payload_bytes = self
            .retained_estimated_payload_bytes
            .saturating_add(estimated_payload_bytes);
        self.insertion_order.push_back(key.clone());
        self.entries.insert(
            key,
            RetainedValue {
                value,
                estimated_payload_bytes,
            },
        );
        true
    }

    pub(crate) fn snapshot(&self) -> NamedCompilerCacheRetention {
        NamedCompilerCacheRetention {
            name: self.name,
            limits: self.limits,
            retention: CompilerCacheRetention {
                retained_entries: self.entries.len(),
                retained_estimated_payload_bytes: self.retained_estimated_payload_bytes,
                ..self.retention
            },
        }
    }
}

fn configured_limit(name: &str, fallback: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::{BoundedCompilerCache, CompilerCacheLimits};

    #[test]
    fn bounded_cache_evicts_in_deterministic_insertion_order() {
        let mut cache = BoundedCompilerCache::new(
            "test",
            "FZ_TEST_CACHE_UNUSED",
            CompilerCacheLimits {
                max_entries: 3,
                max_estimated_payload_bytes: 10,
            },
        );
        for key in 0..10_000 {
            assert!(cache.insert(key, key, 3));
        }
        assert_eq!(cache.get(&9_997), Some(&9_997));
        assert_eq!(cache.get(&9_998), Some(&9_998));
        assert_eq!(cache.get(&9_999), Some(&9_999));
        assert_eq!(cache.get(&9_996), None);
        let snapshot = cache.snapshot();
        assert_eq!(snapshot.retention.retained_entries, 3);
        assert_eq!(snapshot.retention.retained_estimated_payload_bytes, 9);
        assert_eq!(snapshot.retention.evicted_entries, 9_997);
        assert!(snapshot.retention.loss_observed());
    }

    #[test]
    fn bounded_cache_rejects_single_oversized_entry_without_evicting_tail() {
        let mut cache = BoundedCompilerCache::new(
            "test",
            "FZ_TEST_CACHE_UNUSED",
            CompilerCacheLimits {
                max_entries: 2,
                max_estimated_payload_bytes: 8,
            },
        );
        assert!(cache.insert("kept", 1, 4));
        assert!(!cache.insert("oversized", 2, 9));
        assert_eq!(cache.get("kept"), Some(&1));
        let snapshot = cache.snapshot();
        assert_eq!(snapshot.retention.retained_entries, 1);
        assert_eq!(snapshot.retention.rejected_entries, 1);
        assert_eq!(snapshot.retention.rejected_estimated_payload_bytes, 9);
    }
}
