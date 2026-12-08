use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::{Config, Finding, FindingKind, TraceEvent};

pub(crate) const DEFAULT_TRACE_MAX_EVENTS: usize = 65_536;
pub(crate) const DEFAULT_TRACE_MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TraceRetentionLimits {
    pub(crate) max_events: usize,
    pub(crate) max_bytes: usize,
}

impl TraceRetentionLimits {
    pub(crate) fn from_config(config: &Config) -> Self {
        Self {
            max_events: config.trace_max_events,
            max_bytes: config.trace_max_bytes,
        }
    }
}

impl Default for TraceRetentionLimits {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_TRACE_MAX_EVENTS,
            max_bytes: DEFAULT_TRACE_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceRetention {
    pub max_events: usize,
    pub max_bytes: usize,
    pub retained_events: usize,
    pub retained_bytes: usize,
    pub dropped_events: u64,
    pub dropped_bytes: u64,
}

impl TraceRetention {
    pub(crate) fn is_empty(&self) -> bool {
        self.max_events == 0
            && self.max_bytes == 0
            && self.retained_events == 0
            && self.retained_bytes == 0
            && self.dropped_events == 0
            && self.dropped_bytes == 0
    }
}

pub(crate) fn trace_retention_finding(retention: &TraceRetention) -> Option<Finding> {
    (retention.dropped_events > 0).then(|| Finding {
        kind: FindingKind::Checker,
        title: "trace_retention_evicted".to_string(),
        message: format!(
            "diagnostic trace retention evicted {} event(s) / {} serialized byte(s); retained {} event(s) / {} byte(s) within max_events={} max_bytes={}",
            retention.dropped_events,
            retention.dropped_bytes,
            retention.retained_events,
            retention.retained_bytes,
            retention.max_events,
            retention.max_bytes,
        ),
        location: None,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct TraceEventLog {
    limits: TraceRetentionLimits,
    events: VecDeque<(TraceEvent, usize)>,
    retained_bytes: usize,
    dropped_events: u64,
    dropped_bytes: u64,
}

impl TraceEventLog {
    pub(crate) fn new(limits: TraceRetentionLimits, expected_events: usize) -> Self {
        Self {
            limits,
            events: VecDeque::with_capacity(expected_events.min(limits.max_events)),
            retained_bytes: 0,
            dropped_events: 0,
            dropped_bytes: 0,
        }
    }

    pub(crate) fn push(&mut self, event: TraceEvent) {
        let bytes = trace_event_bytes(&event);
        if self.limits.max_events == 0 || bytes > self.limits.max_bytes {
            self.record_drop(bytes);
            return;
        }

        while self.events.len() >= self.limits.max_events
            || self.retained_bytes.saturating_add(bytes) > self.limits.max_bytes
        {
            let Some((_, evicted_bytes)) = self.events.pop_front() else {
                break;
            };
            self.retained_bytes = self.retained_bytes.saturating_sub(evicted_bytes);
            self.record_drop(evicted_bytes);
        }

        self.retained_bytes = self.retained_bytes.saturating_add(bytes);
        self.events.push_back((event, bytes));
    }

    pub(crate) fn clear(&mut self) {
        self.events.clear();
        self.retained_bytes = 0;
        self.dropped_events = 0;
        self.dropped_bytes = 0;
    }

    pub(crate) fn into_parts(self) -> (Vec<TraceEvent>, TraceRetention) {
        let retained_events = self.events.len();
        let retention = TraceRetention {
            max_events: self.limits.max_events,
            max_bytes: self.limits.max_bytes,
            retained_events,
            retained_bytes: self.retained_bytes,
            dropped_events: self.dropped_events,
            dropped_bytes: self.dropped_bytes,
        };
        let events = self.events.into_iter().map(|(event, _)| event).collect();
        (events, retention)
    }

    fn record_drop(&mut self, bytes: usize) {
        self.dropped_events = self.dropped_events.saturating_add(1);
        self.dropped_bytes = self
            .dropped_bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }
}

fn trace_event_bytes(event: &TraceEvent) -> usize {
    serde_json::to_vec(event)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::{TraceEventLog, TraceRetentionLimits};
    use crate::TraceEvent;

    fn event(name: &str, payload: &str) -> TraceEvent {
        TraceEvent {
            time_ms: 0,
            name: name.to_string(),
            fields: serde_json::json!({ "payload": payload })
                .as_object()
                .cloned()
                .expect("object fields"),
        }
    }

    #[test]
    fn trace_retention_evicts_oldest_events_and_accounts_for_loss() {
        let mut log = TraceEventLog::new(
            TraceRetentionLimits {
                max_events: 2,
                max_bytes: 4096,
            },
            2,
        );
        log.push(event("first", "a"));
        log.push(event("second", "b"));
        log.push(event("third", "c"));

        let (events, retention) = log.into_parts();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].name, "second");
        assert_eq!(events[1].name, "third");
        assert_eq!(retention.retained_events, 2);
        assert_eq!(retention.dropped_events, 1);
        assert!(retention.dropped_bytes > 0);
    }

    #[test]
    fn trace_retention_rejects_an_event_larger_than_the_byte_budget() {
        let mut log = TraceEventLog::new(
            TraceRetentionLimits {
                max_events: 8,
                max_bytes: 32,
            },
            1,
        );
        log.push(event("oversized", &"x".repeat(256)));

        let (events, retention) = log.into_parts();
        assert!(events.is_empty());
        assert_eq!(retention.dropped_events, 1);
        assert!(retention.dropped_bytes > 32);
    }
}
