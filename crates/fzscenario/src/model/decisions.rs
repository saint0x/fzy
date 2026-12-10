//! Decision logging for deterministic replay.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::{Config, Finding, FindingKind};

pub(crate) const DEFAULT_DECISION_MAX_EVENTS: usize = 65_536;
pub(crate) const DEFAULT_DECISION_MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecisionRetentionLimits {
    pub(crate) max_events: usize,
    pub(crate) max_bytes: usize,
}

impl DecisionRetentionLimits {
    pub(crate) fn from_config(config: &Config) -> Self {
        Self {
            max_events: config.decision_max_events,
            max_bytes: config.decision_max_bytes,
        }
    }
}

impl Default for DecisionRetentionLimits {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_DECISION_MAX_EVENTS,
            max_bytes: DEFAULT_DECISION_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRetention {
    pub max_events: usize,
    pub max_bytes: usize,
    pub retained_events: usize,
    pub retained_bytes: usize,
    pub rejected_events: u64,
    pub rejected_bytes: u64,
}

impl DecisionRetention {
    pub(crate) fn is_empty(&self) -> bool {
        self.max_events == 0
            && self.max_bytes == 0
            && self.retained_events == 0
            && self.retained_bytes == 0
            && self.rejected_events == 0
            && self.rejected_bytes == 0
    }

    pub(crate) fn exceeded(&self) -> bool {
        self.rejected_events > 0
    }

    pub(crate) fn complete_for(&self, decision_count: usize) -> bool {
        self.is_empty()
            || (self.retained_events == decision_count
                && self.retained_events <= self.max_events
                && self.retained_bytes <= self.max_bytes
                && !self.exceeded())
    }
}

pub(crate) fn decision_budget_finding(retention: &DecisionRetention) -> Option<Finding> {
    retention.exceeded().then(|| Finding {
        kind: FindingKind::Checker,
        title: "decision_budget_exceeded".to_string(),
        message: format!(
            "replay-critical decision budget rejected {} decision(s) / {} serialized byte(s); retained {} decision(s) / {} byte(s) within max_events={} max_bytes={}; the run failed closed because the resulting trace is not replay-complete",
            retention.rejected_events,
            retention.rejected_bytes,
            retention.retained_events,
            retention.retained_bytes,
            retention.max_events,
            retention.max_bytes,
        ),
        location: None,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Decision {
    RandU64 {
        value: u64,
    },
    RandBytes {
        hex: String,
    },
    TimeSleepMs {
        ms: u64,
    },
    TimeAdvanceMs {
        ms: u64,
    },
    FsWrite {
        path: String,
        data_hex: String,
    },
    FsReadAssert {
        path: String,
        data_hex: String,
    },
    FsSnapshot {
        name: String,
        entries: BTreeMap<String, Option<String>>,
    },
    FsRestore {
        name: String,
    },
    HttpRequest {
        method: String,
        path: String,
        status_code: u16,
        #[serde(default)]
        headers: std::collections::BTreeMap<String, String>,
        body: String,
    },
    HttpRequestTimeout {
        method: String,
        path: String,
    },
    ProcSpawn {
        cmd: String,
        args: Vec<String>,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    ProcSpawnTimeout {
        cmd: String,
        args: Vec<String>,
        stdout: String,
        stderr: String,
    },
    SchedulerPick {
        task_id: u64,
        label: String,
    },
    NetDeliverPick {
        message_id: u64,
    },
    NetDrop {
        message_id: u64,
        dropped: bool,
    },
    MemoryAlloc {
        bytes: u64,
        alloc_id: Option<u64>,
        callsite_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failed_reason: Option<String>,
    },
    MemoryFree {
        alloc_id: u64,
        existed: bool,
    },
    Step {
        index: usize,
        name: String,
    },
    ExploreDeliver {
        msg_id: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionLog {
    pub decisions: Vec<Decision>,
    #[serde(skip)]
    limits: DecisionRetentionLimits,
    #[serde(skip)]
    retained_bytes: usize,
    #[serde(skip)]
    rejected_events: u64,
    #[serde(skip)]
    rejected_bytes: u64,
}

impl Default for DecisionLog {
    fn default() -> Self {
        Self::new(DecisionRetentionLimits::default())
    }
}

impl DecisionLog {
    pub(crate) fn new(limits: DecisionRetentionLimits) -> Self {
        Self {
            decisions: Vec::with_capacity(limits.max_events.min(256)),
            limits,
            retained_bytes: 0,
            rejected_events: 0,
            rejected_bytes: 0,
        }
    }

    pub fn push(&mut self, decision: Decision) {
        let bytes = decision_bytes(&decision);
        if self.decisions.len() >= self.limits.max_events
            || bytes > self.limits.max_bytes
            || self.retained_bytes.saturating_add(bytes) > self.limits.max_bytes
        {
            self.rejected_events = self.rejected_events.saturating_add(1);
            self.rejected_bytes = self
                .rejected_bytes
                .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
            return;
        }

        self.retained_bytes = self.retained_bytes.saturating_add(bytes);
        self.decisions.push(decision);
    }

    pub(crate) fn clear(&mut self) {
        self.decisions.clear();
        self.retained_bytes = 0;
        self.rejected_events = 0;
        self.rejected_bytes = 0;
    }

    pub(crate) fn retention(&self) -> DecisionRetention {
        DecisionRetention {
            max_events: self.limits.max_events,
            max_bytes: self.limits.max_bytes,
            retained_events: self.decisions.len(),
            retained_bytes: self.retained_bytes,
            rejected_events: self.rejected_events,
            rejected_bytes: self.rejected_bytes,
        }
    }
}

fn decision_bytes(decision: &Decision) -> usize {
    serde_json::to_vec(decision)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
}

#[derive(Debug)]
pub struct DecisionCursor<'a> {
    decisions: &'a [Decision],
    index: usize,
}

impl<'a> DecisionCursor<'a> {
    pub fn new(decisions: &'a [Decision]) -> Self {
        Self {
            decisions,
            index: 0,
        }
    }

    pub fn remaining(&self) -> usize {
        self.decisions.len().saturating_sub(self.index)
    }
}

impl<'a> Iterator for DecisionCursor<'a> {
    type Item = &'a Decision;

    fn next(&mut self) -> Option<Self::Item> {
        let d = self.decisions.get(self.index);
        self.index = self.index.saturating_add(1);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, DecisionLog, DecisionRetentionLimits};

    #[test]
    fn decision_log_rejects_entries_after_the_count_budget() {
        let mut log = DecisionLog::new(DecisionRetentionLimits {
            max_events: 1,
            max_bytes: 4096,
        });
        log.push(Decision::RandU64 { value: 1 });
        log.push(Decision::RandU64 { value: 2 });

        let retention = log.retention();
        assert_eq!(log.decisions.len(), 1);
        assert_eq!(retention.retained_events, 1);
        assert_eq!(retention.rejected_events, 1);
        assert!(retention.rejected_bytes > 0);
    }

    #[test]
    fn decision_log_rejects_an_entry_larger_than_the_byte_budget() {
        let mut log = DecisionLog::new(DecisionRetentionLimits {
            max_events: 8,
            max_bytes: 32,
        });
        log.push(Decision::RandBytes {
            hex: "ab".repeat(256),
        });

        let retention = log.retention();
        assert!(log.decisions.is_empty());
        assert_eq!(retention.rejected_events, 1);
        assert!(retention.rejected_bytes > 32);
    }
}
