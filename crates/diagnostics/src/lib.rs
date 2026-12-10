use serde::{Deserialize, Serialize};
use std::ops::{Deref, DerefMut};

pub const DIAGNOSTICS_SCHEMA_VERSION: &str = "fozzylang.diagnostics.v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Error,
    Warning,
    Note,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Span {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Label {
    pub message: String,
    pub primary: bool,
    pub span: Option<Span>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub catalog_key: Option<String>,
    pub message: String,
    pub help: Option<String>,
    pub span: Option<Span>,
    pub fix: Option<String>,
    pub path: Option<String>,
    pub snippet: Option<String>,
    #[serde(default)]
    pub labels: Vec<Label>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub suggested_fixes: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum DiagnosticDomain {
    Parser,
    Hir,
    Verifier,
    NativeLowering,
    Driver,
}

impl Diagnostic {
    pub fn new(severity: Severity, message: impl Into<String>, help: Option<String>) -> Self {
        Self {
            severity,
            code: None,
            catalog_key: None,
            message: message.into(),
            help,
            span: None,
            fix: None,
            path: None,
            snippet: None,
            labels: Vec::new(),
            notes: Vec::new(),
            suggested_fixes: Vec::new(),
        }
    }

    pub fn with_span(
        mut self,
        start_line: usize,
        start_col: usize,
        end_line: usize,
        end_col: usize,
    ) -> Self {
        self.span = Some(Span {
            start_line,
            start_col,
            end_line,
            end_col,
        });
        self
    }

    pub fn with_fix(mut self, fix: impl Into<String>) -> Self {
        let fix = fix.into();
        self.fix = Some(fix.clone());
        self.suggested_fixes.push(fix);
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_snippet(mut self, snippet: impl Into<String>) -> Self {
        self.snippet = Some(snippet.into());
        self
    }

    pub fn with_label(
        mut self,
        message: impl Into<String>,
        primary: bool,
        span: Option<Span>,
    ) -> Self {
        self.labels.push(Label {
            message: message.into(),
            primary,
            span,
        });
        self
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }

    pub fn with_suggested_fix(mut self, fix: impl Into<String>) -> Self {
        self.suggested_fixes.push(fix.into());
        self
    }

    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    pub fn with_catalog_key(mut self, key: impl Into<String>) -> Self {
        self.catalog_key = Some(key.into());
        self
    }

    pub fn estimated_payload_bytes(&self) -> usize {
        let labels = self.labels.iter().fold(0usize, |total, label| {
            total
                .saturating_add(std::mem::size_of::<Label>())
                .saturating_add(label.message.len())
        });
        let notes = self.notes.iter().fold(0usize, |total, note| {
            total
                .saturating_add(std::mem::size_of::<String>())
                .saturating_add(note.len())
        });
        let suggested_fixes = self.suggested_fixes.iter().fold(0usize, |total, fix| {
            total
                .saturating_add(std::mem::size_of::<String>())
                .saturating_add(fix.len())
        });
        std::mem::size_of::<Self>()
            .saturating_add(self.code.as_ref().map_or(0, String::len))
            .saturating_add(self.catalog_key.as_ref().map_or(0, String::len))
            .saturating_add(self.message.len())
            .saturating_add(self.help.as_ref().map_or(0, String::len))
            .saturating_add(self.fix.as_ref().map_or(0, String::len))
            .saturating_add(self.path.as_ref().map_or(0, String::len))
            .saturating_add(self.snippet.as_ref().map_or(0, String::len))
            .saturating_add(labels)
            .saturating_add(notes)
            .saturating_add(suggested_fixes)
    }
}

const DEFAULT_DIAGNOSTIC_MAX_ITEMS: usize = 4096;
const DEFAULT_DIAGNOSTIC_MAX_ESTIMATED_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MIN_DIAGNOSTIC_MAX_ITEMS: usize = 1;
const MIN_DIAGNOSTIC_MAX_ESTIMATED_PAYLOAD_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticRetentionLimits {
    pub max_items: usize,
    pub max_estimated_payload_bytes: usize,
}

impl DiagnosticRetentionLimits {
    fn normalized(self) -> Self {
        Self {
            max_items: self.max_items.max(MIN_DIAGNOSTIC_MAX_ITEMS),
            max_estimated_payload_bytes: self
                .max_estimated_payload_bytes
                .max(MIN_DIAGNOSTIC_MAX_ESTIMATED_PAYLOAD_BYTES),
        }
    }
}

impl Default for DiagnosticRetentionLimits {
    fn default() -> Self {
        Self {
            max_items: configured_diagnostic_limit(
                "FZ_DIAGNOSTIC_MAX_ITEMS",
                DEFAULT_DIAGNOSTIC_MAX_ITEMS,
            ),
            max_estimated_payload_bytes: configured_diagnostic_limit(
                "FZ_DIAGNOSTIC_MAX_ESTIMATED_PAYLOAD_BYTES",
                DEFAULT_DIAGNOSTIC_MAX_ESTIMATED_PAYLOAD_BYTES,
            ),
        }
        .normalized()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticRetentionStats {
    pub retained_items: usize,
    pub retained_estimated_payload_bytes: usize,
    pub rejected_items: u64,
    pub rejected_estimated_payload_bytes: u64,
    pub evicted_after_mutation_items: u64,
    pub evicted_after_mutation_estimated_payload_bytes: u64,
    pub evicted_for_summary_items: u64,
    pub evicted_for_summary_estimated_payload_bytes: u64,
}

impl DiagnosticRetentionStats {
    pub fn loss_observed(&self) -> bool {
        self.rejected_items != 0
            || self.evicted_after_mutation_items != 0
            || self.evicted_for_summary_items != 0
    }
}

#[derive(Debug, Clone)]
pub struct DiagnosticBuffer {
    diagnostics: Vec<Diagnostic>,
    limits: DiagnosticRetentionLimits,
    retained_estimated_payload_bytes: usize,
    retention: DiagnosticRetentionStats,
}

impl DiagnosticBuffer {
    pub fn new(limits: DiagnosticRetentionLimits) -> Self {
        Self {
            diagnostics: Vec::new(),
            limits: limits.normalized(),
            retained_estimated_payload_bytes: 0,
            retention: DiagnosticRetentionStats::default(),
        }
    }

    pub fn push(&mut self, diagnostic: Diagnostic) -> bool {
        let estimated_payload_bytes = diagnostic.estimated_payload_bytes();
        if self.diagnostics.len() >= self.limits.max_items
            || estimated_payload_bytes > self.limits.max_estimated_payload_bytes
            || self
                .retained_estimated_payload_bytes
                .saturating_add(estimated_payload_bytes)
                > self.limits.max_estimated_payload_bytes
        {
            self.retention.rejected_items = self.retention.rejected_items.saturating_add(1);
            self.retention.rejected_estimated_payload_bytes = self
                .retention
                .rejected_estimated_payload_bytes
                .saturating_add(estimated_payload_bytes as u64);
            return false;
        }
        self.retained_estimated_payload_bytes = self
            .retained_estimated_payload_bytes
            .saturating_add(estimated_payload_bytes);
        self.diagnostics.push(diagnostic);
        true
    }

    pub fn extend<I>(&mut self, diagnostics: I)
    where
        I: IntoIterator<Item = Diagnostic>,
    {
        for diagnostic in diagnostics {
            let _ = self.push(diagnostic);
        }
    }

    pub fn truncate(&mut self, len: usize) {
        if len >= self.diagnostics.len() {
            return;
        }
        let removed_bytes = self.diagnostics[len..]
            .iter()
            .fold(0usize, |total, diagnostic| {
                total.saturating_add(diagnostic.estimated_payload_bytes())
            });
        self.diagnostics.truncate(len);
        self.retained_estimated_payload_bytes = self
            .retained_estimated_payload_bytes
            .saturating_sub(removed_bytes);
    }

    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&Diagnostic) -> bool,
    {
        self.diagnostics.retain(|diagnostic| keep(diagnostic));
        self.retained_estimated_payload_bytes =
            self.diagnostics.iter().fold(0usize, |total, diagnostic| {
                total.saturating_add(diagnostic.estimated_payload_bytes())
            });
    }

    pub fn limits(&self) -> DiagnosticRetentionLimits {
        self.limits
    }

    pub fn retention(&self) -> DiagnosticRetentionStats {
        let retained_estimated_payload_bytes =
            self.diagnostics.iter().fold(0usize, |total, diagnostic| {
                total.saturating_add(diagnostic.estimated_payload_bytes())
            });
        DiagnosticRetentionStats {
            retained_items: self.diagnostics.len(),
            retained_estimated_payload_bytes,
            ..self.retention
        }
    }

    pub fn into_parts(mut self) -> (Vec<Diagnostic>, DiagnosticRetentionStats) {
        self.retained_estimated_payload_bytes =
            self.diagnostics.iter().fold(0usize, |total, diagnostic| {
                total.saturating_add(diagnostic.estimated_payload_bytes())
            });
        while self.diagnostics.len() > self.limits.max_items
            || self.retained_estimated_payload_bytes > self.limits.max_estimated_payload_bytes
        {
            let Some(evicted) = self.diagnostics.pop() else {
                self.retained_estimated_payload_bytes = 0;
                break;
            };
            let evicted_bytes = evicted.estimated_payload_bytes();
            self.retained_estimated_payload_bytes = self
                .retained_estimated_payload_bytes
                .saturating_sub(evicted_bytes);
            self.retention.evicted_after_mutation_items = self
                .retention
                .evicted_after_mutation_items
                .saturating_add(1);
            self.retention
                .evicted_after_mutation_estimated_payload_bytes = self
                .retention
                .evicted_after_mutation_estimated_payload_bytes
                .saturating_add(evicted_bytes as u64);
        }
        if self.retention.loss_observed() {
            loop {
                let marker = diagnostic_retention_marker(self.retention);
                let marker_bytes = marker.estimated_payload_bytes();
                if self.diagnostics.len() < self.limits.max_items
                    && self
                        .retained_estimated_payload_bytes
                        .saturating_add(marker_bytes)
                        <= self.limits.max_estimated_payload_bytes
                {
                    self.retained_estimated_payload_bytes = self
                        .retained_estimated_payload_bytes
                        .saturating_add(marker_bytes);
                    self.diagnostics.push(marker);
                    break;
                }
                let Some(evicted) = self.diagnostics.pop() else {
                    self.retained_estimated_payload_bytes = marker_bytes;
                    self.diagnostics.push(marker);
                    break;
                };
                let evicted_bytes = evicted.estimated_payload_bytes();
                self.retained_estimated_payload_bytes = self
                    .retained_estimated_payload_bytes
                    .saturating_sub(evicted_bytes);
                self.retention.evicted_for_summary_items =
                    self.retention.evicted_for_summary_items.saturating_add(1);
                self.retention.evicted_for_summary_estimated_payload_bytes = self
                    .retention
                    .evicted_for_summary_estimated_payload_bytes
                    .saturating_add(evicted_bytes as u64);
            }
        }
        let retention = DiagnosticRetentionStats {
            retained_items: self.diagnostics.len(),
            retained_estimated_payload_bytes: self.retained_estimated_payload_bytes,
            ..self.retention
        };
        (self.diagnostics, retention)
    }

    pub fn into_vec(self) -> Vec<Diagnostic> {
        self.into_parts().0
    }
}

impl Default for DiagnosticBuffer {
    fn default() -> Self {
        Self::new(DiagnosticRetentionLimits::default())
    }
}

pub fn retain_diagnostics<I>(diagnostics: I) -> (Vec<Diagnostic>, DiagnosticRetentionStats)
where
    I: IntoIterator<Item = Diagnostic>,
{
    let mut buffer = DiagnosticBuffer::default();
    buffer.extend(diagnostics);
    buffer.into_parts()
}

impl Deref for DiagnosticBuffer {
    type Target = [Diagnostic];

    fn deref(&self) -> &Self::Target {
        &self.diagnostics
    }
}

impl DerefMut for DiagnosticBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.diagnostics
    }
}

impl IntoIterator for DiagnosticBuffer {
    type Item = Diagnostic;
    type IntoIter = std::vec::IntoIter<Diagnostic>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}

impl<'a> IntoIterator for &'a DiagnosticBuffer {
    type Item = &'a Diagnostic;
    type IntoIter = std::slice::Iter<'a, Diagnostic>;

    fn into_iter(self) -> Self::IntoIter {
        self.diagnostics.iter()
    }
}

impl<'a> IntoIterator for &'a mut DiagnosticBuffer {
    type Item = &'a mut Diagnostic;
    type IntoIter = std::slice::IterMut<'a, Diagnostic>;

    fn into_iter(self) -> Self::IntoIter {
        self.diagnostics.iter_mut()
    }
}

fn configured_diagnostic_limit(name: &str, fallback: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(fallback)
}

fn diagnostic_retention_marker(retention: DiagnosticRetentionStats) -> Diagnostic {
    Diagnostic::new(
        Severity::Note,
        format!(
            "diagnostic retention saturated: rejected_items={} rejected_estimated_payload_bytes={} evicted_after_mutation_items={} evicted_after_mutation_estimated_payload_bytes={} evicted_for_summary_items={} evicted_for_summary_estimated_payload_bytes={}",
            retention.rejected_items,
            retention.rejected_estimated_payload_bytes,
            retention.evicted_after_mutation_items,
            retention.evicted_after_mutation_estimated_payload_bytes,
            retention.evicted_for_summary_items,
            retention.evicted_for_summary_estimated_payload_bytes,
        ),
        Some(
            "raise FZ_DIAGNOSTIC_MAX_ITEMS or FZ_DIAGNOSTIC_MAX_ESTIMATED_PAYLOAD_BYTES to retain more diagnostics"
                .to_string(),
        ),
    )
    .with_code("N-DIAGNOSTIC-RETENTION")
    .with_catalog_key("diagnostic.retention_saturated")
}

pub fn assign_stable_codes(diagnostics: &mut [Diagnostic], domain: DiagnosticDomain) {
    for diagnostic in diagnostics {
        if diagnostic.code.is_some() {
            continue;
        }
        let code = stable_code_for_diagnostic(domain, diagnostic);
        diagnostic.code = Some(code);
    }
}

fn stable_code_for_diagnostic(domain: DiagnosticDomain, diagnostic: &Diagnostic) -> String {
    let severity = severity_code_prefix(&diagnostic.severity);
    let domain = domain_code_prefix(domain);
    let mut material = String::new();
    material.push_str(domain);
    material.push('|');
    material.push_str(&diagnostic.message);
    material.push('|');
    if let Some(help) = &diagnostic.help {
        material.push_str(help);
    }
    material.push('|');
    if let Some(span) = &diagnostic.span {
        material.push_str(&format!(
            "{}:{}:{}:{}",
            span.start_line, span.start_col, span.end_line, span.end_col
        ));
    }
    let digest = fnv1a_32(material.as_bytes());
    format!("{severity}-{domain}-{digest:08X}")
}

fn severity_code_prefix(severity: &Severity) -> &'static str {
    match severity {
        Severity::Error => "E",
        Severity::Warning => "W",
        Severity::Note => "N",
    }
}

fn domain_code_prefix(domain: DiagnosticDomain) -> &'static str {
    match domain {
        DiagnosticDomain::Parser => "PAR",
        DiagnosticDomain::Hir => "HIR",
        DiagnosticDomain::Verifier => "VER",
        DiagnosticDomain::NativeLowering => "NAT",
        DiagnosticDomain::Driver => "DRV",
    }
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C9DC5;
    for byte in bytes {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::{Diagnostic, DiagnosticBuffer, DiagnosticRetentionLimits, Severity};

    #[test]
    fn diagnostic_buffer_bounds_long_failure_runs_and_reports_loss() {
        let mut diagnostics = DiagnosticBuffer::new(DiagnosticRetentionLimits {
            max_items: 4,
            max_estimated_payload_bytes: 2048,
        });
        for index in 0..10_000 {
            let _ = diagnostics.push(Diagnostic::new(
                Severity::Error,
                format!("failure-{index}-{}", "x".repeat(128)),
                None,
            ));
        }
        let (items, retention) = diagnostics.into_parts();
        assert!(items.len() <= 4);
        assert!(retention.retained_estimated_payload_bytes <= 2048);
        assert!(retention.rejected_items > 0);
        assert!(retention.loss_observed());
        assert!(items.iter().any(|diagnostic| {
            diagnostic.code.as_deref() == Some("N-DIAGNOSTIC-RETENTION")
                && diagnostic.message.contains("rejected_items=")
        }));
    }

    #[test]
    fn diagnostic_buffer_rejects_one_oversized_payload_without_losing_summary() {
        let mut diagnostics = DiagnosticBuffer::new(DiagnosticRetentionLimits {
            max_items: 8,
            max_estimated_payload_bytes: 1024,
        });
        assert!(!diagnostics.push(Diagnostic::new(Severity::Error, "x".repeat(4096), None,)));
        let (items, retention) = diagnostics.into_parts();
        assert_eq!(retention.rejected_items, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].code.as_deref(), Some("N-DIAGNOSTIC-RETENTION"));
        assert!(retention.retained_estimated_payload_bytes <= 1024);
    }

    #[test]
    fn diagnostic_buffer_remeasures_enriched_payloads_before_finalizing() {
        let mut diagnostics = DiagnosticBuffer::new(DiagnosticRetentionLimits {
            max_items: 4,
            max_estimated_payload_bytes: 1024,
        });
        assert!(diagnostics.push(Diagnostic::new(Severity::Error, "root", None)));
        assert!(diagnostics.push(Diagnostic::new(Severity::Error, "later", None)));
        diagnostics.last_mut().expect("later diagnostic").snippet = Some("x".repeat(4096));

        let (items, retention) = diagnostics.into_parts();
        assert_eq!(retention.evicted_after_mutation_items, 1);
        assert!(retention.retained_estimated_payload_bytes <= 1024);
        assert_eq!(
            items.first().map(|item| item.message.as_str()),
            Some("root")
        );
        assert!(items
            .iter()
            .any(|item| { item.code.as_deref() == Some("N-DIAGNOSTIC-RETENTION") }));
    }
}
