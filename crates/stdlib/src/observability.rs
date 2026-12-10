use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogField {
    pub key: String,
    pub value: String,
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    pub timestamp_ms: u64,
    pub level: LogLevel,
    pub message: String,
    pub request_id: Option<String>,
    pub fields: Vec<LogField>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactionPolicy {
    RedactKnownSecrets,
    AllowAll,
}

#[derive(Debug, Clone)]
pub enum LoggerSink {
    Memory(Arc<Mutex<MemoryLogBuffer>>),
    File(Arc<PersistentFileSink>),
    UdpJson(Arc<PersistentUdpSink>),
    StdoutJson,
}

#[derive(Debug, Clone)]
pub struct Logger {
    pub min_level: LogLevel,
    pub policy: RedactionPolicy,
    pub sinks: Vec<LoggerSink>,
}

const DEFAULT_MEMORY_LOG_LIMIT: usize = 512;
const DEFAULT_MEMORY_LOG_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_METRIC_HISTORY_LIMIT: usize = 512;
const DEFAULT_METRIC_SERIES_LIMIT: usize = 4096;
const DEFAULT_METRIC_NAME_BYTES: usize = 1024;
const DEFAULT_METRIC_TOTAL_NAME_BYTES: usize = 1024 * 1024;
const DEFAULT_METRIC_TOTAL_POINTS: usize = 65_536;
const DEFAULT_TRACER_SPAN_LIMIT: usize = 1024;
const DEFAULT_TRACER_SPAN_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_TRACER_BAGGAGE_LIMIT: usize = 64;
const DEFAULT_TRACER_BAGGAGE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionLimits {
    pub max_items: usize,
    pub max_payload_bytes: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionStats {
    pub retained_items: usize,
    pub retained_payload_bytes: usize,
    pub evicted_items: u64,
    pub evicted_payload_bytes: u64,
    pub rejected_items: u64,
    pub rejected_payload_bytes: u64,
}

impl RetentionStats {
    pub fn loss_observed(&self) -> bool {
        self.evicted_items != 0 || self.rejected_items != 0
    }
}

#[derive(Debug)]
pub struct MemoryLogBuffer {
    entries: VecDeque<LogEntry>,
    limits: RetentionLimits,
    retained_payload_bytes: usize,
    stats: RetentionStats,
}

impl MemoryLogBuffer {
    pub fn new(limits: RetentionLimits) -> Self {
        Self {
            entries: VecDeque::new(),
            limits,
            retained_payload_bytes: 0,
            stats: RetentionStats::default(),
        }
    }

    pub fn entries(&self) -> &VecDeque<LogEntry> {
        &self.entries
    }

    pub fn limits(&self) -> RetentionLimits {
        self.limits
    }

    pub fn retention(&self) -> RetentionStats {
        RetentionStats {
            retained_items: self.entries.len(),
            retained_payload_bytes: self.retained_payload_bytes,
            ..self.stats
        }
    }

    fn retain(&mut self, entry: LogEntry) {
        let payload_bytes = entry.retained_payload_bytes();
        if self.limits.max_items == 0 || payload_bytes > self.limits.max_payload_bytes {
            self.stats.rejected_items = self.stats.rejected_items.saturating_add(1);
            self.stats.rejected_payload_bytes = self
                .stats
                .rejected_payload_bytes
                .saturating_add(payload_bytes as u64);
            return;
        }
        while self.entries.len() >= self.limits.max_items
            || self.retained_payload_bytes.saturating_add(payload_bytes)
                > self.limits.max_payload_bytes
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            let evicted_bytes = evicted.retained_payload_bytes();
            self.retained_payload_bytes = self.retained_payload_bytes.saturating_sub(evicted_bytes);
            self.stats.evicted_items = self.stats.evicted_items.saturating_add(1);
            self.stats.evicted_payload_bytes = self
                .stats
                .evicted_payload_bytes
                .saturating_add(evicted_bytes as u64);
        }
        self.retained_payload_bytes = self.retained_payload_bytes.saturating_add(payload_bytes);
        self.entries.push_back(entry);
    }
}

impl Default for MemoryLogBuffer {
    fn default() -> Self {
        Self::new(RetentionLimits {
            max_items: DEFAULT_MEMORY_LOG_LIMIT,
            max_payload_bytes: DEFAULT_MEMORY_LOG_BYTES,
        })
    }
}

impl LogEntry {
    fn retained_payload_bytes(&self) -> usize {
        let fields = self.fields.iter().fold(0usize, |total, field| {
            total
                .saturating_add(std::mem::size_of::<LogField>())
                .saturating_add(field.key.len())
                .saturating_add(field.value.len())
        });
        std::mem::size_of::<Self>()
            .saturating_add(self.message.len())
            .saturating_add(self.request_id.as_ref().map_or(0, String::len))
            .saturating_add(fields)
    }
}

#[derive(Debug)]
pub struct PersistentFileSink {
    path: PathBuf,
    file: Mutex<Option<File>>,
}

impl PersistentFileSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            file: Mutex::new(None),
        }
    }

    fn write_line(&self, line: &str) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut slot) = self.file.lock() {
            if slot.is_none() {
                *slot = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)
                    .ok();
            }
            if let Some(file) = slot.as_mut() {
                let _ = writeln!(file, "{}", line);
            }
        }
    }
}

#[derive(Debug)]
pub struct PersistentUdpSink {
    addr: String,
    socket: Mutex<Option<UdpSocket>>,
}

impl PersistentUdpSink {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            socket: Mutex::new(None),
        }
    }

    fn send_line(&self, line: &str) {
        if let Ok(mut slot) = self.socket.lock() {
            if slot.is_none() {
                *slot = UdpSocket::bind("0.0.0.0:0").ok();
            }
            if let Some(socket) = slot.as_ref() {
                let _ = socket.send_to(line.as_bytes(), &self.addr);
            }
        }
    }
}

impl Default for Logger {
    fn default() -> Self {
        Self {
            min_level: LogLevel::Info,
            policy: RedactionPolicy::RedactKnownSecrets,
            sinks: vec![LoggerSink::memory()],
        }
    }
}

impl Logger {
    pub fn memory_sink() -> Arc<Mutex<MemoryLogBuffer>> {
        Arc::new(Mutex::new(MemoryLogBuffer::default()))
    }

    pub fn memory_sink_with_limits(limits: RetentionLimits) -> Arc<Mutex<MemoryLogBuffer>> {
        Arc::new(Mutex::new(MemoryLogBuffer::new(limits)))
    }

    pub fn with_sinks(sinks: Vec<LoggerSink>) -> Self {
        Self {
            sinks,
            ..Self::default()
        }
    }

    pub fn log(
        &mut self,
        level: LogLevel,
        message: impl Into<String>,
        request_id: Option<String>,
        mut fields: Vec<LogField>,
    ) {
        if level < self.min_level {
            return;
        }
        if matches!(self.policy, RedactionPolicy::RedactKnownSecrets) {
            for field in &mut fields {
                let key = field.key.to_ascii_lowercase();
                if key.contains("secret")
                    || key.contains("token")
                    || key.contains("password")
                    || key.contains("api_key")
                    || key.contains("bearer")
                    || key.contains("jwt")
                    || key.contains("authorization")
                {
                    field.redacted = true;
                    field.value = "[redacted]".to_string();
                }
            }
        }
        let entry = LogEntry {
            timestamp_ms: now_ms(),
            level,
            message: message.into(),
            request_id,
            fields,
        };
        self.emit(&entry);
    }

    pub fn memory_entries(&self) -> Vec<LogEntry> {
        for sink in &self.sinks {
            if let LoggerSink::Memory(values) = sink {
                return values
                    .lock()
                    .map(|v| v.entries.iter().cloned().collect())
                    .unwrap_or_default();
            }
        }
        Vec::new()
    }

    fn emit(&self, entry: &LogEntry) {
        let mut rendered_json: Option<String> = None;
        for sink in &self.sinks {
            match sink {
                LoggerSink::Memory(values) => {
                    if let Ok(mut values) = values.lock() {
                        values.retain(entry.clone());
                    }
                }
                LoggerSink::File(sink) => {
                    let line = rendered_json.get_or_insert_with(|| {
                        serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_string())
                    });
                    sink.write_line(line);
                }
                LoggerSink::UdpJson(sink) => {
                    let line = rendered_json.get_or_insert_with(|| {
                        serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_string())
                    });
                    sink.send_line(line);
                }
                LoggerSink::StdoutJson => {
                    let line = rendered_json.get_or_insert_with(|| {
                        serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_string())
                    });
                    let _ = writeln!(std::io::stdout(), "{}", line);
                }
            }
        }
    }
}

impl LoggerSink {
    pub fn memory() -> Self {
        Self::Memory(Logger::memory_sink())
    }

    pub fn memory_with_limits(limits: RetentionLimits) -> Self {
        Self::Memory(Logger::memory_sink_with_limits(limits))
    }

    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self::File(Arc::new(PersistentFileSink::new(path)))
    }

    pub fn udp_json(addr: impl Into<String>) -> Self {
        Self::UdpJson(Arc::new(PersistentUdpSink::new(addr)))
    }
}

#[derive(Debug, Clone)]
pub struct MetricPoint {
    pub timestamp_ms: u64,
    pub value: i64,
}

#[derive(Debug, Clone)]
pub struct Metrics {
    counters: BTreeMap<String, CounterMetric>,
    gauges: BTreeMap<String, GaugeMetric>,
    histograms: BTreeMap<String, HistogramMetric>,
    limits: MetricRetentionLimits,
    retention: MetricRetentionStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricRetentionLimits {
    pub max_series: usize,
    pub max_name_bytes: usize,
    pub max_total_name_bytes: usize,
    pub max_histogram_points_per_series: usize,
    pub max_histogram_points_total: usize,
}

impl Default for MetricRetentionLimits {
    fn default() -> Self {
        Self {
            max_series: DEFAULT_METRIC_SERIES_LIMIT,
            max_name_bytes: DEFAULT_METRIC_NAME_BYTES,
            max_total_name_bytes: DEFAULT_METRIC_TOTAL_NAME_BYTES,
            max_histogram_points_per_series: DEFAULT_METRIC_HISTORY_LIMIT,
            max_histogram_points_total: DEFAULT_METRIC_TOTAL_POINTS,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricRetentionStats {
    pub retained_series: usize,
    pub retained_name_bytes: usize,
    pub retained_histogram_points: usize,
    pub rejected_series: u64,
    pub rejected_name_bytes: u64,
    pub evicted_histogram_points: u64,
    pub rejected_histogram_points: u64,
}

impl MetricRetentionStats {
    pub fn loss_observed(&self) -> bool {
        self.rejected_series != 0
            || self.evicted_histogram_points != 0
            || self.rejected_histogram_points != 0
    }
}

#[derive(Debug, Clone)]
struct CounterMetric {
    total: u64,
    last_updated_ms: u64,
}

#[derive(Debug, Clone)]
struct GaugeMetric {
    point: MetricPoint,
}

#[derive(Debug, Clone, Default)]
struct HistogramMetric {
    points: VecDeque<MetricPoint>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::with_retention_limits(MetricRetentionLimits::default())
    }

    pub fn with_retention_limits(limits: MetricRetentionLimits) -> Self {
        Self {
            counters: BTreeMap::new(),
            gauges: BTreeMap::new(),
            histograms: BTreeMap::new(),
            limits,
            retention: MetricRetentionStats::default(),
        }
    }

    pub fn inc_counter(&mut self, name: &str, by: u64) {
        if !self.counters.contains_key(name) && !self.admit_series(name) {
            return;
        }
        let metric = self
            .counters
            .entry(name.to_string())
            .or_insert_with(|| CounterMetric {
                total: 0,
                last_updated_ms: 0,
            });
        metric.total = metric.total.saturating_add(by);
        metric.last_updated_ms = now_ms();
    }

    pub fn set_gauge(&mut self, name: &str, value: i64) {
        if !self.gauges.contains_key(name) && !self.admit_series(name) {
            return;
        }
        self.gauges.insert(
            name.to_string(),
            GaugeMetric {
                point: MetricPoint {
                    timestamp_ms: now_ms(),
                    value,
                },
            },
        );
    }

    pub fn observe_histogram(&mut self, name: &str, value: u64) {
        if !self.histograms.contains_key(name) && !self.admit_series(name) {
            return;
        }
        let points = &mut self.histograms.entry(name.to_string()).or_default().points;
        if self.limits.max_histogram_points_per_series == 0
            || (self.retention.retained_histogram_points >= self.limits.max_histogram_points_total
                && points.len() < self.limits.max_histogram_points_per_series)
        {
            self.retention.rejected_histogram_points =
                self.retention.rejected_histogram_points.saturating_add(1);
            return;
        }
        if points.len() >= self.limits.max_histogram_points_per_series {
            let removed = points.pop_front().is_some() as usize;
            self.retention.retained_histogram_points = self
                .retention
                .retained_histogram_points
                .saturating_sub(removed);
            self.retention.evicted_histogram_points = self
                .retention
                .evicted_histogram_points
                .saturating_add(removed as u64);
        }
        if self.retention.retained_histogram_points >= self.limits.max_histogram_points_total {
            self.retention.rejected_histogram_points =
                self.retention.rejected_histogram_points.saturating_add(1);
            return;
        }
        points.push_back(MetricPoint {
            timestamp_ms: now_ms(),
            value: value as i64,
        });
        self.retention.retained_histogram_points =
            self.retention.retained_histogram_points.saturating_add(1);
    }

    pub fn counter(&self, name: &str) -> u64 {
        self.counters
            .get(name)
            .map(|metric| metric.total)
            .unwrap_or(0)
    }

    pub fn gauge(&self, name: &str) -> Option<i64> {
        self.gauges.get(name).map(|metric| metric.point.value)
    }

    pub fn histogram(&self, name: &str) -> Vec<u64> {
        self.histograms
            .get(name)
            .map(|points| {
                points
                    .points
                    .iter()
                    .map(|point| point.value.max(0) as u64)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn percentile(&self, name: &str, pct: f64) -> Option<u64> {
        let mut values = self
            .histograms
            .get(name)
            .map(|points| {
                points
                    .points
                    .iter()
                    .map(|point| point.value.max(0) as u64)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if values.is_empty() {
            return None;
        }
        let index =
            ((pct.clamp(0.0, 100.0) / 100.0) * ((values.len() - 1) as f64)).round() as usize;
        let (_, selected, _) = values.select_nth_unstable(index);
        Some(*selected)
    }

    pub fn p50(&self, name: &str) -> Option<u64> {
        self.percentile(name, 50.0)
    }

    pub fn p95(&self, name: &str) -> Option<u64> {
        self.percentile(name, 95.0)
    }

    pub fn p99(&self, name: &str) -> Option<u64> {
        self.percentile(name, 99.0)
    }

    pub fn retention_limits(&self) -> MetricRetentionLimits {
        self.limits
    }

    pub fn retention(&self) -> MetricRetentionStats {
        self.retention
    }

    fn admit_series(&mut self, name: &str) -> bool {
        let name_bytes = name.len();
        if name_bytes > self.limits.max_name_bytes
            || self.retention.retained_series >= self.limits.max_series
            || self
                .retention
                .retained_name_bytes
                .saturating_add(name_bytes)
                > self.limits.max_total_name_bytes
        {
            self.retention.rejected_series = self.retention.rejected_series.saturating_add(1);
            self.retention.rejected_name_bytes = self
                .retention
                .rejected_name_bytes
                .saturating_add(name_bytes as u64);
            return false;
        }
        self.retention.retained_series = self.retention.retained_series.saturating_add(1);
        self.retention.retained_name_bytes = self
            .retention
            .retained_name_bytes
            .saturating_add(name_bytes);
        true
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub id: u64,
    pub parent_id: Option<u64>,
    pub name: Arc<str>,
    pub correlation_id: Arc<str>,
    pub baggage: Arc<BTreeMap<String, String>>,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Tracer {
    next_span: u64,
    spans: VecDeque<Span>,
    limits: TracerRetentionLimits,
    retained_payload_bytes: usize,
    retention: TracerRetentionStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TracerRetentionLimits {
    pub spans: RetentionLimits,
    pub max_baggage_items_per_span: usize,
    pub max_baggage_payload_bytes_per_span: usize,
}

impl Default for TracerRetentionLimits {
    fn default() -> Self {
        Self {
            spans: RetentionLimits {
                max_items: DEFAULT_TRACER_SPAN_LIMIT,
                max_payload_bytes: DEFAULT_TRACER_SPAN_BYTES,
            },
            max_baggage_items_per_span: DEFAULT_TRACER_BAGGAGE_LIMIT,
            max_baggage_payload_bytes_per_span: DEFAULT_TRACER_BAGGAGE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TracerRetentionStats {
    pub spans: RetentionStats,
    pub rejected_baggage_items: u64,
    pub rejected_baggage_payload_bytes: u64,
}

impl TracerRetentionStats {
    pub fn loss_observed(&self) -> bool {
        self.spans.loss_observed() || self.rejected_baggage_items != 0
    }
}

impl Default for Tracer {
    fn default() -> Self {
        Self::with_retention_limits(TracerRetentionLimits::default())
    }
}

impl Tracer {
    pub fn with_retention_limits(limits: TracerRetentionLimits) -> Self {
        Self {
            next_span: 1,
            spans: VecDeque::new(),
            limits,
            retained_payload_bytes: 0,
            retention: TracerRetentionStats::default(),
        }
    }

    pub fn start_root(
        &mut self,
        name: impl Into<String>,
        correlation_id: impl Into<String>,
    ) -> Span {
        let span = Span {
            id: self.next_span,
            parent_id: None,
            name: Arc::<str>::from(name.into()),
            correlation_id: Arc::<str>::from(correlation_id.into()),
            baggage: Arc::new(BTreeMap::new()),
            started_ms: now_ms(),
            ended_ms: None,
            duration_ms: None,
        };
        self.next_span += 1;
        self.retain_span(span.clone());
        span
    }

    pub fn start_child(&mut self, parent: &Span, name: impl Into<String>) -> Span {
        let span = Span {
            id: self.next_span,
            parent_id: Some(parent.id),
            name: Arc::<str>::from(name.into()),
            correlation_id: parent.correlation_id.clone(),
            baggage: parent.baggage.clone(),
            started_ms: now_ms(),
            ended_ms: None,
            duration_ms: None,
        };
        self.next_span += 1;
        self.retain_span(span.clone());
        span
    }

    pub fn finish_span(&mut self, id: u64) -> Option<Span> {
        let now = now_ms();
        let span = self.spans.iter_mut().find(|span| span.id == id)?;
        span.ended_ms = Some(now);
        span.duration_ms = Some(now.saturating_sub(span.started_ms));
        Some(span.clone())
    }

    pub fn inject_baggage(
        &mut self,
        id: u64,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> bool {
        let key = key.into();
        let value = value.into();
        let Some(index) = self.spans.iter().position(|span| span.id == id) else {
            return false;
        };
        let span = &self.spans[index];
        let old_payload_bytes = span.retained_payload_bytes();
        let old_baggage_bytes = span.baggage_payload_bytes();
        let old_value_bytes = span
            .baggage
            .get(&key)
            .map_or(0, |old| key.len() + old.len());
        let is_new = !span.baggage.contains_key(&key);
        let new_baggage_items = span.baggage.len().saturating_add(is_new as usize);
        let new_value_bytes = key.len().saturating_add(value.len());
        let new_baggage_bytes = old_baggage_bytes
            .saturating_sub(old_value_bytes)
            .saturating_add(new_value_bytes);
        let new_payload_bytes = old_payload_bytes
            .saturating_sub(old_value_bytes)
            .saturating_add(new_value_bytes);
        let aggregate_bytes = self
            .retained_payload_bytes
            .saturating_sub(old_payload_bytes)
            .saturating_add(new_payload_bytes);
        if new_baggage_items > self.limits.max_baggage_items_per_span
            || new_baggage_bytes > self.limits.max_baggage_payload_bytes_per_span
            || new_payload_bytes > self.limits.spans.max_payload_bytes
            || aggregate_bytes > self.limits.spans.max_payload_bytes
        {
            self.retention.rejected_baggage_items =
                self.retention.rejected_baggage_items.saturating_add(1);
            self.retention.rejected_baggage_payload_bytes = self
                .retention
                .rejected_baggage_payload_bytes
                .saturating_add(new_value_bytes as u64);
            return false;
        }
        let span = &mut self.spans[index];
        Arc::make_mut(&mut span.baggage).insert(key, value);
        self.retained_payload_bytes = aggregate_bytes;
        true
    }

    pub fn spans(&self) -> &VecDeque<Span> {
        &self.spans
    }

    pub fn retention_limits(&self) -> TracerRetentionLimits {
        self.limits
    }

    pub fn retention(&self) -> TracerRetentionStats {
        TracerRetentionStats {
            spans: RetentionStats {
                retained_items: self.spans.len(),
                retained_payload_bytes: self.retained_payload_bytes,
                ..self.retention.spans
            },
            ..self.retention
        }
    }

    fn retain_span(&mut self, span: Span) {
        let payload_bytes = span.retained_payload_bytes();
        if self.limits.spans.max_items == 0
            || payload_bytes > self.limits.spans.max_payload_bytes
            || span.baggage.len() > self.limits.max_baggage_items_per_span
            || span.baggage_payload_bytes() > self.limits.max_baggage_payload_bytes_per_span
        {
            self.retention.spans.rejected_items =
                self.retention.spans.rejected_items.saturating_add(1);
            self.retention.spans.rejected_payload_bytes = self
                .retention
                .spans
                .rejected_payload_bytes
                .saturating_add(payload_bytes as u64);
            return;
        }
        while self.spans.len() >= self.limits.spans.max_items
            || self.retained_payload_bytes.saturating_add(payload_bytes)
                > self.limits.spans.max_payload_bytes
        {
            let Some(evicted) = self.spans.pop_front() else {
                break;
            };
            let evicted_bytes = evicted.retained_payload_bytes();
            self.retained_payload_bytes = self.retained_payload_bytes.saturating_sub(evicted_bytes);
            self.retention.spans.evicted_items =
                self.retention.spans.evicted_items.saturating_add(1);
            self.retention.spans.evicted_payload_bytes = self
                .retention
                .spans
                .evicted_payload_bytes
                .saturating_add(evicted_bytes as u64);
        }
        self.retained_payload_bytes = self.retained_payload_bytes.saturating_add(payload_bytes);
        self.spans.push_back(span);
    }
}

impl Span {
    fn baggage_payload_bytes(&self) -> usize {
        self.baggage.iter().fold(0usize, |total, (key, value)| {
            total.saturating_add(key.len()).saturating_add(value.len())
        })
    }

    fn retained_payload_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.name.len())
            .saturating_add(self.correlation_id.len())
            .saturating_add(self.baggage_payload_bytes())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceContext {
    pub correlation_id: Option<Arc<str>>,
    pub baggage: Arc<BTreeMap<String, String>>,
}

impl TraceContext {
    pub fn from_span(span: &Span) -> Self {
        Self {
            correlation_id: Some(span.correlation_id.clone()),
            baggage: span.baggage.clone(),
        }
    }

    pub fn propagate_to_span(&self, span: &mut Span) {
        if let Some(correlation_id) = &self.correlation_id {
            span.correlation_id = correlation_id.clone();
        }
        if !self.baggage.is_empty() {
            let baggage = Arc::make_mut(&mut span.baggage);
            baggage.extend(
                self.baggage
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeStats {
    pub task_queue_depth: usize,
    pub scheduler_lag_ms: u64,
    pub allocation_pressure_bytes: usize,
    pub open_file_count: usize,
    pub open_socket_count: usize,
}

impl RuntimeStats {
    pub fn healthy(&self) -> bool {
        self.scheduler_lag_ms < 1000 && self.allocation_pressure_bytes < 256 * 1024 * 1024
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

use serde::Serialize;

#[cfg(test)]
mod tests {
    use super::{
        LogField, LogLevel, Logger, LoggerSink, MetricRetentionLimits, Metrics, RetentionLimits,
        RuntimeStats, TraceContext, Tracer, TracerRetentionLimits, DEFAULT_MEMORY_LOG_LIMIT,
        DEFAULT_METRIC_HISTORY_LIMIT, DEFAULT_TRACER_SPAN_LIMIT,
    };

    #[test]
    fn logger_redacts_extended_secret_fields() {
        let sink = LoggerSink::memory();
        let mut logger = Logger::with_sinks(vec![sink]);
        logger.log(
            LogLevel::Info,
            "auth",
            Some("req-1".to_string()),
            vec![
                LogField {
                    key: "authorization".to_string(),
                    value: "Bearer abc".to_string(),
                    redacted: false,
                },
                LogField {
                    key: "jwt".to_string(),
                    value: "token".to_string(),
                    redacted: false,
                },
            ],
        );
        let entries = logger.memory_entries();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].fields.iter().all(|field| field.redacted));
        assert!(entries[0].timestamp_ms > 0);
    }

    #[test]
    fn metrics_have_percentiles_and_timestamps() {
        let mut metrics = Metrics::new();
        for value in [10_u64, 30, 20, 40, 50] {
            metrics.observe_histogram("latency", value);
        }
        assert_eq!(metrics.p50("latency"), Some(30));
        assert_eq!(metrics.p95("latency"), Some(50));
        assert_eq!(metrics.p99("latency"), Some(50));
    }

    #[test]
    fn tracer_tracks_span_duration_and_baggage_propagation() {
        let mut tracer = Tracer::default();
        let root = tracer.start_root("http.request", "corr-1");
        tracer.inject_baggage(root.id, "tenant", "acme");
        let root_with_baggage = tracer
            .spans()
            .iter()
            .find(|span| span.id == root.id)
            .cloned()
            .expect("root span should exist");
        let mut child = tracer.start_child(&root_with_baggage, "db.query");
        let context = TraceContext::from_span(&root_with_baggage);
        context.propagate_to_span(&mut child);
        let _ = tracer.finish_span(root.id).expect("root finished");
        let _ = tracer.finish_span(child.id).expect("child finished");
        let finished_root = tracer
            .spans()
            .iter()
            .find(|span| span.id == root.id)
            .expect("root exists");
        assert!(finished_root.duration_ms.is_some());
        assert_eq!(child.baggage.get("tenant"), Some(&"acme".to_string()));
    }

    #[test]
    fn runtime_stats_has_health_signal() {
        let stats = RuntimeStats {
            task_queue_depth: 10,
            scheduler_lag_ms: 50,
            allocation_pressure_bytes: 1024,
            open_file_count: 2,
            open_socket_count: 3,
        };
        assert!(stats.healthy());
    }

    #[test]
    fn logger_memory_sink_retains_recent_bounded_entries() {
        let sink = LoggerSink::memory();
        let mut logger = Logger::with_sinks(vec![sink]);
        for idx in 0..(DEFAULT_MEMORY_LOG_LIMIT + 16) {
            logger.log(LogLevel::Info, format!("entry-{idx}"), None, Vec::new());
        }
        let entries = logger.memory_entries();
        assert_eq!(entries.len(), DEFAULT_MEMORY_LOG_LIMIT);
        assert_eq!(
            entries.first().map(|entry| entry.message.as_str()),
            Some("entry-16")
        );
        assert_eq!(
            entries.last().map(|entry| entry.message.as_str()),
            Some("entry-527")
        );
    }

    #[test]
    fn metrics_retains_recent_history_and_keeps_percentiles() {
        let mut metrics = Metrics::new();
        for value in 0..(DEFAULT_METRIC_HISTORY_LIMIT as u64 + 32) {
            metrics.observe_histogram("latency", value);
        }
        let history = metrics.histogram("latency");
        assert_eq!(history.len(), DEFAULT_METRIC_HISTORY_LIMIT);
        assert_eq!(history.first().copied(), Some(32));
        assert_eq!(history.last().copied(), Some(543));
        assert_eq!(metrics.p50("latency"), Some(288));
    }

    #[test]
    fn tracer_retains_recent_spans() {
        let mut tracer = Tracer::default();
        for idx in 0..(DEFAULT_TRACER_SPAN_LIMIT + 8) {
            let _ = tracer.start_root(format!("span-{idx}"), format!("corr-{idx}"));
        }
        let spans = tracer.spans();
        assert_eq!(spans.len(), DEFAULT_TRACER_SPAN_LIMIT);
        assert_eq!(spans.front().map(|span| span.name.as_ref()), Some("span-8"));
        assert_eq!(
            spans.back().map(|span| span.name.as_ref()),
            Some("span-1031")
        );
    }

    #[test]
    fn counters_and_gauges_keep_latest_without_history_growth() {
        let mut metrics = Metrics::new();
        metrics.inc_counter("requests", 1);
        metrics.inc_counter("requests", 2);
        metrics.set_gauge("queue_depth", 4);
        metrics.set_gauge("queue_depth", 7);
        assert_eq!(metrics.counter("requests"), 3);
        assert_eq!(metrics.gauge("queue_depth"), Some(7));
    }

    #[test]
    fn logger_payload_budget_rejects_oversized_entries_and_accounts_for_loss() {
        let sink = LoggerSink::memory_with_limits(RetentionLimits {
            max_items: 4,
            max_payload_bytes: 512,
        });
        let retained = match &sink {
            LoggerSink::Memory(retained) => retained.clone(),
            _ => unreachable!("memory sink expected"),
        };
        let mut logger = Logger::with_sinks(vec![sink]);
        for idx in 0..10_000 {
            logger.log(
                LogLevel::Info,
                format!("entry-{idx}-{}", "x".repeat(96)),
                None,
                Vec::new(),
            );
        }
        logger.log(LogLevel::Info, "x".repeat(2048), None, Vec::new());

        let retention = retained.lock().expect("memory sink lock").retention();
        assert!(retention.retained_items <= 4);
        assert!(retention.retained_payload_bytes <= 512);
        assert!(retention.evicted_items > 0);
        assert_eq!(retention.rejected_items, 1);
        assert!(retention.loss_observed());
    }

    #[test]
    fn metric_cardinality_and_name_payload_are_bounded_and_accounted() {
        let mut metrics = Metrics::with_retention_limits(MetricRetentionLimits {
            max_series: 3,
            max_name_bytes: 16,
            max_total_name_bytes: 24,
            max_histogram_points_per_series: 4,
            max_histogram_points_total: 8,
        });
        for idx in 0..10_000 {
            metrics.inc_counter(&format!("m{idx}"), 1);
        }
        metrics.set_gauge(&"x".repeat(128), 1);

        let retention = metrics.retention();
        assert_eq!(retention.retained_series, 3);
        assert!(retention.retained_name_bytes <= 24);
        assert_eq!(retention.rejected_series, 9_998);
        assert!(retention.rejected_name_bytes >= 128);
        assert!(retention.loss_observed());
    }

    #[test]
    fn histogram_point_budgets_preserve_a_bounded_recent_tail() {
        let mut metrics = Metrics::with_retention_limits(MetricRetentionLimits {
            max_series: 8,
            max_name_bytes: 32,
            max_total_name_bytes: 128,
            max_histogram_points_per_series: 3,
            max_histogram_points_total: 3,
        });
        for value in 0..10_000 {
            metrics.observe_histogram("latency", value);
        }
        metrics.observe_histogram("other", 1);

        assert_eq!(metrics.histogram("latency"), vec![9_997, 9_998, 9_999]);
        let retention = metrics.retention();
        assert_eq!(retention.retained_histogram_points, 3);
        assert_eq!(retention.evicted_histogram_points, 9_997);
        assert_eq!(retention.rejected_histogram_points, 1);
    }

    #[test]
    fn tracer_span_and_baggage_payloads_are_bounded_and_accounted() {
        let limits = TracerRetentionLimits {
            spans: RetentionLimits {
                max_items: 4,
                max_payload_bytes: 1024,
            },
            max_baggage_items_per_span: 2,
            max_baggage_payload_bytes_per_span: 16,
        };
        let mut tracer = Tracer::with_retention_limits(limits);
        for idx in 0..10_000 {
            let _ = tracer.start_root(format!("span-{idx}"), "corr");
        }
        let retained_id = tracer.spans().back().expect("retained span").id;
        assert!(tracer.inject_baggage(retained_id, "a", "one"));
        assert!(tracer.inject_baggage(retained_id, "b", "two"));
        assert!(!tracer.inject_baggage(retained_id, "c", "three"));
        let _ = tracer.start_root("x".repeat(2048), "corr");

        let retention = tracer.retention();
        assert!(retention.spans.retained_items <= 4);
        assert!(retention.spans.retained_payload_bytes <= 1024);
        assert!(retention.spans.evicted_items > 0);
        assert_eq!(retention.spans.rejected_items, 1);
        assert_eq!(retention.rejected_baggage_items, 1);
        assert!(retention.loss_observed());
    }
}
