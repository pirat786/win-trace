use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::model::{CompactEvent, SpikeSnapshot};

/// Converts a stored `SpikeSnapshot` into Chrome Trace / Perfetto JSON (`ui.perfetto.dev`).
pub fn build_perfetto_json(spike: &SpikeSnapshot) -> Result<String> {
    let events: Vec<CompactEvent> = serde_json::from_str(&spike.events_json)
        .context("failed to parse spike events_json")?;

    let mut trace_events: Vec<Value> = Vec::with_capacity(events.len() + 1);
    for ev in &events {
        trace_events.push(json!({
            "ph": "X",
            "ts": ev.ts_us,
            "dur": ev.dur_us.max(1),
            "pid": ev.pid,
            "tid": 1,
            "cat": ev.cat,
            "name": ev.name,
            "args": {
                "bytes": ev.bytes
            }
        }));
    }

    let root = json!({
        "displayTimeUnit": "ms",
        "metadata": {
            "spike_id": spike.id,
            "kind": spike.kind,
            "process_name": spike.process_name,
            "severity_ms": spike.severity_ms,
            "summary": spike.summary,
        },
        "traceEvents": trace_events
    });

    serde_json::to_string_pretty(&root).context("failed to serialize Perfetto JSON")
}
