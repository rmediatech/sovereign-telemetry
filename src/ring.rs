//! # Bounded O(1) In-Memory Telemetry Ring Buffer

use crate::event::TelemetryEvent;
use parking_lot::RwLock;
use std::collections::VecDeque;

pub struct TelemetryRing {
    capacity: usize,
    buf: RwLock<VecDeque<TelemetryEvent>>,
}

impl TelemetryRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            buf: RwLock::new(VecDeque::with_capacity(cap)),
        }
    }

    pub fn push(&self, event: TelemetryEvent) {
        let mut guard = self.buf.write();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(event);
    }

    pub fn len(&self) -> usize {
        self.buf.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.read().is_empty()
    }

    pub fn recent(&self, limit: usize) -> Vec<TelemetryEvent> {
        let guard = self.buf.read();
        guard.iter().rev().take(limit).cloned().collect()
    }

    pub fn story(&self, trace_id: &str) -> Vec<TelemetryEvent> {
        let guard = self.buf.read();
        let mut events: Vec<_> = guard
            .iter()
            .filter(|e| e.trace_id == trace_id)
            .cloned()
            .collect();
        events.sort_by_key(|e| e.ts_ms);
        events
    }
}
