//! Tamper-evident operational telemetry. Events contain identifiers and
//! decisions only; request bodies, manifests, arguments, and secrets are never
//! written to the audit stream.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
    last_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub sequence: u64,
    pub timestamp: u64,
    pub event_type: String,
    pub actor_id: Option<String>,
    pub outcome: String,
    pub reason: Option<String>,
    pub previous_hash: String,
    pub event_hash: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub accepted: u64,
    pub rejected: u64,
    pub malformed: u64,
    pub emergency_stops: u64,
}

#[derive(Debug, Default)]
pub struct GatewayMetrics {
    accepted: std::sync::atomic::AtomicU64,
    rejected: std::sync::atomic::AtomicU64,
    malformed: std::sync::atomic::AtomicU64,
    emergency_stops: std::sync::atomic::AtomicU64,
}

impl GatewayMetrics {
    pub fn record(&self, outcome: &str, emergency: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        match outcome {
            "accepted" => {
                self.accepted.fetch_add(1, Relaxed);
            }
            "malformed" => {
                self.malformed.fetch_add(1, Relaxed);
                self.rejected.fetch_add(1, Relaxed);
            }
            _ => {
                self.rejected.fetch_add(1, Relaxed);
            }
        }
        if emergency {
            self.emergency_stops.fetch_add(1, Relaxed);
        }
    }
    pub fn snapshot(&self) -> MetricsSnapshot {
        use std::sync::atomic::Ordering::Relaxed;
        MetricsSnapshot {
            accepted: self.accepted.load(Relaxed),
            rejected: self.rejected.load(Relaxed),
            malformed: self.malformed.load(Relaxed),
            emergency_stops: self.emergency_stops.load(Relaxed),
        }
    }
}

impl AuditLog {
    pub fn append(
        &mut self,
        event_type: &str,
        actor_id: Option<String>,
        outcome: &str,
        reason: Option<String>,
    ) -> &AuditEvent {
        let mut event = AuditEvent {
            sequence: self.events.len() as u64,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            event_type: event_type.to_owned(),
            actor_id,
            outcome: outcome.to_owned(),
            reason,
            previous_hash: self.last_hash.clone(),
            event_hash: String::new(),
        };
        event.event_hash = hash_event(&event);
        self.last_hash = event.event_hash.clone();
        self.events.push(event);
        self.events.last().expect("event was pushed")
    }
    pub fn verify_chain(&self) -> bool {
        let mut previous = String::new();
        for (index, event) in self.events.iter().enumerate() {
            if event.sequence != index as u64
                || event.previous_hash != previous
                || hash_event(event) != event.event_hash
            {
                return false;
            }
            previous = event.event_hash.clone();
        }
        previous == self.last_hash
    }
    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }
    pub fn jsonl(&self) -> String {
        self.events
            .iter()
            .filter_map(|event| serde_json::to_string(event).ok())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn hash_event(event: &AuditEvent) -> String {
    let mut unsigned = event.clone();
    unsigned.event_hash.clear();
    let bytes = serde_json::to_vec(&unsigned).expect("audit event serializes");
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chain_detects_mutation() {
        let mut log = AuditLog::default();
        log.append("request", Some("user".into()), "accepted", None);
        log.append("request", None, "rejected", Some("gate 3".into()));
        assert!(log.verify_chain());
        let mut copy = log.clone();
        copy.events[0].outcome = "rejected".into();
        assert!(!copy.verify_chain());
    }
    #[test]
    fn metrics_are_thread_safe() {
        let metrics = GatewayMetrics::default();
        metrics.record("accepted", false);
        metrics.record("malformed", false);
        metrics.record("rejected", true);
        assert_eq!(
            metrics.snapshot(),
            MetricsSnapshot {
                accepted: 1,
                rejected: 2,
                malformed: 1,
                emergency_stops: 1
            }
        );
    }
}
