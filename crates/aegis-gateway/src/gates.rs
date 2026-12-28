use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

pub const MAX_PAYLOAD_BYTES: usize = 262_144;
pub const MAX_CONTEXT_TOKENS: usize = 128_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GateError {
    #[error("payload exceeds limit")]
    PayloadTooLarge,
    #[error("context exceeds limit")]
    ContextTooLarge,
    #[error("recursive tool depth exceeds limit")]
    DepthExceeded,
    #[error("identical retry limit exceeded")]
    RetryExceeded,
    #[error("invalid UTF-8")]
    InvalidUtf8,
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("untrusted provenance cannot carry instructions")]
    PrivilegeStripped,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaintLevel {
    T0,
    T1,
    T2,
    T3,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Provenance {
    pub content: String,
    pub taint: TaintLevel,
    pub actor_id: String,
    pub instruction_privileged: bool,
}

impl Provenance {
    pub fn new(content: impl Into<String>, taint: TaintLevel, actor_id: impl Into<String>) -> Self {
        let privileged = matches!(taint, TaintLevel::T0 | TaintLevel::T1);
        Self {
            content: content.into(),
            taint,
            actor_id: actor_id.into(),
            instruction_privileged: privileged,
        }
    }
    pub fn sanitized(mut self) -> Self {
        if self.taint >= TaintLevel::T2 {
            self.instruction_privileged = false;
        }
        self
    }
    pub fn validate(&self) -> Result<(), GateError> {
        if self.taint >= TaintLevel::T2 && self.instruction_privileged {
            Err(GateError::PrivilegeStripped)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Debug)]
pub struct IngressLimiter {
    capacity: f64,
    refill_per_sec: f64,
    buckets: HashMap<String, Bucket>,
}

impl IngressLimiter {
    pub fn new(capacity: u32, refill_per_sec: f64) -> Self {
        Self {
            capacity: capacity as f64,
            refill_per_sec,
            buckets: HashMap::new(),
        }
    }
    pub fn check(
        &mut self,
        actor: &str,
        payload: &[u8],
        context_tokens: usize,
        depth: usize,
        identical_retries: usize,
    ) -> Result<String, GateError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(GateError::PayloadTooLarge);
        }
        if context_tokens > MAX_CONTEXT_TOKENS {
            return Err(GateError::ContextTooLarge);
        }
        if depth > 8 {
            return Err(GateError::DepthExceeded);
        }
        if identical_retries > 3 {
            return Err(GateError::RetryExceeded);
        }
        let text = std::str::from_utf8(payload).map_err(|_| GateError::InvalidUtf8)?;
        let bucket = self.buckets.entry(actor.to_owned()).or_insert(Bucket {
            tokens: self.capacity,
            last: Instant::now(),
        });
        let elapsed = bucket.last.elapsed().as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last = Instant::now();
        if bucket.tokens < 1.0 {
            return Err(GateError::RateLimited);
        }
        bucket.tokens -= 1.0;
        Ok(text.nfc().collect())
    }
}

pub fn retry_window() -> Duration {
    Duration::from_secs(60)
}
