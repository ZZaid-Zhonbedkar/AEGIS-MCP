use crate::scanner::high_entropy;
use thiserror::Error;
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EgressError {
    #[error("domain is not allowlisted")]
    DomainDenied,
    #[error("session egress quota exceeded")]
    QuotaExceeded,
    #[error("high entropy payload denied")]
    SecretSuspected,
    #[error("egress blocked after untrusted ingest")]
    UntrustedContext,
}
#[derive(Debug)]
pub struct EgressPolicy {
    pub domains: Vec<String>,
    pub max_bytes: usize,
    used: usize,
    untrusted_ingested: bool,
}
impl EgressPolicy {
    pub fn new(domains: Vec<String>) -> Self {
        Self {
            domains,
            max_bytes: 5 * 1024 * 1024,
            used: 0,
            untrusted_ingested: false,
        }
    }
    pub fn mark_untrusted(&mut self) {
        self.untrusted_ingested = true;
    }
    pub fn authorize(&mut self, domain: &str, body: &[u8]) -> Result<(), EgressError> {
        if !self.domains.iter().any(|d| d == domain) {
            return Err(EgressError::DomainDenied);
        }
        if self.untrusted_ingested {
            return Err(EgressError::UntrustedContext);
        }
        if high_entropy(body) {
            return Err(EgressError::SecretSuspected);
        }
        if self.used.saturating_add(body.len()) > self.max_bytes {
            return Err(EgressError::QuotaExceeded);
        }
        self.used += body.len();
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocks_entropy() {
        let mut p = EgressPolicy::new(vec!["api.example".into()]);
        let secret = vec![0u8; 0];
        let data = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            (0..128u8).collect::<Vec<_>>(),
        );
        assert!(p.authorize("api.example", data.as_bytes()).is_err());
        let _ = secret;
    }
}
