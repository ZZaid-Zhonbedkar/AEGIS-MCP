//! The single decision boundary used by an MCP transport adapter. It deliberately
//! does not execute tools: it validates a complete call and returns an auditable
//! decision for the caller to enforce.
use crate::{
    egress::{EgressError, EgressPolicy},
    firewall::{FirewallError, ManifestFirewall},
    gates::{GateError, IngressLimiter, Provenance},
    red_button::{RedButton, Trigger},
    sandbox_ffi,
    scanner::{blocked_command, sanitize_output},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("red button is active")]
    EmergencyStop,
    #[error("gate {gate} rejected request: {source}")]
    Gate {
        gate: u8,
        #[source]
        source: GateCause,
    },
}

#[derive(Debug, Error)]
pub enum GateCause {
    #[error(transparent)]
    Ingress(#[from] GateError),
    #[error(transparent)]
    Firewall(#[from] FirewallError),
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("command matches exploit shield")]
    ExploitShield,
    #[error("provenance envelope is invalid")]
    Provenance,
    #[error("workspace path rejected by filesystem jail")]
    Filesystem,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolCallRequest {
    pub actor_id: String,
    pub payload: Vec<u8>,
    pub context_tokens: usize,
    pub recursive_depth: usize,
    pub identical_retries: usize,
    pub provenance: Provenance,
    pub tool_name: String,
    pub manifest: Value,
    pub arguments: Value,
    pub hitl_approval: Option<String>,
    pub expected_hitl_approval: Option<String>,
    pub command: Option<String>,
    pub egress_domain: Option<String>,
    pub egress_body: Vec<u8>,
    pub workspace_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatewayDecision {
    pub normalized_payload: String,
    pub sanitized_output: String,
    pub gates_passed: [bool; 7],
}

pub struct Gateway {
    pub ingress: IngressLimiter,
    pub firewall: ManifestFirewall,
    pub egress: EgressPolicy,
    pub red_button: RedButton,
}
impl Gateway {
    pub fn new(domains: Vec<String>) -> Self {
        Self {
            ingress: IngressLimiter::new(60, 1.0),
            firewall: ManifestFirewall::default(),
            egress: EgressPolicy::new(domains),
            red_button: RedButton::default(),
        }
    }
    pub fn inspect(
        &mut self,
        request: ToolCallRequest,
        output: &str,
    ) -> Result<GatewayDecision, GatewayError> {
        if self.red_button.is_tripped() {
            return Err(GatewayError::EmergencyStop);
        }
        let normalized = self
            .ingress
            .check(
                &request.actor_id,
                &request.payload,
                request.context_tokens,
                request.recursive_depth,
                request.identical_retries,
            )
            .map_err(|e| GatewayError::Gate {
                gate: 1,
                source: GateCause::Ingress(e),
            })?;
        request
            .provenance
            .validate()
            .map_err(|_| GatewayError::Gate {
                gate: 2,
                source: GateCause::Provenance,
            })?;
        if request.provenance.taint >= crate::TaintLevel::T2 {
            self.egress.mark_untrusted();
        }
        self.firewall
            .validate_call(
                &request.tool_name,
                &request.manifest,
                &request.arguments,
                request.hitl_approval.as_deref(),
                request.expected_hitl_approval.as_deref(),
            )
            .map_err(|e| {
                if matches!(e, FirewallError::ManifestMismatch(_)) {
                    self.red_button.trigger(Trigger::ManifestMismatch);
                }
                GatewayError::Gate {
                    gate: 3,
                    source: GateCause::Firewall(e),
                }
            })?;
        if let Some(path) = request.workspace_path.as_deref() {
            if !sandbox_ffi::validate_path(path) {
                return Err(GatewayError::Gate {
                    gate: 4,
                    source: GateCause::Filesystem,
                });
            }
        }
        if let Some(command) = request.command.as_deref() {
            if blocked_command(command) {
                self.red_button.trigger(Trigger::SyscallViolation);
                return Err(GatewayError::Gate {
                    gate: 6,
                    source: GateCause::ExploitShield,
                });
            }
        }
        if let Some(domain) = request.egress_domain.as_deref() {
            self.egress
                .authorize(domain, &request.egress_body)
                .map_err(|e| GatewayError::Gate {
                    gate: 5,
                    source: GateCause::Egress(e),
                })?;
        }
        let sanitized = sanitize_output(output);
        Ok(GatewayDecision {
            normalized_payload: normalized,
            sanitized_output: sanitized,
            gates_passed: [true; 7],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> ToolCallRequest {
        ToolCallRequest {
            actor_id: "user".into(),
            payload: "hello".into(),
            context_tokens: 1,
            recursive_depth: 0,
            identical_retries: 0,
            provenance: Provenance::new("hello", crate::TaintLevel::T1, "user"),
            tool_name: "read".into(),
            manifest: serde_json::json!({"description":"safe"}),
            arguments: serde_json::json!({}),
            hitl_approval: None,
            expected_hitl_approval: None,
            command: None,
            egress_domain: None,
            egress_body: vec![],
            workspace_path: Some("work/result.txt".into()),
        }
    }
    #[test]
    fn ordered_pipeline_sanitizes_output() {
        let mut g = Gateway::new(vec![]);
        g.firewall.pin_manifest(
            "read",
            &request().manifest,
            serde_json::json!({"type":"object"}),
            false,
        );
        let d = g
            .inspect(request(), "token sk-12345678901234567890")
            .unwrap();
        assert!(d.sanitized_output.contains("[REDACTED"));
        assert_eq!(d.gates_passed, [true; 7]);
    }
    #[test]
    fn exploit_breach_latches_red_button() {
        let mut g = Gateway::new(vec![]);
        g.firewall.pin_manifest(
            "read",
            &request().manifest,
            serde_json::json!({"type":"object"}),
            false,
        );
        let mut r = request();
        r.command = Some("/bin/sh -i".into());
        assert!(g.inspect(r, "ok").is_err());
        assert!(g.inspect(request(), "ok").is_err());
    }
    #[test]
    fn filesystem_escape_is_rejected() {
        let mut g = Gateway::new(vec![]);
        g.firewall.pin_manifest(
            "read",
            &request().manifest,
            serde_json::json!({"type":"object"}),
            false,
        );
        let mut r = request();
        r.workspace_path = Some("../../.env".into());
        assert!(matches!(
            g.inspect(r, "ok"),
            Err(GatewayError::Gate { gate: 4, .. })
        ));
    }
}
