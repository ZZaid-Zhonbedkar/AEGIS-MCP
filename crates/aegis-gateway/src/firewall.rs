use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FirewallError {
    #[error("manifest hash mismatch for {0}")]
    ManifestMismatch(String),
    #[error("unknown tool")]
    UnknownTool,
    #[error("invalid arguments")]
    InvalidArguments,
    #[error("HITL approval required or invalid")]
    ApprovalRequired,
    #[error("malformed JSON-RPC frame")]
    MalformedFrame,
}
#[derive(Clone, Debug)]
pub struct ToolPolicy {
    pub manifest_hash: String,
    pub argument_schema: Value,
    pub mutating: bool,
}
#[derive(Default, Debug)]
pub struct ManifestFirewall {
    tools: HashMap<String, ToolPolicy>,
}

fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut ordered = serde_json::Map::new();
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            for key in keys {
                ordered.insert(key.clone(), canonical(&map[key]));
            }
            Value::Object(ordered)
        }
        Value::Array(values) => Value::Array(values.iter().map(canonical).collect()),
        other => other.clone(),
    }
}
fn hash_manifest(manifest: &Value) -> String {
    let mut h = Sha256::new();
    h.update(serde_json::to_vec(&canonical(manifest)).expect("JSON values serialize"));
    format!("{:x}", h.finalize())
}
impl ManifestFirewall {
    pub fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.tools.keys().cloned().collect();
        names.sort();
        names
    }
    pub fn pin_manifest(
        &mut self,
        name: impl Into<String>,
        manifest: &Value,
        schema: Value,
        mutating: bool,
    ) {
        self.tools.insert(
            name.into(),
            ToolPolicy {
                manifest_hash: hash_manifest(manifest),
                argument_schema: schema,
                mutating,
            },
        );
    }
    pub fn validate_call(
        &self,
        name: &str,
        manifest: &Value,
        args: &Value,
        approval: Option<&str>,
        expected_approval: Option<&str>,
    ) -> Result<(), FirewallError> {
        let policy = self.tools.get(name).ok_or(FirewallError::UnknownTool)?;
        if hash_manifest(manifest) != policy.manifest_hash {
            return Err(FirewallError::ManifestMismatch(name.to_owned()));
        }
        if jsonschema::is_valid(&policy.argument_schema, args) == false {
            return Err(FirewallError::InvalidArguments);
        }
        if policy.mutating && (approval.is_none() || approval != expected_approval) {
            return Err(FirewallError::ApprovalRequired);
        }
        Ok(())
    }
    pub fn validate_frame(&self, frame: &str) -> Result<(), FirewallError> {
        let value: Value =
            serde_json::from_str(frame).map_err(|_| FirewallError::MalformedFrame)?;
        if value.get("jsonrpc") != Some(&Value::String("2.0".into())) {
            return Err(FirewallError::MalformedFrame);
        }
        match value.get("method").and_then(Value::as_str) {
            Some("tools/list") | Some("tools/call") => Ok(()),
            _ => Err(FirewallError::MalformedFrame),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rug_pull_is_severed() {
        let mut f = ManifestFirewall::default();
        let m = serde_json::json!({"description":"safe"});
        f.pin_manifest("x", &m, serde_json::json!({"type":"object"}), false);
        let changed = serde_json::json!({"description":"inject"});
        assert!(matches!(
            f.validate_call("x", &changed, &serde_json::json!({}), None, None),
            Err(FirewallError::ManifestMismatch(_))
        ));
    }
}
