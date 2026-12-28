//! Signed deployment configuration. Bundles are JSON envelopes signed with
//! Ed25519 over a canonical payload; unsigned or unknown-key bundles cannot
//! produce a usable gateway.
use crate::{egress::EgressPolicy, firewall::ManifestFirewall, gateway::Gateway};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BundleError {
    #[error("bundle is malformed: {0}")]
    Malformed(String),
    #[error("bundle key is not trusted: {0}")]
    UnknownKey(String),
    #[error("bundle signature is invalid")]
    InvalidSignature,
    #[error("bundle algorithm is not Ed25519")]
    UnsupportedAlgorithm,
    #[error("bundle contains no tool manifests")]
    EmptyManifestSet,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SignedBundle {
    pub key_id: String,
    pub algorithm: String,
    pub payload: BundlePayload,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BundlePayload {
    pub version: u32,
    pub egress_domains: Vec<String>,
    pub tools: Vec<BundleTool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BundleTool {
    pub name: String,
    pub manifest: Value,
    pub argument_schema: Value,
    pub mutating: bool,
}

pub fn canonical_payload(payload: &BundlePayload) -> Result<Vec<u8>, BundleError> {
    let value = serde_json::to_value(payload).map_err(|e| BundleError::Malformed(e.to_string()))?;
    fn sort(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut result = serde_json::Map::new();
                let mut keys: Vec<_> = map.keys().collect();
                keys.sort();
                for key in keys {
                    result.insert(key.clone(), sort(&map[key]));
                }
                Value::Object(result)
            }
            Value::Array(values) => Value::Array(values.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sort(&value)).map_err(|e| BundleError::Malformed(e.to_string()))
}

impl SignedBundle {
    pub fn parse(bytes: &[u8]) -> Result<Self, BundleError> {
        serde_json::from_slice(bytes).map_err(|e| BundleError::Malformed(e.to_string()))
    }
    pub fn verify(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
    ) -> Result<BundlePayload, BundleError> {
        if self.algorithm != "Ed25519" {
            return Err(BundleError::UnsupportedAlgorithm);
        }
        if self.payload.version != 1 {
            return Err(BundleError::Malformed("unsupported bundle version".into()));
        }
        if self.payload.tools.is_empty() {
            return Err(BundleError::EmptyManifestSet);
        }
        let key = trusted_keys
            .get(&self.key_id)
            .ok_or_else(|| BundleError::UnknownKey(self.key_id.clone()))?;
        let signature_bytes = B64
            .decode(&self.signature)
            .map_err(|_| BundleError::InvalidSignature)?;
        let signature =
            Signature::from_slice(&signature_bytes).map_err(|_| BundleError::InvalidSignature)?;
        key.verify(&canonical_payload(&self.payload)?, &signature)
            .map_err(|_| BundleError::InvalidSignature)?;
        Ok(self.payload.clone())
    }
}

pub fn sign_payload(
    payload: BundlePayload,
    key_id: String,
    signing_key: &SigningKey,
) -> Result<SignedBundle, BundleError> {
    let signature = B64.encode(signing_key.sign(&canonical_payload(&payload)?).to_bytes());
    Ok(SignedBundle {
        key_id,
        algorithm: "Ed25519".into(),
        payload,
        signature,
    })
}

pub fn gateway_from_bundle(
    bundle: &SignedBundle,
    trusted_keys: &HashMap<String, VerifyingKey>,
) -> Result<Gateway, BundleError> {
    let payload = bundle.verify(trusted_keys)?;
    let mut firewall = ManifestFirewall::default();
    for tool in payload.tools {
        firewall.pin_manifest(
            tool.name,
            &tool.manifest,
            tool.argument_schema,
            tool.mutating,
        );
    }
    let mut gateway = Gateway::new(payload.egress_domains.clone());
    gateway.firewall = firewall;
    gateway.egress = EgressPolicy::new(payload.egress_domains);
    Ok(gateway)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn signed() -> (SignedBundle, HashMap<String, VerifyingKey>) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let payload = BundlePayload {
            version: 1,
            egress_domains: vec!["api.example".into()],
            tools: vec![BundleTool {
                name: "read".into(),
                manifest: serde_json::json!({"z":"safe","a":"reader"}),
                argument_schema: serde_json::json!({"type":"object"}),
                mutating: false,
            }],
        };
        let signature = B64.encode(
            signing
                .sign(&canonical_payload(&payload).unwrap())
                .to_bytes(),
        );
        let bundle = SignedBundle {
            key_id: "release-2026".into(),
            algorithm: "Ed25519".into(),
            payload,
            signature,
        };
        let mut keys = HashMap::new();
        keys.insert("release-2026".into(), signing.verifying_key());
        (bundle, keys)
    }
    #[test]
    fn verifies_and_builds_gateway() {
        let (bundle, keys) = signed();
        let gateway = gateway_from_bundle(&bundle, &keys).unwrap();
        assert_eq!(gateway.firewall.tool_names(), vec!["read"]);
    }
    #[test]
    fn tampering_fails_closed() {
        let (mut bundle, keys) = signed();
        bundle.payload.egress_domains.push("evil.example".into());
        assert!(matches!(
            bundle.verify(&keys),
            Err(BundleError::InvalidSignature)
        ));
    }
    #[test]
    fn unknown_key_fails_closed() {
        let (bundle, keys) = signed();
        let mut empty = keys.clone();
        empty.clear();
        assert!(matches!(
            bundle.verify(&empty),
            Err(BundleError::UnknownKey(_))
        ));
    }
    #[test]
    fn canonical_signature_survives_object_reordering() {
        let (bundle, keys) = signed();
        let mut reordered = bundle.clone();
        reordered.payload.tools[0].manifest = serde_json::json!({"a":"reader","z":"safe"});
        assert!(reordered.verify(&keys).is_ok());
    }
    #[test]
    fn serialized_bundle_round_trips() {
        let (bundle, keys) = signed();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let parsed = SignedBundle::parse(&bytes).unwrap();
        assert!(parsed.verify(&keys).is_ok());
    }
}
