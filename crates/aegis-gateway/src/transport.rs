//! Async transport boundary. The wire protocol is newline-delimited JSON-RPC
//! so framing remains explicit and bounded before any request reaches a gate.
use crate::{
    audit::{AuditLog, GatewayMetrics},
    gates::{Provenance, TaintLevel},
    gateway::{Gateway, ToolCallRequest},
    red_button::{RedButton, Trigger},
};
use serde_json::{json, Value};
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixListener},
    sync::Mutex,
};

pub const MAX_FRAME_BYTES: usize = 262_144;
pub type SharedGateway = Arc<Mutex<Gateway>>;

#[derive(Clone)]
pub struct GatewayRuntime {
    pub gateway: SharedGateway,
    pub red_button: RedButton,
    pub audit: Arc<Mutex<AuditLog>>,
    pub metrics: Arc<GatewayMetrics>,
    admin_token: Option<String>,
}

impl GatewayRuntime {
    pub fn new(gateway: Gateway, admin_token: Option<String>) -> Self {
        let red_button = gateway.red_button.clone();
        Self {
            gateway: Arc::new(Mutex::new(gateway)),
            red_button,
            audit: Arc::new(Mutex::new(AuditLog::default())),
            metrics: Arc::new(GatewayMetrics::default()),
            admin_token,
        }
    }

    pub async fn handle_frame(&self, frame: &str) -> String {
        let parsed_for_audit: Option<Value> = serde_json::from_str(frame).ok();
        let actor = parsed_for_audit
            .as_ref()
            .and_then(|value| value.get("params"))
            .and_then(|params| params.get("actor_id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let method = parsed_for_audit
            .as_ref()
            .and_then(|value| value.get("method"))
            .and_then(Value::as_str)
            .unwrap_or("malformed")
            .to_owned();
        let response = self.handle_frame_inner(frame).await;
        let response_value: Option<Value> = serde_json::from_str(&response).ok();
        let rejected = response_value
            .as_ref()
            .and_then(|value| value.get("error"))
            .is_some();
        let outcome = if rejected {
            if method == "malformed" {
                "malformed"
            } else {
                "rejected"
            }
        } else {
            "accepted"
        };
        let emergency = self.red_button.is_tripped();
        self.metrics.record(outcome, emergency && rejected);
        self.audit.lock().await.append(
            "mcp_request",
            actor,
            outcome,
            response_value
                .as_ref()
                .and_then(|value| value.get("error"))
                .and_then(|error| error.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        );
        response
    }

    async fn handle_frame_inner(&self, frame: &str) -> String {
        if frame.len() > MAX_FRAME_BYTES {
            return error_response(Value::Null, -32000, "frame exceeds maximum size");
        }
        let parsed: Value = match serde_json::from_str(frame) {
            Ok(value) => value,
            Err(_) => return error_response(Value::Null, -32700, "parse error"),
        };
        let id = parsed.get("id").cloned().unwrap_or(Value::Null);
        if parsed.get("jsonrpc") != Some(&Value::String("2.0".into())) {
            return error_response(id, -32600, "invalid JSON-RPC version");
        }
        let method = match parsed.get("method").and_then(Value::as_str) {
            Some(method) => method,
            None => return error_response(id, -32600, "method is required"),
        };
        match method {
            "tools/list" => {
                let gateway = self.gateway.lock().await;
                json!({"jsonrpc":"2.0", "id":id, "result":{"tools": gateway.firewall.tool_names()}})
                    .to_string()
            }
            "tools/call" => {
                self.handle_call(id, parsed.get("params").cloned().unwrap_or(Value::Null))
                    .await
            }
            _ => error_response(id, -32601, "method not found"),
        }
    }

    async fn handle_call(&self, id: Value, params: Value) -> String {
        let object = match params.as_object() {
            Some(value) => value,
            None => return error_response(id, -32602, "params must be an object"),
        };
        let required = |key: &str| {
            object
                .get(key)
                .cloned()
                .ok_or_else(|| format!("missing parameter: {key}"))
        };
        let tool_name = match required("name").and_then(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "name must be a string".into())
        }) {
            Ok(v) => v,
            Err(e) => return error_response(id, -32602, &e),
        };
        let manifest = match required("manifest") {
            Ok(v) => v,
            Err(e) => return error_response(id, -32602, &e),
        };
        let arguments = object
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let payload = match object.get("payload").and_then(Value::as_str) {
            Some(value) => value.as_bytes().to_vec(),
            None => return error_response(id, -32602, "payload must be a UTF-8 string"),
        };
        let actor_id = object
            .get("actor_id")
            .and_then(Value::as_str)
            .unwrap_or("anonymous")
            .to_owned();
        let taint = match object.get("taint").and_then(Value::as_str).unwrap_or("T1") {
            "T0" => TaintLevel::T0,
            "T1" => TaintLevel::T1,
            "T2" => TaintLevel::T2,
            "T3" => TaintLevel::T3,
            _ => return error_response(id, -32602, "taint must be T0, T1, T2, or T3"),
        };
        let request = ToolCallRequest {
            actor_id: actor_id.clone(),
            payload,
            context_tokens: object
                .get("context_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            recursive_depth: object
                .get("recursive_depth")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            identical_retries: object
                .get("identical_retries")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            provenance: Provenance::new(
                object
                    .get("provenance")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                taint,
                actor_id,
            ),
            tool_name,
            manifest,
            arguments,
            hitl_approval: object
                .get("hitl_approval")
                .and_then(Value::as_str)
                .map(str::to_owned),
            expected_hitl_approval: object
                .get("expected_hitl_approval")
                .and_then(Value::as_str)
                .map(str::to_owned),
            command: object
                .get("command")
                .and_then(Value::as_str)
                .map(str::to_owned),
            egress_domain: object
                .get("egress_domain")
                .and_then(Value::as_str)
                .map(str::to_owned),
            egress_body: object
                .get("egress_body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .as_bytes()
                .to_vec(),
            workspace_path: object
                .get("workspace_path")
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        let output = object.get("output").and_then(Value::as_str).unwrap_or("");
        let mut gateway = self.gateway.lock().await;
        match gateway.inspect(request, output) {
            Ok(decision) => json!({"jsonrpc":"2.0", "id":id, "result":decision}).to_string(),
            Err(error) => error_response(id, -32001, &error.to_string()),
        }
    }

    pub async fn serve_tcp(self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let runtime = self.clone();
            tokio::spawn(async move {
                let _ = runtime.serve_stream(stream).await;
            });
        }
    }
    pub async fn serve_stdio(&self) -> io::Result<()> {
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut lines = BufReader::new(stdin).lines();
        while let Some(line) = lines.next_line().await? {
            let response = self.handle_frame(&line).await;
            stdout.write_all(response.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
        Ok(())
    }
    async fn serve_stream(&self, stream: TcpStream) -> io::Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        while let Some(line) = lines.next_line().await? {
            let response = self.handle_frame(&line).await;
            writer.write_all(response.as_bytes()).await?;
            writer.write_all(b"\n").await?;
        }
        Ok(())
    }
    pub async fn serve_admin(self, listener: UnixListener) -> io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let runtime = self.clone();
            tokio::spawn(async move {
                let _ = runtime.handle_admin(stream).await;
            });
        }
    }
    async fn handle_admin(&self, stream: tokio::net::UnixStream) -> io::Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        if let Some(line) = lines.next_line().await? {
            let mut parts = line.splitn(2, ' ');
            let token = parts.next().unwrap_or("");
            let command = parts.next().unwrap_or("");
            if constant_time_token_match(self.admin_token.as_deref(), token)
                && command == "RED_BUTTON"
            {
                self.red_button.trigger(Trigger::Manual);
                writer.write_all(b"OK\n").await?;
            } else {
                writer.write_all(b"DENIED\n").await?;
            }
        }
        Ok(())
    }
}

fn constant_time_token_match(expected: Option<&str>, supplied: &str) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    let a = blake3::hash(expected.as_bytes());
    let b = blake3::hash(supplied.as_bytes());
    a.as_bytes() == b.as_bytes()
}
fn error_response(id: Value, code: i32, message: &str) -> String {
    json!({"jsonrpc":"2.0", "id":id, "error":{"code":code,"message":message}}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn runtime() -> GatewayRuntime {
        let mut gateway = Gateway::new(vec![]);
        gateway.firewall.pin_manifest(
            "read",
            &json!({"description":"safe"}),
            json!({"type":"object"}),
            false,
        );
        GatewayRuntime::new(gateway, Some("secret".into()))
    }
    #[tokio::test]
    async fn rejects_oversized_frame() {
        let response = runtime()
            .handle_frame(&"x".repeat(MAX_FRAME_BYTES + 1))
            .await;
        assert!(response.contains("frame exceeds"));
    }
    #[tokio::test]
    async fn rejects_unknown_method() {
        let response = runtime()
            .handle_frame(r#"{"jsonrpc":"2.0","id":1,"method":"wat"}"#)
            .await;
        assert!(response.contains("method not found"));
    }
    #[tokio::test]
    async fn handles_safe_call() {
        let response=runtime().handle_frame(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","manifest":{"description":"safe"},"arguments":{},"payload":"hello","workspace_path":"work/x"}}"#).await;
        assert!(response.contains("gates_passed"));
    }
    #[tokio::test]
    async fn request_is_audited_without_payload_logging() {
        let runtime = runtime();
        let _ = runtime.handle_frame(r#"{"jsonrpc":"2.0","id":1,"method":"wat","params":{"actor_id":"alice","payload":"secret-value"}}"#).await;
        let audit = runtime.audit.lock().await;
        assert!(audit.verify_chain());
        assert_eq!(audit.events().len(), 1);
        assert_eq!(audit.events()[0].actor_id.as_deref(), Some("alice"));
        assert!(!audit.jsonl().contains("secret-value"));
        assert_eq!(runtime.metrics.snapshot().rejected, 1);
    }
}
