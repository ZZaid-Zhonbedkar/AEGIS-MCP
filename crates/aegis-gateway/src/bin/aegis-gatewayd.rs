use aegis_gateway::{
    config::{gateway_from_bundle, SignedBundle},
    gateway::Gateway,
    transport::GatewayRuntime,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::VerifyingKey;
use std::{collections::HashMap, env, fs, io, path::Path};
use tokio::net::{TcpListener, UnixListener};

#[tokio::main]
async fn main() -> io::Result<()> {
    let bind = env::var("AEGIS_BIND").unwrap_or_else(|_| "127.0.0.1:8765".into());
    let admin_token = env::var("AEGIS_ADMIN_TOKEN").ok();
    let gateway = load_gateway_from_environment()?;
    let runtime = GatewayRuntime::new(gateway, admin_token.clone());
    if env::args().any(|arg| arg == "--stdio") {
        return runtime.serve_stdio().await;
    }
    let tcp = TcpListener::bind(&bind).await?;
    eprintln!("aegis-gatewayd listening on {bind}; no tools are enabled until manifests are pinned by the embedding controller");
    if let Some(token) = admin_token {
        if token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AEGIS_ADMIN_TOKEN cannot be empty",
            ));
        }
        let socket = "/tmp/aegis-red-button.sock";
        if Path::new(socket).exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "red button socket already exists",
            ));
        }
        let admin = UnixListener::bind(socket)?;
        let admin_runtime = runtime.clone();
        tokio::spawn(async move {
            let _ = admin_runtime.serve_admin(admin).await;
        });
    } else {
        eprintln!("warning: AEGIS_ADMIN_TOKEN is unset; Red Button admin socket is disabled");
    }
    runtime.serve_tcp(tcp).await
}

fn load_gateway_from_environment() -> io::Result<Gateway> {
    let Some(bundle_path) = env::var_os("AEGIS_BUNDLE") else {
        return Ok(Gateway::new(Vec::new()));
    };
    let public_key = env::var("AEGIS_TRUSTED_PUBLIC_KEY").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "AEGIS_TRUSTED_PUBLIC_KEY is required with AEGIS_BUNDLE",
        )
    })?;
    let bytes = B64.decode(public_key).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "AEGIS_TRUSTED_PUBLIC_KEY must be base64",
        )
    })?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Ed25519 public key must be 32 bytes",
        )
    })?;
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Ed25519 public key"))?;
    let bundle = SignedBundle::parse(&fs::read(bundle_path)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut trusted = HashMap::new();
    trusted.insert(bundle.key_id.clone(), key);
    gateway_from_bundle(&bundle, &trusted)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}
