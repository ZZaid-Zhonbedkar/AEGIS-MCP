use aegis_gateway::{gateway::Gateway, transport::GatewayRuntime};
use std::{env, io, path::Path};
use tokio::net::{TcpListener, UnixListener};

#[tokio::main]
async fn main() -> io::Result<()> {
    let bind = env::var("AEGIS_BIND").unwrap_or_else(|_| "127.0.0.1:8765".into());
    let admin_token = env::var("AEGIS_ADMIN_TOKEN").ok();
    let runtime = GatewayRuntime::new(Gateway::new(Vec::new()), admin_token.clone());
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
