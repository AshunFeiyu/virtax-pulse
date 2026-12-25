//! `pulse-host-svc` — Native Virtax `[[cluster.host_services]]` worker agent.
//!
//! Started by `virtax-worker` with:
//!   `--listen=10.64.255.210 --config=/path/to/config.json --worker=/path/to/worker.sock`
//!
//! Authenticates any calling microVM on the worker via `/virtax.cluster.Hosted/WhoIs`
//! over `--worker=` Unix socket (works even when the VM's egress firewall is `none`!),
//! and serves zero-config quota & CoW lineage self-inspection endpoints:
//!   - `GET /v1/whoami`
//!   - `GET /v1/quota`
//!   - `POST /v1/quotas/sync` (updated by worker `pulse-agent` / `ClusterPulseEngine`)

use anyhow::{bail, Context, Result};
use axum::{
    extract::{ConnectInfo, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use hyper_util::rt::TokioIo;
use pulse_protocol::{PlacedMachine, WhoIsRequest};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio::net::{TcpListener, UnixStream};
use tonic::{
    client::Grpc,
    codec::ProstCodec,
    transport::{Channel, Endpoint, Uri},
    GrpcMethod, Request,
};
use tower::service_fn;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MachineQuotaView {
    pub machine_id: String,
    pub stage: String,
    pub shared_cow_memory_bytes: u64,
    pub exclusive_dirty_memory_bytes: u64,
    pub external_egress_bytes: u64,
    pub cost_units: f64,
    pub hard_limit_units: f64,
}

#[derive(Clone)]
struct AppState {
    worker_socket: PathBuf,
    config_value: serde_json::Value,
    quotas: Arc<RwLock<HashMap<String, MachineQuotaView>>>,
}

#[derive(Debug)]
struct HostServiceArgs {
    listen: String,
    config_path: PathBuf,
    worker_socket: PathBuf,
    port: u16,
}

fn parse_worker_args(args: &[String]) -> Result<HostServiceArgs> {
    let find_flag = |prefix: &str| -> Option<String> {
        args.iter()
            .find_map(|a| a.strip_prefix(prefix).map(ToString::to_string))
    };

    let Some(listen) = find_flag("--listen=") else {
        bail!("missing --listen=<ipv4> argument passed by virtax-worker");
    };
    let Some(cfg) = find_flag("--config=") else {
        bail!("missing --config=<path> argument passed by virtax-worker");
    };
    let Some(worker) = find_flag("--worker=") else {
        bail!("missing --worker=<unix-socket> argument passed by virtax-worker");
    };
    let port = find_flag("--port=")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(80);

    Ok(HostServiceArgs {
        listen,
        config_path: PathBuf::from(cfg),
        worker_socket: PathBuf::from(worker),
        port,
    })
}

async fn connect_worker_socket(sock: PathBuf) -> Result<Channel> {
    let channel = Endpoint::try_from("http://[::]:50051")?
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = sock.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .context("failed to connect to virtax-worker Hosted Unix socket")?;
    Ok(channel)
}

async fn worker_whois(sock: PathBuf, caller_ip: String) -> Result<Option<PlacedMachine>> {
    let channel = connect_worker_socket(sock).await?;
    let mut client = Grpc::new(channel);
    client
        .ready()
        .await
        .context("virtax-worker Hosted gRPC channel not ready")?;

    let path = http::uri::PathAndQuery::from_static("/virtax.cluster.Hosted/WhoIs");
    let codec = ProstCodec::<WhoIsRequest, PlacedMachine>::default();
    let mut req = Request::new(WhoIsRequest { address: caller_ip });
    req.extensions_mut()
        .insert(GrpcMethod::new("virtax.cluster.Hosted", "WhoIs"));

    match client.unary(req, path, codec).await {
        Ok(resp) => Ok(Some(resp.into_inner())),
        Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
        Err(err) => Err(anyhow::anyhow!("Hosted/WhoIs RPC failed: {err}")),
    }
}

fn normalize_remote_ipv4(addr: SocketAddr) -> String {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.to_string())
            .unwrap_or_else(|| v6.to_string()),
    }
}

async fn get_whoami(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
) -> (StatusCode, Json<serde_json::Value>) {
    let caller_ip = normalize_remote_ipv4(remote);
    match worker_whois(state.worker_socket.clone(), caller_ip.clone()).await {
        Ok(Some(placed)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "authenticated_via": "virtax.cluster.Hosted/WhoIs",
                "caller_ip": caller_ip,
                "machine": placed,
                "service_config": state.config_value,
            })),
        ),
        Ok(None) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "no-machine-on-this-worker",
                "caller_ip": caller_ip,
            })),
        ),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "error": "worker-socket-unreachable",
                "detail": err.to_string(),
            })),
        ),
    }
}

async fn get_quota(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
) -> (StatusCode, Json<serde_json::Value>) {
    let caller_ip = normalize_remote_ipv4(remote);
    let Ok(Some(placed)) = worker_whois(state.worker_socket.clone(), caller_ip.clone()).await else {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "caller-is-not-a-local-virtax-machine",
                "caller_ip": caller_ip,
            })),
        );
    };

    let view = state
        .quotas
        .read()
        .expect("quota lock poisoned")
        .get(&placed.id)
        .cloned();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "machine_id": placed.id,
            "machine_name": placed.name,
            "worker": placed.on,
            "labels": placed.labels,
            "quota": view,
        })),
    )
}

async fn sync_quotas(
    State(state): State<AppState>,
    Json(batch): Json<Vec<MachineQuotaView>>,
) -> (StatusCode, Json<serde_json::Value>) {
    let count = batch.len();
    let mut guard = state.quotas.write().expect("quota lock poisoned");
    for item in batch {
        guard.insert(item.machine_id.clone(), item);
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "updated": count })),
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let raw_args: Vec<String> = std::env::args().collect();
    let parsed = parse_worker_args(&raw_args)?;
    let cfg_raw = fs::read_to_string(&parsed.config_path).unwrap_or_else(|_| "null".to_string());
    let config_value: serde_json::Value =
        serde_json::from_str(&cfg_raw).unwrap_or(serde_json::Value::Null);

    let bind_addr: SocketAddr = format!("{}:{}", parsed.listen, parsed.port)
        .parse()
        .with_context(|| format!("invalid --listen address {}", parsed.listen))?;

    let state = AppState {
        worker_socket: parsed.worker_socket,
        config_value,
        quotas: Arc::new(RwLock::new(HashMap::new())),
    };

    let app = Router::new()
        .route("/v1/whoami", get(get_whoami))
        .route("/v1/quota", get(get_quota))
        .route("/v1/quotas/sync", post(sync_quotas))
        .with_state(state);

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind HostService on {bind_addr}"))?;

    tracing::info!(%bind_addr, "VirtaxPulse HostService listening for worker microVMs");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_virtax_worker_injected_flags() {
        let args = vec![
            "pulse-host-svc".to_string(),
            "--port=8080".to_string(),
            "--listen=10.64.255.210".to_string(),
            "--config=/var/lib/virtax/services/host/vx-pulse/config.json".to_string(),
            "--worker=/var/lib/virtax/services/host/vx-pulse/worker.sock".to_string(),
        ];
        let parsed = parse_worker_args(&args).unwrap();
        assert_eq!(parsed.listen, "10.64.255.210");
        assert_eq!(parsed.port, 8080);
        assert!(parsed.worker_socket.ends_with("worker.sock"));
    }
}
