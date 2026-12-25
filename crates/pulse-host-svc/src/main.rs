//! `pulse-host-svc` — Native Virtax `[[cluster.host_services]]` worker agent.
//!
//! Started by `virtax-worker` with:
//!   `--listen=10.64.255.210 --config=/path/to/config.json --worker=/path/to/worker.sock`
//!
//! Authenticates any calling microVM on the worker via `/virtax.cluster.Hosted/WhoIs`
//! over `--worker=` Unix socket (works even when the VM's egress firewall is `deny 0.0.0.0/0`),
//! and serves zero-config quota & CoW lineage self-inspection endpoints:
//!   - `GET /v1/whoami`
//!   - `GET /v1/quota`
//!   - `POST /v1/quotas/sync` (requires `Authorization: Bearer <sync_token>`)

use anyhow::{bail, Context, Result};
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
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
    sync_token: Option<String>,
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

/// Strips secret keys (`sync_token`) before echoing service config to unprivileged guests.
fn redacted_service_config(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut clean = serde_json::Map::new();
            for (k, v) in map {
                if k == "sync_token" {
                    continue;
                }
                clean.insert(k.clone(), v.clone());
            }
            serde_json::Value::Object(clean)
        }
        other => other.clone(),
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
                "service_config": redacted_service_config(&state.config_value),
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
    headers: HeaderMap,
    Json(batch): Json<Vec<MachineQuotaView>>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Some(expected) = state.sync_token.as_deref() else {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "sync-token-not-configured" })),
        );
    };

    let auth_header = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let provided = auth_header.strip_prefix("Bearer ").unwrap_or("");
    if provided.is_empty() || provided != expected {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid-bearer-token" })),
        );
    }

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

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/whoami", get(get_whoami))
        .route("/v1/quota", get(get_quota))
        .route("/v1/quotas/sync", post(sync_quotas))
        .with_state(state)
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

    let sync_token = std::env::var("PULSE_SYNC_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            config_value
                .get("sync_token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });

    let bind_addr: SocketAddr = format!("{}:{}", parsed.listen, parsed.port)
        .parse()
        .with_context(|| format!("invalid --listen address {}", parsed.listen))?;

    let state = AppState {
        worker_socket: parsed.worker_socket,
        config_value,
        sync_token,
        quotas: Arc::new(RwLock::new(HashMap::new())),
    };

    let app = build_router(state);

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind HostService on {bind_addr}"))?;

    tracing::info!(
        %bind_addr,
        sync_auth_enabled = true,
        "VirtaxPulse HostService listening for worker microVMs"
    );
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
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};
    use tokio::net::UnixListener;
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::body::BoxBody;
    use tonic::server::{Grpc, NamedService, UnaryService};
    use tonic::transport::Server;
    use tonic::{Response, Status};
    use tower::Service;

    #[derive(Clone)]
    struct MockHosted;

    impl NamedService for MockHosted {
        const NAME: &'static str = "virtax.cluster.Hosted";
    }

    impl Service<http::Request<BoxBody>> for MockHosted {
        type Response = http::Response<BoxBody>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
            Box::pin(async move {
                struct WhoIsSvc;
                impl UnaryService<WhoIsRequest> for WhoIsSvc {
                    type Response = PlacedMachine;
                    type Future = Pin<
                        Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>,
                    >;
                    fn call(&mut self, _req: Request<WhoIsRequest>) -> Self::Future {
                        let mut labels = HashMap::new();
                        labels.insert("virtax-pulse/tenant".to_string(), "alpha-lab".to_string());
                        let placed = PlacedMachine {
                            id: "mch_mock_01".to_string(),
                            on: Some("worker-0".to_string()),
                            phase: 1,
                            wanted: 1,
                            name: "pulse-fork-7".to_string(),
                            labels,
                            tags: vec![],
                        };
                        Box::pin(async move { Ok(Response::new(placed)) })
                    }
                }
                let mut grpc = Grpc::new(ProstCodec::default());
                Ok(grpc.unary(WhoIsSvc, req).await)
            })
        }
    }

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

    #[test]
    fn redacts_sync_token_from_guest_whoami_config() {
        let raw = serde_json::json!({"currency": "credits", "sync_token": "secret123"});
        let clean = redacted_service_config(&raw);
        assert!(clean.get("sync_token").is_none());
        assert_eq!(clean.get("currency").and_then(|v| v.as_str()), Some("credits"));
    }

    #[tokio::test]
    async fn enforces_bearer_auth_on_sync_and_serves_whois_and_populated_quota() {
        let sock = std::env::temp_dir().join(format!("vx-pulse-host-test-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock);
        let uds = UnixListener::bind(&sock).unwrap();
        let mock_srv = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(MockHosted)
                .serve_with_incoming(UnixListenerStream::new(uds))
                .await;
        });

        let state = AppState {
            worker_socket: sock.clone(),
            config_value: serde_json::json!({"currency": "credits", "sync_token": "tok-abc"}),
            sync_token: Some("tok-abc".to_string()),
            quotas: Arc::new(RwLock::new(HashMap::new())),
        };
        let app = build_router(state.clone());

        // 1. Unauthorized sync rejected with 401
        let bad_resp = sync_quotas(
            State(state.clone()),
            HeaderMap::new(),
            Json(vec![]),
        )
        .await;
        assert_eq!(bad_resp.0, StatusCode::UNAUTHORIZED);

        // 2. Authorized sync updates quota view with 200
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            http::header::AUTHORIZATION,
            "Bearer tok-abc".parse().unwrap(),
        );
        let ok_resp = sync_quotas(
            State(state.clone()),
            ok_headers,
            Json(vec![MachineQuotaView {
                machine_id: "mch_mock_01".to_string(),
                stage: "THROTTLE_EGRESS".to_string(),
                shared_cow_memory_bytes: 20_000_000,
                exclusive_dirty_memory_bytes: 16_000_000,
                external_egress_bytes: 1200,
                cost_units: 0.42,
                hard_limit_units: 12.0,
            }]),
        )
        .await;
        assert_eq!(ok_resp.0, StatusCode::OK);

        // 3. `/v1/whoami` & `/v1/quota` authenticate via real Unix-socket gRPC `Hosted/WhoIs`
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListener::bind(addr).await.unwrap();
        let local_port = listener.local_addr().unwrap().port();
        let http_srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let (code, body) = get_whoami(
            State(state.clone()),
            ConnectInfo("10.64.0.18:12345".parse().unwrap()),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.0["service_config"].get("sync_token").is_none());
        assert_eq!(body.0["machine"]["id"], "mch_mock_01");

        let (qcode, qbody) = get_quota(
            State(state),
            ConnectInfo("10.64.0.18:12345".parse().unwrap()),
        )
        .await;
        assert_eq!(qcode, StatusCode::OK);
        assert_eq!(qbody.0["quota"]["stage"], "THROTTLE_EGRESS");
        assert_eq!(qbody.0["quota"]["cost_units"], 0.42);
        let _ = local_port;

        http_srv.abort();
        mock_srv.abort();
        let _ = fs::remove_file(&sock);
    }
}
