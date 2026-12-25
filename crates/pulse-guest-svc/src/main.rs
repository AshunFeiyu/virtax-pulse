//! `pulse-guest-svc` — Native Virtax `[[cluster.guest_services]]` in-VM agent.
//!
//! Started by `virtax-init` inside `oci` machines with the Unix socket path
//! (`/run/virtax/services/vx-pulse-guest.sock`) as the final argument.
//!
//! Implements:
//!   - `/virtax.init.Guest/Configure`
//!   - `/virtax.init.Guest/Hook` (`before-capture`, `after-start-from-point`, `after-wake`)
//!   - `/virtax.pulse.Guest/Status` (returns sealed accounting epochs via `vx machine call` or `Hosted/Call`)
//!
//! On `after-start-from-point` (because CoW memory cloning inherits the root VM's RAM state),
//! this service refreshes its identity by querying `vx-pulse-host` (`10.64.255.210:80/v1/whoami`),
//! recording `forked_from_machine_id`, updating `machine_id`, and capturing `parent_point_id`.

use anyhow::{bail, Context, Result};
use pulse_protocol::{
    ConfigureAnswer, ConfigureRequest, EpochReceipt, GuestPulseStateSnapshot, HookAnswer,
    HookRequest, JsonPayload, VirtaxGuestHook,
};
use std::{
    convert::Infallible,
    fs,
    future::Future,
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener},
};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    body::BoxBody,
    codec::ProstCodec,
    server::{Grpc, NamedService, UnaryService},
    transport::Server,
    Request, Response, Status,
};
use tower::Service;

#[derive(Default)]
struct InnerState {
    snapshot: GuestPulseStateSnapshot,
    last_capture_ms: Option<u64>,
    parent_point_id: Option<String>,
}

#[derive(Clone)]
pub struct PulseGuestServer {
    state: Arc<Mutex<InnerState>>,
    host_svc_addr: String,
}

impl Default for PulseGuestServer {
    fn default() -> Self {
        Self::new(
            std::env::var("PULSE_HOST_SVC_ADDR")
                .unwrap_or_else(|_| "10.64.255.210:80".to_string()),
        )
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Reads `/proc/meminfo` Dirty KiB on Linux before sealing a pre-capture epoch (`0` on non-Linux hosts).
fn read_guest_dirty_kb() -> u64 {
    let Ok(meminfo) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("Dirty:") {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(kb) = num.parse::<u64>() {
                    return kb;
                }
            }
        }
    }
    0
}

/// Reads 8 bytes of fresh entropy from `/dev/urandom` after `HOOK_AFTER_START_FROM_POINT` so forked CoW clones
/// never share identical correlation / PRNG seeds.
fn sample_branch_entropy_hex() -> String {
    use std::io::Read;
    let mut buf = [0u8; 8];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    format!("{:016x}", now_ms())
}

/// Queries `vx-pulse-host` `/v1/whoami` over plain HTTP/1.1 TCP (`10.64.255.210:80`)
/// to discover this microVM's true post-fork `machine.id` and `virtax-pulse/parent-point` label.
async fn query_host_whois(addr: &str) -> Option<(String, Option<String>)> {
    for attempt in 0..6 {
        let req_fut = async {
            let mut stream = TcpStream::connect(addr).await.ok()?;
            let req = format!(
                "GET /v1/whoami HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.ok()?;
            let mut resp = Vec::with_capacity(1024);
            stream.read_to_end(&mut resp).await.ok()?;
            let text = String::from_utf8_lossy(&resp);
            let body = text.split_once("\r\n\r\n")?.1;
            let json: serde_json::Value = serde_json::from_str(body).ok()?;
            let mid = json
                .get("machine")
                .and_then(|m| m.get("id"))
                .and_then(|v| v.as_str())?
                .to_string();
            let parent_point = json
                .get("machine")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("virtax-pulse/parent-point"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            Some((mid, parent_point))
        };

        if let Ok(Some(res)) = tokio::time::timeout(Duration::from_millis(450), req_fut).await {
            return Some(res);
        }
        if attempt < 5 {
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    }
    None
}

impl PulseGuestServer {
    pub fn new(host_svc_addr: String) -> Self {
        Self {
            state: Arc::new(Mutex::new(InnerState::default())),
            host_svc_addr,
        }
    }

    async fn refresh_identity_from_host(&self) {
        let Some((real_id, label_parent)) = query_host_whois(&self.host_svc_addr).await else {
            return;
        };
        let mut guard = self.state.lock().expect("guest mutex poisoned");
        if !guard.snapshot.machine_id.is_empty() && guard.snapshot.machine_id != real_id {
            let old_id = guard.snapshot.machine_id.clone();
            guard.snapshot.forked_from_machine_id = Some(old_id);
            guard.snapshot.machine_id = real_id;
        } else if guard.snapshot.machine_id.is_empty() {
            guard.snapshot.machine_id = real_id;
        }
        if label_parent.is_some() {
            guard.parent_point_id = label_parent;
        }
    }

    fn handle_configure(&self, req: ConfigureRequest) -> ConfigureAnswer {
        let mut guard = self.state.lock().expect("guest mutex poisoned");
        guard.snapshot.machine_id = req.machine.clone();
        guard.snapshot.config_json = req.config.clone();

        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&req.config) {
            if let Some(pid) = val.get("parentPointId").and_then(|v| v.as_str()) {
                guard.parent_point_id = Some(pid.to_string());
            }
        }

        let ts = now_ms();
        guard.snapshot.epoch_seq += 1;
        let seq = guard.snapshot.epoch_seq;
        let parent = guard.parent_point_id.clone();
        let forked_from = guard.snapshot.forked_from_machine_id.clone();
        guard.snapshot.receipts.push(EpochReceipt {
            machine_id: req.machine,
            forked_from_machine_id: forked_from,
            epoch_seq: seq,
            moment: "configured".to_string(),
            parent_point_id: parent,
            branch_entropy_hex: sample_branch_entropy_hex(),
            guest_dirty_kb_before_sync: read_guest_dirty_kb(),
            hibernation_duration_ms: 0,
            timestamp_ms: ts,
        });

        ConfigureAnswer { configured: true }
    }

    async fn handle_hook(&self, req: HookRequest) -> HookAnswer {
        let hook = VirtaxGuestHook::try_from(req.moment).unwrap_or(VirtaxGuestHook::BeforeCapture);

        if matches!(
            hook,
            VirtaxGuestHook::AfterStartFromPoint | VirtaxGuestHook::AfterWake
        ) {
            let needs_refresh = hook == VirtaxGuestHook::AfterStartFromPoint
                || self
                    .state
                    .lock()
                    .expect("guest mutex poisoned")
                    .parent_point_id
                    .is_none();
            if needs_refresh {
                self.refresh_identity_from_host().await;
            }
        }

        let dirty_kb = if hook == VirtaxGuestHook::BeforeCapture {
            read_guest_dirty_kb()
        } else {
            0
        };

        let mut guard = self.state.lock().expect("guest mutex poisoned");
        let ts = now_ms();
        let hibernation_duration_ms = match (hook, guard.last_capture_ms) {
            (VirtaxGuestHook::AfterWake, Some(prev)) => ts.saturating_sub(prev),
            _ => 0,
        };
        if hook == VirtaxGuestHook::BeforeCapture {
            guard.last_capture_ms = Some(ts);
        }

        guard.snapshot.epoch_seq += 1;
        let seq = guard.snapshot.epoch_seq;
        let machine_id = guard.snapshot.machine_id.clone();
        let forked_from = guard.snapshot.forked_from_machine_id.clone();
        let parent = guard.parent_point_id.clone();

        let receipt = EpochReceipt {
            machine_id,
            forked_from_machine_id: forked_from,
            epoch_seq: seq,
            moment: hook.as_kebab_str().to_string(),
            parent_point_id: parent,
            branch_entropy_hex: sample_branch_entropy_hex(),
            guest_dirty_kb_before_sync: dirty_kb,
            hibernation_duration_ms,
            timestamp_ms: ts,
        };
        tracing::info!(
            machine = %receipt.machine_id,
            forked_from = ?receipt.forked_from_machine_id,
            parent_point = ?receipt.parent_point_id,
            epoch = receipt.epoch_seq,
            moment = %receipt.moment,
            dirty_kb = receipt.guest_dirty_kb_before_sync,
            hibernated_ms = receipt.hibernation_duration_ms,
            "sealed VirtaxPulse guest accounting epoch"
        );
        guard.snapshot.receipts.push(receipt);

        // Persist durable snapshot inside `keeps = "/var/lib/virtax-pulse"` if writable
        if let Ok(json) = serde_json::to_string_pretty(&guard.snapshot) {
            let _ = fs::create_dir_all("/var/lib/virtax-pulse");
            let _ = fs::write("/var/lib/virtax-pulse/epochs.json", json);
        }

        HookAnswer { done: true }
    }

    async fn handle_status(&self) -> JsonPayload {
        let needs_refresh = {
            let guard = self.state.lock().expect("guest mutex poisoned");
            guard.parent_point_id.is_none()
        };
        if needs_refresh {
            self.refresh_identity_from_host().await;
        }
        let guard = self.state.lock().expect("guest mutex poisoned");
        JsonPayload {
            json: serde_json::to_string(&guard.snapshot).unwrap_or_else(|_| "{}".to_string()),
        }
    }
}

impl NamedService for PulseGuestServer {
    const NAME: &'static str = "virtax.init.Guest";
}

impl Service<http::Request<BoxBody>> for PulseGuestServer {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let svc = self.clone();
        Box::pin(async move {
            let path = req.uri().path().to_string();
            match path.as_str() {
                "/virtax.init.Guest/Configure" => {
                    struct ConfigureSvc(PulseGuestServer);
                    impl UnaryService<ConfigureRequest> for ConfigureSvc {
                        type Response = ConfigureAnswer;
                        type Future = Pin<
                            Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>,
                        >;
                        fn call(&mut self, request: Request<ConfigureRequest>) -> Self::Future {
                            let ans = self.0.handle_configure(request.into_inner());
                            Box::pin(async move { Ok(Response::new(ans)) })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default());
                    Ok(grpc.unary(ConfigureSvc(svc), req).await)
                }
                "/virtax.init.Guest/Hook" => {
                    struct HookSvc(PulseGuestServer);
                    impl UnaryService<HookRequest> for HookSvc {
                        type Response = HookAnswer;
                        type Future = Pin<
                            Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>,
                        >;
                        fn call(&mut self, request: Request<HookRequest>) -> Self::Future {
                            let srv = self.0.clone();
                            let inner = request.into_inner();
                            Box::pin(async move { Ok(Response::new(srv.handle_hook(inner).await)) })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default());
                    Ok(grpc.unary(HookSvc(svc), req).await)
                }
                "/virtax.pulse.Guest/Status" => {
                    struct StatusSvc(PulseGuestServer);
                    impl UnaryService<JsonPayload> for StatusSvc {
                        type Response = JsonPayload;
                        type Future = Pin<
                            Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>,
                        >;
                        fn call(&mut self, _request: Request<JsonPayload>) -> Self::Future {
                            let srv = self.0.clone();
                            Box::pin(async move { Ok(Response::new(srv.handle_status().await)) })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default());
                    Ok(grpc.unary(StatusSvc(svc), req).await)
                }
                _ => {
                    let status = Status::unimplemented(format!("unknown guest RPC {path}"));
                    Ok(status.into_http())
                }
            }
        })
    }
}

/// Also mounts `/virtax.pulse.Guest/*` routes on the same Unix socket listener.
#[derive(Clone)]
struct PulseCustomRouter(PulseGuestServer);

impl NamedService for PulseCustomRouter {
    const NAME: &'static str = "virtax.pulse.Guest";
}

impl Service<http::Request<BoxBody>> for PulseCustomRouter {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        self.0.call(req)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    // `virtax-init` passes the Unix socket path (`/run/virtax/services/NAME.sock`) as the final argument.
    let args: Vec<String> = std::env::args().collect();
    let Some(socket_arg) = args.last().filter(|a| args.len() > 1 && !a.starts_with('-')) else {
        bail!("usage: pulse-guest-svc [options] /run/virtax/services/vx-pulse-guest.sock");
    };

    let sock_path = Path::new(socket_arg);
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).ok();
    }
    let _ = fs::remove_file(sock_path);

    let uds = UnixListener::bind(sock_path)
        .with_context(|| format!("failed to bind guest service Unix socket at {socket_arg}"))?;
    let incoming = UnixListenerStream::new(uds);

    let guest_svc = PulseGuestServer::default();
    let custom_svc = PulseCustomRouter(guest_svc.clone());

    tracing::info!(socket = %socket_arg, "VirtaxPulse GuestService listening for virtax-init hooks");

    Server::builder()
        .add_service(guest_svc)
        .add_service(custom_svc)
        .serve_with_incoming(incoming)
        .await
        .context("guest gRPC server exited with error")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pulse_protocol::GuestConfigureWhy;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn refreshes_fork_identity_from_host_whois_and_measures_hibernation() {
        // Start a mock HostService `/v1/whoami` returning the forked VM's identity and parent point.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mock = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"machine":{"id":"mch_fork_8","labels":{"virtax-pulse/parent-point":"pnt_base"}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let server = PulseGuestServer::new(addr);

        let c = server.handle_configure(ConfigureRequest {
            config: r#"{"tenant":"alpha-lab"}"#.to_string(),
            machine: "mch_root".to_string(),
            why: GuestConfigureWhy::Started as i32,
        });
        assert!(c.configured);

        assert!(
            server
                .handle_hook(HookRequest {
                    moment: VirtaxGuestHook::BeforeCapture as i32,
                })
                .await
                .done
        );
        // Simulate CoW fork waking on `mch_fork_8` -> must query `/v1/whoami` and refresh identity!
        assert!(
            server
                .handle_hook(HookRequest {
                    moment: VirtaxGuestHook::AfterStartFromPoint as i32,
                })
                .await
                .done
        );
        assert!(
            server
                .handle_hook(HookRequest {
                    moment: VirtaxGuestHook::BeforeCapture as i32,
                })
                .await
                .done
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            server
                .handle_hook(HookRequest {
                    moment: VirtaxGuestHook::AfterWake as i32,
                })
                .await
                .done
        );

        let payload = server.handle_status().await;
        let snap: GuestPulseStateSnapshot = serde_json::from_str(&payload.json).unwrap();
        assert_eq!(snap.machine_id, "mch_fork_8");
        assert_eq!(snap.forked_from_machine_id.as_deref(), Some("mch_root"));
        assert_eq!(snap.epoch_seq, 5);
        assert_eq!(snap.receipts.len(), 5);
        assert_eq!(snap.receipts[0].machine_id, "mch_root");
        assert_eq!(snap.receipts[2].machine_id, "mch_fork_8");
        assert_eq!(
            snap.receipts[2].forked_from_machine_id.as_deref(),
            Some("mch_root")
        );
        assert_eq!(snap.receipts[2].parent_point_id.as_deref(), Some("pnt_base"));
        assert!(
            snap.receipts[4].hibernation_duration_ms >= 20,
            "expected hibernation_duration_ms >= 20, got {}",
            snap.receipts[4].hibernation_duration_ms
        );
        mock.abort();
    }
}
