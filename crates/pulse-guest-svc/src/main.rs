//! `pulse-guest-svc` — Native Virtax `[[cluster.guest_services]]` in-VM agent.
//!
//! Started by `virtax-init` inside `oci` machines with the Unix socket path
//! (`/run/virtax/services/vx-pulse-guest.sock`) as the final argument.
//!
//! Implements:
//!   - `/virtax.init.Guest/Configure`
//!   - `/virtax.init.Guest/Hook` (`before-capture`, `after-start-from-point`, `after-wake`)
//!   - `/virtax.pulse.Guest/Status` (returns sealed accounting epochs via `vx machine call` or `Hosted/Call`)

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
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::UnixListener;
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

#[derive(Clone, Default)]
pub struct PulseGuestServer {
    state: Arc<Mutex<InnerState>>,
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

impl PulseGuestServer {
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
        guard.snapshot.receipts.push(EpochReceipt {
            machine_id: req.machine,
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

    fn handle_hook(&self, req: HookRequest) -> HookAnswer {
        let hook = VirtaxGuestHook::try_from(req.moment).unwrap_or(VirtaxGuestHook::BeforeCapture);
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
        let parent = guard.parent_point_id.clone();

        let receipt = EpochReceipt {
            machine_id,
            epoch_seq: seq,
            moment: hook.as_kebab_str().to_string(),
            parent_point_id: parent,
            branch_entropy_hex: sample_branch_entropy_hex(),
            guest_dirty_kb_before_sync: dirty_kb,
            hibernation_duration_ms,
            timestamp_ms: ts,
        };
        tracing::info!(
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

    fn handle_status(&self) -> JsonPayload {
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
                            let ans = self.0.handle_hook(request.into_inner());
                            Box::pin(async move { Ok(Response::new(ans)) })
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
                            let ans = self.0.handle_status();
                            Box::pin(async move { Ok(Response::new(ans)) })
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

    #[test]
    fn seals_epochs_across_configure_capture_fork_and_wake() {
        let server = PulseGuestServer::default();

        let c = server.handle_configure(ConfigureRequest {
            config: r#"{"parentPointId":"pnt_root_01"}"#.to_string(),
            machine: "mch_test_01".to_string(),
            why: GuestConfigureWhy::Started as i32,
        });
        assert!(c.configured);

        assert!(
            server
                .handle_hook(HookRequest {
                    moment: VirtaxGuestHook::BeforeCapture as i32,
                })
                .done
        );
        assert!(
            server
                .handle_hook(HookRequest {
                    moment: VirtaxGuestHook::AfterStartFromPoint as i32,
                })
                .done
        );
        assert!(
            server
                .handle_hook(HookRequest {
                    moment: VirtaxGuestHook::AfterWake as i32,
                })
                .done
        );

        let payload = server.handle_status();
        let snap: GuestPulseStateSnapshot = serde_json::from_str(&payload.json).unwrap();
        assert_eq!(snap.machine_id, "mch_test_01");
        assert_eq!(snap.epoch_seq, 4);
        assert_eq!(snap.receipts.len(), 4);
        assert_eq!(snap.receipts[1].moment, "before-capture");
        assert_eq!(snap.receipts[2].moment, "after-start-from-point");
        assert_eq!(snap.receipts[3].moment, "after-wake");
        assert_eq!(
            snap.receipts[2].parent_point_id.as_deref(),
            Some("pnt_root_01")
        );
    }
}
