//! Wire-exact protobuf messages for Virtax `0.1.19` `virtax.init.Guest` and
//! `virtax.cluster.Hosted` services, plus VirtaxPulse accounting epoch receipts.
//!
//! Field tags match `proto/virtax/init/{init,guest}.proto` and
//! `proto/virtax/cluster/{hosted,cluster}.proto` byte-for-byte without requiring
//! external `protoc` at compile time.

use prost::Message;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// `virtax.init.Why` (`proto/virtax/init/guest.proto`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum GuestConfigureWhy {
    Started = 0,
    ConfigChanged = 1,
}

/// `virtax.init.Hook` (`proto/virtax/init/init.proto`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration, Serialize, Deserialize)]
#[repr(i32)]
pub enum VirtaxGuestHook {
    BeforeCapture = 0,
    AfterStartFromPoint = 1,
    AfterWake = 2,
}

impl VirtaxGuestHook {
    pub const fn as_kebab_str(self) -> &'static str {
        match self {
            Self::BeforeCapture => "before-capture",
            Self::AfterStartFromPoint => "after-start-from-point",
            Self::AfterWake => "after-wake",
        }
    }
}

/// `virtax.init.ConfigureRequest` (`proto/virtax/init/guest.proto`)
#[derive(Clone, PartialEq, Message)]
pub struct ConfigureRequest {
    #[prost(string, tag = "1")]
    pub config: String,
    #[prost(string, tag = "2")]
    pub machine: String,
    #[prost(enumeration = "GuestConfigureWhy", tag = "3")]
    pub why: i32,
}

/// `virtax.init.ConfigureAnswer`
#[derive(Clone, PartialEq, Message)]
pub struct ConfigureAnswer {
    #[prost(bool, tag = "1")]
    pub configured: bool,
}

/// `virtax.init.HookRequest`
#[derive(Clone, PartialEq, Message)]
pub struct HookRequest {
    #[prost(enumeration = "VirtaxGuestHook", tag = "1")]
    pub moment: i32,
}

/// `virtax.init.HookAnswer`
#[derive(Clone, PartialEq, Message)]
pub struct HookAnswer {
    #[prost(bool, tag = "1")]
    pub done: bool,
}

/// `virtax.cluster.WhoIsRequest` (`proto/virtax/cluster/hosted.proto`)
#[derive(Clone, PartialEq, Message)]
pub struct WhoIsRequest {
    #[prost(string, tag = "1")]
    pub address: String,
}

/// Wire-compatible projection of `virtax.cluster.Placed` (`proto/virtax/cluster/cluster.proto`).
/// Unknown wire tags (`shape = 2`, `inside = 3`, `made = 13`, etc.) are safely skipped by `prost`.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct PlacedMachine {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, optional, tag = "7")]
    pub on: Option<String>,
    #[prost(int32, tag = "8")]
    pub phase: i32,
    #[prost(int32, tag = "9")]
    pub wanted: i32,
    #[prost(string, tag = "10")]
    pub name: String,
    #[prost(map = "string, string", tag = "11")]
    pub labels: HashMap<String, String>,
    #[prost(string, repeated, tag = "12")]
    pub tags: Vec<String>,
}

/// `virtax.cluster.HostedCallStart`
#[derive(Clone, PartialEq, Message)]
pub struct HostedCallStart {
    #[prost(string, tag = "1")]
    pub machine: String,
    #[prost(string, tag = "2")]
    pub service: String,
    #[prost(string, tag = "3")]
    pub method: String,
}

/// `virtax.cluster.HostedChunk`
#[derive(Clone, PartialEq, Message)]
pub struct HostedChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub bytes: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum HostedCallOneof {
    #[prost(message, tag = "1")]
    Start(HostedCallStart),
    #[prost(message, tag = "2")]
    Chunk(HostedChunk),
}

/// `virtax.cluster.HostedCallRequest`
#[derive(Clone, PartialEq, Message)]
pub struct HostedCallRequest {
    #[prost(oneof = "HostedCallOneof", tags = "1, 2")]
    pub request: Option<HostedCallOneof>,
}

/// Custom guest RPC payload for `/virtax.pulse.Guest/Status` (single protobuf string field 1 holding JSON).
#[derive(Clone, PartialEq, Message)]
pub struct JsonPayload {
    #[prost(string, tag = "1")]
    pub json: String,
}

/// Accounting epoch receipt recorded inside an `oci` machine across Virtax CoW lifecycle hooks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochReceipt {
    pub machine_id: String,
    pub epoch_seq: u64,
    pub moment: String,
    pub parent_point_id: Option<String>,
    pub branch_entropy_hex: String,
    pub guest_dirty_kb_before_sync: u64,
    pub hibernation_duration_ms: u64,
    pub timestamp_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestPulseStateSnapshot {
    pub machine_id: String,
    pub epoch_seq: u64,
    pub config_json: String,
    pub receipts: Vec<EpochReceipt>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prost_wire_tags_roundtrip_for_guest_and_hosted_messages() {
        let cfg = ConfigureRequest {
            config: r#"{"tenant":"alpha"}"#.to_string(),
            machine: "mch_4e2d81f6a09c4b37d512".to_string(),
            why: GuestConfigureWhy::Started as i32,
        };
        let bytes = cfg.encode_to_vec();
        let decoded = ConfigureRequest::decode(bytes.as_slice()).unwrap();
        assert_eq!(decoded, cfg);

        let hook = HookRequest {
            moment: VirtaxGuestHook::AfterStartFromPoint as i32,
        };
        let hook_dec = HookRequest::decode(hook.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            VirtaxGuestHook::try_from(hook_dec.moment).unwrap().as_kebab_str(),
            "after-start-from-point"
        );

        let mut labels = HashMap::new();
        labels.insert(
            "virtax-pulse/parent-point".to_string(),
            "pnt_a83c0e6d27f14b59c6e2".to_string(),
        );
        let placed = PlacedMachine {
            id: "mch_fork_1".to_string(),
            on: Some("worker-0".to_string()),
            phase: 1,
            wanted: 1,
            name: "agent-fork-1".to_string(),
            labels,
            tags: vec!["pulse".to_string()],
        };
        let placed_dec = PlacedMachine::decode(placed.encode_to_vec().as_slice()).unwrap();
        assert_eq!(placed_dec.id, "mch_fork_1");
        assert_eq!(placed_dec.name, "agent-fork-1");
        assert_eq!(
            placed_dec.labels.get("virtax-pulse/parent-point").map(String::as_str),
            Some("pnt_a83c0e6d27f14b59c6e2")
        );
    }
}
