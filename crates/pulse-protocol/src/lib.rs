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
    #[serde(default)]
    pub forked_from_machine_id: Option<String>,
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
    #[serde(default)]
    pub forked_from_machine_id: Option<String>,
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

    #[test]
    fn decodes_golden_raw_wire_bytes_matching_official_cluster_proto() {
        // Hand-encoded `virtax.cluster.Placed` wire payload containing unknown fields
        // (`shape = 2`, `made = 13`) matching `proto/virtax/cluster/cluster.proto`:
        //   tag 1  (string)  id = "mch_live01"
        //   tag 2  (message) shape = <opaque nested bytes> (must be skipped cleanly)
        //   tag 7  (string)  on = "worker-0"
        //   tag 8  (varint)  phase = 1
        //   tag 10 (string)  name = "pulse-fork-1"
        //   tag 11 (map)     labels["virtax-pulse/tenant"] = "alpha-lab"
        //   tag 13 (message) made = <opaque timestamp bytes> (must be skipped cleanly)
        let mut wire = Vec::new();
        let push_bytes = |buf: &mut Vec<u8>, tag_num: u8, bytes: &[u8]| {
            buf.push((tag_num << 3) | 2);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        };
        let push_str = |buf: &mut Vec<u8>, tag_num: u8, s: &str| {
            push_bytes(buf, tag_num, s.as_bytes());
        };
        push_str(&mut wire, 1, "mch_live01");
        push_bytes(&mut wire, 2, b"\x08\x01\x10\x80\x04");
        push_str(&mut wire, 7, "worker-0");
        wire.push((8 << 3) | 0);
        wire.push(1);
        push_str(&mut wire, 10, "pulse-fork-1");
        let mut map_entry = Vec::new();
        push_str(&mut map_entry, 1, "virtax-pulse/tenant");
        push_str(&mut map_entry, 2, "alpha-lab");
        wire.push((11 << 3) | 2);
        wire.push(map_entry.len() as u8);
        wire.extend_from_slice(&map_entry);
        push_bytes(&mut wire, 13, b"\x08\xc0\x84\x3d");

        let decoded = PlacedMachine::decode(wire.as_slice()).unwrap();
        assert_eq!(decoded.id, "mch_live01");
        assert_eq!(decoded.on.as_deref(), Some("worker-0"));
        assert_eq!(decoded.phase, 1);
        assert_eq!(decoded.name, "pulse-fork-1");
        assert_eq!(
            decoded.labels.get("virtax-pulse/tenant").map(String::as_str),
            Some("alpha-lab")
        );
    }
}
