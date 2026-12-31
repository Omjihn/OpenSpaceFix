//! OpenSpaceFix Virtual TUN/TAP LAN (`osf-vlan`).
//!
//! Provides IPv4 packet inspection, classic game/service presets + custom
//! IP/port-range filtering, `OSFE` ChaCha20-Poly1305 E2EE framing, Noise-style
//! mutual authentication, mandatory host peer approval, and live TUN session
//! execution via `tun-rs` and `osf-relay`.

pub mod approval;
pub mod bridge;
pub mod bridge_proxy;
pub mod cdc;
pub mod config;
pub mod crypto;
pub mod daemon;
pub mod device;
pub mod engine;
pub mod ipc;
pub mod mqtt_signal;
pub mod packet;
pub mod presets;
pub mod service;
pub mod transfer;
pub mod transport;
pub mod userspace_net;

pub use approval::{
    ApprovedPeerInfo, CoordinatorActions, OutboundSignal, OwnershipState, PeerApprovalState,
    PendingPeerInfo, RoomAccessCoordinator, VlanControlCommand, VlanEvent,
};
pub use bridge::{
    AcceptedBridgeRoute, AdvertisedBridgeRoute, BridgeAdvertisedEntry, BridgeMatch,
    BridgePeerAccess, Ipv4Cidr, LanBridgeConfig, LanBridgeRule, MAX_BRIDGE_LABEL_LEN,
    MAX_BRIDGE_RULES, MAX_BRIDGE_SPECIFIC_PEERS, MIN_BRIDGE_PREFIX_LEN,
};
pub use config::VlanConfigFile;
pub use daemon::{
    build_daemon_room_plans, diff_room_plan, load_daemon_configs, run_headless_daemon,
    DaemonBackoff, DaemonConfigSource, DaemonRoomPlan, LiveRoomPatch, RoomConfigDiff,
    MAX_DAEMON_ROOMS,
};
pub use crypto::{
    parse_pubkey_hex, pubkey_fingerprint, EncryptionMode, NodeIdentity, OsfeKind, RoomPsk,
    RoomSecurityConfig, OSFE_MAGIC,
};
pub use engine::{
    run_userspace_session_with_channels, run_vlan_session, run_vlan_session_with_channels,
    VlanSessionConfig, VlanStats, VlanStatsSnapshot, VlanTransportMode,
};
pub use packet::{Ipv4PacketInfo, PacketAction, TransportProto};
pub use presets::{
    BuiltinFirewallTemplate, FirewallRule, FirewallRuleSet, OutboundFlowTable, PeerScope,
    PortRange, RuleDirection, RuleProtocol, VlanFilterConfig, VlanPreset, MAX_FIREWALL_RULES,
    MAX_FIREWALL_RULE_LABEL_LEN, OSF_FILE_TRANSFER_PORT,
};
pub use transfer::{
    format_bytes, prune_extra_entries, run_transfer_listener, run_transfer_listener_with_room,
    run_userspace_transfer_listener, run_userspace_transfer_listener_with_room,
    send_path_over_stream, send_path_over_stream_authenticated, send_path_to_peer,
    send_path_to_peer_authenticated, DiffSummary, IncomingTransferRequest, ManifestFileEntry,
    TransferDecision, TransferOffer, TransferOutcome, TransferProgress, TransferSenderAuth,
};
pub use transport::{
    deterministic_subnet_for_room, virtual_ip_for_peer, virtual_ip_for_peer_in_subnet, OsfvFrame,
    DEFAULT_SUBNET_BASE, OSFV_MAGIC,
};
pub use userspace_net::{UserspaceNetHandle, UserspaceTcpStream};
