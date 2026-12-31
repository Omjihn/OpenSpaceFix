#pragma once

#include <cstddef>
#include <cstdint>

#if defined(__cplusplus)
extern "C" {
#endif

/// Reads RealAppID (or TunnelAppID in steam_sdr mode) from openspacefix.ini / OSF_APP_ID.
/// Returns 0 if not configured.
uint32_t osf_config_get_app_id(const char* program_dir);

/// Always reads RealAppID from openspacefix.ini / OSF_APP_ID (falls back to TunnelAppID if 0).
uint32_t osf_config_get_real_app_id(const char* program_dir);

/// Returns 1 if Mode=steam_sdr is active, 0 otherwise.
int32_t osf_config_is_steam_sdr_mode(const char* program_dir);

/// Reads PlayerName from openspacefix.ini / OSF_PLAYER_NAME into out_buf.
/// Returns string length (> 0) if configured, 0 otherwise.
int32_t osf_config_get_player_name(const char* program_dir, char* out_buf, size_t out_len);

/// Reads SteamID from openspacefix.ini / OSF_STEAM_ID.
/// Values in 1..0xFFFFFFFF are automatically promoted to valid individual Steam64 IDs.
/// Returns 0 if not configured.
uint64_t osf_config_get_steam_id(const char* program_dir);

/// Reads AutoAcceptInvites from openspacefix.ini / OSF_AUTO_ACCEPT_INVITES (or live reloaded bridge state).
/// Returns 1 if enabled, 0 otherwise.
int32_t osf_config_get_auto_accept_invites(const char* program_dir);

/// Reads AutoSendInvites from openspacefix.ini / OSF_AUTO_SEND_INVITES (or live reloaded bridge state).
/// Returns 1 if enabled, 0 otherwise.
int32_t osf_config_get_auto_send_invites(const char* program_dir);

/// Reads AutoInviteDelayMs from openspacefix.ini / OSF_AUTO_INVITE_DELAY_MS (default 0, max 60000).
uint32_t osf_config_get_auto_invite_delay_ms(const char* program_dir);

/// Reads AutoInviteRetryCooldownMs from openspacefix.ini / OSF_AUTO_INVITE_RETRY_COOLDOWN_MS (default 0, max 120000).
uint32_t osf_config_get_auto_invite_retry_cooldown_ms(const char* program_dir);

/// Reads AutoInviteMaxRetries from openspacefix.ini / OSF_AUTO_INVITE_MAX_RETRIES (default 0, max 10).
uint32_t osf_config_get_auto_invite_max_retries(const char* program_dir);

/// Reads EnableOverlay from openspacefix.ini / OSF_DISABLE_OVERLAY.
/// Returns 1 if overlay should be enabled in experimental builds, 0 if explicitly disabled.
int32_t osf_config_should_enable_overlay(const char* program_dir);

/// Initializes the OpenSpaceFix WAN transport bridge (STUN P2P / osf-relay) from openspacefix.ini.
/// Returns 1 if WAN mode is active, 0 if disabled/LAN-only or failed.
int32_t osf_bridge_init(const char* config_path, uint64_t local_steam_id, uint32_t app_id);

/// Tears down active signaling and relay connections.
void osf_bridge_shutdown(void);

/// Returns 1 if the WAN bridge is currently initialized and enabled, 0 otherwise.
int32_t osf_bridge_is_enabled(void);

/// Atomically consumes the room-changed flag set when openspacefix.ini hot-reloads a new room/mode.
/// Returns 1 if the room changed since the last call, 0 otherwise.
int32_t osf_bridge_consume_room_changed(void);

/// Registers an additional local SteamID (e.g. client ID in addition to server ID) with the room.
void osf_bridge_add_local_id(uint64_t steam_id);

/// Updates the local player's client SteamID and persona name advertised to room peers.
void osf_bridge_set_persona(uint64_t client_steam_id, const char* persona_name);

/// Updates Steam Rich Presence key/value advertised in room presence (NULL key clears all).
void osf_bridge_set_rich_presence(const char* key, const char* value);

/// Returns 1 if `steam_id` belongs to a known WAN room peer, 0 otherwise.
int32_t osf_bridge_has_peer(uint64_t steam_id);

/// Returns 1 if `steam_id` belongs to an authenticated E2EE WAN peer, 0 otherwise.
int32_t osf_bridge_is_peer_authenticated(uint64_t steam_id);

/// Reads AllowLanFallback from openspacefix.ini / OSF_ALLOW_LAN_FALLBACK (default 0).
int32_t osf_config_allow_lan_fallback(const char* program_dir);

/// Routes a serialized gbe_fork `Common_Message` protobuf out over WAN (P2P / osf-relay).
/// If `dest_steam_id == 0`, broadcasts to all peers in the active room.
/// Returns 1 if handled by WAN transport, 0 to let gbe_fork fall back to LAN sockets.
int32_t osf_bridge_send_message(
    uint64_t dest_steam_id,
    const uint8_t* protobuf_bytes,
    size_t len,
    int32_t reliable
);

/// Returns the byte length of the next queued incoming WAN `Common_Message`, or 0 if empty.
size_t osf_bridge_peek_message_size(void);

/// Polls incoming WAN `Common_Message` frames into `out_buf` (up to `max_len`).
/// Returns byte length (> 0) if a message is ready, 0 if queue is empty, or -1 on error.
int32_t osf_bridge_poll_message(
    uint8_t* out_buf,
    size_t max_len,
    uint64_t* out_source_steam_id
);

/// Polls peer join/leave events from the active WAN room.
/// Returns 1 if an event was written (`out_online`: 1=online, 0=offline), 0 if queue is empty.
int32_t osf_bridge_poll_peer_event(
    uint64_t* out_steam_id,
    uint32_t* out_app_id,
    int32_t* out_online
);

#if defined(__cplusplus)
}
#endif
