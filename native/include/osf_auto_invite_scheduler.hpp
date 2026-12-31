#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace osf {

constexpr uint32_t kMaxAutoInviteDelayMs = 60000;
constexpr uint32_t kMaxAutoInviteRetryCooldownMs = 120000;
constexpr uint32_t kMaxAutoInviteMaxRetries = 10;

struct AutoInviteTiming {
    uint32_t delay_ms = 0;
    uint32_t retry_cooldown_ms = 0;
    uint32_t max_retries = 0;

    void clamp() {
        if (delay_ms > kMaxAutoInviteDelayMs) delay_ms = kMaxAutoInviteDelayMs;
        if (retry_cooldown_ms > kMaxAutoInviteRetryCooldownMs) {
            retry_cooldown_ms = kMaxAutoInviteRetryCooldownMs;
        }
        if (max_retries > kMaxAutoInviteMaxRetries) max_retries = kMaxAutoInviteMaxRetries;
    }
};

struct PendingAutoAccept {
    bool is_lobby = true;
    uint64_t sender_id = 0;
    uint64_t lobby_id = 0;
    std::string connect_str;
    uint64_t deliver_at_ms = 0;
};

enum class AcceptAction {
    Suppress,
    DispatchNow,
    Queued,
};

/// Pure C++17 state machine governing optional delay, duplicate-accept cooldown,
/// and bounded host retries for Steamworks auto-send and auto-accept invites.
///
/// Uses caller-supplied monotonic millisecond timestamps so unit tests are
/// fully deterministic without sleeping.
class AutoInviteScheduler {
public:
    static constexpr size_t kMaxCache = 256;
    static constexpr size_t kMaxPendingAccepts = 64;

    void clear() {
        active_lobby_id_ = 0;
        lobby_first_seen_ms_ = 0;
        host_lobby_sent_.clear();
        active_connect_str_.clear();
        connect_first_seen_ms_ = 0;
        host_connect_sent_.clear();
        guest_lobby_accepted_.clear();
        guest_game_accepted_.clear();
        pending_accepts_.clear();
    }

    void on_friend_disconnected(uint64_t friend_id) {
        host_lobby_sent_.erase(friend_id);
        host_connect_sent_.erase(friend_id);
        pending_accepts_.erase(
            std::remove_if(
                pending_accepts_.begin(),
                pending_accepts_.end(),
                [friend_id](const PendingAutoAccept& p) { return p.sender_id == friend_id; }),
            pending_accepts_.end());
    }

    void observe_host_lobby(uint64_t now_ms, uint64_t lobby_id) {
        if (lobby_id != active_lobby_id_) {
            active_lobby_id_ = lobby_id;
            lobby_first_seen_ms_ = (lobby_id != 0) ? now_ms : 0;
            host_lobby_sent_.clear();
        }
    }

    bool should_send_lobby_invite(
        uint64_t now_ms,
        uint64_t lobby_id,
        uint64_t friend_id,
        uint64_t friend_lobby_id,
        const AutoInviteTiming& raw_timing
    ) {
        AutoInviteTiming timing = raw_timing;
        timing.clamp();
        observe_host_lobby(now_ms, lobby_id);
        if (lobby_id == 0) return false;

        if (friend_lobby_id == lobby_id) {
            host_lobby_sent_.erase(friend_id);
            return false;
        }
        if (timing.delay_ms > 0 && !elapsed_since(now_ms, lobby_first_seen_ms_, timing.delay_ms)) {
            return false;
        }

        auto it = host_lobby_sent_.find(friend_id);
        if (it == host_lobby_sent_.end() || it->second.lobby_id != lobby_id) {
            if (it == host_lobby_sent_.end() && host_lobby_sent_.size() >= kMaxCache) {
                host_lobby_sent_.erase(host_lobby_sent_.begin());
            }
            HostLobbyState st;
            st.lobby_id = lobby_id;
            st.last_sent_ms = now_ms;
            st.send_count = 1;
            host_lobby_sent_[friend_id] = st;
            return true;
        }

        // Retries run only when BOTH retry_cooldown_ms > 0 AND max_retries > 0.
        if (timing.retry_cooldown_ms > 0 &&
            timing.max_retries > 0 &&
            it->second.send_count <= timing.max_retries &&
            elapsed_since(now_ms, it->second.last_sent_ms, timing.retry_cooldown_ms)) {
            it->second.last_sent_ms = now_ms;
            it->second.send_count += 1;
            return true;
        }
        return false;
    }

    void observe_host_connect(uint64_t now_ms, const std::string& connect_str) {
        if (connect_str != active_connect_str_) {
            active_connect_str_ = connect_str;
            connect_first_seen_ms_ = connect_str.empty() ? 0 : now_ms;
            host_connect_sent_.clear();
        }
    }

    bool should_send_connect_invite(
        uint64_t now_ms,
        const std::string& connect_str,
        uint64_t friend_id,
        const AutoInviteTiming& raw_timing
    ) {
        AutoInviteTiming timing = raw_timing;
        timing.clamp();
        observe_host_connect(now_ms, connect_str);
        if (connect_str.empty()) return false;
        if (timing.delay_ms > 0 && !elapsed_since(now_ms, connect_first_seen_ms_, timing.delay_ms)) {
            return false;
        }

        auto it = host_connect_sent_.find(friend_id);
        if (it == host_connect_sent_.end() || it->second != connect_str) {
            if (it == host_connect_sent_.end() && host_connect_sent_.size() >= kMaxCache) {
                host_connect_sent_.erase(host_connect_sent_.begin());
            }
            host_connect_sent_[friend_id] = connect_str;
            return true;
        }
        return false;
    }

    AcceptAction on_incoming_lobby_invite(
        uint64_t now_ms,
        uint64_t sender_id,
        uint64_t lobby_id,
        uint64_t current_local_lobby_id,
        const AutoInviteTiming& raw_timing
    ) {
        AutoInviteTiming timing = raw_timing;
        timing.clamp();
        if (lobby_id == 0 || current_local_lobby_id == lobby_id) {
            return AcceptAction::Suppress;
        }

        const auto key = std::make_pair(sender_id, lobby_id);
        if (is_within_cooldown(guest_lobby_accepted_, key, now_ms, timing.retry_cooldown_ms)) {
            return AcceptAction::Suppress;
        }

        if (timing.delay_ms == 0) {
            record_bounded(guest_lobby_accepted_, key, now_ms);
            return AcceptAction::DispatchNow;
        }

        for (const auto& p : pending_accepts_) {
            if (p.is_lobby && p.sender_id == sender_id && p.lobby_id == lobby_id) {
                return AcceptAction::Queued; // Coalesce without shifting deliver_at_ms
            }
        }
        if (pending_accepts_.size() >= kMaxPendingAccepts) {
            pending_accepts_.erase(pending_accepts_.begin());
        }
        PendingAutoAccept entry;
        entry.is_lobby = true;
        entry.sender_id = sender_id;
        entry.lobby_id = lobby_id;
        entry.deliver_at_ms = add_sat(now_ms, timing.delay_ms);
        pending_accepts_.push_back(std::move(entry));
        return AcceptAction::Queued;
    }

    AcceptAction on_incoming_game_invite(
        uint64_t now_ms,
        uint64_t sender_id,
        const std::string& connect_str,
        const AutoInviteTiming& raw_timing
    ) {
        AutoInviteTiming timing = raw_timing;
        timing.clamp();
        if (connect_str.empty()) {
            return AcceptAction::Suppress;
        }

        const auto key = std::make_pair(sender_id, connect_str);
        if (is_within_cooldown(guest_game_accepted_, key, now_ms, timing.retry_cooldown_ms)) {
            return AcceptAction::Suppress;
        }

        if (timing.delay_ms == 0) {
            record_bounded(guest_game_accepted_, key, now_ms);
            return AcceptAction::DispatchNow;
        }

        for (const auto& p : pending_accepts_) {
            if (!p.is_lobby && p.sender_id == sender_id && p.connect_str == connect_str) {
                return AcceptAction::Queued;
            }
        }
        if (pending_accepts_.size() >= kMaxPendingAccepts) {
            pending_accepts_.erase(pending_accepts_.begin());
        }
        PendingAutoAccept entry;
        entry.is_lobby = false;
        entry.sender_id = sender_id;
        entry.connect_str = connect_str;
        entry.deliver_at_ms = add_sat(now_ms, timing.delay_ms);
        pending_accepts_.push_back(std::move(entry));
        return AcceptAction::Queued;
    }

    template <typename FriendOnlineFn>
    std::vector<PendingAutoAccept> poll_due_accepts(
        uint64_t now_ms,
        uint64_t current_local_lobby_id,
        const AutoInviteTiming& raw_timing,
        FriendOnlineFn&& is_friend_online
    ) {
        AutoInviteTiming timing = raw_timing;
        timing.clamp();
        std::vector<PendingAutoAccept> due;
        if (pending_accepts_.empty()) return due;

        std::vector<PendingAutoAccept> remaining;
        remaining.reserve(pending_accepts_.size());

        for (auto& p : pending_accepts_) {
            if (!is_friend_online(p.sender_id)) {
                continue;
            }
            if (p.is_lobby && current_local_lobby_id == p.lobby_id) {
                continue;
            }
            if (now_ms >= p.deliver_at_ms) {
                if (p.is_lobby) {
                    const auto key = std::make_pair(p.sender_id, p.lobby_id);
                    if (!is_within_cooldown(guest_lobby_accepted_, key, now_ms, timing.retry_cooldown_ms)) {
                        record_bounded(guest_lobby_accepted_, key, now_ms);
                        due.push_back(std::move(p));
                    }
                } else {
                    const auto key = std::make_pair(p.sender_id, p.connect_str);
                    if (!is_within_cooldown(guest_game_accepted_, key, now_ms, timing.retry_cooldown_ms)) {
                        record_bounded(guest_game_accepted_, key, now_ms);
                        due.push_back(std::move(p));
                    }
                }
            } else {
                remaining.push_back(std::move(p));
            }
        }
        pending_accepts_ = std::move(remaining);
        return due;
    }

    size_t pending_accept_count() const { return pending_accepts_.size(); }
    size_t host_lobby_cache_size() const { return host_lobby_sent_.size(); }
    size_t host_connect_cache_size() const { return host_connect_sent_.size(); }

private:
    struct HostLobbyState {
        uint64_t lobby_id = 0;
        uint64_t last_sent_ms = 0;
        uint32_t send_count = 0;
    };

    static bool elapsed_since(uint64_t now_ms, uint64_t base_ms, uint32_t duration_ms) {
        return now_ms >= base_ms && (now_ms - base_ms) >= static_cast<uint64_t>(duration_ms);
    }

    static uint64_t add_sat(uint64_t a, uint64_t b) {
        return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
    }

    template <typename Key>
    static bool is_within_cooldown(
        const std::map<Key, uint64_t>& map,
        const Key& key,
        uint64_t now_ms,
        uint32_t cooldown_ms
    ) {
        if (cooldown_ms == 0) return false;
        auto it = map.find(key);
        if (it == map.end()) return false;
        return !elapsed_since(now_ms, it->second, cooldown_ms);
    }

    template <typename Key>
    static void record_bounded(std::map<Key, uint64_t>& map, const Key& key, uint64_t now_ms) {
        auto it = map.find(key);
        if (it == map.end() && map.size() >= kMaxCache) {
            map.erase(map.begin());
        }
        map[key] = now_ms;
    }

    uint64_t active_lobby_id_ = 0;
    uint64_t lobby_first_seen_ms_ = 0;
    std::map<uint64_t, HostLobbyState> host_lobby_sent_;

    std::string active_connect_str_;
    uint64_t connect_first_seen_ms_ = 0;
    std::map<uint64_t, std::string> host_connect_sent_;

    std::map<std::pair<uint64_t, uint64_t>, uint64_t> guest_lobby_accepted_;
    std::map<std::pair<uint64_t, std::string>, uint64_t> guest_game_accepted_;
    std::vector<PendingAutoAccept> pending_accepts_;
};

} // namespace osf
