#include "osf_auto_invite_scheduler.hpp"

#include <cassert>
#include <cstdio>
#include <string>

using osf::AcceptAction;
using osf::AutoInviteScheduler;
using osf::AutoInviteTiming;

namespace {

void test_default_immediate_single_shot() {
    AutoInviteScheduler sched;
    AutoInviteTiming timing{}; // 0 / 0 / 0
    const uint64_t lobby = 1001;
    const uint64_t bob = 76561198000000002ULL;

    assert(sched.should_send_lobby_invite(100, lobby, bob, 0, timing));
    // Never retries when cooldown/max_retries are 0
    assert(!sched.should_send_lobby_invite(100, lobby, bob, 0, timing));
    assert(!sched.should_send_lobby_invite(600000, lobby, bob, 0, timing));

    // New lobby resets state immediately
    assert(sched.should_send_lobby_invite(600001, lobby + 1, bob, 0, timing));
}

void test_host_delay_and_bounded_retries() {
    AutoInviteScheduler sched;
    AutoInviteTiming timing{3000, 5000, 3};
    const uint64_t lobby = 2001;
    const uint64_t bob = 76561198000000002ULL;

    // t=1000: lobby observed, delay not elapsed
    assert(!sched.should_send_lobby_invite(1000, lobby, bob, 0, timing));
    assert(!sched.should_send_lobby_invite(3999, lobby, bob, 0, timing));
    // t=4000: initial delay elapsed -> attempt 1
    assert(sched.should_send_lobby_invite(4000, lobby, bob, 0, timing));
    // Cooldown not elapsed
    assert(!sched.should_send_lobby_invite(8999, lobby, bob, 0, timing));
    // Retry 1..3
    assert(sched.should_send_lobby_invite(9000, lobby, bob, 0, timing));
    assert(sched.should_send_lobby_invite(14000, lobby, bob, 0, timing));
    assert(sched.should_send_lobby_invite(19000, lobby, bob, 0, timing));
    // Exhausted max_retries=3 (4 total sends)
    assert(!sched.should_send_lobby_invite(24000, lobby, bob, 0, timing));
    assert(!sched.should_send_lobby_invite(99999, lobby, bob, 0, timing));
}

void test_retry_requires_both_cooldown_and_max_retries() {
    AutoInviteScheduler sched;
    const uint64_t lobby = 2002;
    const uint64_t bob = 2;

    AutoInviteTiming only_cooldown{0, 5000, 0};
    assert(sched.should_send_lobby_invite(0, lobby, bob, 0, only_cooldown));
    assert(!sched.should_send_lobby_invite(10000, lobby, bob, 0, only_cooldown));

    sched.clear();
    AutoInviteTiming only_retries{0, 0, 5};
    assert(sched.should_send_lobby_invite(0, lobby, bob, 0, only_retries));
    assert(!sched.should_send_lobby_invite(10000, lobby, bob, 0, only_retries));
}

void test_friend_join_and_disconnect_reset() {
    AutoInviteScheduler sched;
    AutoInviteTiming timing{0, 5000, 3};
    const uint64_t lobby = 3001;
    const uint64_t bob = 3;

    assert(sched.should_send_lobby_invite(1000, lobby, bob, 0, timing));
    // Friend joins -> stop retrying and clear per-friend state
    assert(!sched.should_send_lobby_invite(2000, lobby, bob, lobby, timing));
    // Friend disconnects and reconnects -> gets fresh invite immediately
    sched.on_friend_disconnected(bob);
    assert(sched.should_send_lobby_invite(2100, lobby, bob, 0, timing));
}

void test_host_connect_string_delay_and_single_shot() {
    AutoInviteScheduler sched;
    AutoInviteTiming timing{2500, 5000, 3};
    const uint64_t bob = 4;

    assert(!sched.should_send_connect_invite(1000, "+connect 1.2.3.4", bob, timing));
    assert(!sched.should_send_connect_invite(3499, "+connect 1.2.3.4", bob, timing));
    assert(sched.should_send_connect_invite(3500, "+connect 1.2.3.4", bob, timing));
    // Rich Presence has no join confirmation -> never blindly retries same connect string
    assert(!sched.should_send_connect_invite(50000, "+connect 1.2.3.4", bob, timing));
    // New connect string resets delay window
    assert(!sched.should_send_connect_invite(51000, "+connect 5.6.7.8", bob, timing));
    assert(sched.should_send_connect_invite(53500, "+connect 5.6.7.8", bob, timing));
}

void test_guest_delay_coalesce_cooldown_and_drop() {
    AutoInviteScheduler sched;
    AutoInviteTiming immediate{};
    assert(sched.on_incoming_lobby_invite(100, 10, 500, 0, immediate) == AcceptAction::DispatchNow);
    // Already in lobby -> suppress
    assert(sched.on_incoming_lobby_invite(100, 10, 500, 500, immediate) == AcceptAction::Suppress);

    sched.clear();
    AutoInviteTiming delayed{2000, 5000, 0};
    assert(sched.on_incoming_lobby_invite(1000, 10, 600, 0, delayed) == AcceptAction::Queued);
    // Duplicate coalesces without pushing deliver_at_ms past 3000
    assert(sched.on_incoming_lobby_invite(1500, 10, 600, 0, delayed) == AcceptAction::Queued);
    assert(sched.pending_accept_count() == 1);

    auto online = [](uint64_t) { return true; };
    assert(sched.poll_due_accepts(2999, 0, delayed, online).empty());
    auto due = sched.poll_due_accepts(3000, 0, delayed, online);
    assert(due.size() == 1 && due[0].is_lobby && due[0].lobby_id == 600);

    // Within cooldown (3000..8000) -> suppressed
    assert(sched.on_incoming_lobby_invite(4000, 10, 600, 0, delayed) == AcceptAction::Suppress);
    assert(sched.on_incoming_lobby_invite(7999, 10, 600, 0, delayed) == AcceptAction::Suppress);
    // After cooldown expires -> queued again
    assert(sched.on_incoming_lobby_invite(8000, 10, 600, 0, delayed) == AcceptAction::Queued);
    // Drop if sender goes offline
    auto offline = [](uint64_t) { return false; };
    assert(sched.poll_due_accepts(10000, 0, delayed, offline).empty());
    assert(sched.pending_accept_count() == 0);

    // Drop if local user already joined the lobby before delay elapsed
    assert(sched.on_incoming_lobby_invite(11000, 10, 700, 0, delayed) == AcceptAction::Queued);
    assert(sched.poll_due_accepts(14000, 700, delayed, online).empty());
    assert(sched.pending_accept_count() == 0);

    // Game invite delay + cooldown
    assert(sched.on_incoming_game_invite(20000, 10, "+connect abc", delayed) == AcceptAction::Queued);
    auto gdue = sched.poll_due_accepts(22000, 0, delayed, online);
    assert(gdue.size() == 1 && !gdue[0].is_lobby && gdue[0].connect_str == "+connect abc");
    assert(sched.on_incoming_game_invite(23000, 10, "+connect abc", delayed) == AcceptAction::Suppress);
    assert(sched.on_incoming_game_invite(27000, 10, "+connect abc", delayed) == AcceptAction::Queued);
}

void test_bounds_enforcement() {
    AutoInviteScheduler sched;
    AutoInviteTiming timing{1000, 0, 0};
    for (uint64_t i = 1; i <= AutoInviteScheduler::kMaxCache + 40; ++i) {
        sched.should_send_lobby_invite(2000, 999, i, 0, timing);
        sched.should_send_connect_invite(2000, "+c", i, timing);
        sched.on_incoming_lobby_invite(2000, i, 888, 0, timing);
    }
    assert(sched.host_lobby_cache_size() <= AutoInviteScheduler::kMaxCache);
    assert(sched.host_connect_cache_size() <= AutoInviteScheduler::kMaxCache);
    assert(sched.pending_accept_count() <= AutoInviteScheduler::kMaxPendingAccepts);
}

} // namespace

int main() {
    test_default_immediate_single_shot();
    test_host_delay_and_bounded_retries();
    test_retry_requires_both_cooldown_and_max_retries();
    test_friend_join_and_disconnect_reset();
    test_host_connect_string_delay_and_single_shot();
    test_guest_delay_coalesce_cooldown_and_drop();
    test_bounds_enforcement();
    std::printf("[auto_invite_scheduler_test] ALL TESTS PASSED\n");
    return 0;
}
