#include <windows.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "steam/steam_api.h"
#include "steam/isteammatchmaking.h"
#include "steam/isteamfriends.h"
#include "steam/isteamnetworkingmessages.h"
#include "steam/steamnetworkingtypes.h"

namespace {

template <typename Fn>
Fn load_fn(HMODULE mod, const char* name) {
    FARPROC p = GetProcAddress(mod, name);
    if (!p) {
        std::fprintf(stderr, "Missing export in steam_api64.dll: %s\n", name);
        std::exit(2);
    }
    return reinterpret_cast<Fn>(p);
}

using FnInitFlat = ESteamAPIInitResult(__cdecl*)(SteamErrMsg*);
using FnRunCallbacks = void(__cdecl*)();
using FnShutdown = void(__cdecl*)();
using FnRegisterCallback = void(__cdecl*)(CCallbackBase*, int);
using FnUnregisterCallback = void(__cdecl*)(CCallbackBase*);

using FnSteamUser = void*(__cdecl*)();
using FnGetSteamID = uint64_t(__cdecl*)(void*);

using FnSteamUtils = void*(__cdecl*)();
using FnGetAppID = uint32_t(__cdecl*)(void*);
using FnIsAPICallCompleted = bool(__cdecl*)(void*, SteamAPICall_t, bool*);
using FnGetAPICallResult = bool(__cdecl*)(void*, SteamAPICall_t, void*, int, int, bool*);

using FnSteamFriends = void*(__cdecl*)();
using FnGetPersonaName = const char*(__cdecl*)(void*);
using FnGetFriendCount = int(__cdecl*)(void*, int);
using FnGetFriendByIndex = uint64_t(__cdecl*)(void*, int, int);
using FnGetFriendPersonaName = const char*(__cdecl*)(void*, uint64_t);
using FnInviteUserToGame = bool(__cdecl*)(void*, uint64_t, const char*);

using FnSteamMatchmaking = void*(__cdecl*)();
using FnCreateLobby = SteamAPICall_t(__cdecl*)(void*, ELobbyType, int);
using FnRequestLobbyList = SteamAPICall_t(__cdecl*)(void*);
using FnGetLobbyByIndex = uint64_t(__cdecl*)(void*, int);
using FnJoinLobby = SteamAPICall_t(__cdecl*)(void*, uint64_t);
using FnSetLobbyData = bool(__cdecl*)(void*, uint64_t, const char*, const char*);
using FnGetLobbyData = const char*(__cdecl*)(void*, uint64_t, const char*);
using FnInviteUserToLobby = bool(__cdecl*)(void*, uint64_t, uint64_t);

using FnSteamNetworkingMessages = void*(__cdecl*)();
using FnSendMessageToUser = EResult(__cdecl*)(void*, const SteamNetworkingIdentity&, const void*, uint32_t, int, int);
using FnReceiveMessagesOnChannel = int(__cdecl*)(void*, int, SteamNetworkingMessage_t**, int);
using FnAcceptSessionWithUser = bool(__cdecl*)(void*, const SteamNetworkingIdentity&);

struct SteamApi {
    FnInitFlat InitFlat{};
    FnRunCallbacks RunCallbacks{};
    FnShutdown Shutdown{};
    FnRegisterCallback RegisterCallback{};
    FnUnregisterCallback UnregisterCallback{};
    FnSteamUser SteamUser{};
    FnGetSteamID GetSteamID{};
    FnSteamUtils SteamUtils{};
    FnGetAppID GetAppID{};
    FnIsAPICallCompleted IsAPICallCompleted{};
    FnGetAPICallResult GetAPICallResult{};
    FnSteamFriends SteamFriends{};
    FnGetPersonaName GetPersonaName{};
    FnGetFriendCount GetFriendCount{};
    FnGetFriendByIndex GetFriendByIndex{};
    FnGetFriendPersonaName GetFriendPersonaName{};
    FnInviteUserToGame InviteUserToGame{};
    FnSteamMatchmaking SteamMatchmaking{};
    FnCreateLobby CreateLobby{};
    FnRequestLobbyList RequestLobbyList{};
    FnGetLobbyByIndex GetLobbyByIndex{};
    FnJoinLobby JoinLobby{};
    FnSetLobbyData SetLobbyData{};
    FnGetLobbyData GetLobbyData{};
    FnInviteUserToLobby InviteUserToLobby{};
    FnSteamNetworkingMessages SteamNetworkingMessages{};
    FnSendMessageToUser SendMessageToUser{};
    FnReceiveMessagesOnChannel ReceiveMessagesOnChannel{};
    FnAcceptSessionWithUser AcceptSessionWithUser{};
};

template <typename T>
class CallbackListener final : public CCallbackBase {
public:
    CallbackListener() { m_iCallback = T::k_iCallback; }
    void Run(void* pvParam) override {
        if (pvParam) {
            T val{};
            std::memcpy(&val, pvParam, sizeof(T));
            events.push_back(val);
        }
    }
    void Run(void* pvParam, bool /*bIOFailure*/, SteamAPICall_t /*hSteamAPICall*/) override {
        Run(pvParam);
    }
    int GetCallbackSizeBytes() override { return static_cast<int>(sizeof(T)); }
    std::vector<T> events;
};

bool run_external_command(const std::string& cmd) {
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::string mutable_cmd = cmd;
    if (!CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        std::fprintf(stderr, "CreateProcessA failed for '%s': err=%lu\n", cmd.c_str(), GetLastError());
        return false;
    }
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return exit_code == 0;
}

bool rewrite_ini_room(const std::string& ini_path, const std::string& new_room) {
    FILE* f = std::fopen(ini_path.c_str(), "rb");
    if (!f) return false;
    std::string content;
    char buf[4096];
    while (size_t n = std::fread(buf, 1, sizeof(buf), f)) {
        content.append(buf, n);
    }
    std::fclose(f);

    size_t pos = content.find("RoomCode=");
    if (pos == std::string::npos) return false;
    size_t eol = content.find('\n', pos);
    if (eol == std::string::npos) eol = content.size();
    std::string line_end = (eol > pos && content[eol - 1] == '\r') ? "\r" : "";
    content.replace(pos, eol - pos, "RoomCode=" + new_room + line_end);

    FILE* out = std::fopen(ini_path.c_str(), "wb");
    if (!out) return false;
    std::fwrite(content.data(), 1, content.size(), out);
    std::fclose(out);
    return true;
}

bool wait_friend_count_zero(
    const SteamApi& api,
    void* friends,
    const CallbackListener<PersonaStateChange_t>& persona_cb,
    uint64_t expected_sid,
    int timeout_ms = 10000
) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        api.RunCallbacks();
        int count = api.GetFriendCount(friends, k_EFriendFlagImmediate);
        bool saw_status_change = false;
        for (const auto& ev : persona_cb.events) {
            if (ev.m_ulSteamID == expected_sid && (ev.m_nChangeFlags & k_EPersonaChangeStatus) != 0) {
                saw_status_change = true;
                break;
            }
        }
        if (count == 0 && saw_status_change) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return false;
}

template <typename T>
bool wait_api_call(const SteamApi& api, void* utils, SteamAPICall_t call, T& out, int timeout_ms = 8000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        api.RunCallbacks();
        bool failed = false;
        if (api.IsAPICallCompleted(utils, call, &failed)) {
            if (failed) return false;
            bool res_failed = false;
            return api.GetAPICallResult(utils, call, &out, sizeof(T), T::k_iCallback, &res_failed) && !res_failed;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

uint64_t wait_for_friend(const SteamApi& api, void* friends, const char* expected_name, int timeout_ms = 10000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        api.RunCallbacks();
        int count = api.GetFriendCount(friends, k_EFriendFlagImmediate);
        for (int i = 0; i < count; ++i) {
            uint64_t fid = api.GetFriendByIndex(friends, i, k_EFriendFlagImmediate);
            const char* fname = api.GetFriendPersonaName(friends, fid);
            if (fname && std::strcmp(fname, expected_name) == 0) {
                return fid;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
    }
    return 0;
}

bool wait_for_message(const SteamApi& api, void* netmsg, const char* expected_text, uint64_t& out_sender, int timeout_ms = 10000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        api.RunCallbacks();
        SteamNetworkingMessage_t* msgs[4] = {};
        int n = api.ReceiveMessagesOnChannel(netmsg, 0, msgs, 4);
        for (int i = 0; i < n; ++i) {
            std::string body(static_cast<const char*>(msgs[i]->m_pData), msgs[i]->m_cbSize);
            uint64_t sender = msgs[i]->m_identityPeer.GetSteamID64();
            msgs[i]->Release();
            if (body == expected_text) {
                out_sender = sender;
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    std::string dll_path = "steam_api64.dll";
    std::string role = "host";
    bool expect_auto_accept = false;
    bool wait_disconnect = false;
    std::string switch_cmd;
    std::string leave_cmd;
    std::string switch_ini;
    std::string switch_room;
    std::string leave_room;

    for (int i = 1; i + 1 < argc; i += 2) {
        std::string k = argv[i];
        std::string v = argv[i + 1];
        if (k == "--dll") dll_path = v;
        else if (k == "--role") role = v;
        else if (k == "--expect-auto-accept") expect_auto_accept = (v == "1" || v == "true");
        else if (k == "--wait-disconnect") wait_disconnect = (v == "1" || v == "true");
        else if (k == "--switch-cmd") switch_cmd = v;
        else if (k == "--leave-cmd") leave_cmd = v;
        else if (k == "--switch-ini") switch_ini = v;
        else if (k == "--switch-room") switch_room = v;
        else if (k == "--leave-room") leave_room = v;
    }

    HMODULE mod = LoadLibraryA(dll_path.c_str());
    if (!mod) {
        std::fprintf(stderr, "[%s] Failed to LoadLibraryA(%s): err=%lu\n", role.c_str(), dll_path.c_str(), GetLastError());
        return 1;
    }

    SteamApi api;
    api.InitFlat = load_fn<FnInitFlat>(mod, "SteamAPI_InitFlat");
    api.RunCallbacks = load_fn<FnRunCallbacks>(mod, "SteamAPI_RunCallbacks");
    api.Shutdown = load_fn<FnShutdown>(mod, "SteamAPI_Shutdown");
    api.RegisterCallback = load_fn<FnRegisterCallback>(mod, "SteamAPI_RegisterCallback");
    api.UnregisterCallback = load_fn<FnUnregisterCallback>(mod, "SteamAPI_UnregisterCallback");
    api.SteamUser = load_fn<FnSteamUser>(mod, "SteamAPI_SteamUser_v023");
    api.GetSteamID = load_fn<FnGetSteamID>(mod, "SteamAPI_ISteamUser_GetSteamID");
    api.SteamUtils = load_fn<FnSteamUtils>(mod, "SteamAPI_SteamUtils_v010");
    api.GetAppID = load_fn<FnGetAppID>(mod, "SteamAPI_ISteamUtils_GetAppID");
    api.IsAPICallCompleted = load_fn<FnIsAPICallCompleted>(mod, "SteamAPI_ISteamUtils_IsAPICallCompleted");
    api.GetAPICallResult = load_fn<FnGetAPICallResult>(mod, "SteamAPI_ISteamUtils_GetAPICallResult");
    api.SteamFriends = load_fn<FnSteamFriends>(mod, "SteamAPI_SteamFriends_v017");
    api.GetPersonaName = load_fn<FnGetPersonaName>(mod, "SteamAPI_ISteamFriends_GetPersonaName");
    api.GetFriendCount = load_fn<FnGetFriendCount>(mod, "SteamAPI_ISteamFriends_GetFriendCount");
    api.GetFriendByIndex = load_fn<FnGetFriendByIndex>(mod, "SteamAPI_ISteamFriends_GetFriendByIndex");
    api.GetFriendPersonaName = load_fn<FnGetFriendPersonaName>(mod, "SteamAPI_ISteamFriends_GetFriendPersonaName");
    api.InviteUserToGame = load_fn<FnInviteUserToGame>(mod, "SteamAPI_ISteamFriends_InviteUserToGame");
    api.SteamMatchmaking = load_fn<FnSteamMatchmaking>(mod, "SteamAPI_SteamMatchmaking_v009");
    api.CreateLobby = load_fn<FnCreateLobby>(mod, "SteamAPI_ISteamMatchmaking_CreateLobby");
    api.RequestLobbyList = load_fn<FnRequestLobbyList>(mod, "SteamAPI_ISteamMatchmaking_RequestLobbyList");
    api.GetLobbyByIndex = load_fn<FnGetLobbyByIndex>(mod, "SteamAPI_ISteamMatchmaking_GetLobbyByIndex");
    api.JoinLobby = load_fn<FnJoinLobby>(mod, "SteamAPI_ISteamMatchmaking_JoinLobby");
    api.SetLobbyData = load_fn<FnSetLobbyData>(mod, "SteamAPI_ISteamMatchmaking_SetLobbyData");
    api.GetLobbyData = load_fn<FnGetLobbyData>(mod, "SteamAPI_ISteamMatchmaking_GetLobbyData");
    api.InviteUserToLobby = load_fn<FnInviteUserToLobby>(mod, "SteamAPI_ISteamMatchmaking_InviteUserToLobby");
    api.SteamNetworkingMessages = load_fn<FnSteamNetworkingMessages>(mod, "SteamAPI_SteamNetworkingMessages_SteamAPI_v002");
    api.SendMessageToUser = load_fn<FnSendMessageToUser>(mod, "SteamAPI_ISteamNetworkingMessages_SendMessageToUser");
    api.ReceiveMessagesOnChannel = load_fn<FnReceiveMessagesOnChannel>(mod, "SteamAPI_ISteamNetworkingMessages_ReceiveMessagesOnChannel");
    api.AcceptSessionWithUser = load_fn<FnAcceptSessionWithUser>(mod, "SteamAPI_ISteamNetworkingMessages_AcceptSessionWithUser");

    SteamErrMsg err{};
    if (api.InitFlat(&err) != k_ESteamAPIInitResult_OK) {
        std::fprintf(stderr, "[%s] SteamAPI_InitFlat failed: %s\n", role.c_str(), err);
        return 1;
    }

    void* user = api.SteamUser();
    void* utils = api.SteamUtils();
    void* friends = api.SteamFriends();
    void* mm = api.SteamMatchmaking();
    void* netmsg = api.SteamNetworkingMessages();

    uint32_t appid = api.GetAppID(utils);
    uint64_t my_sid = api.GetSteamID(user);
    const char* my_name = api.GetPersonaName(friends);
    std::printf("[%s] Init OK: AppID=%u, SteamID=%llu, Name=%s\n",
                role.c_str(), appid, static_cast<unsigned long long>(my_sid), my_name ? my_name : "");

    if (appid != 1966720) {
        std::fprintf(stderr, "[%s] Expected AppID 1966720, got %u\n", role.c_str(), appid);
        return 1;
    }

    CallbackListener<PersonaStateChange_t> persona_cb;
    CallbackListener<LobbyInvite_t> lobby_invite_cb;
    CallbackListener<GameLobbyJoinRequested_t> lobby_join_cb;
    CallbackListener<GameRichPresenceJoinRequested_t> rich_join_cb;
    api.RegisterCallback(&persona_cb, PersonaStateChange_t::k_iCallback);
    api.RegisterCallback(&lobby_invite_cb, LobbyInvite_t::k_iCallback);
    api.RegisterCallback(&lobby_join_cb, GameLobbyJoinRequested_t::k_iCallback);
    api.RegisterCallback(&rich_join_cb, GameRichPresenceJoinRequested_t::k_iCallback);

    if (role == "host") {
        SteamAPICall_t create_call = api.CreateLobby(mm, k_ELobbyTypePublic, 4);
        LobbyCreated_t created{};
        if (!wait_api_call(api, utils, create_call, created)) {
            std::fprintf(stderr, "[host] CreateLobby failed or timed out\n");
            return 1;
        }
        if (created.m_eResult != k_EResultOK || created.m_ulSteamIDLobby == 0) {
            std::fprintf(stderr, "[host] CreateLobby bad result=%d lobby=%llu\n",
                         created.m_eResult, static_cast<unsigned long long>(created.m_ulSteamIDLobby));
            return 1;
        }
        api.SetLobbyData(mm, created.m_ulSteamIDLobby, "name", "Alice Crew");
        std::printf("[host] Lobby created: %llu (name=Alice Crew)\n",
                    static_cast<unsigned long long>(created.m_ulSteamIDLobby));

        uint64_t bob_sid = wait_for_friend(api, friends, "Bob", 18000);
        if (bob_sid == 0) {
            std::fprintf(stderr, "[host] Timed out waiting for Bob in ISteamFriends\n");
            return 1;
        }
        std::printf("[host] Friend discovered: Bob (%llu)\n", static_cast<unsigned long long>(bob_sid));

        bool invited = api.InviteUserToLobby(mm, created.m_ulSteamIDLobby, bob_sid);
        std::printf("[host] InviteUserToLobby(Bob) -> %s\n", invited ? "true" : "false");
        bool game_invited = api.InviteUserToGame(friends, bob_sid, "+connect_ship_test");
        std::printf("[host] InviteUserToGame(Bob) -> %s\n", game_invited ? "true" : "false");

        SteamNetworkingIdentity bob_id{};
        bob_id.SetSteamID64(bob_sid);
        api.AcceptSessionWithUser(netmsg, bob_id);

        uint64_t sender = 0;
        if (!wait_for_message(api, netmsg, "HELLO_FROM_BOB", sender, 12000)) {
            std::fprintf(stderr, "[host] Timed out waiting for HELLO_FROM_BOB\n");
            return 1;
        }
        std::printf("[host] Received HELLO_FROM_BOB from %llu\n", static_cast<unsigned long long>(sender));

        const char* reply = "WELCOME_TO_SHIP";
        EResult sres = api.SendMessageToUser(
            netmsg, bob_id, reply, static_cast<uint32_t>(std::strlen(reply)),
            k_nSteamNetworkingSend_Reliable, 0);
        if (sres != k_EResultOK) {
            std::fprintf(stderr, "[host] SendMessageToUser failed: %d\n", sres);
            return 1;
        }
        for (int i = 0; i < 20; ++i) {
            api.RunCallbacks();
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        std::printf("[host] Sent WELCOME_TO_SHIP.\n");

        if (wait_disconnect) {
            if (!wait_friend_count_zero(api, friends, persona_cb, bob_sid, 12000)) {
                std::fprintf(stderr, "[host] Timed out waiting for Bob disconnect / PersonaStateChange_t\n");
                return 1;
            }
            std::printf("[host] Verified Bob disconnect and PersonaStateChange_t.\n");
        }
        std::printf("[host] Done!\n");
    } else {
        if (!switch_cmd.empty() || (!switch_ini.empty() && !switch_room.empty())) {
            for (int i = 0; i < 25; ++i) {
                api.RunCallbacks();
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
            }
            int initial_friends = api.GetFriendCount(friends, k_EFriendFlagImmediate);
            if (initial_friends != 0) {
                std::fprintf(stderr, "[guest] Expected 0 friends in initial room, got %d\n", initial_friends);
                return 1;
            }
            std::printf("[guest] Verified initial room isolation (0 friends). Switching room live...\n");
            if (!switch_cmd.empty()) {
                if (!run_external_command(switch_cmd)) {
                    std::fprintf(stderr, "[guest] switch command failed: %s\n", switch_cmd.c_str());
                    return 1;
                }
            } else if (!rewrite_ini_room(switch_ini, switch_room)) {
                std::fprintf(stderr, "[guest] failed to rewrite INI %s\n", switch_ini.c_str());
                return 1;
            }
        }

        uint64_t alice_sid = wait_for_friend(api, friends, "Alice", 15000);
        if (alice_sid == 0) {
            std::fprintf(stderr, "[guest] Timed out waiting for Alice in ISteamFriends\n");
            return 1;
        }
        bool saw_alice_persona = false;
        auto persona_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1000);
        while (std::chrono::steady_clock::now() < persona_deadline && !saw_alice_persona) {
            api.RunCallbacks();
            for (const auto& ev : persona_cb.events) {
                if (ev.m_ulSteamID == alice_sid) {
                    saw_alice_persona = true;
                    break;
                }
            }
            if (!saw_alice_persona) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
        if (!saw_alice_persona) {
            std::fprintf(stderr, "[guest] Expected PersonaStateChange_t for Alice (%llu)\n",
                         static_cast<unsigned long long>(alice_sid));
            return 1;
        }
        std::printf("[guest] Friend discovered: Alice (%llu) with PersonaStateChange_t\n",
                    static_cast<unsigned long long>(alice_sid));

        if (expect_auto_accept) {
            auto inv_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (std::chrono::steady_clock::now() < inv_deadline) {
                api.RunCallbacks();
                if (!lobby_join_cb.events.empty() && !rich_join_cb.events.empty()) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            if (lobby_join_cb.events.empty()) {
                std::fprintf(stderr, "[guest] Timed out waiting for GameLobbyJoinRequested_t (AutoAcceptInvites)\n");
                return 1;
            }
            if (rich_join_cb.events.empty()) {
                std::fprintf(stderr, "[guest] Timed out waiting for GameRichPresenceJoinRequested_t (AutoAcceptInvites)\n");
                return 1;
            }
            if (std::strcmp(rich_join_cb.events.front().m_rgchConnect, "+connect_ship_test") != 0) {
                std::fprintf(stderr, "[guest] Unexpected connect string '%s'\n",
                             rich_join_cb.events.front().m_rgchConnect);
                return 1;
            }
            std::printf("[guest] AutoAcceptInvites verified: GameLobbyJoinRequested_t(lobby=%llu) & GameRichPresenceJoinRequested_t('%s')\n",
                        static_cast<unsigned long long>(lobby_join_cb.events.front().m_steamIDLobby.ConvertToUint64()),
                        rich_join_cb.events.front().m_rgchConnect);
        }

        uint64_t found_lobby = 0;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (std::chrono::steady_clock::now() < deadline && found_lobby == 0) {
            SteamAPICall_t list_call = api.RequestLobbyList(mm);
            LobbyMatchList_t list_res{};
            if (wait_api_call(api, utils, list_call, list_res, 3000) && list_res.m_nLobbiesMatching > 0) {
                found_lobby = api.GetLobbyByIndex(mm, 0);
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        if (found_lobby == 0) {
            std::fprintf(stderr, "[guest] RequestLobbyList found 0 lobbies\n");
            return 1;
        }
        if (expect_auto_accept &&
            lobby_join_cb.events.front().m_steamIDLobby.ConvertToUint64() != found_lobby) {
            std::fprintf(stderr, "[guest] GameLobbyJoinRequested_t lobby mismatch\n");
            return 1;
        }

        SteamAPICall_t join_call = api.JoinLobby(mm, found_lobby);
        LobbyEnter_t entered{};
        if (!wait_api_call(api, utils, join_call, entered) ||
            entered.m_EChatRoomEnterResponse != k_EChatRoomEnterResponseSuccess) {
            std::fprintf(stderr, "[guest] JoinLobby failed\n");
            return 1;
        }
        const char* lname = api.GetLobbyData(mm, found_lobby, "name");
        std::printf("[guest] Joined lobby %llu (name=%s)\n",
                    static_cast<unsigned long long>(found_lobby), lname ? lname : "");
        if (!lname || std::strcmp(lname, "Alice Crew") != 0) {
            std::fprintf(stderr, "[guest] Expected lobby name 'Alice Crew', got '%s'\n", lname ? lname : "");
            return 1;
        }

        SteamNetworkingIdentity alice_id{};
        alice_id.SetSteamID64(alice_sid);
        api.AcceptSessionWithUser(netmsg, alice_id);

        const char* hello = "HELLO_FROM_BOB";
        EResult sres = api.SendMessageToUser(
            netmsg, alice_id, hello, static_cast<uint32_t>(std::strlen(hello)),
            k_nSteamNetworkingSend_Reliable, 0);
        if (sres != k_EResultOK) {
            std::fprintf(stderr, "[guest] SendMessageToUser failed: %d\n", sres);
            return 1;
        }

        uint64_t sender = 0;
        if (!wait_for_message(api, netmsg, "WELCOME_TO_SHIP", sender, 12000)) {
            std::fprintf(stderr, "[guest] Timed out waiting for WELCOME_TO_SHIP\n");
            return 1;
        }
        std::printf("[guest] Received WELCOME_TO_SHIP from %llu.\n",
                    static_cast<unsigned long long>(sender));

        if (!leave_cmd.empty() || (!switch_ini.empty() && !leave_room.empty())) {
            persona_cb.events.clear();
            if (!leave_cmd.empty()) {
                if (!run_external_command(leave_cmd)) {
                    std::fprintf(stderr, "[guest] leave command failed: %s\n", leave_cmd.c_str());
                    return 1;
                }
            } else if (!rewrite_ini_room(switch_ini, leave_room)) {
                std::fprintf(stderr, "[guest] failed to rewrite INI %s\n", switch_ini.c_str());
                return 1;
            }
            if (!wait_friend_count_zero(api, friends, persona_cb, alice_sid, 10000)) {
                std::fprintf(stderr, "[guest] Timed out waiting for live room leave (Alice offline)\n");
                return 1;
            }
            std::printf("[guest] Verified live room leave (Alice offline, friends=0).\n");
        }
        std::printf("[guest] Done!\n");
    }

    api.UnregisterCallback(&rich_join_cb);
    api.UnregisterCallback(&lobby_join_cb);
    api.UnregisterCallback(&lobby_invite_cb);
    api.UnregisterCallback(&persona_cb);
    api.Shutdown();
    return 0;
}
