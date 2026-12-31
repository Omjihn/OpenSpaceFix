# Getting Started with OpenSpaceFix

Welcome! **OpenSpaceFix** lets you play multiplayer games, share local apps/services, and send large files directly with friends — **no accounts, no subscriptions, and no port forwarding required**.

Pick the scenario that matches what you want to do:

| What do you want to do? | Time | Needs Admin? | Jump to |
| :--- | :---: | :---: | :--- |
| **Play a Steam co-op game with friends** (e.g. *Lethal Company*, *Ale & Tale Tavern*) | ~2 min | No | [Use Case 1](#1-play-steam-co-op-games-with-friends) |
| **Play Minecraft "Open to LAN" or LAN-only games online** | ~2 min | One-time opt-in | [Use Case 2](#2-play-minecraft-open-to-lan-or-lan-only-games-online) |
| **Send big files or modpacks straight to a friend (E2EE)** | ~1 min | **No (NO-TUN)** | [Use Case 3](#3-send-large-files-or-modpacks-to-friends-no-admin-needed) |
| **Share your local Ollama AI, Jellyfin, or Home NAS** | ~3 min | One-time opt-in | [Use Case 4](#4-share-local-ollama-jellyfin-or-a-home-nas-with-friends) |
| **Create a private, permanent friend-group room** | ~2 min | Optional | [Use Case 5](#5-set-up-a-permanent-private-room-for-your-friend-group) |

---

## First-Time Setup (30 Seconds)

1. **Download** the latest release for Windows or Linux from the [Releases page](https://github.com/Omjihn/OpenSpaceFix/releases) and extract it anywhere (it's portable — no installer).
2. **Launch `openspacefix-gui`** (run as a normal user — never as Administrator).
3. On the **ROOM** tab, set your **Player Name** at the bottom and click **Save**.

> [!TIP]
> **Quick check:** Open the **NET** tab and click **DIAGNOSE NAT**. If you see `CONE NAT (P2P OK)` or `IPv6: READY`, your friends can connect directly peer-to-peer with the lowest possible ping.

---

## 1. Play Steam Co-op Games with Friends

*Best for: Steamworks P2P co-op games when Steam is down, offline, or you want portable/preserved LAN+internet play.*

### Step-by-Step (GUI)
1. **Create a Room (Host):**
   - Go to the **ROOM** tab and click **HOST QUICK ROOM**.
   - Click **COPY LINK** (or **COPY** for the short code) and send it to your friends.
2. **Join the Room (Friends):**
   - Open `openspacefix-gui`, go to the **ROOM** tab, and click **PASTE & JOIN** (or type the room code and click **JOIN ROOM**).
   - Once connected, click **USE FOR GAMES** so your patched games target this room.
3. **Patch the Game (Everyone):**
   - Switch to the **GAMES** tab and click **SCAN LIBRARIES** (it detects Steam, Epic/Heroic, and custom folders).
   - Select your game from the left list and click **PATCH**.
   - *(Your original `steam_api64.dll` is backed up automatically — click **UNPATCH** or **REVERT ALL** anytime to restore it cleanly.)*
4. **Play:**
   - Click **LAUNCH** right from OpenSpaceFix.
   - Peers in your room automatically appear in your in-game friends/invite list.

> [!NOTE]
> Some games expose their lobby before the host finishes loading (e.g., *Ale & Tale Tavern*). In **CONFIG → Steamworks & Presence**, you can pick a timing preset like `SLOW HOST (3s / 5s × 3)` for automatic invite retries.

---

## 2. Play Minecraft "Open to LAN" or LAN-Only Games Online

*Best for: Minecraft LAN worlds, Terraria, Factorio, Valheim, or classic LAN-only games — without touching your router.*

### Step-by-Step (GUI)
1. **Join the same Room** on the **ROOM** tab (Host clicks **HOST QUICK ROOM** and shares the code; friends join it).
2. **Enable Virtual LAN:**
   - In the active room header, select the preset dropdown (e.g., **`Minecraft LAN`** or **`General LAN (Allow All)`**).
   - Click **START VLAN**.
   - *(First time only: OpenSpaceFix will ask permission to install its tiny on-demand Virtual LAN service so it can create the `10.66.0.0/24` virtual adapter without ever running the GUI as Admin.)*
3. **Approve your friend** if Host Approval is enabled.
4. **Play:**
   - In Minecraft, the host opens their world and clicks **Esc → Open to LAN**.
   - Friends open **Multiplayer** — the LAN world appears automatically (or connect directly to the host's virtual IP shown next to their name in the **PEERS** list, e.g. `10.66.0.1`).

<details>
<summary>CLI equivalent</summary>

```bash
# Both players (serverless P2P via IPv6 + IPv4 STUN)
osf-vlan --room A3F91C --signal public --preset minecraft
```
</details>

---

## 3. Send Large Files or Modpacks to Friends (No Admin Needed)

*Best for: Sending multi-GB modpacks, game saves, videos, or folders directly peer-to-peer with end-to-end encryption — no cloud upload limits and no Virtual LAN driver needed.*

### Step-by-Step (GUI)
1. **Join the same Room** with your friend on the **ROOM** tab.
2. Click **START FILE SHARE (NO TUN)** — this runs entirely in userspace with **zero Admin/UAC prompts**.
3. **Approve the peer** when prompted, then **drag and drop** any file or folder straight onto the room window (or click the send button next to their name in **PEERS**).
4. Your friend accepts the transfer — OpenSpaceFix streams it directly peer-to-peer with **SHA-256 verification** and **diff-sync** (so updating a huge modpack only sends changed chunks).

---

## 4. Share Local Ollama, Jellyfin, or a Home NAS with Friends

*Best for: Letting a friend use your local AI model (`Ollama` on `127.0.0.1:11434`), stream from your `Jellyfin` server, or access a home NAS folder (`192.168.1.50:445`) — without exposing anything to the public internet or forwarding ports.*

### Step-by-Step (GUI)
1. Create a **Permanent Room** with a passphrase + allowlist (see [Use Case 5](#5-set-up-a-permanent-private-room-for-your-friend-group)) and click **START VLAN**.
2. Click **LAN BRIDGE...** in the room header and add a bridge rule:
   - **Local Ollama:** target `127.0.0.1`, TCP port `11434`, virtual port `11434` (you don't even need to change `OLLAMA_HOST`).
   - **Home NAS / Jellyfin:** target your LAN device IP (e.g., `192.168.1.50`), TCP port `445` or `8096`, restricted strictly to specific approved peer keys.
3. Your approved friend simply connects to your **Virtual IP** (e.g., `http://10.66.0.1:11434` or `http://10.66.0.1:8096`).

<details>
<summary>CLI equivalent</summary>

```bash
osf-vlan --room HOMELAB2026ABCDEF --signal public \
  --passphrase "strong-room-secret" \
  --bridge-rule "Ollama|127.0.0.1|tcp|11434|11434|any" \
  --bridge-rule "Home NAS|192.168.1.50|tcp|445|445|<FRIEND_PUBKEY_HEX>"
```
</details>

---

## 5. Set Up a Permanent Private Room for Your Friend Group

*Best for: A recurring group of friends who want a saved, encrypted room that remembers everyone's keys.*

1. On the **ROOM** tab, click **+ NEW PERMANENT ROOM**.
2. Give it a name (e.g., `FRIDAY-COOP`), set a **Passphrase** (enables ChaCha20 end-to-end encryption), and optionally enable **Allowlist** + **Host Approval** so only trusted friends' Ed25519 keys can enter.
3. Click **COPY LINK** to share the `osf://join/...` invite link with your friends (the passphrase is never leaked inside the link).
4. Next time you launch OpenSpaceFix, your room is waiting under **SAVED PERMANENT ROOMS** — one click to **CONNECT** (or enable auto-connect on startup!).

---

## Next Steps & Deep Dives

- **Virtual LAN, Presets & Firewall Rules:** [`docs/VIRTUAL_LAN.md`](./VIRTUAL_LAN.md)
- **Game Patching & Compatibility:** [`docs/PATCHING.md`](./PATCHING.md)
- **Self-Hosting Your Own Relay (`osf-relay`):** [`docs/RELAY_HOSTING.md`](./RELAY_HOSTING.md)
- **Full Technical Architecture:** [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md)
