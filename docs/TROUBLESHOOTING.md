# Troubleshooting & FAQ

Quick fixes for the most common issues when setting up OpenSpaceFix or `osf-vlan`.

---

## 1. My friend can't connect or see my lobby

Open the **NET** tab in `openspacefix-gui` and click **DIAGNOSE NAT** (or run `openspacefix diagnose`):

- **`CONE NAT (P2P OK)` or `IPv6: READY`** — Direct P2P should work without a relay. Check that:
  - Both players are in the **exact same room code** (click **USE FOR GAMES** on the active room if playing a Steamworks game).
  - If using Virtual LAN, both players clicked **START VLAN** and the host **approved** the joining peer.
  - Windows Firewall isn't silently blocking the game executable or `osf-vlan`.
- **`SYMMETRIC NAT (RELAY NEEDED)` (and no IPv6)** — Your ISP uses Symmetric NAT or IPv4 CGNAT (common on mobile hotspots and some fiber ISPs):
  - Make sure **Enable IPv6 Direct P2P** is checked in **CONFIG → General & Network** (many CGNAT ISPs still provide direct public IPv6!).
  - Otherwise, configure a self-hosted `osf-relay` server in **CONFIG → Relay Server** (see [`RELAY_HOSTING.md`](./RELAY_HOSTING.md)).

---

## 2. Windows Defender / SmartScreen flagged OpenSpaceFix or `steam_api64.dll`

Because OpenSpaceFix is an independent open-source project without an expensive EV code-signing certificate, Windows SmartScreen or antivirus heuristics may occasionally flag `openspacefix-gui.exe` or the replacement `steam_api64.dll` wrapper.

- Always download binaries only from the official GitHub Releases page (or build from source via `cargo build --workspace --release` and `python tools/build_all.py`).
- If Defender quarantines the wrapper DLL inside a game folder, restore it or add an exclusion for your OpenSpaceFix folder, then re-patch the game.

---

## 3. Auto-invite fires too early / friend gets "Failed to join lobby"

Some Steamworks games expose their lobby handle a few seconds before the host finishes loading the level (for example, *Ale & Tale Tavern*).

- Open **CONFIG → General & Network → Steamworks & Presence**.
- Enable **Auto-send Steam invites** and click a timing preset such as **`SLOW HOST (3s / 5s × 3)`** (waits 3 seconds before inviting, then retries up to 3 times every 5 seconds).
- You can also set per-game timing overrides in the **GAMES** tab via **`[CUSTOM]`**.

---

## 4. Virtual LAN won't start (`START VLAN` fails or Wintun missing)

- **Windows:**
  - Go to **CONFIG → VLAN Service** to check whether the optional on-demand service (`OpenSpaceFixVlan`) and `wintun.dll` are installed.
  - Never run `openspacefix-gui.exe` itself as Administrator — use the built-in opt-in installer (`[INSTALL SERVICE]`), which isolates elevated TUN access to the on-demand service.
  - If you only want to send files/modpacks to friends, you don't need Virtual LAN at all — click **`START FILE SHARE (NO TUN)`** instead.
- **Linux:**
  - Ensure `osf-vlan` has `CAP_NET_ADMIN`:
    ```bash
    sudo setcap cap_net_admin+ep /usr/local/lib/openspacefix/osf-vlan
    ```
  - Make sure `/dev/net/tun` exists (`ls -l /dev/net/tun`).

---

## 5. A Steam game update broke my patch — how do I fix or revert it?

OpenSpaceFix tracks file hashes in a patch manifest so it **never overwrites a newer Steam-updated `steam_api64.dll`** with an outdated backup:

- Open the **GAMES** tab and look for any game flagged under **`ISSUES`**.
- Click **UNPATCH** (or **REVERT ALL**) to cleanly remove OpenSpaceFix files while preserving newer Steam updates.
- Click **PATCH** again to re-apply OpenSpaceFix cleanly on top of the updated game.

---

## 6. Minecraft "Open to LAN" world doesn't show up for friends

1. Confirm both players are connected to the same Room and **START VLAN** is green (`RUNNING`).
2. Confirm the Virtual LAN preset is set to **`Minecraft LAN`** or **`General LAN (Allow All)`** (not `File Transfer Only`).
3. If LAN discovery still takes a moment, click **Direct Connection** in Minecraft Multiplayer and type `<HOST_VIRTUAL_IP>:<LAN_PORT>` (for example `10.66.0.1:54321` — the host's virtual IP is shown next to their name in **PEERS**, and Minecraft prints the port in chat when you click *Open to LAN*).

---

## Still Stuck?

1. Open the **CONSOLE ▲** drawer at the bottom of `openspacefix-gui` and click **COPY** (redact any personal public IP if present).
2. Open a **[Bug Report](https://github.com/Omjihn/OpenSpaceFix/issues/new?template=bug_report.yml)** with your OS, NAT diagnosis, and the console log.
