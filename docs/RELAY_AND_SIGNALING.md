# Signaling & Relay Protocol (`osf-relay`)

The `osf-relay` crate is a lightweight, self-hostable Rust server built on `tokio`. It enables internet-wide multiplayer without Steam by coordinating NAT hole punching and acting as a UDP relay fallback when direct P2P is blocked (e.g., Symmetric NAT or 5G CGNAT).

---

## 1. Two-Port Design

| Port (Default) | Protocol | Purpose |
|---|---|---|
| `39660` | TCP / WebSocket | **Signaling:** Room creation, room-code joining, ICE/STUN candidate exchange |
| `39661` | UDP | **Packet Relay:** Forwards encrypted GNS game packets if direct P2P fails |

---

## 2. Connection Flow

```mermaid
sequenceDiagram
    participant A as Peer A (Host)
    participant S as osf-relay (TCP :39660)
    participant R as osf-relay (UDP :39661)
    participant B as Peer B (Guest)

    A->>S: create_room
    S-->>A: room_created (code: "A3F91C", peer_id)
    B->>S: join_room ("A3F91C")
    S-->>A: peer_joined (B's peer_id)
    A<<->>S: Exchange STUN/ICE candidates
    B<<->>S: Exchange STUN/ICE candidates

    Note over A,B: Attempt Direct P2P Hole Punch
    alt Hole Punch Succeeds (~80%)
        A<<->>B: Direct encrypted UDP (GNS)
    else Hole Punch Fails (CGNAT / Symmetric NAT)
        A->>R: [A3F91C][peer_A][GNS payload]
        R->>B: [peer_A][GNS payload]
        B->>R: [A3F91C][peer_B][GNS payload]
        R->>A: [peer_B][GNS payload]
    end
```

---

## 3. UDP Relay Packet Framing

To keep forwarding sub-millisecond and stateless per packet, the relay inspects only a 14-byte header:

```text
+------------------+------------------+-----------------------------------+
| Room Code (6 B)  | Peer ID (8 B)    | Encrypted GNS Payload (N bytes)   |
+------------------+------------------+-----------------------------------+
```

- The server **never decrypts** the game payload (already encrypted by GameNetworkingSockets using AES-GCM-256).
- On receipt, `osf-relay` updates the sender's `(IP, port)` in the room table and forwards `[Sender Peer ID (8 B)][Payload]` to every other peer in that room.
- **Privacy:** In relay mode, peers never learn each other's real IP addresses.

---

## 4. Self-Hosting

Anyone can host a private relay for their friend group on a cheap VPS or a home machine with port `39660/tcp` and `39661/udp` forwarded:

```bash
# Run relay server
osf-relay --bind 0.0.0.0 --signal-port 39660 --relay-port 39661
```

Clients point to it in `openspacefix.ini`:

```ini
[Networking]
Mode=auto                        # auto | p2p_only | relay_only | steam_sdr | lan
SignalingServer=wss://relay.example.com:39660
RelayServer=relay.example.com:39661
StunServers=stun.l.google.com:19302,stun.cloudflare.com:3478
```
