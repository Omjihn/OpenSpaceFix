# Community Relay Hosting Guide (`osf-relay`)

By default, OpenSpaceFix uses serverless STUN P2P + public MQTT signaling (`auto` mode). When players are behind symmetric/CGNAT routers where direct UDP hole-punching fails, self-hosting `osf-relay` on a small VPS provides low-latency TCP signaling and UDP packet forwarding.

## Ports & Firewall

Open these ports on your VPS firewall (`ufw`, `iptables`, or cloud security group):

| Port | Protocol | Purpose |
|---|---|---|
| `39660` | TCP | Room signaling & peer coordination (`--signal-port`) |
| `39661` | UDP | Fallback UDP packet relay (`--relay-port`) |

Example with `ufw`:
```bash
sudo ufw allow 39660/tcp
sudo ufw allow 39661/udp
```

## Option 1: Docker Compose (Recommended)

From the repository root:
```bash
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml logs -f
```

## Option 2: Native Linux + `systemd`

1. Build `osf-relay`:
   ```bash
   cargo build --release -p osf-relay
   sudo install -m 0755 target/release/osf-relay /usr/local/bin/osf-relay
   ```
2. Create a service user and install the unit file:
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin osf
   sudo cp deploy/osf-relay.service /etc/systemd/system/osf-relay.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now osf-relay
   sudo systemctl status osf-relay
   ```

## TLS & Certificate Pinning (Recommended / Default)

Non-loopback clients default to TLS (`tls://`) when connecting to a bare `<VPS_HOST>:39660` signaling endpoint, and reject explicit unencrypted `tcp://` / `mqtt://` connections to non-loopback hosts unless `?insecure=1` (or `AllowInsecureSignaling = true`) is explicitly set.

1. Generate a self-signed certificate and compute its SHA-256 leaf DER fingerprint:
   ```bash
   openssl req -x509 -newkey rsa:4096 -nodes \
     -keyout /etc/osf-relay/relay.key \
     -out /etc/osf-relay/relay.crt \
     -days 365 -subj "/CN=<VPS_HOST>"
   openssl x509 -in /etc/osf-relay/relay.crt -outform der | sha256sum
   ```
2. Start `osf-relay` with TLS, persistent room ownership, and strict owner enforcement (recommended for private relays to prevent squatting and idle room enumeration):
   ```bash
   osf-relay \
     --tls-cert /etc/osf-relay/relay.crt \
     --tls-key /etc/osf-relay/relay.key \
     --ownership-store /var/lib/osf-relay/owners.json \
     --require-owner-pubkey
   ```
   (Environment equivalent: `OSF_RELAY_REQUIRE_OWNER_PUBKEY=1`.)

## Connecting Clients (`openspacefix.ini` / CLI)

Point players to your VPS using TLS with certificate pinning:
```powershell
openspacefix patch "<GAME_DIR>" --signal "tls://<VPS_HOST>:39660?pin=<64-HEX-SHA256>" --relay <VPS_HOST>:39661
```

Or in `openspacefix.ini`:
```ini
[Networking]
Mode = auto
SignalingServer = tls://<VPS_HOST>:39660?pin=<64-HEX-SHA256>
RelayServer = <VPS_HOST>:39661
```

You can verify relay latency and packet loss between two players using a 16-char room code (the default length):
```powershell
openspacefix benchmark --listen --room A3F91C7B2E4D8K6M --relay <VPS_HOST>:39661
openspacefix benchmark --room A3F91C7B2E4D8K6M --relay <VPS_HOST>:39661 --count 50
```
