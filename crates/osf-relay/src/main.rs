use clap::Parser;
use osf_relay::{room, signaling, udp_relay};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "osf-relay", about = "OpenSpaceFix signaling and UDP fallback relay")]
struct RelayArgs {
    #[arg(long, default_value = "0.0.0.0")]
    bind: IpAddr,
    #[arg(long, default_value_t = 39660)]
    signal_port: u16,
    #[arg(long, default_value_t = 39661)]
    relay_port: u16,
    /// Optional JSON file path to persist Permanent Room owner_pubkey & co-host bindings across restarts (or OSF_RELAY_OWNERSHIP_STORE env var)
    #[arg(long)]
    ownership_store: Option<PathBuf>,
    /// Optional PEM TLS certificate chain path for TCP signaling (or OSF_RELAY_TLS_CERT env var)
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// Optional PEM TLS private key path for TCP signaling (or OSF_RELAY_TLS_KEY env var)
    #[arg(long)]
    tls_key: Option<PathBuf>,
    /// Require Ed25519 owner_pubkey binding for all newly created/reserved rooms (or OSF_RELAY_REQUIRE_OWNER_PUBKEY=1)
    #[arg(long)]
    require_owner_pubkey: bool,
    /// Allow peers to bind/migrate UDP relay addresses from a different IP than their TCP signaling connection
    #[arg(long)]
    allow_cross_ip_udp: bool,
    /// Allow plaintext (non-TLS) TCP signaling on a non-loopback bind address (or OSF_RELAY_ALLOW_PLAINTEXT=1)
    #[arg(long)]
    allow_plaintext: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let args = RelayArgs::parse();
    let registry = room::new_registry();
    let store_path = args.ownership_store.or_else(|| {
        std::env::var_os("OSF_RELAY_OWNERSHIP_STORE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let store = match store_path {
        Some(path) => {
            info!("Loading room ownership store from {}", path.display());
            Some(room::OwnershipStore::load_into_registry(path, &registry).await?)
        }
        None => None,
    };

    let require_owner_pubkey = args.require_owner_pubkey
        || std::env::var("OSF_RELAY_REQUIRE_OWNER_PUBKEY")
            .ok()
            .is_some_and(|v| {
                let low = v.trim().to_ascii_lowercase();
                low == "1" || low == "true" || low == "yes"
            });
    if require_owner_pubkey {
        info!("Enforcing owner_pubkey binding for new/reserved rooms (--require-owner-pubkey)");
    }

    let allow_plaintext = args.allow_plaintext
        || std::env::var("OSF_RELAY_ALLOW_PLAINTEXT")
            .ok()
            .is_some_and(|v| {
                let low = v.trim().to_ascii_lowercase();
                low == "1" || low == "true" || low == "yes"
            });

    let tls_cert = args.tls_cert.or_else(|| {
        std::env::var_os("OSF_RELAY_TLS_CERT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let tls_key = args.tls_key.or_else(|| {
        std::env::var_os("OSF_RELAY_TLS_KEY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let tls_acceptor = match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            info!("Enabling TLS on signaling listener using {}", cert.display());
            Some(signaling::load_tls_acceptor(&cert, &key)?)
        }
        (None, None) => {
            if !args.bind.is_loopback() && !allow_plaintext {
                anyhow::bail!(
                    "refusing to start plaintext osf-relay on non-loopback address '{}'; configure --tls-cert/--tls-key, bind to 127.0.0.1, or pass --allow-plaintext",
                    args.bind
                );
            }
            warn!("TLS not configured (--tls-cert/--tls-key omitted); TCP signaling is running in PLAINTEXT mode");
            None
        }
        _ => {
            anyhow::bail!("both --tls-cert and --tls-key must be provided together");
        }
    };

    let signal_addr = SocketAddr::new(args.bind, args.signal_port);
    let relay_addr = SocketAddr::new(args.bind, args.relay_port);
    let sig_opts = signaling::SignalingOptions {
        require_owner_pubkey,
    };

    let udp_opts = udp_relay::UdpRelayOptions {
        allow_cross_ip_udp: args.allow_cross_ip_udp,
    };

    tokio::try_join!(
        signaling::run_signaling_server_with_options(
            signal_addr,
            registry.clone(),
            store,
            tls_acceptor,
            sig_opts,
        ),
        udp_relay::run_udp_relay_with_options(relay_addr, registry, udp_opts),
    )?;

    Ok(())
}
