mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "openspacefix",
    about = "Open-source multiplayer preservation & P2P Steamworks wrapper CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Diagnose NAT type, CGNAT / mobile carrier risk, and P2P viability
    Diagnose {
        #[arg(long, default_value = "stun.l.google.com:19302,stun.cloudflare.com:3478")]
        stun: String,
    },
    /// Patch a game directory with OpenSpaceFix config and wrapper DLL/.so
    Patch {
        game_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        appid: u32,
        #[arg(long, default_value = "Unknown Game")]
        name: String,
        #[arg(long, default_value = "auto")]
        mode: String,
        #[arg(long, default_value_t = 480)]
        tunnel_appid: u32,
        #[arg(long)]
        room: Option<String>,
        #[arg(long)]
        player_name: Option<String>,
        #[arg(long)]
        steam_id: Option<u64>,
        #[arg(long)]
        signal: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        auto_accept_invites: bool,
        #[arg(long)]
        auto_send_invites: bool,
        /// Optional delay (ms, 0..=60000) before auto-sending / auto-accepting Steam invites
        #[arg(long, default_value_t = 0)]
        auto_invite_delay_ms: u32,
        /// Optional cooldown (ms, 0..=120000) between invite retries / duplicate auto-accepts
        #[arg(long, default_value_t = 0)]
        auto_invite_retry_cooldown_ms: u32,
        /// Optional maximum host auto-send retries (0..=10; requires retry cooldown > 0)
        #[arg(long, default_value_t = 0)]
        auto_invite_max_retries: u32,
        /// Use gbe_fork api_experimental wrapper with Shift+Tab in-game overlay
        #[arg(long)]
        experimental: bool,
        #[arg(long)]
        wrapper: Option<PathBuf>,
        /// Optional path to a local user-supplied handler JSON (<appid>.json, epic_<id>.json, or dir_<folder>.json)
        #[arg(long)]
        handler: Option<PathBuf>,
        /// Optional Epic AppName / external game ID for non-Steam handler auto-discovery
        #[arg(long)]
        external_id: Option<String>,
        /// Acknowledge unverified-risk warning and apply local handler non-interactively
        #[arg(long)]
        allow_unverified_handler: bool,
        /// Optional active local Virtual LAN IPv4 address for handler {{LOCAL_VLAN_IP}} tokens
        #[arg(long)]
        local_vlan_ip: Option<std::net::Ipv4Addr>,
        /// Optional active host Virtual LAN IPv4 address for handler {{HOST_VLAN_IP}} tokens
        #[arg(long)]
        host_vlan_ip: Option<std::net::Ipv4Addr>,
    },
    /// Launch a patched game, refreshing handler VLAN IP configs and managing companion processes
    Launch {
        game_dir: PathBuf,
        /// Optional explicit path to the game executable
        #[arg(long)]
        exe: Option<PathBuf>,
        /// Treat this machine as the VLAN room host (starts host_only companion processes)
        #[arg(long)]
        host: bool,
        /// Active local Virtual LAN IPv4 address for handler {{LOCAL_VLAN_IP}} tokens
        #[arg(long)]
        local_vlan_ip: Option<std::net::Ipv4Addr>,
        /// Active host Virtual LAN IPv4 address for handler {{HOST_VLAN_IP}} tokens
        #[arg(long)]
        host_vlan_ip: Option<std::net::Ipv4Addr>,
        /// Extra arguments passed to the game executable
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Restore original Steam API files and remove OpenSpaceFix config
    Unpatch { game_dir: PathBuf },
    /// Create/reserve a room code (6..=32 chars) on osf-relay and optionally save it to openspacefix.ini
    CreateRoom {
        #[arg(long)]
        game_dir: Option<PathBuf>,
        #[arg(long)]
        signal: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        player_name: Option<String>,
        #[arg(long)]
        code: Option<String>,
        /// Generated room code length (6..=32, default 16)
        #[arg(long, default_value_t = 16)]
        length: usize,
    },
    /// Join an existing room code and save it to openspacefix.ini so peers show up in your friends list
    JoinRoom {
        code: String,
        #[arg(long)]
        game_dir: Option<PathBuf>,
        #[arg(long)]
        signal: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        player_name: Option<String>,
        #[arg(long)]
        steam_id: Option<u64>,
    },
    /// Show the players currently in your room/group (in-game Steam friends list)
    Friends {
        #[arg(long)]
        code: Option<String>,
        #[arg(long)]
        game_dir: Option<PathBuf>,
        #[arg(long)]
        signal: Option<String>,
    },
    /// Send a text chat message to everyone in your room
    Chat {
        message: String,
        #[arg(long)]
        code: Option<String>,
        #[arg(long)]
        game_dir: Option<PathBuf>,
        #[arg(long)]
        signal: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Set a custom Steam profile picture (account_avatar.png/.jpg) for a game
    SetAvatar {
        game_dir: PathBuf,
        avatar: PathBuf,
    },
    /// Download prebuilt steam_api64.dll / libsteam_api.so wrappers from GitHub Releases
    DownloadWrappers {
        /// GitHub repository in owner/name format
        #[arg(long, default_value = "Omjihn/OpenSpaceFix")]
        repo: String,
        /// Release tag (or "latest")
        #[arg(long, default_value = "latest")]
        tag: String,
        /// Destination directory (defaults to target/release)
        #[arg(long)]
        dest: Option<PathBuf>,
        /// Allow downloading wrappers even when wrappers.sha256 is missing or omits an asset
        #[arg(long)]
        allow_unverified: bool,
    },
    /// Verify game binaries against an OpenGameVerify JSON manifest
    Verify {
        game_dir: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Generate an OpenGameVerify SHA-256 JSON manifest from a clean game directory
    GenerateManifest {
        game_dir: PathBuf,
        #[arg(long)]
        appid: u32,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "1.0")]
        version: String,
        #[arg(long, short)]
        output: PathBuf,
    },
    /// Write a default openspacefix.ini template
    InitConfig {
        #[arg(default_value = "openspacefix.ini")]
        output: PathBuf,
    },
    /// Scan local Steam library folders and list installed games
    ScanSteam {
        /// Optional extra Steam library root directory (containing steamapps/)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Show only games that contain steam_api64.dll / steam_api.dll / libsteam_api.so
        #[arg(long)]
        steam_api_only: bool,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Scan Steam, Epic Games Store, Heroic, Legendary, and custom/standalone game folders
    #[command(visible_alias = "scan")]
    ScanGames {
        /// Source filter: all, steam, epic, heroic, legendary, or custom
        #[arg(long, default_value = "all")]
        source: String,
        /// Repeatable custom/standalone game root directory
        #[arg(long = "custom-dir")]
        custom_dirs: Vec<PathBuf>,
        /// Optional extra Steam library root directory (containing steamapps/)
        #[arg(long = "steam-path")]
        steam_path: Option<PathBuf>,
        /// Show only games containing steam_api64.dll / steam_api.dll / libsteam_api.so
        #[arg(long)]
        steam_api_only: bool,
        /// Show only games containing EOSSDK-*.dll / libEOSSDK-*.so
        #[arg(long)]
        eos_only: bool,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Benchmark UDP latency, jitter, and packet loss (against STUN servers, a peer, or an osf-relay room)
    Benchmark {
        /// Comma-separated STUN servers to probe (used when --target, --listen, and --room are omitted)
        #[arg(long, default_value = "stun.l.google.com:19302,stun.cloudflare.com:3478")]
        stun: String,
        /// Direct UDP target (ip:port) running `openspacefix benchmark --listen`
        #[arg(long)]
        target: Option<String>,
        /// Listen as a UDP echo server on this address (e.g. 0.0.0.0:27015), or with --room for relay echo
        #[arg(long, num_args = 0..=1, default_missing_value = "0.0.0.0:27015")]
        listen: Option<String>,
        /// 6-character room code to benchmark through osf-relay or --p2p
        #[arg(long)]
        room: Option<String>,
        /// Use serverless STUN + MQTT NAT hole-punching with --room
        #[arg(long)]
        p2p: bool,
        /// MQTT signaling server for --p2p (e.g. mqtts://broker.emqx.io:8883)
        #[arg(long, default_value = "mqtts://broker.emqx.io:8883")]
        signal: String,
        /// osf-relay UDP address (host:port) for --room benchmarks
        #[arg(long, default_value = "127.0.0.1:4001")]
        relay: String,
        /// Number of probe packets to send
        #[arg(long, default_value_t = 30)]
        count: usize,
        /// Interval between packets in milliseconds
        #[arg(long, default_value_t = 50)]
        interval_ms: u64,
        /// Per-packet / drain timeout in milliseconds
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
    },
    /// Manage Virtual TUN/TAP LAN for non-Steamworks games & local services
    Vlan {
        /// Action: status, up
        #[arg(default_value = "status")]
        action: String,
        /// Room code (required for `up`)
        #[arg(long)]
        room: Option<String>,
        /// Signaling server address or URL (e.g. 127.0.0.1:39660 or tls://relay.example:39660?pin=...)
        #[arg(long)]
        signal: Option<String>,
        /// UDP relay server address (e.g. 127.0.0.1:39661)
        #[arg(long, default_value = "127.0.0.1:39661")]
        relay: std::net::SocketAddr,
        /// STUN server for direct NAT hole-punching
        #[arg(long, default_value = "stun.l.google.com:19302")]
        stun: String,
        /// Display name
        #[arg(long, default_value = "Player")]
        name: String,
        /// Preset: general, minecraft, ollama, dedicated, custom
        #[arg(long, default_value = "general")]
        preset: String,
        /// Custom target/multicast IPv4 address (for --preset custom)
        #[arg(long)]
        target_ip: Option<std::net::Ipv4Addr>,
        /// Custom port range, e.g. 25565-25575 (for --preset custom)
        #[arg(long)]
        port_range: Option<String>,
    },
    /// Install opt-in Virtual LAN helper service (Windows Service or Linux CAP_NET_ADMIN)
    InstallService {
        /// Skip interactive confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Uninstall and completely remove the opt-in Virtual LAN service / CAP_NET_ADMIN helper
    UninstallService,
    /// Show status of the opt-in Virtual LAN service / CAP_NET_ADMIN helper
    ServiceStatus,
    /// Register a patched game in Heroic Games Launcher with WINEDLLOVERRIDES
    ExportHeroic {
        /// Path to the game installation directory
        game_dir: PathBuf,
        /// Display title for Heroic
        #[arg(long)]
        name: Option<String>,
        /// Steam AppID (used to generate a stable app_name)
        #[arg(long)]
        appid: Option<u32>,
        /// Optional explicit path to the game .exe
        #[arg(long)]
        exe: Option<PathBuf>,
        /// Override Heroic config directory (defaults to ~/.config/heroic)
        #[arg(long)]
        heroic_dir: Option<PathBuf>,
    },
    /// Register a patched game in Lutris with WINEDLLOVERRIDES
    ExportLutris {
        /// Path to the game installation directory
        game_dir: PathBuf,
        /// Display title for Lutris
        #[arg(long)]
        name: Option<String>,
        /// Optional explicit path to the game .exe
        #[arg(long)]
        exe: Option<PathBuf>,
        /// Override Lutris data directory (defaults to ~/.local/share/lutris)
        #[arg(long)]
        lutris_dir: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Diagnose { stun } => commands::net::handle_diagnose(stun),
        Commands::Patch { game_dir, appid, name, mode, tunnel_appid, room, player_name, steam_id, signal, relay, auto_accept_invites, auto_send_invites, auto_invite_delay_ms, auto_invite_retry_cooldown_ms, auto_invite_max_retries, experimental, wrapper, handler, external_id, allow_unverified_handler, local_vlan_ip, host_vlan_ip } => return commands::patch::handle_patch(game_dir, appid, name, mode, tunnel_appid, room, player_name, steam_id, signal, relay, auto_accept_invites, auto_send_invites, auto_invite_delay_ms, auto_invite_retry_cooldown_ms, auto_invite_max_retries, experimental, wrapper, handler, allow_unverified_handler, local_vlan_ip, host_vlan_ip, external_id),
        Commands::Launch { game_dir, exe, host, local_vlan_ip, host_vlan_ip, args } => return commands::patch::handle_launch(game_dir, exe, host, local_vlan_ip, host_vlan_ip, args),
        Commands::Unpatch { game_dir } => return commands::patch::handle_unpatch(game_dir),
        Commands::CreateRoom { game_dir, signal, relay, player_name, code, length } => return commands::room::handle_create_room(game_dir, signal, relay, player_name, code, length),
        Commands::JoinRoom { code, game_dir, signal, relay, player_name, steam_id } => return commands::room::handle_join_room(code, game_dir, signal, relay, player_name, steam_id),
        Commands::Friends { code, game_dir, signal } => return commands::room::handle_friends(code, game_dir, signal),
        Commands::Chat { message, code, game_dir, signal, name } => return commands::room::handle_chat(message, code, game_dir, signal, name),
        Commands::SetAvatar { game_dir, avatar } => return commands::patch::handle_set_avatar(game_dir, avatar),
        Commands::DownloadWrappers { repo, tag, dest, allow_unverified } => return commands::patch::handle_download_wrappers(repo, tag, dest, allow_unverified),
        Commands::Verify { game_dir, manifest } => return commands::patch::handle_verify(game_dir, manifest),
        Commands::GenerateManifest { game_dir, appid, name, version, output } => return commands::patch::handle_generate_manifest(game_dir, appid, name, version, output),
        Commands::InitConfig { output } => return commands::patch::handle_init_config(output),
        Commands::ScanSteam { path, steam_api_only, json } => return commands::patch::handle_scan_steam(path, steam_api_only, json),
        Commands::ScanGames { source, custom_dirs, steam_path, steam_api_only, eos_only, json } => return commands::patch::handle_scan_games(source, custom_dirs, steam_path, steam_api_only, eos_only, json),
        Commands::Vlan { action, room, signal, relay, stun, name, preset, target_ip, port_range } => return commands::net::handle_vlan(action, room, signal, relay, stun, name, preset, target_ip, port_range),
        Commands::InstallService { yes } => return commands::net::handle_install_service(yes),
        Commands::UninstallService => return commands::net::handle_uninstall_service(),
        Commands::ServiceStatus => return commands::net::handle_service_status(),
        Commands::ExportHeroic { game_dir, name, appid, exe, heroic_dir } => return commands::patch::handle_export_heroic(game_dir, name, appid, exe, heroic_dir),
        Commands::ExportLutris { game_dir, name, exe, lutris_dir } => return commands::patch::handle_export_lutris(game_dir, name, exe, lutris_dir),
        Commands::Benchmark { stun, target, listen, room, p2p, signal, relay, count, interval_ms, timeout_ms } => return commands::net::handle_benchmark(stun, target, listen, room, p2p, signal, relay, count, interval_ms, timeout_ms),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use osf_core::config::{NetworkingMode, OsfConfig};
    use osf_core::patcher::apply_patch;
    use osf_core::wrapper_updater::discover_wrapper_in;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("osf_cli_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cli_parses_patch_experimental_and_auto_accept_flags() {
        let cli = Cli::try_parse_from([
            "openspacefix",
            "patch",
            "C:/Games/Test",
            "--experimental",
            "--auto-accept-invites",
            "--auto-invite-delay-ms",
            "3000",
            "--auto-invite-retry-cooldown-ms",
            "5000",
            "--auto-invite-max-retries",
            "3",
        ])
        .expect("parse patch flags");
        match cli.command {
            Commands::Patch {
                experimental,
                auto_accept_invites,
                auto_invite_delay_ms,
                auto_invite_retry_cooldown_ms,
                auto_invite_max_retries,
                ..
            } => {
                assert!(experimental);
                assert!(auto_accept_invites);
                assert_eq!(auto_invite_delay_ms, 3000);
                assert_eq!(auto_invite_retry_cooldown_ms, 5000);
                assert_eq!(auto_invite_max_retries, 3);
            }
            _ => panic!("expected Patch command"),
        }

        let defaults = Cli::try_parse_from(["openspacefix", "patch", "C:/Games/Test"])
            .expect("parse default patch flags");
        match defaults.command {
            Commands::Patch {
                auto_invite_delay_ms,
                auto_invite_retry_cooldown_ms,
                auto_invite_max_retries,
                ..
            } => {
                assert_eq!(auto_invite_delay_ms, 0);
                assert_eq!(auto_invite_retry_cooldown_ms, 0);
                assert_eq!(auto_invite_max_retries, 0);
            }
            _ => panic!("expected Patch command"),
        }
    }

    #[test]
    fn discover_wrapper_distinguishes_regular_and_experimental() {
        let root = make_temp_dir("wrapper_layout");
        let exe_dir = root.join("bin");
        let exp_dir = exe_dir.join("experimental");
        let game_dir = root.join("game");
        fs::create_dir_all(&exp_dir).unwrap();
        fs::create_dir_all(&game_dir).unwrap();

        let reg_dll = exe_dir.join("steam_api64.dll");
        let exp_dll = exp_dir.join("steam_api64.dll");
        fs::write(game_dir.join("steam_api64.dll"), b"ORIG").unwrap();
        fs::write(&reg_dll, b"REG").unwrap();
        fs::write(&exp_dll, b"EXP").unwrap();

        assert_eq!(
            discover_wrapper_in(Some(&root), Some(&exe_dir), &game_dir, false),
            Some(reg_dll)
        );
        assert_eq!(
            discover_wrapper_in(Some(&root), Some(&exe_dir), &game_dir, true),
            Some(exp_dll)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_parses_steam_sdr_and_writes_dual_appid_files() {
        let game_dir = make_temp_dir("steam_sdr");
        fs::write(game_dir.join("steam_api64.dll"), b"ORIG_DLL").unwrap();
        let wrapper = game_dir.join("wrapper_src.dll");
        fs::write(&wrapper, b"WRAPPER_DLL").unwrap();

        let cli = Cli::try_parse_from([
            "openspacefix",
            "patch",
            game_dir.to_str().unwrap(),
            "--mode",
            "steam_sdr",
            "--appid",
            "3892270",
            "--tunnel-appid",
            "480",
        ])
        .expect("parse steam_sdr flags");

        match cli.command {
            Commands::Patch {
                appid,
                mode,
                tunnel_appid,
                ..
            } => {
                let mut cfg = OsfConfig::default();
                cfg.real_app_id = appid;
                cfg.mode = NetworkingMode::parse(&mode).unwrap();
                cfg.tunnel_app_id = tunnel_appid;

                let outcome = apply_patch(&game_dir, Some(&wrapper), &cfg).unwrap();
                assert!(outcome.wrote_steam_appid_txt);
                assert_eq!(fs::read_to_string(game_dir.join("steam_appid.txt")).unwrap(), "480\n");

                let saved = OsfConfig::from_file(&outcome.config_path).unwrap();
                assert_eq!(saved.real_app_id, 3892270);
                assert_eq!(saved.tunnel_app_id, 480);
                assert_eq!(saved.mode, NetworkingMode::SteamSdr);
            }
            _ => panic!("expected Patch command"),
        }

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn cli_parses_create_room_length_and_long_join_code() {
        let create_cli = Cli::try_parse_from([
            "openspacefix",
            "create-room",
            "--length",
            "24",
        ])
        .expect("parse create-room --length");
        match create_cli.command {
            Commands::CreateRoom { length, .. } => assert_eq!(length, 24),
            _ => panic!("expected CreateRoom"),
        }

        let long_code = "PRIVATEHOMESERVER2026XYZ";
        let join_cli = Cli::try_parse_from([
            "openspacefix",
            "join-room",
            long_code,
        ])
        .expect("parse join-room with 24-char code");
        match join_cli.command {
            Commands::JoinRoom { code, .. } => assert_eq!(code, long_code),
            _ => panic!("expected JoinRoom"),
        }
    }

    #[test]
    fn cli_parses_handler_and_allow_unverified_flags() {
        let cli = Cli::try_parse_from([
            "openspacefix",
            "patch",
            "C:/Games/Test",
            "--handler",
            "C:/Handlers/1966720.json",
            "--allow-unverified-handler",
        ])
        .expect("parse handler flags");
        match cli.command {
            Commands::Patch {
                handler,
                allow_unverified_handler,
                ..
            } => {
                assert_eq!(handler, Some(PathBuf::from("C:/Handlers/1966720.json")));
                assert!(allow_unverified_handler);
            }
            _ => panic!("expected Patch command"),
        }
    }

    #[test]
    fn handle_patch_refuses_unverified_handler_without_flag_and_rolls_back_on_unpatch() {
        let root = make_temp_dir("cli_handler_gate");
        let game_dir = root.join("game");
        let handlers_dir = root.join("handlers");
        fs::create_dir_all(&game_dir).unwrap();
        fs::create_dir_all(handlers_dir.join("files")).unwrap();

        fs::write(game_dir.join("steam_api64.dll"), b"ORIG_API").unwrap();
        let wrapper = root.join("steam_api64.dll");
        fs::write(&wrapper, b"WRAPPER_API").unwrap();
        fs::write(handlers_dir.join("files/mod.cfg"), b"MOD=1\n").unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "name": "Test Local Handler",
                "copy_files": [{ "source": "files/mod.cfg", "dest": "mod.cfg" }]
            }"#,
        )
        .unwrap();

        // Without --allow-unverified-handler under test runner (non-interactive stdin), must fail
        // and leave the game untouched.
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            let err = commands::patch::handle_patch(
                game_dir.clone(),
                480,
                "Test".to_string(),
                "auto".to_string(),
                480,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                0,
                0,
                0,
                false,
                Some(wrapper.clone()),
                Some(handler_path.clone()),
                false,
                None,
                None,
                None,
            );
            assert!(err.is_err());
            assert!(!game_dir.join("mod.cfg").exists());
        }

        // With --allow-unverified-handler, applies cleanly and unpatch removes mod.cfg & restores DLL
        commands::patch::handle_patch(
            game_dir.clone(),
            480,
            "Test".to_string(),
            "auto".to_string(),
            480,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            0,
            0,
            0,
            false,
            Some(wrapper),
            Some(handler_path),
            true,
            None,
            None,
            None,
        )
        .expect("patch with --allow-unverified-handler succeeds");
        assert!(game_dir.join("mod.cfg").is_file());
        assert_eq!(fs::read(game_dir.join("steam_api64.dll")).unwrap(), b"WRAPPER_API");

        commands::patch::handle_unpatch(game_dir.clone()).expect("unpatch succeeds");
        assert!(!game_dir.join("mod.cfg").exists());
        assert_eq!(fs::read(game_dir.join("steam_api64.dll")).unwrap(), b"ORIG_API");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_parses_external_id_and_patches_eossdk_only_game_with_handler() {
        let parsed = Cli::try_parse_from([
            "openspacefix",
            "patch",
            "C:/Games/EpicOnly",
            "--external-id",
            "SugarApp",
            "--allow-unverified-handler",
        ])
        .expect("parse patch --external-id");
        match parsed.command {
            Commands::Patch { external_id, .. } => {
                assert_eq!(external_id.as_deref(), Some("SugarApp"));
            }
            _ => panic!("expected Patch"),
        }

        let root = make_temp_dir("cli_eos_only_handler");
        let game_dir = root.join("EpicOnlyGame");
        let eos_dir = game_dir.join("Engine/Binaries/Win64");
        let handlers_dir = root.join("handlers");
        fs::create_dir_all(&eos_dir).unwrap();
        fs::create_dir_all(handlers_dir.join("eos")).unwrap();

        let eos_dll = eos_dir.join("EOSSDK-Win64-Shipping.dll");
        fs::write(&eos_dll, b"ORIG_EOS").unwrap();
        fs::write(handlers_dir.join("eos/EOSSDK-Win64-Shipping.dll"), b"EMU_EOS").unwrap();
        let handler_path = handlers_dir.join("epic_SugarApp.json");
        fs::write(
            &handler_path,
            r#"{
                "external_id": "SugarApp",
                "name": "Epic SugarApp Handler",
                "copy_files": [{
                    "source": "eos/EOSSDK-Win64-Shipping.dll",
                    "dest": "Engine/Binaries/Win64/EOSSDK-Win64-Shipping.dll"
                }]
            }"#,
        )
        .unwrap();

        commands::patch::handle_patch(
            game_dir.clone(),
            0,
            "Epic Only".to_string(),
            "lan".to_string(),
            480,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            0,
            0,
            0,
            true, // experimental must NOT fail on EOSSDK-only games
            None,
            Some(handler_path),
            true,
            None,
            None,
            Some("SugarApp".to_string()),
        )
        .expect("EOSSDK-only patch succeeds");

        assert_eq!(fs::read(&eos_dll).unwrap(), b"EMU_EOS");
        assert!(game_dir.join("openspacefix.ini").is_file());
        assert!(game_dir.join(".osf_backup").is_dir());

        commands::patch::handle_unpatch(game_dir.clone()).expect("unpatch succeeds");
        assert_eq!(fs::read(&eos_dll).unwrap(), b"ORIG_EOS");
        assert!(!game_dir.join("openspacefix.ini").exists());
        assert!(!game_dir.join(".osf_backup").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_parses_service_subcommands() {
        let inst = Cli::try_parse_from(["openspacefix", "install-service"]).unwrap();
        assert!(matches!(inst.command, Commands::InstallService { yes: false }));

        let inst_y = Cli::try_parse_from(["openspacefix", "install-service", "--yes"]).unwrap();
        assert!(matches!(inst_y.command, Commands::InstallService { yes: true }));

        let uninst = Cli::try_parse_from(["openspacefix", "uninstall-service"]).unwrap();
        assert!(matches!(uninst.command, Commands::UninstallService));

        let status = Cli::try_parse_from(["openspacefix", "service-status"]).unwrap();
        assert!(matches!(status.command, Commands::ServiceStatus));
    }

    #[test]
    fn cli_parses_patch_vlan_tokens_and_launch_subcommand() {
        let patch_cli = Cli::try_parse_from([
            "openspacefix",
            "patch",
            "C:/Games/Test",
            "--local-vlan-ip",
            "10.66.0.10",
            "--host-vlan-ip",
            "10.66.0.2",
        ])
        .unwrap();
        match patch_cli.command {
            Commands::Patch {
                local_vlan_ip,
                host_vlan_ip,
                ..
            } => {
                assert_eq!(
                    local_vlan_ip,
                    Some("10.66.0.10".parse::<std::net::Ipv4Addr>().unwrap())
                );
                assert_eq!(
                    host_vlan_ip,
                    Some("10.66.0.2".parse::<std::net::Ipv4Addr>().unwrap())
                );
            }
            _ => panic!("expected Patch"),
        }

        let launch_cli = Cli::try_parse_from([
            "openspacefix",
            "launch",
            "C:/Games/Test",
            "--host",
            "--local-vlan-ip",
            "10.66.0.2",
            "--host-vlan-ip",
            "10.66.0.2",
            "--",
            "-windowed",
        ])
        .unwrap();
        match launch_cli.command {
            Commands::Launch {
                host,
                local_vlan_ip,
                host_vlan_ip,
                args,
                ..
            } => {
                assert!(host);
                assert_eq!(
                    local_vlan_ip,
                    Some("10.66.0.2".parse::<std::net::Ipv4Addr>().unwrap())
                );
                assert_eq!(
                    host_vlan_ip,
                    Some("10.66.0.2".parse::<std::net::Ipv4Addr>().unwrap())
                );
                assert_eq!(args, vec!["-windowed"]);
            }
            _ => panic!("expected Launch"),
        }
    }

    #[test]
    fn cli_resolves_vlan_context_fallback_and_launch_args_tokens() {
        use osf_core::handler::{resolve_launch_args, ActiveVlanState};

        let state = ActiveVlanState::new(
            "10.66.0.9".to_string(),
            Some("10.66.0.2".to_string()),
            true,
            Some("ROOM1".to_string()),
        );
        let (vars, is_host) =
            commands::patch::resolve_cli_vlan_context_with_fallback(None, None, false, Some(state));
        assert!(is_host);
        assert_eq!(vars.local_vlan_ip.as_deref(), Some("10.66.0.9"));
        assert_eq!(vars.host_vlan_ip.as_deref(), Some("10.66.0.2"));

        let resolved = resolve_launch_args(
            &[
                "-ip".to_string(),
                "{{HOST_VLAN_IP}}".to_string(),
                "-bind={{LOCAL_VLAN_IP}}".to_string(),
            ],
            &vars,
        );
        assert_eq!(resolved, vec!["-ip", "10.66.0.2", "-bind=10.66.0.9"]);

        // Explicit CLI IP flags override fallback state
        let explicit_ip: std::net::Ipv4Addr = "10.66.0.55".parse().unwrap();
        let state2 = ActiveVlanState::new(
            "10.66.0.9".to_string(),
            Some("10.66.0.2".to_string()),
            true,
            None,
        );
        let (vars2, is_host2) = commands::patch::resolve_cli_vlan_context_with_fallback(
            Some(explicit_ip),
            None,
            false,
            Some(state2),
        );
        assert!(!is_host2);
        assert_eq!(vars2.local_vlan_ip.as_deref(), Some("10.66.0.55"));
        assert_eq!(vars2.host_vlan_ip, None);
    }

    #[test]
    fn cli_refuses_noop_eossdk_only_and_no_api_without_handler() {
        let root = make_temp_dir("cli_refuse_noop");
        let eos_game = root.join("Brotato");
        let eos_dir = eos_game.join("Engine/Binaries/Win64");
        fs::create_dir_all(&eos_dir).unwrap();
        let eos_dll = eos_dir.join("EOSSDK-Win64-Shipping.dll");
        fs::write(&eos_dll, b"ORIG_EOS").unwrap();

        let err = commands::patch::handle_patch(
            eos_game.clone(),
            0,
            "Brotato".to_string(),
            "auto".to_string(),
            480,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            0,
            0,
            0,
            false,
            None,
            None,
            false,
            None,
            None,
            Some("BrotatoEpic".to_string()),
        )
        .expect_err("EOSSDK-only without handler must fail");
        assert!(err.to_string().to_ascii_lowercase().contains("no-op"));
        assert!(!eos_game.join(".osf_backup").exists());
        assert!(!eos_game.join("openspacefix.ini").exists());

        let no_api_game = root.join("StrandedDeep");
        fs::create_dir_all(&no_api_game).unwrap();
        let err2 = commands::patch::handle_patch(
            no_api_game.clone(),
            0,
            "Stranded Deep".to_string(),
            "auto".to_string(),
            480,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            0,
            0,
            0,
            false,
            None,
            None,
            false,
            None,
            None,
            None,
        )
        .expect_err("no-API game without handler must fail");
        assert!(err2.to_string().to_ascii_lowercase().contains("no-op"));
        assert!(!no_api_game.join(".osf_backup").exists());
        assert!(!no_api_game.join("openspacefix.ini").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
