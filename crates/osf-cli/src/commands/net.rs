use anyhow::Result;
use osf_core::benchmark::BenchmarkReport;
use osf_core::diagnostics::{diagnose_network, NatType};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub fn handle_diagnose(stun: String) {
    let servers: Vec<String> = stun
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let report = diagnose_network(&servers, Duration::from_secs(3));
    println!("OpenSpaceFix Network Diagnostics");
    println!("  NAT Type:        {:?}", report.nat_type);
    println!("  UDP Available:   {}", report.udp_available);
    println!("  CGNAT / Mobile:  {}", report.likely_cgnat_or_mobile);
    println!("  P2P Viable:      {}", report.p2p_viable);
    println!("  IPv6 Available:  {}", report.ipv6_available);
    for ep in &report.public_endpoints {
        println!("  Mapped Endpoint: {ep}");
    }
    for ep in &report.ipv6_endpoints {
        println!("  IPv6 Endpoint:   {ep}");
    }
    println!("  Advice:          {}", report.recommendation);
    if matches!(report.nat_type, NatType::Symmetric | NatType::UdpBlocked) {
        println!("  Tip: Configure RelayServer or Mode=steam_sdr in openspacefix.ini.");
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handle_vlan(
    action: String,
    room: Option<String>,
    signal: Option<String>,
    relay: SocketAddr,
    stun: String,
    name: String,
    preset: String,
    target_ip: Option<Ipv4Addr>,
    port_range: Option<String>,
) -> Result<()> {
    let parsed_preset = osf_vlan::VlanPreset::from_cli(&preset, target_ip, port_range.as_deref());
    let filter = Arc::new(RwLock::new(osf_vlan::VlanFilterConfig::with_preset(
        parsed_preset,
    )));
    let privs = osf_vlan::device::has_tun_privileges();
    let svc_status = osf_vlan::service::detect_service_status();
    if action == "up" {
        let room = room
            .filter(|r| !r.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("--room is required for `vlan up`"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(osf_vlan::VlanStats::default());
        let room_code = room.trim().to_ascii_uppercase();
        let (signal_addr, signal_url, mqtt_signal) = match signal.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) if raw.contains("://") => (None, Some(raw.to_string()), None),
            Some(raw) => (Some(raw.parse::<SocketAddr>()?), None, None),
            None => (None, None, Some("public".to_string())),
        };
        let cfg = osf_vlan::VlanSessionConfig {
            room_code: room,
            signal_addr,
            signal_url,
            mqtt_signal,
            relay_addr: Some(relay),
            stun_server: if stun.trim().is_empty() {
                None
            } else {
                Some(stun)
            },
            player_name: name,
            ..Default::default()
        };
        struct VlanStateClearGuard;
        impl Drop for VlanStateClearGuard {
            fn drop(&mut self) {
                let _ = osf_core::handler::clear_active_vlan_state();
            }
        }
        let _vlan_state_guard = VlanStateClearGuard;
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async {
            let stop_c = Arc::clone(&stop);
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    stop_c.store(true, Ordering::Relaxed);
                }
            });
            let stop_watch = Arc::clone(&stop);
            let stats_watch = Arc::clone(&stats);
            let watcher = tokio::spawn(async move {
                let mut last_key: Option<(String, Option<String>, bool)> = None;
                while !stop_watch.load(Ordering::Relaxed) {
                    let snap = stats_watch.snapshot();
                    if let Some(local_ip) = snap.local_ip {
                        let local_s = local_ip.to_string();
                        let host_s = snap.host_ip.map(|ip| ip.to_string());
                        let key = (local_s.clone(), host_s.clone(), snap.is_host);
                        if last_key.as_ref() != Some(&key) {
                            let state = osf_core::handler::ActiveVlanState::new(
                                local_s,
                                host_s,
                                snap.is_host,
                                (!room_code.is_empty()).then(|| room_code.clone()),
                            );
                            let _ = osf_core::handler::write_active_vlan_state(&state);
                            last_key = Some(key);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            });
            let res = if !privs {
                if let Some(endpoint) = svc_status.preferred_ipc_endpoint() {
                    let id = osf_vlan::NodeIdentity::default_path()
                        .and_then(|p| osf_vlan::NodeIdentity::load_or_create(&p).ok())
                        .unwrap_or_else(osf_vlan::NodeIdentity::generate);
                    let filter_val = filter.read().unwrap().clone();
                    let start_cfg = osf_vlan::ipc::IpcSessionStartConfig::from_session(
                        &cfg,
                        &filter_val,
                        Some(&id),
                    );
                    let sid = format!("cli-{}", std::process::id());
                    osf_vlan::ipc::run_vlan_session_via_ipc(
                        endpoint, sid, start_cfg, stop, stats, None, None,
                    )
                    .await
                } else {
                    Err(anyhow::anyhow!(
                        "Insufficient privileges for Virtual TUN adapter ({}). Run `openspacefix install-service` or run as Administrator/root.",
                        svc_status.detail
                    ))
                }
            } else {
                osf_vlan::run_vlan_session(cfg, filter, stop, stats).await
            };
            watcher.abort();
            res
        })?;
    } else {
        let g = filter.read().unwrap();
        println!(
            "Virtual LAN ({action}): subnet={}/{} preset={:?} elevated={privs} service=\"{}\"",
            g.subnet_base, g.subnet_mask, g.preset, svc_status.detail
        );
        if !svc_status.can_start_vlan() {
            println!(
                "Note: Run `openspacefix install-service` to enable unprivileged Virtual LAN, or run as Administrator/root."
            );
        }
    }
    Ok(())
}

pub fn handle_install_service(yes: bool) -> Result<()> {
    println!("OpenSpaceFix Opt-In Virtual LAN Service Setup");
    println!("-------------------------------------------");
    if cfg!(target_os = "windows") {
        println!(
            "This will install an optional Windows Service ('{}') in:",
            osf_vlan::service::WINDOWS_SERVICE_NAME
        );
        println!(
            "  {}",
            osf_vlan::service::windows_service_install_dir().display()
        );
        println!("  - Copies osf-vlan.exe + wintun.dll into an admin-owned folder.");
        println!("  - Uses Manual (on-demand) startup: never runs at boot or while idle.");
        println!("  - Wakes silently with zero UAC when Virtual LAN starts and auto-stops ~5s after disconnect.");
        println!("  - Exposes a local Named Pipe restricted to logged-on interactive users.");
    } else {
        println!("This will grant CAP_NET_ADMIN to the local osf-vlan helper binary (`setcap cap_net_admin+ep`).");
        println!("  - Keeps openspacefix-gui unprivileged (no root GUI).");
        println!("  - Runs no background daemon at boot.");
    }
    println!(
        "Removal command (works even if OpenSpaceFix is deleted):\n  {}",
        osf_vlan::service::standalone_removal_command()
    );

    if !yes {
        print!("Proceed with installation? [y/N]: ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let ans = line.trim().to_ascii_lowercase();
        if ans != "y" && ans != "yes" {
            println!("Cancelled.");
            return Ok(());
        }
    }

    osf_vlan::service::install_service_interactive(false)?;
    println!("Virtual LAN service / helper installed and ready.");
    Ok(())
}

pub fn handle_uninstall_service() -> Result<()> {
    osf_vlan::service::uninstall_service_interactive(false)?;
    println!("OpenSpaceFix Virtual LAN service / helper removed cleanly.");
    Ok(())
}

pub fn handle_service_status() -> Result<()> {
    let status = osf_vlan::service::detect_service_status();
    println!("OpenSpaceFix Virtual LAN Service Status");
    println!("  State:          {:?}", status.state);
    println!("  Detail:         {}", status.detail);
    println!("  Unprivileged:   {}", status.can_start_vlan());
    println!(
        "  Helper binary:  {}",
        status
            .helper_binary
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<not found>".to_string())
    );
    println!("  Wintun ready:   {}", status.wintun_present);
    println!("  Removable:      {}", status.is_removable());
    println!(
        "  Remove command: {}",
        osf_vlan::service::standalone_removal_command()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_benchmark(
    stun: String,
    target: Option<String>,
    listen: Option<String>,
    room: Option<String>,
    p2p: bool,
    signal: String,
    relay: String,
    count: usize,
    interval_ms: u64,
    timeout_ms: u64,
) -> Result<()> {
    if let Some(room_code) = room {
        if p2p {
            let first_stun = stun
                .split(',')
                .map(str::trim)
                .find(|s| !s.is_empty())
                .unwrap_or("stun.l.google.com:19302");
            if listen.is_some() {
                osf_core::benchmark::run_p2p_echo_server(&signal, first_stun, &room_code)?;
            } else {
                let report = osf_core::benchmark::benchmark_p2p_room(
                    &signal,
                    first_stun,
                    &room_code,
                    count,
                    interval_ms,
                    timeout_ms,
                )?;
                print_benchmark_report(&report);
            }
        } else if listen.is_some() {
            osf_core::benchmark::run_relay_echo_server(&relay, &room_code, "BENCHSRV", None)?;
        } else {
            let report = osf_core::benchmark::benchmark_relay_room(
                &relay,
                &room_code,
                "BENCHCLI",
                count,
                interval_ms,
                timeout_ms,
            )?;
            print_benchmark_report(&report);
        }
    } else if let Some(bind_addr) = listen {
        osf_core::benchmark::run_echo_server(&bind_addr, None)?;
    } else if let Some(target_addr) = target {
        let report =
            osf_core::benchmark::benchmark_udp_target(&target_addr, count, interval_ms, timeout_ms)?;
        print_benchmark_report(&report);
    } else {
        for server in stun.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match osf_core::benchmark::benchmark_stun(server, count, interval_ms, timeout_ms) {
                Ok(report) => print_benchmark_report(&report),
                Err(err) => eprintln!("Benchmark failed for {server}: {err}"),
            }
        }
    }
    Ok(())
}

fn print_benchmark_report(r: &BenchmarkReport) {
    println!("--- Benchmark: {} ---", r.target);
    println!(
        "Packets: sent={}, received={}, lost={} ({:.1}% loss)",
        r.sent, r.received, r.lost, r.loss_pct
    );
    if let (Some(min), Some(avg), Some(max), Some(p95), Some(jitter)) =
        (r.min_ms, r.avg_ms, r.max_ms, r.p95_ms, r.jitter_ms)
    {
        println!(
            "RTT (ms): min={:.2}, avg={:.2}, p95={:.2}, max={:.2}, jitter={:.2}",
            min, avg, p95, max, jitter
        );
    } else {
        println!("RTT (ms): no replies received");
    }
}
