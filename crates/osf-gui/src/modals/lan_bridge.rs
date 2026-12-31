use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_vlan::{
    parse_pubkey_hex, pubkey_fingerprint, BridgePeerAccess, Ipv4Cidr, LanBridgeConfig,
    LanBridgeRule, PortRange, RuleProtocol, MAX_BRIDGE_RULES,
};
use std::net::Ipv4Addr;

#[derive(Debug, Clone)]
pub struct LanBridgeRuleDraft {
    pub label: String,
    pub enabled: bool,
    pub target_cidr: String,
    pub protocol: RuleProtocol,
    pub ports_input: String,
    pub virtual_port_input: String,
    pub specific_peers: bool,
    pub allowed_pubkeys: Vec<String>,
}

impl Default for LanBridgeRuleDraft {
    fn default() -> Self {
        Self {
            label: String::new(),
            enabled: true,
            target_cidr: "192.168.1.50".to_string(),
            protocol: RuleProtocol::Tcp,
            ports_input: "8096".to_string(),
            virtual_port_input: "8096".to_string(),
            specific_peers: false,
            allowed_pubkeys: Vec::new(),
        }
    }
}

impl LanBridgeRuleDraft {
    pub fn from_rule(rule: &LanBridgeRule) -> Self {
        let (specific_peers, allowed_pubkeys) = match &rule.allowed_peer {
            BridgePeerAccess::AnyApprovedPeer => (false, Vec::new()),
            BridgePeerAccess::SpecificPeers { pubkeys_hex } => (true, pubkeys_hex.clone()),
        };
        Self {
            label: rule.label.clone(),
            enabled: rule.enabled,
            target_cidr: rule.target_cidr.format_display(),
            protocol: rule.protocol,
            ports_input: rule.port_range.format_display(),
            virtual_port_input: rule
                .virtual_port
                .map(|p| p.to_string())
                .unwrap_or_default(),
            specific_peers,
            allowed_pubkeys,
        }
    }

    pub fn to_rule(&self, row_num: usize) -> Result<LanBridgeRule, String> {
        let target_cidr = Ipv4Cidr::parse_str(&self.target_cidr)
            .map_err(|e| format!("rule #{row_num}: {e}"))?;
        let port_range = PortRange::parse_str(&self.ports_input)
            .map_err(|e| format!("rule #{row_num}: {e}"))?;
        let vp_raw = self.virtual_port_input.trim();
        let virtual_port = if vp_raw.is_empty() {
            None
        } else {
            let p = vp_raw
                .parse::<u16>()
                .map_err(|_| format!("rule #{row_num}: invalid virtual port '{vp_raw}'"))?;
            if p == 0 {
                return Err(format!("rule #{row_num}: virtual port 0 is not allowed"));
            }
            Some(p)
        };
        let allowed_peer = if self.specific_peers {
            let mut clean = Vec::new();
            for raw in &self.allowed_pubkeys {
                let pk = parse_pubkey_hex(raw)
                    .map_err(|e| format!("rule #{row_num}: invalid peer key: {e}"))?;
                let h = hex::encode(pk);
                if !clean.contains(&h) {
                    clean.push(h);
                }
            }
            BridgePeerAccess::SpecificPeers { pubkeys_hex: clean }
        } else {
            BridgePeerAccess::AnyApprovedPeer
        };
        Ok(LanBridgeRule {
            label: self.label.trim().to_string(),
            enabled: self.enabled,
            target_cidr,
            protocol: self.protocol,
            port_range,
            virtual_port,
            allowed_peer,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct LanBridgeModalState {
    pub open: bool,
    pub room_id: Option<String>,
    pub enabled: bool,
    pub rules: Vec<LanBridgeRuleDraft>,
    pub error: Option<String>,
    pub info_banner: Option<String>,
}

impl LanBridgeModalState {
    pub fn open_for_room(&mut self, room_id: String, cfg: &LanBridgeConfig) {
        self.open = true;
        self.room_id = Some(room_id);
        self.enabled = cfg.enabled;
        self.rules = cfg.rules.iter().map(LanBridgeRuleDraft::from_rule).collect();
        self.error = None;
        self.info_banner = None;
    }

    pub fn build_config(
        &self,
        subnet_base: Ipv4Addr,
        subnet_mask: Ipv4Addr,
    ) -> Result<LanBridgeConfig, String> {
        let mut rules = Vec::with_capacity(self.rules.len());
        for (idx, draft) in self.rules.iter().enumerate() {
            rules.push(draft.to_rule(idx + 1)?);
        }
        let cfg = LanBridgeConfig {
            enabled: self.enabled,
            rules,
        };
        cfg.validate(subnet_base, subnet_mask)?;
        Ok(cfg)
    }
}

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.lan_bridge_modal.open {
        return;
    }
    let Some(rid) = app.lan_bridge_modal.room_id.clone() else {
        app.lan_bridge_modal.open = false;
        return;
    };
    let Some((room_label, subnet_base, vlan_running, local_ip, room_peers)) =
        app.room_by_id(&rid).map(|r| {
            let snap = r.vlan_stats.snapshot();
            let peers: Vec<(String, String)> = snap
                .approved_peers
                .into_iter()
                .filter(|p| !p.pubkey_hex.is_empty())
                .map(|p| {
                    let name = if p.name.trim().is_empty() {
                        p.peer_id
                    } else {
                        p.name
                    };
                    (name, p.pubkey_hex)
                })
                .collect();
            (
                r.label.clone(),
                r.vlan_subnet_base,
                r.is_vlan_running(),
                snap.local_ip,
                peers,
            )
        })
    else {
        app.lan_bridge_modal.open = false;
        return;
    };
    let subnet_mask = Ipv4Addr::new(255, 255, 255, 0);
    let friends: Vec<(String, String)> = app
        .friends
        .iter()
        .map(|f| (f.nickname.clone(), f.pubkey_hex.clone()))
        .collect();

    let mut open = app.lan_bridge_modal.open;
    let mut apply_live = false;
    let mut save_and_close = false;
    let mut cancel_clicked = false;

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 32.0).min(860.0).max(400.0);
    let max_h = (screen.height() - 64.0).max(300.0);

    egui::Window::new("HOST-TO-LAN BRIDGE (EXIT NODE)")
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .max_height(max_h)
        .show(ctx, |ui| {
            let modal = &mut app.lan_bridge_modal;
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!("{room_label}  |  {subnet_base}/24"))
                        .color(Color32::WHITE)
                        .strong(),
                );
                if let Some(ip) = local_ip.filter(|_| vlan_running) {
                    ui.label(
                        egui::RichText::new(format!("|  MY VLAN IP: {ip}"))
                            .color(theme::STATUS_GREEN)
                            .small(),
                    );
                }
                ui.separator();
                if vlan_running {
                    ui.label(
                        egui::RichText::new("LIVE — CHANGES APPLY IMMEDIATELY")
                            .color(theme::STATUS_GREEN)
                            .small()
                            .strong(),
                    );
                } else {
                    ui.label(
                        egui::RichText::new("VLAN STOPPED — APPLIES ON START")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                }
            });
            ui.add_space(4.0);
            ui.checkbox(
                &mut modal.enabled,
                "Expose explicitly allowlisted local LAN / localhost targets to approved room peers",
            );
            ui.label(
                egui::RichText::new(
                    "Default-deny: nothing on your LAN is exposed unless enabled and listed below. Direct split-tunnel routes allow RFC1918 (/24..=/32). Use a Mapped Port for 127.0.0.1 apps (e.g. Ollama) or SMB (:445) with zero route setup.",
                )
                .color(theme::TEXT_MUTED)
                .small(),
            );
            ui.separator();

            // Quick-add presets
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.label(
                    egui::RichText::new("QUICK ADD:")
                        .color(theme::TEXT_MUTED)
                        .small(),
                );
                let add_ok = modal.rules.len() < MAX_BRIDGE_RULES;
                if ui
                    .add_enabled(add_ok, egui::Button::new("[+ NAS SMB :445]").small())
                    .clicked()
                {
                    modal.rules.push(LanBridgeRuleDraft {
                        label: "NAS SMB".to_string(),
                        enabled: true,
                        target_cidr: "192.168.1.50".to_string(),
                        protocol: RuleProtocol::Tcp,
                        ports_input: "445".to_string(),
                        virtual_port_input: "445".to_string(),
                        specific_peers: false,
                        allowed_pubkeys: Vec::new(),
                    });
                    modal.enabled = true;
                }
                if ui
                    .add_enabled(add_ok, egui::Button::new("[+ Jellyfin :8096]").small())
                    .clicked()
                {
                    modal.rules.push(LanBridgeRuleDraft {
                        label: "Jellyfin".to_string(),
                        enabled: true,
                        target_cidr: "192.168.1.50".to_string(),
                        protocol: RuleProtocol::Tcp,
                        ports_input: "8096".to_string(),
                        virtual_port_input: "8096".to_string(),
                        specific_peers: false,
                        allowed_pubkeys: Vec::new(),
                    });
                    modal.enabled = true;
                }
                if ui
                    .add_enabled(
                        add_ok,
                        egui::Button::new("[+ Local Ollama 127.0.0.1:11434]").small(),
                    )
                    .clicked()
                {
                    modal.rules.push(LanBridgeRuleDraft {
                        label: "Local Ollama".to_string(),
                        enabled: true,
                        target_cidr: "127.0.0.1".to_string(),
                        protocol: RuleProtocol::Tcp,
                        ports_input: "11434".to_string(),
                        virtual_port_input: "11434".to_string(),
                        specific_peers: false,
                        allowed_pubkeys: Vec::new(),
                    });
                    modal.enabled = true;
                }
                if ui
                    .add_enabled(add_ok, egui::Button::new("[+ SSH :22]").small())
                    .clicked()
                {
                    modal.rules.push(LanBridgeRuleDraft {
                        label: "SSH".to_string(),
                        enabled: true,
                        target_cidr: "192.168.1.50".to_string(),
                        protocol: RuleProtocol::Tcp,
                        ports_input: "22".to_string(),
                        virtual_port_input: "22".to_string(),
                        specific_peers: false,
                        allowed_pubkeys: Vec::new(),
                    });
                    modal.enabled = true;
                }
                if ui
                    .add_enabled(add_ok, egui::Button::new("[+ Custom Rule]").small())
                    .clicked()
                {
                    modal.rules.push(LanBridgeRuleDraft::default());
                }
            });
            ui.add_space(4.0);

            let mut remove_idx = None;
            let scroll_max_h = (max_h - 270.0).max(120.0);
            egui::ScrollArea::vertical()
                .id_salt("lan_bridge_rules_scroll")
                .max_height(scroll_max_h)
                .show(ui, |ui| {
                    if modal.rules.is_empty() {
                        ui.label(
                            egui::RichText::new("No bridge rules configured — click a quick-add button above or [+ Custom Rule].")
                                .color(theme::TEXT_MUTED)
                                .small(),
                        );
                    } else {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.add_sized([26.0, 18.0], egui::Label::new(egui::RichText::new("ON").color(theme::TEXT_MUTED).small()));
                            ui.add_sized([110.0, 18.0], egui::Label::new(egui::RichText::new("LABEL").color(theme::TEXT_MUTED).small()));
                            ui.add_sized([132.0, 18.0], egui::Label::new(egui::RichText::new("TARGET IP/CIDR").color(theme::TEXT_MUTED).small()));
                            ui.add_sized([68.0, 18.0], egui::Label::new(egui::RichText::new("PROTO").color(theme::TEXT_MUTED).small()));
                            ui.add_sized([82.0, 18.0], egui::Label::new(egui::RichText::new("PORT(S)").color(theme::TEXT_MUTED).small()));
                            ui.add_sized([86.0, 18.0], egui::Label::new(egui::RichText::new("MAPPED PORT").color(theme::TEXT_MUTED).small()));
                            ui.label(egui::RichText::new("PEER ACCESS").color(theme::TEXT_MUTED).small());
                        });
                        ui.separator();

                        for (idx, rule) in modal.rules.iter_mut().enumerate() {
                            ui.push_id(idx, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.checkbox(&mut rule.enabled, "");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut rule.label)
                                            .hint_text("NAS / Jellyfin")
                                            .desired_width(110.0),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut rule.target_cidr)
                                            .hint_text("192.168.1.50")
                                            .desired_width(132.0),
                                    );
                                    egui::ComboBox::from_id_salt("bproto")
                                        .selected_text(rule.protocol.display_label())
                                        .width(68.0)
                                        .show_ui(ui, |ui| {
                                            for p in [
                                                RuleProtocol::Tcp,
                                                RuleProtocol::Udp,
                                                RuleProtocol::Both,
                                            ] {
                                                ui.selectable_value(
                                                    &mut rule.protocol,
                                                    p,
                                                    p.display_label(),
                                                );
                                            }
                                        });
                                    ui.add(
                                        egui::TextEdit::singleline(&mut rule.ports_input)
                                            .hint_text("445")
                                            .desired_width(82.0),
                                    );
                                    let is_lo = rule.target_cidr.trim() == "127.0.0.1"
                                        || rule.target_cidr.trim() == "127.0.0.1/32";
                                    ui.add(
                                        egui::TextEdit::singleline(&mut rule.virtual_port_input)
                                            .hint_text(if is_lo { "required" } else { "optional" })
                                            .desired_width(86.0),
                                    )
                                    .on_hover_text(
                                        "Optional port mapped on your OSF-VLAN IP (zero route setup, works for SMB :445 and required for 127.0.0.1)",
                                    );

                                    let access_lbl = if !rule.specific_peers {
                                        "Any approved".to_string()
                                    } else {
                                        format!("{} peer(s)", rule.allowed_pubkeys.len())
                                    };
                                    egui::ComboBox::from_id_salt("baccess")
                                        .selected_text(access_lbl)
                                        .width(125.0)
                                        .show_ui(ui, |ui| {
                                            if ui
                                                .selectable_label(
                                                    !rule.specific_peers,
                                                    "Any approved peer",
                                                )
                                                .clicked()
                                            {
                                                rule.specific_peers = false;
                                            }
                                            if ui
                                                .selectable_label(
                                                    rule.specific_peers,
                                                    "Specific peers only",
                                                )
                                                .clicked()
                                            {
                                                rule.specific_peers = true;
                                            }
                                            if rule.specific_peers {
                                                ui.separator();
                                                let mut all_known: Vec<(String, String)> =
                                                    room_peers.clone();
                                                for (nick, pk) in &friends {
                                                    if !all_known
                                                        .iter()
                                                        .any(|(_, k)| k.eq_ignore_ascii_case(pk))
                                                    {
                                                        all_known.push((nick.clone(), pk.clone()));
                                                    }
                                                }
                                                for (name, pk_hex) in all_known {
                                                    let fp = parse_pubkey_hex(&pk_hex)
                                                        .map(|b| pubkey_fingerprint(&b))
                                                        .unwrap_or_default();
                                                    let mut checked = rule
                                                        .allowed_pubkeys
                                                        .iter()
                                                        .any(|k| k.eq_ignore_ascii_case(&pk_hex));
                                                    if ui
                                                        .checkbox(
                                                            &mut checked,
                                                            format!("{name} [{fp}]"),
                                                        )
                                                        .changed()
                                                    {
                                                        if checked {
                                                            rule.allowed_pubkeys.push(pk_hex);
                                                        } else {
                                                            rule.allowed_pubkeys.retain(|k| {
                                                                !k.eq_ignore_ascii_case(&pk_hex)
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        });

                                    if ui.small_button("[×]").clicked() {
                                        remove_idx = Some(idx);
                                    }
                                });
                            });
                        }
                    }
                });

            if let Some(idx) = remove_idx {
                modal.rules.remove(idx);
            }

            if let Some(ref info) = modal.info_banner {
                ui.add_space(4.0);
                ui.label(egui::RichText::new(info).color(theme::STATUS_GREEN).small());
            }
            if let Some(ref err) = modal.error {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(format!("ERROR: {err}"))
                        .color(theme::STATUS_RED)
                        .small(),
                );
            }

            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("[APPLY]").clicked() {
                    apply_live = true;
                }
                if ui.button("[SAVE & CLOSE]").clicked() {
                    save_and_close = true;
                }
                if ui.button("[CANCEL]").clicked() {
                    cancel_clicked = true;
                }
            });
        });

    if apply_live || save_and_close {
        match app.lan_bridge_modal.build_config(subnet_base, subnet_mask) {
            Ok(cfg) => {
                app.apply_lan_bridge_to_room(&rid, cfg);
                app.lan_bridge_modal.error = None;
                if save_and_close {
                    open = false;
                } else {
                    app.lan_bridge_modal.info_banner =
                        Some("Applied LAN bridge rules.".to_string());
                }
            }
            Err(err) => {
                app.lan_bridge_modal.error = Some(err);
            }
        }
    }

    if cancel_clicked {
        open = false;
    }
    if !open {
        app.lan_bridge_modal.open = false;
        app.lan_bridge_modal.room_id = None;
    }
}
