use crate::app::OsfGuiApp;
use crate::rooms::{RoomFirewallSelection, SavedFirewallProfile};
use crate::theme;
use eframe::egui::{self, Color32};
use osf_vlan::{
    parse_pubkey_hex, pubkey_fingerprint, BuiltinFirewallTemplate, FirewallRule, FirewallRuleSet,
    PeerScope, PortRange, RuleDirection, RuleProtocol, VlanFilterConfig, VlanPreset,
    MAX_FIREWALL_RULES,
};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallModalTarget {
    Room(String),
    PermanentRoomModal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    AnyPeer,
    PeerPubkey,
    VirtualIp,
    Broadcast,
}

impl ScopeKind {
    fn label(self) -> &'static str {
        match self {
            Self::AnyPeer => "Any Peer",
            Self::PeerPubkey => "Peer",
            Self::VirtualIp => "Virtual IP",
            Self::Broadcast => "Broadcast",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FirewallRuleDraft {
    pub label: String,
    pub enabled: bool,
    pub direction: RuleDirection,
    pub protocol: RuleProtocol,
    pub ports_input: String,
    pub scope_kind: ScopeKind,
    pub scope_pubkey: String,
    pub scope_ip: String,
}

impl Default for FirewallRuleDraft {
    fn default() -> Self {
        Self {
            label: String::new(),
            enabled: true,
            direction: RuleDirection::Both,
            protocol: RuleProtocol::Tcp,
            ports_input: "25565".to_string(),
            scope_kind: ScopeKind::AnyPeer,
            scope_pubkey: String::new(),
            scope_ip: String::new(),
        }
    }
}

impl FirewallRuleDraft {
    pub fn from_rule(rule: &FirewallRule) -> Self {
        let (scope_kind, scope_pubkey, scope_ip) = match &rule.scope {
            PeerScope::AnyPeer => (ScopeKind::AnyPeer, String::new(), String::new()),
            PeerScope::PeerPubkey { pubkey_hex } => {
                (ScopeKind::PeerPubkey, pubkey_hex.clone(), String::new())
            }
            PeerScope::VirtualIp { ip } => (ScopeKind::VirtualIp, String::new(), ip.to_string()),
            PeerScope::Broadcast => (ScopeKind::Broadcast, String::new(), String::new()),
        };
        Self {
            label: rule.label.clone(),
            enabled: rule.enabled,
            direction: rule.direction,
            protocol: rule.protocol,
            ports_input: rule.port_range.format_display(),
            scope_kind,
            scope_pubkey,
            scope_ip,
        }
    }

    pub fn to_rule(&self, row_num: usize) -> Result<FirewallRule, String> {
        let port_range = PortRange::parse_str(&self.ports_input)
            .map_err(|e| format!("rule #{row_num}: {e}"))?;
        let scope = match self.scope_kind {
            ScopeKind::AnyPeer => PeerScope::AnyPeer,
            ScopeKind::Broadcast => PeerScope::Broadcast,
            ScopeKind::PeerPubkey => {
                let raw = self.scope_pubkey.trim();
                let pk = parse_pubkey_hex(raw)
                    .map_err(|e| format!("rule #{row_num}: invalid peer key: {e}"))?;
                PeerScope::PeerPubkey {
                    pubkey_hex: hex::encode(pk),
                }
            }
            ScopeKind::VirtualIp => {
                let raw = self.scope_ip.trim();
                let ip = raw
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("rule #{row_num}: invalid IPv4 address '{raw}'"))?;
                PeerScope::VirtualIp { ip }
            }
        };
        Ok(FirewallRule {
            label: self.label.trim().to_string(),
            enabled: self.enabled,
            direction: self.direction,
            protocol: self.protocol,
            port_range,
            scope,
        })
    }

    fn has_tcp_bcast_or_mcast_warning(&self) -> bool {
        if self.protocol == RuleProtocol::Udp {
            return false;
        }
        match self.scope_kind {
            ScopeKind::Broadcast => true,
            ScopeKind::VirtualIp => self
                .scope_ip
                .trim()
                .parse::<Ipv4Addr>()
                .is_ok_and(|ip| ip.is_multicast() || ip == Ipv4Addr::BROADCAST),
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FirewallModalState {
    pub open: bool,
    pub target: Option<FirewallModalTarget>,
    pub is_general_lan: bool,
    pub selected_template_id: Option<String>,
    pub selected_profile_id: Option<String>,
    pub profile_name_input: String,
    pub template_append_mode: bool,
    pub allow_icmp: bool,
    pub allow_file_transfer: bool,
    pub rules: Vec<FirewallRuleDraft>,
    pub error: Option<String>,
    pub info_banner: Option<String>,
}

impl Default for FirewallModalState {
    fn default() -> Self {
        Self {
            open: false,
            target: None,
            is_general_lan: true,
            selected_template_id: None,
            selected_profile_id: None,
            profile_name_input: String::new(),
            template_append_mode: false,
            allow_icmp: true,
            allow_file_transfer: true,
            rules: Vec::new(),
            error: None,
            info_banner: None,
        }
    }
}

impl FirewallModalState {
    pub fn open_for_target(
        &mut self,
        target: FirewallModalTarget,
        selection: &RoomFirewallSelection,
        profiles: &[SavedFirewallProfile],
    ) {
        self.open = true;
        self.target = Some(target);
        self.template_append_mode = false;
        self.error = None;
        self.info_banner = None;
        self.selected_template_id = None;
        self.selected_profile_id = None;
        self.profile_name_input.clear();

        match selection {
            RoomFirewallSelection::GeneralLan => {
                self.is_general_lan = true;
                self.allow_icmp = true;
                self.allow_file_transfer = true;
                self.rules.clear();
            }
            RoomFirewallSelection::BuiltinTemplate { template_id } => {
                self.is_general_lan = false;
                if let Some(tpl) = BuiltinFirewallTemplate::from_id(template_id) {
                    self.selected_template_id = Some(tpl.id().to_string());
                    self.load_rule_set(&tpl.to_rule_set());
                } else {
                    self.is_general_lan = true;
                    self.rules.clear();
                }
            }
            RoomFirewallSelection::SavedProfile { profile_id } => {
                self.is_general_lan = false;
                if let Some(prof) = profiles.iter().find(|p| p.id == *profile_id) {
                    self.selected_profile_id = Some(prof.id.clone());
                    self.profile_name_input = prof.name.clone();
                    self.load_rule_set(&prof.rule_set);
                } else {
                    self.is_general_lan = true;
                    self.rules.clear();
                }
            }
            RoomFirewallSelection::InlineRules { rule_set } => {
                self.is_general_lan = false;
                self.load_rule_set(rule_set);
            }
        }
    }

    pub fn load_rule_set(&mut self, rs: &FirewallRuleSet) {
        self.allow_icmp = rs.allow_icmp;
        self.allow_file_transfer = rs.allow_file_transfer;
        self.rules = rs.rules.iter().map(FirewallRuleDraft::from_rule).collect();
    }

    pub fn build_rule_set(&self, subnet_base: Ipv4Addr) -> Result<FirewallRuleSet, String> {
        let mut rules = Vec::with_capacity(self.rules.len());
        for (idx, draft) in self.rules.iter().enumerate() {
            rules.push(draft.to_rule(idx + 1)?);
        }
        let rs = FirewallRuleSet {
            allow_icmp: self.allow_icmp,
            allow_file_transfer: self.allow_file_transfer,
            rules,
        };
        let cfg = VlanFilterConfig {
            preset: VlanPreset::RuleSet(rs.clone()),
            subnet_base,
            ..VlanFilterConfig::default()
        };
        cfg.validate()?;
        Ok(rs)
    }

    fn build_selection(&self, subnet_base: Ipv4Addr) -> Result<RoomFirewallSelection, String> {
        if self.is_general_lan {
            return Ok(RoomFirewallSelection::GeneralLan);
        }
        if let Some(ref pid) = self.selected_profile_id {
            let _ = self.build_rule_set(subnet_base)?;
            return Ok(RoomFirewallSelection::SavedProfile {
                profile_id: pid.clone(),
            });
        }
        if let Some(ref tid) = self.selected_template_id {
            if let Some(tpl) = BuiltinFirewallTemplate::from_id(tid) {
                let rs = self.build_rule_set(subnet_base)?;
                if rs == tpl.to_rule_set() {
                    return Ok(RoomFirewallSelection::BuiltinTemplate {
                        template_id: tid.clone(),
                    });
                }
            }
        }
        let rs = self.build_rule_set(subnet_base)?;
        Ok(RoomFirewallSelection::InlineRules { rule_set: rs })
    }
}

/// Action returned by the shared grouped firewall switcher ComboBox.
pub enum SwitcherAction {
    Selected(RoomFirewallSelection),
    OpenEditor,
}

/// Renders the grouped Firewall Profile Switcher ComboBox used in both the Room toolbar
/// and the Permanent Room modal.
pub fn render_firewall_switcher_combo(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    width: f32,
    current: &RoomFirewallSelection,
    profiles: &[SavedFirewallProfile],
) -> Option<SwitcherAction> {
    let mut action = None;
    let summary = current.display_summary(profiles);
    egui::ComboBox::from_id_salt(id_salt)
        .selected_text(summary)
        .width(width)
        .show_ui(ui, |ui| {
            let is_general = matches!(current, RoomFirewallSelection::GeneralLan);
            if ui
                .selectable_label(is_general, "General LAN (Allow All)")
                .clicked()
            {
                action = Some(SwitcherAction::Selected(RoomFirewallSelection::GeneralLan));
            }
            ui.separator();
            ui.label(
                egui::RichText::new("BUILT-IN TEMPLATES")
                    .color(theme::TEXT_MUTED)
                    .small()
                    .strong(),
            );
            for tpl in BuiltinFirewallTemplate::ALL {
                let active = matches!(
                    current,
                    RoomFirewallSelection::BuiltinTemplate { template_id }
                        if template_id.eq_ignore_ascii_case(tpl.id())
                );
                if ui
                    .selectable_label(active, tpl.display_name())
                    .on_hover_text(tpl.summary())
                    .clicked()
                {
                    action = Some(SwitcherAction::Selected(
                        RoomFirewallSelection::BuiltinTemplate {
                            template_id: tpl.id().to_string(),
                        },
                    ));
                }
            }
            if !profiles.is_empty() {
                ui.separator();
                ui.label(
                    egui::RichText::new("SAVED PROFILES")
                        .color(theme::TEXT_MUTED)
                        .small()
                        .strong(),
                );
                for prof in profiles {
                    let active = matches!(
                        current,
                        RoomFirewallSelection::SavedProfile { profile_id }
                            if profile_id == &prof.id
                    );
                    if ui.selectable_label(active, &prof.name).clicked() {
                        action = Some(SwitcherAction::Selected(
                            RoomFirewallSelection::SavedProfile {
                                profile_id: prof.id.clone(),
                            },
                        ));
                    }
                }
            }
            ui.separator();
            if ui
                .selectable_label(
                    matches!(current, RoomFirewallSelection::InlineRules { .. }),
                    "Edit Custom Rules...",
                )
                .clicked()
            {
                action = Some(SwitcherAction::OpenEditor);
            }
        });
    action
}

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.firewall_modal.open {
        return;
    }
    let Some(target) = app.firewall_modal.target.clone() else {
        app.firewall_modal.open = false;
        return;
    };

    let (target_label, subnet_base, vlan_running, room_peers): (
        String,
        Ipv4Addr,
        bool,
        Vec<(String, String, Ipv4Addr)>,
    ) = match &target {
        FirewallModalTarget::Room(rid) => {
            if let Some(r) = app.room_by_id(rid) {
                let snap = r.vlan_stats.snapshot();
                let peers = snap
                    .approved_peers
                    .into_iter()
                    .map(|p| {
                        let name = if p.name.trim().is_empty() {
                            p.peer_id
                        } else {
                            p.name
                        };
                        (name, p.pubkey_hex, p.virtual_ip)
                    })
                    .collect();
                (r.label.clone(), r.vlan_subnet_base, r.is_vlan_running(), peers)
            } else {
                app.firewall_modal.open = false;
                return;
            }
        }
        FirewallModalTarget::PermanentRoomModal => {
            let code = app.perm_modal_code.trim().to_ascii_uppercase();
            let subnet = if code.is_empty() {
                osf_vlan::DEFAULT_SUBNET_BASE
            } else {
                osf_vlan::deterministic_subnet_for_room(&code)
            };
            let lbl = if app.perm_modal_label.trim().is_empty() {
                "New Permanent Room".to_string()
            } else {
                app.perm_modal_label.trim().to_string()
            };
            (lbl, subnet, false, Vec::new())
        }
    };

    let friends_snapshot: Vec<(String, String)> = app
        .friends
        .iter()
        .map(|f| (f.nickname.clone(), f.pubkey_hex.clone()))
        .collect();
    let profiles_snapshot = app.firewall_profiles.clone();

    let mut open = app.firewall_modal.open;
    let mut apply_live = false;
    let mut save_and_close = false;
    let mut cancel_clicked = false;
    let mut save_profile_action: Option<(bool, String)> = None; // (as_new, name)
    let mut delete_profile_id: Option<String> = None;

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 32.0).min(820.0).max(380.0);
    let max_h = (screen.height() - 64.0).max(300.0);

    egui::Window::new("FIREWALL & PORT RULES")
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .max_height(max_h)
        .show(ctx, |ui| {
            let modal = &mut app.firewall_modal;

            // Header
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!("{target_label}  |  {subnet_base}/24"))
                        .color(Color32::WHITE)
                        .strong(),
                );
                ui.separator();
                if vlan_running {
                    ui.label(
                        egui::RichText::new("VLAN ACTIVE — CHANGES APPLY LIVE")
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
            ui.horizontal_wrapped(|ui| {
                if theme::subtab_button(ui, modal.is_general_lan, "[ALLOW ALL (GENERAL LAN)]")
                    .clicked()
                {
                    modal.is_general_lan = true;
                    modal.selected_template_id = None;
                    modal.selected_profile_id = None;
                    modal.error = None;
                    modal.info_banner = None;
                }
                if theme::subtab_button(
                    ui,
                    !modal.is_general_lan,
                    "[CUSTOM RULE SET (DEFAULT DENY)]",
                )
                .clicked()
                {
                    modal.is_general_lan = false;
                    modal.error = None;
                    modal.info_banner = None;
                }
            });
            ui.separator();

            // Built-in templates strip
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.label(
                    egui::RichText::new("TEMPLATES:")
                        .color(theme::TEXT_MUTED)
                        .small()
                        .strong(),
                );
                let mode_lbl = if modal.template_append_mode {
                    "[MODE: APPEND]"
                } else {
                    "[MODE: REPLACE]"
                };
                if ui
                    .small_button(mode_lbl)
                    .on_hover_text("Toggle whether clicking a template replaces current rules or appends to them")
                    .clicked()
                {
                    modal.template_append_mode = !modal.template_append_mode;
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for tpl in BuiltinFirewallTemplate::ALL {
                    let is_sel = !modal.is_general_lan
                        && modal.selected_profile_id.is_none()
                        && modal
                            .selected_template_id
                            .as_deref()
                            .is_some_and(|id| id == tpl.id());
                    let btn = if is_sel {
                        egui::Button::new(
                            egui::RichText::new(tpl.display_name())
                                .color(Color32::BLACK)
                                .small()
                                .strong(),
                        )
                        .fill(Color32::WHITE)
                    } else {
                        egui::Button::new(egui::RichText::new(tpl.display_name()).small())
                    };
                    if ui.add(btn).on_hover_text(tpl.summary()).clicked() {
                        let rs = tpl.to_rule_set();
                        modal.is_general_lan = false;
                        modal.selected_profile_id = None;
                        modal.error = None;
                        if modal.template_append_mode {
                            modal.selected_template_id = None;
                            let mut added = 0usize;
                            for r in rs.rules {
                                if modal.rules.len() >= MAX_FIREWALL_RULES {
                                    break;
                                }
                                modal.rules.push(FirewallRuleDraft::from_rule(&r));
                                added += 1;
                            }
                            modal.info_banner = Some(format!(
                                "Appended {added} rule(s) from '{}' template.",
                                tpl.display_name()
                            ));
                        } else {
                            modal.selected_template_id = Some(tpl.id().to_string());
                            modal.load_rule_set(&rs);
                            modal.info_banner = Some(format!(
                                "Loaded '{}' template ({} rule(s)).",
                                tpl.display_name(),
                                rs.rules.len()
                            ));
                        }
                    }
                }
            });
            ui.separator();

            // Saved custom profiles bar
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("PROFILE:")
                        .color(theme::TEXT_MUTED)
                        .small(),
                );
                let current_prof_name = modal
                    .selected_profile_id
                    .as_deref()
                    .and_then(|pid| profiles_snapshot.iter().find(|p| p.id == pid))
                    .map(|p| p.name.as_str())
                    .unwrap_or("(Room-Only Custom)");
                egui::ComboBox::from_id_salt("fw_modal_saved_profile_combo")
                    .selected_text(current_prof_name)
                    .width(170.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                modal.selected_profile_id.is_none(),
                                "(Room-Only Custom)",
                            )
                            .clicked()
                        {
                            modal.selected_profile_id = None;
                        }
                        for prof in &profiles_snapshot {
                            let active = modal.selected_profile_id.as_deref() == Some(&prof.id);
                            if ui.selectable_label(active, &prof.name).clicked() {
                                modal.is_general_lan = false;
                                modal.selected_template_id = None;
                                modal.selected_profile_id = Some(prof.id.clone());
                                modal.profile_name_input = prof.name.clone();
                                modal.load_rule_set(&prof.rule_set);
                                modal.error = None;
                                modal.info_banner =
                                    Some(format!("Loaded saved profile '{}'.", prof.name));
                            }
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut modal.profile_name_input)
                        .hint_text("Profile name...")
                        .desired_width(140.0),
                );
                if ui
                    .small_button("[SAVE PROFILE]")
                    .on_hover_text("Update selected profile (or create new if none selected)")
                    .clicked()
                {
                    let name = modal.profile_name_input.trim().to_string();
                    if name.is_empty() {
                        modal.error = Some("Enter a profile name before saving.".to_string());
                    } else {
                        save_profile_action = Some((modal.selected_profile_id.is_none(), name));
                    }
                }
                if ui
                    .small_button("[SAVE AS NEW]")
                    .on_hover_text("Save current rules as a new reusable profile")
                    .clicked()
                {
                    let name = modal.profile_name_input.trim().to_string();
                    if name.is_empty() {
                        modal.error = Some("Enter a profile name before saving.".to_string());
                    } else {
                        save_profile_action = Some((true, name));
                    }
                }
                if let Some(pid) = modal.selected_profile_id.clone() {
                    if ui
                        .small_button("[DELETE]")
                        .on_hover_text("Delete this saved profile (rooms keep their rules inline)")
                        .clicked()
                    {
                        delete_profile_id = Some(pid);
                    }
                }
            });
            ui.separator();

            // Main body
            if modal.is_general_lan {
                theme::panel_frame().inner_margin(12.0).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("ALLOW ALL TRAFFIC (GENERAL LAN)")
                            .color(Color32::WHITE)
                            .strong(),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(
                            "All unicast TCP/UDP/ICMP traffic within the room's virtual subnet and standard LAN broadcasts are allowed. Click any template above or switch to CUSTOM RULE SET to restrict specific ports and peers.",
                        )
                        .color(theme::TEXT_MUTED),
                    );
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(&mut modal.allow_icmp, "Allow ICMP Ping (in-subnet)")
                        .changed()
                    {
                        modal.selected_template_id = None;
                    }
                    if ui
                        .checkbox(
                            &mut modal.allow_file_transfer,
                            "Allow OSF File Transfer (TCP 39662)",
                        )
                        .changed()
                    {
                        modal.selected_template_id = None;
                    }
                    ui.separator();
                    ui.label(
                        egui::RichText::new(format!(
                            "{} / {MAX_FIREWALL_RULES} RULES",
                            modal.rules.len()
                        ))
                        .color(theme::TEXT_MUTED)
                        .small(),
                    );
                    ui.label(
                        egui::RichText::new("|  STATEFUL REPLIES AUTO-PERMITTED")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                });
                ui.add_space(4.0);

                let scroll_max_h = (max_h - 320.0).max(140.0);
                let mut remove_idx: Option<usize> = None;
                let mut dup_idx: Option<usize> = None;
                let mut modified = false;

                egui::ScrollArea::vertical()
                    .id_salt("fw_rules_table_scroll")
                    .max_height(scroll_max_h)
                    .show(ui, |ui| {
                        if modal.rules.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    "No allow rules defined — all non-exempt traffic will be blocked (default deny). Click [+ ADD RULE] or pick a template above.",
                                )
                                .color(theme::STATUS_ORANGE)
                                .small(),
                            );
                        } else {
                            // Header row
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.add_sized([26.0, 18.0], egui::Label::new(egui::RichText::new("ON").color(theme::TEXT_MUTED).small()));
                                ui.add_sized([115.0, 18.0], egui::Label::new(egui::RichText::new("LABEL").color(theme::TEXT_MUTED).small()));
                                ui.add_sized([82.0, 18.0], egui::Label::new(egui::RichText::new("DIR").color(theme::TEXT_MUTED).small()));
                                ui.add_sized([68.0, 18.0], egui::Label::new(egui::RichText::new("PROTO").color(theme::TEXT_MUTED).small()));
                                ui.add_sized([88.0, 18.0], egui::Label::new(egui::RichText::new("PORT(S)").color(theme::TEXT_MUTED).small()));
                                ui.add_sized([92.0, 18.0], egui::Label::new(egui::RichText::new("SCOPE").color(theme::TEXT_MUTED).small()));
                                ui.label(egui::RichText::new("TARGET").color(theme::TEXT_MUTED).small());
                            });
                            ui.separator();

                            for (idx, rule) in modal.rules.iter_mut().enumerate() {
                                ui.push_id(idx, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        if ui.checkbox(&mut rule.enabled, "").changed() {
                                            modified = true;
                                        }
                                        if ui
                                            .add(
                                                egui::TextEdit::singleline(&mut rule.label)
                                                    .hint_text("Rule name")
                                                    .desired_width(115.0),
                                            )
                                            .changed()
                                        {
                                            modified = true;
                                        }

                                        egui::ComboBox::from_id_salt("dir")
                                            .selected_text(rule.direction.display_label())
                                            .width(82.0)
                                            .show_ui(ui, |ui| {
                                                for d in [
                                                    RuleDirection::Inbound,
                                                    RuleDirection::Outbound,
                                                    RuleDirection::Both,
                                                ] {
                                                    if ui
                                                        .selectable_value(
                                                            &mut rule.direction,
                                                            d,
                                                            d.display_label(),
                                                        )
                                                        .changed()
                                                    {
                                                        modified = true;
                                                    }
                                                }
                                            });

                                        egui::ComboBox::from_id_salt("proto")
                                            .selected_text(rule.protocol.display_label())
                                            .width(68.0)
                                            .show_ui(ui, |ui| {
                                                for p in [
                                                    RuleProtocol::Tcp,
                                                    RuleProtocol::Udp,
                                                    RuleProtocol::Both,
                                                ] {
                                                    if ui
                                                        .selectable_value(
                                                            &mut rule.protocol,
                                                            p,
                                                            p.display_label(),
                                                        )
                                                        .changed()
                                                    {
                                                        modified = true;
                                                    }
                                                }
                                            });

                                        if ui
                                            .add(
                                                egui::TextEdit::singleline(&mut rule.ports_input)
                                                    .hint_text("80 or 1-9")
                                                    .desired_width(88.0),
                                            )
                                            .changed()
                                        {
                                            modified = true;
                                        }

                                        egui::ComboBox::from_id_salt("scope")
                                            .selected_text(rule.scope_kind.label())
                                            .width(92.0)
                                            .show_ui(ui, |ui| {
                                                for sk in [
                                                    ScopeKind::AnyPeer,
                                                    ScopeKind::PeerPubkey,
                                                    ScopeKind::VirtualIp,
                                                    ScopeKind::Broadcast,
                                                ] {
                                                    if ui
                                                        .selectable_value(
                                                            &mut rule.scope_kind,
                                                            sk,
                                                            sk.label(),
                                                        )
                                                        .changed()
                                                    {
                                                        modified = true;
                                                    }
                                                }
                                            });

                                        match rule.scope_kind {
                                            ScopeKind::AnyPeer => {
                                                ui.add_sized(
                                                    [132.0, 20.0],
                                                    egui::Label::new(
                                                        egui::RichText::new("All subnet peers")
                                                            .color(theme::TEXT_MUTED)
                                                            .small(),
                                                    ),
                                                );
                                            }
                                            ScopeKind::Broadcast => {
                                                ui.add_sized(
                                                    [132.0, 20.0],
                                                    egui::Label::new(
                                                        egui::RichText::new("Subnet bcast (UDP)")
                                                            .color(theme::TEXT_MUTED)
                                                            .small(),
                                                    ),
                                                );
                                            }
                                            ScopeKind::PeerPubkey => {
                                                let sel_lbl = if rule.scope_pubkey.trim().is_empty()
                                                {
                                                    "Select peer...".to_string()
                                                } else if let Ok(pk) =
                                                    parse_pubkey_hex(&rule.scope_pubkey)
                                                {
                                                    let fp = pubkey_fingerprint(&pk);
                                                    let hex_l = hex::encode(pk);
                                                    room_peers
                                                        .iter()
                                                        .find(|(_, k, _)| {
                                                            k.eq_ignore_ascii_case(&hex_l)
                                                        })
                                                        .map(|(n, _, _)| format!("{n} [{fp}]"))
                                                        .or_else(|| {
                                                            friends_snapshot
                                                                .iter()
                                                                .find(|(_, k)| {
                                                                    k.eq_ignore_ascii_case(&hex_l)
                                                                })
                                                                .map(|(n, _)| format!("{n} [{fp}]"))
                                                        })
                                                        .unwrap_or_else(|| format!("[{fp}]"))
                                                } else {
                                                    "Invalid key".to_string()
                                                };
                                                egui::ComboBox::from_id_salt("peer_pick")
                                                    .selected_text(sel_lbl)
                                                    .width(132.0)
                                                    .show_ui(ui, |ui| {
                                                        if !room_peers.is_empty() {
                                                            ui.label(
                                                                egui::RichText::new("ROOM PEERS")
                                                                    .color(theme::TEXT_MUTED)
                                                                    .small(),
                                                            );
                                                            for (name, pk_hex, vip) in &room_peers {
                                                                if !pk_hex.is_empty()
                                                                    && ui
                                                                        .selectable_label(
                                                                            rule.scope_pubkey
                                                                                .eq_ignore_ascii_case(
                                                                                    pk_hex,
                                                                                ),
                                                                            format!(
                                                                                "{name} ({vip})"
                                                                            ),
                                                                        )
                                                                        .clicked()
                                                                {
                                                                    rule.scope_pubkey =
                                                                        pk_hex.clone();
                                                                    modified = true;
                                                                }
                                                            }
                                                        }
                                                        if !friends_snapshot.is_empty() {
                                                            ui.label(
                                                                egui::RichText::new("FRIENDS")
                                                                    .color(theme::TEXT_MUTED)
                                                                    .small(),
                                                            );
                                                            for (nick, pk_hex) in &friends_snapshot
                                                            {
                                                                if ui
                                                                    .selectable_label(
                                                                        rule.scope_pubkey
                                                                            .eq_ignore_ascii_case(
                                                                                pk_hex,
                                                                            ),
                                                                        nick,
                                                                    )
                                                                    .clicked()
                                                                {
                                                                    rule.scope_pubkey =
                                                                        pk_hex.clone();
                                                                    modified = true;
                                                                }
                                                            }
                                                        }
                                                        ui.separator();
                                                        ui.label(
                                                            egui::RichText::new("Manual hex:")
                                                                .color(theme::TEXT_MUTED)
                                                                .small(),
                                                        );
                                                        if ui
                                                            .add(
                                                                egui::TextEdit::singleline(
                                                                    &mut rule.scope_pubkey,
                                                                )
                                                                .hint_text("64-hex Ed25519")
                                                                .desired_width(180.0),
                                                            )
                                                            .changed()
                                                        {
                                                            modified = true;
                                                        }
                                                    });
                                            }
                                            ScopeKind::VirtualIp => {
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 2.0;
                                                    if ui
                                                        .add(
                                                            egui::TextEdit::singleline(
                                                                &mut rule.scope_ip,
                                                            )
                                                            .hint_text("10.66.0.x")
                                                            .desired_width(98.0),
                                                        )
                                                        .changed()
                                                    {
                                                        modified = true;
                                                    }
                                                    egui::ComboBox::from_id_salt("ip_pick")
                                                        .selected_text("v")
                                                        .width(24.0)
                                                        .show_ui(ui, |ui| {
                                                            if ui
                                                                .selectable_label(
                                                                    false,
                                                                    "224.0.2.60 (Minecraft LAN)",
                                                                )
                                                                .clicked()
                                                            {
                                                                rule.scope_ip =
                                                                    "224.0.2.60".to_string();
                                                                modified = true;
                                                            }
                                                            for (name, _, vip) in &room_peers {
                                                                if ui
                                                                    .selectable_label(
                                                                        false,
                                                                        format!("{name} ({vip})"),
                                                                    )
                                                                    .clicked()
                                                                {
                                                                    rule.scope_ip =
                                                                        vip.to_string();
                                                                    modified = true;
                                                                }
                                                            }
                                                        });
                                                });
                                            }
                                        }

                                        if ui
                                            .small_button("[DUP]")
                                            .on_hover_text("Duplicate rule")
                                            .clicked()
                                        {
                                            dup_idx = Some(idx);
                                        }
                                        if ui
                                            .small_button("[×]")
                                            .on_hover_text("Delete rule")
                                            .clicked()
                                        {
                                            remove_idx = Some(idx);
                                        }
                                    });
                                    if rule.has_tcp_bcast_or_mcast_warning() {
                                        ui.label(
                                            egui::RichText::new(
                                                "  Note: broadcast/multicast scopes only match UDP packets (TCP will be ignored).",
                                            )
                                            .color(theme::STATUS_ORANGE)
                                            .small(),
                                        );
                                    }
                                });
                            }
                        }
                    });

                if modified {
                    modal.selected_template_id = None;
                    modal.info_banner = None;
                }
                if let Some(idx) = remove_idx {
                    modal.rules.remove(idx);
                    modal.selected_template_id = None;
                } else if let Some(idx) = dup_idx {
                    if modal.rules.len() < MAX_FIREWALL_RULES {
                        let copy = modal.rules[idx].clone();
                        modal.rules.insert(idx + 1, copy);
                        modal.selected_template_id = None;
                    }
                }

                ui.add_space(4.0);
                if ui
                    .add_enabled(
                        modal.rules.len() < MAX_FIREWALL_RULES,
                        egui::Button::new("[+ ADD RULE]"),
                    )
                    .clicked()
                {
                    modal.rules.push(FirewallRuleDraft::default());
                    modal.selected_template_id = None;
                    modal.info_banner = None;
                }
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
                if matches!(target, FirewallModalTarget::Room(_))
                    && ui
                        .button("[APPLY]")
                        .on_hover_text("Apply changes live without closing the editor")
                        .clicked()
                {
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

    if let Some((as_new, name)) = save_profile_action {
        match app.firewall_modal.build_rule_set(subnet_base) {
            Ok(rs) => {
                app.firewall_modal.is_general_lan = false;
                app.firewall_modal.selected_template_id = None;
                app.firewall_modal.error = None;
                if as_new || app.firewall_modal.selected_profile_id.is_none() {
                    let nanos = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(1);
                    let id = format!("fwp-{nanos:x}");
                    app.firewall_profiles.push(SavedFirewallProfile {
                        id: id.clone(),
                        name: name.clone(),
                        rule_set: rs,
                    });
                    app.firewall_modal.selected_profile_id = Some(id);
                    app.firewall_modal.info_banner =
                        Some(format!("Saved new firewall profile '{name}'."));
                } else if let Some(pid) = app.firewall_modal.selected_profile_id.clone() {
                    if let Some(existing) = app.firewall_profiles.iter_mut().find(|p| p.id == pid) {
                        existing.name = name.clone();
                        existing.rule_set = rs;
                    }
                    app.sync_rooms_using_firewall_profile(&pid);
                    app.firewall_modal.info_banner =
                        Some(format!("Updated firewall profile '{name}'."));
                }
                app.save_profile();
            }
            Err(err) => {
                app.firewall_modal.error = Some(err);
            }
        }
    }

    if let Some(pid) = delete_profile_id {
        app.delete_firewall_profile(&pid);
        app.firewall_modal.selected_profile_id = None;
        app.firewall_modal.info_banner = Some(
            "Deleted saved profile — current rules kept as inline room rules.".to_string(),
        );
    }

    if apply_live || save_and_close {
        match app.firewall_modal.build_selection(subnet_base) {
            Ok(selection) => {
                // If saving a profile-backed edit, push the edited rule_set into the profile first.
                if let RoomFirewallSelection::SavedProfile { ref profile_id } = selection {
                    if let Ok(rs) = app.firewall_modal.build_rule_set(subnet_base) {
                        let changed = app
                            .firewall_profiles
                            .iter_mut()
                            .find(|p| p.id == *profile_id)
                            .is_some_and(|p| {
                                if p.rule_set != rs {
                                    p.rule_set = rs;
                                    true
                                } else {
                                    false
                                }
                            });
                        if changed {
                            app.sync_rooms_using_firewall_profile(profile_id);
                            app.save_profile();
                        }
                    }
                }
                match &target {
                    FirewallModalTarget::Room(rid) => {
                        app.apply_firewall_selection_to_room(rid, selection);
                    }
                    FirewallModalTarget::PermanentRoomModal => {
                        app.perm_modal_preset_idx = selection.legacy_preset_idx();
                        app.perm_modal_firewall = selection;
                    }
                }
                app.firewall_modal.error = None;
                if save_and_close {
                    open = false;
                } else {
                    app.firewall_modal.info_banner =
                        Some("Applied firewall rules.".to_string());
                }
            }
            Err(err) => {
                app.firewall_modal.error = Some(err);
            }
        }
    }

    if cancel_clicked {
        open = false;
    }

    if !open {
        app.firewall_modal.open = false;
        app.firewall_modal.target = None;
    }
}
