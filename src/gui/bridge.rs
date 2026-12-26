//! State sync and callback wiring between [`App`] and Slint's [`MainWindow`].

use crate::app::{ActiveModalKind, App, Key, SafetyFocus, TAB_HOME, TAB_SETTINGS, handle_key};
use crate::config::{SettingId, ThemePreference};
use crate::engine::issue::Severity;
use crate::gui::{
    ArchivedRow, AuditRow, BackupRow, BannerState, EasyState, FindingItem, FindingsState,
    HomeState, LogLine, MainWindow, ModalState, ModuleCheckItem, NotCheckedGroup, SettingRow,
    SettingsState, ShortcutRow, Theme, WinMedicRuntime, keys, modals, motion, views,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::Instant;

/// Persistent `VecModel`s updated in-place so `Repeater`s keep animations and touch state.
#[derive(Default)]
pub struct UiModels {
    pub not_checked_groups: Rc<VecModel<NotCheckedGroup>>,
    pub forecast_lines: Rc<VecModel<SharedString>>,
    pub failed_notices: Rc<VecModel<SharedString>>,
    pub checks: Rc<VecModel<ModuleCheckItem>>,
    pub log_lines: Rc<VecModel<LogLine>>,
    pub module_filter_labels: Rc<VecModel<SharedString>>,
    pub findings_items: Rc<VecModel<FindingItem>>,
    pub fix_steps: Rc<VecModel<SharedString>>,
    pub fix_warnings: Rc<VecModel<SharedString>>,
    pub fix_notes: Rc<VecModel<SharedString>>,
    pub settings: Rc<VecModel<SettingRow>>,
    pub backups: Rc<VecModel<BackupRow>>,
    pub restore_points: Rc<VecModel<SharedString>>,
    pub archived: Rc<VecModel<ArchivedRow>>,
    pub audit_entries: Rc<VecModel<AuditRow>>,
    pub help_shortcuts: Rc<VecModel<ShortcutRow>>,
}

impl fmt::Debug for UiModels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiModels").finish_non_exhaustive()
    }
}

pub(crate) fn sync_vec_model<T: PartialEq + Clone + 'static>(
    model: &Rc<VecModel<T>>,
    next: &[T],
) -> ModelRc<T> {
    let (old_len, new_len) = (model.row_count(), next.len());
    for (i, item) in next.iter().take(old_len.min(new_len)).enumerate() {
        if model.row_data(i).as_ref() != Some(item) {
            model.set_row_data(i, item.clone());
        }
    }
    for item in next.iter().skip(old_len) {
        model.push(item.clone());
    }
    for i in (new_len..old_len).rev() {
        model.remove(i);
    }
    ModelRc::from(Rc::clone(model))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Scan,
    Repair,
}

#[derive(Debug, Default)]
pub struct UiState {
    pub not_checked_expanded: bool,
    pub restart_minimized: bool,
    pub not_checked_minimized: bool,
    pub crash_minimized: bool,
    pub log_open: bool,
    pub log_kind: Option<LogKind>,
    pub has_synced: bool,
    // Set when a minimized poll skips sync so index-bearing callbacks resync first.
    pub sync_pending: bool,
    pub models: UiModels,
}

impl UiState {
    pub fn effective_log_kind(&self, app: &App) -> LogKind {
        let busy_fix = app.repair.is_fixing || app.repair.total_to_fix > 0;
        self.log_kind.unwrap_or(if busy_fix {
            LogKind::Repair
        } else {
            LogKind::Scan
        })
    }
}

struct WindowViews(
    BannerState,
    EasyState,
    HomeState,
    FindingsState,
    SettingsState,
    ModalState,
);

struct FocusSnapshot {
    tab: i32,
    advanced: bool,
    modal: i32,
    sub_stage: (i32, i32, bool, i32),
    counts: (usize, usize),
    selected: Option<(usize, i32, i32)>,
    easy_cta: u8,
    hide_mask: u32,
    busy_mask: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusAction {
    None,
    FocusModal,
    FocusRootClearText,
    FocusRoot,
}

fn bits(flags: &[bool]) -> u32 {
    flags
        .iter()
        .enumerate()
        .fold(0u32, |m, (i, &b)| m | (u32::from(b) << i))
}

fn snap(w: &MainWindow, v: &WindowViews, models: &UiModels) -> FocusSnapshot {
    snap_raw(
        w.get_active_tab(),
        w.get_advanced_mode(),
        w.get_is_busy(),
        w.get_report_in_status(),
        v,
        models,
    )
}

fn snap_raw(
    tab: i32,
    adv: bool,
    busy: bool,
    rep: bool,
    v: &WindowViews,
    models: &UiModels,
) -> FocusSnapshot {
    let (b, e, h, f, s, m) = (&v.0, &v.1, &v.2, &v.3, &v.4, &v.5);
    // Easy mode renders crash/restart notices inline regardless of toast minimization.
    let inline = tab == TAB_HOME as i32 && !adv;
    let show_nc = !inline && b.show_not_checked && !b.not_checked_minimized;
    let selected = models
        .findings_items
        .iter()
        .enumerate()
        .find(|(_, x)| x.highlighted)
        .map(|(p, x)| (p, x.issue_index, x.row_mode));
    let easy_cta = if adv {
        0
    } else {
        u8::from(e.can_repair) | (u8::from(e.show_copy_for_ai) << 1)
    };
    let hide_mask = bits(&[
        h.log_open,
        !f.search_query.is_empty(),
        f.has_active_filters,
        f.detail.has_selection,
        h.open_count > 0,
        !adv && e.dry_run,
        rep,
        b.show_crash && (inline || !b.crash_minimized),
        b.show_restart && (inline || !b.restart_minimized),
        show_nc,
        show_nc && !b.not_checked_single,
        b.show_update,
    ]);
    let busy_mask = bits(&[busy, s.restore_points_loading, s.update_check_in_progress]) as u8;
    FocusSnapshot {
        tab,
        advanced: adv,
        modal: m.active_modal,
        sub_stage: (e.stage, h.stage, h.show_checks, s.active_page),
        counts: (
            models.findings_items.row_count(),
            models.archived.row_count(),
        ),
        selected,
        easy_cta,
        hide_mask,
        busy_mask,
    }
}

fn decide_focus(
    prev: Option<&FocusSnapshot>,
    next: &FocusSnapshot,
    rail: bool,
    typing: bool,
) -> FocusAction {
    let Some(p) = prev else {
        return if next.modal != modals::MODAL_NONE {
            FocusAction::FocusModal
        } else {
            FocusAction::FocusRootClearText
        };
    };
    if p.modal != next.modal {
        return if next.modal == modals::MODAL_NONE {
            FocusAction::FocusRootClearText
        } else {
            FocusAction::FocusModal
        };
    }
    if next.modal != modals::MODAL_NONE {
        return FocusAction::None;
    }
    let (home, set) = (next.tab == TAB_HOME as i32, next.tab == TAB_SETTINGS as i32);
    // The settings page rail outlives the page it switches.
    if p.tab != next.tab
        || p.advanced != next.advanced
        || (!next.advanced && home && p.sub_stage.0 != next.sub_stage.0)
        || (next.advanced
            && home
            && (p.sub_stage.1 != next.sub_stage.1 || p.sub_stage.2 != next.sub_stage.2))
        || (set && p.sub_stage.3 != next.sub_stage.3 && !rail)
    {
        return FocusAction::FocusRootClearText;
    }
    let lost = (p.hide_mask & !next.hide_mask) != 0
        || (next.busy_mask & !p.busy_mask) != 0
        || next.counts.0 < p.counts.0
        || (p.counts.0 == 0) != (next.counts.0 == 0)
        || (p.selected.is_some() && p.selected != next.selected)
        || (!next.advanced && p.easy_cta != next.easy_cta)
        || next.counts.1 < p.counts.1;
    if lost && !typing {
        FocusAction::FocusRoot
    } else {
        FocusAction::None
    }
}

fn app_contains_cjk(app: &App) -> bool {
    let has = motion::contains_cjk_ideographs;
    app.status_message.as_deref().is_some_and(has)
        || has(app.search_query())
        || app.issues.iter().any(|i| {
            [&i.title, &i.description, &i.category, &i.technical_details]
                .into_iter()
                .any(|s| has(s))
        })
        || app.scan.not_checked.iter().any(|u| has(&u.note))
        || app
            .scan
            .module_progress_list
            .iter()
            .any(|m| has(&m.name) || has(&m.step))
        || app
            .scan
            .log_messages
            .iter()
            .chain(&app.repair.console_lines)
            .any(|l| has(l))
}

pub(crate) fn effective_ui_fonts(app: &App) -> (&'static str, &'static str) {
    match motion::preferred_ui_font() {
        "Microsoft JhengHei UI" => ("Microsoft JhengHei UI", "Microsoft JhengHei UI"),
        "Segoe UI" if app_contains_cjk(app) => ("Microsoft YaHei UI", "Microsoft YaHei UI"),
        "Segoe UI" => ("Segoe UI", "Consolas"),
        base => (base, "Microsoft YaHei UI"),
    }
}

pub(crate) fn effective_status_message(app: &App) -> String {
    if let Some(m) = app.status_message.as_deref()
        && !(app.is_busy() && m == "Ready")
    {
        return m.into();
    }
    match (
        app.scan.is_scanning,
        app.repair.is_fixing,
        app.safety.is_restoring,
    ) {
        (true, _, _) if app.scan.overall_progress > 0 => {
            format!("Scanning... {}%", app.scan.overall_progress.min(100))
        }
        (true, _, _) => "Scanning...".into(),
        (_, true, _) if app.dry_run => "Simulating repairs...".into(),
        (_, true, _) if app.repair.total_to_fix > 0 => format!(
            "Repairing... {} of {} done",
            (app.repair.fixed_count + app.repair.failed_count).min(app.repair.total_to_fix),
            app.repair.total_to_fix
        ),
        (_, true, _) => "Repairing...".into(),
        (_, _, true) => "Restoring backup...".into(),
        _ => "Ready".into(),
    }
}

macro_rules! sync_prop {
    ($obj:expr, $g:ident, $s:ident, $v:expr) => {{
        let v = $v;
        if $obj.$g() != v {
            $obj.$s(v);
        }
    }};
}

/// Read-only projection of [`App`] and throttled [`motion::AppearanceState`] into [`MainWindow`].
pub fn sync_to_window(
    window: &MainWindow,
    app: &App,
    appearance: &motion::AppearanceState,
    ui: &mut UiState,
) {
    ui.sync_pending = false;
    if app.scan.is_scanning {
        (ui.not_checked_expanded, ui.not_checked_minimized) = (false, false);
    }
    if !app.restart_pending() {
        ui.restart_minimized = false;
    }
    if app.overlays.crash_offer.is_none() {
        ui.crash_minimized = false;
    }

    let prev_v = WindowViews(
        window.get_banners(),
        window.get_easy(),
        window.get_home(),
        window.get_findings(),
        window.get_settings(),
        window.get_modals(),
    );
    let prev = ui.has_synced.then(|| snap(window, &prev_v, &ui.models));

    let (ui_font, mono_font) = effective_ui_fonts(app);
    let t = window.global::<Theme>();
    sync_prop!(t, get_dark_mode, set_dark_mode, appearance.dark_mode);
    sync_prop!(
        t,
        get_reduced_motion,
        set_reduced_motion,
        appearance.motion.is_reduced()
    );
    sync_prop!(
        t,
        get_font_family,
        set_font_family,
        SharedString::from(ui_font)
    );
    sync_prop!(
        t,
        get_mono_family,
        set_mono_family,
        SharedString::from(mono_font)
    );
    sync_prop!(t, get_modal_open, set_modal_open, app.dialog_open());

    let next_v = WindowViews(
        build_banners(app, ui),
        views::easy::build_state(app, &ui.models),
        views::home::build_state(app, ui.log_open, ui.effective_log_kind(app), &ui.models),
        views::findings::build_state(app, &ui.models),
        views::settings::build_state(app, &ui.models),
        modals::build_state(app, &ui.models),
    );
    let (tab, busy, rep) = (
        app.active_tab as i32,
        !app.can_start_operation(),
        app.report_in_status().is_some(),
    );
    let next = snap_raw(
        tab,
        app.config.advanced_mode,
        busy,
        rep,
        &next_v,
        &ui.models,
    );

    sync_prop!(window, get_active_tab, set_active_tab, tab);
    sync_prop!(
        window,
        get_advanced_mode,
        set_advanced_mode,
        app.config.advanced_mode
    );
    sync_prop!(window, get_is_busy, set_is_busy, busy);
    sync_prop!(
        window,
        get_status_message,
        set_status_message,
        SharedString::from(effective_status_message(app))
    );
    sync_prop!(window, get_report_in_status, set_report_in_status, rep);
    let first = !ui.has_synced;
    if first {
        window.set_version_text(format!("WinMedic {}", env!("CARGO_PKG_VERSION")).into());
    }
    if first || prev_v.0 != next_v.0 {
        window.set_banners(next_v.0);
    }
    if first || prev_v.1 != next_v.1 {
        window.set_easy(next_v.1);
    }
    if first || prev_v.2 != next_v.2 {
        window.set_home(next_v.2);
    }
    if first || prev_v.3 != next_v.3 {
        window.set_findings(next_v.3);
    }
    if first || prev_v.4 != next_v.4 {
        window.set_settings(next_v.4);
    }
    if first || prev_v.5 != next_v.5 {
        window.set_modals(next_v.5);
    }
    ui.has_synced = true;

    match decide_focus(
        prev.as_ref(),
        &next,
        window.get_settings_rail_focused(),
        window.get_text_input_focused(),
    ) {
        FocusAction::None => {}
        FocusAction::FocusModal => {
            window.set_text_input_focused(false);
            window.invoke_focus_modal();
        }
        FocusAction::FocusRootClearText => {
            window.set_text_input_focused(false);
            window.invoke_focus_root();
        }
        FocusAction::FocusRoot => window.invoke_focus_root(),
    }
}

macro_rules! bind_cb {
    ($w:expr, $r:expr, bg: [$( ($m:ident, |$rt:ident $(, $a:ident)*| $b:expr) ),+ $(,)?]) => {
        $( {
            let (wk, rt) = ($w.as_weak(), Rc::clone($r));
            $w.$m(move |$($a),*| {
                let mut $rt = rt.borrow_mut();
                if let Some(win) = wk.upgrade() && !$rt.app.dialog_open() { $b; $rt.sync_all(&win); }
            });
        } )+
    };
    ($w:expr, $r:expr, modal: [$( ($m:ident, |$rt:ident $(, $a:ident)*| $b:expr) ),+ $(,)?]) => {
        $( {
            let (wk, rt) = ($w.as_weak(), Rc::clone($r));
            $w.$m(move |$($a),*| {
                let mut $rt = rt.borrow_mut();
                if let Some(win) = wk.upgrade() { $b; $rt.sync_all(&win); }
            });
        } )+
    };
}

fn select_setting(rt: &mut WinMedicRuntime, idx: i32, edit: bool) {
    if let Ok(i) = usize::try_from(idx)
        && let Some(id) = SettingId::from_index(i)
    {
        rt.app.safety.focus = SafetyFocus::Settings;
        rt.app.select_setting(id);
        if edit {
            rt.app.open_setting_input();
        } else {
            rt.app.toggle_current_setting();
        }
    }
}

pub fn bind_callbacks(window: &MainWindow, runtime: Rc<RefCell<WinMedicRuntime>>) {
    let (weak, rt_k) = (window.as_weak(), Rc::clone(&runtime));
    window.on_key_pressed(move |ev| {
        let Some(win) = weak.upgrade() else {
            return slint::private_unstable_api::re_exports::EventResult::Reject;
        };
        let mut rt = rt_k.borrow_mut();
        let (typing, dlg) = (win.get_text_input_focused(), rt.app.dialog_open());
        let Some(key) = keys::translate_with_modifiers(
            ev.text.as_str(),
            ev.modifiers.control,
            ev.modifiers.alt,
            ev.modifiers.meta,
            ev.modifiers.shift,
            ev.repeat,
            typing,
            dlg,
        ) else {
            return slint::private_unstable_api::re_exports::EventResult::Reject;
        };
        if matches!(key, Key::Char('l' | 'L'))
            && !typing
            && !dlg
            && rt.app.config.advanced_mode
            && rt.app.active_tab == TAB_HOME
        {
            rt.ui.log_open = !rt.ui.log_open;
        } else {
            handle_key(&mut rt.app, key);
        }
        rt.sync_all(&win);
        slint::private_unstable_api::re_exports::EventResult::Accept
    });
    bind_cb!(window, &runtime, bg: [
        (on_select_tab, |rt, tab| if let Ok(i) = usize::try_from(tab) { rt.app.goto_tab(i); }),
        (on_toggle_advanced_mode, |rt| rt.app.toggle_advanced_mode()),
        (on_export_report, |rt| rt.app.export_report_with_notice()),
        (on_open_report_folder, |rt| views::settings::open_report_folder(&mut rt.app)),
        (on_copy_for_ai, |rt| { let _ = rt.app.copy_for_ai(); }),
        (on_open_help, |rt| rt.app.open_help()),
        (on_restart_now, |rt| rt.app.show_reboot_notice()),
        (on_toggle_not_checked_details, |rt| rt.ui.not_checked_expanded = !rt.ui.not_checked_expanded),
        (on_update_now, |rt| rt.app.show_update_notice()),
        (on_open_crash_report, |rt| rt.app.open_crash_report()),
        (on_dismiss_crash_offer, |rt| rt.app.dismiss_crash_offer()),
        (on_minimize_restart_toast, |rt| rt.ui.restart_minimized = true),
        (on_minimize_not_checked_toast, |rt| rt.ui.not_checked_minimized = true),
        (on_minimize_crash_toast, |rt| rt.ui.crash_minimized = true),
        (on_toggle_notifications, |rt| {
            let (c, r, n) = active_toasts(&rt.app);
            let any = (r && !rt.ui.restart_minimized) || (n && !rt.ui.not_checked_minimized) || (c && !rt.ui.crash_minimized);
            (rt.ui.restart_minimized, rt.ui.not_checked_minimized, rt.ui.crash_minimized) = (r && any, n && any, c && any);
        }),
        (on_start_scan, |rt| rt.app.start_scan()),
        (on_start_repairs, |rt| rt.app.start_repairs()),
        (on_cancel_operation, |rt| { rt.app.cancel_current_operation(); }),
        (on_toggle_dry_run, |rt| rt.app.toggle_dry_run()),
        (on_toggle_log_open, |rt| rt.ui.log_open = !rt.ui.log_open),
        (on_select_log_kind, |rt, k| rt.ui.log_kind = Some(if k == 1 { LogKind::Repair } else { LogKind::Scan })),
        (on_search_changed, |rt, q| rt.app.set_search_query(q.as_str())),
        (on_toggle_severity_filter, |rt, s| rt.app.toggle_severity_filter(match s { 2 => Severity::Critical, 1 => Severity::Warning, _ => Severity::Info })),
        (on_select_module_filter, |rt, idx| if !rt.ui.sync_pending && let Ok(i) = usize::try_from(idx) { rt.app.select_module_filter_index(i); }),
        (on_clear_filters, |rt| rt.app.clear_filters()),
        (on_select_all, |rt| rt.app.select_all_issues()),
        (on_select_none, |rt| rt.app.deselect_all_issues()),
        (on_select_row, |rt, p| if !rt.ui.sync_pending && let Ok(p) = usize::try_from(p) { rt.app.select_filtered_row(p); }),
        (on_toggle_issue, |rt, p, i| if !rt.ui.sync_pending && let (Ok(p), Ok(i)) = (usize::try_from(p), usize::try_from(i)) { rt.app.toggle_issue(p, i); }),
        (on_archive_issue, |rt, i| if !rt.ui.sync_pending && let Ok(i) = usize::try_from(i) { rt.app.archive_issue(i); }),
        (on_select_settings_page, |rt, idx| if let Some(p) = views::settings::page_from_index(idx) { rt.app.open_settings_page(p); }),
        (on_set_theme, |rt, idx| if let Ok(i) = usize::try_from(idx) && let Some(p) = ThemePreference::from_index(i) { rt.app.set_theme_preference(p); }),
        (on_toggle_setting, |rt, idx| select_setting(&mut rt, idx, false)),
        (on_edit_setting, |rt, idx| select_setting(&mut rt, idx, true)),
        (on_check_for_updates, |rt| rt.app.check_for_updates_now()),
        (on_select_backup, |rt, p| if !rt.ui.sync_pending && let Ok(p) = usize::try_from(p) { rt.app.safety.focus = SafetyFocus::Backups; rt.app.safety.selected_backup_index = p; }),
        (on_restore_backup, |rt| if !rt.ui.sync_pending { rt.app.request_rollback(); }),
        (on_refresh_restore_points, |rt| rt.app.refresh_restore_points()),
        (on_show_archived_again, |rt, id| rt.app.show_archived_again(id.as_str())),
        (on_request_remove, |rt| rt.app.request_remove()),
        (on_open_log_folder, |rt| views::settings::open_log_folder(&mut rt.app)),
        (on_open_undo_changes, |rt| {
            rt.app.goto_tab(TAB_SETTINGS);
            rt.app.open_settings_page(crate::app::SettingsPage::Undo);
        }),
    ]);
    bind_cb!(window, &runtime, modal: [
        (on_open_usage_preview, |rt| if matches!(rt.app.active_modal_kind(), None | Some(ActiveModalKind::UsageConsent)) { rt.app.open_usage_preview(); }),
        (on_confirm_accept, |rt| rt.app.confirm_pending_action()),
        (on_confirm_dismiss, |rt| rt.app.dismiss_confirm()),
        (on_crash_send, |rt| rt.app.send_crash_report()),
        (on_crash_save, |rt| rt.app.save_crash_report()),
        (on_crash_close, |rt| rt.app.close_crash_report()),
        (on_crash_copy, |rt| if let Some(p) = rt.app.crash_report().map(|r| r.preview()) { modals::copy_to_clipboard_for_app(&mut rt.app, &p, "Crash report copied to clipboard."); }),
        (on_usage_preview_close, |rt| rt.app.close_usage_preview()),
        (on_usage_preview_copy, |rt| if let Some(t) = rt.app.usage_preview().map(str::to_owned) { modals::copy_to_clipboard_for_app(&mut rt.app, &t, "Usage report JSON copied to clipboard."); }),
        (on_first_start_updates_toggled, |rt, c| rt.app.set_first_start_updates_checked(c)),
        (on_usage_consent_toggled, |rt, c| rt.app.set_usage_consent_checked(c)),
        (on_usage_consent_continue, |rt| rt.app.confirm_usage_question()),
        (on_setting_input_changed, |rt, v| rt.app.set_setting_input_buffer(v.as_str())),
        (on_setting_input_submit, |rt| rt.app.submit_setting_input()),
        (on_setting_input_cancel, |rt| rt.app.cancel_setting_input()),
        (on_help_close, |rt| rt.app.close_help()),
    ]);
}

const UPDATE_QUOTES: [&str; 6] = [
    "Even medics need their booster shot",
    "Physician, heal thyself",
    "An update a day keeps the bluescreen away",
    "Doctor's orders: one update, to be taken now",
    "This medic is still reading last year's textbook",
    "Fresh medicine just arrived — no appointment needed",
];

fn update_quote() -> &'static str {
    static TURNS: OnceLock<(Instant, [usize; 6])> = OnceLock::new();
    let (since, order) = TURNS.get_or_init(|| {
        let seed = RandomState::new();
        let mut o = std::array::from_fn(|i| i);
        o.sort_by_key(|&i| seed.hash_one(i));
        (Instant::now(), o)
    });
    UPDATE_QUOTES[order[(since.elapsed().as_secs() / 30) as usize % 6]]
}

fn ver(tag: &str) -> String {
    format!("v{}", tag.trim_start_matches(['v', 'V']))
}

fn active_toasts(app: &App) -> (bool, bool, bool) {
    let page_asks = app.active_tab != TAB_SETTINGS && views::easy::asks_for_restart(app);
    (
        app.overlays.crash_offer.is_some(),
        app.restart_pending() && !page_asks,
        !app.scan.is_scanning && !app.scan.not_checked.is_empty(),
    )
}

fn build_banners(app: &App, ui: &UiState) -> BannerState {
    let (crash, restart, nc) = active_toasts(app);
    let (nc_summary, nc_single, nc_groups) = if !nc {
        (String::new(), true, Vec::new())
    } else if let [only] = app.scan.not_checked.as_slice() {
        (only.note.clone(), true, Vec::new())
    } else {
        let mut ids = Vec::new();
        for u in &app.scan.not_checked {
            if !ids.contains(&u.module_id.as_str()) {
                ids.push(u.module_id.as_str());
            }
        }
        let g = ids
            .iter()
            .map(|&c| NotCheckedGroup {
                module_name: views::findings::module_display_name(app, c).into(),
                notes_text: app
                    .scan
                    .not_checked
                    .iter()
                    .filter(|n| n.module_id == c)
                    .map(|n| n.note.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .into(),
            })
            .collect();
        (
            format!(
                "{} could not check everything.",
                views::home::plural(ids.len(), "check")
            ),
            false,
            g,
        )
    };
    let (show_update, quote, latest, line) = app.available_update.as_ref().map_or_else(
        || (false, "", String::new(), String::new()),
        |u| {
            (
                true,
                update_quote(),
                ver(&u.latest_version),
                format!(
                    "Click to open download page · You have {}",
                    ver(&u.current_version)
                ),
            )
        },
    );
    let waiting = [
        (crash, ui.crash_minimized),
        (restart, ui.restart_minimized),
        (nc, ui.not_checked_minimized),
    ];
    let open = waiting.iter().position(|(s, m)| *s && !m);
    let total = waiting.iter().filter(|(s, _)| *s).count() as i32;
    let pos = open
        .filter(|_| total > 1)
        .map(|i| {
            format!(
                "{} of {total}",
                waiting[..=i].iter().filter(|(s, _)| *s).count()
            )
        })
        .unwrap_or_default();
    BannerState {
        show_restart: restart,
        restart_minimized: open != Some(1),
        restart_text: views::easy::restart_pending_text(app.repairs_waiting_for_restart(), ".")
            .into(),
        can_restart: app.can_start_operation(),
        show_not_checked: nc,
        not_checked_minimized: open != Some(2),
        not_checked_summary: nc_summary.into(),
        not_checked_single: nc_single,
        not_checked_expanded: ui.not_checked_expanded,
        not_checked_groups: sync_vec_model(&ui.models.not_checked_groups, &nc_groups),
        show_update,
        update_quote: quote.into(),
        update_version: latest.into(),
        update_line: line.into(),
        update_show_shortcut: app.active_tab != TAB_SETTINGS,
        show_crash: crash,
        crash_minimized: open != Some(0),
        toast_position: pos.into(),
        toast_total_count: total,
        toast_minimized_count: total - i32::from(open.is_some()),
    }
}
