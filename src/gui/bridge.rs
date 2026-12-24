//! State synchronization and callback wiring between [`crate::app::App`] and
//! Slint's [`crate::gui::MainWindow`].

use crate::app::{ActiveModalKind, App, Key, SafetyFocus, TAB_HOME, TAB_SETTINGS, handle_key};
use crate::config::{SettingId, ThemePreference};
use crate::engine::issue::Severity;
use crate::gui::{
    ArchivedRow, AuditRow, BackupRow, BannerState, EasyState, FindingItem, FindingsState,
    HomeState, LogLine, MainWindow, ModalState, ModuleCheckItem, NotCheckedGroup, SettingRow,
    SettingsState, ShortcutRow, Theme, WinMedicRuntime, keys, modals, motion, views,
};
use crate::utils::fs_stats::format_bytes;
use crate::utils::updater::UpdateInfo;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::Instant;

/// Persistent Slint `VecModel`s reused across `sync_to_window` calls so
/// `Repeater`s update rows in-place instead of tearing down and recreating
/// widgets on every 40 ms / 1 s poll tick (preserving smooth progress bar
/// animations and preventing mid-click `TouchArea` resets).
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

impl Default for UiModels {
    fn default() -> Self {
        Self {
            not_checked_groups: Rc::new(VecModel::default()),
            forecast_lines: Rc::new(VecModel::default()),
            failed_notices: Rc::new(VecModel::default()),
            checks: Rc::new(VecModel::default()),
            log_lines: Rc::new(VecModel::default()),
            module_filter_labels: Rc::new(VecModel::default()),
            findings_items: Rc::new(VecModel::default()),
            fix_steps: Rc::new(VecModel::default()),
            fix_warnings: Rc::new(VecModel::default()),
            fix_notes: Rc::new(VecModel::default()),
            settings: Rc::new(VecModel::default()),
            backups: Rc::new(VecModel::default()),
            restore_points: Rc::new(VecModel::default()),
            archived: Rc::new(VecModel::default()),
            audit_entries: Rc::new(VecModel::default()),
            help_shortcuts: Rc::new(VecModel::default()),
        }
    }
}

impl fmt::Debug for UiModels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiModels").finish_non_exhaustive()
    }
}

/// Update `model` in-place so only changed rows notify Slint's `Repeater`,
/// returning a [`ModelRc`] backed by the same persistent model without
/// allocating throwaway `VecModel`s on every tick.
pub(crate) fn sync_vec_model<T: PartialEq + Clone + 'static>(
    model: &Rc<VecModel<T>>,
    next: &[T],
) -> ModelRc<T> {
    let old_len = model.row_count();
    let new_len = next.len();
    let common = old_len.min(new_len);
    for (i, item) in next.iter().take(common).enumerate() {
        if model.row_data(i).as_ref() != Some(item) {
            model.set_row_data(i, item.clone());
        }
    }
    if new_len > old_len {
        for item in &next[old_len..] {
            model.push(item.clone());
        }
    } else if old_len > new_len {
        for i in (new_len..old_len).rev() {
            model.remove(i);
        }
    }
    ModelRc::from(Rc::clone(model))
}

/// Which log the Advanced log drawer shows; UI-only ephemeral state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Scan,
    Repair,
}

/// UI-only ephemeral state that does not belong on [`App`].
#[derive(Debug, Default)]
pub struct UiState {
    pub not_checked_expanded: bool,
    pub restart_minimized: bool,
    pub not_checked_minimized: bool,
    pub crash_minimized: bool,
    pub log_open: bool,
    pub log_kind: Option<LogKind>,
    /// True once `sync_to_window` has projected at least one frame to `MainWindow`.
    pub has_synced: bool,
    /// True when a minimized poll tick skipped `sync_to_window`; cleared on the
    /// next `sync_to_window`. While set, index-bearing UI callbacks refuse to
    /// mutate `App` using stale view-model indices and instead resync first.
    pub sync_pending: bool,
    pub models: UiModels,
}

/// Ephemeral before/after snapshot of focus-relevant Slint window properties,
/// derived directly from `MainWindow` + `UiModels` on each sync so [`UiState`]
/// keeps zero shadow `prev_*` diff fields.
struct FocusSnapshot {
    active_tab: i32,
    advanced_mode: bool,
    active_modal: i32,
    easy_stage: i32,
    home_stage: i32,
    show_checks: bool,
    settings_page: i32,
    log_open: bool,
    has_search_query: bool,
    has_active_filters: bool,
    findings_count: usize,
    selected_finding: Option<(usize, i32, i32)>,
    detail_has_selection: bool,
    home_has_open: bool,
    easy_dry_run: bool,
    easy_can_repair: bool,
    easy_show_copy_for_ai: bool,
    archived_count: usize,
    show_crash: bool,
    show_restart: bool,
    show_not_checked: bool,
    not_checked_has_button: bool,
    show_update: bool,
    update_has_button: bool,
    is_busy: bool,
    report_in_status: bool,
    restore_points_loading: bool,
    update_check_in_progress: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusAction {
    None,
    FocusModal,
    FocusRootClearText,
    FocusRoot,
}

fn highlighted_finding(model: &VecModel<FindingItem>) -> Option<(usize, i32, i32)> {
    model
        .iter()
        .enumerate()
        .find(|(_, item)| item.highlighted)
        .map(|(pos, item)| (pos, item.issue_index, item.row_mode))
}

impl FocusSnapshot {
    #[allow(clippy::too_many_arguments)]
    fn capture(
        active_tab: i32,
        advanced_mode: bool,
        is_busy: bool,
        report_in_status: bool,
        banners: &BannerState,
        easy: &EasyState,
        home: &HomeState,
        findings: &FindingsState,
        settings: &SettingsState,
        modals: &ModalState,
        models: &UiModels,
    ) -> Self {
        // Easy mode renders crash/restart notices inline regardless of toast
        // minimization (see `notices-inline` in `ui/app.slint` and `EasyView`);
        // Advanced/Settings render them as floating toasts in `ToastStack`.
        let notices_inline = active_tab == TAB_HOME as i32 && !advanced_mode;
        let show_crash = banners.show_crash && (notices_inline || !banners.crash_minimized);
        let show_restart = banners.show_restart && (notices_inline || !banners.restart_minimized);
        let show_not_checked =
            !notices_inline && banners.show_not_checked && !banners.not_checked_minimized;
        Self {
            active_tab,
            advanced_mode,
            active_modal: modals.active_modal,
            easy_stage: easy.stage,
            home_stage: home.stage,
            show_checks: home.show_checks,
            settings_page: settings.active_page,
            log_open: home.log_open,
            has_search_query: !findings.search_query.is_empty(),
            has_active_filters: findings.has_active_filters,
            findings_count: models.findings_items.row_count(),
            selected_finding: highlighted_finding(&models.findings_items),
            detail_has_selection: findings.detail.has_selection,
            home_has_open: home.open_count > 0,
            easy_dry_run: easy.dry_run,
            easy_can_repair: easy.can_repair,
            easy_show_copy_for_ai: easy.show_copy_for_ai,
            archived_count: models.archived.row_count(),
            show_crash,
            show_restart,
            show_not_checked,
            not_checked_has_button: show_not_checked && !banners.not_checked_single,
            show_update: banners.show_update,
            update_has_button: banners.show_update && !banners.is_updating,
            is_busy,
            report_in_status,
            restore_points_loading: settings.restore_points_loading,
            update_check_in_progress: settings.update_check_in_progress,
        }
    }
}

/// Decide whether Slint keyboard focus must be recovered after a state transition
/// that opened/closed a modal or tore down a focused view/conditional control.
fn decide_focus_action(
    prev: Option<&FocusSnapshot>,
    next: &FocusSnapshot,
    settings_rail_focused: bool,
    text_input_focused: bool,
) -> FocusAction {
    let Some(prev) = prev else {
        return if next.active_modal != modals::MODAL_NONE {
            FocusAction::FocusModal
        } else {
            FocusAction::FocusRootClearText
        };
    };

    if prev.active_modal != next.active_modal {
        return if next.active_modal == modals::MODAL_NONE {
            FocusAction::FocusRootClearText
        } else {
            FocusAction::FocusModal
        };
    }

    if next.active_modal != modals::MODAL_NONE {
        return FocusAction::None;
    }

    let on_home = next.active_tab == TAB_HOME as i32;
    let on_settings = next.active_tab == TAB_SETTINGS as i32;
    let tab_changed = prev.active_tab != next.active_tab;
    let mode_changed = prev.advanced_mode != next.advanced_mode;
    let easy_stage_changed = !next.advanced_mode && on_home && prev.easy_stage != next.easy_stage;
    let home_stage_changed = next.advanced_mode && on_home && prev.home_stage != next.home_stage;
    let show_checks_changed = next.advanced_mode && on_home && prev.show_checks != next.show_checks;
    let settings_page_changed = on_settings && prev.settings_page != next.settings_page;
    // The page rail outlives the page it switches.
    let focus_left_with_page = settings_page_changed && !settings_rail_focused;

    if tab_changed
        || mode_changed
        || easy_stage_changed
        || home_stage_changed
        || show_checks_changed
        || focus_left_with_page
    {
        return FocusAction::FocusRootClearText;
    }

    let log_closed = prev.log_open && !next.log_open;
    let search_clear_hidden = prev.has_search_query && !next.has_search_query;
    let filter_clear_hidden = prev.has_active_filters && !next.has_active_filters;
    let findings_shrank = next.findings_count < prev.findings_count;
    let findings_emptiness_changed = (prev.findings_count == 0) != (next.findings_count == 0);
    let selected_finding_changed =
        prev.selected_finding.is_some() && prev.selected_finding != next.selected_finding;
    let detail_selection_lost = prev.detail_has_selection && !next.detail_has_selection;
    let home_repair_hidden = prev.home_has_open && !next.home_has_open;
    let easy_dry_run_hidden = !next.advanced_mode && prev.easy_dry_run && !next.easy_dry_run;
    let easy_cta_changed = !next.advanced_mode
        && (prev.easy_can_repair != next.easy_can_repair
            || prev.easy_show_copy_for_ai != next.easy_show_copy_for_ai);
    let archived_shrank = next.archived_count < prev.archived_count;
    let report_link_hidden = prev.report_in_status && !next.report_in_status;
    let banner_control_hidden = (prev.show_crash && !next.show_crash)
        || (prev.show_restart && !next.show_restart)
        || (prev.show_not_checked && !next.show_not_checked)
        || (prev.not_checked_has_button && !next.not_checked_has_button)
        || (prev.show_update && !next.show_update)
        || (prev.update_has_button && !next.update_has_button);
    let control_disabled = (!prev.is_busy && next.is_busy)
        || (!prev.restore_points_loading && next.restore_points_loading)
        || (!prev.update_check_in_progress && next.update_check_in_progress);

    let conditional_control_removed = log_closed
        || search_clear_hidden
        || filter_clear_hidden
        || findings_shrank
        || findings_emptiness_changed
        || selected_finding_changed
        || detail_selection_lost
        || home_repair_hidden
        || easy_dry_run_hidden
        || easy_cta_changed
        || archived_shrank
        || report_link_hidden
        || banner_control_hidden
        || control_disabled;

    if conditional_control_removed && !text_input_focused {
        FocusAction::FocusRoot
    } else {
        FocusAction::None
    }
}

impl UiState {
    pub fn effective_log_kind(&self, app: &App) -> LogKind {
        let default_kind = if app.repair.is_fixing || app.repair.total_to_fix > 0 {
            LogKind::Repair
        } else {
            LogKind::Scan
        };
        self.log_kind.unwrap_or(default_kind)
    }
}

/// Returns `true` when any visible user-facing string in `app` contains CJK
/// Unified Ideographs that require `Microsoft YaHei UI` on non-Chinese locales.
pub(crate) fn app_contains_cjk(app: &App) -> bool {
    if app
        .status_message
        .as_deref()
        .is_some_and(motion::contains_cjk_ideographs)
        || motion::contains_cjk_ideographs(app.search_query())
    {
        return true;
    }
    if app.issues.iter().any(|issue| {
        motion::contains_cjk_ideographs(&issue.title)
            || motion::contains_cjk_ideographs(&issue.description)
            || motion::contains_cjk_ideographs(&issue.category)
            || motion::contains_cjk_ideographs(&issue.technical_details)
    }) {
        return true;
    }
    if app
        .scan
        .not_checked
        .iter()
        .any(|u| motion::contains_cjk_ideographs(&u.note))
    {
        return true;
    }
    if app.scan.module_progress_list.iter().any(|m| {
        motion::contains_cjk_ideographs(&m.name) || motion::contains_cjk_ideographs(&m.step)
    }) {
        return true;
    }
    if app
        .scan
        .log_messages
        .iter()
        .chain(app.repair.console_lines.iter())
        .any(|line| motion::contains_cjk_ideographs(line))
    {
        return true;
    }
    false
}

/// Resolve the effective UI and monospace font families for the current app state.
pub(crate) fn effective_ui_fonts(app: &App) -> (&'static str, &'static str) {
    let base = motion::preferred_ui_font();
    if base != "Segoe UI" {
        let mono = if base == "Microsoft JhengHei UI" {
            "Microsoft JhengHei UI"
        } else {
            "Microsoft YaHei UI"
        };
        return (base, mono);
    }
    if app_contains_cjk(app) {
        ("Microsoft YaHei UI", "Microsoft YaHei UI")
    } else {
        ("Segoe UI", "Consolas")
    }
}

/// Derive a truthful status-bar string that reflects active scan/repair/update
/// operations instead of showing a stale `"Ready"` while busy.
pub(crate) fn effective_status_message(app: &App) -> String {
    let is_active = app.is_busy() || app.is_updating;
    if let Some(msg) = app.status_message.as_deref()
        && !(is_active && msg == "Ready")
    {
        return msg.to_string();
    }
    if app.scan.is_scanning {
        let pct = app.scan.overall_progress.min(100);
        if pct > 0 {
            return format!("Scanning... {pct}%");
        }
        return "Scanning...".to_string();
    }
    if app.repair.is_fixing {
        if app.dry_run {
            return "Simulating repairs...".to_string();
        }
        if app.repair.total_to_fix > 0 {
            let done = app.repair.fixed_count + app.repair.failed_count;
            return format!(
                "Repairing... {} of {} done",
                done.min(app.repair.total_to_fix),
                app.repair.total_to_fix
            );
        }
        return "Repairing...".to_string();
    }
    if app.safety.is_restoring {
        return "Restoring backup...".to_string();
    }
    if app.is_updating {
        return app
            .update
            .step
            .clone()
            .unwrap_or_else(|| "Updating WinMedic...".to_string());
    }
    "Ready".to_string()
}

/// Read-only projection of [`App`] and throttled [`motion::AppearanceState`]
/// into Slint's [`MainWindow`] and persistent [`UiModels`].
///
/// Never mutates [`App`] and never polls Win32 theme/motion settings directly.
pub fn sync_to_window(
    window: &MainWindow,
    app: &App,
    appearance: &motion::AppearanceState,
    ui: &mut UiState,
) {
    ui.sync_pending = false;
    if app.scan.is_scanning {
        ui.not_checked_expanded = false;
        ui.not_checked_minimized = false;
    }
    if !app.restart_pending() {
        ui.restart_minimized = false;
    }
    if app.overlays.crash_offer.is_none() {
        ui.crash_minimized = false;
    }

    // Snapshot previous window + model state BEFORE mutating persistent models.
    let prev_banners = window.get_banners();
    let prev_easy = window.get_easy();
    let prev_home = window.get_home();
    let prev_findings = window.get_findings();
    let prev_settings = window.get_settings();
    let prev_modals = window.get_modals();
    let prev_focus = ui.has_synced.then(|| {
        FocusSnapshot::capture(
            window.get_active_tab(),
            window.get_advanced_mode(),
            window.get_is_busy(),
            window.get_report_in_status(),
            &prev_banners,
            &prev_easy,
            &prev_home,
            &prev_findings,
            &prev_settings,
            &prev_modals,
            &ui.models,
        )
    });

    let dark = appearance.dark_mode;
    let reduced = appearance.motion.is_reduced();
    let (ui_font, mono_font) = effective_ui_fonts(app);
    let modal_open = app.dialog_open();
    let theme = window.global::<Theme>();
    if theme.get_dark_mode() != dark {
        theme.set_dark_mode(dark);
    }
    if theme.get_reduced_motion() != reduced {
        theme.set_reduced_motion(reduced);
    }
    if theme.get_font_family().as_str() != ui_font {
        theme.set_font_family(ui_font.into());
    }
    if theme.get_mono_family().as_str() != mono_font {
        theme.set_mono_family(mono_font.into());
    }
    if theme.get_modal_open() != modal_open {
        theme.set_modal_open(modal_open);
    }

    let banners_state = build_banners(app, ui);
    let easy_state = views::easy::build_state(app, &ui.models);
    let log_kind = ui.effective_log_kind(app);
    let home_state = views::home::build_state(app, ui.log_open, log_kind, &ui.models);
    let findings_state = views::findings::build_state(app, &ui.models);
    let settings_state = views::settings::build_state(app, &ui.models);
    let modal_state = modals::build_state(app, &ui.models);

    let active_tab = app.active_tab as i32;
    let is_busy = app.is_busy();
    let report_in_status = app.report_in_status().is_some();
    let next_focus = FocusSnapshot::capture(
        active_tab,
        app.config.advanced_mode,
        is_busy,
        report_in_status,
        &banners_state,
        &easy_state,
        &home_state,
        &findings_state,
        &settings_state,
        &modal_state,
        &ui.models,
    );

    if window.get_active_tab() != active_tab {
        window.set_active_tab(active_tab);
    }
    if window.get_advanced_mode() != app.config.advanced_mode {
        window.set_advanced_mode(app.config.advanced_mode);
    }
    if window.get_is_busy() != is_busy {
        window.set_is_busy(is_busy);
    }
    let status_message: SharedString = effective_status_message(app).into();
    if window.get_status_message() != status_message {
        window.set_status_message(status_message);
    }
    if window.get_report_in_status() != report_in_status {
        window.set_report_in_status(report_in_status);
    }
    let version_text: SharedString = format!("WinMedic {}", env!("CARGO_PKG_VERSION")).into();
    if window.get_version_text() != version_text {
        window.set_version_text(version_text);
    }

    let first_sync = !ui.has_synced;
    if first_sync || prev_banners != banners_state {
        window.set_banners(banners_state);
    }
    if first_sync || prev_easy != easy_state {
        window.set_easy(easy_state);
    }
    if first_sync || prev_home != home_state {
        window.set_home(home_state);
    }
    if first_sync || prev_findings != findings_state {
        window.set_findings(findings_state);
    }
    if first_sync || prev_settings != settings_state {
        window.set_settings(settings_state);
    }
    if first_sync || prev_modals != modal_state {
        window.set_modals(modal_state);
    }
    ui.has_synced = true;

    match decide_focus_action(
        prev_focus.as_ref(),
        &next_focus,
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
        FocusAction::FocusRoot => {
            window.invoke_focus_root();
        }
    }
}

macro_rules! on {
    ($w:expr, $r:expr, $m:ident, |$rt:ident, $win:ident| $body:block) => {{
        let weak = $w.as_weak();
        let rt = Rc::clone($r);
        $w.$m(move || {
            let mut $rt = rt.borrow_mut();
            if let Some($win) = weak.upgrade() {
                $body
                $rt.sync_all(&$win);
            }
        });
    }};
    ($w:expr, $r:expr, $m:ident, |$rt:ident, $win:ident, $($arg:ident),+| $body:block) => {{
        let weak = $w.as_weak();
        let rt = Rc::clone($r);
        $w.$m(move |$($arg),+| {
            let mut $rt = rt.borrow_mut();
            if let Some($win) = weak.upgrade() {
                $body
                $rt.sync_all(&$win);
            }
        });
    }};
}

// Background/non-modal callbacks are ignored while any modal dialog is open
// as defense-in-depth alongside Slint's `!Theme.modal-open` FocusScope gate.
macro_rules! on_bg {
    ($w:expr, $r:expr, $m:ident, |$rt:ident, $win:ident| $body:block) => {{
        on!($w, $r, $m, |$rt, $win| {
            if $rt.app.dialog_open() {
                return;
            }
            $body
        });
    }};
    ($w:expr, $r:expr, $m:ident, |$rt:ident, $win:ident, $($arg:ident),+| $body:block) => {{
        on!($w, $r, $m, |$rt, $win, $($arg),+| {
            if $rt.app.dialog_open() {
                return;
            }
            $body
        });
    }};
}

/// Wire every Slint callback on [`MainWindow`] to [`WinMedicRuntime`].
pub fn bind_callbacks(window: &MainWindow, runtime: Rc<RefCell<WinMedicRuntime>>) {
    bind_keyboard_callbacks(window, &runtime);
    bind_navigation_and_shell_callbacks(window, &runtime);
    bind_scan_and_findings_callbacks(window, &runtime);
    bind_settings_callbacks(window, &runtime);
    bind_modal_callbacks(window, &runtime);
}

fn bind_keyboard_callbacks(window: &MainWindow, runtime: &Rc<RefCell<WinMedicRuntime>>) {
    let weak = window.as_weak();
    let rt = Rc::clone(runtime);
    window.on_key_pressed(move |event| {
        let Some(win) = weak.upgrade() else {
            return slint::private_unstable_api::re_exports::EventResult::Reject;
        };
        let mut rt = rt.borrow_mut();
        let typing = win.get_text_input_focused();
        let dialog_open = rt.app.dialog_open();
        let Some(key) = keys::translate_with_modifiers(
            event.text.as_str(),
            event.modifiers.control,
            event.modifiers.alt,
            event.modifiers.meta,
            event.modifiers.shift,
            event.repeat,
            typing,
            dialog_open,
        ) else {
            return slint::private_unstable_api::re_exports::EventResult::Reject;
        };
        // `[L]` / `[l]` toggles the collapsible Advanced log panel on Home
        // without ever switching tabs.
        if matches!(key, Key::Char('l' | 'L'))
            && !typing
            && !dialog_open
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
}

fn bind_navigation_and_shell_callbacks(
    window: &MainWindow,
    runtime: &Rc<RefCell<WinMedicRuntime>>,
) {
    on_bg!(window, runtime, on_select_tab, |rt, _win, tab| {
        if let Ok(index) = usize::try_from(tab) {
            rt.app.goto_tab(index);
        }
    });
    on_bg!(window, runtime, on_toggle_advanced_mode, |rt, _win| {
        rt.app.toggle_advanced_mode();
    });
    on_bg!(window, runtime, on_export_report, |rt, _win| {
        rt.app.export_report_with_notice();
    });
    on_bg!(window, runtime, on_open_report_folder, |rt, _win| {
        views::settings::open_report_folder(&mut rt.app);
    });
    on_bg!(window, runtime, on_copy_for_ai, |rt, _win| {
        let _ = rt.app.copy_for_ai();
    });
    on_bg!(window, runtime, on_open_help, |rt, _win| {
        rt.app.open_help();
    });
    on_bg!(window, runtime, on_restart_now, |rt, _win| {
        rt.app.show_reboot_notice();
    });
    on_bg!(
        window,
        runtime,
        on_toggle_not_checked_details,
        |rt, _win| {
            rt.ui.not_checked_expanded = !rt.ui.not_checked_expanded;
        }
    );
    on_bg!(window, runtime, on_update_now, |rt, _win| {
        rt.app.show_update_notice();
    });
    on_bg!(window, runtime, on_open_crash_report, |rt, _win| {
        rt.app.open_crash_report();
    });
    on_bg!(window, runtime, on_dismiss_crash_offer, |rt, _win| {
        rt.app.dismiss_crash_offer();
    });
    on_bg!(window, runtime, on_minimize_restart_toast, |rt, _win| {
        rt.ui.restart_minimized = true;
    });
    on_bg!(
        window,
        runtime,
        on_minimize_not_checked_toast,
        |rt, _win| {
            rt.ui.not_checked_minimized = true;
        }
    );
    on_bg!(window, runtime, on_minimize_crash_toast, |rt, _win| {
        rt.ui.crash_minimized = true;
    });
    on_bg!(window, runtime, on_toggle_notifications, |rt, _win| {
        let toasts = active_toasts(&rt.app);
        let any_open = (toasts.restart && !rt.ui.restart_minimized)
            || (toasts.not_checked && !rt.ui.not_checked_minimized)
            || (toasts.crash && !rt.ui.crash_minimized);
        rt.ui.restart_minimized = toasts.restart && any_open;
        rt.ui.not_checked_minimized = toasts.not_checked && any_open;
        rt.ui.crash_minimized = toasts.crash && any_open;
    });
}

fn bind_scan_and_findings_callbacks(window: &MainWindow, runtime: &Rc<RefCell<WinMedicRuntime>>) {
    // Scan / Repair / Log
    on_bg!(window, runtime, on_start_scan, |rt, _win| {
        rt.app.start_scan();
    });
    on_bg!(window, runtime, on_start_repairs, |rt, _win| {
        rt.app.start_repairs();
    });
    on_bg!(window, runtime, on_cancel_operation, |rt, _win| {
        rt.app.cancel_current_operation();
    });
    on_bg!(window, runtime, on_toggle_dry_run, |rt, _win| {
        rt.app.toggle_dry_run();
    });
    on_bg!(window, runtime, on_toggle_log_open, |rt, _win| {
        rt.ui.log_open = !rt.ui.log_open;
    });
    on_bg!(window, runtime, on_select_log_kind, |rt, _win, kind| {
        rt.ui.log_kind = Some(if kind == 1 {
            LogKind::Repair
        } else {
            LogKind::Scan
        });
    });

    // Findings
    on_bg!(window, runtime, on_search_changed, |rt, _win, query| {
        rt.app.set_search_query(query.as_str());
    });
    on_bg!(
        window,
        runtime,
        on_toggle_severity_filter,
        |rt, _win, sev| {
            let severity = match sev {
                2 => Severity::Critical,
                1 => Severity::Warning,
                _ => Severity::Info,
            };
            rt.app.toggle_severity_filter(severity);
        }
    );
    on_bg!(window, runtime, on_select_module_filter, |rt, _win, idx| {
        if !rt.ui.sync_pending
            && let Ok(i) = usize::try_from(idx)
        {
            rt.app.select_module_filter_index(i);
        }
    });
    on_bg!(window, runtime, on_clear_filters, |rt, _win| {
        rt.app.clear_filters();
    });
    on_bg!(window, runtime, on_select_all, |rt, _win| {
        rt.app.select_all_issues();
    });
    on_bg!(window, runtime, on_select_none, |rt, _win| {
        rt.app.deselect_all_issues();
    });
    on_bg!(window, runtime, on_select_row, |rt, _win, pos| {
        if !rt.ui.sync_pending
            && let Ok(position) = usize::try_from(pos)
        {
            rt.app.select_filtered_row(position);
        }
    });
    on_bg!(
        window,
        runtime,
        on_toggle_issue,
        |rt, _win, pos, issue_index| {
            if !rt.ui.sync_pending
                && let (Ok(position), Ok(idx)) =
                    (usize::try_from(pos), usize::try_from(issue_index))
            {
                rt.app.toggle_issue(position, idx);
            }
        }
    );
    on_bg!(
        window,
        runtime,
        on_archive_issue,
        |rt, _win, issue_index| {
            if !rt.ui.sync_pending
                && let Ok(idx) = usize::try_from(issue_index)
            {
                rt.app.archive_issue(idx);
            }
        }
    );
}

fn bind_settings_callbacks(window: &MainWindow, runtime: &Rc<RefCell<WinMedicRuntime>>) {
    on_bg!(window, runtime, on_select_settings_page, |rt, _win, idx| {
        if let Some(page) = views::settings::page_from_index(idx) {
            rt.app.open_settings_page(page);
        }
    });
    on_bg!(window, runtime, on_set_theme, |rt, _win, idx| {
        if let Ok(i) = usize::try_from(idx)
            && let Some(pref) = ThemePreference::from_index(i)
        {
            rt.app.set_theme_preference(pref);
        }
    });
    on_bg!(window, runtime, on_toggle_setting, |rt, _win, id_index| {
        if let Ok(idx) = usize::try_from(id_index)
            && let Some(id) = SettingId::from_index(idx)
        {
            rt.app.safety.focus = SafetyFocus::Settings;
            rt.app.select_setting(id);
            rt.app.toggle_current_setting();
        }
    });
    on_bg!(window, runtime, on_edit_setting, |rt, _win, id_index| {
        if let Ok(idx) = usize::try_from(id_index)
            && let Some(id) = SettingId::from_index(idx)
        {
            rt.app.safety.focus = SafetyFocus::Settings;
            rt.app.select_setting(id);
            rt.app.open_setting_input();
        }
    });
    on_bg!(window, runtime, on_check_for_updates, |rt, _win| {
        rt.app.check_for_updates_now();
    });
    on!(window, runtime, on_open_usage_preview, |rt, _win| {
        if !matches!(
            rt.app.active_modal_kind(),
            None | Some(ActiveModalKind::UsageConsent)
        ) {
            return;
        }
        rt.app.open_usage_preview();
    });
    on_bg!(window, runtime, on_select_backup, |rt, _win, pos| {
        if !rt.ui.sync_pending
            && let Ok(position) = usize::try_from(pos)
        {
            rt.app.safety.focus = SafetyFocus::Backups;
            rt.app.safety.selected_backup_index = position;
        }
    });
    on_bg!(window, runtime, on_restore_backup, |rt, _win| {
        if !rt.ui.sync_pending {
            rt.app.request_rollback();
        }
    });
    on_bg!(window, runtime, on_refresh_restore_points, |rt, _win| {
        rt.app.refresh_restore_points();
    });
    on_bg!(window, runtime, on_show_archived_again, |rt, _win, id| {
        rt.app.show_archived_again(id.as_str());
    });
    on_bg!(window, runtime, on_request_remove, |rt, _win| {
        rt.app.request_remove();
    });
    on_bg!(window, runtime, on_open_log_folder, |rt, _win| {
        views::settings::open_log_folder(&mut rt.app);
    });
}

fn bind_modal_callbacks(window: &MainWindow, runtime: &Rc<RefCell<WinMedicRuntime>>) {
    on!(window, runtime, on_confirm_accept, |rt, _win| {
        rt.app.confirm_pending_action();
    });
    on!(window, runtime, on_confirm_dismiss, |rt, _win| {
        rt.app.dismiss_confirm();
    });
    on!(window, runtime, on_crash_send, |rt, _win| {
        if let Some(text) = rt.app.send_crash_report() {
            let _ = rt.app.host.copy_to_clipboard(&text);
        }
    });
    on!(window, runtime, on_crash_save, |rt, _win| {
        rt.app.save_crash_report();
    });
    on!(window, runtime, on_crash_close, |rt, _win| {
        rt.app.close_crash_report();
    });
    on!(window, runtime, on_crash_copy, |rt, _win| {
        if let Some(preview) = rt.app.crash_report().map(|r| r.preview()) {
            modals::copy_to_clipboard_for_app(
                &mut rt.app,
                &preview,
                "Crash report copied to clipboard.",
            );
        }
    });
    on!(window, runtime, on_usage_preview_close, |rt, _win| {
        rt.app.close_usage_preview();
    });
    on!(window, runtime, on_usage_preview_copy, |rt, _win| {
        if let Some(text) = rt.app.usage_preview().map(str::to_owned) {
            modals::copy_to_clipboard_for_app(
                &mut rt.app,
                &text,
                "Usage report JSON copied to clipboard.",
            );
        }
    });
    on!(
        window,
        runtime,
        on_first_start_updates_toggled,
        |rt, _win, checked| {
            rt.app.set_first_start_updates_checked(checked);
        }
    );
    on!(
        window,
        runtime,
        on_usage_consent_toggled,
        |rt, _win, checked| {
            rt.app.set_usage_consent_checked(checked);
        }
    );
    on!(window, runtime, on_usage_consent_continue, |rt, _win| {
        rt.app.confirm_usage_question();
    });
    on!(
        window,
        runtime,
        on_setting_input_changed,
        |rt, _win, value| {
            rt.app.set_setting_input_buffer(value.as_str());
        }
    );
    on!(window, runtime, on_setting_input_submit, |rt, _win| {
        rt.app.submit_setting_input();
    });
    on!(window, runtime, on_setting_input_cancel, |rt, _win| {
        rt.app.cancel_setting_input();
    });
    on!(window, runtime, on_help_close, |rt, _win| {
        rt.app.close_help();
    });
}

pub(crate) const UPDATE_QUOTES: [&str; 6] = [
    "Even medics need their booster shot",
    "Physician, heal thyself",
    "An update a day keeps the bluescreen away",
    "Doctor's orders: one update, to be taken now",
    "This medic is still reading last year's textbook",
    "Fresh medicine just arrived — no appointment needed",
];

const QUOTE_SECONDS: u64 = 30;

fn update_quote() -> &'static str {
    static TURNS: OnceLock<(Instant, [usize; UPDATE_QUOTES.len()])> = OnceLock::new();
    let (since, order) = TURNS.get_or_init(|| (Instant::now(), shuffled(&RandomState::new())));
    let turn = since.elapsed().as_secs() / QUOTE_SECONDS;
    UPDATE_QUOTES[order[turn as usize % order.len()]]
}

pub(crate) fn shuffled(seed: &RandomState) -> [usize; UPDATE_QUOTES.len()] {
    let mut order = std::array::from_fn(|i| i);
    order.sort_by_key(|&i| seed.hash_one(i));
    order
}

fn version(tag: &str) -> String {
    format!("v{}", tag.trim_start_matches(['v', 'V']))
}

fn update_line(app: &App, update: &UpdateInfo) -> String {
    if !app.is_updating {
        return format!(
            "Ready to install · You have {}",
            version(&update.current_version)
        );
    }
    match app.update.download {
        Some((received, total)) if received < total => format!(
            "Downloading update: {} of {}",
            format_bytes(received),
            format_bytes(total)
        ),
        Some((received, 0)) => format!("Downloading update: {}", format_bytes(received)),
        Some(_) => app
            .update
            .step
            .clone()
            .unwrap_or_else(|| "Installing update...".to_string()),
        None => "Downloading update...".to_string(),
    }
}

/// Which top-level notification toasts are currently eligible to display.
#[derive(Clone, Copy)]
struct ActiveToasts {
    crash: bool,
    restart: bool,
    not_checked: bool,
}

fn active_toasts(app: &App) -> ActiveToasts {
    let page_asks = app.active_tab != TAB_SETTINGS && views::easy::asks_for_restart(app);
    ActiveToasts {
        crash: app.overlays.crash_offer.is_some(),
        restart: app.restart_pending() && !page_asks,
        not_checked: !app.scan.is_scanning && !app.scan.not_checked.is_empty(),
    }
}

fn build_banners(app: &App, ui: &UiState) -> BannerState {
    let toasts = active_toasts(app);
    let show_restart = toasts.restart;
    let repairs = app.repairs_waiting_for_restart();
    let restart_text = if repairs > 0 {
        format!(
            "Restart Windows to finish {}.",
            views::home::plural(repairs, "repair")
        )
    } else {
        "Windows is waiting for a restart to finish its updates.".to_string()
    };

    let show_not_checked = toasts.not_checked;
    let (not_checked_summary, not_checked_single, not_checked_groups) = if show_not_checked {
        if let [only] = app.scan.not_checked.as_slice() {
            (only.note.clone(), true, Vec::new())
        } else {
            let mut checks: Vec<&str> = Vec::new();
            for unchecked in &app.scan.not_checked {
                if !checks.contains(&unchecked.module_id.as_str()) {
                    checks.push(&unchecked.module_id);
                }
            }
            let summary = format!(
                "{} could not check everything.",
                views::home::plural(checks.len(), "check")
            );
            let groups: Vec<NotCheckedGroup> = checks
                .into_iter()
                .map(|check| {
                    let module_name = app
                        .module_statuses
                        .iter()
                        .find(|(id, ..)| id == check)
                        .map_or(check, |(_, name, ..)| name.as_str());
                    let notes: Vec<&str> = app
                        .scan
                        .not_checked
                        .iter()
                        .filter(|n| n.module_id == check)
                        .map(|n| n.note.as_str())
                        .collect();
                    NotCheckedGroup {
                        module_name: module_name.into(),
                        notes_text: notes.join("\n").into(),
                    }
                })
                .collect();
            (summary, false, groups)
        }
    } else {
        (String::new(), true, Vec::new())
    };

    let (show_update, update_quote_str, update_version_str, update_line_str) =
        match app.available_update.as_ref() {
            Some(update) => (
                true,
                update_quote(),
                version(&update.latest_version),
                update_line(app, update),
            ),
            None => (false, "", String::new(), String::new()),
        };
    let update_fraction_opt = app.update_download_fraction();
    let show_crash = toasts.crash;

    // One toast at a time covers little of the page. The others wait behind
    // the bell, and closing one brings up the next.
    let waiting = [
        (show_crash, ui.crash_minimized),
        (show_restart, ui.restart_minimized),
        (show_not_checked, ui.not_checked_minimized),
    ];
    let open = waiting
        .iter()
        .position(|(show, minimized)| *show && !minimized);
    let toast_total_count = waiting.iter().filter(|(show, _)| *show).count() as i32;
    let toast_minimized_count = toast_total_count - i32::from(open.is_some());
    let toast_position = match open {
        Some(slot) if toast_total_count > 1 => {
            let place = waiting[..=slot].iter().filter(|(show, _)| *show).count();
            format!("{place} of {toast_total_count}")
        }
        _ => String::new(),
    };

    BannerState {
        show_restart,
        restart_minimized: open != Some(1),
        restart_text: restart_text.into(),
        can_restart: !app.is_busy() && !app.is_updating,
        show_not_checked,
        not_checked_minimized: open != Some(2),
        not_checked_summary: not_checked_summary.into(),
        not_checked_single,
        not_checked_expanded: ui.not_checked_expanded,
        not_checked_groups: sync_vec_model(&ui.models.not_checked_groups, &not_checked_groups),
        show_update,
        update_quote: SharedString::from(update_quote_str),
        update_version: update_version_str.into(),
        update_line: update_line_str.into(),
        is_updating: app.is_updating,
        update_has_fraction: update_fraction_opt.is_some(),
        update_fraction: update_fraction_opt.unwrap_or(0.0),
        update_show_shortcut: app.active_tab != TAB_SETTINGS,
        show_crash,
        crash_minimized: open != Some(0),
        toast_position: toast_position.into(),
        toast_total_count,
        toast_minimized_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffled_update_quotes_form_a_complete_permutation() {
        let mut sorted = shuffled(&RandomState::new());
        sorted.sort_unstable();
        let expected: [usize; UPDATE_QUOTES.len()] = std::array::from_fn(|i| i);
        assert_eq!(sorted, expected);
        for quote in UPDATE_QUOTES {
            assert!(
                !quote.ends_with('.'),
                "update banner headline should not end with a period: {quote}"
            );
        }
    }

    #[test]
    fn focus_snapshot_tracks_inline_easy_notices_and_toast_minimization() {
        struct BannerCase {
            label: &'static str,
            tab: i32,
            advanced: bool,
            before: fn(&mut BannerState),
            after: fn(&mut BannerState),
            expected: FocusAction,
        }

        let app = App::new();
        let ui = UiState::default();
        let easy = views::easy::build_state(&app, &ui.models);
        let home = views::home::build_state(&app, false, LogKind::Scan, &ui.models);
        let findings = views::findings::build_state(&app, &ui.models);
        let settings = views::settings::build_state(&app, &ui.models);
        let modals = modals::build_state(&app, &ui.models);

        let snap = |active_tab: i32, advanced_mode: bool, configure: fn(&mut BannerState)| {
            let mut banners = build_banners(&app, &ui);
            configure(&mut banners);
            FocusSnapshot::capture(
                active_tab,
                advanced_mode,
                false,
                false,
                &banners,
                &easy,
                &home,
                &findings,
                &settings,
                &modals,
                &ui.models,
            )
        };

        let cases = [
            BannerCase {
                label: "easy inline crash dismissed after prior minimization recovers focus",
                tab: TAB_HOME as i32,
                advanced: false,
                before: |b| {
                    b.show_crash = true;
                    b.crash_minimized = true;
                },
                after: |b| {
                    b.show_crash = false;
                    b.crash_minimized = true;
                },
                expected: FocusAction::FocusRoot,
            },
            BannerCase {
                label: "easy inline restart hidden while minimized recovers focus",
                tab: TAB_HOME as i32,
                advanced: false,
                before: |b| {
                    b.show_restart = true;
                    b.restart_minimized = true;
                },
                after: |b| {
                    b.show_restart = false;
                    b.restart_minimized = true;
                },
                expected: FocusAction::FocusRoot,
            },
            BannerCase {
                label: "easy inline not-checked hidden without buttons does not steal focus",
                tab: TAB_HOME as i32,
                advanced: false,
                before: |b| {
                    b.show_not_checked = true;
                    b.not_checked_minimized = false;
                },
                after: |b| {
                    b.show_not_checked = false;
                    b.not_checked_minimized = false;
                },
                expected: FocusAction::None,
            },
            BannerCase {
                label: "advanced minimized crash cleared does not steal focus",
                tab: TAB_HOME as i32,
                advanced: true,
                before: |b| {
                    b.show_crash = true;
                    b.crash_minimized = true;
                },
                after: |b| {
                    b.show_crash = false;
                    b.crash_minimized = true;
                },
                expected: FocusAction::None,
            },
            BannerCase {
                label: "settings minimized restart cleared does not steal focus",
                tab: TAB_SETTINGS as i32,
                advanced: false,
                before: |b| {
                    b.show_restart = true;
                    b.restart_minimized = true;
                },
                after: |b| {
                    b.show_restart = false;
                    b.restart_minimized = true;
                },
                expected: FocusAction::None,
            },
            BannerCase {
                label: "advanced visible crash toast minimized recovers focus",
                tab: TAB_HOME as i32,
                advanced: true,
                before: |b| {
                    b.show_crash = true;
                    b.crash_minimized = false;
                },
                after: |b| {
                    b.show_crash = true;
                    b.crash_minimized = true;
                },
                expected: FocusAction::FocusRoot,
            },
        ];

        for case in cases {
            let prev = snap(case.tab, case.advanced, case.before);
            let next = snap(case.tab, case.advanced, case.after);
            assert_eq!(
                decide_focus_action(Some(&prev), &next, false, false),
                case.expected,
                "{}",
                case.label
            );
        }
    }
}
