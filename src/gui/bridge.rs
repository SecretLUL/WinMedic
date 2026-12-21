//! State synchronization and callback wiring between [`crate::app::App`] and
//! Slint's [`crate::gui::MainWindow`].

use crate::app::{App, Key, SafetyFocus, TAB_HOME, TAB_SETTINGS, handle_key};
use crate::config::{SettingId, ThemePreference};
use crate::engine::issue::Severity;
use crate::gui::{
    ArchivedRow, AuditRow, BackupRow, BannerState, FindingItem, LogLine, MainWindow,
    ModuleCheckItem, NotCheckedGroup, SettingRow, ShortcutRow, Theme, WinMedicRuntime, keys,
    modals, motion, resolve_dark_mode, views,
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

/// Update `model` in-place so only changed rows notify Slint's `Repeater`.
pub(crate) fn sync_vec_model<T: PartialEq + Clone + 'static>(model: &VecModel<T>, next: &[T]) {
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
}

fn sync_model_rc<T: PartialEq + Clone + 'static>(
    persistent: &Rc<VecModel<T>>,
    fresh: &ModelRc<T>,
) -> ModelRc<T> {
    let next: Vec<T> = fresh.iter().collect();
    sync_vec_model(persistent, &next);
    ModelRc::from(Rc::clone(persistent))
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
    pub focus_search_tick: i32,
    pub prev_tab: Option<usize>,
    pub prev_advanced: Option<bool>,
    pub prev_easy_stage: Option<i32>,
    pub prev_home_stage: Option<i32>,
    pub prev_show_checks: Option<bool>,
    pub prev_settings_page: Option<i32>,
    pub prev_modal: i32,
    // Conditional/repeater widget state tracked to recover root keyboard focus
    // whenever a focused `if`-gated or Repeater control disappears.
    pub prev_log_open: Option<bool>,
    pub prev_has_search_query: Option<bool>,
    pub prev_has_active_filters: Option<bool>,
    pub prev_findings_count: Option<usize>,
    pub prev_selected_finding: Option<(usize, i32, i32)>,
    pub prev_detail_has_selection: Option<bool>,
    pub prev_home_has_open: Option<bool>,
    pub prev_easy_dry_run: Option<bool>,
    pub prev_easy_can_repair: Option<bool>,
    pub prev_easy_show_copy_for_ai: Option<bool>,
    pub prev_archived_count: Option<usize>,
    pub prev_show_crash: Option<bool>,
    pub prev_show_restart: Option<bool>,
    pub prev_show_not_checked: Option<bool>,
    pub prev_not_checked_has_button: Option<bool>,
    pub prev_show_update: Option<bool>,
    pub prev_update_has_button: Option<bool>,
    pub prev_is_busy: Option<bool>,
    pub prev_report_in_status: Option<bool>,
    pub prev_restore_points_loading: Option<bool>,
    pub prev_update_check_in_progress: Option<bool>,
    /// True when a minimized poll tick skipped `sync_to_window`; cleared on the
    /// next `sync_to_window`. While set, index-bearing UI callbacks refuse to
    /// mutate `App` using stale view-model indices and instead resync first.
    pub sync_pending: bool,
    pub models: UiModels,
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
        || motion::contains_cjk_ideographs(&app.search_query)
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
    let has_cjk = app_contains_cjk(app);
    let ui_font = if base == "Segoe UI" && has_cjk {
        "Microsoft YaHei UI"
    } else {
        base
    };
    let mono_font = if has_cjk || base != "Segoe UI" {
        if base == "Microsoft JhengHei UI" {
            "Microsoft JhengHei UI"
        } else {
            "Microsoft YaHei UI"
        }
    } else {
        "Consolas"
    };
    (ui_font, mono_font)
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
        return "Restoring registry backup...".to_string();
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

/// Push all relevant [`App`] and [`UiState`] fields into Slint's [`MainWindow`].
pub fn sync_to_window(window: &MainWindow, app: &mut App, ui: &mut UiState) {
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
    if app.overlays.focus_search {
        ui.focus_search_tick = ui.focus_search_tick.wrapping_add(1);
        app.overlays.focus_search = false;
    }

    let dark = resolve_dark_mode(app.config.theme);
    let reduced = motion::reduced_motion();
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

    let mut banners_state = build_banners(app, ui);
    banners_state.not_checked_groups = sync_model_rc(
        &ui.models.not_checked_groups,
        &banners_state.not_checked_groups,
    );

    let mut easy_state = views::easy::build_state(app);
    easy_state.forecast_lines =
        sync_model_rc(&ui.models.forecast_lines, &easy_state.forecast_lines);

    let log_kind = ui.effective_log_kind(app);
    let mut home_state = views::home::build_state(app, ui.log_open, log_kind);
    home_state.failed_notices =
        sync_model_rc(&ui.models.failed_notices, &home_state.failed_notices);
    home_state.checks = sync_model_rc(&ui.models.checks, &home_state.checks);
    home_state.log_lines = sync_model_rc(&ui.models.log_lines, &home_state.log_lines);

    let mut findings_state = views::findings::build_state(app, ui.focus_search_tick);
    findings_state.module_filter_labels = sync_model_rc(
        &ui.models.module_filter_labels,
        &findings_state.module_filter_labels,
    );
    findings_state.items = sync_model_rc(&ui.models.findings_items, &findings_state.items);
    findings_state.detail.fix_steps =
        sync_model_rc(&ui.models.fix_steps, &findings_state.detail.fix_steps);
    findings_state.detail.fix_warnings =
        sync_model_rc(&ui.models.fix_warnings, &findings_state.detail.fix_warnings);
    findings_state.detail.fix_notes =
        sync_model_rc(&ui.models.fix_notes, &findings_state.detail.fix_notes);

    let mut settings_state = views::settings::build_state(app);
    settings_state.settings = sync_model_rc(&ui.models.settings, &settings_state.settings);
    settings_state.backups = sync_model_rc(&ui.models.backups, &settings_state.backups);
    settings_state.restore_points =
        sync_model_rc(&ui.models.restore_points, &settings_state.restore_points);
    settings_state.archived = sync_model_rc(&ui.models.archived, &settings_state.archived);
    settings_state.audit_entries =
        sync_model_rc(&ui.models.audit_entries, &settings_state.audit_entries);

    let mut modal_state = modals::build_state(app);
    modal_state.help_shortcuts =
        sync_model_rc(&ui.models.help_shortcuts, &modal_state.help_shortcuts);

    let active_modal = modal_state.active_modal;
    let easy_stage = easy_state.stage;
    let easy_dry_run = easy_state.dry_run;
    let easy_can_repair = easy_state.can_repair;
    let easy_show_copy_for_ai = easy_state.show_copy_for_ai;
    let home_stage = home_state.stage;
    let show_checks = home_state.show_checks;
    let home_log_open = home_state.log_open;
    let home_has_open = home_state.open_count > 0;
    let settings_page = settings_state.active_page;
    let restore_points_loading = settings_state.restore_points_loading;
    let archived_count = ui.models.archived.row_count();
    let has_search_query = !findings_state.search_query.is_empty();
    let has_active_filters = findings_state.has_active_filters;
    let findings_count = ui.models.findings_items.row_count();
    let selected_finding = ui
        .models
        .findings_items
        .iter()
        .enumerate()
        .find(|(_, item)| item.highlighted)
        .map(|(pos, item)| (pos, item.issue_index, item.row_mode));
    let detail_has_selection = findings_state.detail.has_selection;
    let show_crash = banners_state.show_crash && !banners_state.crash_minimized;
    let show_restart = banners_state.show_restart && !banners_state.restart_minimized;
    let show_not_checked = banners_state.show_not_checked && !banners_state.not_checked_minimized;
    let not_checked_has_button = show_not_checked && !banners_state.not_checked_single;
    let show_update = banners_state.show_update;
    let update_has_button = show_update && !banners_state.is_updating;
    let update_check_in_progress = settings_state.update_check_in_progress;

    let active_tab = app.active_tab as i32;
    if window.get_active_tab() != active_tab {
        window.set_active_tab(active_tab);
    }
    if window.get_advanced_mode() != app.config.advanced_mode {
        window.set_advanced_mode(app.config.advanced_mode);
    }
    let is_busy = app.is_busy();
    if window.get_is_busy() != is_busy {
        window.set_is_busy(is_busy);
    }
    let status_message: SharedString = effective_status_message(app).into();
    if window.get_status_message() != status_message {
        window.set_status_message(status_message);
    }
    let report_in_status = app.report_in_status().is_some();
    if window.get_report_in_status() != report_in_status {
        window.set_report_in_status(report_in_status);
    }
    let version_text: SharedString = format!("WinMedic {}", env!("CARGO_PKG_VERSION")).into();
    if window.get_version_text() != version_text {
        window.set_version_text(version_text);
    }

    if window.get_banners() != banners_state {
        window.set_banners(banners_state);
    }
    if window.get_easy() != easy_state {
        window.set_easy(easy_state);
    }
    if window.get_home() != home_state {
        window.set_home(home_state);
    }
    if window.get_findings() != findings_state {
        window.set_findings(findings_state);
    }
    if window.get_settings() != settings_state {
        window.set_settings(settings_state);
    }
    if window.get_modals() != modal_state {
        window.set_modals(modal_state);
    }

    // Recover keyboard focus whenever a modal opens/closes or a view/stage/
    // conditional-control transition tears down a previously focused widget.
    let modal_changed = ui.prev_modal != active_modal;
    let tab_changed = ui.prev_tab != Some(app.active_tab);
    let mode_changed = ui.prev_advanced != Some(app.config.advanced_mode);
    let easy_stage_changed = !app.config.advanced_mode
        && app.active_tab == TAB_HOME
        && ui.prev_easy_stage != Some(easy_stage);
    let home_stage_changed = app.config.advanced_mode
        && app.active_tab == TAB_HOME
        && ui.prev_home_stage != Some(home_stage);
    let show_checks_changed = app.config.advanced_mode
        && app.active_tab == TAB_HOME
        && ui.prev_show_checks != Some(show_checks);
    let settings_page_changed =
        app.active_tab == TAB_SETTINGS && ui.prev_settings_page != Some(settings_page);
    // The page rail outlives the page it switches.
    let focus_left_with_page = settings_page_changed && !window.get_settings_rail_focused();

    let log_closed = ui.prev_log_open == Some(true) && !home_log_open;
    let search_clear_hidden = ui.prev_has_search_query == Some(true) && !has_search_query;
    let filter_clear_hidden = ui.prev_has_active_filters == Some(true) && !has_active_filters;
    let findings_shrank = ui
        .prev_findings_count
        .is_some_and(|prev| findings_count < prev);
    let findings_emptiness_changed = ui
        .prev_findings_count
        .is_some_and(|prev| (prev == 0) != (findings_count == 0));
    let selected_finding_changed =
        ui.prev_selected_finding.is_some() && ui.prev_selected_finding != selected_finding;
    let detail_selection_lost = ui.prev_detail_has_selection == Some(true) && !detail_has_selection;
    let home_repair_hidden = ui.prev_home_has_open == Some(true) && !home_has_open;
    let easy_dry_run_hidden =
        !app.config.advanced_mode && ui.prev_easy_dry_run == Some(true) && !easy_dry_run;
    let easy_cta_changed = !app.config.advanced_mode
        && (ui
            .prev_easy_can_repair
            .is_some_and(|prev| prev != easy_can_repair)
            || ui
                .prev_easy_show_copy_for_ai
                .is_some_and(|prev| prev != easy_show_copy_for_ai));
    let archived_shrank = ui
        .prev_archived_count
        .is_some_and(|prev| archived_count < prev);
    let report_link_hidden = ui.prev_report_in_status == Some(true) && !report_in_status;
    let banner_control_hidden = (ui.prev_show_crash == Some(true) && !show_crash)
        || (ui.prev_show_restart == Some(true) && !show_restart)
        || (ui.prev_show_not_checked == Some(true) && !show_not_checked)
        || (ui.prev_not_checked_has_button == Some(true) && !not_checked_has_button)
        || (ui.prev_show_update == Some(true) && !show_update)
        || (ui.prev_update_has_button == Some(true) && !update_has_button);
    let control_disabled = (ui.prev_is_busy == Some(false) && is_busy)
        || (ui.prev_restore_points_loading == Some(false) && restore_points_loading)
        || (ui.prev_update_check_in_progress == Some(false) && update_check_in_progress);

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

    ui.prev_modal = active_modal;
    ui.prev_tab = Some(app.active_tab);
    ui.prev_advanced = Some(app.config.advanced_mode);
    ui.prev_easy_stage = Some(easy_stage);
    ui.prev_home_stage = Some(home_stage);
    ui.prev_show_checks = Some(show_checks);
    ui.prev_settings_page = Some(settings_page);
    ui.prev_log_open = Some(home_log_open);
    ui.prev_has_search_query = Some(has_search_query);
    ui.prev_has_active_filters = Some(has_active_filters);
    ui.prev_findings_count = Some(findings_count);
    ui.prev_selected_finding = selected_finding;
    ui.prev_detail_has_selection = Some(detail_has_selection);
    ui.prev_home_has_open = Some(home_has_open);
    ui.prev_easy_dry_run = Some(easy_dry_run);
    ui.prev_easy_can_repair = Some(easy_can_repair);
    ui.prev_easy_show_copy_for_ai = Some(easy_show_copy_for_ai);
    ui.prev_archived_count = Some(archived_count);
    ui.prev_show_crash = Some(show_crash);
    ui.prev_show_restart = Some(show_restart);
    ui.prev_show_not_checked = Some(show_not_checked);
    ui.prev_not_checked_has_button = Some(not_checked_has_button);
    ui.prev_show_update = Some(show_update);
    ui.prev_update_has_button = Some(update_has_button);
    ui.prev_is_busy = Some(is_busy);
    ui.prev_report_in_status = Some(report_in_status);
    ui.prev_restore_points_loading = Some(restore_points_loading);
    ui.prev_update_check_in_progress = Some(update_check_in_progress);

    if modal_changed {
        if active_modal == modals::MODAL_NONE {
            window.set_text_input_focused(false);
            window.invoke_focus_root();
        } else {
            window.set_text_input_focused(false);
            window.invoke_focus_modal();
        }
    } else if active_modal == modals::MODAL_NONE {
        if tab_changed
            || mode_changed
            || easy_stage_changed
            || home_stage_changed
            || show_checks_changed
            || focus_left_with_page
        {
            window.set_text_input_focused(false);
            window.invoke_focus_root();
        } else if conditional_control_removed && !window.get_text_input_focused() {
            window.invoke_focus_root();
        }
    }
}

/// Opens folders for real only in the live window.
fn folder_opener(app: &App) -> &'static dyn views::settings::FolderOpener {
    if app.system_actions.persist_config {
        &views::settings::SystemFolderOpener
    } else {
        &views::settings::InertFolderOpener
    }
}

/// Wire every Slint callback on [`MainWindow`] to [`WinMedicRuntime`].
pub fn bind_callbacks(window: &MainWindow, runtime: Rc<RefCell<WinMedicRuntime>>) {
    macro_rules! on {
        ($method:ident, |$rt:ident, $win:ident| $body:block) => {{
            let weak = window.as_weak();
            let rt = Rc::clone(&runtime);
            window.$method(move || {
                let mut $rt = rt.borrow_mut();
                if let Some($win) = weak.upgrade() {
                    $body
                    let WinMedicRuntime { app, ui, .. } = &mut *$rt;
                    sync_to_window(&$win, app, ui);
                    $rt.sync_platform_state(&$win);
                }
            });
        }};
        ($method:ident, |$rt:ident, $win:ident, $($arg:ident),+| $body:block) => {{
            let weak = window.as_weak();
            let rt = Rc::clone(&runtime);
            window.$method(move |$($arg),+| {
                let mut $rt = rt.borrow_mut();
                if let Some($win) = weak.upgrade() {
                    $body
                    let WinMedicRuntime { app, ui, .. } = &mut *$rt;
                    sync_to_window(&$win, app, ui);
                    $rt.sync_platform_state(&$win);
                }
            });
        }};
    }

    // Background/non-modal callbacks are ignored while any modal dialog is open
    // as defense-in-depth alongside Slint's `!Theme.modal-open` FocusScope gate.
    macro_rules! on_bg {
        ($method:ident, |$rt:ident, $win:ident| $body:block) => {{
            on!($method, |$rt, $win| {
                if $rt.app.dialog_open() {
                    return;
                }
                $body
            });
        }};
        ($method:ident, |$rt:ident, $win:ident, $($arg:ident),+| $body:block) => {{
            on!($method, |$rt, $win, $($arg),+| {
                if $rt.app.dialog_open() {
                    return;
                }
                $body
            });
        }};
    }

    // Keyboard shortcut dispatch
    {
        let weak = window.as_weak();
        let rt = Rc::clone(&runtime);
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
            let WinMedicRuntime { app, ui, .. } = &mut *rt;
            sync_to_window(&win, app, ui);
            rt.sync_platform_state(&win);
            slint::private_unstable_api::re_exports::EventResult::Accept
        });
    }

    // Navigation & Shell
    on_bg!(on_select_tab, |rt, _win, tab| {
        if let Ok(index) = usize::try_from(tab) {
            rt.app.goto_tab(index);
        }
    });
    on_bg!(on_toggle_advanced_mode, |rt, _win| {
        rt.app.toggle_advanced_mode();
    });
    on_bg!(on_export_report, |rt, _win| {
        rt.app.export_report_with_notice();
    });
    on_bg!(on_open_report_folder, |rt, _win| {
        let opener = folder_opener(&rt.app);
        views::settings::open_report_folder_with(&mut rt.app, opener);
    });
    on_bg!(on_copy_for_ai, |rt, _win| {
        let _ = rt.app.copy_for_ai();
    });
    on_bg!(on_open_help, |rt, _win| {
        rt.app.overlays.show_help = true;
    });
    on_bg!(on_restart_now, |rt, _win| {
        rt.app.show_reboot_notice();
    });
    on_bg!(on_toggle_not_checked_details, |rt, _win| {
        rt.ui.not_checked_expanded = !rt.ui.not_checked_expanded;
    });
    on_bg!(on_update_now, |rt, _win| {
        rt.app.show_update_notice();
    });
    on_bg!(on_open_crash_report, |rt, _win| {
        rt.app.open_crash_report();
    });
    on_bg!(on_dismiss_crash_offer, |rt, _win| {
        rt.app.dismiss_crash_offer();
    });
    on_bg!(on_minimize_restart_toast, |rt, _win| {
        rt.ui.restart_minimized = true;
    });
    on_bg!(on_minimize_not_checked_toast, |rt, _win| {
        rt.ui.not_checked_minimized = true;
    });
    on_bg!(on_minimize_crash_toast, |rt, _win| {
        rt.ui.crash_minimized = true;
    });
    on_bg!(on_toggle_notifications, |rt, _win| {
        let page_asks = rt.app.active_tab != TAB_SETTINGS && views::easy::asks_for_restart(&rt.app);
        let has_restart = rt.app.restart_pending() && !page_asks;
        let has_not_checked = !rt.app.scan.is_scanning && !rt.app.scan.not_checked.is_empty();
        let has_crash = rt.app.overlays.crash_offer.is_some();

        let any_open = (has_restart && !rt.ui.restart_minimized)
            || (has_not_checked && !rt.ui.not_checked_minimized)
            || (has_crash && !rt.ui.crash_minimized);
        rt.ui.restart_minimized = has_restart && any_open;
        rt.ui.not_checked_minimized = has_not_checked && any_open;
        rt.ui.crash_minimized = has_crash && any_open;
    });

    // Scan / Repair / Log
    on_bg!(on_start_scan, |rt, _win| {
        rt.app.start_scan();
    });
    on_bg!(on_start_repairs, |rt, _win| {
        rt.app.start_repairs();
    });
    on_bg!(on_cancel_operation, |rt, _win| {
        rt.app.cancel_current_operation();
    });
    on_bg!(on_toggle_dry_run, |rt, _win| {
        rt.app.toggle_dry_run();
    });
    on_bg!(on_toggle_log_open, |rt, _win| {
        rt.ui.log_open = !rt.ui.log_open;
    });
    on_bg!(on_select_log_kind, |rt, _win, kind| {
        rt.ui.log_kind = Some(if kind == 1 {
            LogKind::Repair
        } else {
            LogKind::Scan
        });
    });

    // Findings
    on_bg!(on_search_changed, |rt, _win, query| {
        rt.app.search_query = query.to_string();
        rt.app.clamp_filtered_selection();
    });
    on_bg!(on_toggle_severity_filter, |rt, _win, sev| {
        let severity = match sev {
            2 => Severity::Critical,
            1 => Severity::Warning,
            _ => Severity::Info,
        };
        rt.app.toggle_severity_filter(severity);
    });
    on_bg!(on_select_module_filter, |rt, _win, idx| {
        if !rt.ui.sync_pending {
            rt.app.module_filter = usize::try_from(idx)
                .ok()
                .and_then(|i| i.checked_sub(1))
                .and_then(|i| rt.app.module_statuses.get(i))
                .map(|(id, ..)| id.clone());
            rt.app.clamp_filtered_selection();
        }
    });
    on_bg!(on_clear_filters, |rt, _win| {
        rt.app.clear_filters();
    });
    on_bg!(on_select_all, |rt, _win| {
        rt.app.select_all_issues();
    });
    on_bg!(on_select_none, |rt, _win| {
        rt.app.deselect_all_issues();
    });
    on_bg!(on_select_row, |rt, _win, pos| {
        if !rt.ui.sync_pending
            && let Ok(position) = usize::try_from(pos)
        {
            rt.app.selected_filtered_index = position;
            rt.app.clamp_filtered_selection();
        }
    });
    on_bg!(on_toggle_issue, |rt, _win, pos, issue_index| {
        if !rt.ui.sync_pending
            && !rt.app.selection_locked()
            && let (Ok(position), Ok(idx)) = (usize::try_from(pos), usize::try_from(issue_index))
            && let Some(issue) = rt.app.issues.get_mut(idx)
            && !issue.is_fixed
            && !issue.advice_only
            && !issue.is_reboot_pending
        {
            issue.is_selected = !issue.is_selected;
            rt.app.selected_filtered_index = position;
            rt.app.save_scan_state();
        }
    });
    on_bg!(on_archive_issue, |rt, _win, issue_index| {
        if !rt.ui.sync_pending
            && let Ok(idx) = usize::try_from(issue_index)
        {
            rt.app.archive_issue(idx);
        }
    });

    // Settings
    on_bg!(on_select_settings_page, |rt, _win, idx| {
        if let Some(page) = views::settings::page_from_index(idx) {
            rt.app.open_settings_page(page);
        }
    });
    on_bg!(on_set_theme, |rt, _win, idx| {
        if let Ok(i) = usize::try_from(idx)
            && let Some(pref) = ThemePreference::from_index(i)
        {
            rt.app.set_theme_preference(pref);
        }
    });
    on_bg!(on_toggle_setting, |rt, _win, id_index| {
        if let Ok(idx) = usize::try_from(id_index)
            && let Some(id) = SettingId::from_index(idx)
        {
            rt.app.safety.focus = SafetyFocus::Settings;
            rt.app.select_setting(id);
            rt.app.toggle_current_setting();
        }
    });
    on_bg!(on_edit_setting, |rt, _win, id_index| {
        if let Ok(idx) = usize::try_from(id_index)
            && let Some(id) = SettingId::from_index(idx)
        {
            rt.app.safety.focus = SafetyFocus::Settings;
            rt.app.select_setting(id);
            rt.app.open_setting_input();
        }
    });
    on_bg!(on_check_for_updates, |rt, _win| {
        rt.app.check_for_updates_now();
    });
    on!(on_open_usage_preview, |rt, _win| {
        if rt.app.dialog_open() && !rt.app.usage.question {
            return;
        }
        rt.app.open_usage_preview();
    });
    on_bg!(on_select_backup, |rt, _win, pos| {
        if !rt.ui.sync_pending
            && let Ok(position) = usize::try_from(pos)
        {
            rt.app.safety.focus = SafetyFocus::Backups;
            rt.app.safety.selected_backup_index = position;
        }
    });
    on_bg!(on_restore_backup, |rt, _win| {
        if !rt.ui.sync_pending {
            rt.app.request_rollback();
        }
    });
    on_bg!(on_refresh_restore_points, |rt, _win| {
        rt.app.refresh_restore_points();
    });
    on_bg!(on_show_archived_again, |rt, _win, id| {
        rt.app.show_archived_again(id.as_str());
    });
    on_bg!(on_request_remove, |rt, _win| {
        rt.app.request_remove();
    });
    on_bg!(on_open_log_folder, |rt, _win| {
        let opener = folder_opener(&rt.app);
        views::settings::open_log_folder_with(&mut rt.app, opener);
    });

    // Modals
    on!(on_confirm_accept, |rt, _win| {
        rt.app.confirm_pending_action();
    });
    on!(on_confirm_dismiss, |rt, _win| {
        rt.app.dismiss_confirm();
    });
    on!(on_crash_send, |rt, _win| {
        if let Some(text) = rt.app.send_crash_report() {
            modals::copy_to_clipboard(&text);
        }
    });
    on!(on_crash_save, |rt, _win| {
        rt.app.save_crash_report();
    });
    on!(on_crash_close, |rt, _win| {
        rt.app.close_crash_report();
    });
    on!(on_crash_copy, |rt, _win| {
        if let Some(preview) = rt.app.overlays.crash_report.as_ref().map(|r| r.preview()) {
            let writer: &dyn modals::ClipboardWriter = if modals::real_clipboard_enabled() {
                &modals::SystemClipboard
            } else {
                &modals::InertClipboard
            };
            modals::copy_to_clipboard_for_app(
                &mut rt.app,
                writer,
                &preview,
                "Crash report copied to clipboard.",
            );
        }
    });
    on!(on_usage_preview_close, |rt, _win| {
        rt.app.close_usage_preview();
    });
    on!(on_usage_preview_copy, |rt, _win| {
        if let Some(text) = rt.app.usage.preview.clone() {
            let writer: &dyn modals::ClipboardWriter = if modals::real_clipboard_enabled() {
                &modals::SystemClipboard
            } else {
                &modals::InertClipboard
            };
            modals::copy_to_clipboard_for_app(
                &mut rt.app,
                writer,
                &text,
                "Usage report JSON copied to clipboard.",
            );
        }
    });
    on!(on_first_start_updates_toggled, |rt, _win, checked| {
        rt.app.set_first_start_updates_checked(checked);
    });
    on!(on_usage_consent_toggled, |rt, _win, checked| {
        rt.app.set_usage_consent_checked(checked);
    });
    on!(on_usage_consent_continue, |rt, _win| {
        rt.app.confirm_usage_question();
    });
    on!(on_setting_input_changed, |rt, _win, value| {
        if let Some(input) = rt.app.overlays.setting_input.as_mut() {
            input.buffer = value.to_string();
            input.error_msg = None;
        }
    });
    on!(on_setting_input_submit, |rt, _win| {
        rt.app.submit_setting_input();
    });
    on!(on_setting_input_cancel, |rt, _win| {
        rt.app.cancel_setting_input();
    });
    on!(on_help_close, |rt, _win| {
        rt.app.overlays.show_help = false;
    });
}

// ----------------------------------------------------------------- Banners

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

fn build_banners(app: &App, ui: &UiState) -> BannerState {
    let page_asks = app.active_tab != TAB_SETTINGS && views::easy::asks_for_restart(app);
    let show_restart = app.restart_pending() && !page_asks;
    let repairs = app.repairs_waiting_for_restart();
    let restart_text = if repairs > 0 {
        format!(
            "Restart Windows to finish {}.",
            views::home::plural(repairs, "repair")
        )
    } else {
        "Windows is waiting for a restart to finish its updates.".to_string()
    };

    let show_not_checked = !app.scan.is_scanning && !app.scan.not_checked.is_empty();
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
    let show_crash = app.overlays.crash_offer.is_some();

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
        not_checked_groups: ModelRc::from(Rc::new(VecModel::from(not_checked_groups))),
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
}
