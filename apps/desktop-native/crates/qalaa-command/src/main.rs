//! Qalaa command centre: a native window (no browser engine) over the
//! background service. Run the service first (`node dist/daemon.js`, or the
//! classic app, which serves the same protocol).
// Release builds on Windows are windowed programs: no console window opens with them.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::sync::{Arc, Mutex};
use std::thread;

use qalaa_command::monitor_view::{
    connections_view, events_view, history_charts, inspection_text, live_charts, live_summary, monitor_error, processes_view,
    security_log_view, services_view,
};
use qalaa_command::reports_view::{history_view, reports_error, saved_text, EXPORT_KINDS, FORMATS};
use qalaa_command::set_reports_history;
use qalaa_command::strings::{t, Lang};
use qalaa_command::tools_view::{
    apps_view, dns_view, duplicates_view, firewall_view, interfaces_view, junk_cleaned_text, junk_rows, process_check_view,
    shred_result_text, shred_view, space_view, storage_view, tools_error, PathRowView,
};
use qalaa_command::view::{
    alias_notice, brokers_view, browsing_view, clipboard_text, content_protected, credential_text, credentials_view, deep_view,
    filter_palette, home_view, inspector_text, mail_view, network_progress_text, network_view, palette_entries, ports_view, posture_view,
    privacy_view, progress_text, protection_view, quarantine_view, scan_view, system_view, vpn_view, PaletteEntry,
};
use qalaa_command::view::{
    backup_progress_text, backup_result_text, notification_level_params, schedule_params, settings_change, settings_view, toggle_request,
    SettingsData,
};
use qalaa_command::{
    apply_home, now_secs, set_behaviour, set_brokers, set_browsing, set_credentials, set_deep, set_language, set_mail, set_network,
    set_offline, set_palette, set_ports, set_posture, set_privacy, set_protection, set_protection_system, set_quarantine, set_sandbox,
    set_scan, set_settings, set_vpn, App,
};
use qalaa_command::{set_apps, set_files, set_firewall, set_junk, set_nettools, set_process_check, set_shred_list, set_storage};
use qalaa_command::{set_monitor_history, set_monitor_lines, set_monitor_live, set_monitor_processes, set_monitor_services};
use qalaa_ipc::{AccountStatus, BackupProgress, BackupStatus, SettingsView, UpdateStatus};
use qalaa_ipc::{
    BehaviourStatus, BrokerStatus, BrowsingStatus, Client, CredentialChecks, CredentialStatus, DeepCheck, HomeModel, IpcError,
    ListenerStatus, MailStatus, Message, NetworkStatus, PostureStatus, PrivacyStatus, ProtectionStatus, QuarantineItem, QuarantineList,
    SandboxList, SandboxRun, ScanDetails, ScanStatus, Stream, SystemChecks, VpnStatus,
};
use qalaa_ipc::{
    ConnectionRow, Listing, LogEntry, MonitorHistory, MonitorSample, MonitorStatus, MonitorSupports, ProcessInspection, ProcessRow,
    SecurityLog, ServiceRow,
};
use qalaa_ipc::{DnsAnswer, InterfaceList, StorageReport};
use qalaa_ipc::{
    DuplicateReport, FirewallStatus, InstalledApp, InstalledApps, JunkCleaned, JunkStatus, ProcessCheck, ShredPreview, ShredResult,
    SpaceReport,
};
use qalaa_ipc::{SavedExport, ScanHistory};
use serde_json::json;
use slint::winit_030::WinitWindowAccessor;
use slint::ComponentHandle;

type Shared<T> = Arc<Mutex<T>>;

struct State {
    /// Changes when the language is chosen on the Settings page.
    lang: Mutex<Lang>,
    /// From `--lang`, `QALAA_LANG` or the system: used while the setting is "same as the system".
    system: Lang,
    client: Shared<Option<Client<Stream>>>,
    home: Shared<Option<HomeModel>>,
    palette: Shared<Vec<PaletteEntry>>,
    monitor: Mutex<MonitorCache>,
    tools: Mutex<ToolsCache>,
    /// The folder the last export went into, for "Open folder".
    export_folder: Mutex<Option<String>>,
}

/// The shredder's list and the ticket for its last check; the junk categories chosen.
#[derive(Default)]
struct ToolsCache {
    shred_paths: Vec<String>,
    ticket: Option<String>,
    junk_chosen: Vec<String>,
    /// The last installed-programs list, so the filter redraws without asking again.
    apps: Vec<InstalledApp>,
}

/// What the Monitor page last received, so filtering and live readings redraw without asking again.
#[derive(Default)]
struct MonitorCache {
    /// The page holds a live-reading lease (renewed every 30 s, given back on leaving).
    active: bool,
    samples: Vec<MonitorSample>,
    live_events: Vec<LogEntry>,
    supports: Option<MonitorSupports>,
    processes: Option<Listing<ProcessRow>>,
    services: Option<Listing<ServiceRow>>,
    connections: Option<Listing<ConnectionRow>>,
    events: Option<Listing<LogEntry>>,
    /// Suspended from this window (Linux and macOS show a stopped state too).
    suspended: Vec<u32>,
    hours: u32,
    filter: String,
}

impl State {
    fn lang(&self) -> Lang {
        self.lang.lock().map_or(Lang::En, |l| *l)
    }
}

fn connect() -> Result<Client<Stream>, IpcError> {
    Client::connect(&qalaa_ipc::endpoint(), &qalaa_ipc::token_file(), "qalaa-command")
}

fn show(app: &App, lang: Lang, model: &HomeModel, palette: &Shared<Vec<PaletteEntry>>) {
    let view = home_view(model, now_secs(), lang);
    apply_home(app, &view);
    let entries = palette_entries(Some(&view), lang);
    set_palette(app, &entries);
    if let Ok(mut p) = palette.lock() {
        *p = entries;
    }
}

/// Runs a service call off the interface thread, then refreshes Home.
fn call(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            client.call_raw(method, params).map_err(|e| e.to_string())?;
            client.call::<HomeModel>("home.get", None).map_err(|e| e.to_string())
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(model) => {
                    show(&app, lang, &model, &state.palette);
                    app.set_notice("".into());
                    if let Ok(mut home) = state.home.lock() {
                        *home = Some(model);
                    }
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// Runs a shared-client call off the interface thread and hands the result to `done` on it.
fn on_client<T: Send + 'static>(
    app: &App,
    state: &Arc<State>,
    work: impl FnOnce(&mut Client<Stream>) -> Result<T, IpcError> + Send + 'static,
    done: impl FnOnce(&App, Lang, T) + Send + 'static,
) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            work(client).map_err(|e| e.to_string())
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(value) => {
                    app.set_notice("".into());
                    done(&app, lang, value);
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// Shows the Scan page from a fresh `scan.get`.
fn scan_page(app: &App, state: &Arc<State>) {
    on_client(
        app,
        state,
        |c| c.call::<ScanStatus>("scan.get", None),
        |app, lang, status| {
            set_scan(app, &scan_view(&status, now_secs(), lang));
        },
    );
}

/// A scan can take minutes, so it gets its own connection: the rest of the window keeps working,
/// and progress arrives as scan.progress events on the listening connection.
fn run_scan(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_scanning(true);
    app.set_scan_summary(progress_text(0, 0, state.lang()).into());
    thread::spawn(move || {
        let result = connect().and_then(|mut c| c.call_raw(method, params)).map_err(|e| e.to_string());
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_scanning(false);
            if let Err(message) = result {
                app.set_notice(message.into());
            }
            scan_page(&app, &state);
        });
    });
}

/// Calls a protection.* method (or just protection.get) and shows the Protection page.
fn protection(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    on_client(
        app,
        state,
        move |c| {
            if method != "protection.get" {
                c.call_raw(method, params)?;
            }
            c.call::<ProtectionStatus>("protection.get", None)
        },
        |app, lang, status| set_protection(app, &protection_view(&status, now_secs(), lang)),
    );
}

fn protection_system(app: &App, state: &Arc<State>) {
    on_client(
        app,
        state,
        |c| c.call::<SystemChecks>("protection.system", None),
        |app, lang, checks| {
            set_protection_system(app, &system_view(&checks, lang));
        },
    );
}

fn network_page(app: &App, state: &Arc<State>) {
    on_client(
        app,
        state,
        |c| c.call::<NetworkStatus>("network.get", None),
        |app, lang, status| {
            set_network(app, &network_view(&status, now_secs(), lang));
        },
    );
}

/// A network scan or a default-password check takes a while: its own connection, like a file scan.
fn network_long<T: Send + 'static>(
    app: &App,
    state: &Arc<State>,
    work: impl FnOnce(&mut Client<Stream>) -> Result<T, IpcError> + Send + 'static,
    done: impl FnOnce(&App, Lang, T) + Send + 'static,
) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_net_scanning(true);
    thread::spawn(move || {
        let result = connect().and_then(|mut c| work(&mut c)).map_err(|e| e.to_string());
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_net_scanning(false);
            match result {
                Ok(value) => done(&app, lang, value),
                Err(message) => app.set_notice(message.into()),
            }
            network_page(&app, &state);
        });
    });
}

/// Calls a vpn.* method (or just vpn.get) and shows the VPN page.
fn vpn(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    on_client(
        app,
        state,
        move |c| c.call::<VpnStatus>(method, params),
        |app, lang, status| {
            set_vpn(app, &vpn_view(&status, lang));
        },
    );
}

/// The page's list with one item added or removed, for the vpn.guard call.
fn edited(model: slint::ModelRc<slint::SharedString>, item: &str, add: bool) -> Vec<String> {
    use slint::Model;
    let mut items: Vec<String> = model.iter().map(|s| s.to_string()).filter(|s| s != item).collect();
    if add {
        items.push(item.to_owned());
    }
    items
}

/// Calls a posture.* method and shows the Security posture page. A full check takes a few
/// seconds, so it runs on its own connection.
fn posture(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    if method == "posture.check" {
        let weak = app.as_weak();
        let lang = state.lang();
        app.set_pos_checking(true);
        thread::spawn(move || {
            let result = connect()
                .and_then(|mut c| c.call::<PostureStatus>("posture.check", None))
                .map_err(|e| e.to_string());
            let _ = weak.upgrade_in_event_loop(move |app| {
                app.set_pos_checking(false);
                match result {
                    Ok(status) => set_posture(&app, &posture_view(&status, now_secs(), lang)),
                    Err(message) => app.set_notice(message.into()),
                }
            });
        });
        return;
    }
    on_client(
        app,
        state,
        move |c| c.call::<PostureStatus>(method, params),
        |app, lang, status| {
            set_posture(app, &posture_view(&status, now_secs(), lang));
        },
    );
}

/// Calls a privacy.* method and shows the Privacy page.
fn privacy(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    on_client(
        app,
        state,
        move |c| c.call::<PrivacyStatus>(method, params),
        |app, lang, status| {
            set_privacy(app, &privacy_view(&status, now_secs(), lang));
        },
    );
}

/// Calls a mail.* method. Connecting and checking read the inbox (seconds), so they get their
/// own connection; the rest use the shared one.
fn mail(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    if method == "mail.connect" || method == "mail.check" {
        let weak = app.as_weak();
        let lang = state.lang();
        app.set_mail_checking(true);
        thread::spawn(move || {
            let result = connect()
                .and_then(|mut c| c.call::<MailStatus>(method, params))
                .map_err(|e| e.to_string());
            let _ = weak.upgrade_in_event_loop(move |app| {
                app.set_mail_checking(false);
                match result {
                    Ok(status) => set_mail(&app, &mail_view(&status, now_secs(), lang)),
                    Err(message) => app.set_notice(message.into()),
                }
            });
        });
        return;
    }
    on_client(
        app,
        state,
        move |c| c.call::<MailStatus>(method, params),
        |app, lang, status| {
            set_mail(app, &mail_view(&status, now_secs(), lang));
        },
    );
}

/// Calls a browsing.* method. Reading history and extensions takes a moment: own connection.
fn browsing(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    if method == "browsing.get" || method == "browsing.clear" {
        on_client(
            app,
            state,
            move |c| c.call::<BrowsingStatus>(method, params),
            |app, lang, status| {
                set_browsing(app, &browsing_view(&status, now_secs(), lang));
            },
        );
        return;
    }
    let weak = app.as_weak();
    let lang = state.lang();
    app.set_brw_checking(true);
    thread::spawn(move || {
        let result = connect()
            .and_then(|mut c| c.call::<BrowsingStatus>(method, params))
            .map_err(|e| e.to_string());
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_brw_checking(false);
            match result {
                Ok(status) => set_browsing(&app, &browsing_view(&status, now_secs(), lang)),
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

fn quarantine_page(app: &App, state: &Arc<State>) {
    on_client(
        app,
        state,
        |c| c.call::<QuarantineList>("quarantine.list", None),
        |app, lang, list| {
            set_quarantine(app, &quarantine_view(&list.items, now_secs(), lang));
        },
    );
}

/// Calls a listeners.* method off the interface thread and shows the result on the Ports page.
fn ports(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            let status: ListenerStatus = client.call(method, params).map_err(|e| e.to_string())?;
            let home = client.call::<HomeModel>("home.get", None).ok();
            Ok::<_, String>((status, home))
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok((status, home)) => {
                    set_ports(&app, &ports_view(&status, lang), status.can_block);
                    app.set_notice(status.change.unwrap_or_default().into());
                    if let Some(model) = home {
                        show(&app, lang, &model, &state.palette);
                        if let Ok(mut h) = state.home.lock() {
                            *h = Some(model);
                        }
                    }
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// Calls a behaviour.* method off the interface thread and shows the result on the Behaviour page.
fn behaviour(app: &App, state: &Arc<State>, method: String, params: Option<serde_json::Value>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            client.call::<BehaviourStatus>(&method, params).map_err(|e| e.to_string())
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(status) => {
                    let (rows, note) = qalaa_command::view::behaviour_view(&status, now_secs(), lang);
                    set_behaviour(&app, &rows, &note, qalaa_command::view::behaviour_can_install_helper(&status));
                    app.set_notice("".into());
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// Sends a file to the server's sandbox, or refreshes the runs, off the interface thread.
fn sandbox(app: &App, state: &Arc<State>, path: Option<String>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            if let Some(path) = path {
                client
                    .call::<SandboxRun>("sandbox.submit", Some(json!({ "path": path })))
                    .map_err(|e| e.to_string())?;
            }
            client.call::<SandboxList>("sandbox.list", None).map_err(|e| e.to_string())
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(list) => {
                    set_sandbox(&app, &qalaa_command::view::sandbox_view(&list.runs, lang));
                    app.set_notice("".into());
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// Calls a credentials.* method off the interface thread and shows the result on the Credentials page.
fn credentials(app: &App, state: &Arc<State>, method: String, params: Option<serde_json::Value>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            let status: CredentialStatus = client.call(&method, params).map_err(|e| e.to_string())?;
            let home = client.call::<HomeModel>("home.get", None).ok();
            Ok::<_, String>((status, home))
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok((status, home)) => {
                    let (rows, mode) = credentials_view(&status, now_secs(), lang);
                    set_credentials(&app, &rows, &mode);
                    app.set_notice("".into());
                    if let Some(model) = home {
                        show(&app, lang, &model, &state.palette);
                        if let Ok(mut h) = state.home.lock() {
                            *h = Some(model);
                        }
                    }
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// Calls a brokers.* method and shows the checklist.
fn brokers(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            client.call::<BrokerStatus>(method, params).map_err(|e| e.to_string())
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(status) => {
                    let (rows, summary) = brokers_view(&status, lang);
                    set_brokers(&app, &rows, &summary);
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// The Settings page's replies.
fn settings_data(c: &mut Client<Stream>) -> Result<SettingsData, IpcError> {
    Ok(SettingsData {
        settings: c.call::<SettingsView>("settings.get", None)?,
        account: c.call::<AccountStatus>("account.get", None)?,
        updates: c.call::<UpdateStatus>("updates.get", None)?,
        backup: c.call::<BackupStatus>("backup.get", None)?,
        remote: c.call::<qalaa_ipc::RemoteStatus>("remote.get", None).ok(),
        startup: c.call::<qalaa_ipc::StartupStatus>("startup.get", None).ok(),
        notifications: c.call::<qalaa_ipc::NotificationStatus>("notifications.get", None).ok(),
    })
}

/// Follows the language setting: English, Arabic, or the system's ("auto"). Relabels the
/// window and redraws Home in the new language.
fn apply_language(app: &App, state: &Arc<State>, setting: &str) {
    let wanted = match setting {
        "en" => Lang::En,
        "ar" => Lang::Ar,
        _ => state.system,
    };
    if wanted == state.lang() {
        return;
    }
    if let Ok(mut lang) = state.lang.lock() {
        *lang = wanted;
    }
    set_language(app, wanted);
    let home = state.home.lock().ok().and_then(|h| h.clone());
    if let Some(model) = home {
        show(app, wanted, &model, &state.palette);
    }
}

fn show_settings(app: &App, state: &Arc<State>, data: &SettingsData) {
    apply_language(app, state, &data.settings.language);
    set_settings(app, &settings_view(data, now_secs(), state.lang()));
}

fn settings_page(app: &App, state: &Arc<State>) {
    let shared = Arc::clone(state);
    on_client(app, state, settings_data, move |app, _, data| show_settings(app, &shared, &data));
}

/// Calls a Settings method, then redraws the page. Linking, checking for updates and the backup
/// methods wait on the network or the disk, so they get their own connection and leave the rest of
/// the window usable; a backup shows its progress instead of the busy state.
fn settings_call(app: &App, state: &Arc<State>, method: &'static str, params: Option<serde_json::Value>, after: fn(&App)) {
    let long = matches!(
        method,
        "account.link" | "account.unlink" | "updates.check" | "backup.run" | "backup.verify" | "backup.restore"
    );
    if !long {
        let shared = Arc::clone(state);
        on_client(
            app,
            state,
            move |c| {
                c.call_raw(method, params)?;
                settings_data(c)
            },
            move |app, _, data| {
                after(app);
                show_settings(app, &shared, &data);
            },
        );
        return;
    }
    let weak = app.as_weak();
    let state = Arc::clone(state);
    if method == "backup.run" {
        app.set_bak_running(true);
        app.set_bak_state(backup_progress_text(None, state.lang()).into());
    } else {
        app.set_busy(true);
    }
    thread::spawn(move || {
        let result = connect()
            .and_then(|mut c| {
                let reply = c.call_raw(method, params)?;
                Ok((reply, settings_data(&mut c)?))
            })
            .map_err(|e| e.to_string());
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok((reply, data)) => {
                    after(&app);
                    show_settings(&app, &state, &data);
                    let note = backup_result_text(method, &reply, now_secs(), state.lang()).unwrap_or_default();
                    app.set_notice(note.into());
                }
                Err(message) => {
                    app.set_notice(message.into());
                    // Redraw from the service, so the page doesn't keep showing "backing up…".
                    settings_page(&app, &state);
                }
            }
        });
    });
}

/// Sends the notification level, then redraws Settings from the service either way: fewer
/// notifications needs a verified caller, and a refusal must not leave the new choice showing.
fn notification_level(app: &App, state: &Arc<State>, index: i32) {
    let Some(params) = notification_level_params(index) else {
        return;
    };
    let shared = Arc::clone(state);
    on_client(
        app,
        state,
        move |c| {
            let refused = c.call_raw("notifications.set", Some(params)).err().map(|e| e.to_string());
            Ok((refused, settings_data(c)?))
        },
        move |app, _, (refused, data)| {
            show_settings(app, &shared, &data);
            if let Some(message) = refused {
                app.set_notice(message.into());
            }
        },
    );
}

fn settings_action(app: &App, state: &Arc<State>, action: &str, arg: &str) {
    if action == "silent" {
        // Starting silent mode needs a verified caller; the reply is the Home model that shows it.
        let hours = arg.parse::<u32>().unwrap_or(0).min(24);
        call(app, state, "home.silent", Some(json!({ "hours": hours })));
        return;
    }
    if action == "notifications" {
        notification_level(app, state, app.get_set_notif_index());
        return;
    }
    let update = |params: serde_json::Value| settings_call(app, state, "settings.update", Some(params), |_| {});
    let index = match action {
        "language" => app.get_set_lang_index(),
        "theme" => app.get_set_theme_index(),
        "scan-kind" => app.get_set_scan_kind(),
        _ => 0,
    };
    let text = match action {
        "device-name" => app.get_set_device_input().to_string(),
        "server" => app.get_set_server_input().to_string(),
        "keep" => app.get_set_keep_input().to_string(),
        _ => String::new(),
    };
    if let Some(change) = settings_change(action, index, &text) {
        update(change);
        return;
    }
    match action {
        "keep" => app.set_notice(t(state.lang(), "set.keep").into()),
        "on" | "off" => {
            let (method, params) = toggle_request(arg, action == "on");
            settings_call(app, state, method, Some(params), |_| {});
        }
        "scan-schedule" => update(json!({
            "scanSchedule": schedule_params(app.get_set_scan_freq(), app.get_set_scan_day(), app.get_set_scan_hour())
        })),
        "backup-schedule" => update(json!({
            "backupSchedule": schedule_params(app.get_set_bak_freq(), app.get_set_bak_day(), app.get_set_bak_hour())
        })),
        "link" => {
            let code = app.get_acct_code_input().trim().to_owned();
            settings_call(app, state, "account.link", Some(json!({ "code": code })), |app| {
                app.set_acct_code_input("".into())
            });
        }
        "unlink" => settings_call(app, state, "account.unlink", None, |_| {}),
        "update-check" => settings_call(app, state, "updates.check", None, |_| {}),
        "update-install" => settings_call(app, state, "updates.install", None, |_| {}),
        "open" => open_in_browser(arg),
        "folder-add" => settings_call(app, state, "backup.add_folder", Some(json!({ "path": arg })), |app| {
            app.set_bak_folder_input("".into());
        }),
        "folder-remove" => settings_call(app, state, "backup.remove_folder", Some(json!({ "path": arg })), |_| {}),
        "destination" => settings_call(app, state, "backup.set_destination", Some(json!({ "path": arg })), |app| {
            app.set_bak_dest_input("".into());
        }),
        "password" => {
            let password = app.get_bak_password_input().to_string();
            // Not kept in the window, whatever the answer.
            app.set_bak_password_input("".into());
            settings_call(app, state, "backup.set_password", Some(json!({ "password": password })), |_| {});
        }
        "backup-run" => settings_call(app, state, "backup.run", None, |_| {}),
        "verify" => {
            let password = app.get_bak_open_password().to_string();
            settings_call(
                app,
                state,
                "backup.verify",
                Some(json!({ "file": arg, "password": password })),
                |_| {},
            );
        }
        "restore" => {
            let params =
                json!({ "file": arg, "password": app.get_bak_open_password().as_str(), "target": app.get_bak_target_input().trim() });
            settings_call(app, state, "backup.restore", Some(params), |app| {
                app.set_bak_open_password("".into());
                app.set_bak_target_input("".into());
            });
        }
        _ => {}
    }
}

// --- Monitor -------------------------------------------------------------------------------

/// Live readings kept for the charts (three minutes at one every two seconds).
const LIVE_SAMPLES: usize = 90;

fn monitor_cache<R>(state: &State, f: impl FnOnce(&mut MonitorCache) -> R) -> Option<R> {
    state.monitor.lock().ok().map(|mut m| f(&mut m))
}

/// Redraws the open tab from what the page already has.
fn monitor_render(app: &App, state: &Arc<State>) {
    let lang = state.lang();
    let tab = app.get_mon_tab();
    monitor_cache(state, |m| {
        let can_suspend = m.supports.as_ref().is_none_or(|s| s.suspend);
        let can_manage = m.supports.as_ref().is_none_or(|s| s.service_control);
        match tab.as_str() {
            "live" => {
                set_monitor_live(app, &live_charts(&m.samples, lang), &live_summary(&m.samples, lang));
                app.set_mon_note("".into());
            }
            "processes" => {
                if let Some(list) = &m.processes {
                    set_monitor_processes(app, &processes_view(list, &m.filter, &m.suspended, lang), can_suspend);
                }
            }
            "services" => {
                if let Some(list) = &m.services {
                    set_monitor_services(app, &services_view(list, &m.filter, lang), can_manage);
                }
            }
            "connections" => {
                if let Some(list) = &m.connections {
                    set_monitor_lines(app, &connections_view(list, &m.filter, lang));
                }
            }
            "events" => {
                if let Some(list) = &m.events {
                    set_monitor_lines(app, &events_view(list, &m.live_events, lang));
                }
            }
            _ => {}
        }
    });
}

/// Opens the page: takes the live-reading lease, then shows the open tab.
fn monitor_page(app: &App, state: &Arc<State>) {
    let shared = Arc::clone(state);
    on_client(
        app,
        state,
        |c| c.call::<MonitorStatus>("monitor.start", None),
        move |app, _, status| {
            monitor_cache(&shared, |m| {
                m.active = true;
                if m.hours == 0 {
                    m.hours = 24;
                }
                m.supports = Some(status.supports.clone());
                m.samples = status.live.clone();
            });
            let tab = app.get_mon_tab();
            monitor_tab(app, &shared, tab.as_str());
        },
    );
}

/// Gives the lease back when the page is left, so sampling stops at once.
fn monitor_leave(state: &Arc<State>) {
    if monitor_cache(state, |m| std::mem::replace(&mut m.active, false)) != Some(true) {
        return;
    }
    let state = Arc::clone(state);
    thread::spawn(move || {
        if let Ok(mut guard) = state.client.lock() {
            if let Some(client) = guard.as_mut() {
                let _ = client.call_raw("monitor.stop", None);
            }
        }
    });
}

/// Renews the lease quietly (no busy state) while the page is open.
fn monitor_renew(state: &Arc<State>) {
    let state = Arc::clone(state);
    thread::spawn(move || {
        if let Ok(mut guard) = state.client.lock() {
            if let Some(client) = guard.as_mut() {
                let _ = client.call_raw("monitor.start", None);
            }
        }
    });
}

fn monitor_tab(app: &App, state: &Arc<State>, tab: &str) {
    app.set_mon_tab(tab.into());
    app.set_mon_note("".into());
    app.set_mon_inspect_text("".into());
    let shared = Arc::clone(state);
    match tab {
        "live" => monitor_render(app, state),
        "processes" => on_client(
            app,
            state,
            |c| c.call::<Listing<ProcessRow>>("monitor.processes", None),
            move |app, _, list| {
                monitor_cache(&shared, |m| m.processes = Some(list));
                monitor_render(app, &shared);
            },
        ),
        "services" => on_client(
            app,
            state,
            |c| c.call::<Listing<ServiceRow>>("monitor.services", None),
            move |app, _, list| {
                monitor_cache(&shared, |m| m.services = Some(list));
                monitor_render(app, &shared);
            },
        ),
        "connections" => on_client(
            app,
            state,
            |c| c.call::<Listing<ConnectionRow>>("monitor.connections", None),
            move |app, _, list| {
                monitor_cache(&shared, |m| m.connections = Some(list));
                monitor_render(app, &shared);
            },
        ),
        "events" => on_client(
            app,
            state,
            |c| c.call::<Listing<LogEntry>>("monitor.events", Some(json!({ "minutes": 60 }))),
            move |app, _, list| {
                monitor_cache(&shared, |m| m.events = Some(list));
                monitor_render(app, &shared);
            },
        ),
        "security" => on_client(
            app,
            state,
            |c| c.call::<Listing<LogEntry>>("monitor.security_events", Some(json!({ "minutes": 24 * 60 }))),
            move |app, lang, list| set_monitor_lines(app, &events_view(&list, &[], lang)),
        ),
        "history" => {
            let hours = monitor_cache(state, |m| m.hours).filter(|h| *h > 0).unwrap_or(24);
            on_client(
                app,
                state,
                move |c| c.call::<MonitorHistory>("monitor.history", Some(json!({ "hours": hours }))),
                move |app, lang, history| set_monitor_history(app, &history_charts(&history, lang), history.hours),
            );
        }
        "log" => on_client(
            app,
            state,
            |c| c.call::<SecurityLog>("monitor.security_log", Some(json!({ "limit": 300 }))),
            move |app, lang, log| set_monitor_lines(app, &security_log_view(&log, lang)),
        ),
        _ => {}
    }
}

/// Ends, suspends or resumes a listed process, or changes a service. The page asked for
/// confirmation first; the service checks again that the process is the one that was listed.
fn monitor_change(app: &App, state: &Arc<State>, kind: &str, pending: &str) {
    let Some((action, target)) = pending.split_once(':') else { return };
    let (method, params): (&'static str, serde_json::Value) = if kind == "process" {
        let Ok(pid) = target.parse::<u32>() else { return };
        let name = monitor_cache(state, |m| {
            m.processes
                .as_ref()
                .and_then(|l| l.items.iter().find(|p| p.pid == pid).map(|p| p.name.clone()))
        })
        .flatten();
        let Some(name) = name else { return };
        if !matches!(action, "end" | "suspend" | "resume") {
            return;
        }
        ("monitor.process_control", json!({ "pid": pid, "name": name, "action": action }))
    } else {
        match action {
            "start" | "stop" | "restart" => ("monitor.service_control", json!({ "name": target, "action": action })),
            "enable" | "disable" => ("monitor.service_startup", json!({ "name": target, "enabled": action == "enable" })),
            _ => return,
        }
    };
    let weak = app.as_weak();
    let state = Arc::clone(state);
    let lang = state.lang();
    let (kind, action, target) = (kind.to_owned(), action.to_owned(), target.to_owned());
    app.set_busy(true);
    // Its own connection: a service change waits on the system's administrator prompt.
    thread::spawn(move || {
        let result = connect().and_then(|mut c| c.call_raw(method, Some(params)));
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(reply) => {
                    app.set_notice("".into());
                    monitor_cache(&state, |m| {
                        if kind == "process" {
                            if let Ok(pid) = target.parse::<u32>() {
                                m.suspended.retain(|p| *p != pid);
                                if action == "suspend" {
                                    m.suspended.push(pid);
                                }
                            }
                            m.processes = serde_json::from_value(reply).ok().or(m.processes.take());
                        } else {
                            m.services = serde_json::from_value(reply).ok().or(m.services.take());
                        }
                    });
                    monitor_render(&app, &state);
                }
                Err(IpcError::Remote { code, message }) => {
                    app.set_notice(monitor_error(&code, &message, lang).into());
                    if code == "changed" || code == "not_found" {
                        monitor_tab(&app, &state, &app.get_mon_tab());
                    }
                }
                Err(error) => app.set_notice(error.to_string().into()),
            }
        });
    });
}

fn monitor_action(app: &App, state: &Arc<State>, action: &str, arg: &str) {
    match action {
        "tab" => monitor_tab(app, state, arg),
        "refresh" => monitor_tab(app, state, &app.get_mon_tab()),
        "filter" => {
            monitor_cache(state, |m| m.filter = arg.to_owned());
            monitor_render(app, state);
        }
        "hours" => {
            let hours = arg.parse::<u32>().unwrap_or(24);
            monitor_cache(state, |m| m.hours = hours);
            monitor_tab(app, state, "history");
        }
        "inspect" => {
            let Ok(pid) = arg.parse::<u32>() else { return };
            on_client(
                app,
                state,
                move |c| c.call::<ProcessInspection>("monitor.inspect", Some(json!({ "pid": pid }))),
                |app, lang, inspection| app.set_mon_inspect_text(inspection_text(&inspection, lang).into()),
            );
        }
        "process" | "service" => monitor_change(app, state, action, arg),
        _ => {}
    }
}

// --- Tools ---------------------------------------------------------------------------------

fn tools_cache<R>(state: &State, f: impl FnOnce(&mut ToolsCache) -> R) -> Option<R> {
    state.tools.lock().ok().map(|mut t| f(&mut t))
}

fn tools_page(app: &App, state: &Arc<State>) {
    tools_cache(state, |t| t.junk_chosen.clear());
    app.set_junk_any_chosen(false);
    on_client(
        app,
        state,
        |c| {
            Ok((
                c.call::<JunkStatus>("tools.junk", None)?,
                c.call::<FirewallStatus>("tools.firewall", None)?,
            ))
        },
        |app, lang, (junk, firewall)| {
            set_junk(app, &junk_rows(&junk.categories, lang));
            set_firewall(app, &firewall_view(&firewall, lang));
        },
    );
    shred_list_unchecked(app, state);
}

/// The typed paths, before a check: nothing can be shredded until they are checked.
fn shred_list_unchecked(app: &App, state: &Arc<State>) {
    let paths = tools_cache(state, |t| {
        t.ticket = None;
        t.shred_paths.clone()
    })
    .unwrap_or_default();
    let rows: Vec<PathRowView> = paths
        .into_iter()
        .map(|path| PathRowView {
            path,
            detail: String::new(),
            refused: false,
        })
        .collect();
    set_shred_list(app, &rows, "", false);
}

/// A Tools call on its own connection (the shredder and the firewall's administrator prompt can
/// take a while), with the service's refusals in the reader's language.
fn tools_call<T: serde::de::DeserializeOwned + Send + 'static>(
    app: &App,
    state: &Arc<State>,
    method: &'static str,
    params: serde_json::Value,
    done: impl FnOnce(&App, &Arc<State>, Lang, T) + Send + 'static,
) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    let lang = state.lang();
    app.set_busy(true);
    thread::spawn(move || {
        let result = connect().and_then(|mut c| c.call::<T>(method, Some(params)));
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(value) => {
                    app.set_notice("".into());
                    done(&app, &state, lang, value);
                }
                Err(IpcError::Remote { code, message }) => app.set_notice(tools_error(&code, &message, lang).into()),
                Err(error) => app.set_notice(error.to_string().into()),
            }
        });
    });
}

fn tools_action(app: &App, state: &Arc<State>, action: &str, arg: &str) {
    match action {
        "junk-measure" => tools_page(app, state),
        "junk-toggle" => {
            let Some((id, on)) = arg.rsplit_once(':') else { return };
            let any = tools_cache(state, |t| {
                t.junk_chosen.retain(|c| c != id);
                if on == "1" {
                    t.junk_chosen.push(id.to_owned());
                }
                !t.junk_chosen.is_empty()
            });
            app.set_junk_any_chosen(any.unwrap_or(false));
        }
        "junk-clean" => {
            let ids = tools_cache(state, |t| std::mem::take(&mut t.junk_chosen)).unwrap_or_default();
            if ids.is_empty() {
                return;
            }
            app.set_junk_any_chosen(false);
            tools_call(
                app,
                state,
                "tools.junk_clean",
                json!({ "ids": ids }),
                |app, _, lang, done: JunkCleaned| {
                    set_junk(app, &junk_rows(&done.categories, lang));
                    app.set_notice(junk_cleaned_text(done.files, done.bytes, done.skipped, lang).into());
                },
            );
        }
        "shred-add" => {
            let path = arg.trim().to_owned();
            if path.is_empty() {
                return;
            }
            tools_cache(state, |t| {
                if !t.shred_paths.contains(&path) && t.shred_paths.len() < 100 {
                    t.shred_paths.push(path);
                }
            });
            shred_list_unchecked(app, state);
        }
        "shred-remove" => {
            tools_cache(state, |t| t.shred_paths.retain(|p| p != arg));
            shred_list_unchecked(app, state);
        }
        "shred-check" => {
            let paths = tools_cache(state, |t| t.shred_paths.clone()).unwrap_or_default();
            if paths.is_empty() {
                return;
            }
            tools_call(
                app,
                state,
                "tools.shred_check",
                json!({ "paths": paths }),
                |app, state, lang, preview: ShredPreview| {
                    let view = shred_view(&preview, lang);
                    tools_cache(state, |t| t.ticket = view.ticket.clone());
                    set_shred_list(app, &view.rows, &view.summary, view.ticket.is_some());
                },
            );
        }
        "shred" => {
            let Some(ticket) = tools_cache(state, |t| t.ticket.take()).flatten() else {
                return;
            };
            app.set_shred_ready(false);
            tools_call(
                app,
                state,
                "tools.shred",
                json!({ "ticket": ticket }),
                |app, state, lang, result: ShredResult| {
                    tools_cache(state, |t| t.shred_paths.retain(|p| result.refused.contains(p)));
                    shred_list_unchecked(app, state);
                    app.set_notice(shred_result_text(&result, lang).into());
                },
            );
        }
        "space" => tools_call(
            app,
            state,
            "tools.space",
            json!({ "path": arg.trim() }),
            |app, _, lang, report: SpaceReport| set_files(app, &space_view(&report, lang)),
        ),
        "duplicates" => tools_call(
            app,
            state,
            "tools.duplicates",
            json!({ "path": arg.trim() }),
            |app, _, lang, report: DuplicateReport| set_files(app, &duplicates_view(&report, lang)),
        ),
        "apps" => tools_call(app, state, "tools.apps", json!({}), |app, state, lang, list: InstalledApps| {
            set_apps(app, &apps_view(&list.apps, &app.get_apps_filter(), lang));
            tools_cache(state, |t| t.apps = list.apps);
        }),
        "apps-filter" => {
            let lang = state.lang();
            if let Some(view) = tools_cache(state, |t| apps_view(&t.apps, arg, lang)) {
                set_apps(app, &view);
            }
        }
        "process-check" => tools_call(app, state, "tools.process_check", json!({}), |app, _, lang, check: ProcessCheck| {
            set_process_check(app, &process_check_view(&check, lang))
        }),
        "storage" => tools_call(app, state, "tools.storage", json!({}), |app, _, lang, report: StorageReport| {
            set_storage(app, &storage_view(&report, lang))
        }),
        "dns-lookup" if !arg.trim().is_empty() => tools_call(
            app,
            state,
            "tools.dns_lookup",
            json!({ "query": arg.trim() }),
            |app, _, lang, answer: DnsAnswer| set_nettools(app, &dns_view(&answer, lang)),
        ),
        "interfaces" => tools_call(app, state, "tools.interfaces", json!({}), |app, _, lang, list: InterfaceList| {
            set_nettools(app, &interfaces_view(&list, lang))
        }),
        "fw-block" | "fw-unblock" => {
            let method = if action == "fw-block" {
                "tools.firewall_block"
            } else {
                "tools.firewall_unblock"
            };
            tools_call(
                app,
                state,
                method,
                json!({ "path": arg.trim() }),
                |app, _, lang, status: FirewallStatus| {
                    set_firewall(app, &firewall_view(&status, lang));
                },
            );
        }
        _ => {}
    }
}

// --- History & reports ----------------------------------------------------------------------

fn reports_action(app: &App, state: &Arc<State>, action: &str, arg: &str) {
    match action {
        "history" => {
            let threats = app.get_rep_threats_only();
            on_client(
                app,
                state,
                move |c| c.call::<ScanHistory>("reports.history", Some(json!({ "limit": 500, "threats": threats }))),
                |app, lang, history| set_reports_history(app, &history_view(&history, lang)),
            );
        }
        "export" => {
            let Some(kind) = arg.parse::<usize>().ok().and_then(|i| EXPORT_KINDS.get(i)) else {
                return;
            };
            let format = usize::try_from(app.get_rep_format_index())
                .ok()
                .and_then(|i| FORMATS.get(i))
                .copied()
                .unwrap_or("html");
            let weak = app.as_weak();
            let state = Arc::clone(state);
            let lang = state.lang();
            let params = json!({ "kind": kind, "format": format });
            app.set_busy(true);
            // A report can take a few seconds (the security audit runs its checks): its own connection.
            thread::spawn(move || {
                let result = connect().and_then(|mut c| c.call::<SavedExport>("reports.export", Some(params)));
                let _ = weak.upgrade_in_event_loop(move |app| {
                    app.set_busy(false);
                    match result {
                        Ok(saved) => {
                            app.set_rep_saved(saved_text(&saved, lang).into());
                            let can_open = std::path::Path::new(&saved.folder).is_dir();
                            if let Ok(mut folder) = state.export_folder.lock() {
                                *folder = can_open.then(|| saved.folder.clone());
                            }
                            app.set_rep_can_open(can_open);
                        }
                        Err(IpcError::Remote { code, message }) => app.set_notice(reports_error(&code, &message, lang).into()),
                        Err(error) => app.set_notice(error.to_string().into()),
                    }
                });
            });
        }
        "open-folder" => {
            // Only the folder the service just saved into, and only while it is a folder.
            let folder = state.export_folder.lock().ok().and_then(|f| f.clone());
            if let Some(folder) = folder.filter(|f| std::path::Path::new(f).is_dir()) {
                open_folder(&folder);
            }
        }
        _ => {}
    }
}

/// Shows a folder in the system's file manager.
fn open_folder(folder: &str) {
    let mut command = if cfg!(target_os = "windows") {
        let mut c = std::process::Command::new("explorer");
        c.arg(folder);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg(folder);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(folder);
        c
    };
    let _ = command.spawn();
}

/// Hands an https opt-out page to the system's browser.
fn open_in_browser(url: &str) {
    if !qalaa_command::view::safe_to_open(url) {
        return;
    }
    let mut command = if cfg!(target_os = "windows") {
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    let _ = command.spawn();
}

/// Asks the service for a new email alias, copied to the clipboard; says so in the notice bar.
fn new_alias(app: &App, state: &Arc<State>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    app.set_busy(true);
    thread::spawn(move || {
        let result = (|| {
            let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
            let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
            client
                .call_raw("aliases.create", Some(json!({ "copy": true })))
                .map_err(|e| e.to_string())
        })();
        let lang = state.lang();
        let _ = weak.upgrade_in_event_loop(move |app| {
            app.set_busy(false);
            match result {
                Ok(alias) => {
                    let address = alias.get("address").and_then(serde_json::Value::as_str).unwrap_or_default();
                    let copied = alias.get("copied").and_then(serde_json::Value::as_bool).unwrap_or(false);
                    app.set_notice(alias_notice(address, copied, lang).into());
                }
                Err(message) => app.set_notice(message.into()),
            }
        });
    });
}

/// A second connection that only listens for `home.changed`.
fn listen(app: &App, state: &Arc<State>) {
    let weak = app.as_weak();
    let state = Arc::clone(state);
    thread::spawn(move || {
        let Ok(mut events) = connect() else { return };
        while let Ok(message) = events.read_message() {
            if let Message::Event(event) = message {
                if event.name == "clipboard.armed" || event.name == "clipboard.cleared" {
                    let kind = if event.name == "clipboard.armed" {
                        event
                            .payload
                            .get("kind")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("high_entropy")
                            .to_owned()
                    } else {
                        String::new()
                    };
                    let ms = event.payload.get("ttlMs").and_then(serde_json::Value::as_i64).unwrap_or(0);
                    let _ = weak.upgrade_in_event_loop(move |app| app.invoke_clip_event(kind.into(), i32::try_from(ms).unwrap_or(0)));
                    continue;
                }
                if event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("behaviour") {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "behaviour" {
                            app.invoke_page_changed("behaviour".into());
                        }
                    });
                    continue;
                }
                if event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("credential") {
                    // Refresh the Credentials page if it's open; Home follows with home.changed.
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "credentials" {
                            app.invoke_page_changed("credentials".into());
                        }
                    });
                    continue;
                }
                if event.name == "scan.progress" {
                    let scanned = event.payload.get("scanned").and_then(serde_json::Value::as_u64).unwrap_or(0);
                    let found = event.payload.get("found").and_then(serde_json::Value::as_u64).unwrap_or(0);
                    let lang = state.lang();
                    let _ = weak.upgrade_in_event_loop(move |app| {
                        app.set_scanning(true);
                        let n = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
                        app.set_scan_summary(progress_text(n(scanned), n(found), lang).into());
                    });
                    continue;
                }
                if event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("ransomware") {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "protection" {
                            app.invoke_page_changed("protection".into());
                        }
                    });
                    continue;
                }
                if event.name == "alert" {
                    if let Some(text) = qalaa_command::view::alert_notice(&event.payload, state.lang()) {
                        let _ = weak.upgrade_in_event_loop(move |app| {
                            app.set_notice(text.into());
                            let page = app.get_page();
                            if page == "scan" || page == "posture" {
                                app.invoke_page_changed(page);
                            }
                        });
                        continue;
                    }
                }
                if event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("vpn") {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "vpn" {
                            app.invoke_page_changed("vpn".into());
                        }
                    });
                    continue;
                }
                if event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("integrity") {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "posture" {
                            app.invoke_page_changed("posture".into());
                        }
                    });
                    continue;
                }
                if event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("mail") {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "mail" {
                            app.invoke_page_changed("mail".into());
                        }
                    });
                }
                let refresh_privacy = matches!(event.name.as_str(), "clipboard.armed" | "clipboard.cleared")
                    || (event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("device_use"));
                if refresh_privacy {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "privacy" {
                            app.invoke_page_changed("privacy".into());
                        }
                    });
                }
                if event.name == "monitor.sample" {
                    if let Ok(sample) = serde_json::from_value::<MonitorSample>(event.payload.clone()) {
                        monitor_cache(&state, |m| {
                            m.samples.push(sample);
                            let extra = m.samples.len().saturating_sub(LIVE_SAMPLES);
                            m.samples.drain(..extra);
                        });
                        let state = Arc::clone(&state);
                        let _ = weak.upgrade_in_event_loop(move |app| {
                            if app.get_page() == "monitor" && app.get_mon_tab() == "live" {
                                monitor_render(&app, &state);
                            }
                        });
                    }
                    continue;
                }
                if event.name == "monitor.event" {
                    if let Ok(entry) = serde_json::from_value::<LogEntry>(event.payload.clone()) {
                        monitor_cache(&state, |m| {
                            m.live_events.insert(0, entry);
                            m.live_events.truncate(200);
                        });
                        let state = Arc::clone(&state);
                        let _ = weak.upgrade_in_event_loop(move |app| {
                            if app.get_page() == "monitor" && app.get_mon_tab() == "events" {
                                monitor_render(&app, &state);
                            }
                        });
                    }
                    continue;
                }
                if event.name == "backup.progress" {
                    let progress = serde_json::from_value::<Option<BackupProgress>>(event.payload.clone())
                        .ok()
                        .flatten();
                    let lang = state.lang();
                    let _ = weak.upgrade_in_event_loop(move |app| {
                        if app.get_page() == "settings" && app.get_bak_running() {
                            app.set_bak_state(backup_progress_text(progress.as_ref(), lang).into());
                        }
                    });
                    continue;
                }
                if event.name == "settings.changed" || event.name == "schedule.ran" {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "settings" {
                            app.invoke_page_changed("settings".into());
                        }
                    });
                    continue;
                }
                if event.name == "network.progress" {
                    let n = |key: &str| {
                        u32::try_from(event.payload.get(key).and_then(serde_json::Value::as_u64).unwrap_or(0)).unwrap_or(u32::MAX)
                    };
                    let (done, total) = (n("done"), n("total"));
                    let phase = event
                        .payload
                        .get("phase")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("sweep")
                        .to_owned();
                    let lang = state.lang();
                    let _ = weak.upgrade_in_event_loop(move |app| {
                        app.set_net_scanning(true);
                        app.set_net_summary(network_progress_text(done, total, &phase, lang).into());
                    });
                    continue;
                }
                if event.name == "network.scanned"
                    || (event.name == "alert" && event.payload.get("kind").and_then(serde_json::Value::as_str) == Some("network"))
                {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        if app.get_page() == "network" {
                            app.invoke_page_changed("network".into());
                        }
                    });
                    continue;
                }
                if event.name == "scan.finished" || event.name == "threat.blocked" {
                    let _ = weak.upgrade_in_event_loop(|app| {
                        let page = app.get_page();
                        if page == "scan" || page == "quarantine" {
                            app.invoke_page_changed(page);
                        }
                    });
                    continue;
                }
                if event.name != "home.changed" {
                    continue;
                }
                let Ok(model) = serde_json::from_value::<HomeModel>(event.payload) else {
                    continue;
                };
                let state = Arc::clone(&state);
                let _ = weak.upgrade_in_event_loop(move |app| {
                    show(&app, state.lang(), &model, &state.palette);
                    if let Ok(mut home) = state.home.lock() {
                        *home = Some(model);
                    }
                });
            }
        }
        let _ = weak.upgrade_in_event_loop(|app| set_offline(&app));
    });
}

fn start(app: &App, state: &Arc<State>) {
    match connect().and_then(|mut client| client.call::<HomeModel>("home.get", None).map(|home| (client, home))) {
        Ok((mut client, model)) => {
            // The saved language and appearance (an older service without settings.get keeps the defaults).
            if let Ok(settings) = client.call::<SettingsView>("settings.get", None) {
                apply_language(app, state, &settings.language);
                app.set_theme_pref(settings.theme.into());
            }
            show(app, state.lang(), &model, &state.palette);
            if let Ok(mut c) = state.client.lock() {
                *c = Some(client);
            }
            if let Ok(mut h) = state.home.lock() {
                *h = Some(model);
            }
            listen(app, state);
        }
        Err(error) => {
            eprintln!("{error}");
            set_offline(app);
        }
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let arg_lang = std::env::args().skip_while(|a| a != "--lang").nth(1);
    let lang = Lang::detect(arg_lang.as_deref());
    let app = App::new()?;
    set_language(&app, lang);
    let state = Arc::new(State {
        lang: Mutex::new(lang),
        system: lang,
        client: Arc::default(),
        home: Arc::default(),
        palette: Arc::default(),
        monitor: Mutex::default(),
        tools: Mutex::default(),
        export_folder: Mutex::default(),
    });

    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_retry(move || {
            if let Some(app) = weak.upgrade() {
                start(&app, &state);
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_set_toggle(move |key, on| {
            if let Some(app) = weak.upgrade() {
                call(&app, &state, "settings.set", Some(json!({ key.as_str(): on })));
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_run_action(move |id| {
            let Some(app) = weak.upgrade() else { return };
            let command = state.home.lock().ok().and_then(|h| {
                h.as_ref()
                    .and_then(|h| h.actions.iter().find(|a| a.id == id.as_str()).map(|a| a.command.clone()))
            });
            let Some(command) = command else { return };
            match command.method.as_str() {
                "settings.set" => call(&app, &state, "settings.set", command.params),
                "scan.quick" => run_scan(&app, &state, "scan.quick", None),
                "signatures.update" => call(&app, &state, "signatures.update", None),
                "view.open"
                    if command
                        .params
                        .as_ref()
                        .and_then(|p| p.get("view"))
                        .and_then(serde_json::Value::as_str)
                        == Some("network") =>
                {
                    app.set_page("network".into());
                }
                "view.open"
                    if command
                        .params
                        .as_ref()
                        .and_then(|p| p.get("view"))
                        .and_then(serde_json::Value::as_str)
                        == Some("quarantine") =>
                {
                    app.set_page("quarantine".into());
                }
                "view.open"
                    if command
                        .params
                        .as_ref()
                        .and_then(|p| p.get("view"))
                        .and_then(serde_json::Value::as_str)
                        // "Review threats" lands on the scan results, where detections are listed first.
                        .is_some_and(|v| v == "scan" || v == "timeline") =>
                {
                    app.set_page("scan".into());
                }
                "view.open"
                    if command
                        .params
                        .as_ref()
                        .and_then(|p| p.get("view"))
                        .and_then(serde_json::Value::as_str)
                        == Some("listeners") =>
                {
                    app.set_page("ports".into());
                }
                "view.open"
                    if command
                        .params
                        .as_ref()
                        .and_then(|p| p.get("view"))
                        .and_then(serde_json::Value::as_str)
                        == Some("credentials") =>
                {
                    app.set_page("credentials".into());
                }
                "view.open"
                    if command
                        .params
                        .as_ref()
                        .and_then(|p| p.get("view"))
                        .and_then(serde_json::Value::as_str)
                        == Some("behaviour") =>
                {
                    app.set_page("behaviour".into());
                }
                "view.open"
                    if command
                        .params
                        .as_ref()
                        .and_then(|p| p.get("view"))
                        .and_then(serde_json::Value::as_str)
                        == Some("brokers") =>
                {
                    app.set_page("brokers".into());
                }
                // Views not yet rebuilt natively live in the classic app.
                _ => app.set_notice(t(state.lang(), "classic").into()),
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_palette_filter(move |query| {
            if let (Some(app), Ok(entries)) = (weak.upgrade(), state.palette.lock()) {
                let base = if entries.is_empty() {
                    palette_entries(None, state.lang())
                } else {
                    entries.clone()
                };
                set_palette(&app, &filter_palette(&base, query.as_str()));
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_palette_run(move |id| {
            let Some(app) = weak.upgrade() else { return };
            match id.as_str() {
                "scan.quick" => run_scan(&app, &state, "scan.quick", None),
                "signatures.update" => call(&app, &state, "signatures.update", None),
                "page.home" => app.set_page("home".into()),
                "page.scan" => app.set_page("scan".into()),
                "page.quarantine" => app.set_page("quarantine".into()),
                "page.protection" => app.set_page("protection".into()),
                "page.network" => app.set_page("network".into()),
                "page.vpn" => app.set_page("vpn".into()),
                "page.posture" => app.set_page("posture".into()),
                "page.privacy" => app.set_page("privacy".into()),
                "page.mail" => app.set_page("mail".into()),
                "page.browsing" => app.set_page("browsing".into()),
                "page.about" => app.set_page("about".into()),
                "page.settings" => app.set_page("settings".into()),
                "page.ports" => app.set_page("ports".into()),
                "page.credentials" => app.set_page("credentials".into()),
                "page.brokers" => app.set_page("brokers".into()),
                "page.monitor" => app.set_page("monitor".into()),
                "page.tools" => app.set_page("tools".into()),
                "page.reports" => app.set_page("reports".into()),
                "safepay" => call(&app, &state, "safepay.launch", None),
                "alias.new" => new_alias(&app, &state),
                other => {
                    if let Some(key) = other.strip_prefix("toggle.") {
                        let on = state
                            .home
                            .lock()
                            .ok()
                            .and_then(|h| h.as_ref().and_then(|h| h.toggles.iter().find(|t| t.key == key).map(|t| t.on)));
                        if let Some(on) = on {
                            call(&app, &state, "settings.set", Some(json!({ key: !on })));
                        }
                    }
                }
            }
        });
    }

    // Clipboard countdown: a one-second timer that runs only while a secret is armed.
    {
        let countdown = std::rc::Rc::new(slint::Timer::default());
        let (weak, clip_state) = (app.as_weak(), Arc::clone(&state));
        app.on_clip_event(move |kind, remaining_ms| {
            let Some(app) = weak.upgrade() else { return };
            countdown.stop();
            if kind.is_empty() || remaining_ms <= 0 {
                app.set_clip_text("".into());
                return;
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(u64::try_from(remaining_ms).unwrap_or(0));
            let kind = kind.to_string();
            let lang = clip_state.lang();
            app.set_clip_text(clipboard_text(&kind, u64::try_from(remaining_ms).unwrap_or(0), lang).into());
            let inner = weak.clone();
            countdown.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(1), move || {
                let Some(app) = inner.upgrade() else { return };
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    app.set_clip_text("".into());
                } else {
                    app.set_clip_text(clipboard_text(&kind, u64::try_from(left.as_millis()).unwrap_or(0), lang).into());
                }
            });
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_clip_clear(move || {
            if let Some(app) = weak.upgrade() {
                call(&app, &state, "clipboard.clear_now", None);
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_page_changed(move |page| {
            let Some(app) = weak.upgrade() else { return };
            // Hidden from screenshots and screen sharing where the system allows it.
            let protect = content_protected(page.as_str());
            app.window().with_winit_window(|w| w.set_content_protected(protect));
            if page.as_str() != "monitor" {
                monitor_leave(&state);
            }
            match page.as_str() {
                "monitor" => monitor_page(&app, &state),
                "tools" => tools_page(&app, &state),
                "reports" => reports_action(&app, &state, "history", ""),
                "ports" => ports(&app, &state, "listeners.check", None),
                "credentials" => credentials(&app, &state, "credentials.get".into(), None),
                "behaviour" => {
                    behaviour(&app, &state, "behaviour.get".into(), None);
                    sandbox(&app, &state, None);
                }
                "brokers" => brokers(&app, &state, "brokers.get", None),
                "scan" => scan_page(&app, &state),
                "quarantine" => quarantine_page(&app, &state),
                "network" => network_page(&app, &state),
                "vpn" => vpn(&app, &state, "vpn.get", None),
                "privacy" => privacy(&app, &state, "privacy.get", None),
                "mail" => mail(&app, &state, "mail.get", None),
                "browsing" => browsing(&app, &state, "browsing.get", None),
                "settings" => settings_page(&app, &state),
                // Shows what's known at once, then runs a fresh check.
                "posture" => {
                    posture(&app, &state, "posture.get", None);
                    posture(&app, &state, "posture.check", None);
                }
                "protection" => {
                    protection(&app, &state, "protection.get", None);
                    protection_system(&app, &state);
                }
                _ => {}
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_port_trust(move |key| {
            if let Some(app) = weak.upgrade() {
                ports(&app, &state, "listeners.trust", Some(json!({ "key": key.as_str() })));
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_port_block(move |port, block| {
            if let Some(app) = weak.upgrade() {
                ports(&app, &state, "listeners.block", Some(json!({ "port": port, "block": block })));
            }
        });
    }

    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_cred_action(move |id, action| {
            let Some(app) = weak.upgrade() else { return };
            if matches!(action.as_str(), "suspend" | "resume" | "terminate" | "allow" | "dismiss") {
                credentials(&app, &state, format!("credentials.{action}"), Some(json!({ "id": id.as_str() })));
            }
        });
    }

    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_beh_helper({
            let (weak, state) = (weak.clone(), Arc::clone(&state));
            move || {
                if let Some(app) = weak.upgrade() {
                    behaviour(&app, &state, "behaviour.helper".into(), Some(json!({ "install": true })));
                }
            }
        });
        app.on_beh_action(move |id, action| {
            let Some(app) = weak.upgrade() else { return };
            if matches!(action.as_str(), "stop" | "dismiss") {
                behaviour(&app, &state, format!("behaviour.{action}"), Some(json!({ "id": id.as_str() })));
            }
        });
    }

    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_safepay(move || {
            if let Some(app) = weak.upgrade() {
                call(&app, &state, "safepay.launch", None);
            }
        });
    }

    app.on_broker_open(|url| open_in_browser(url.as_str()));
    app.on_sandbox_open(|url| open_in_browser(url.as_str()));
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_sandbox_send(move |path| {
            if let Some(app) = weak.upgrade() {
                sandbox(&app, &state, Some(path.trim().to_owned()));
                app.set_sandbox_path("".into());
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_sandbox_refresh(move || {
            if let Some(app) = weak.upgrade() {
                sandbox(&app, &state, None);
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_broker_mark(move |id, broker_state| {
            if let Some(app) = weak.upgrade() {
                brokers(
                    &app,
                    &state,
                    "brokers.mark",
                    Some(json!({ "id": id.as_str(), "state": broker_state.as_str() })),
                );
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_broker_letter(move |id| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "id": id.as_str(), "name": app.get_letter_name().as_str(), "email": app.get_letter_email().as_str(), "copy": true });
            let (weak, state) = (app.as_weak(), Arc::clone(&state));
            thread::spawn(move || {
                let result = (|| {
                    let mut guard = state.client.lock().map_err(|_| "lock".to_owned())?;
                    let client = guard.as_mut().ok_or_else(|| "not connected".to_owned())?;
                    client.call_raw("brokers.template", Some(params)).map_err(|e| e.to_string())
                })();
                let lang = state.lang();
                let _ = weak.upgrade_in_event_loop(move |app| match result {
                    Ok(_) => app.set_notice(t(lang, "brokers.letter_copied").into()),
                    Err(message) => app.set_notice(message.into()),
                });
            });
        });
    }

    // --- Scan and Quarantine ---------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_quick(move || {
            if let Some(app) = weak.upgrade() {
                run_scan(&app, &state, "scan.quick", None);
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_custom(move |path| {
            if let Some(app) = weak.upgrade() {
                run_scan(&app, &state, "scan.custom", Some(json!({ "paths": [path.trim()] })));
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_exclude(move |path| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "path": path.trim() });
            on_client(
                &app,
                &state,
                move |c| c.call::<ScanStatus>("scan.exclude", Some(params)),
                |app, lang, status| {
                    app.set_scan_path("".into());
                    set_scan(app, &scan_view(&status, now_secs(), lang));
                },
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_include(move |path| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "path": path.as_str() });
            on_client(
                &app,
                &state,
                move |c| c.call::<ScanStatus>("scan.include", Some(params)),
                |app, lang, status| {
                    set_scan(app, &scan_view(&status, now_secs(), lang));
                },
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_inspect(move |path| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "path": path.as_str() });
            on_client(
                &app,
                &state,
                move |c| c.call::<ScanDetails>("scan.details", Some(params)),
                |app, lang, details| {
                    app.set_inspector_text(inspector_text(&details, now_secs(), lang).into());
                },
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_deep(move || {
            let Some(app) = weak.upgrade() else { return };
            on_client(
                &app,
                &state,
                |c| c.call::<DeepCheck>("scan.deep", None),
                |app, lang, deep| {
                    set_deep(app, &deep_view(&deep, lang));
                },
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_quarantine(move |path| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "path": path.as_str() });
            let after = Arc::clone(&state);
            on_client(
                &app,
                &state,
                move |c| {
                    c.call::<QuarantineItem>("quarantine.add", Some(params))?;
                    c.call::<ScanStatus>("scan.get", None)
                },
                move |app, lang, status| {
                    set_scan(app, &scan_view(&status, now_secs(), lang));
                    app.set_notice(t(after.lang(), "quar.added").into());
                },
            );
        });
    }
    {
        // The full server analysis is the sandbox upload; its report opens in the browser.
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_scan_server(move |path| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "path": path.as_str() });
            on_client(
                &app,
                &state,
                move |c| c.call::<SandboxRun>("sandbox.submit", Some(params)),
                |_app, _lang, run| {
                    open_in_browser(&run.report_url);
                },
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_quar_restore(move |id| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "id": id.as_str() });
            on_client(
                &app,
                &state,
                move |c| {
                    let restored = c.call_raw("quarantine.restore", Some(params))?;
                    let list = c.call::<QuarantineList>("quarantine.list", None)?;
                    Ok((restored, list))
                },
                |app, lang, (restored, list)| {
                    set_quarantine(app, &quarantine_view(&list.items, now_secs(), lang));
                    let path = restored.get("path").and_then(serde_json::Value::as_str).unwrap_or_default();
                    app.set_notice(t(lang, "quar.restored").replace("{path}", path).into());
                },
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_quar_delete(move |id| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "id": id.as_str() });
            on_client(
                &app,
                &state,
                move |c| {
                    c.call_raw("quarantine.delete", Some(params))?;
                    c.call::<QuarantineList>("quarantine.list", None)
                },
                |app, lang, list| {
                    set_quarantine(app, &quarantine_view(&list.items, now_secs(), lang));
                    app.set_notice(t(lang, "quar.deleted").into());
                },
            );
        });
    }

    // --- Protection -------------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_toggle(move |key, on| {
            let Some(app) = weak.upgrade() else { return };
            let method = match key.as_str() {
                "realtime" => "protection.realtime",
                "onaccess" => "protection.onaccess",
                "ransomware" => "protection.ransomware",
                "decoys" => "protection.decoys",
                "terminal" => "protection.terminal",
                "drives" => "protection.removable",
                "systemwatch" => "protection.system_watch",
                "autoquarantine" => "protection.auto_quarantine",
                _ => return,
            };
            protection(&app, &state, method, Some(json!({ "on": on })));
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_folder_add(move |path| {
            if let Some(app) = weak.upgrade() {
                protection(&app, &state, "protection.folder_add", Some(json!({ "path": path.trim() })));
                app.set_prot_path("".into());
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_watch_add(move |path| {
            if let Some(app) = weak.upgrade() {
                protection(&app, &state, "protection.watch_add", Some(json!({ "path": path.trim() })));
                app.set_prot_watch_path("".into());
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_watch_remove(move |path| {
            if let Some(app) = weak.upgrade() {
                protection(&app, &state, "protection.watch_remove", Some(json!({ "path": path.as_str() })));
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_folder_remove(move |path| {
            if let Some(app) = weak.upgrade() {
                protection(&app, &state, "protection.folder_remove", Some(json!({ "path": path.as_str() })));
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_halted_action(move |pid, action| {
            let Some(app) = weak.upgrade() else { return };
            let (Ok(pid), true) = (pid.parse::<u32>(), matches!(action.as_str(), "resume" | "kill")) else {
                return;
            };
            protection(
                &app,
                &state,
                "protection.halted",
                Some(json!({ "pid": pid, "action": action.as_str() })),
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_cfa(move |action, path| {
            let Some(app) = weak.upgrade() else { return };
            let params = if path.is_empty() {
                json!({ "action": action.as_str() })
            } else {
                json!({ "action": action.as_str(), "path": path.trim() })
            };
            protection(&app, &state, "protection.cfa", Some(params));
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_prot_system(move || {
            if let Some(app) = weak.upgrade() {
                protection_system(&app, &state);
            }
        });
    }

    // --- Home network ---------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_net_scan(move || {
            if let Some(app) = weak.upgrade() {
                app.set_net_cred_text("".into());
                network_long(
                    &app,
                    &state,
                    |c| c.call::<NetworkStatus>("network.scan", None),
                    |_app, _lang, _status| {},
                );
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_net_trust(move |key, trusted| {
            let Some(app) = weak.upgrade() else { return };
            let params = json!({ "key": key.as_str(), "trusted": trusted });
            on_client(
                &app,
                &state,
                move |c| c.call::<NetworkStatus>("network.trust", Some(params)),
                |app, lang, status| {
                    set_network(app, &network_view(&status, now_secs(), lang));
                },
            );
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_net_check(move |ip| {
            let Some(app) = weak.upgrade() else { return };
            // The checkbox is the consent; the service refuses without it.
            let params = json!({ "ip": ip.as_str(), "consent": app.get_net_consent() });
            network_long(
                &app,
                &state,
                move |c| c.call::<CredentialChecks>("network.credentials", Some(params)),
                |app, lang, checks| {
                    app.set_net_cred_text(credential_text(&checks, lang).into());
                },
            );
        });
    }

    // --- VPN ---------------------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_vpn_setup(move || {
            if let Some(app) = weak.upgrade() {
                vpn(&app, &state, "vpn.setup", None);
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_vpn_connect(move |connect| {
            if let Some(app) = weak.upgrade() {
                vpn(&app, &state, if connect { "vpn.connect" } else { "vpn.disconnect" }, None);
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_vpn_toggle(move |key, on| {
            let Some(app) = weak.upgrade() else { return };
            match key.as_str() {
                "killswitch" => vpn(&app, &state, "vpn.killswitch", Some(json!({ "on": on }))),
                "allowlan" => vpn(&app, &state, "vpn.guard", Some(json!({ "allowLan": on }))),
                "autoconnect" => vpn(&app, &state, "vpn.guard", Some(json!({ "autoConnect": on }))),
                _ => {}
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_vpn_split(move |mode| {
            if let Some(app) = weak.upgrade() {
                if matches!(mode.as_str(), "full" | "exclude" | "only") {
                    vpn(&app, &state, "vpn.guard", Some(json!({ "splitMode": mode.as_str() })));
                }
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_vpn_range(move |range, add| {
            let Some(app) = weak.upgrade() else { return };
            let ranges = edited(app.get_vpn_ranges(), range.trim(), add);
            app.set_vpn_range_input("".into());
            vpn(&app, &state, "vpn.guard", Some(json!({ "splitCidrs": ranges })));
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_vpn_trust(move |name, add| {
            let Some(app) = weak.upgrade() else { return };
            let names = edited(app.get_vpn_trusted_names(), name.trim(), add);
            app.set_vpn_trusted_input("".into());
            vpn(&app, &state, "vpn.guard", Some(json!({ "trusted": names })));
        });
    }

    // --- Security posture ---------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_pos_check(move || {
            if let Some(app) = weak.upgrade() {
                posture(&app, &state, "posture.check", None);
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_pos_action(move |action, value| {
            let Some(app) = weak.upgrade() else { return };
            let value = value.trim().to_owned();
            let (method, params) = match action.as_str() {
                "startup_ack" => ("posture.startup_ack", None),
                "startup_off" => ("posture.startup_off", Some(json!({ "id": value }))),
                "startup_on" => ("posture.startup_on", Some(json!({ "id": value }))),
                "integrity_accept" => ("posture.integrity_accept", Some(json!({ "path": value }))),
                "integrity_remove" => ("posture.integrity_remove", Some(json!({ "path": value }))),
                "integrity_add" => {
                    app.set_pos_path_input("".into());
                    ("posture.integrity_add", Some(json!({ "path": value })))
                }
                "integrity_reset" => ("posture.integrity_reset", None),
                _ => return,
            };
            posture(&app, &state, method, params);
        });
    }

    // --- Privacy ------------------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_priv_action(move |action, value| {
            let Some(app) = weak.upgrade() else { return };
            match action.as_str() {
                "lock:camera" | "lock:microphone" => {
                    let device = action.trim_start_matches("lock:").to_owned();
                    privacy(
                        &app,
                        &state,
                        "privacy.lock",
                        Some(json!({ "device": device, "block": value.as_str() == "true" })),
                    );
                }
                "watch" => privacy(&app, &state, "privacy.watch", Some(json!({ "on": value.as_str() == "true" }))),
                "clear" => {
                    call(&app, &state, "clipboard.clear_now", None);
                    privacy(&app, &state, "privacy.get", None);
                }
                "safepay" => call(&app, &state, "safepay.launch", None),
                "alias" => new_alias(&app, &state),
                "brokers" => app.set_page("brokers".into()),
                "open" => open_in_browser(value.as_str()),
                _ => {}
            }
        });
    }

    // --- Settings ---------------------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_settings_action(move |action, arg| {
            if let Some(app) = weak.upgrade() {
                settings_action(&app, &state, action.as_str(), arg.as_str());
            }
        });
    }

    // --- Monitor ------------------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_monitor_action(move |action, arg| {
            if let Some(app) = weak.upgrade() {
                monitor_action(&app, &state, action.as_str(), arg.as_str());
            }
        });
    }
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_tools_action(move |action, arg| {
            if let Some(app) = weak.upgrade() {
                tools_action(&app, &state, action.as_str(), arg.as_str());
            }
        });
    }
    {
        let weak = app.as_weak();
        let state = Arc::clone(&state);
        app.on_reports_action(move |action, arg| {
            if let Some(app) = weak.upgrade() {
                reports_action(&app, &state, action.as_str(), arg.as_str());
            }
        });
    }
    // The service stops live readings a minute after the last renewal.
    let lease = slint::Timer::default();
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        lease.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(30), move || {
            if weak.upgrade().is_some_and(|app| app.get_page() == "monitor") {
                monitor_renew(&state);
            }
        });
    }

    // --- Email --------------------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_mail_action(move |action| {
            let Some(app) = weak.upgrade() else { return };
            match action.as_str() {
                "connect" => {
                    let port: u16 = app.get_mail_port_input().trim().parse().unwrap_or(993);
                    let params = json!({
                        "host": app.get_mail_host_input().trim(),
                        "port": port,
                        "user": app.get_mail_user_input().trim(),
                        "password": app.get_mail_password_input().as_str(),
                    });
                    // The password leaves the window as soon as it's sent.
                    app.set_mail_password_input("".into());
                    mail(&app, &state, "mail.connect", Some(params));
                }
                "check" => mail(&app, &state, "mail.check", None),
                "disconnect" => mail(&app, &state, "mail.disconnect", None),
                "watch-on" => mail(&app, &state, "mail.watch", Some(json!({ "on": true }))),
                "watch-off" => mail(&app, &state, "mail.watch", Some(json!({ "on": false }))),
                _ => {}
            }
        });
    }

    // --- Browsing check -----------------------------------------------------------------
    {
        let (weak, state) = (app.as_weak(), Arc::clone(&state));
        app.on_brw_action(move |action| {
            let Some(app) = weak.upgrade() else { return };
            match action.as_str() {
                "history" => {
                    let days: u32 = app.get_brw_days_input().trim().parse().unwrap_or(30);
                    browsing(&app, &state, "browsing.history", Some(json!({ "days": days })));
                }
                "extensions" => browsing(&app, &state, "browsing.extensions", None),
                "clear" => browsing(&app, &state, "browsing.clear", None),
                _ => {}
            }
        });
    }

    start(&app, &state);
    // `--page monitor` opens on that page (used for measuring and for shortcuts).
    if let Some(page) = std::env::args().skip_while(|a| a != "--page").nth(1) {
        if app.get_connected() {
            app.set_page(page.into());
        }
    }
    app.run()
}
