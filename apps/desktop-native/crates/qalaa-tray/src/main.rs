//! qalaa-tray: Qalaa's tray icon, desktop notifications and `qalaa://` link
//! handler. Native only: no browser engine.
//!
//!   qalaa-tray                      the tray icon (started at login)
//!   qalaa-tray --open-url <link>    a qalaa://safepay link from the browser
//!   qalaa-tray --notify-test        show one test notification and print what the system said
//!
//! What to notify about and what SafePay opens is decided by the background
//! service; this program shows and forwards. Everything it sends goes over
//! qalaa-ipc with the service's token, like the main window.

use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use qalaa_ipc::{Client, HomeModel, IpcError, Message, Notice, Stream};
use qalaa_tray::link::safepay_target;
use qalaa_tray::restart::RestartPolicy;
use qalaa_tray::status::{tray_view, Connection};
use qalaa_tray::words::{notice_text, ui};
use qalaa_tray::{icon_rgba, lock, Lang};
use serde_json::json;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

const CLIENT: &str = "qalaa-tray";

fn connect() -> Result<Client<Stream>, IpcError> {
    Client::connect(&qalaa_ipc::endpoint(), &qalaa_ipc::token_file(), CLIENT)
}

/// A program installed next to this one (never searched on PATH).
fn sibling(name: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_owned() };
    let path = std::env::current_exe().ok()?.parent()?.join(exe);
    path.is_file().then_some(path)
}

/// Starts the installed background service, detached. The service's own lock makes a
/// start that races the system's restart exit at once.
fn start_service() -> bool {
    let Some(daemon) = sibling("qalaa-daemon") else { return false };
    let mut command = std::process::Command::new(daemon);
    command
        .arg("--background")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | DETACHED_PROCESS
        command.creation_flags(0x0800_0000 | 0x0000_0008);
    }
    command.spawn().is_ok()
}

// ---- notifications ------------------------------------------------------------------------

/// What the system said: delivered, denied, unsupported or failed, and its words.
fn deliver(title: &str, body: &str, severity: &str) -> (&'static str, Option<String>) {
    let mut n = notify_rust::Notification::new();
    n.appname("Qalaa").summary(title).body(body);
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        n.icon("qalaa").hint(notify_rust::Hint::DesktopEntry("qalaa".into()));
        n.urgency(match severity {
            "critical" => notify_rust::Urgency::Critical,
            "info" => notify_rust::Urgency::Low,
            _ => notify_rust::Urgency::Normal,
        });
    }
    #[cfg(windows)]
    {
        // The installer registers this AppUserModelID on the Start menu shortcut.
        n.app_id("app.qalaa.desktop");
        if severity == "critical" {
            n.urgency(notify_rust::Urgency::Critical);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = severity;
        let _ = notify_rust::set_application("app.qalaa.desktop");
    }
    match n.show() {
        Ok(_) => ("delivered", None),
        Err(error) => {
            let text = error.to_string();
            let lower = text.to_lowercase();
            let outcome = if lower.contains("serviceunknown")
                || lower.contains("not provided by any .service")
                || lower.contains("name has no owner")
            {
                // No notification server on this desktop session.
                "unsupported"
            } else if lower.contains("denied") || lower.contains("not authorized") || lower.contains("notallowed") {
                "denied"
            } else {
                "failed"
            };
            (outcome, Some(text.chars().take(200).collect()))
        }
    }
}

fn deliver_notice(notice: &Notice, lang: Lang, calls: &mut Option<Client<Stream>>) {
    let (title, body) = notice_text(notice, lang);
    let (outcome, detail) = deliver(&title, &body, &notice.severity);
    if calls.is_none() {
        *calls = connect().ok();
    }
    if let Some(c) = calls.as_mut() {
        let report = c.call_raw(
            "notifications.report",
            Some(json!({ "id": notice.id, "outcome": outcome, "detail": detail })),
        );
        if matches!(report, Err(IpcError::Io(_))) {
            *calls = None;
        }
    }
}

// ---- the service connection ----------------------------------------------------------------

enum UiEvent {
    Status(Connection),
    Lang(Lang),
    Menu(tray_icon::menu::MenuId),
}

fn language(c: &mut Client<Stream>) -> Lang {
    let setting = c.call_raw("settings.get", None).ok();
    Lang::from_setting(setting.as_ref().and_then(|s| s.get("language")).and_then(serde_json::Value::as_str))
}

/// Follows the service for as long as the tray runs: status, notices, restarts.
fn follow_service(send: impl Fn(UiEvent)) {
    let started = Instant::now();
    let mut policy = RestartPolicy::default();
    loop {
        if let Ok(mut events) = connect() {
            policy.connected();
            let mut calls = connect().ok();
            let mut lang = calls.as_mut().map_or(Lang::from_setting(None), language);
            send(UiEvent::Lang(lang));
            if let Some(home) = calls.as_mut().and_then(|c| c.call::<HomeModel>("home.get", None).ok()) {
                send(UiEvent::Status(Connection::Connected(Box::new(home))));
            }
            // What was raised while no tray was running.
            let waiting = calls
                .as_mut()
                .and_then(|c| c.call::<Vec<Notice>>("notifications.take", None).ok())
                .unwrap_or_default();
            for notice in &waiting {
                deliver_notice(notice, lang, &mut calls);
            }
            while let Ok(message) = events.read_message() {
                let Message::Event(event) = message else { continue };
                match event.name.as_str() {
                    "notify" => {
                        if let Ok(notice) = serde_json::from_value::<Notice>(event.payload) {
                            deliver_notice(&notice, lang, &mut calls);
                        }
                    }
                    "home.changed" => {
                        if let Ok(home) = serde_json::from_value::<HomeModel>(event.payload) {
                            send(UiEvent::Status(Connection::Connected(Box::new(home))));
                        }
                    }
                    "settings.changed" => {
                        if let Some(c) = calls.as_mut() {
                            lang = language(c);
                            send(UiEvent::Lang(lang));
                        }
                    }
                    _ => {}
                }
            }
        }
        send(UiEvent::Status(Connection::Offline));
        if let Some(delay) = policy.after_loss(started.elapsed()) {
            thread::sleep(delay);
            start_service();
        }
        // A connection attempt is one socket open: every 5 s while the service is away.
        thread::sleep(Duration::from_secs(5));
    }
}

// ---- the tray icon ---------------------------------------------------------------------------

struct Tray {
    icon: TrayIcon,
    status: MenuItem,
    open: MenuItem,
    scan: MenuItem,
    protection: MenuItem,
    quit: MenuItem,
    lang: Lang,
    connection: Connection,
}

fn icon_for(state: &str) -> Option<Icon> {
    Icon::from_rgba(icon_rgba(state, 32), 32, 32).ok()
}

impl Tray {
    fn new() -> Result<Self, String> {
        let lang = Lang::from_setting(None);
        let status = MenuItem::new(ui(lang, "connecting"), false, None);
        let open = MenuItem::new(ui(lang, "open"), true, None);
        let scan = MenuItem::new(ui(lang, "scan"), false, None);
        let protection = MenuItem::new(ui(lang, "protection"), true, None);
        let quit = MenuItem::new(ui(lang, "quit"), true, None);
        let menu = Menu::new();
        menu.append_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &open,
            &scan,
            &protection,
            &PredefinedMenuItem::separator(),
            &quit,
        ])
        .map_err(|e| e.to_string())?;
        let icon = TrayIconBuilder::new()
            .with_id("qalaa")
            .with_title("Qalaa")
            .with_tooltip(ui(lang, "connecting"))
            .with_icon(icon_for("offline").ok_or("icon")?)
            .with_menu(Box::new(menu))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Tray {
            icon,
            status,
            open,
            scan,
            protection,
            quit,
            lang,
            connection: Connection::Connecting,
        })
    }

    fn redraw(&self) {
        let view = tray_view(&self.connection, self.lang);
        let _ = self.icon.set_tooltip(Some(&view.tooltip));
        let _ = self.icon.set_icon(icon_for(view.icon));
        self.status.set_text(&view.tooltip);
        self.scan.set_enabled(view.actions_enabled);
        self.open.set_text(ui(self.lang, "open"));
        self.scan.set_text(ui(self.lang, "scan"));
        self.protection.set_text(ui(self.lang, "protection"));
        self.quit.set_text(ui(self.lang, "quit"));
    }

    /// Returns false when the tray should close.
    fn handle(&mut self, event: UiEvent) -> bool {
        match event {
            UiEvent::Status(connection) => self.connection = connection,
            UiEvent::Lang(lang) => self.lang = lang,
            UiEvent::Menu(id) => {
                if id == *self.quit.id() {
                    return false;
                }
                if id == *self.open.id() {
                    open_window(None);
                } else if id == *self.protection.id() {
                    open_window(Some("protection"));
                } else if id == *self.scan.id() {
                    let lang = self.lang;
                    thread::spawn(move || {
                        if connect().and_then(|mut c| c.call_raw("scan.quick", None)).is_ok() {
                            let _ = deliver(ui(lang, "scan_started"), "", "info");
                        }
                    });
                }
            }
        }
        self.redraw();
        true
    }
}

fn open_window(page: Option<&str>) {
    if let Some(window) = sibling("qalaa-command") {
        let mut command = std::process::Command::new(window);
        if let Some(page) = page {
            command.args(["--page", page]);
        }
        let _ = command.spawn();
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_tray() -> Result<(), String> {
    // The ksni backend keeps its own D-Bus thread: no event loop here, just a channel.
    let (tx, rx) = mpsc::channel::<UiEvent>();
    let menu_tx = tx.clone();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        let _ = menu_tx.send(UiEvent::Menu(e.id));
    }));
    let mut tray = Tray::new()?;
    thread::spawn(move || follow_service(move |e| drop(tx.send(e))));
    for event in rx {
        if !tray.handle(event) {
            break;
        }
    }
    Ok(())
}

#[cfg(any(windows, target_os = "macos"))]
fn run_tray() -> Result<(), String> {
    use winit::application::ApplicationHandler;
    use winit::event::{StartCause, WindowEvent};
    use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
    use winit::window::WindowId;

    struct App {
        tray: Option<Tray>,
        error: Option<String>,
    }
    impl ApplicationHandler<UiEvent> for App {
        fn new_events(&mut self, event_loop: &ActiveEventLoop, cause: StartCause) {
            // macOS wants the status item created once the application has finished launching.
            if cause == StartCause::Init && self.tray.is_none() {
                match Tray::new() {
                    Ok(tray) => self.tray = Some(tray),
                    Err(e) => {
                        self.error = Some(e);
                        event_loop.exit();
                    }
                }
            }
        }
        fn resumed(&mut self, _: &ActiveEventLoop) {}
        fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}
        fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UiEvent) {
            if let Some(tray) = self.tray.as_mut() {
                if !tray.handle(event) {
                    event_loop.exit();
                }
            }
        }
    }

    let mut builder = EventLoop::<UiEvent>::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        // A menu-bar item only: no Dock icon.
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }
    let event_loop = builder.build().map_err(|e| e.to_string())?;
    event_loop.set_control_flow(ControlFlow::Wait);
    let menu_proxy = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        let _ = menu_proxy.send_event(UiEvent::Menu(e.id));
    }));
    let proxy = event_loop.create_proxy();
    thread::spawn(move || follow_service(move |e| drop(proxy.send_event(e))));
    let mut app = App { tray: None, error: None };
    event_loop.run_app(&mut app).map_err(|e| e.to_string())?;
    app.error.map_or(Ok(()), Err)
}

// ---- qalaa:// links --------------------------------------------------------------------------

/// Hands a qalaa://safepay link to the service. Works whether or not the tray or the service
/// is running: the service is started if it isn't, and the link is kept until it answers.
fn open_url(link: &str) -> i32 {
    let lang = Lang::from_setting(None);
    let target = match safepay_target(link) {
        Ok(target) => target,
        Err(error) => {
            let _ = deliver(ui(lang, "safepay_refused"), error.reason(), "warning");
            eprintln!("Refused: {}", error.reason());
            return 2;
        }
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut started = false;
    let client = loop {
        match connect() {
            Ok(c) => break Some(c),
            Err(_) if Instant::now() < deadline => {
                if !started {
                    started = start_service();
                }
                thread::sleep(Duration::from_millis(250));
            }
            Err(_) => break None,
        }
    };
    let Some(mut client) = client else {
        let reason = "The Qalaa background service isn't running.";
        let _ = deliver(ui(lang, "safepay_refused"), reason, "warning");
        eprintln!("{reason}");
        return 1;
    };
    match client.call_raw("safepay.launch", Some(json!({ "url": target }))) {
        Ok(_) => 0,
        Err(error) => {
            let reason = match &error {
                IpcError::Remote { message, .. } => message.clone(),
                other => other.to_string(),
            };
            let _ = deliver(ui(lang, "safepay_refused"), &reason, "warning");
            eprintln!("{reason}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(at) = args.iter().position(|a| a == "--open-url") {
        std::process::exit(open_url(args.get(at + 1).map_or("", String::as_str)));
    }
    if args.iter().any(|a| a == "--notify-test") {
        let (outcome, detail) = deliver(
            "Qalaa test notification",
            "If you can read this, desktop notifications work.",
            "info",
        );
        println!("{outcome}{}", detail.map(|d| format!(": {d}")).unwrap_or_default());
        std::process::exit(i32::from(outcome != "delivered"));
    }
    let lock_path = qalaa_ipc::data_dir().join("tray.lock");
    let _ = std::fs::create_dir_all(qalaa_ipc::data_dir());
    let _lock = match lock::acquire(&lock_path, std::process::id(), lock::process_alive) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            println!("The Qalaa tray icon is already running.");
            return;
        }
        Err(error) => {
            eprintln!("Couldn't check for another tray icon: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = run_tray() {
        eprintln!("The tray icon couldn't start: {error}");
        std::process::exit(1);
    }
}
