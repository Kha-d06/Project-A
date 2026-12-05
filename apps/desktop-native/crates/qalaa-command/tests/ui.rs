//! Headless interface tests with Slint's testing backend: elements are found by
//! their accessible labels, as a screen reader would.

use std::cell::RefCell;
use std::rc::Rc;

use i_slint_backend_testing::ElementHandle;
use qalaa_command::strings::Lang;
use qalaa_command::view::{home_view, palette_entries, parse_iso};
use qalaa_command::{apply_home, set_language, set_offline, set_palette, App};
use qalaa_ipc::HomeModel;
use slint::platform::{Key, WindowEvent};
use slint::{ComponentHandle, Model};

fn fixture() -> HomeModel {
    serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/home.json")).expect("fixture")
}

fn labelled(app: &App, label: &str) -> Vec<ElementHandle> {
    ElementHandle::find_by_accessible_label(app, label).collect()
}

// One test function: the testing backend is set up once per process.
#[test]
fn command_centre_interface() {
    i_slint_backend_testing::init_no_event_loop();
    let now = parse_iso("2026-11-24T12:00:00Z").expect("now");

    // --- Offline: says what's wrong and offers a retry.
    let app = App::new().expect("window");
    // Tall enough that nothing is scrolled out of view (the search skips clipped items).
    app.window().set_size(slint::LogicalSize::new(1100.0, 2400.0));
    set_language(&app, Lang::En);
    set_offline(&app);
    let retried = Rc::new(RefCell::new(0));
    {
        let retried = Rc::clone(&retried);
        app.on_retry(move || *retried.borrow_mut() += 1);
    }
    let retry = labelled(&app, "Try again");
    assert_eq!(retry.len(), 1, "one retry button");
    retry[0].invoke_accessible_default_action();
    assert_eq!(*retried.borrow(), 1);

    // --- Home from the shared fixture.
    let view = home_view(&fixture(), now, Lang::En);
    apply_home(&app, &view);
    set_palette(&app, &palette_entries(Some(&view), Lang::En));
    assert!(labelled(&app, "Try again").is_empty(), "offline card hidden once connected");

    let ring = labelled(&app, "Protection score");
    assert_eq!(ring.len(), 1);
    assert_eq!(ring[0].accessible_value().as_deref(), Some("36%"));
    assert_eq!(
        labelled(&app, "Malware fingerprints: Needs a look, 3 days ago").len(),
        1,
        "check row with freshness"
    );
    assert_eq!(labelled(&app, "Real-time file checks: Off, never").len(), 1);

    // Action queue: the button carries the action's name and calls back with its id.
    let ran = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let ran = Rc::clone(&ran);
        app.on_run_action(move |id| ran.borrow_mut().push(id.to_string()));
    }
    let review: Vec<_> = labelled(&app, "Review recent threats")
        .into_iter()
        .filter(|e| e.accessible_role() == Some(i_slint_core::items::AccessibleRole::Button))
        .collect();
    assert_eq!(review.len(), 1);
    review[0].invoke_accessible_default_action();
    assert_eq!(*ran.borrow(), vec!["review_threats".to_owned()]);

    // Quick toggles: switching calls back with the key and new value; unavailable ones are disabled.
    let toggled = Rc::new(RefCell::new(Vec::<(String, bool)>::new()));
    {
        let toggled = Rc::clone(&toggled);
        app.on_set_toggle(move |key, on| toggled.borrow_mut().push((key.to_string(), on)));
    }
    let downloads = labelled(&app, "Check new downloads");
    assert_eq!(downloads.len(), 1);
    assert_eq!(downloads[0].accessible_checked(), Some(false));
    downloads[0].invoke_accessible_default_action();
    assert_eq!(*toggled.borrow(), vec![("watchEnabled".to_owned(), true)]);

    // --- Command palette: Ctrl+K opens it, typing filters it, Escape closes it.
    let filtered = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let (filtered, weak) = (Rc::clone(&filtered), app.as_weak());
        app.on_palette_filter(move |query| {
            filtered.borrow_mut().push(query.to_string());
            if let Some(app) = weak.upgrade() {
                let entries = palette_entries(None, Lang::En);
                set_palette(&app, &qalaa_command::view::filter_palette(&entries, query.as_str()));
            }
        });
    }
    let window = app.window();
    assert!(!app.get_palette_open());
    window.dispatch_event(WindowEvent::KeyPressed { text: Key::Control.into() });
    window.dispatch_event(WindowEvent::KeyPressed { text: "k".into() });
    window.dispatch_event(WindowEvent::KeyReleased { text: "k".into() });
    window.dispatch_event(WindowEvent::KeyReleased { text: Key::Control.into() });
    assert!(app.get_palette_open(), "Ctrl+K opens the palette");
    assert_eq!(filtered.borrow().first().map(String::as_str), Some(""));
    for ch in ["s", "c", "a", "n"] {
        window.dispatch_event(WindowEvent::KeyPressed { text: ch.into() });
        window.dispatch_event(WindowEvent::KeyReleased { text: ch.into() });
    }
    assert_eq!(filtered.borrow().last().map(String::as_str), Some("scan"));
    let items: Vec<String> = app.get_palette_items().iter().map(|i| i.id.to_string()).collect();
    // The quick scan, then the Scan page.
    assert_eq!(items, vec!["scan.quick".to_owned(), "page.scan".to_owned()]);
    let ran_palette = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let ran_palette = Rc::clone(&ran_palette);
        app.on_palette_run(move |id| ran_palette.borrow_mut().push(id.to_string()));
    }
    window.dispatch_event(WindowEvent::KeyPressed { text: Key::Return.into() });
    window.dispatch_event(WindowEvent::KeyReleased { text: Key::Return.into() });
    assert_eq!(*ran_palette.borrow(), vec!["scan.quick".to_owned()]);
    assert!(!app.get_palette_open(), "running a command closes the palette");

    // --- Ports: new listeners first, with Expected and Block buttons that call back.
    let status: qalaa_ipc::ListenerStatus = serde_json::from_value(serde_json::json!({
        "listeners": [
            {"key": "sshd|22|net", "port": 22, "address": "0.0.0.0", "process": "sshd", "pid": 2, "exposed": true, "risk": null, "fresh": false},
            {"key": "nc|4444|net", "port": 4444, "address": "0.0.0.0", "process": "nc", "pid": 3, "exposed": true, "risk": null, "fresh": true}
        ],
        "blockedPorts": [22], "canBlock": true, "checkedAt": null
    }))
    .expect("status");
    qalaa_command::set_ports(&app, &qalaa_command::view::ports_view(&status, Lang::En), true);
    app.set_page("ports".into());
    let decisions = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let decisions = Rc::clone(&decisions);
        app.on_port_trust(move |key| decisions.borrow_mut().push(format!("trust {key}")));
    }
    {
        let decisions = Rc::clone(&decisions);
        app.on_port_block(move |port, block| decisions.borrow_mut().push(format!("block {port} {block}")));
    }
    labelled(&app, "Expected: nc on port 4444")[0].invoke_accessible_default_action();
    labelled(&app, "Block port: nc on port 4444")[0].invoke_accessible_default_action();
    labelled(&app, "Allow again: sshd on port 22")[0].invoke_accessible_default_action();
    assert_eq!(
        *decisions.borrow(),
        vec![
            "trust nc|4444|net".to_owned(),
            "block 4444 true".to_owned(),
            "block 22 false".to_owned()
        ]
    );
    assert!(
        labelled(&app, "Expected: sshd on port 22").is_empty(),
        "only new listeners ask for a decision"
    );

    // --- SafePay from the Quick-Toggle Dock.
    app.set_page("home".into());
    let safepay = Rc::new(RefCell::new(0));
    {
        let safepay = Rc::clone(&safepay);
        app.on_safepay(move || *safepay.borrow_mut() += 1);
    }
    labelled(&app, "Open SafePay")[0].invoke_accessible_default_action();
    assert_eq!(*safepay.borrow(), 1);

    // --- Clipboard countdown banner with Clear now.
    app.set_page("home".into());
    app.set_clip_text(qalaa_command::view::clipboard_text("api_token", 12_000, Lang::En).into());
    let cleared = Rc::new(RefCell::new(0));
    {
        let cleared = Rc::clone(&cleared);
        app.on_clip_clear(move || *cleared.borrow_mut() += 1);
    }
    assert!(labelled(&app, "An API token is on the clipboard: clearing in 12 s")
        .iter()
        .any(|e| e.accessible_role() == Some(i_slint_core::items::AccessibleRole::Groupbox)));
    labelled(&app, "Clear now")[0].invoke_accessible_default_action();
    assert_eq!(*cleared.borrow(), 1);
    app.set_clip_text("".into());
    assert!(labelled(&app, "Clear now").is_empty());

    // --- Credentials: who opened what, with Pause / Stop / Allow / Dismiss.
    let status: qalaa_ipc::CredentialStatus = serde_json::from_value(serde_json::json!({
        "supported": true, "enabled": true, "mode": "polling", "trusted": [],
        "incidents": [
            {"id": "c1", "pid": 900, "program": "python3", "exe": "/usr/bin/python3", "credential": "ssh_key", "file": "~/.ssh/id_rsa", "at": "2026-11-24T09:59:00Z", "state": "open"},
            {"id": "c2", "pid": 901, "program": "node", "exe": "/usr/bin/node", "credential": "env_file", "file": "~/app/.env", "at": "2026-11-24T09:58:00Z", "state": "suspended"}
        ]
    }))
    .expect("status");
    let (rows, mode) = qalaa_command::view::credentials_view(&status, now, Lang::En);
    qalaa_command::set_credentials(&app, &rows, &mode);
    app.set_page("credentials".into());
    let answers = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let answers = Rc::clone(&answers);
        app.on_cred_action(move |id, action| answers.borrow_mut().push(format!("{action} {id}")));
    }
    labelled(&app, "Pause: python3 opened ~/.ssh/id_rsa")[0].invoke_accessible_default_action();
    labelled(&app, "Resume: node opened ~/app/.env  · Paused")[0].invoke_accessible_default_action();
    labelled(&app, "Stop: python3 opened ~/.ssh/id_rsa")[0].invoke_accessible_default_action();
    labelled(&app, "Allow program: node opened ~/app/.env  · Paused")[0].invoke_accessible_default_action();
    assert_eq!(
        *answers.borrow(),
        vec![
            "suspend c1".to_owned(),
            "resume c2".to_owned(),
            "terminate c1".to_owned(),
            "allow c2".to_owned()
        ]
    );
    assert!(
        labelled(&app, "Pause: node opened ~/app/.env  · Paused").is_empty(),
        "a paused program offers Resume"
    );
    assert_eq!(labelled(&app, &mode).len(), 1, "the page says how complete the watching is");
    qalaa_command::set_credentials(&app, &[], &mode);
    assert_eq!(labelled(&app, "No unexpected program has opened your credentials.").len(), 1);

    // --- Behaviour: a rule match with Stop / Dismiss; finished ones offer no buttons.
    let status: qalaa_ipc::BehaviourStatus = serde_json::from_value(serde_json::json!({
        "enabled": true, "rules": 8, "rulesVersion": "2026.11.25.1",
        "capability": {"source": "proc_poll", "intervalMs": 1000, "seesShortLived": false, "note": ""},
        "incidents": [
            {"id": "b1", "rule": "download_piped_to_shell", "title": "A download is run straight in a shell", "description": "", "technique": "T1059.004", "level": "medium", "pid": 30, "program": "sh", "parent": "bash", "commandLine": "sh -c curl x | sh", "at": "2026-11-24T09:59:00Z", "state": "open"},
            {"id": "b2", "rule": "firewall_disabled", "title": "The firewall is being switched off or emptied", "description": "", "technique": "T1562.004", "level": "high", "pid": 31, "program": "sh", "parent": "bash", "commandLine": "ufw disable", "at": "2026-11-24T09:58:00Z", "state": "stopped"}
        ]
    }))
    .expect("status");
    let (rows, note) = qalaa_command::view::behaviour_view(&status, now, Lang::En);
    qalaa_command::set_behaviour(&app, &rows, &note, true);
    app.set_page("behaviour".into());
    let helper = Rc::new(RefCell::new(0));
    {
        let helper = Rc::clone(&helper);
        app.on_beh_helper(move || *helper.borrow_mut() += 1);
    }
    labelled(
        &app,
        "See every program start (installs a small system helper; asks for your password)",
    )[0]
    .invoke_accessible_default_action();
    assert_eq!(*helper.borrow(), 1);
    let beh = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let beh = Rc::clone(&beh);
        app.on_beh_action(move |id, action| beh.borrow_mut().push(format!("{action} {id}")));
    }
    labelled(&app, "Stop program: A download is run straight in a shell: sh")[0].invoke_accessible_default_action();
    labelled(&app, "Dismiss: A download is run straight in a shell: sh")[0].invoke_accessible_default_action();
    assert_eq!(*beh.borrow(), vec!["stop b1".to_owned(), "dismiss b1".to_owned()]);
    assert!(
        labelled(
            &app,
            "Stop program: The firewall is being switched off or emptied: sh  · High risk  · Stopped"
        )
        .is_empty(),
        "a stopped program offers no actions"
    );
    assert_eq!(labelled(&app, &note).len(), 1, "the page says what polling can miss");
    qalaa_command::set_behaviour(&app, &[], &note, false);
    assert!(labelled(
        &app,
        "See every program start (installs a small system helper; asks for your password)"
    )
    .is_empty());
    assert_eq!(labelled(&app, "No new program has matched a behaviour rule.").len(), 1);

    // --- Sandbox runs on the Behaviour page: send a path, open a report.
    app.set_page("behaviour".into());
    let runs: Vec<qalaa_ipc::SandboxRun> = serde_json::from_value(serde_json::json!([
        {"id": "a", "file": "install.sh", "reportUrl": "https://q.example/scans/a", "status": "completed", "risk": "suspicious", "note": null, "timedOut": false, "seconds": 2.5, "dnsLookups": ["c2.bad.test"], "webRequests": [], "directConnections": [], "programs": [], "submittedAt": "2026-11-25T10:00:00Z"}
    ]))
    .expect("runs");
    qalaa_command::set_sandbox(&app, &qalaa_command::view::sandbox_view(&runs, Lang::En));
    let sent = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let sent = Rc::clone(&sent);
        app.on_sandbox_send(move |p| sent.borrow_mut().push(format!("send {p}")));
    }
    {
        let sent = Rc::clone(&sent);
        app.on_sandbox_open(move |u| sent.borrow_mut().push(format!("open {u}")));
    }
    app.set_sandbox_path("/home/a/install.sh".into());
    labelled(&app, "Send to the sandbox")[0].invoke_accessible_default_action();
    labelled(&app, "Open report: install.sh  · Done")[0].invoke_accessible_default_action();
    assert_eq!(
        *sent.borrow(),
        vec!["send /home/a/install.sh".to_owned(), "open https://q.example/scans/a".to_owned()]
    );

    // --- Data brokers: open, mark, and the request letter needs a name and email first.
    let status: qalaa_ipc::BrokerStatus = serde_json::from_value(serde_json::json!({
        "catalogVersion": "2026-11-25", "reviewed": null, "note": "", "done": 0, "recheckDue": 0,
        "brokers": [{"id": "spokeo", "name": "Spokeo", "site": "spokeo.com", "optOutUrl": "https://www.spokeo.com/optout", "verification": "email_link", "removalDays": 3, "steps": [], "state": "todo", "at": null, "recheckDue": false, "expectedBy": null}]
    }))
    .expect("status");
    let (rows, summary) = qalaa_command::view::brokers_view(&status, Lang::En);
    qalaa_command::set_brokers(&app, &rows, &summary);
    app.set_page("brokers".into());
    let broker_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&broker_calls);
        app.on_broker_open(move |url| calls.borrow_mut().push(format!("open {url}")));
    }
    {
        let calls = Rc::clone(&broker_calls);
        app.on_broker_mark(move |id, state| calls.borrow_mut().push(format!("{state} {id}")));
    }
    {
        let calls = Rc::clone(&broker_calls);
        app.on_broker_letter(move |id| calls.borrow_mut().push(format!("letter {id}")));
    }
    labelled(&app, "Open opt-out page: Spokeo")[0].invoke_accessible_default_action();
    labelled(&app, "I asked: Spokeo")[0].invoke_accessible_default_action();
    assert_eq!(labelled(&app, "Copy request letter: Spokeo")[0].accessible_enabled(), Some(false));
    app.set_letter_name("Amira K".into());
    app.set_letter_email("amira@example.com".into());
    labelled(&app, "Copy request letter: Spokeo")[0].invoke_accessible_default_action();
    assert_eq!(
        *broker_calls.borrow(),
        vec![
            "open https://www.spokeo.com/optout".to_owned(),
            "requested spokeo".to_owned(),
            "letter spokeo".to_owned()
        ]
    );
    assert_eq!(labelled(&app, "Remove yourself from data brokers  ·  0 / 1 done").len(), 1);

    // --- Scan: results from the shared fixture, inspector, quarantine, exclusions, progress.
    let scan_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/scan.json")).expect("scan fixture");
    let scan_status: qalaa_ipc::ScanStatus = serde_json::from_value(scan_json["status"].clone()).expect("scan status");
    let scan_now = qalaa_command::view::parse_iso("2026-11-25T13:00:00Z").expect("time");
    qalaa_command::set_scan(&app, &qalaa_command::view::scan_view(&scan_status, scan_now, Lang::En));
    app.set_page("scan".into());
    let scan_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&scan_calls);
        app.on_scan_quick(move || calls.borrow_mut().push("quick".to_owned()));
    }
    {
        let calls = Rc::clone(&scan_calls);
        app.on_scan_custom(move |p| calls.borrow_mut().push(format!("custom {p}")));
    }
    {
        let calls = Rc::clone(&scan_calls);
        app.on_scan_inspect(move |p| calls.borrow_mut().push(format!("inspect {p}")));
    }
    {
        let calls = Rc::clone(&scan_calls);
        app.on_scan_quarantine(move |p| calls.borrow_mut().push(format!("quarantine {p}")));
    }
    {
        let calls = Rc::clone(&scan_calls);
        app.on_scan_include(move |p| calls.borrow_mut().push(format!("include {p}")));
    }
    {
        let calls = Rc::clone(&scan_calls);
        app.on_scan_deep(move || calls.borrow_mut().push("deep".to_owned()));
    }
    assert_eq!(labelled(&app, "Last scan: 3 files, 2 found, 59 minutes ago").len(), 1);
    // Suspicious and not yet in quarantine: can be moved. Already quarantined: no button.
    assert_eq!(labelled(&app, "Move to quarantine: setup.js").len(), 1);
    assert!(labelled(&app, "Move to quarantine: invoice.pdf.exe").is_empty());
    assert!(labelled(&app, "Move to quarantine: notes.txt").is_empty());
    labelled(&app, "Quick scan")[0].invoke_accessible_default_action();
    labelled(&app, "Details: setup.js")[0].invoke_accessible_default_action();
    labelled(&app, "Move to quarantine: setup.js")[0].invoke_accessible_default_action();
    labelled(&app, "Scan it again: /home/me/Downloads/builds")[0].invoke_accessible_default_action();
    labelled(&app, "Deep check")[0].invoke_accessible_default_action();
    assert_eq!(labelled(&app, "Scan this path")[0].accessible_enabled(), Some(false));
    app.set_scan_path("/home/me/Desktop".into());
    labelled(&app, "Scan this path")[0].invoke_accessible_default_action();
    assert_eq!(
        *scan_calls.borrow(),
        vec![
            "quick".to_owned(),
            "inspect /home/me/Downloads/setup.js".to_owned(),
            "quarantine /home/me/Downloads/setup.js".to_owned(),
            "include /home/me/Downloads/builds".to_owned(),
            "deep".to_owned(),
            "custom /home/me/Desktop".to_owned(),
        ]
    );
    // While a scan runs, another can't be started from here.
    app.set_scanning(true);
    assert_eq!(labelled(&app, "Quick scan")[0].accessible_enabled(), Some(false));
    app.set_scanning(false);
    // The inspector opens with every finding and closes again.
    let details: qalaa_ipc::ScanDetails = serde_json::from_value(scan_json["details"].clone()).expect("details");
    assert!(labelled(&app, "Details").is_empty());
    app.set_inspector_text(qalaa_command::view::inspector_text(&details, scan_now, Lang::En).into());
    assert!(!labelled(&app, "Details").is_empty());
    labelled(&app, "Close")[0].invoke_accessible_default_action();
    assert_eq!(app.get_inspector_text(), "");

    // --- Quarantine: restore or delete.
    let list: qalaa_ipc::QuarantineList = serde_json::from_value(scan_json["quarantine"].clone()).expect("quarantine");
    qalaa_command::set_quarantine(&app, &qalaa_command::view::quarantine_view(&list.items, scan_now, Lang::En));
    app.set_page("quarantine".into());
    let quar_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&quar_calls);
        app.on_quar_restore(move |id| calls.borrow_mut().push(format!("restore {id}")));
    }
    {
        let calls = Rc::clone(&quar_calls);
        app.on_quar_delete(move |id| calls.borrow_mut().push(format!("delete {id}")));
    }
    labelled(&app, "Restore: invoice.pdf.exe · Threat")[0].invoke_accessible_default_action();
    labelled(&app, "Delete for good: invoice.pdf.exe · Threat")[0].invoke_accessible_default_action();
    assert_eq!(*quar_calls.borrow(), vec!["restore q-1".to_owned(), "delete q-1".to_owned()]);
    qalaa_command::set_quarantine(&app, &[]);
    assert_eq!(labelled(&app, "Nothing in quarantine.").len(), 1);

    // --- Protection: switches, a frozen program, folders, Wi-Fi and updates.
    let prot_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/protection.json")).expect("protection fixture");
    let linux: qalaa_ipc::ProtectionStatus = serde_json::from_value(prot_json["linux"].clone()).expect("linux");
    let prot_now = qalaa_command::view::parse_iso("2026-11-25T12:30:00Z").expect("time");
    qalaa_command::set_protection(&app, &qalaa_command::view::protection_view(&linux, prot_now, Lang::En));
    let checks: qalaa_ipc::SystemChecks = serde_json::from_value(prot_json["system"].clone()).expect("system");
    qalaa_command::set_protection_system(&app, &qalaa_command::view::system_view(&checks, Lang::En));
    app.set_page("protection".into());
    let prot_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&prot_calls);
        app.on_prot_toggle(move |key, on| calls.borrow_mut().push(format!("{key} {on}")));
    }
    {
        let calls = Rc::clone(&prot_calls);
        app.on_prot_halted_action(move |pid, action| calls.borrow_mut().push(format!("{action} {pid}")));
    }
    {
        let calls = Rc::clone(&prot_calls);
        app.on_prot_folder_add(move |p| calls.borrow_mut().push(format!("add {p}")));
    }
    {
        let calls = Rc::clone(&prot_calls);
        app.on_prot_folder_remove(move |p| calls.borrow_mut().push(format!("remove {p}")));
    }
    {
        let calls = Rc::clone(&prot_calls);
        app.on_prot_system(move || calls.borrow_mut().push("system".to_owned()));
    }
    {
        let calls = Rc::clone(&prot_calls);
        app.on_prot_watch_add(move |p| calls.borrow_mut().push(format!("watch {p}")));
    }
    {
        let calls = Rc::clone(&prot_calls);
        app.on_prot_watch_remove(move |p| calls.borrow_mut().push(format!("unwatch {p}")));
    }
    labelled(&app, "Scan new files")[0].invoke_accessible_default_action();
    labelled(&app, "Quarantine threats automatically")[0].invoke_accessible_default_action();
    labelled(&app, "Scan drives when they are connected")[0].invoke_accessible_default_action();
    labelled(&app, "Remove: Program 4242 was frozen")[0].invoke_accessible_default_action();
    labelled(&app, "Stop protecting: /home/me/Documents")[0].invoke_accessible_default_action();
    app.set_prot_path("/home/me/Pictures".into());
    labelled(&app, "Protect this folder")[0].invoke_accessible_default_action();
    labelled(&app, "Check now")[0].invoke_accessible_default_action();
    // Watched folders: their own list, field and buttons.
    let watched = linux.realtime.folders[0].clone();
    labelled(&app, &format!("Stop watching: {watched}"))[0].invoke_accessible_default_action();
    assert_eq!(
        labelled(&app, "Watched folders: Full path of a folder")[0]
            .accessible_label()
            .as_deref(),
        Some("Watched folders: Full path of a folder")
    );
    app.set_prot_watch_path("/home/me/Desktop".into());
    labelled(&app, "Watch this folder")[0].invoke_accessible_default_action();
    assert_eq!(
        *prot_calls.borrow(),
        vec![
            "realtime false".to_owned(),
            "autoquarantine false".to_owned(),
            "drives false".to_owned(),
            "kill 4242".to_owned(),
            "remove /home/me/Documents".to_owned(),
            "add /home/me/Pictures".to_owned(),
            "system".to_owned(),
            format!("unwatch {watched}"),
            "watch /home/me/Desktop".to_owned(),
        ]
    );
    assert!(!labelled(
        &app,
        "Wi-Fi \"Cafe\" is open: others nearby can see unencrypted traffic. Use the VPN here."
    )
    .is_empty());
    // Windows-only Controlled Folder Access buttons don't appear on Linux.
    assert!(labelled(&app, "Audit only").is_empty());
    let windows: qalaa_ipc::ProtectionStatus = serde_json::from_value(prot_json["windows"].clone()).expect("windows");
    qalaa_command::set_protection(&app, &qalaa_command::view::protection_view(&windows, prot_now, Lang::En));
    assert_eq!(labelled(&app, "Audit only").len(), 1);
    assert!(labelled(&app, "Check terminal commands").is_empty());

    // --- Home network: devices, changes, mark as known, consent before the password check.
    let net_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/network.json")).expect("network fixture");
    let net_status: qalaa_ipc::NetworkStatus = serde_json::from_value(net_json["status"].clone()).expect("network status");
    let net_now = qalaa_command::view::parse_iso("2026-11-25T19:00:00Z").expect("time");
    qalaa_command::set_network(&app, &qalaa_command::view::network_view(&net_status, net_now, Lang::En));
    app.set_page("network".into());
    let net_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&net_calls);
        app.on_net_scan(move || calls.borrow_mut().push("scan".to_owned()));
    }
    {
        let calls = Rc::clone(&net_calls);
        app.on_net_trust(move |key, trusted| calls.borrow_mut().push(format!("trust {key} {trusted}")));
    }
    {
        let calls = Rc::clone(&net_calls);
        app.on_net_check(move |ip| calls.borrow_mut().push(format!("check {ip}")));
    }
    assert!(!labelled(&app, "1 new device(s)").is_empty());
    labelled(&app, "Scan my network")[0].invoke_accessible_default_action();
    labelled(&app, "This is mine: living-room-tv")[0].invoke_accessible_default_action();
    // The router and this computer can't be marked; they're always known.
    assert!(labelled(&app, "This is mine: my-laptop").is_empty());
    // No password check without consent.
    let check = labelled(&app, "Try default passwords: Netgear");
    assert_eq!(check[0].accessible_enabled(), Some(false));
    app.set_net_consent(true);
    labelled(&app, "Try default passwords: Netgear")[0].invoke_accessible_default_action();
    assert_eq!(
        *net_calls.borrow(),
        vec![
            "scan".to_owned(),
            "trust mac:aa:bb:cc:00:00:40 true".to_owned(),
            "check 192.168.1.1".to_owned()
        ]
    );
    app.set_net_scanning(true);
    assert_eq!(labelled(&app, "Scan my network")[0].accessible_enabled(), Some(false));
    app.set_net_scanning(false);

    // --- VPN: connect, kill switch, split tunnelling ranges, trusted networks.
    let vpn_json: serde_json::Value = serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/vpn.json")).expect("vpn fixture");
    let mut vpn_status: qalaa_ipc::VpnStatus = serde_json::from_value(vpn_json["status"].clone()).expect("vpn status");
    vpn_status.state = "disconnected".into();
    qalaa_command::set_vpn(&app, &qalaa_command::view::vpn_view(&vpn_status, Lang::En));
    app.set_page("vpn".into());
    let vpn_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&vpn_calls);
        app.on_vpn_connect(move |on| calls.borrow_mut().push(format!("connect {on}")));
    }
    {
        let calls = Rc::clone(&vpn_calls);
        app.on_vpn_toggle(move |key, on| calls.borrow_mut().push(format!("{key} {on}")));
    }
    {
        let calls = Rc::clone(&vpn_calls);
        app.on_vpn_split(move |mode| calls.borrow_mut().push(format!("split {mode}")));
    }
    {
        let calls = Rc::clone(&vpn_calls);
        app.on_vpn_range(move |range, add| calls.borrow_mut().push(format!("range {range} {add}")));
    }
    {
        let calls = Rc::clone(&vpn_calls);
        app.on_vpn_trust(move |name, add| calls.borrow_mut().push(format!("trust {name} {add}")));
    }
    assert!(!labelled(&app, "Tunnel: not connected").is_empty());
    labelled(&app, "Connect")[0].invoke_accessible_default_action();
    labelled(&app, "Kill switch")[0].invoke_accessible_default_action();
    labelled(&app, "Only these ranges")[0].invoke_accessible_default_action();
    labelled(&app, "Remove: 192.168.50.0/24")[0].invoke_accessible_default_action();
    app.set_vpn_range_input("10.0.0.0/8".into());
    labelled(&app, "Add range")[0].invoke_accessible_default_action();
    labelled(&app, "Remove: Home")[0].invoke_accessible_default_action();
    app.set_vpn_trusted_input("Office".into());
    labelled(&app, "Trust this network")[0].invoke_accessible_default_action();
    assert_eq!(
        *vpn_calls.borrow(),
        vec![
            "connect true".to_owned(),
            "killswitch false".to_owned(),
            "split only".to_owned(),
            "range 192.168.50.0/24 false".to_owned(),
            "range 10.0.0.0/8 true".to_owned(),
            "trust Home false".to_owned(),
            "trust Office true".to_owned(),
        ]
    );
    // Full tunnel: no range list to edit.
    vpn_status.split_mode = "full".into();
    qalaa_command::set_vpn(&app, &qalaa_command::view::vpn_view(&vpn_status, Lang::En));
    assert!(labelled(&app, "Add range").is_empty());

    // --- Security posture: score, checks, startup review, protected files.
    let pos_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/posture.json")).expect("posture fixture");
    let pos_status: qalaa_ipc::PostureStatus = serde_json::from_value(pos_json["status"].clone()).expect("posture status");
    let pos_now = qalaa_command::view::parse_iso("2026-11-25T13:00:00Z").expect("time");
    qalaa_command::set_posture(&app, &qalaa_command::view::posture_view(&pos_status, pos_now, Lang::En));
    app.set_page("posture".into());
    let pos_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&pos_calls);
        app.on_pos_check(move || calls.borrow_mut().push("check".to_owned()));
    }
    {
        let calls = Rc::clone(&pos_calls);
        app.on_pos_action(move |action, value| calls.borrow_mut().push(format!("{action} {value}")));
    }
    assert!(!labelled(&app, "Security posture 100/100, checked 1 hour ago").is_empty());
    assert!(!labelled(&app, "Secure Boot — couldn't check").is_empty());
    labelled(&app, "Check now")[0].invoke_accessible_default_action();
    labelled(&app, "Switch off: miner")[0].invoke_accessible_default_action();
    labelled(&app, "These are all expected")[0].invoke_accessible_default_action();
    labelled(&app, "Switch back on: syncthing")[0].invoke_accessible_default_action();
    labelled(&app, "This change is expected: /etc/hosts")[0].invoke_accessible_default_action();
    app.set_pos_path_input("/home/me/.ssh/authorized_keys".into());
    labelled(&app, "Watch this file")[0].invoke_accessible_default_action();
    assert_eq!(
        *pos_calls.borrow(),
        vec![
            "check".to_owned(),
            "startup_off miner".to_owned(),
            "startup_ack ".to_owned(),
            "startup_on syncthing".to_owned(),
            "integrity_accept /etc/hosts".to_owned(),
            "integrity_add /home/me/.ssh/authorized_keys".to_owned(),
        ]
    );
    app.set_pos_checking(true);
    assert_eq!(labelled(&app, "Check now")[0].accessible_enabled(), Some(false));
    app.set_pos_checking(false);

    // --- Privacy: locks, use watch, clipboard, links to the other tools.
    let priv_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/privacy.json")).expect("privacy fixture");
    let priv_status: qalaa_ipc::PrivacyStatus = serde_json::from_value(priv_json["status"].clone()).expect("privacy status");
    let priv_now = qalaa_command::view::parse_iso("2026-11-25T12:05:00Z").expect("time");
    qalaa_command::set_privacy(&app, &qalaa_command::view::privacy_view(&priv_status, priv_now, Lang::En));
    app.set_page("privacy".into());
    let priv_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&priv_calls);
        app.on_priv_action(move |action, value| calls.borrow_mut().push(format!("{action} {value}")));
    }
    labelled(&app, "Block: Camera")[0].invoke_accessible_default_action();
    labelled(&app, "Allow: Microphone")[0].invoke_accessible_default_action();
    labelled(&app, "Tell me when an app uses the camera or microphone")[0].invoke_accessible_default_action();
    labelled(&app, "Clear now")[0].invoke_accessible_default_action();
    labelled(&app, "SafePay: a clean browser for banking")[0].invoke_accessible_default_action();
    labelled(&app, "Data-broker opt-out checklist")[0].invoke_accessible_default_action();
    labelled(&app, "Password and passkey vault (website)")[0].invoke_accessible_default_action();
    assert_eq!(
        *priv_calls.borrow(),
        vec![
            "lock:camera true".to_owned(),
            "lock:microphone false".to_owned(),
            "watch false".to_owned(),
            "clear ".to_owned(),
            "safepay ".to_owned(),
            "brokers ".to_owned(),
            "open https://qalaa.example.org/dashboard/passwords".to_owned(),
        ]
    );
    assert!(!labelled(&app, "zoom is using the camera now").is_empty());
    // The clipboard card says whether the system's clipboard history could keep a copy (Linux fixture).
    assert!(!labelled(
        &app,
        "A clipboard manager, if you use one, may keep its own copy of a secret even after Qalaa clears the clipboard."
    )
    .is_empty());

    // --- Email: connect with a masked password that's cleared once sent; results with warning signs first.
    let mail_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/mail.json")).expect("mail fixture");
    let mut mail_status: qalaa_ipc::MailStatus = serde_json::from_value(mail_json["status"].clone()).expect("mail status");
    let mail_now = qalaa_command::view::parse_iso("2026-11-25T13:00:00Z").expect("time");
    let connected = mail_status.clone();
    mail_status.account = None;
    mail_status.results.clear();
    qalaa_command::set_mail(&app, &qalaa_command::view::mail_view(&mail_status, mail_now, Lang::En));
    app.set_page("mail".into());
    let mail_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&mail_calls);
        app.on_mail_action(move |action| calls.borrow_mut().push(action.to_string()));
    }
    assert_eq!(labelled(&app, "Connect and check")[0].accessible_enabled(), Some(false));
    app.set_mail_host_input("imap.example.com".into());
    app.set_mail_user_input("me@example.com".into());
    app.set_mail_password_input("app-password".into());
    labelled(&app, "Connect and check")[0].invoke_accessible_default_action();
    qalaa_command::set_mail(&app, &qalaa_command::view::mail_view(&connected, mail_now, Lang::En));
    assert!(!labelled(&app, "1 message(s) show warning signs. Checked 1 hour ago.").is_empty());
    assert!(
        labelled(&app, "Connect and check").is_empty(),
        "connected with a saved password: no form"
    );
    labelled(&app, "Check now")[0].invoke_accessible_default_action();
    labelled(&app, "Check new mail every 15 minutes")[0].invoke_accessible_default_action();
    labelled(&app, "Disconnect")[0].invoke_accessible_default_action();
    assert_eq!(
        *mail_calls.borrow(),
        vec![
            "connect".to_owned(),
            "check".to_owned(),
            "watch-off".to_owned(),
            "disconnect".to_owned()
        ]
    );

    // --- Browsing check: history matches and extensions.
    let brw_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/browsing.json")).expect("browsing fixture");
    let brw_status: qalaa_ipc::BrowsingStatus = serde_json::from_value(brw_json["status"].clone()).expect("browsing status");
    let brw_now = qalaa_command::view::parse_iso("2026-11-25T13:00:00Z").expect("time");
    qalaa_command::set_browsing(&app, &qalaa_command::view::browsing_view(&brw_status, brw_now, Lang::En));
    app.set_page("browsing".into());
    let brw_calls = Rc::new(RefCell::new(Vec::<String>::new()));
    {
        let calls = Rc::clone(&brw_calls);
        app.on_brw_action(move |action| calls.borrow_mut().push(action.to_string()));
    }
    assert!(!labelled(&app, "1 visit(s) to a dangerous site in the last 30 days. Checked 1 hour ago.").is_empty());
    labelled(&app, "Check history")[0].invoke_accessible_default_action();
    labelled(&app, "Forget these results")[0].invoke_accessible_default_action();
    labelled(&app, "Check extensions")[0].invoke_accessible_default_action();
    assert_eq!(
        *brw_calls.borrow(),
        vec!["history".to_owned(), "clear".to_owned(), "extensions".to_owned()]
    );
    // Not linked: the history check can't run, and the button says so by being off.
    let unlinked = qalaa_ipc::BrowsingStatus {
        linked: false,
        history: None,
        extensions: None,
        checking: false,
    };
    qalaa_command::set_browsing(&app, &qalaa_command::view::browsing_view(&unlinked, brw_now, Lang::En));
    assert_eq!(labelled(&app, "Check history")[0].accessible_enabled(), Some(false));

    // --- Settings: preferences, schedules, account, updates, backups and the website links.
    let set_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/settings.json")).expect("settings fixture");
    let mut set_data = qalaa_command::view::SettingsData {
        settings: serde_json::from_value(set_json["settings"].clone()).expect("settings"),
        account: serde_json::from_value(set_json["account"].clone()).expect("account"),
        updates: serde_json::from_value(set_json["updates"].clone()).expect("updates"),
        backup: serde_json::from_value(set_json["backup"].clone()).expect("backup"),
        remote: None,
        startup: None,
        notifications: None,
    };
    let set_now = parse_iso("2026-11-30T09:00:00Z").expect("time");
    app.window().set_size(slint::LogicalSize::new(1100.0, 6000.0));
    qalaa_command::set_settings(&app, &qalaa_command::view::settings_view(&set_data, set_now, Lang::En));
    app.set_page("settings".into());
    let set_calls = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    {
        let calls = Rc::clone(&set_calls);
        app.on_settings_action(move |action, arg| calls.borrow_mut().push((action.to_string(), arg.to_string())));
    }
    assert!(!labelled(&app, "Language").is_empty(), "combo box labelled");
    assert!(!labelled(&app, "Appearance").is_empty(), "combo box labelled");
    assert!(!labelled(&app, "Linked to me@example.com on https://qalaa.example").is_empty());
    // Remote scans can't be switched on where the service doesn't run the remote agent.
    assert_eq!(
        labelled(&app, "Allow scans from my Qalaa account")[0].accessible_enabled(),
        Some(false)
    );
    labelled(&app, "Look up each file's fingerprint on the server")[0].invoke_accessible_default_action();
    labelled(&app, "Open the download page")[0].invoke_accessible_default_action();
    assert!(labelled(&app, "Restart to update").is_empty(), "nothing verified to install");
    labelled(&app, "Password vault")[0].invoke_accessible_default_action();
    labelled(&app, "Breached-account check")[0].invoke_accessible_default_action();
    // Unlinking is confirmed first.
    labelled(&app, "Remove from account")[0].invoke_accessible_default_action();
    assert!(set_calls.borrow().iter().all(|(a, _)| a != "unlink"), "not before confirming");
    // Silent mode: started and ended from Settings; the line says how long is left.
    labelled(&app, "Silent for 8 hours")[0].invoke_accessible_default_action();
    labelled(&app, "End silent mode")[0].invoke_accessible_default_action();
    assert!(set_calls
        .borrow()
        .ends_with(&[("silent".to_owned(), "8".to_owned()), ("silent".to_owned(), "0".to_owned())]));
    app.set_silent_status(qalaa_command::view::silent_text(Some("2026-11-30T11:00:00Z"), set_now, Lang::En).into());
    assert!(!labelled(&app, "Silent mode is on for about 2 hours more.").is_empty());
    let confirm =
        "Remove this computer from your Qalaa account? Scans can no longer be started from the website, and remote scans are switched off.";
    assert_eq!(labelled(&app, confirm).len(), 2, "the question and its group");
    labelled(&app, "Cancel")[0].invoke_accessible_default_action();
    assert!(labelled(&app, confirm).is_empty());
    labelled(&app, "Remove from account")[0].invoke_accessible_default_action();
    labelled(&app, "Remove from account")[0].invoke_accessible_default_action();
    // Backups: listed by name; checking needs the password, restoring a target too, and is confirmed.
    let backup_name = "Qalaa-backup-20261129-200000.sbk";
    assert_eq!(
        labelled(&app, &format!("Check: {backup_name}"))[0].accessible_enabled(),
        Some(false)
    );
    app.set_bak_open_password("correct horse battery".into());
    labelled(&app, &format!("Check: {backup_name}"))[0].invoke_accessible_default_action();
    assert_eq!(
        labelled(&app, &format!("Restore: {backup_name}"))[0].accessible_enabled(),
        Some(false)
    );
    app.set_bak_target_input("/home/me/Restored".into());
    labelled(&app, &format!("Restore: {backup_name}"))[0].invoke_accessible_default_action();
    assert!(set_calls.borrow().iter().all(|(a, _)| a != "restore"), "not before confirming");
    labelled(&app, "Restore → /home/me/Restored")[0].invoke_accessible_default_action();
    // A backup is running: "Back up now" waits.
    assert_eq!(labelled(&app, "Back up now")[0].accessible_enabled(), Some(false));
    app.set_bak_folder_input("/home/me/Pictures".into());
    labelled(&app, "Add folder")[0].invoke_accessible_default_action();
    labelled(&app, "Remove: /home/me/Documents")[0].invoke_accessible_default_action();
    assert_eq!(
        *set_calls.borrow(),
        vec![
            ("on".to_owned(), "cloudLookup".to_owned()),
            ("open".to_owned(), "https://qalaa.example/download".to_owned()),
            ("open".to_owned(), "https://qalaa.example/dashboard/passwords".to_owned()),
            ("open".to_owned(), "https://qalaa.example/dashboard/breach".to_owned()),
            ("silent".to_owned(), "8".to_owned()),
            ("silent".to_owned(), "0".to_owned()),
            ("unlink".to_owned(), String::new()),
            ("verify".to_owned(), backup_name.to_owned()),
            ("restore".to_owned(), backup_name.to_owned()),
            ("folder-add".to_owned(), "/home/me/Pictures".to_owned()),
            ("folder-remove".to_owned(), "/home/me/Documents".to_owned()),
        ]
    );
    // Not linked, over http: a link form, and no website buttons.
    set_data.account.linked = false;
    set_data.settings.web = None;
    set_data.backup.running = false;
    qalaa_command::set_settings(&app, &qalaa_command::view::settings_view(&set_data, set_now, Lang::En));
    assert!(labelled(&app, "Password vault").is_empty());
    assert_eq!(labelled(&app, "Link")[0].accessible_enabled(), Some(false));
    app.set_acct_code_input("ABCD-1234".into());
    labelled(&app, "Link")[0].invoke_accessible_default_action();
    assert_eq!(labelled(&app, "Back up now")[0].accessible_enabled(), Some(true));
    assert_eq!(set_calls.borrow().last().map(|c| c.0.as_str()), Some("link"));

    // Desktop notifications: no selector from a service without notifications.get; otherwise the
    // level, the last delivery in plain words, and a choice that is sent.
    assert!(labelled(&app, "Desktop notifications").is_empty());
    let notif_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/notifications.json")).expect("notifications fixture");
    let mut notif_status: qalaa_ipc::NotificationStatus =
        serde_json::from_value(notif_json["status"].clone()).expect("notification status");
    notif_status.last_delivery.as_mut().expect("delivery").outcome = "denied".into();
    set_data.notifications = Some(notif_status);
    let notif_now = parse_iso("2026-12-04T12:00:00Z").expect("time");
    qalaa_command::set_settings(&app, &qalaa_command::view::settings_view(&set_data, notif_now, Lang::En));
    let combo = labelled(&app, "Desktop notifications")
        .into_iter()
        .find(|e| e.accessible_role() == Some(i_slint_core::items::AccessibleRole::Combobox))
        .expect("selector labelled");
    assert_eq!(combo.accessible_value().as_deref(), Some("Important alerts only"));
    assert_eq!(combo.accessible_enabled(), Some(true));
    assert!(!labelled(
        &app,
        "The last notification was blocked by the system 2 hours ago. Allow notifications for Qalaa in the system settings to see them."
    )
    .is_empty());
    combo.mock_single_click(i_slint_core::platform::PointerEventButton::Left);
    let all = labelled(&app, "All alerts");
    assert!(!all.is_empty(), "the choices are listed");
    all[0].mock_single_click(i_slint_core::platform::PointerEventButton::Left);
    assert_eq!(app.get_set_notif_index(), 0);
    assert_eq!(set_calls.borrow().last(), Some(&("notifications".to_owned(), String::new())));
    assert_eq!(
        qalaa_command::view::notification_level_params(app.get_set_notif_index()),
        Some(serde_json::json!({ "level": "all" }))
    );
    app.window().set_size(slint::LogicalSize::new(1100.0, 2400.0));

    // --- Monitor: native charts, processes with confirmation, services, logs.
    let mon_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/monitor.json")).expect("monitor fixture");
    let mon_sample: qalaa_ipc::MonitorSample = serde_json::from_value(mon_json["sample"].clone()).expect("sample");
    let mon_status: qalaa_ipc::MonitorStatus = serde_json::from_value(mon_json["status"].clone()).expect("status");
    use qalaa_command::monitor_view as mv;
    app.set_page("monitor".into());
    app.set_mon_tab("live".into());
    qalaa_command::set_monitor_live(&app, &mv::live_charts(&[mon_sample.clone(), mon_sample], Lang::En), "Up 1 h 0 min");
    assert!(!labelled(&app, "Processor: 13% · 2 cores").is_empty());
    assert!(!labelled(&app, "Network: Down 100 B/s · up 50 B/s").is_empty());
    assert!(
        ElementHandle::find_by_element_type_name(&app, "Path").count() >= 4,
        "charts are native paths"
    );
    // No network reading: "not available", and no line drawn at zero.
    qalaa_command::set_monitor_live(&app, &mv::live_charts(&mon_status.live, Lang::En), "");
    assert!(!labelled(&app, "Network: Not available").is_empty());
    let mon_calls = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    {
        let calls = Rc::clone(&mon_calls);
        app.on_monitor_action(move |action, arg| calls.borrow_mut().push((action.to_string(), arg.to_string())));
    }
    labelled(&app, "Processes")[0].invoke_accessible_default_action();
    app.set_mon_tab("processes".into());
    let procs: qalaa_ipc::Listing<qalaa_ipc::ProcessRow> = serde_json::from_value(mon_json["processes"].clone()).expect("processes");
    qalaa_command::set_monitor_processes(&app, &mv::processes_view(&procs, "", &[], Lang::En), true);
    // System processes have no End or Suspend button.
    assert!(labelled(&app, "End: systemd 1").is_empty());
    assert!(labelled(&app, "End: gnome-shell 600").is_empty());
    labelled(&app, "Details: editor 500")[0].invoke_accessible_default_action();
    // Ending is confirmed first; Cancel leaves the process alone.
    labelled(&app, "End: editor 500")[0].invoke_accessible_default_action();
    let end_question = "End editor (PID 500)? Anything unsaved in it is lost.";
    assert!(!labelled(&app, end_question).is_empty());
    assert!(mon_calls.borrow().iter().all(|(a, _)| a != "process"), "not before confirming");
    labelled(&app, "Cancel")[0].invoke_accessible_default_action();
    assert!(labelled(&app, end_question).is_empty());
    labelled(&app, "Suspend: editor 500")[0].invoke_accessible_default_action();
    labelled(&app, "Confirm: Suspend editor (PID 500)? It stops running until you resume it.")[0].invoke_accessible_default_action();
    // Services: stopping is confirmed, starting at boot is not destructive.
    labelled(&app, "Services")[0].invoke_accessible_default_action();
    app.set_mon_tab("services".into());
    let services: qalaa_ipc::Listing<qalaa_ipc::ServiceRow> = serde_json::from_value(mon_json["services"].clone()).expect("services");
    qalaa_command::set_monitor_services(&app, &mv::services_view(&services, "", Lang::En), true);
    labelled(&app, "Stop: ssh.service")[0].invoke_accessible_default_action();
    labelled(
        &app,
        "Confirm: Stop ssh.service? Programs that depend on it may stop working until it runs again.",
    )[0]
    .invoke_accessible_default_action();
    // Where Qalaa can't manage services, no buttons are offered.
    qalaa_command::set_monitor_services(&app, &mv::services_view(&services, "", Lang::En), false);
    assert!(labelled(&app, "Stop: ssh.service").is_empty());
    // A list the system refused says so instead of looking empty.
    app.set_mon_tab("connections".into());
    let refused: qalaa_ipc::Listing<qalaa_ipc::ConnectionRow> =
        serde_json::from_value(mon_json["unavailable"].clone()).expect("unavailable");
    qalaa_command::set_monitor_lines(&app, &mv::connections_view(&refused, "", Lang::En));
    assert!(!labelled(
        &app,
        "This system didn't provide the list. It may need administrator rights, or it isn't supported here."
    )
    .is_empty());
    app.set_mon_tab("history".into());
    labelled(&app, "Last 7 days")[0].invoke_accessible_default_action();
    assert_eq!(
        *mon_calls.borrow(),
        vec![
            ("tab".to_owned(), "processes".to_owned()),
            ("inspect".to_owned(), "500".to_owned()),
            ("process".to_owned(), "suspend:500".to_owned()),
            ("tab".to_owned(), "services".to_owned()),
            ("service".to_owned(), "stop:ssh.service".to_owned()),
            ("hours".to_owned(), "168".to_owned()),
        ]
    );

    // --- Tools: junk clean-up, the shredder (limitation always shown, confirmed), program blocking.
    let tools_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/tools.json")).expect("tools fixture");
    use qalaa_command::tools_view as tv;
    app.set_page("tools".into());
    let tool_calls = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    {
        let calls = Rc::clone(&tool_calls);
        app.on_tools_action(move |action, arg| calls.borrow_mut().push((action.to_string(), arg.to_string())));
    }
    let junk: qalaa_ipc::JunkStatus = serde_json::from_value(tools_json["junk"].clone()).expect("junk");
    qalaa_command::set_junk(&app, &tv::junk_rows(&junk.categories, Lang::En));
    let limits = "File overwriting cannot guarantee permanent erasure on SSDs due to wear-leveling, copy-on-write filesystems such as Btrfs, ZFS and APFS, or cloud-synced drives.";
    assert!(!labelled(&app, limits).is_empty(), "the shredder's limitation is shown");
    assert_eq!(
        labelled(&app, "Clean selected")[0].accessible_enabled(),
        Some(false),
        "nothing chosen yet"
    );
    labelled(&app, "Application caches")[0].invoke_accessible_default_action();
    app.set_junk_any_chosen(true);
    labelled(&app, "Clean selected")[0].invoke_accessible_default_action();
    assert!(tool_calls.borrow().iter().all(|(a, _)| a != "junk-clean"), "not before confirming");
    labelled(&app, "Clean selected: Remove the files in the selected categories? Caches are rebuilt when programs need them; files in the trash can't be brought back.")[0]
        .invoke_accessible_default_action();
    // Shredding: only after a check, and confirmed.
    app.set_shred_input("/home/me/old.txt".into());
    labelled(&app, "Add")[0].invoke_accessible_default_action();
    let preview: qalaa_ipc::ShredPreview = serde_json::from_value(tools_json["shredCheck"].clone()).expect("preview");
    let shred = tv::shred_view(&preview, Lang::En);
    qalaa_command::set_shred_list(&app, &[], "", false);
    assert_eq!(labelled(&app, "Shred")[0].accessible_enabled(), Some(false), "not before a check");
    qalaa_command::set_shred_list(&app, &shred.rows, &shred.summary, true);
    assert!(!labelled(&app, "/home/me").is_empty(), "refused paths are listed");
    labelled(&app, "Shred")[0].invoke_accessible_default_action();
    assert!(tool_calls.borrow().iter().all(|(a, _)| a != "shred"), "not before confirming");
    labelled(&app, &format!("Shred: {}", shred.summary))[0].invoke_accessible_default_action();
    // Program blocking: confirmed; unsupported systems say so and offer nothing.
    let fw: qalaa_ipc::FirewallStatus = serde_json::from_value(tools_json["firewall"].clone()).expect("firewall");
    qalaa_command::set_firewall(&app, &tv::firewall_view(&fw, Lang::En));
    app.set_fw_input("/Applications/Other.app".into());
    labelled(&app, "Block")[0].invoke_accessible_default_action();
    labelled(&app, "Block: /Applications/Other.app")[0].invoke_accessible_default_action();
    labelled(&app, "Unblock: /Applications/Tool.app")[0].invoke_accessible_default_action();
    let off: qalaa_ipc::FirewallStatus = serde_json::from_value(tools_json["firewallUnsupported"].clone()).expect("off");
    qalaa_command::set_firewall(&app, &tv::firewall_view(&off, Lang::En));
    assert!(labelled(&app, "Full path of the program").is_empty());
    assert_eq!(
        *tool_calls.borrow(),
        vec![
            ("junk-toggle".to_owned(), "app-cache:1".to_owned()),
            ("junk-clean".to_owned(), String::new()),
            ("shred-add".to_owned(), "/home/me/old.txt".to_owned()),
            ("shred".to_owned(), String::new()),
            ("fw-block".to_owned(), "/Applications/Other.app".to_owned()),
            ("fw-unblock".to_owned(), "/Applications/Tool.app".to_owned()),
        ]
    );
    // Disk space, duplicates, installed programs and running programs: read-only lists.
    let util_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/utilities.json")).expect("utilities fixture");
    tool_calls.borrow_mut().clear();
    assert_eq!(
        labelled(&app, "Disk space: ")[0].accessible_enabled(),
        Some(false),
        "needs a folder"
    );
    app.set_files_input("/home/me/Stuff".into());
    labelled(&app, "Disk space: /home/me/Stuff")[0].invoke_accessible_default_action();
    labelled(&app, "Find duplicates: /home/me/Stuff")[0].invoke_accessible_default_action();
    let space: qalaa_ipc::SpaceReport = serde_json::from_value(util_json["space"].clone()).expect("space");
    qalaa_command::set_files(&app, &tv::space_view(&space, Lang::En));
    assert!(!labelled(&app, "/home/me/Stuff/Videos. 4.9 KB").is_empty(), "folder sizes listed");
    let apps: qalaa_ipc::InstalledApps = serde_json::from_value(util_json["apps"].clone()).expect("apps");
    assert!(labelled(&app, "Filter by name").is_empty(), "no filter before a list");
    labelled(&app, "List programs")[0].invoke_accessible_default_action();
    qalaa_command::set_apps(&app, &tv::apps_view(&apps.apps, "", Lang::En));
    assert!(!labelled(&app, "Filter by name").is_empty());
    assert!(!labelled(&app, "curl 8.5.0. Remove with: sudo apt remove curl").is_empty());
    labelled(&app, "Check running programs")[0].invoke_accessible_default_action();
    let check: qalaa_ipc::ProcessCheck = serde_json::from_value(util_json["processCheck"].clone()).expect("check");
    qalaa_command::set_process_check(&app, &tv::process_check_view(&check, Lang::En));
    assert!(!labelled(
        &app,
        "bad · /opt/tools/bad. Known threat: Test signature · runs from a temporary folder"
    )
    .is_empty());
    assert_eq!(
        *tool_calls.borrow(),
        vec![
            ("space".to_owned(), "/home/me/Stuff".to_owned()),
            ("duplicates".to_owned(), "/home/me/Stuff".to_owned()),
            ("apps".to_owned(), String::new()),
            ("process-check".to_owned(), String::new()),
        ]
    );
    // Storage and network tools.
    let sys_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/system-tools.json")).expect("system tools fixture");
    labelled(&app, "Check storage")[0].invoke_accessible_default_action();
    let storage: qalaa_ipc::StorageReport = serde_json::from_value(sys_json["storage"].clone()).expect("storage");
    qalaa_command::set_storage(&app, &tv::storage_view(&storage, Lang::En));
    assert!(
        !labelled(&app, "/. ext4 · 187.2 GB of 467.5 GB used (40%) · root").is_empty(),
        "volume listed"
    );
    app.set_nettools_query("qalaa.example".into());
    labelled(&app, "Look up")[0].invoke_accessible_default_action();
    labelled(&app, "Show interfaces")[0].invoke_accessible_default_action();
    let lookup: qalaa_ipc::DnsAnswer = serde_json::from_value(sys_json["lookup"].clone()).expect("lookup");
    qalaa_command::set_nettools(&app, &tv::dns_view(&lookup, Lang::En));
    assert!(!labelled(&app, "mx.qalaa.example. Mail server, priority 10").is_empty());
    assert!(tool_calls.borrow().ends_with(&[
        ("storage".to_owned(), String::new()),
        ("dns-lookup".to_owned(), "qalaa.example".to_owned()),
        ("interfaces".to_owned(), String::new()),
    ]));

    // --- History & reports: the ordinary-export notice is always shown; saving and filtering go to the service.
    let rep_json: serde_json::Value =
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/reports.json")).expect("reports fixture");
    app.set_page("reports".into());
    let rep_calls = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    {
        let calls = Rc::clone(&rep_calls);
        app.on_reports_action(move |action, arg| calls.borrow_mut().push((action.to_string(), arg.to_string())));
    }
    assert!(
        !labelled(&app, "Exports are ordinary files: not signed, and not verified evidence. They show what Qalaa read at the time and can be changed after saving. Passwords, tokens and keys found in them are replaced with [removed].").is_empty(),
        "every export is labelled as ordinary"
    );
    let history: qalaa_ipc::ScanHistory = serde_json::from_value(rep_json["history"].clone()).expect("history");
    qalaa_command::set_reports_history(&app, &qalaa_command::reports_view::history_view(&history, Lang::En));
    assert!(!labelled(
        &app,
        "/home/me/Downloads/invoice.exe. Threat · Known ransomware · 4.0 KB · 2026-12-04 09:00"
    )
    .is_empty());
    labelled(&app, "Save: Security audit")[0].invoke_accessible_default_action();
    labelled(&app, "Save: System events (24 h)")[0].invoke_accessible_default_action();
    labelled(&app, "Only files with threats")[0].invoke_accessible_default_action();
    assert!(app.get_rep_threats_only());
    assert!(labelled(&app, "Open folder").is_empty(), "nothing to open before a save");
    app.set_rep_can_open(true);
    labelled(&app, "Open folder")[0].invoke_accessible_default_action();
    assert_eq!(
        *rep_calls.borrow(),
        vec![
            ("export".to_owned(), "0".to_owned()),
            ("export".to_owned(), "5".to_owned()),
            ("history".to_owned(), String::new()),
            ("open-folder".to_owned(), String::new()),
        ]
    );

    // --- About carries the Slint credit the royalty-free licence requires.
    app.set_page("about".into());
    assert!(ElementHandle::find_by_element_type_name(&app, "AboutSlint").count() >= 1);

    // --- Arabic: labels and right-to-left.
    let arabic = App::new().expect("window");
    arabic.window().set_size(slint::LogicalSize::new(1100.0, 2400.0));
    set_language(&arabic, Lang::Ar);
    apply_home(&arabic, &home_view(&fixture(), now, Lang::Ar));
    assert!(arabic.get_rtl());
    assert_eq!(labelled(&arabic, "درجة الحماية").len(), 1);
    assert_eq!(labelled(&arabic, "افحص التنزيلات الجديدة").len(), 1);
    // The new pages are in the Arabic rail too.
    assert!(!labelled(&arabic, "فحص").is_empty());
    assert!(!labelled(&arabic, "الحجر").is_empty());
    assert!(!labelled(&arabic, "الشبكة المنزلية").is_empty());
    assert!(!labelled(&arabic, "الإعدادات").is_empty());
    assert!(!labelled(&arabic, "المراقبة").is_empty());
    arabic.set_page("tools".into());
    assert!(
        !labelled(&arabic, "لا يمكن ضمان المحو النهائي للملفات عن طريق الكتابة فوقها على أقراص SSD بسبب آلية توزيع الكتابة، أو أنظمة الملفات التي تستخدم النسخ عند الكتابة مثل Btrfs وZFS وAPFS، أو الأقراص المتزامنة مع الخدمات السحابية.").is_empty(),
        "the shredder's limitation in Arabic"
    );
    arabic.set_page("reports".into());
    assert!(!labelled(&arabic, "حفظ: تدقيق أمني").is_empty(), "exports in Arabic");
    arabic.set_page("tools".into());
    assert!(
        !labelled(&arabic, "البرامج قيد التشغيل").is_empty(),
        "the running-programs check in Arabic"
    );
    arabic.set_page("settings".into());
    assert!(!labelled(&arabic, "اللغة").is_empty(), "combo box labelled");
    assert!(!labelled(&arabic, "المظهر").is_empty(), "combo box labelled");
    qalaa_command::set_settings(&arabic, &qalaa_command::view::settings_view(&set_data, notif_now, Lang::Ar));
    let combo = labelled(&arabic, "إشعارات سطح المكتب")
        .into_iter()
        .find(|e| e.accessible_role() == Some(i_slint_core::items::AccessibleRole::Combobox))
        .expect("notifications selector in Arabic");
    assert_eq!(combo.accessible_value().as_deref(), Some("التنبيهات المهمة فقط"));
    assert!(!labelled(
        &arabic,
        "حظر النظام آخر إشعار منذ 2 ساعة. اسمح لقلعة بالإشعارات في إعدادات النظام لتراها."
    )
    .is_empty());
}
