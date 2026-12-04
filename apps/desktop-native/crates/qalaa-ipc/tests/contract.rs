//! The Rust side of the contract with apps/desktop/src/core.

use qalaa_ipc::{parse_message, CheckStatus, HomeModel, Message, PostureState};

#[test]
fn decodes_the_home_fixture_written_by_the_typescript_tests() {
    let json = include_str!("fixtures/home.json");
    let home: HomeModel = serde_json::from_str(json).expect("fixture decodes");
    assert_eq!(home.state, PostureState::AtRisk);
    assert_eq!(home.checks.len(), 6);
    assert_eq!(home.checks[1].id, "realtime");
    assert_eq!(home.checks[1].status, CheckStatus::Off);
    assert_eq!(home.checks[0].checked_at.as_deref(), Some("2026-11-21T08:00:00Z"));
    assert_eq!(home.actions[0].id, "review_threats");
    assert_eq!(home.actions[0].command.method, "view.open");
    assert!(home.toggles.iter().any(|t| t.key == "onAccessScan" && t.available));
    // Round-trips without losing anything the service sent.
    let again: serde_json::Value = serde_json::to_value(&home).expect("encodes");
    let original: serde_json::Value = serde_json::from_str(json).expect("json");
    assert_eq!(again, original);
}

#[test]
fn parses_replies_errors_and_events() {
    assert_eq!(
        parse_message(r#"{"id":3,"result":{"ok":true}}"#).expect("reply"),
        Message::Reply {
            id: 3,
            result: Ok(serde_json::json!({"ok": true}))
        }
    );
    match parse_message(r#"{"id":4,"error":{"code":"not_allowed","message":"No."}}"#).expect("error") {
        Message::Reply {
            id: 4,
            result: Err((code, message)),
        } => {
            assert_eq!(code, "not_allowed");
            assert_eq!(message, "No.");
        }
        other => panic!("unexpected {other:?}"),
    }
    match parse_message(r#"{"event":"home.changed","payload":{"score":1}}"#).expect("event") {
        Message::Event(event) => assert_eq!(event.name, "home.changed"),
        other => panic!("unexpected {other:?}"),
    }
    assert!(parse_message("not json").is_err());
    assert!(parse_message(r#"{"result":1}"#).is_err());
}

#[cfg(unix)]
#[test]
fn talks_to_a_service_over_a_socket() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let (client_side, service_side) = UnixStream::pair().expect("pair");
    let service = std::thread::spawn(move || {
        let mut writer = service_side.try_clone().expect("clone");
        let mut lines = BufReader::new(service_side).lines();
        let hello: serde_json::Value = serde_json::from_str(&lines.next().expect("hello").expect("line")).expect("json");
        assert_eq!(hello["method"], "hello");
        assert_eq!(hello["params"]["token"], "t0ken");
        writeln!(writer, r#"{{"id":{},"result":{{"protocol":1,"version":"0.2.0"}}}}"#, hello["id"]).expect("write");
        let call: serde_json::Value = serde_json::from_str(&lines.next().expect("call").expect("line")).expect("json");
        assert_eq!(call["method"], "settings.set");
        assert_eq!(call["params"]["watchEnabled"], true);
        // An event arrives before the reply; the client keeps it.
        writeln!(writer, r#"{{"event":"home.changed","payload":{{}}}}"#).expect("write");
        writeln!(
            writer,
            r#"{{"id":{},"error":{{"code":"unavailable","message":"Not here."}}}}"#,
            call["id"]
        )
        .expect("write");
    });

    let mut client = qalaa_ipc::Client::from_parts(client_side.try_clone().expect("clone"), client_side);
    let hello = client.say_hello("t0ken", "test").expect("hello");
    assert_eq!(hello.version, "0.2.0");
    let error = client
        .call_raw("settings.set", Some(serde_json::json!({"watchEnabled": true})))
        .expect_err("refused");
    assert_eq!(error.to_string(), "Not here.");
    assert_eq!(client.take_events().len(), 1);
    service.join().expect("service");
}

#[test]
fn decodes_the_scan_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::{QuarantineItem, QuarantineList, ScanDetails, ScanStatus};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/scan.json")).expect("json");
    let status: ScanStatus = serde_json::from_value(json["status"].clone()).expect("status decodes");
    assert!(!status.scanning);
    assert_eq!(status.results.len(), 3);
    assert_eq!(status.results[2].quarantined.as_deref(), Some("q-1"));
    assert_eq!(status.last.as_ref().map(|l| l.malicious), Some(1));
    assert!(status.engines.clamav && !status.engines.native);
    let details: ScanDetails = serde_json::from_value(json["details"].clone()).expect("details decode");
    assert_eq!(details.findings[0].rule, "heur.script");
    let list: QuarantineList = serde_json::from_value(json["quarantine"].clone()).expect("list decodes");
    assert_eq!(list.items[0].id, "q-1");
    let added: QuarantineItem = serde_json::from_value(json["added"].clone()).expect("item decodes");
    assert_eq!(added.reason, "Known test threat");
    // Nothing the service sent is lost.
    for (key, value) in [
        ("status", serde_json::to_value(&status)),
        ("details", serde_json::to_value(&details)),
        ("quarantine", serde_json::to_value(&list)),
        ("added", serde_json::to_value(&added)),
    ] {
        assert_eq!(value.expect("encodes"), json[key], "{key} round-trips");
    }
}

#[test]
fn decodes_the_protection_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::{ProtectionStatus, SystemChecks};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/protection.json")).expect("json");
    let linux: ProtectionStatus = serde_json::from_value(json["linux"].clone()).expect("linux decodes");
    assert!(linux.on_access.supported && linux.on_access.responder);
    assert_eq!(linux.ransomware.halted[0].pid, 4242);
    assert!(linux.cfa.is_none());
    assert!(linux.ransomware.last_alert.is_some());
    let windows: ProtectionStatus = serde_json::from_value(json["windows"].clone()).expect("windows decodes");
    assert_eq!(windows.cfa.as_ref().map(|c| c.state.as_str()), Some("audit"));
    assert!(!windows.terminal.supported);
    let system: SystemChecks = serde_json::from_value(json["system"].clone()).expect("system decodes");
    assert_eq!(system.wifi.as_ref().map(|w| w.risk.as_str()), Some("open"));
    for (key, value) in [
        ("linux", serde_json::to_value(&linux)),
        ("windows", serde_json::to_value(&windows)),
        ("system", serde_json::to_value(&system)),
    ] {
        assert_eq!(value.expect("encodes"), json[key], "{key} round-trips");
    }
}

#[test]
fn decodes_the_network_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::{CredentialChecks, NetworkStatus};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/network.json")).expect("json");
    let status: NetworkStatus = serde_json::from_value(json["status"].clone()).expect("status decodes");
    let scan = status.scan.as_ref().expect("scan");
    assert_eq!(scan.devices.len(), 3);
    assert_eq!(scan.devices[0].role, "router");
    assert_eq!(scan.router.as_ref().map(|r| r.port_forwards.len()), Some(1));
    let changes = status.changes.as_ref().expect("changes");
    assert_eq!(changes.gone[0].ip, "192.168.1.30");
    assert_eq!(changes.new_risks[0].severity, "critical");
    let checks: CredentialChecks = serde_json::from_value(json["credentials"].clone()).expect("credentials decode");
    assert!(!checks.results[0].default_accepted);
    for (key, value) in [
        ("status", serde_json::to_value(&status)),
        ("credentials", serde_json::to_value(&checks)),
    ] {
        assert_eq!(value.expect("encodes"), json[key], "{key} round-trips");
    }
}

#[test]
fn decodes_the_vpn_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::VpnStatus;
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/vpn.json")).expect("json");
    let status: VpnStatus = serde_json::from_value(json["status"].clone()).expect("status decodes");
    assert_eq!(status.state, "connected");
    assert_eq!(status.split_mode, "exclude");
    assert_eq!(status.auto_connected_on.as_deref(), Some("Cafe"));
    assert_eq!(serde_json::to_value(&status).expect("encodes"), json["status"]);
}

#[test]
fn decodes_the_posture_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::PostureStatus;
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/posture.json")).expect("json");
    let status: PostureStatus = serde_json::from_value(json["status"].clone()).expect("status decodes");
    assert_eq!(status.posture.as_ref().and_then(|p| p.score), Some(100));
    assert_eq!(status.encryption.as_ref().map(|e| e.state.as_str()), Some("on"));
    assert!(status.startup.iter().any(|s| s.is_new));
    assert_eq!(status.integrity.changes[0].kind, "modified");
    assert_eq!(status.usb.new_keyboards, 1);
    assert_eq!(serde_json::to_value(&status).expect("encodes"), json["status"]);
}

#[test]
fn decodes_the_privacy_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::PrivacyStatus;
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/privacy.json")).expect("json");
    let status: PrivacyStatus = serde_json::from_value(json["status"].clone()).expect("status decodes");
    assert_eq!(status.locks.microphone, "blocked");
    assert_eq!(status.log[0].app, "zoom");
    assert!(status.web.as_ref().is_some_and(|w| w.vault.ends_with("/dashboard/passwords")));
    assert_eq!(serde_json::to_value(&status).expect("encodes"), json["status"]);
}

#[test]
fn decodes_the_mail_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::MailStatus;
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/mail.json")).expect("json");
    let status: MailStatus = serde_json::from_value(json["status"].clone()).expect("status decodes");
    assert_eq!(status.account.as_ref().map(|a| a.port), Some(993));
    assert_eq!(status.results[0].risk, "suspicious");
    assert_eq!(status.results[1].links_checked, Some(false));
    assert_eq!(serde_json::to_value(&status).expect("encodes"), json["status"]);
}

#[test]
fn decodes_the_browsing_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::BrowsingStatus;
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/browsing.json")).expect("json");
    let status: BrowsingStatus = serde_json::from_value(json["status"].clone()).expect("status decodes");
    assert_eq!(status.history.as_ref().map(|h| h.matches.len()), Some(1));
    assert_eq!(status.extensions.as_ref().map(|e| e.items[0].risk.as_str()), Some("high"));
    assert_eq!(serde_json::to_value(&status).expect("encodes"), json["status"]);
}

#[test]
fn decodes_the_settings_fixture_written_by_the_typescript_tests() {
    use qalaa_ipc::{AccountStatus, BackupStatus, SettingsView, UpdateStatus};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/settings.json")).expect("json");
    let settings: SettingsView = serde_json::from_value(json["settings"].clone()).expect("settings decode");
    assert_eq!(settings.scan_schedule.frequency, "weekly");
    assert_eq!(settings.backup_schedule.hour, 20);
    assert_eq!(
        settings.web.as_ref().map(|w| w.breaches.as_str()),
        Some("https://qalaa.example/dashboard/breach")
    );
    let account: AccountStatus = serde_json::from_value(json["account"].clone()).expect("account decodes");
    assert!(account.linked && !account.remote_agent);
    assert_eq!(account.email.as_deref(), Some("me@example.com"));
    assert!(
        !json["account"].to_string().contains("never-shown"),
        "the token never reaches a client"
    );
    let updates: UpdateStatus = serde_json::from_value(json["updates"].clone()).expect("updates decode");
    assert_eq!(updates.update.state, "manual");
    assert_eq!(updates.update.reason.as_deref(), Some("download"));
    assert!(!updates.installs);
    let backup: BackupStatus = serde_json::from_value(json["backup"].clone()).expect("backup decodes");
    assert_eq!(backup.backups[0].name, "Qalaa-backup-20261129-200000.sbk");
    assert_eq!(backup.progress.as_ref().map(|p| p.files), Some(12));
    assert_eq!(backup.last_backup.as_ref().map(|b| b.files), Some(120));
    for (key, value) in [
        ("settings", serde_json::to_value(&settings)),
        ("account", serde_json::to_value(&account)),
        ("updates", serde_json::to_value(&updates)),
        ("backup", serde_json::to_value(&backup)),
    ] {
        assert_eq!(value.expect("encodes"), json[key], "{key} round-trips");
    }
}

#[test]
fn decodes_every_update_state() {
    use qalaa_ipc::UpdateState;
    for raw in [
        r#"{"state":"idle"}"#,
        r#"{"state":"none","checkedAt":"2026-01-01T00:00:00.000Z"}"#,
        r#"{"state":"downloading","percent":42.5}"#,
        r#"{"state":"ready","version":"2.0.0"}"#,
        r#"{"state":"error","message":"offline"}"#,
    ] {
        let state: UpdateState = serde_json::from_str(raw).expect(raw);
        let back: serde_json::Value = serde_json::to_value(&state).expect("encodes");
        assert_eq!(back, serde_json::from_str::<serde_json::Value>(raw).expect("json"), "{raw}");
    }
}

#[test]
fn monitor_fixture_decodes_and_round_trips() {
    use qalaa_ipc::{
        ConnectionRow, Listing, LogEntry, MonitorHistory, MonitorSample, MonitorStatus, ProcessInspection, ProcessRow, SecurityLog,
        ServiceDetails, ServiceRow,
    };
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/monitor.json")).expect("json");
    let status: MonitorStatus = serde_json::from_value(json["status"].clone()).expect("status");
    assert!(status.supports.suspend && status.history_available);
    assert_eq!(status.live[0].cpu.temperature, None, "unavailable stays unavailable");
    assert_eq!(status.live[0].network, None);
    let sample: MonitorSample = serde_json::from_value(json["sample"].clone()).expect("sample");
    assert_eq!(sample.gpus[0].utilization, None);
    assert_eq!(sample.network.as_ref().map(|n| n.rx_per_sec), Some(100.0));
    let history: MonitorHistory = serde_json::from_value(json["history"].clone()).expect("history");
    assert_eq!(history.points.len(), 1);
    let log: SecurityLog = serde_json::from_value(json["securityLog"].clone()).expect("log");
    assert_eq!(log.events[0].kind, "process");
    let processes: Listing<ProcessRow> = serde_json::from_value(json["processes"].clone()).expect("processes");
    assert!(processes.items.iter().find(|p| p.name == "systemd").is_some_and(|p| p.protected));
    assert!(processes.items.iter().find(|p| p.name == "editor").is_some_and(|p| !p.protected));
    let connections: Listing<ConnectionRow> = serde_json::from_value(json["connections"].clone()).expect("connections");
    assert_eq!(connections.items[0].state, "LISTEN");
    let services: Listing<ServiceRow> = serde_json::from_value(json["services"].clone()).expect("services");
    assert_eq!(services.items[0].name, "ssh.service");
    let details: ServiceDetails = serde_json::from_value(json["serviceDetails"].clone()).expect("details");
    assert_eq!(details.depends_on, vec!["network.target"]);
    let events: Listing<LogEntry> = serde_json::from_value(json["events"].clone()).expect("events");
    let security: Listing<LogEntry> = serde_json::from_value(json["securityEvents"].clone()).expect("security events");
    assert!(security.items[0].security && security.note.is_some());
    let unavailable: Listing<ConnectionRow> = serde_json::from_value(json["unavailable"].clone()).expect("unavailable");
    assert!(!unavailable.available && unavailable.items.is_empty());
    let inspect: ProcessInspection = serde_json::from_value(json["inspect"].clone()).expect("inspect");
    assert_eq!(inspect.signature.status, "package");
    for (key, value) in [
        ("status", serde_json::to_value(&status)),
        ("sample", serde_json::to_value(&sample)),
        ("history", serde_json::to_value(&history)),
        ("securityLog", serde_json::to_value(&log)),
        ("processes", serde_json::to_value(&processes)),
        ("connections", serde_json::to_value(&connections)),
        ("services", serde_json::to_value(&services)),
        ("serviceDetails", serde_json::to_value(&details)),
        ("events", serde_json::to_value(&events)),
        ("securityEvents", serde_json::to_value(&security)),
        ("unavailable", serde_json::to_value(&unavailable)),
        ("inspect", serde_json::to_value(&inspect)),
    ] {
        assert_eq!(
            numbers_as_f64(value.expect("encodes")),
            numbers_as_f64(json[key].clone()),
            "{key} round-trips"
        );
    }
}

/// JSON from the service writes 10, Rust's f64 writes 10.0: the same number.
fn numbers_as_f64(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Number(n) => n.as_f64().and_then(serde_json::Number::from_f64).map_or(Value::Null, Value::Number),
        Value::Array(items) => Value::Array(items.into_iter().map(numbers_as_f64).collect()),
        Value::Object(map) => Value::Object(map.into_iter().map(|(k, v)| (k, numbers_as_f64(v))).collect()),
        other => other,
    }
}

#[test]
fn tools_fixture_decodes_and_round_trips() {
    use qalaa_ipc::{FirewallStatus, JunkCleaned, JunkStatus, ShredPreview, ShredResult};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/tools.json")).expect("json");
    let junk: JunkStatus = serde_json::from_value(json["junk"].clone()).expect("junk");
    assert_eq!(junk.categories[0].id, "app-cache");
    let cleaned: JunkCleaned = serde_json::from_value(json["junkClean"].clone()).expect("junk clean");
    assert_eq!(cleaned.files, 1);
    let preview: ShredPreview = serde_json::from_value(json["shredCheck"].clone()).expect("shred check");
    assert!(preview.ticket.is_some());
    assert_eq!(preview.items[1].reason.as_deref(), Some("home"));
    let shred: ShredResult = serde_json::from_value(json["shred"].clone()).expect("shred");
    let firewall: FirewallStatus = serde_json::from_value(json["firewall"].clone()).expect("firewall");
    assert!(firewall.supported && firewall.listed);
    let unsupported: FirewallStatus = serde_json::from_value(json["firewallUnsupported"].clone()).expect("unsupported");
    assert!(!unsupported.supported);
    for (key, value) in [
        ("junk", serde_json::to_value(&junk)),
        ("junkClean", serde_json::to_value(&cleaned)),
        ("shredCheck", serde_json::to_value(&preview)),
        ("shred", serde_json::to_value(&shred)),
        ("firewall", serde_json::to_value(&firewall)),
        ("firewallUnsupported", serde_json::to_value(&unsupported)),
    ] {
        assert_eq!(value.expect("encodes"), json[key], "{key} round-trips");
    }
}

#[test]
fn utilities_fixture_decodes_and_round_trips() {
    use qalaa_ipc::{DuplicateReport, InstalledApps, ProcessCheck, SpaceReport};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/utilities.json")).expect("json");
    let space: SpaceReport = serde_json::from_value(json["space"].clone()).expect("space");
    assert_eq!(space.largest[0].size, 5000);
    assert!(!space.truncated);
    let dupes: DuplicateReport = serde_json::from_value(json["duplicates"].clone()).expect("duplicates");
    assert_eq!(dupes.groups[0].paths.len(), 2);
    let apps: InstalledApps = serde_json::from_value(json["apps"].clone()).expect("apps");
    assert_eq!(apps.apps[0].remove_hint, "sudo apt remove bash");
    let check: ProcessCheck = serde_json::from_value(json["processCheck"].clone()).expect("process check");
    assert_eq!(check.programs[0].verdict.as_deref(), Some("malicious"));
    assert_eq!(check.programs[1].verdict, None);
    let unsupported: ProcessCheck = serde_json::from_value(json["processCheckUnsupported"].clone()).expect("unsupported");
    assert!(!unsupported.supported);
    for (key, value) in [
        ("space", serde_json::to_value(&space)),
        ("duplicates", serde_json::to_value(&dupes)),
        ("apps", serde_json::to_value(&apps)),
        ("processCheck", serde_json::to_value(&check)),
        ("processCheckUnsupported", serde_json::to_value(&unsupported)),
    ] {
        assert_eq!(value.expect("encodes"), json[key], "{key} round-trips");
    }
}

#[test]
fn reports_fixture_decodes_and_round_trips() {
    use qalaa_ipc::{SavedExport, ScanHistory};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/reports.json")).expect("json");
    let history: ScanHistory = serde_json::from_value(json["history"].clone()).expect("history");
    assert_eq!(history.entries[0].verdict, "malicious");
    assert_eq!(history.threats, 1);
    let threats: ScanHistory = serde_json::from_value(json["threats"].clone()).expect("threats");
    assert_eq!(threats.entries.len(), 1);
    let saved: SavedExport = serde_json::from_value(json["export"].clone()).expect("export");
    assert!(!saved.signed);
    for (key, value) in [
        ("history", serde_json::to_value(&history)),
        ("threats", serde_json::to_value(&threats)),
        ("export", serde_json::to_value(&saved)),
    ] {
        assert_eq!(value.expect("encodes"), json[key], "{key} round-trips");
    }
}

#[test]
fn remote_fixture_decodes_and_round_trips() {
    use qalaa_ipc::RemoteStatus;
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/remote.json")).expect("json");
    for key in ["unlinked", "linked"] {
        let status: RemoteStatus = serde_json::from_value(json[key].clone()).expect(key);
        assert_eq!(serde_json::to_value(&status).expect("encodes"), json[key], "{key} round-trips");
    }
    let linked: RemoteStatus = serde_json::from_value(json["linked"].clone()).expect("linked");
    assert!(linked.linked && linked.running);
    assert!(linked.folders.iter().all(|f| !f.label.contains('/')));
    assert!(!linked.activity.is_empty());
}

#[test]
fn system_tools_fixture_decodes_and_round_trips() {
    use qalaa_ipc::{DnsAnswer, InterfaceList, StorageReport};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/system-tools.json")).expect("json");
    fn round<T: serde::de::DeserializeOwned + serde::Serialize>(json: &serde_json::Value, key: &str) -> T {
        let value: T = serde_json::from_value(json[key].clone()).expect(key);
        assert_eq!(serde_json::to_value(&value).expect("encodes"), json[key], "{key} round-trips");
        value
    }
    let storage: StorageReport = round(&json, "storage");
    assert!(storage.supported && storage.disks[0].kind == "ssd");
    let none: StorageReport = round(&json, "storageUnsupported");
    assert!(!none.supported && none.volumes.is_empty());
    let lookup: DnsAnswer = round(&json, "lookup");
    assert_eq!(lookup.mx[0].priority, 10);
    let reverse: DnsAnswer = round(&json, "reverse");
    assert_eq!(reverse.reverse, ["router.lan"]);
    let failed: DnsAnswer = round(&json, "lookupError");
    assert!(failed.error.is_some());
    let interfaces: InterfaceList = round(&json, "interfaces");
    assert_eq!(interfaces.interfaces[0].drops, Some(2));
    assert_eq!(json["silent"]["silentUntil"], "2026-12-04T12:00:00.000Z");
}

#[test]
fn startup_fixture_decodes_and_round_trips() {
    use qalaa_ipc::StartupStatus;
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/startup.json")).expect("json");
    for key in ["systemd", "autostart", "unsupported"] {
        let status: StartupStatus = serde_json::from_value(json[key].clone()).expect(key);
        assert_eq!(serde_json::to_value(&status).expect("encodes"), json[key], "{key} round-trips");
    }
    let systemd: StartupStatus = serde_json::from_value(json["systemd"].clone()).expect("systemd");
    assert!(systemd.enabled && systemd.restarts_after_crash);
    let unsupported: StartupStatus = serde_json::from_value(json["unsupported"].clone()).expect("unsupported");
    assert!(!unsupported.supported && unsupported.mechanism.is_none() && unsupported.reason.is_some());
}

#[test]
fn notifications_fixture_decodes_and_round_trips() {
    use qalaa_ipc::{Notice, NotificationStatus};
    let json: serde_json::Value = serde_json::from_str(include_str!("fixtures/notifications.json")).expect("json");
    let notices: Vec<Notice> = serde_json::from_value(json["notices"].clone()).expect("notices");
    assert_eq!(serde_json::to_value(&notices).expect("encodes"), json["notices"]);
    let status: NotificationStatus = serde_json::from_value(json["status"].clone()).expect("status");
    assert_eq!(serde_json::to_value(&status).expect("encodes"), json["status"]);
    assert_eq!(notices[0].kind, "threat_quarantined");
    assert_eq!(notices[0].severity, "critical");
    assert_eq!(status.last_delivery.as_ref().map(|d| d.outcome.as_str()), Some("delivered"));
    // Nothing that looks like a path leaves the service in a notice.
    assert!(notices
        .iter()
        .all(|n| !serde_json::to_string(&n.values).expect("json").contains('/')));
}
