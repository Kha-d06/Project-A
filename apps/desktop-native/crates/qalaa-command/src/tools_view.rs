//! The Tools page's view model: junk clean-up, the file shredder, program
//! blocking, disk space, duplicates, installed programs and the running-programs
//! check. Plain Rust with no window, tested directly.

use qalaa_ipc::{
    DnsAnswer, DuplicateReport, FirewallStatus, InstalledApp, InterfaceList, JunkCategory, ProcessCheck, ShredPreview, ShredResult,
    SpaceReport, StorageReport,
};

use crate::strings::{t, Lang};
use crate::view::bytes;

#[derive(Debug, Clone, PartialEq)]
pub struct JunkRowView {
    pub id: String,
    pub title: String,
    pub detail: String,
    /// Something to clean; empty categories can't be chosen.
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathRowView {
    pub path: String,
    pub detail: String,
    /// Refused: shown, but not destroyed.
    pub refused: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ShredView {
    pub rows: Vec<PathRowView>,
    /// "2 files (21 B) will be destroyed. This can't be undone.", or why nothing can be.
    pub summary: String,
    pub ticket: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FirewallView {
    pub supported: bool,
    pub blocked: Vec<String>,
    pub note: String,
}

fn fill(lang: Lang, key: &str, pairs: &[(&str, String)]) -> String {
    let mut text = t(lang, key).to_owned();
    for (name, value) in pairs {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

fn files_and_bytes(lang: Lang, files: u64, size: u64) -> String {
    fill(lang, "tools.files_bytes", &[("files", files.to_string()), ("bytes", bytes(size))])
}

pub fn junk_rows(categories: &[JunkCategory], lang: Lang) -> Vec<JunkRowView> {
    categories
        .iter()
        .map(|c| {
            let key = format!("tools.junk.{}", c.id);
            let title = match t(lang, &key) {
                "?" => c.label.clone(),
                text => text.to_owned(),
            };
            JunkRowView {
                id: c.id.clone(),
                title,
                detail: if c.files == 0 {
                    t(lang, "tools.junk_empty").to_owned()
                } else {
                    files_and_bytes(lang, c.files, c.bytes)
                },
                available: c.files > 0,
            }
        })
        .collect()
}

pub fn junk_cleaned_text(files: u64, size: u64, skipped: u64, lang: Lang) -> String {
    let mut text = fill(lang, "tools.junk_cleaned", &[("what", files_and_bytes(lang, files, size))]);
    if skipped > 0 {
        text.push(' ');
        text.push_str(&fill(lang, "tools.junk_skipped", &[("n", skipped.to_string())]));
    }
    text
}

pub fn shred_view(preview: &ShredPreview, lang: Lang) -> ShredView {
    let rows = preview
        .items
        .iter()
        .map(|item| {
            let detail = match &item.reason {
                Some(reason) => match t(lang, &format!("tools.refuse.{reason}")) {
                    "?" => item.refusal.clone().unwrap_or_default(),
                    text => text.to_owned(),
                },
                None if item.kind == "link" => t(lang, "tools.shred_link").to_owned(),
                None => {
                    let mut text = files_and_bytes(lang, item.files, item.bytes);
                    if item.partial {
                        text.push_str(t(lang, "tools.shred_partial"));
                    }
                    text
                }
            };
            PathRowView {
                path: item.path.clone(),
                detail,
                refused: item.reason.is_some(),
            }
        })
        .collect();
    let summary = if preview.ticket.is_some() {
        fill(
            lang,
            "tools.shred_summary",
            &[("what", files_and_bytes(lang, preview.files, preview.bytes))],
        )
    } else {
        t(lang, "tools.shred_nothing").to_owned()
    };
    ShredView {
        rows,
        summary,
        ticket: preview.ticket.clone(),
    }
}

pub fn shred_result_text(result: &ShredResult, lang: Lang) -> String {
    let mut text = fill(
        lang,
        "tools.shredded",
        &[("what", files_and_bytes(lang, result.files, result.bytes))],
    );
    if !result.refused.is_empty() {
        text.push(' ');
        text.push_str(&fill(lang, "tools.shred_refused", &[("paths", result.refused.join(", "))]));
    }
    text
}

pub fn firewall_view(status: &FirewallStatus, lang: Lang) -> FirewallView {
    let note = if !status.supported {
        t(lang, "tools.fw_unsupported").to_owned()
    } else if !status.listed {
        t(lang, "tools.fw_unlisted").to_owned()
    } else if status.blocked.is_empty() {
        t(lang, "tools.fw_none").to_owned()
    } else {
        String::new()
    };
    FirewallView {
        supported: status.supported,
        blocked: status.blocked.clone(),
        note,
    }
}

/// One line of a result list: a section heading, or an item with a detail line.
#[derive(Debug, Clone, PartialEq)]
pub struct InfoRowView {
    pub title: String,
    pub detail: String,
    pub heading: bool,
    /// Needs the person's attention (a threat or an unusual location).
    pub flagged: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListView {
    pub summary: String,
    pub rows: Vec<InfoRowView>,
}

/// At most this many installed programs are drawn; the filter narrows the rest.
pub const MAX_APPS: usize = 300;
const MAX_ROWS: usize = 50;
const MAX_DUPLICATE_SETS: usize = 100;

fn heading(title: String) -> InfoRowView {
    InfoRowView {
        title,
        detail: String::new(),
        heading: true,
        flagged: false,
    }
}

fn item(title: String, detail: String, flagged: bool) -> InfoRowView {
    InfoRowView {
        title,
        detail,
        heading: false,
        flagged,
    }
}

pub fn space_view(report: &SpaceReport, lang: Lang) -> ListView {
    let mut summary = fill(
        lang,
        "tools.space_summary",
        &[
            ("what", files_and_bytes(lang, report.files, report.bytes)),
            ("root", report.root.clone()),
        ],
    );
    if report.truncated {
        summary.push_str(t(lang, "tools.truncated"));
    }
    let mut rows = Vec::new();
    if !report.folders.is_empty() {
        rows.push(heading(t(lang, "tools.space_folders").to_owned()));
        rows.extend(
            report
                .folders
                .iter()
                .take(MAX_ROWS)
                .map(|f| item(f.path.clone(), bytes(f.size), false)),
        );
    }
    if !report.largest.is_empty() {
        rows.push(heading(t(lang, "tools.space_largest").to_owned()));
        rows.extend(
            report
                .largest
                .iter()
                .take(MAX_ROWS)
                .map(|f| item(f.path.clone(), bytes(f.size), false)),
        );
    }
    ListView { summary, rows }
}

pub fn duplicates_view(report: &DuplicateReport, lang: Lang) -> ListView {
    let mut summary = if report.groups.is_empty() {
        fill(lang, "tools.dupes_none", &[("root", report.root.clone())])
    } else {
        fill(
            lang,
            "tools.dupes_summary",
            &[
                ("n", report.groups.len().to_string()),
                ("root", report.root.clone()),
                ("bytes", bytes(report.wasted)),
            ],
        )
    };
    if report.truncated {
        summary.push_str(t(lang, "tools.truncated"));
    }
    let mut rows = Vec::new();
    for group in report.groups.iter().take(MAX_DUPLICATE_SETS) {
        rows.push(heading(fill(
            lang,
            "tools.dupe_group",
            &[("n", group.paths.len().to_string()), ("bytes", bytes(group.size))],
        )));
        rows.extend(group.paths.iter().map(|p| item(p.clone(), String::new(), false)));
    }
    ListView { summary, rows }
}

/// How to remove a program, in the reader's language. The service names the
/// system's own way: a package command, Windows Settings or the macOS Trash.
fn remove_hint(hint: &str, lang: Lang) -> String {
    if hint.starts_with("Settings") {
        t(lang, "tools.remove.windows").to_owned()
    } else if hint.starts_with("Drag") {
        t(lang, "tools.remove.mac").to_owned()
    } else {
        fill(lang, "tools.remove.command", &[("command", hint.to_owned())])
    }
}

pub fn apps_view(apps: &[InstalledApp], filter: &str, lang: Lang) -> ListView {
    if apps.is_empty() {
        return ListView {
            summary: t(lang, "tools.apps_none").to_owned(),
            rows: Vec::new(),
        };
    }
    let needle = filter.trim().to_lowercase();
    let matching: Vec<&InstalledApp> = apps
        .iter()
        .filter(|a| needle.is_empty() || a.name.to_lowercase().contains(&needle))
        .collect();
    let rows: Vec<InfoRowView> = matching
        .iter()
        .take(MAX_APPS)
        .map(|a| {
            let title = match &a.version {
                Some(v) => format!("{} {v}", a.name),
                None => a.name.clone(),
            };
            item(title, remove_hint(&a.remove_hint, lang), false)
        })
        .collect();
    let summary = fill(
        lang,
        "tools.apps_count",
        &[("shown", rows.len().to_string()), ("total", apps.len().to_string())],
    );
    ListView { summary, rows }
}

pub fn process_check_view(check: &ProcessCheck, lang: Lang) -> ListView {
    if !check.supported {
        return ListView {
            summary: t(lang, "tools.procs_unsupported").to_owned(),
            rows: Vec::new(),
        };
    }
    let mut flagged_count = 0;
    let rows: Vec<InfoRowView> = check
        .programs
        .iter()
        .map(|p| {
            let threat = matches!(p.verdict.as_deref(), Some("malicious" | "suspicious"));
            let flagged = threat || !p.concerns.is_empty();
            if flagged {
                flagged_count += 1;
            }
            let title_text = p.title.clone().unwrap_or_default();
            let mut parts = vec![match p.verdict.as_deref() {
                Some(v @ ("malicious" | "suspicious")) => fill(lang, &format!("tools.verdict.{v}"), &[("title", title_text)]),
                Some("no_known_threat") => t(lang, "tools.verdict.no_known_threat").to_owned(),
                _ => t(lang, "tools.verdict.unscanned").to_owned(),
            }];
            for concern in &p.concerns {
                match t(lang, &format!("tools.concern.{concern}")) {
                    "?" => parts.push(concern.clone()),
                    text => parts.push(text.to_owned()),
                }
            }
            item(format!("{} · {}", p.name, p.path), parts.join(" · "), flagged)
        })
        .collect();
    let mut summary = fill(
        lang,
        "tools.procs_summary",
        &[("n", check.programs.len().to_string()), ("flagged", flagged_count.to_string())],
    );
    if check.unreadable > 0 {
        summary.push_str(&fill(lang, "tools.procs_unreadable", &[("n", check.unreadable.to_string())]));
    }
    ListView { summary, rows }
}

/// An error from a tool, in the reader's language.
pub fn tools_error(code: &str, message: &str, lang: Lang) -> String {
    match code {
        "expired" | "not_confirmed" | "not_found" | "unsupported" | "caller_unverified" | "busy" => {
            t(lang, &format!("tools.err.{code}")).to_owned()
        }
        "failed" => fill(lang, "tools.err.failed", &[("message", message.to_owned())]),
        _ => message.to_owned(),
    }
}

/// Disks with their health, then volumes with their use (flagged at 90% full).
pub fn storage_view(report: &StorageReport, lang: Lang) -> ListView {
    if !report.supported {
        return ListView {
            summary: t(lang, "tools.storage_unsupported").to_owned(),
            rows: Vec::new(),
        };
    }
    let mut rows = vec![heading(t(lang, "tools.storage_disks").to_owned())];
    for disk in &report.disks {
        let mut parts = Vec::new();
        if let Some(text) = known(lang, &format!("tools.disk_kind.{}", disk.kind)) {
            parts.push(text);
        }
        if let Some(size) = disk.size_bytes {
            parts.push(bytes(size));
        }
        let health = known(lang, &format!("tools.disk_health.{}", disk.health)).unwrap_or_else(|| disk.health.clone());
        parts.push(match &disk.health_detail {
            Some(detail) => format!("{health} ({detail})"),
            None => health,
        });
        let title = match &disk.model {
            Some(model) => format!("{} · {model}", disk.name),
            None => disk.name.clone(),
        };
        rows.push(item(
            title,
            parts.join(" · "),
            matches!(disk.health.as_str(), "warning" | "failing"),
        ));
    }
    rows.push(heading(t(lang, "tools.storage_volumes").to_owned()));
    for volume in &report.volumes {
        let percent = (volume.used_bytes.saturating_mul(100)).checked_div(volume.size_bytes).unwrap_or(0);
        let mut parts = vec![fill(
            lang,
            "tools.volume_used",
            &[
                ("used", bytes(volume.used_bytes)),
                ("size", bytes(volume.size_bytes)),
                ("percent", percent.to_string()),
            ],
        )];
        if let Some(fs) = &volume.file_system {
            parts.insert(0, fs.clone());
        }
        if let Some(label) = &volume.label {
            parts.push(label.clone());
        }
        rows.push(item(volume.mount.clone(), parts.join(" · "), percent >= 90));
    }
    let summary = fill(
        lang,
        "tools.storage_summary",
        &[
            ("disks", report.disks.len().to_string()),
            ("volumes", report.volumes.len().to_string()),
        ],
    );
    ListView { summary, rows }
}

/// A translated word for a known value, or None for one this build doesn't know.
fn known(lang: Lang, key: &str) -> Option<String> {
    match t(lang, key) {
        "?" => None,
        text => Some(text.to_owned()),
    }
}

/// What a DNS lookup found: addresses with their kind, reverse names, mail servers, TXT records.
pub fn dns_view(answer: &DnsAnswer, lang: Lang) -> ListView {
    if let Some(error) = &answer.error {
        let summary = match error.as_str() {
            "That is not a host name or an IP address." => t(lang, "tools.dns_invalid").to_owned(),
            "No records found for that name." => t(lang, "tools.dns_none").to_owned(),
            other => other.to_owned(),
        };
        return ListView { summary, rows: Vec::new() };
    }
    let mut rows = Vec::new();
    for a in &answer.addresses {
        let mut detail = vec![format!("IPv{}", a.family)];
        if let Some(text) = a.class.as_deref().and_then(|c| known(lang, &format!("tools.ip_class.{c}"))) {
            detail.push(text);
        }
        rows.push(item(a.address.clone(), detail.join(" · "), false));
    }
    for name in &answer.reverse {
        rows.push(item(name.clone(), t(lang, "tools.dns_reverse").to_owned(), false));
    }
    for mx in &answer.mx {
        rows.push(item(
            mx.exchange.clone(),
            fill(lang, "tools.dns_mx", &[("priority", mx.priority.to_string())]),
            false,
        ));
    }
    for txt in &answer.txt {
        rows.push(item(txt.clone(), t(lang, "tools.dns_txt").to_owned(), false));
    }
    ListView {
        summary: fill(lang, "tools.dns_summary", &[("query", answer.query.clone())]),
        rows,
    }
}

/// Each interface's addresses and traffic; flagged when the system counted errors.
pub fn interfaces_view(list: &InterfaceList, lang: Lang) -> ListView {
    let rows = list
        .interfaces
        .iter()
        .map(|i| {
            let mut title = i.name.clone();
            if !i.addresses.is_empty() {
                title = format!("{title} · {}", i.addresses.join(", "));
            }
            let mut parts = Vec::new();
            if let (Some(rx), Some(tx)) = (i.rx_bytes, i.tx_bytes) {
                parts.push(fill(lang, "tools.if_traffic", &[("rx", bytes(rx)), ("tx", bytes(tx))]));
            }
            if let (Some(errors), Some(drops)) = (i.errors, i.drops) {
                parts.push(fill(
                    lang,
                    "tools.if_errors",
                    &[("errors", errors.to_string()), ("drops", drops.to_string())],
                ));
            }
            if let Some(mac) = &i.mac {
                parts.push(mac.clone());
            }
            item(title, parts.join(" · "), i.errors.unwrap_or(0) > 0)
        })
        .collect();
    ListView {
        summary: fill(lang, "tools.if_summary", &[("n", list.interfaces.len().to_string())]),
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_ipc::JunkStatus;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/tools.json")).expect("fixture")
    }

    #[test]
    fn junk_rows_in_both_languages() {
        let junk: JunkStatus = serde_json::from_value(fixture()["junk"].clone()).expect("junk");
        let rows = junk_rows(&junk.categories, Lang::En);
        assert_eq!(rows[0].title, "Application caches");
        assert_eq!(rows[0].detail, "1 files, 100 B");
        assert!(rows[0].available);
        assert_ne!(junk_rows(&junk.categories, Lang::Ar)[0].title, "Application caches");
        assert_eq!(
            junk_cleaned_text(3, 2048, 1, Lang::En),
            "Removed 3 files, 2.0 KB. 1 in use or changed were left alone."
        );
    }

    #[test]
    fn shred_preview_says_what_goes_and_what_is_refused() {
        let preview: ShredPreview = serde_json::from_value(fixture()["shredCheck"].clone()).expect("preview");
        let view = shred_view(&preview, Lang::En);
        assert_eq!(view.rows[0].detail, "1 files, 3 B");
        assert!(view.rows[1].refused);
        assert_eq!(view.rows[1].detail, "Your whole home folder can't be shredded.");
        assert_eq!(view.summary, "1 files, 3 B will be overwritten and deleted. This can't be undone.");
        assert!(view.ticket.is_some());
        let ar = shred_view(&preview, Lang::Ar);
        assert_ne!(ar.rows[1].detail, view.rows[1].detail);
        let result: ShredResult = serde_json::from_value(fixture()["shred"].clone()).expect("result");
        assert_eq!(shred_result_text(&result, Lang::En), "Shredded 1 files, 3 B.");
    }

    #[test]
    fn firewall_notes() {
        let json = fixture();
        let on: FirewallStatus = serde_json::from_value(json["firewall"].clone()).expect("firewall");
        assert_eq!(firewall_view(&on, Lang::En).blocked, vec!["/Applications/Tool.app"]);
        let off: FirewallStatus = serde_json::from_value(json["firewallUnsupported"].clone()).expect("off");
        assert!(firewall_view(&off, Lang::En).note.contains("ufw"));
        assert_eq!(
            tools_error("expired", "", Lang::En),
            "Check the files again before shredding: the check is valid for five minutes."
        );
    }

    fn utilities() -> serde_json::Value {
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/utilities.json")).expect("fixture")
    }

    #[test]
    fn space_and_duplicates_in_both_languages() {
        let json = utilities();
        let space: SpaceReport = serde_json::from_value(json["space"].clone()).expect("space");
        let view = space_view(&space, Lang::En);
        assert_eq!(view.summary, "5 files, 4.9 KB in /home/me/Stuff.");
        assert!(view.rows[0].heading);
        assert_eq!(view.rows[1].title, "/home/me/Stuff/Videos");
        assert_eq!(view.rows[1].detail, "4.9 KB");
        assert_ne!(space_view(&space, Lang::Ar).rows[0].title, view.rows[0].title);
        let dupes: DuplicateReport = serde_json::from_value(json["duplicates"].clone()).expect("dupes");
        let view = duplicates_view(&dupes, Lang::En);
        assert_eq!(
            view.summary,
            "1 sets of identical files in /home/me/Stuff. Keeping one copy of each would free 13 B."
        );
        assert_eq!(view.rows[0].title, "2 copies, 13 B each");
        assert_eq!(view.rows.len(), 3);
    }

    #[test]
    fn installed_programs_say_how_to_remove_them_and_filter() {
        let apps: qalaa_ipc::InstalledApps = serde_json::from_value(utilities()["apps"].clone()).expect("apps");
        let view = apps_view(&apps.apps, "", Lang::En);
        assert_eq!(view.rows[0].title, "bash 5.2");
        assert_eq!(view.rows[0].detail, "Remove with: sudo apt remove bash");
        assert_eq!(view.summary, "2 of 2 programs shown.");
        assert_eq!(apps_view(&apps.apps, "CUR", Lang::En).rows.len(), 1);
        let mac = [InstalledApp {
            name: "Tool".into(),
            version: None,
            remove_hint: "Drag the app to the Trash".into(),
        }];
        assert_ne!(
            apps_view(&mac, "", Lang::Ar).rows[0].detail,
            apps_view(&mac, "", Lang::En).rows[0].detail
        );
        assert_eq!(apps_view(&[], "", Lang::En).summary, "No installed programs could be listed.");
    }

    #[test]
    fn running_programs_flag_threats_and_odd_locations() {
        let json = utilities();
        let check: ProcessCheck = serde_json::from_value(json["processCheck"].clone()).expect("check");
        let view = process_check_view(&check, Lang::En);
        assert_eq!(view.summary, "2 programs checked; 2 need a look.");
        assert_eq!(view.rows[0].title, "bad · /opt/tools/bad");
        assert_eq!(view.rows[0].detail, "Known threat: Test signature · runs from a temporary folder");
        assert!(view.rows[1].detail.contains("deleted or replaced"));
        assert!(view.rows.iter().all(|r| r.flagged));
        let off: ProcessCheck = serde_json::from_value(json["processCheckUnsupported"].clone()).expect("off");
        assert!(process_check_view(&off, Lang::En).rows.is_empty());
        assert_eq!(
            tools_error("busy", "", Lang::En),
            "A folder is already being read. Wait for it to finish."
        );
    }

    #[test]
    fn storage_dns_and_interfaces_from_the_fixture() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/system-tools.json")).expect("fixture");
        let storage: StorageReport = serde_json::from_value(json["storage"].clone()).expect("storage");
        let view = storage_view(&storage, Lang::En);
        assert_eq!(view.summary, "1 disk(s), 1 volume(s).");
        assert!(view.rows[0].heading);
        assert_eq!(view.rows[1].title, "nvme0n1 · Example NVMe 512GB");
        assert!(view.rows[1].detail.starts_with("SSD · "));
        assert!(view.rows[1].detail.ends_with("Health not reported"));
        assert_eq!(view.rows[3].title, "/");
        assert!(view.rows[3].detail.contains("(40%)"));
        assert!(!view.rows[3].flagged);
        let none: StorageReport = serde_json::from_value(json["storageUnsupported"].clone()).expect("none");
        assert!(storage_view(&none, Lang::En).rows.is_empty());
        assert_ne!(storage_view(&storage, Lang::Ar).rows[1].detail, view.rows[1].detail);

        let lookup: DnsAnswer = serde_json::from_value(json["lookup"].clone()).expect("lookup");
        let dns = dns_view(&lookup, Lang::En);
        assert_eq!(dns.summary, "Records for qalaa.example:");
        assert_eq!(dns.rows[0].title, "203.0.113.10");
        assert_eq!(dns.rows[0].detail, "IPv4 · Documentation range");
        assert_eq!(dns.rows[1].detail, "Mail server, priority 10");
        let failed: DnsAnswer = serde_json::from_value(json["lookupError"].clone()).expect("error");
        assert_eq!(dns_view(&failed, Lang::En).summary, "That isn't a host name or an IP address.");
        assert_ne!(dns_view(&failed, Lang::Ar).summary, dns_view(&failed, Lang::En).summary);

        let interfaces: InterfaceList = serde_json::from_value(json["interfaces"].clone()).expect("interfaces");
        let ifs = interfaces_view(&interfaces, Lang::En);
        assert_eq!(ifs.rows[0].title, "eth0 · 192.168.1.20");
        assert!(ifs.rows[0].detail.contains("2 dropped"));
        assert!(!ifs.rows[0].flagged);
    }
}
