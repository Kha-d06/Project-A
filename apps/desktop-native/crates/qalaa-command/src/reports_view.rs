//! The History & reports page's view model: the scan history and what an
//! export says after saving. Plain Rust with no window, tested directly.

use qalaa_ipc::{SavedExport, ScanHistory};

use crate::strings::{t, Lang};
use crate::tools_view::{InfoRowView, ListView};
use crate::view::bytes;

/// What can be exported, in the order the page shows them.
pub const EXPORT_KINDS: [&str; 6] = [
    "security",
    "inventory",
    "performance",
    "scan_history",
    "activity_log",
    "system_events",
];

/// The format choices, in the order of the page's list.
pub const FORMATS: [&str; 3] = ["html", "csv", "json"];

fn fill(lang: Lang, key: &str, pairs: &[(&str, String)]) -> String {
    let mut text = t(lang, key).to_owned();
    for (name, value) in pairs {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

/// "2026-12-04 09:00" from an ISO time; the text unchanged if it isn't one.
fn when(iso: &str) -> String {
    match (iso.get(..10), iso.get(11..16)) {
        (Some(day), Some(time)) if iso.as_bytes().get(10) == Some(&b'T') => format!("{day} {time}"),
        _ => iso.to_owned(),
    }
}

pub fn history_view(history: &ScanHistory, lang: Lang) -> ListView {
    let summary = if history.total == 0 {
        t(lang, "rep.history_empty").to_owned()
    } else {
        fill(
            lang,
            "rep.history_summary",
            &[("total", history.total.to_string()), ("threats", history.threats.to_string())],
        )
    };
    let rows = history
        .entries
        .iter()
        .map(|e| {
            let verdict = match t(lang, &format!("rep.verdict.{}", e.verdict)) {
                "?" => e.verdict.clone(),
                text => text.to_owned(),
            };
            let mut detail = vec![verdict];
            if !e.title.is_empty() {
                detail.push(e.title.clone());
            }
            detail.push(bytes(e.size));
            detail.push(when(&e.scanned_at));
            InfoRowView {
                title: e.path.clone(),
                detail: detail.join(" · "),
                heading: false,
                flagged: e.verdict == "malicious" || e.verdict == "suspicious",
            }
        })
        .collect();
    ListView { summary, rows }
}

/// Where the file went and its SHA-256, which only helps notice later changes.
pub fn saved_text(saved: &SavedExport, lang: Lang) -> String {
    format!(
        "{} {}",
        fill(lang, "rep.saved", &[("name", saved.name.clone()), ("folder", saved.folder.clone())]),
        fill(lang, "rep.sha", &[("sha", saved.sha256.clone())])
    )
}

/// An error from the reports service, in the reader's language.
pub fn reports_error(code: &str, message: &str, lang: Lang) -> String {
    match code {
        "unavailable" => t(lang, "rep.err.unavailable").to_owned(),
        _ => message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/reports.json")).expect("fixture")
    }

    #[test]
    fn history_rows_flag_threats_in_both_languages() {
        let history: ScanHistory = serde_json::from_value(fixture()["history"].clone()).expect("history");
        let view = history_view(&history, Lang::En);
        assert_eq!(view.summary, "2 files in the history; 1 with a threat.");
        assert_eq!(view.rows[0].title, "/home/me/Downloads/invoice.exe");
        assert_eq!(view.rows[0].detail, "Threat · Known ransomware · 4.0 KB · 2026-12-04 09:00");
        assert!(view.rows[0].flagged);
        assert_eq!(view.rows[1].detail, "No known threat · 12 B · 2026-12-04 08:00");
        assert!(!view.rows[1].flagged);
        let ar = history_view(&history, Lang::Ar);
        assert_ne!(ar.rows[0].detail, view.rows[0].detail);
        let empty = ScanHistory {
            entries: vec![],
            total: 0,
            threats: 0,
        };
        assert_eq!(history_view(&empty, Lang::En).summary, "Nothing scanned yet.");
    }

    #[test]
    fn a_saved_export_says_what_its_hash_does_not_prove() {
        let saved: SavedExport = serde_json::from_value(fixture()["export"].clone()).expect("export");
        let text = saved_text(&saved, Lang::En);
        assert!(text.starts_with("Saved qalaa-security-2026-12-04.html in /home/me/Documents/Qalaa."));
        assert!(text.contains("doesn't prove where the file came from"));
        assert!(!saved_text(&saved, Lang::Ar).contains("Saved"));
        assert_eq!(EXPORT_KINDS.len(), 6);
        assert_eq!(reports_error("bad_params", "Expected kind", Lang::En), "Expected kind");
    }
}
