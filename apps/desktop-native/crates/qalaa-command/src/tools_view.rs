//! The Tools page's view model: junk clean-up, the file shredder and program
//! blocking. Plain Rust with no window, tested directly.

use qalaa_ipc::{FirewallStatus, JunkCategory, ShredPreview, ShredResult};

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

/// An error from a tool, in the reader's language.
pub fn tools_error(code: &str, message: &str, lang: Lang) -> String {
    match code {
        "expired" | "not_confirmed" | "not_found" | "unsupported" | "caller_unverified" => t(lang, &format!("tools.err.{code}")).to_owned(),
        "failed" => fill(lang, "tools.err.failed", &[("message", message.to_owned())]),
        _ => message.to_owned(),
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
}
