//! What the tray icon says: connected to the background service (and what
//! Home reports), still connecting, or the service isn't running.

use qalaa_ipc::{HomeModel, PostureState};

use crate::words::ui;
use crate::Lang;

#[derive(Debug, Clone, PartialEq)]
pub enum Connection {
    Connecting,
    Offline,
    Connected(Box<HomeModel>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayView {
    pub tooltip: String,
    /// "protected", "attention", "at_risk" or "offline": picks the icon.
    pub icon: &'static str,
    /// Actions that need the service are greyed out without it.
    pub actions_enabled: bool,
}

pub fn tray_view(connection: &Connection, lang: Lang) -> TrayView {
    match connection {
        Connection::Connecting => TrayView {
            tooltip: ui(lang, "connecting").into(),
            icon: "offline",
            actions_enabled: false,
        },
        Connection::Offline => TrayView {
            tooltip: ui(lang, "offline").into(),
            icon: "offline",
            actions_enabled: false,
        },
        Connection::Connected(home) => {
            let key = match home.state {
                PostureState::Protected => "protected",
                PostureState::Attention => "attention",
                PostureState::AtRisk => "at_risk",
            };
            TrayView {
                tooltip: format!("{} · {}", ui(lang, key), home.score),
                icon: key,
                actions_enabled: true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_the_service_reports_and_when_it_is_missing() {
        let json: serde_json::Value = serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/home.json")).expect("fixture");
        let home: HomeModel = serde_json::from_value(json).expect("home");
        let view = tray_view(&Connection::Connected(Box::new(home.clone())), Lang::En);
        assert!(view.actions_enabled);
        assert!(view.tooltip.starts_with("Qalaa: "));
        assert!(view.tooltip.ends_with(&home.score.to_string()));
        let off = tray_view(&Connection::Offline, Lang::Ar);
        assert_eq!((off.icon, off.actions_enabled), ("offline", false));
        assert_eq!(off.tooltip, "قلعة: خدمة الخلفية لا تعمل");
        assert!(!tray_view(&Connection::Connecting, Lang::En).actions_enabled);
    }
}
