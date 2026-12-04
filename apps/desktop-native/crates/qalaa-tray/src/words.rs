//! The words the tray shows: notification titles and bodies, menu items and
//! the icon's tooltip, in English and Arabic. A notice carries only counts
//! and short titles (see core/notification-service.ts), so nothing here can
//! show a path or a file's content.

use qalaa_ipc::Notice;

use crate::Lang;

fn value(notice: &Notice, key: &str) -> String {
    match notice.values.get(key) {
        Some(serde_json::Value::String(s)) => s.chars().take(80).collect(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// Title and body for a notice. Unknown kinds get a general line rather than nothing.
pub fn notice_text(notice: &Notice, lang: Lang) -> (String, String) {
    let v = |k: &str| value(notice, k);
    let (en_title, en_body, ar_title, ar_body): (&str, String, &str, String) = match notice.kind.as_str() {
        "threat_quarantined" => (
            "Threat moved to quarantine",
            "Qalaa found a harmful file and moved it to quarantine. Open Qalaa to see it.".into(),
            "نُقل تهديد إلى الحجر",
            "وجدت قلعة ملفًا ضارًا ونقلته إلى الحجر. افتح قلعة لرؤيته.".into(),
        ),
        "threat_found" => (
            "Possible threat found",
            "A file looks harmful. Open Qalaa to review it.".into(),
            "تهديد محتمل",
            "يبدو أن ملفًا ضار. افتح قلعة لمراجعته.".into(),
        ),
        "ransomware" => (
            "Ransomware-like activity",
            "Many files changed in a way ransomware does. Open Qalaa now.".into(),
            "نشاط يشبه برامج الفدية",
            "تغيّرت ملفات كثيرة بطريقة تشبه برامج الفدية. افتح قلعة الآن.".into(),
        ),
        "ransomware_halted" => (
            "Ransomware-like program stopped",
            "Qalaa paused a program that was changing many files. Open Qalaa to decide what to do.".into(),
            "أُوقف برنامج يشبه برامج الفدية",
            "أوقفت قلعة مؤقتًا برنامجًا كان يغيّر ملفات كثيرة. افتح قلعة لتقرر ما تفعل.".into(),
        ),
        "scan_threats" => (
            "Scan finished",
            format!("Threats found: {}. Files checked: {}.", v("threats"), v("scanned")),
            "انتهى الفحص",
            format!("التهديدات: {}. الملفات المفحوصة: {}.", v("threats"), v("scanned")),
        ),
        "scan_clean" => (
            "Scan finished",
            format!("No known threats. Files checked: {}.", v("scanned")),
            "انتهى الفحص",
            format!("لا تهديدات معروفة. الملفات المفحوصة: {}.", v("scanned")),
        ),
        "scan_failed" => (
            "Scheduled scan didn't finish",
            "Open Qalaa to see why and run it again.".into(),
            "لم يكتمل الفحص المجدول",
            "افتح قلعة لمعرفة السبب وتشغيله مرة أخرى.".into(),
        ),
        "backup_failed" => (
            "Backup didn't finish",
            "Open Qalaa to see why.".into(),
            "لم يكتمل النسخ الاحتياطي",
            "افتح قلعة لمعرفة السبب.".into(),
        ),
        "behaviour" => (
            "Suspicious program behaviour",
            "A program did something malware often does. Open Qalaa to review it.".into(),
            "سلوك برنامج مريب",
            "فعل برنامج شيئًا تفعله البرمجيات الخبيثة غالبًا. افتح قلعة لمراجعته.".into(),
        ),
        "keyboard" => (
            "New keyboard connected",
            "A new keyboard device was plugged in. If you didn't connect one, unplug it.".into(),
            "لوحة مفاتيح جديدة",
            "وُصلت لوحة مفاتيح جديدة. إن لم تكن أنت من وصلها فافصلها.".into(),
        ),
        "listener" => (
            "New program listening on the network",
            format!("Something started accepting connections on port {}.", v("port")),
            "برنامج جديد يستقبل اتصالات",
            format!("بدأ شيء يستقبل اتصالات على المنفذ {}.", v("port")),
        ),
        "removable" => (
            "Drive connected",
            if v("threats") == "0" || v("threats").is_empty() {
                "The drive was checked.".into()
            } else {
                format!("Threats found on the drive: {}.", v("threats"))
            },
            "وُصل قرص",
            if v("threats") == "0" || v("threats").is_empty() {
                "فُحص القرص.".into()
            } else {
                format!("التهديدات على القرص: {}.", v("threats"))
            },
        ),
        "startup_item" => (
            "New program set to start with your computer",
            "Open Qalaa to review it.".into(),
            "برنامج جديد يبدأ مع الحاسوب",
            "افتح قلعة لمراجعته.".into(),
        ),
        "integrity" => (
            "A protected file changed",
            "Open Qalaa to check whether you expected this.".into(),
            "تغيّر ملف محمي",
            "افتح قلعة لتتحقق إن كان هذا متوقعًا.".into(),
        ),
        "history" => (
            "Visited a dangerous site",
            format!("Visits to known dangerous sites: {}.", v("matches")),
            "زيارة موقع خطِر",
            format!("زيارات لمواقع خطرة معروفة: {}.", v("matches")),
        ),
        "mail" => (
            "Suspicious email",
            "Open Qalaa to see which message.".into(),
            "رسالة بريد مريبة",
            "افتح قلعة لمعرفة الرسالة.".into(),
        ),
        "network" => (
            "Something changed on your network",
            "Open Qalaa to review it.".into(),
            "تغيّر شيء في شبكتك",
            "افتح قلعة لمراجعته.".into(),
        ),
        "device_use" => (
            "Camera or microphone in use",
            "Open Qalaa to see which program.".into(),
            "الكاميرا أو الميكروفون قيد الاستخدام",
            "افتح قلعة لمعرفة البرنامج.".into(),
        ),
        "vpn" => (
            "VPN needs attention",
            "Open Qalaa to see what happened.".into(),
            "الشبكة الافتراضية تحتاج انتباهك",
            "افتح قلعة لمعرفة ما حدث.".into(),
        ),
        "update_available" => (
            "Qalaa update available",
            format!("Version {} is ready to install.", v("version")),
            "تحديث متاح لقلعة",
            format!("الإصدار {} جاهز للتثبيت.", v("version")),
        ),
        "update_installed" => (
            "Qalaa updated",
            format!("Version {} is installed.", v("version")),
            "حُدّثت قلعة",
            format!("ثُبّت الإصدار {}.", v("version")),
        ),
        "update_failed" => (
            "Update didn't install",
            format!("Version {} couldn't be installed. Your current version still works.", v("version")),
            "لم يُثبَّت التحديث",
            format!("تعذّر تثبيت الإصدار {}. الإصدار الحالي ما زال يعمل.", v("version")),
        ),
        "service_problem" => (
            "Part of Qalaa didn't start",
            "Open Qalaa to see what needs attention.".into(),
            "جزء من قلعة لم يبدأ",
            "افتح قلعة لمعرفة ما يحتاج انتباهك.".into(),
        ),
        "more_alerts" => (
            "More alerts",
            format!("More alerts: {}. Open Qalaa to see them all.", v("count")),
            "تنبيهات أخرى",
            format!("تنبيهات أخرى: {}. افتح قلعة لرؤيتها كلها.", v("count")),
        ),
        _ => (
            "Qalaa alert",
            "Open Qalaa to see what happened.".into(),
            "تنبيه من قلعة",
            "افتح قلعة لمعرفة ما حدث.".into(),
        ),
    };
    match lang {
        Lang::En => (en_title.to_owned(), en_body),
        Lang::Ar => (ar_title.to_owned(), ar_body),
    }
}

/// Menu and tooltip words.
pub fn ui(lang: Lang, key: &str) -> &'static str {
    let (en, ar) = match key {
        "open" => ("Open Qalaa", "فتح قلعة"),
        "scan" => ("Quick scan", "فحص سريع"),
        "protection" => ("Protection details", "تفاصيل الحماية"),
        "quit" => ("Close tray icon", "إغلاق أيقونة الشريط"),
        "protected" => ("Qalaa: protected", "قلعة: محمي"),
        "attention" => ("Qalaa: needs attention", "قلعة: يحتاج انتباهك"),
        "at_risk" => ("Qalaa: at risk", "قلعة: في خطر"),
        "connecting" => ("Qalaa: connecting to the background service…", "قلعة: جارٍ الاتصال بخدمة الخلفية…"),
        "offline" => ("Qalaa: background service not running", "قلعة: خدمة الخلفية لا تعمل"),
        "scan_started" => ("Quick scan started", "بدأ الفحص السريع"),
        "safepay_opened" => ("SafePay opened", "فُتح الدفع الآمن"),
        "safepay_refused" => ("SafePay didn't open", "لم يُفتح الدفع الآمن"),
        _ => ("Qalaa", "قلعة"),
    };
    match lang {
        Lang::En => en,
        Lang::Ar => ar,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(kind: &str, values: serde_json::Value) -> Notice {
        Notice {
            id: "n1".into(),
            kind: kind.into(),
            severity: "warning".into(),
            values: values.as_object().cloned().unwrap_or_default(),
            at: "2026-12-04T10:00:00.000Z".into(),
        }
    }

    #[test]
    fn every_kind_the_service_raises_has_words_in_both_languages() {
        // The kinds in core/notification-service.ts noticeFor() and flushFolded().
        let kinds = [
            "threat_quarantined",
            "threat_found",
            "ransomware",
            "ransomware_halted",
            "scan_threats",
            "scan_clean",
            "scan_failed",
            "backup_failed",
            "behaviour",
            "keyboard",
            "listener",
            "removable",
            "startup_item",
            "integrity",
            "history",
            "mail",
            "network",
            "device_use",
            "vpn",
            "update_available",
            "update_installed",
            "update_failed",
            "service_problem",
            "more_alerts",
        ];
        let general = notice_text(&notice("something_new", serde_json::json!({})), Lang::En);
        for kind in kinds {
            let en = notice_text(&notice(kind, serde_json::json!({})), Lang::En);
            let ar = notice_text(&notice(kind, serde_json::json!({})), Lang::Ar);
            assert_ne!(en, general, "{kind} has its own English words");
            assert!(
                ar.0.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c)),
                "{kind} has Arabic words"
            );
        }
    }

    #[test]
    fn fills_in_counts_and_never_claims_safety() {
        let (title, body) = notice_text(
            &notice("scan_threats", serde_json::json!({ "threats": 2, "scanned": 120 })),
            Lang::En,
        );
        assert_eq!(
            (title.as_str(), body.as_str()),
            ("Scan finished", "Threats found: 2. Files checked: 120.")
        );
        let (_, body) = notice_text(&notice("listener", serde_json::json!({ "port": 4444 })), Lang::Ar);
        assert!(body.contains("4444"));
        let (_, clean) = notice_text(&notice("scan_clean", serde_json::json!({ "scanned": 5 })), Lang::En);
        assert_eq!(clean, "No known threats. Files checked: 5.");
        for kind in ["scan_clean", "removable", "update_installed"] {
            let (t, b) = notice_text(&notice(kind, serde_json::json!({})), Lang::En);
            let all = format!("{t} {b}").to_lowercase();
            assert!(
                !all.contains("safe") && !all.contains("100%") && !all.contains("guarantee"),
                "{kind}: {all}"
            );
        }
    }

    #[test]
    fn menu_words_exist_in_both_languages() {
        for key in [
            "open",
            "scan",
            "protection",
            "quit",
            "protected",
            "attention",
            "at_risk",
            "connecting",
            "offline",
        ] {
            assert_ne!(ui(Lang::En, key), "Qalaa", "{key}");
            assert_ne!(ui(Lang::Ar, key), ui(Lang::En, key), "{key}");
        }
    }
}
