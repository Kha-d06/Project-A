//! The Monitor page's view model: live charts, history charts, processes,
//! services, connections and logs. Plain Rust with no window, tested directly.
//!
//! Charts are vector paths (`Path { commands }` in Slint) in a 100 × 40 box:
//! no browser engine and no image files. A reading the system doesn't give is
//! shown as "not available", never as zero.

use qalaa_ipc::{
    ConnectionRow, HistoryPoint, Listing, LogEntry, MonitorHistory, MonitorSample, MonitorStatus, ProcessInspection, ProcessRow,
    SecurityLog, ServiceRow,
};

use crate::strings::{t, Lang};
use crate::view::bytes;

/// The chart box: x 0..100 (oldest to newest), y 0..40 (top is the maximum).
pub const CHART_W: f64 = 100.0;
pub const CHART_H: f64 = 40.0;
/// The process list shows at most this many rows; the filter narrows it.
pub const MAX_PROCESSES: usize = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct ChartView {
    pub title: String,
    /// The latest value in words, or "not available".
    pub value: String,
    /// SVG-style path commands, or "" when there is nothing to draw.
    pub path: String,
    /// A second line (write / upload), or "".
    pub path2: String,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessView {
    pub pid: u32,
    pub name: String,
    pub detail: String,
    pub protected: bool,
    pub can_inspect: bool,
    pub confirm_end: String,
    pub confirm_suspend: String,
    pub confirm_resume: String,
    pub suspended: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceView {
    pub name: String,
    pub detail: String,
    pub running: bool,
    pub enabled: bool,
    pub confirm_stop: String,
    pub confirm_restart: String,
    pub confirm_disable: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LineView {
    pub title: String,
    pub detail: String,
    /// "alert", "warning" or "info".
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListView<T> {
    pub rows: Vec<T>,
    /// Why the list is empty or shortened, or "".
    pub note: String,
}

fn fill(lang: Lang, key: &str, pairs: &[(&str, String)]) -> String {
    let mut text = t(lang, key).to_owned();
    for (name, value) in pairs {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

fn pct(value: f64) -> String {
    format!("{:.0}", value.round())
}

fn rate(per_sec: f64) -> String {
    format!("{}/s", bytes(per_sec.max(0.0) as u64))
}

/// A line through `values` scaled to `max` (at least 1), oldest on the left.
pub fn spark_path(values: &[f64], max: f64) -> String {
    let finite: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if finite.is_empty() {
        return String::new();
    }
    let max = max.max(1.0);
    let step = if finite.len() > 1 {
        CHART_W / (finite.len() - 1) as f64
    } else {
        0.0
    };
    let mut out = String::new();
    for (i, v) in finite.iter().enumerate() {
        let x = i as f64 * step;
        let y = CHART_H - (v.clamp(0.0, max) / max) * CHART_H;
        out.push_str(if i == 0 { "M " } else { " L " });
        out.push_str(&format!("{x:.1} {y:.1}"));
    }
    if finite.len() == 1 {
        out.push_str(&format!(
            " L {CHART_W:.1} {:.1}",
            CHART_H - (finite[0].clamp(0.0, max) / max) * CHART_H
        ));
    }
    out
}

fn peak(values: &[f64]) -> f64 {
    values.iter().copied().fold(0.0, f64::max)
}

fn duration(lang: Lang, seconds: f64) -> String {
    let s = seconds.max(0.0) as u64;
    let (d, h, m) = (s / 86_400, (s % 86_400) / 3600, (s % 3600) / 60);
    if d > 0 {
        fill(lang, "mon.days_hours", &[("d", d.to_string()), ("h", h.to_string())])
    } else {
        fill(lang, "mon.hours_minutes", &[("h", h.to_string()), ("m", m.to_string())])
    }
}

/// The live charts from the readings so far (oldest first).
pub fn live_charts(samples: &[MonitorSample], lang: Lang) -> Vec<ChartView> {
    let na = || t(lang, "mon.unavailable").to_owned();
    let Some(last) = samples.last() else {
        return vec![ChartView {
            title: t(lang, "mon.cpu").into(),
            value: t(lang, "mon.waiting").into(),
            path: String::new(),
            path2: String::new(),
            available: false,
        }];
    };
    let mut charts = Vec::new();
    let cpu: Vec<f64> = samples.iter().map(|s| s.cpu.total).collect();
    let temp = last
        .cpu
        .temperature
        .map(|c| fill(lang, "mon.temp", &[("c", format!("{c:.0}"))]))
        .unwrap_or_default();
    charts.push(ChartView {
        title: t(lang, "mon.cpu").into(),
        value: fill(
            lang,
            "mon.cpu_value",
            &[
                ("pct", pct(last.cpu.total)),
                ("cores", last.cpu.cores.len().to_string()),
                ("temp", temp),
            ],
        ),
        path: spark_path(&cpu, 100.0),
        path2: String::new(),
        available: true,
    });
    let mem: Vec<f64> = samples
        .iter()
        .map(|s| {
            if s.memory.total > 0.0 {
                s.memory.used / s.memory.total * 100.0
            } else {
                0.0
            }
        })
        .collect();
    charts.push(ChartView {
        title: t(lang, "mon.memory").into(),
        value: if last.memory.total > 0.0 {
            fill(
                lang,
                "mon.mem_value",
                &[
                    ("used", bytes(last.memory.used as u64)),
                    ("total", bytes(last.memory.total as u64)),
                    ("pct", pct(last.memory.used / last.memory.total * 100.0)),
                ],
            )
        } else {
            na()
        },
        path: spark_path(&mem, 100.0),
        path2: String::new(),
        available: last.memory.total > 0.0,
    });
    // Disk and network: either a reading on every sample, or "not available" (never a line at 0).
    let disk: Vec<(f64, f64)> = samples
        .iter()
        .filter_map(|s| s.disk.as_ref().map(|d| (d.read_per_sec, d.write_per_sec)))
        .collect();
    charts.push(match &last.disk {
        Some(d) => {
            let reads: Vec<f64> = disk.iter().map(|v| v.0).collect();
            let writes: Vec<f64> = disk.iter().map(|v| v.1).collect();
            let max = peak(&reads).max(peak(&writes));
            ChartView {
                title: t(lang, "mon.disk").into(),
                value: fill(
                    lang,
                    "mon.disk_value",
                    &[("read", rate(d.read_per_sec)), ("write", rate(d.write_per_sec))],
                ),
                path: spark_path(&reads, max),
                path2: spark_path(&writes, max),
                available: true,
            }
        }
        None => ChartView {
            title: t(lang, "mon.disk").into(),
            value: na(),
            path: String::new(),
            path2: String::new(),
            available: false,
        },
    });
    let net: Vec<(f64, f64)> = samples
        .iter()
        .filter_map(|s| s.network.as_ref().map(|n| (n.rx_per_sec, n.tx_per_sec)))
        .collect();
    charts.push(match &last.network {
        Some(n) => {
            let rx: Vec<f64> = net.iter().map(|v| v.0).collect();
            let tx: Vec<f64> = net.iter().map(|v| v.1).collect();
            let max = peak(&rx).max(peak(&tx));
            ChartView {
                title: t(lang, "mon.network").into(),
                value: fill(lang, "mon.net_value", &[("rx", rate(n.rx_per_sec)), ("tx", rate(n.tx_per_sec))]),
                path: spark_path(&rx, max),
                path2: spark_path(&tx, max),
                available: true,
            }
        }
        None => ChartView {
            title: t(lang, "mon.network").into(),
            value: na(),
            path: String::new(),
            path2: String::new(),
            available: false,
        },
    });
    for (i, gpu) in last.gpus.iter().enumerate() {
        let series: Vec<f64> = samples.iter().filter_map(|s| s.gpus.get(i).and_then(|g| g.utilization)).collect();
        let value = match (gpu.utilization, gpu.memory_used, gpu.memory_total) {
            (Some(u), Some(used), Some(total)) => format!("{}% · {} / {} MB", pct(u), used.round(), total.round()),
            (Some(u), _, _) => format!("{}%", pct(u)),
            _ => na(),
        };
        charts.push(ChartView {
            title: format!("{} · {}", t(lang, "mon.gpu"), gpu.name),
            value,
            path: spark_path(&series, 100.0),
            path2: String::new(),
            available: gpu.utilization.is_some(),
        });
    }
    charts
}

/// One line under the live charts: uptime, load and swap.
pub fn live_summary(samples: &[MonitorSample], lang: Lang) -> String {
    let Some(last) = samples.last() else { return String::new() };
    let mut parts = vec![fill(lang, "mon.uptime", &[("time", duration(lang, last.uptime_seconds))])];
    if let Some(load) = &last.load {
        parts.push(fill(
            lang,
            "mon.load",
            &[("load", load.iter().map(|l| format!("{l:.2}")).collect::<Vec<_>>().join(" "))],
        ));
    }
    if let Some(swap) = &last.swap {
        if swap.total > 0.0 {
            parts.push(fill(
                lang,
                "mon.swap",
                &[("used", bytes(swap.used as u64)), ("total", bytes(swap.total as u64))],
            ));
        }
    }
    parts.join(" · ")
}

/// History charts for the chosen period.
pub fn history_charts(history: &MonitorHistory, lang: Lang) -> ListView<ChartView> {
    if !history.available {
        return ListView {
            rows: Vec::new(),
            note: t(lang, "mon.hist_unavailable").into(),
        };
    }
    if history.points.is_empty() {
        return ListView {
            rows: Vec::new(),
            note: t(lang, "mon.hist_empty").into(),
        };
    }
    let col = |f: fn(&HistoryPoint) -> f64| history.points.iter().map(f).collect::<Vec<f64>>();
    let avg = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let (cpu, mem) = (col(|p| p.cpu), col(|p| p.memory));
    let (rx, tx, read, write) = (col(|p| p.rx), col(|p| p.tx), col(|p| p.read), col(|p| p.write));
    let pct_chart = |key: &str, v: &[f64]| ChartView {
        title: t(lang, key).into(),
        value: fill(lang, "mon.avg_peak_pct", &[("avg", pct(avg(v))), ("peak", pct(peak(v)))]),
        path: spark_path(v, 100.0),
        path2: String::new(),
        available: true,
    };
    let pair_chart = |key: &str, a: &[f64], b: &[f64]| ChartView {
        title: t(lang, key).into(),
        value: fill(
            lang,
            "mon.avg_peak_rate",
            &[("avg", rate(avg(a) + avg(b))), ("peak", rate(peak(a).max(peak(b))))],
        ),
        path: spark_path(a, peak(a).max(peak(b))),
        path2: spark_path(b, peak(a).max(peak(b))),
        available: true,
    };
    ListView {
        rows: vec![
            pct_chart("mon.cpu", &cpu),
            pct_chart("mon.memory", &mem),
            pair_chart("mon.disk", &read, &write),
            pair_chart("mon.network", &rx, &tx),
        ],
        note: fill(lang, "mon.hist_points", &[("n", history.points.len().to_string())]),
    }
}

fn unavailable_note<T>(listing: &Listing<T>, lang: Lang) -> Option<String> {
    if !listing.available {
        let base = t(lang, "mon.list_unavailable").to_owned();
        return Some(match &listing.note {
            Some(n) if !n.is_empty() => format!("{base} {n}"),
            _ => base,
        });
    }
    if listing.items.is_empty() {
        return Some(t(lang, "mon.none").into());
    }
    None
}

/// Processes, largest memory first, filtered by name, command or PID.
pub fn processes_view(listing: &Listing<ProcessRow>, filter: &str, suspended: &[u32], lang: Lang) -> ListView<ProcessView> {
    if let Some(note) = unavailable_note(listing, lang) {
        return ListView { rows: Vec::new(), note };
    }
    let needle = filter.trim().to_lowercase();
    let mut items: Vec<&ProcessRow> = listing
        .items
        .iter()
        .filter(|p| {
            needle.is_empty()
                || p.name.to_lowercase().contains(&needle)
                || p.pid.to_string() == needle
                || p.command_line.as_deref().is_some_and(|c| c.to_lowercase().contains(&needle))
        })
        .collect();
    items.sort_by(|a, b| {
        b.memory_bytes
            .unwrap_or(-1.0)
            .total_cmp(&a.memory_bytes.unwrap_or(-1.0))
            .then(a.pid.cmp(&b.pid))
    });
    let total = items.len();
    let rows = items
        .into_iter()
        .take(MAX_PROCESSES)
        .map(|p| {
            let names = [("name", p.name.clone()), ("pid", p.pid.to_string())];
            let mut detail = vec![format!("PID {}", p.pid)];
            detail.push(
                p.memory_bytes
                    .map_or_else(|| t(lang, "mon.unavailable").to_owned(), |m| bytes(m as u64)),
            );
            if let Some(user) = &p.user {
                detail.push(user.clone());
            }
            if let Some(threads) = p.threads {
                detail.push(fill(lang, "mon.threads", &[("n", threads.to_string())]));
            }
            if let Some(path) = &p.path {
                detail.push(path.clone());
            }
            ProcessView {
                pid: p.pid,
                name: p.name.clone(),
                detail: detail.join(" · "),
                protected: p.protected,
                can_inspect: p.path.is_some(),
                confirm_end: fill(lang, "mon.confirm_end", &names),
                confirm_suspend: fill(lang, "mon.confirm_suspend", &names),
                confirm_resume: fill(lang, "mon.confirm_resume", &names),
                suspended: suspended.contains(&p.pid) || p.state.as_deref() == Some("T"),
            }
        })
        .collect::<Vec<_>>();
    let note = if total == 0 {
        t(lang, "mon.no_match").to_owned()
    } else if total > rows.len() {
        fill(
            lang,
            "mon.showing",
            &[("shown", rows.len().to_string()), ("total", total.to_string())],
        )
    } else {
        String::new()
    };
    ListView { rows, note }
}

pub fn inspection_text(inspection: &ProcessInspection, lang: Lang) -> String {
    let signer = inspection.signature.signer.clone().unwrap_or_default();
    let signature = match inspection.signature.status.as_str() {
        "signed" => fill(lang, "mon.sig.signed", &[("signer", signer)]),
        "unsigned" => t(lang, "mon.sig.unsigned").to_owned(),
        "invalid" => t(lang, "mon.sig.invalid").to_owned(),
        "package" => fill(lang, "mon.sig.package", &[("signer", signer)]),
        _ => t(lang, "mon.sig.unknown").to_owned(),
    };
    fill(
        lang,
        "mon.inspect",
        &[
            ("pid", inspection.pid.to_string()),
            ("path", inspection.path.clone()),
            (
                "sha",
                inspection.sha256.clone().unwrap_or_else(|| t(lang, "mon.unavailable").to_owned()),
            ),
            ("sig", signature),
        ],
    )
}

pub fn services_view(listing: &Listing<ServiceRow>, filter: &str, lang: Lang) -> ListView<ServiceView> {
    if let Some(note) = unavailable_note(listing, lang) {
        return ListView { rows: Vec::new(), note };
    }
    let needle = filter.trim().to_lowercase();
    let mut items: Vec<&ServiceRow> = listing
        .items
        .iter()
        .filter(|s| needle.is_empty() || s.name.to_lowercase().contains(&needle) || s.description.to_lowercase().contains(&needle))
        .collect();
    // Failed first, then running, then the rest; by name within each.
    let rank = |s: &ServiceRow| match s.state.as_str() {
        "failed" => 0,
        "running" => 1,
        _ => 2,
    };
    items.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.name.cmp(&b.name)));
    let rows: Vec<ServiceView> = items
        .into_iter()
        .map(|s| {
            let state = t(
                lang,
                &format!(
                    "mon.svc.{}",
                    if ["running", "stopped", "failed"].contains(&s.state.as_str()) {
                        s.state.as_str()
                    } else {
                        "other"
                    }
                ),
            );
            let mut detail = vec![state.to_owned()];
            if let Some(startup) = &s.startup {
                detail.push(fill(lang, "mon.startup", &[("value", startup.clone())]));
            }
            if !s.description.is_empty() && s.description != s.name {
                detail.push(s.description.clone());
            }
            let name = [("name", s.name.clone())];
            ServiceView {
                name: s.name.clone(),
                detail: detail.join(" · "),
                running: s.state == "running",
                enabled: s.startup.as_deref().is_some_and(|v| {
                    let v = v.to_lowercase();
                    v.starts_with("enabled") || v == "auto" || v == "automatic" || v == "boot" || v == "system"
                }),
                confirm_stop: fill(lang, "mon.confirm_stop", &name),
                confirm_restart: fill(lang, "mon.confirm_restart", &name),
                confirm_disable: fill(lang, "mon.confirm_disable", &name),
            }
        })
        .collect();
    let note = if rows.is_empty() {
        t(lang, "mon.no_match").to_owned()
    } else {
        String::new()
    };
    ListView { rows, note }
}

pub fn connections_view(listing: &Listing<ConnectionRow>, filter: &str, lang: Lang) -> ListView<LineView> {
    if let Some(note) = unavailable_note(listing, lang) {
        return ListView { rows: Vec::new(), note };
    }
    let needle = filter.trim().to_lowercase();
    let mut items: Vec<&ConnectionRow> = listing
        .items
        .iter()
        .filter(|c| {
            needle.is_empty()
                || c.process.as_deref().is_some_and(|p| p.to_lowercase().contains(&needle))
                || c.local.contains(&needle)
                || c.remote.as_deref().is_some_and(|r| r.contains(&needle))
        })
        .collect();
    // Connections out first, then listening ports.
    items.sort_by_key(|c| (c.remote.is_none(), c.process.clone().unwrap_or_default()));
    let rows: Vec<LineView> = items
        .into_iter()
        .take(500)
        .map(|c| {
            let who = match (&c.process, c.pid) {
                (Some(p), Some(pid)) => format!("{p} (PID {pid})"),
                (Some(p), None) => p.clone(),
                _ => t(lang, "mon.unknown_program").to_owned(),
            };
            let route = match &c.remote {
                Some(r) => format!("{} {} → {r}", c.protocol.to_uppercase(), c.local),
                None => format!("{} {}", c.protocol.to_uppercase(), c.local),
            };
            LineView {
                title: who,
                detail: format!("{route} · {}", c.state),
                severity: if c.remote.is_none() { "info".into() } else { "warning".into() },
            }
        })
        .collect();
    let note = if rows.is_empty() {
        t(lang, "mon.no_match").to_owned()
    } else {
        String::new()
    };
    ListView { rows, note }
}

fn log_line(e: &LogEntry) -> LineView {
    LineView {
        title: e.message.chars().take(300).collect(),
        detail: format!("{} · {}", e.at.replace('T', " ").chars().take(19).collect::<String>(), e.source),
        severity: match e.level.as_str() {
            "error" => "alert".into(),
            "warning" => "warning".into(),
            _ => "info".into(),
        },
    }
}

/// System log entries, newest first; `live` are entries that arrived while the page was open.
pub fn events_view(listing: &Listing<LogEntry>, live: &[LogEntry], lang: Lang) -> ListView<LineView> {
    let mut entries: Vec<&LogEntry> = live.iter().chain(listing.items.iter()).collect();
    entries.sort_by(|a, b| b.at.cmp(&a.at));
    entries.dedup_by(|a, b| a.at == b.at && a.message == b.message);
    if entries.is_empty() {
        if let Some(note) = unavailable_note(listing, lang) {
            return ListView { rows: Vec::new(), note };
        }
    }
    let note = match &listing.note {
        Some(n) if !n.is_empty() => n.clone(),
        _ if !listing.available => t(lang, "mon.list_unavailable").to_owned(),
        _ => String::new(),
    };
    ListView {
        rows: entries.into_iter().take(500).map(log_line).collect(),
        note,
    }
}

/// Qalaa's own log: what it blocked, changed or was told to do.
pub fn security_log_view(log: &SecurityLog, lang: Lang) -> ListView<LineView> {
    if !log.available {
        return ListView {
            rows: Vec::new(),
            note: t(lang, "mon.hist_unavailable").into(),
        };
    }
    if log.events.is_empty() {
        return ListView {
            rows: Vec::new(),
            note: t(lang, "mon.none").into(),
        };
    }
    ListView {
        rows: log
            .events
            .iter()
            .map(|e| LineView {
                title: e.message.clone(),
                detail: format!("{} · {}", e.at.replace('T', " ").chars().take(19).collect::<String>(), e.kind),
                severity: e.level.clone(),
            })
            .collect(),
        note: String::new(),
    }
}

/// An error from a process or service change, in the reader's language.
pub fn monitor_error(code: &str, message: &str, lang: Lang) -> String {
    match code {
        "not_allowed" | "changed" | "not_found" | "unsupported" => t(lang, &format!("mon.err.{code}")).to_owned(),
        "failed" => fill(lang, "mon.err.failed", &[("message", message.to_owned())]),
        _ => message.to_owned(),
    }
}

/// Which history period each button asks for.
pub const HISTORY_HOURS: [u32; 3] = [1, 24, 168];

pub fn supports_text(status: &MonitorStatus, lang: Lang) -> String {
    let mut notes = Vec::new();
    if !status.supports.service_control {
        notes.push(t(lang, "mon.err.unsupported"));
    }
    if !status.history_available {
        notes.push(t(lang, "mon.hist_unavailable"));
    }
    notes.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../../qalaa-ipc/tests/fixtures/monitor.json")).expect("fixture")
    }

    #[test]
    fn spark_paths_fit_the_box() {
        assert_eq!(spark_path(&[], 100.0), "");
        assert_eq!(spark_path(&[50.0], 100.0), "M 0.0 20.0 L 100.0 20.0");
        assert_eq!(spark_path(&[0.0, 100.0, 200.0], 100.0), "M 0.0 40.0 L 50.0 0.0 L 100.0 0.0");
        assert_eq!(spark_path(&[f64::NAN, 1.0], 0.0), "M 0.0 0.0 L 100.0 0.0");
    }

    #[test]
    fn live_charts_show_unavailable_not_zero() {
        let json = fixture();
        let status: MonitorStatus = serde_json::from_value(json["status"].clone()).expect("status");
        let charts = live_charts(&status.live, Lang::En);
        assert_eq!(charts[0].value, "13% · 2 cores");
        assert_eq!(charts[1].value, "1.9 GB of 7.5 GB (25%)");
        assert_eq!(charts[3].value, "Not available");
        assert!(!charts[3].available && charts[3].path.is_empty());
        let sample: MonitorSample = serde_json::from_value(json["sample"].clone()).expect("sample");
        let charts = live_charts(&[sample.clone(), sample], Lang::En);
        assert_eq!(charts[3].value, "Down 100 B/s · up 50 B/s");
        assert_eq!(charts[4].title, "Graphics · GPU");
        assert!(!charts[4].available, "no utilisation reading");
        assert_eq!(live_charts(&[], Lang::En)[0].value, "Waiting for the first reading…");
        assert_eq!(live_summary(&status.live, Lang::En), "Up 1 h 0 min · Load 0.50 0.40 0.30");
    }

    #[test]
    fn processes_are_sorted_filtered_and_protected() {
        let listing: Listing<ProcessRow> = serde_json::from_value(fixture()["processes"].clone()).expect("processes");
        let all = processes_view(&listing, "", &[], Lang::En);
        assert!(all.rows.iter().any(|p| p.name == "systemd" && p.protected));
        let editor = processes_view(&listing, "edit", &[], Lang::En);
        assert_eq!(editor.rows.len(), 1);
        assert_eq!(editor.rows[0].confirm_end, "End editor (PID 500)? Anything unsaved in it is lost.");
        assert!(editor.rows[0].can_inspect);
        assert!(processes_view(&listing, "500", &[500], Lang::En).rows[0].suspended);
        assert_eq!(processes_view(&listing, "nothing-like-this", &[], Lang::En).note, "No matches.");
        let none = Listing::<ProcessRow> {
            available: false,
            items: vec![],
            checked_at: String::new(),
            note: None,
        };
        assert!(processes_view(&none, "", &[], Lang::En)
            .note
            .starts_with("This system didn't provide"));
    }

    #[test]
    fn services_connections_and_logs() {
        let json = fixture();
        let services: Listing<ServiceRow> = serde_json::from_value(json["services"].clone()).expect("services");
        let view = services_view(&services, "", Lang::En);
        assert!(view.rows[0].running && view.rows[0].enabled);
        assert_eq!(view.rows[0].detail, "Running · Starts: enabled · OpenSSH server");
        let connections: Listing<ConnectionRow> = serde_json::from_value(json["connections"].clone()).expect("connections");
        let view = connections_view(&connections, "", Lang::En);
        assert_eq!(view.rows[0].title, "postgres (PID 700)");
        assert_eq!(view.rows[0].detail, "TCP 127.0.0.1:5432 · LISTEN");
        let events: Listing<LogEntry> = serde_json::from_value(json["securityEvents"].clone()).expect("events");
        let view = events_view(&events, &[], Lang::En);
        assert_eq!(view.rows[0].title, "Failed password for invalid user admin");
        assert_eq!(view.note, "Run as administrator to read the Windows security log.");
        let log: SecurityLog = serde_json::from_value(json["securityLog"].clone()).expect("log");
        assert_eq!(security_log_view(&log, Lang::En).rows[0].title, "Ended editor (PID 500)");
        let history: MonitorHistory = serde_json::from_value(json["history"].clone()).expect("history");
        let charts = history_charts(&history, Lang::En);
        assert_eq!(charts.rows[0].value, "Average 11%, peak 11%");
        let none = MonitorHistory {
            available: false,
            hours: 24,
            points: vec![],
        };
        assert_eq!(history_charts(&none, Lang::En).note, "The local history couldn't be opened.");
        let inspection: ProcessInspection = serde_json::from_value(json["inspect"].clone()).expect("inspect");
        assert!(inspection_text(&inspection, Lang::En).contains("From the system package editor (dpkg)"));
        assert_eq!(
            monitor_error("failed", "Request dismissed", Lang::En),
            "The system didn't make the change: Request dismissed"
        );
        assert_ne!(
            monitor_error("not_allowed", "x", Lang::Ar),
            monitor_error("not_allowed", "x", Lang::En)
        );
    }
}
