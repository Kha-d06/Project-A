use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureState {
    Protected,
    Attention,
    AtRisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Attention,
    Off,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeCheck {
    pub id: String,
    pub status: CheckStatus,
    /// ISO 8601, or `None` when never checked.
    pub checked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Command {
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HomeAction {
    pub id: String,
    pub priority: u8,
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HomeToggle {
    pub key: String,
    pub on: bool,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeModel {
    pub score: u8,
    pub state: PostureState,
    pub checks: Vec<HomeCheck>,
    pub actions: Vec<HomeAction>,
    pub toggles: Vec<HomeToggle>,
    pub silent_until: Option<String>,
    pub generated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u32,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanTotals {
    pub scanned: u64,
    pub malicious: u64,
    pub suspicious: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Listener {
    pub key: String,
    pub port: u16,
    pub address: String,
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub exposed: bool,
    pub risk: Option<String>,
    pub fresh: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerStatus {
    pub listeners: Vec<Listener>,
    pub blocked_ports: Vec<u16>,
    pub can_block: bool,
    pub checked_at: Option<String>,
    /// Present after a block or unblock: what was changed.
    #[serde(default)]
    pub change: Option<String>,
}

/// A program that isn't expected to opened a credential file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialIncident {
    pub id: String,
    pub pid: u32,
    pub program: String,
    pub exe: String,
    /// "ssh_key", "env_file", "cloud_credentials" or "browser_secrets".
    pub credential: String,
    /// Shortened path, "~/.ssh/id_ed25519".
    pub file: String,
    pub at: String,
    /// "open", "suspended" or "terminated".
    pub state: String,
    /// "warning" or "high" (stealer pattern, wallets, keychains, system secrets).
    #[serde(default = "default_severity")]
    pub severity: String,
    /// "browser_key_and_secrets" when one program read a browser's key and its passwords or cookies.
    #[serde(default)]
    pub pattern: Option<String>,
}

fn default_severity() -> String {
    "warning".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialStatus {
    pub supported: bool,
    pub enabled: bool,
    /// "every_open", "polling" or "unavailable".
    pub mode: String,
    pub incidents: Vec<CredentialIncident>,
    pub trusted: Vec<String>,
}

/// One company in the data-broker opt-out checklist, with this person's progress.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokerRow {
    pub id: String,
    pub name: String,
    pub site: String,
    pub opt_out_url: String,
    pub verification: String,
    pub removal_days: u32,
    pub steps: Vec<String>,
    /// "todo", "requested", "removed" or "not_listed".
    pub state: String,
    pub at: Option<String>,
    pub recheck_due: bool,
    pub expected_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokerStatus {
    pub catalog_version: String,
    pub reviewed: Option<String>,
    pub note: String,
    pub brokers: Vec<BrokerRow>,
    pub done: u32,
    pub recheck_due: u32,
}

/// A newly started program matched a behaviour rule (Sigma-derived).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehaviourIncident {
    pub id: String,
    pub rule: String,
    /// English title from the rule; the interface uses its own translation where it has one.
    pub title: String,
    pub description: String,
    pub technique: String,
    /// "low", "medium", "high" or "critical".
    pub level: String,
    pub pid: u32,
    pub program: String,
    pub parent: String,
    /// Shortened, with passwords and tokens masked by the service.
    pub command_line: String,
    pub at: String,
    /// "open", "stopped" or "dismissed".
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehaviourCapability {
    /// "proc_poll", "ps_poll" or "unavailable".
    pub source: String,
    pub interval_ms: u64,
    pub sees_short_lived: bool,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehaviourStatus {
    pub enabled: bool,
    pub capability: BehaviourCapability,
    pub rules: u32,
    pub rules_version: String,
    pub incidents: Vec<BehaviourIncident>,
}

/// A file sent to the server's gVisor sandbox, and what it tried to do there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxRun {
    pub id: String,
    pub file: String,
    pub report_url: String,
    /// "queued", "running", "completed" or "failed".
    pub status: String,
    pub risk: Option<String>,
    /// Why there was no sandbox run (no sandbox on the server, a Windows program…).
    pub note: Option<String>,
    pub timed_out: bool,
    pub seconds: Option<f64>,
    pub dns_lookups: Vec<String>,
    pub web_requests: Vec<String>,
    pub direct_connections: Vec<String>,
    pub programs: Vec<String>,
    pub submitted_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxList {
    pub runs: Vec<SandboxRun>,
}

/// One scanned file, as listed (`scan.get`). Mirrors `ScanSummary` in core/scan-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub path: String,
    pub name: String,
    pub size: u64,
    /// "malicious", "suspicious", "no_known_threat" or "not_scanned".
    pub verdict: String,
    /// The most serious finding's title, or "".
    pub title: String,
    pub findings: u32,
    pub engines: Vec<String>,
    pub scanned_at: String,
    pub error: Option<String>,
    /// The quarantine item id when the file was moved there.
    pub quarantined: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scanned: u32,
    pub found: u32,
    pub current: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanLast {
    pub scanned: u32,
    pub malicious: u32,
    pub suspicious: u32,
    /// "quick" or "custom".
    pub kind: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanEngines {
    pub clamav: bool,
    pub native: bool,
    pub cloud: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStatus {
    pub scanning: bool,
    pub kind: Option<String>,
    pub progress: Option<ScanProgress>,
    pub last: Option<ScanLast>,
    pub results: Vec<ScanSummary>,
    pub watch_folders: Vec<String>,
    pub exclusions: Vec<String>,
    pub engines: ScanEngines,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// "critical", "high", "medium", "low" or "info".
    pub severity: String,
    pub rule: String,
    pub title: String,
    pub detail: String,
    /// For findings inside an archive: the member's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

/// One file's full result, for the file inspector (`scan.details`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDetails {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub verdict: String,
    pub findings: Vec<Finding>,
    pub engines: Vec<String>,
    pub scanned_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub quarantined: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeepFinding {
    pub area: String,
    pub item: String,
    /// "high", "medium" or "low".
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepCheck {
    pub findings: Vec<DeepFinding>,
    pub checked: Vec<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub name: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub verdict: String,
    pub reason: String,
    pub quarantined_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineList {
    pub items: Vec<QuarantineItem>,
}

/// Real-time protection (`protection.get`). Mirrors core/protection-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealtimeStatus {
    pub on: bool,
    pub folders: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RansomwareAlert {
    pub reasons: Vec<String>,
    pub examples: Vec<String>,
    pub at: String,
}

/// A process frozen for ransomware behaviour, waiting for the person to decide.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HaltedProcess {
    pub pid: u32,
    pub reason: String,
    pub files: u32,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RansomwareStatus {
    pub on: bool,
    pub decoys: bool,
    pub decoy_count: u32,
    pub folders: Vec<String>,
    pub last_alert: Option<RansomwareAlert>,
    pub halted: Vec<HaltedProcess>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OnAccessStatus {
    pub supported: bool,
    pub on: bool,
    /// "active", "inactive", "failed" or "absent" (the root helper's service).
    pub state: String,
    /// pkexec and systemd are there to install it.
    pub manageable: bool,
    /// This service is answering the helper.
    pub responder: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CfaStatus {
    pub supported: bool,
    /// "on", "off", "audit" or "unknown".
    pub state: String,
    pub folders: Vec<String>,
    pub allowed_apps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShellHook {
    pub shell: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TerminalStatus {
    pub supported: bool,
    pub command: Option<String>,
    pub shells: Vec<ShellHook>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionStatus {
    pub platform: String,
    pub realtime: RealtimeStatus,
    pub ransomware: RansomwareStatus,
    pub on_access: OnAccessStatus,
    pub cfa: Option<CfaStatus>,
    pub terminal: TerminalStatus,
    pub drives: DrivesStatus,
    pub system_watch: SystemWatchStatus,
    /// Malicious files found by automatic scans go to quarantine.
    pub auto_quarantine: bool,
}

/// Connected drives are always noted; `scan` says whether they are also scanned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrivesStatus {
    pub scan: bool,
}

/// Linux and macOS: program drop folders and startup locations are watched.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemWatchStatus {
    pub supported: bool,
    pub on: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WifiStatus {
    pub ssid: Option<String>,
    pub security: Option<String>,
    /// "open", "weak", "ok", "none" or "unknown".
    pub risk: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub name: String,
    pub current: Option<String>,
    pub available: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdatesStatus {
    pub count: u32,
    pub source: String,
    pub items: Vec<PendingUpdate>,
}

/// The slower checks (`protection.system`): `None` means the check couldn't run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemChecks {
    pub wifi: Option<WifiStatus>,
    pub updates: Option<UpdatesStatus>,
    pub checked_at: String,
}

/// A service found listening on a device. Mirrors engine/network/types.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetService {
    pub port: u16,
    pub name: String,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetDevice {
    /// Inventory key, for marking the device as known.
    pub key: String,
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    /// "router", "self" or "device".
    pub role: String,
    pub services: Vec<NetService>,
    pub trusted: bool,
    pub first_seen: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetFinding {
    /// "critical", "high", "medium", "low" or "info".
    pub severity: String,
    pub rule: String,
    pub title: String,
    pub detail: String,
    /// The device (IP) it's about, or `None` for the whole network.
    pub device: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortForward {
    pub external: u16,
    pub internal: String,
    pub protocol: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsServer {
    pub address: String,
    pub known: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouterInfo {
    pub ip: Option<String>,
    pub admin_http: bool,
    pub hint: Option<String>,
    pub port_forwards: Vec<PortForward>,
    pub upnp: bool,
    pub dns: Vec<DnsServer>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetWifi {
    pub ssid: Option<String>,
    pub risk: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkScan {
    pub started_at: String,
    pub finished_at: String,
    pub cidr: Option<String>,
    pub gateway: Option<String>,
    pub interface: Option<String>,
    pub wifi: Option<NetWifi>,
    pub devices: Vec<NetDevice>,
    pub router: Option<RouterInfo>,
    pub findings: Vec<NetFinding>,
    /// Which steps could run: "ok", "unsupported" or "unavailable" per step.
    pub capabilities: std::collections::BTreeMap<String, String>,
    pub new_devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoneDevice {
    pub key: String,
    pub ip: String,
    pub name: Option<String>,
}

/// What changed since the previous scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkChanges {
    pub compared_with: Option<String>,
    pub new_devices: Vec<String>,
    pub gone: Vec<GoneDevice>,
    pub new_risks: Vec<NetFinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkWatch {
    pub on: bool,
    pub every_hours: u32,
    pub next_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkProgress {
    pub done: u32,
    pub total: u32,
    pub phase: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub scanning: bool,
    pub progress: Option<NetworkProgress>,
    pub scan: Option<NetworkScan>,
    pub changes: Option<NetworkChanges>,
    pub watch: NetworkWatch,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialCheck {
    pub device: String,
    /// "http", "telnet" or "ftp" (with the port, as the service reports it).
    pub service: String,
    /// A factory default login was accepted.
    pub default_accepted: bool,
    pub user: Option<String>,
    pub tried: u32,
    pub stopped: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialChecks {
    pub ip: String,
    pub results: Vec<CredentialCheck>,
}

/// The WireGuard VPN (`vpn.get`). Mirrors core/vpn-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub platform: String,
    /// Linked to a Qalaa account (needed to set up a tunnel).
    pub linked: bool,
    /// A tunnel file is saved on this computer.
    pub saved: bool,
    /// "connected", "disconnected", "not_imported" or "unsupported".
    pub state: String,
    /// The kill switch and auto-connect can run here (Linux).
    pub guard_capable: bool,
    pub kill_switch: bool,
    pub allow_lan: bool,
    /// "full", "exclude" or "only".
    pub split_mode: String,
    pub split_cidrs: Vec<String>,
    pub auto_connect: bool,
    pub trusted: Vec<String>,
    pub auto_connected_on: Option<String>,
}

/// One posture check (`posture.get`). Mirrors engine/posture.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureCheck {
    pub id: String,
    pub title: String,
    /// "pass", "fail", "warn" or "unknown" (couldn't run; not counted in the score).
    pub status: String,
    pub detail: Option<String>,
    pub fix: Option<String>,
    /// Whole numbers in every engine check.
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureReport {
    /// `None` when no check could run.
    pub score: Option<u32>,
    pub checks: Vec<PostureCheck>,
    pub checked_at: String,
}

/// Firewall or disk encryption: "on", "off", "partial" or "unknown".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateDetail {
    pub state: String,
    pub detail: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub warnings: Vec<String>,
    pub is_new: bool,
    pub can_switch_off: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisabledStartup {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub method: String,
    pub data: std::collections::BTreeMap<String, String>,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileState {
    pub path: String,
    /// `None`: the file doesn't exist or can't be read.
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub mtime: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntegrityChange {
    pub path: String,
    /// "modified", "deleted" or "created".
    pub kind: String,
    pub before: FileState,
    pub after: FileState,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityState {
    pub paths: Vec<String>,
    pub baseline: std::collections::BTreeMap<String, FileState>,
    pub changes: Vec<IntegrityChange>,
    pub last_check: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbSummary {
    pub new_keyboards: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureStatus {
    pub posture: Option<PostureReport>,
    pub firewall: Option<StateDetail>,
    pub encryption: Option<StateDetail>,
    pub startup: Vec<StartupEntry>,
    pub disabled_startup: Vec<DisabledStartup>,
    pub startup_baseline_set: bool,
    pub integrity: IntegrityState,
    pub usb: UsbSummary,
    pub checking: bool,
}

/// The Privacy hub (`privacy.get`). Mirrors core/privacy-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrivacyLocks {
    pub supported: bool,
    /// "blocked", "allowed", "unknown" or "unsupported".
    pub camera: String,
    pub microphone: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrivacyWatch {
    pub on: bool,
    pub supported: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceInUse {
    /// "camera" or "microphone".
    pub device: String,
    pub app: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceUseEntry {
    pub at: String,
    pub device: String,
    pub app: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardArmed {
    pub kind: String,
    pub expires_at: String,
    pub remaining_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardStatus {
    pub supported: bool,
    pub enabled: bool,
    pub ttl_seconds: u32,
    pub armed: Option<ClipboardArmed>,
    /// Secrets Qalaa copies are kept out of the system's clipboard history and
    /// cloud clipboard (Windows). Absent from older services: treated as false.
    #[serde(default)]
    pub history_excluded: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebLinks {
    pub vault: String,
    pub aliases: String,
    pub brokers: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyStatus {
    pub platform: String,
    pub locks: PrivacyLocks,
    pub watch: PrivacyWatch,
    pub in_use: Vec<DeviceInUse>,
    pub log: Vec<DeviceUseEntry>,
    pub clipboard: Option<ClipboardStatus>,
    /// https links into the web dashboard; `None` when the server isn't on https.
    pub web: Option<WebLinks>,
}

/// The local IMAP inbox check (`mail.get`). Mirrors core/mail-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailAccount {
    pub host: String,
    pub port: u16,
    pub user: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailFinding {
    pub severity: String,
    pub title: String,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailResult {
    pub uid: u64,
    pub from: String,
    pub subject: String,
    pub date: Option<String>,
    /// "known_malicious", "suspicious", "no_known_threat" or "inconclusive".
    pub risk: String,
    pub summary: String,
    pub findings: Vec<MailFinding>,
    /// False when the link lookup couldn't reach the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links_checked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailStatus {
    pub account: Option<MailAccount>,
    pub watch: bool,
    pub checking: bool,
    pub has_password: bool,
    /// The password is in the system keychain (false: in memory until the service restarts).
    pub keychain: bool,
    pub last_check: Option<String>,
    pub last_error: Option<String>,
    pub results: Vec<MailResult>,
}

/// The browsing check (`browsing.get`). Mirrors core/browsing-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryBrowser {
    pub browser: String,
    pub profile: String,
    pub visits: u32,
    /// Why this profile couldn't be read (a locked file, say).
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryMatch {
    pub browser: String,
    pub profile: String,
    pub url: String,
    pub host: String,
    pub visited_at: Option<String>,
    /// "url" when the exact page is listed, "domain" when its domain is.
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryReport {
    pub checked_at: String,
    pub days: u32,
    pub browsers: Vec<HistoryBrowser>,
    pub matches: Vec<HistoryMatch>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserExtension {
    pub browser: String,
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub from_store: bool,
    pub enabled: bool,
    /// "high", "medium" or "low".
    pub risk: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionsReport {
    pub items: Vec<BrowserExtension>,
    pub checked_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowsingStatus {
    pub linked: bool,
    pub history: Option<HistoryReport>,
    pub extensions: Option<ExtensionsReport>,
    pub checking: bool,
}

/// A scan or backup schedule. Mirrors engine/schedule.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Schedule {
    /// "off", "daily" or "weekly".
    pub frequency: String,
    /// 0 = Sunday … 6 = Saturday (weekly schedules).
    pub day: u8,
    /// Local hour, 0–23.
    pub hour: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DashboardLinks {
    pub vault: String,
    pub groups: String,
    pub breaches: String,
    /// The public download page, where a newer version is installed from.
    pub download: String,
}

/// Preferences and schedules (`settings.get`). Mirrors core/settings-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub version: String,
    pub platform: String,
    pub server_url: String,
    pub cloud_lookup: bool,
    pub use_clamav: bool,
    /// "auto", "en" or "ar".
    pub language: String,
    /// "system", "light" or "dark".
    pub theme: String,
    pub device_name: String,
    pub allow_remote: bool,
    pub auto_update: bool,
    pub scan_schedule: Schedule,
    /// "quick" or "full".
    pub scheduled_scan_kind: String,
    pub backup_schedule: Schedule,
    pub backup_keep: u32,
    pub next_scan: Option<String>,
    pub next_backup: Option<String>,
    pub last_scheduled_scan: Option<String>,
    /// https links into the web dashboard; `None` when the server isn't on https.
    pub web: Option<DashboardLinks>,
}

/// The linked Qalaa account (`account.get`). Mirrors core/account-service.ts; never holds the token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStatus {
    pub linked: bool,
    pub email: Option<String>,
    pub server: Option<String>,
    /// Whether this host runs the remote-scan agent.
    pub remote_agent: bool,
    pub allow_remote: bool,
    pub last_contact: Option<String>,
    pub last_error: Option<String>,
}

/// engine/updates.ts UpdateState, flattened: `state` names the variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateState {
    /// "idle", "checking", "none", "available", "downloading", "ready", "manual" or "error".
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<f64>,
    /// For "manual": "download" (install from the release page) or "development".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// `updates.get`. Mirrors core/update-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStatus {
    pub version: String,
    pub auto_update: bool,
    pub update: UpdateState,
    /// A verified update is downloaded and can be installed now.
    pub can_install: bool,
    /// This host installs updates itself (false: it only reports them).
    pub installs: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupProgress {
    pub files: u64,
    pub bytes: u64,
    pub current: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastBackup {
    pub at: String,
    pub file: String,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupFile {
    pub name: String,
    pub bytes: u64,
    pub modified: String,
}

/// Encrypted backups (`backup.get`). Mirrors core/backup-service.ts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupStatus {
    pub folders: Vec<String>,
    pub destination: Option<String>,
    pub has_password: bool,
    /// The password is in the system keychain (false: this session only).
    pub keychain: bool,
    pub running: bool,
    pub progress: Option<BackupProgress>,
    pub last_backup: Option<LastBackup>,
    pub last_error: Option<String>,
    pub keep: u32,
    /// Backups in the destination, newest first.
    pub backups: Vec<BackupFile>,
}

/// The result of `backup.verify` or `backup.restore`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreSummary {
    pub files: u64,
    pub bytes: u64,
    pub created: String,
    pub skipped_in_backup: u64,
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_to: Option<String>,
}

// --- Monitor and process explorer (core/monitor-service.ts) -----------------------------

/// One live reading (`monitor.sample` events, `monitor.get` live). Mirrors engine/monitor.ts
/// `Snapshot`. A value the system doesn't give is `None`, never 0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorSample {
    pub at: String,
    pub cpu: CpuReading,
    pub memory: MemoryReading,
    pub swap: Option<MemoryReading>,
    pub disk: Option<DiskReading>,
    pub network: Option<NetworkReading>,
    pub gpus: Vec<GpuReading>,
    pub load: Option<Vec<f64>>,
    pub uptime_seconds: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CpuReading {
    /// Percent, all cores.
    pub total: f64,
    pub cores: Vec<f64>,
    pub speed_mhz: Vec<f64>,
    pub model: String,
    pub temperature: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryReading {
    pub total: f64,
    pub used: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskReading {
    pub read_per_sec: f64,
    pub write_per_sec: f64,
    pub iops: f64,
    pub used: Option<f64>,
    pub size: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkReading {
    pub rx_per_sec: f64,
    pub tx_per_sec: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuReading {
    pub name: String,
    pub utilization: Option<f64>,
    pub memory_used: Option<f64>,
    pub memory_total: Option<f64>,
    pub temperature: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorSupports {
    pub suspend: bool,
    pub service_control: bool,
    pub service_startup: bool,
    pub live_log: bool,
}

/// `monitor.get`, `monitor.start`, `monitor.stop`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorStatus {
    pub platform: String,
    pub sampling: bool,
    pub live: Vec<MonitorSample>,
    pub history_available: bool,
    pub supports: MonitorSupports,
}

/// A list the system may refuse: `available: false` is not the same as empty.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing<T> {
    pub available: bool,
    pub items: Vec<T>,
    pub checked_at: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// One minute-average point (`monitor.history`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryPoint {
    pub at: String,
    pub cpu: f64,
    pub memory: f64,
    pub rx: f64,
    pub tx: f64,
    pub read: f64,
    pub write: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorHistory {
    pub available: bool,
    pub hours: u32,
    pub points: Vec<HistoryPoint>,
}

/// Qalaa's own security log entry (`monitor.security_log`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityLogEntry {
    pub at: String,
    pub kind: String,
    /// info, warning or alert.
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityLog {
    pub available: bool,
    pub events: Vec<SecurityLogEntry>,
}

/// A process (`monitor.processes`). `protected`: part of the system or Qalaa, no actions offered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRow {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub user: Option<String>,
    pub threads: Option<u32>,
    pub handles: Option<u32>,
    pub memory_bytes: Option<f64>,
    pub state: Option<String>,
    pub protected: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// signed, unsigned, invalid, package or unknown.
    pub status: String,
    pub signer: Option<String>,
    pub detail: Option<String>,
}

/// `monitor.inspect`: a listed process's program file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInspection {
    pub pid: u32,
    pub path: String,
    pub sha256: Option<String>,
    pub signature: SignatureInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionRow {
    /// tcp or udp.
    pub protocol: String,
    pub local: String,
    pub remote: Option<String>,
    pub state: String,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceRow {
    pub name: String,
    pub description: String,
    /// running, stopped, failed or other.
    pub state: String,
    pub startup: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDetails {
    pub name: String,
    pub description: Option<String>,
    pub account: Option<String>,
    pub command: Option<String>,
    pub startup: Option<String>,
    pub depends_on: Vec<String>,
    pub required_by: Vec<String>,
}

/// A system log entry (`monitor.events`, `monitor.security_events`, `monitor.event`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub at: String,
    /// error, warning or info.
    pub level: String,
    pub source: String,
    pub message: String,
    pub security: bool,
}

// --- Tools (core/tools-service.ts) ------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JunkCategory {
    pub id: String,
    pub label: String,
    pub files: u64,
    pub bytes: u64,
}

/// `tools.junk`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JunkStatus {
    pub categories: Vec<JunkCategory>,
    pub checked_at: String,
}

/// `tools.junk_clean`: what was removed, and the categories measured again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JunkCleaned {
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub categories: Vec<JunkCategory>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShredItem {
    pub path: String,
    pub refusal: Option<String>,
    /// full_path, drive, home, system, missing or other.
    pub reason: Option<String>,
    /// file, folder, link, missing or other.
    pub kind: String,
    pub files: u64,
    pub bytes: u64,
    pub partial: bool,
}

/// `tools.shred_check`: what shredding would destroy, and the one-time ticket for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredPreview {
    pub items: Vec<ShredItem>,
    pub ticket: Option<String>,
    pub expires_at: Option<String>,
    pub files: u64,
    pub bytes: u64,
}

/// `tools.shred`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShredResult {
    pub files: u64,
    pub bytes: u64,
    pub refused: Vec<String>,
}

/// `tools.firewall`, `tools.firewall_block`, `tools.firewall_unblock`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub supported: bool,
    pub blocked: Vec<String>,
    /// False when the system's rule list couldn't be read.
    pub listed: bool,
}

/// A file and its size, in bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileSize {
    pub path: String,
    pub size: u64,
}

/// `tools.space`: what is using disk space under one folder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceReport {
    pub root: String,
    /// The largest files, biggest first.
    pub largest: Vec<FileSize>,
    /// Each file or folder directly in `root`, with everything under it added up.
    pub folders: Vec<FileSize>,
    pub files: u64,
    pub bytes: u64,
    /// The folder holds more files than were read.
    pub truncated: bool,
    pub checked_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash: String,
    pub size: u64,
    pub paths: Vec<String>,
    /// Space freed by keeping one copy.
    pub wasted: u64,
}

/// `tools.duplicates`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateReport {
    pub root: String,
    pub groups: Vec<DuplicateGroup>,
    pub wasted: u64,
    pub truncated: bool,
    pub checked_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub name: String,
    pub version: Option<String>,
    /// How to remove it with the system's own tools.
    pub remove_hint: String,
}

/// `tools.apps`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApps {
    pub apps: Vec<InstalledApp>,
    pub checked_at: String,
}

/// One running executable and every process running it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgramCheck {
    pub name: String,
    pub path: String,
    pub pids: Vec<u32>,
    /// temp_folder, downloads_folder, deleted_executable, memory_only or hidden_folder.
    pub concerns: Vec<String>,
    /// The scanner's verdict, or None when the file couldn't be read.
    pub verdict: Option<String>,
    pub title: Option<String>,
}

/// `tools.process_check`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessCheck {
    pub supported: bool,
    pub checked_at: String,
    pub programs: Vec<ProgramCheck>,
    /// Processes whose executable couldn't be read.
    pub unreadable: u64,
}

/// One scanned file in the history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryEntry {
    pub path: String,
    pub name: String,
    pub size: u64,
    /// malicious, suspicious, no_known_threat or not_scanned.
    pub verdict: String,
    /// The most serious finding, or the error; empty when there was nothing.
    pub title: String,
    pub sha256: Option<String>,
    pub scanned_at: String,
}

/// `reports.history`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanHistory {
    pub entries: Vec<ScanHistoryEntry>,
    pub total: u64,
    pub threats: u64,
}

/// `reports.export`: a file saved in Qalaa's export folder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedExport {
    pub path: String,
    pub folder: String,
    pub name: String,
    pub format: String,
    pub bytes: u64,
    /// SHA-256 of the file as saved: lets the person notice later changes; proves nothing about its origin.
    pub sha256: String,
    /// Always false: exports are ordinary files.
    pub signed: bool,
}

/// One thing the person's Qalaa account asked this computer to do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteActivity {
    pub at: String,
    pub message: String,
}

/// A folder the account can choose to scan: id and label only, never a path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteFolder {
    pub id: String,
    pub label: String,
}

/// `remote.get`: scans started from the person's Qalaa account.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteStatus {
    pub linked: bool,
    /// "Allow scans from my Qalaa account" (a setting).
    pub allowed: bool,
    pub running: bool,
    pub folders: Vec<RemoteFolder>,
    pub last_contact: Option<String>,
    pub last_error: Option<String>,
    /// Newest first.
    pub activity: Vec<RemoteActivity>,
}

/// `startup.get` / `startup.set`: starting the background service at login, read back from the
/// system (systemd user unit, XDG autostart, LaunchAgent, Task Scheduler or the Run key).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupStatus {
    pub supported: bool,
    /// systemd-user, xdg-autostart, launch-agent, task-scheduler or run-key; None where unsupported.
    pub mechanism: Option<String>,
    pub registered: bool,
    pub enabled: bool,
    /// The entry starts this installation.
    pub current: bool,
    /// The system restarts the service after a crash with this mechanism.
    pub restarts_after_crash: bool,
    pub reason: Option<String>,
}

/// A desktop notification the service decided to raise (`notify` event, `notifications.take`).
/// `values` hold only counts and short titles; the app writes the words.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub id: String,
    pub kind: String,
    /// critical, warning or info.
    pub severity: String,
    pub values: serde_json::Map<String, serde_json::Value>,
    pub at: String,
}

/// What the operating system said about the last notice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoticeDelivery {
    pub at: String,
    /// delivered, denied, unsupported or failed.
    pub outcome: String,
    pub detail: Option<String>,
}

/// `notifications.get` / `notifications.set` / `notifications.report`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationStatus {
    /// all, important or off.
    pub level: String,
    pub pending: u32,
    pub last_delivery: Option<NoticeDelivery>,
    pub suppressed: u32,
}

/// A physical disk (`tools.storage`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalDisk {
    pub name: String,
    pub model: Option<String>,
    /// ssd, hdd or unknown.
    pub kind: String,
    pub size_bytes: Option<u64>,
    /// ok, warning, failing or unknown (S.M.A.R.T. where the system reports it).
    pub health: String,
    pub health_detail: Option<String>,
}

/// A mounted volume (`tools.storage`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Volume {
    pub mount: String,
    pub device: Option<String>,
    pub file_system: Option<String>,
    pub size_bytes: u64,
    pub used_bytes: u64,
    pub label: Option<String>,
}

/// `tools.storage`: `supported` is false when the system tools it reads aren't there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReport {
    pub supported: bool,
    pub disks: Vec<PhysicalDisk>,
    pub volumes: Vec<Volume>,
    pub checked_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsAddress {
    pub address: String,
    /// 4 or 6.
    pub family: u8,
    /// loopback, private, link-local, carrier-nat, multicast, reserved, documentation, public or unspecified.
    pub class: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailServer {
    pub exchange: String,
    pub priority: u32,
}

/// `tools.dns_lookup`: a name's records, or an address's reverse names; `error` when there was nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub query: String,
    pub addresses: Vec<DnsAddress>,
    pub reverse: Vec<String>,
    pub mx: Vec<MailServer>,
    pub txt: Vec<String>,
    pub error: Option<String>,
}

/// One network interface; counters are None where the system doesn't report them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceStats {
    pub name: String,
    pub addresses: Vec<String>,
    pub mac: Option<String>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_packets: Option<u64>,
    pub tx_packets: Option<u64>,
    pub errors: Option<u64>,
    pub drops: Option<u64>,
}

/// `tools.interfaces`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceList {
    pub interfaces: Vec<InterfaceStats>,
    pub checked_at: String,
}
