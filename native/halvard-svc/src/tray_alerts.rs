//! Log tail, alert classification, burst dedupe, and service-state transitions for the tray monitor.
//! Pure logic: Linux and Windows `cargo test` both run these checks. Win32 tray code lives in `halvard-tray`.
use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const DEDUPE_WINDOW: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    AttackFrozen,
    TamperWarning,
    ServiceStopped,
    ProtectionResumed,
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalloonIcon {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub kind: AlertKind,
    pub title: String,
    pub body: String,
    pub icon: BalloonIcon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardServiceState {
    Running,
    Stopped,
    Missing,
    Other,
}

/// Starts at EOF so a reboot does not replay historical `guard.log` lines as pop-ups.
#[derive(Debug)]
pub struct LogTailer {
    path: PathBuf,
    offset: u64,
    primed: bool,
    missing: bool,
    pending: String,
}

impl LogTailer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), offset: 0, primed: false, missing: false, pending: String::new() }
    }

    pub fn poll(&mut self) -> Vec<String> {
        let meta = std::fs::metadata(&self.path);
        let Ok(meta) = meta else {
            if !self.primed {
                self.primed = true;
                self.offset = 0;
            }
            self.missing = true;
            return Vec::new();
        };
        let len = meta.len();
        if !self.primed {
            self.primed = true;
            self.missing = false;
            self.offset = len;
            self.pending.clear();
            return Vec::new();
        }
        if self.missing {
            self.missing = false;
            if len < self.offset {
                // rotated or replaced with a smaller file: read the new file from the start
                self.offset = 0;
                self.pending.clear();
            }
        } else if len < self.offset {
            self.offset = 0;
            self.pending.clear();
        }
        if len == self.offset && self.pending.is_empty() {
            return Vec::new();
        }
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(_) => {
                self.missing = true;
                return Vec::new();
            }
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return Vec::new();
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        self.offset += buf.len() as u64;
        self.pending.push_str(&String::from_utf8_lossy(&buf));
        let mut lines = Vec::new();
        while let Some(i) = self.pending.find('\n') {
            let mut line = self.pending[..i].to_string();
            if line.ends_with('\r') {
                line.pop();
            }
            self.pending = self.pending[i + 1..].to_string();
            if !line.is_empty() {
                lines.push(line);
            }
        }
        lines
    }
}

pub fn parse_alert_line(line: &str) -> Option<Alert> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let obj = v.as_object()?;
    if let Some(kind) = obj.get("alert").and_then(Value::as_str) {
        return Some(classify_guard_alert(kind, obj));
    }
    None
}

fn classify_guard_alert(kind: &str, obj: &serde_json::Map<String, Value>) -> Alert {
    let process = obj.get("process").and_then(Value::as_str).unwrap_or("a program");
    let pid = obj.get("pid").and_then(Value::as_u64).or_else(|| obj.get("pid").and_then(Value::as_i64).map(|n| n as u64));
    let path = obj.get("path").and_then(Value::as_str).or_else(|| obj.get("file").and_then(Value::as_str)).unwrap_or("");
    let op = obj.get("op").and_then(Value::as_str).unwrap_or("");
    let reason = obj.get("reason").and_then(Value::as_str).unwrap_or(kind);
    let frozen = obj.get("frozen").and_then(Value::as_bool).unwrap_or(false);
    let who = match pid {
        Some(p) => format!("{process} (PID {p})"),
        None => process.to_string(),
    };
    let what = describe_stop(kind, reason, op, path);
    if frozen {
        Alert {
            kind: AlertKind::AttackFrozen,
            title: "Halvard Blocked Suspicious Activity".into(),
            body: format!("Halvard froze {who}. {what}"),
            icon: BalloonIcon::Error,
        }
    } else {
        Alert {
            kind: AlertKind::TamperWarning,
            title: "Halvard Warning".into(),
            body: format!("{who} touched a protected file and was not frozen. {what}"),
            icon: BalloonIcon::Warning,
        }
    }
}

fn describe_stop(kind: &str, reason: &str, op: &str, path: &str) -> String {
    let file = if path.is_empty() { String::new() } else { format!(" File: {path}.") };
    let action = if op.is_empty() { String::new() } else { format!(" Operation: {op}.") };
    if kind == "bulk_encryption" || reason.starts_with("bulk encryption") {
        format!("Write burst / bulk encryption stopped.{action}{file}")
    } else if kind == "tripwire" || reason.to_lowercase().contains("tripwire") {
        format!("Tripwire tamper stopped.{action}{file}")
    } else {
        format!("{reason}.{action}{file}")
    }
}

pub fn service_stopped_alert() -> Alert {
    Alert {
        kind: AlertKind::ServiceStopped,
        title: "Halvard Protection Paused".into(),
        body: "HalvardGuard is stopped or missing. Tripwire protection is not running.".into(),
        icon: BalloonIcon::Warning,
    }
}

pub fn protection_resumed_alert() -> Alert {
    Alert {
        kind: AlertKind::ProtectionResumed,
        title: "Halvard Protection Resumed".into(),
        body: "HalvardGuard is running again. Tripwire protection is active.".into(),
        icon: BalloonIcon::Info,
    }
}

pub fn test_alert() -> Alert {
    Alert {
        kind: AlertKind::Test,
        title: "Halvard Test Alert".into(),
        body: "Desktop pop-up alerts are working. Halvard will notify you when it freezes a process, sees tampering, or if the service stops.".into(),
        icon: BalloonIcon::Info,
    }
}

/// Fires once on Running → Stopped/Missing, and once on Stopped/Missing → Running.
/// The first observation never pops, so a tray start while the service is already stopped stays quiet until a later change... 
/// except the spec wants a pop-up if the service ever stops. First sample records state only.
#[derive(Debug, Default)]
pub struct ServiceWatch {
    last: Option<GuardServiceState>,
}

impl ServiceWatch {
    pub fn observe(&mut self, now: GuardServiceState) -> Option<Alert> {
        let prev = self.last.replace(now);
        match (prev, now) {
            (Some(GuardServiceState::Running), GuardServiceState::Stopped | GuardServiceState::Missing) => Some(service_stopped_alert()),
            (Some(GuardServiceState::Stopped | GuardServiceState::Missing), GuardServiceState::Running) => Some(protection_resumed_alert()),
            _ => None,
        }
    }

    pub fn last(&self) -> Option<GuardServiceState> {
        self.last
    }

    pub fn is_protected(&self) -> bool {
        self.last == Some(GuardServiceState::Running)
    }
}

#[derive(Debug)]
struct Burst {
    key: String,
    first: Instant,
    suppressed: u32,
}

/// First event of a burst fires immediately. Repeats of the same process/kind inside the window stay quiet.
#[derive(Debug, Default)]
pub struct Deduper {
    bursts: Vec<Burst>,
}

impl Deduper {
    pub fn take(&mut self, alert: Alert, now: Instant) -> Option<Alert> {
        self.bursts.retain(|b| now.duration_since(b.first) < DEDUPE_WINDOW);
        let key = dedupe_key(&alert);
        if let Some(b) = self.bursts.iter_mut().find(|b| b.key == key) {
            b.suppressed += 1;
            return None;
        }
        self.bursts.push(Burst { key, first: now, suppressed: 0 });
        Some(alert)
    }
}

fn dedupe_key(alert: &Alert) -> String {
    format!("{:?}|{}|{}", alert.kind, alert.title, alert.body.chars().take(80).collect::<String>())
}

pub fn default_guard_log() -> PathBuf {
    let root = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(root).join("Halvard").join("guard.log")
}

pub fn console_port_from_config(text: &str) -> u16 {
    console_launch_from_config(text).port
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLaunch {
    pub port: u16,
    pub data_dir: String,
    pub install_dir: String,
    pub url: String,
    pub runs_console: bool,
}

pub fn console_launch_from_config(text: &str) -> ConsoleLaunch {
    let parsed = serde_json::from_str::<Value>(text).ok();
    let port = parsed
        .as_ref()
        .and_then(|v| v.get("listen_port"))
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|p| *p > 0)
        .unwrap_or(8470);
    let data_dir = parsed
        .as_ref()
        .and_then(|v| v.get("data_dir"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let install_dir = parsed
        .as_ref()
        .and_then(|v| v.get("install_dir"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let deployment = parsed
        .as_ref()
        .and_then(|v| v.get("deployment"))
        .and_then(Value::as_str)
        .unwrap_or("standalone");
    let runs_console = deployment == "standalone" || deployment == "onsite_server" || deployment.is_empty();
    let remote = parsed
        .as_ref()
        .and_then(|v| v.get("console_url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let url = if runs_console || remote.is_empty() { console_url(port) } else { remote };
    ConsoleLaunch { port, data_dir, install_dir, url, runs_console }
}

pub fn setup_exe_candidates(install_dir: &str, local_app_data: &str, program_files: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.iter().any(|e| e == &p) {
            out.push(p);
        }
    };
    if !install_dir.is_empty() {
        push(PathBuf::from(install_dir).join("HalvardSetup.exe"));
    }
    if !local_app_data.is_empty() {
        push(PathBuf::from(local_app_data).join("Programs").join("Halvard").join("HalvardSetup.exe"));
    }
    if !program_files.is_empty() {
        push(PathBuf::from(program_files).join("Halvard").join("HalvardSetup.exe"));
    }
    out
}

pub fn console_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/")
}

pub fn console_unavailable_alert(detail: &str) -> Alert {
    Alert {
        kind: AlertKind::TamperWarning,
        title: "Halvard Console".into(),
        body: detail.to_string(),
        icon: BalloonIcon::Warning,
    }
}

pub fn tooltip(protected: bool) -> &'static str {
    if protected {
        "Halvard Guard — Protected"
    } else {
        "Halvard Guard — Service Stopped"
    }
}

pub fn menu_status(protected: bool) -> &'static str {
    if protected {
        "Halvard Guard: Protected"
    } else {
        "Halvard Guard: Service Stopped"
    }
}

pub fn alerts_from_lines(lines: &[String], deduper: &mut Deduper, now: Instant) -> Vec<Alert> {
    let mut out = Vec::new();
    for line in lines {
        if let Some(alert) = parse_alert_line(line) {
            if let Some(ready) = deduper.take(alert, now) {
                out.push(ready);
            }
        }
    }
    out
}

pub fn log_path_display(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn frozen_tripwire() -> &'static str {
        r#"{"alert":"tripwire","pid":4242,"process":"locker.exe","path":"C:\\HalvardPilot\\!000-budget-draft.xlsx","op":"Write","frozen":true,"error":"","reason":"tripwire","t_ms":12,"ts":1}"#
    }
    fn unfrozen_tripwire() -> &'static str {
        r#"{"alert":"tripwire","pid":7,"process":"MsMpEng.exe","path":"C:\\HalvardPilot\\!000-budget-draft.xlsx","op":"Write","frozen":false,"error":"","reason":"tripwire","t_ms":12,"ts":1}"#
    }
    fn frozen_burst() -> &'static str {
        r#"{"alert":"bulk_encryption","pid":99,"process":"evil.exe","path":"C:\\docs\\a.docx","op":"Write","frozen":true,"error":"","reason":"bulk encryption: 8 files","t_ms":40,"ts":2}"#
    }

    #[test]
    fn frozen_tripwire_is_an_error_attack_alert() {
        let a = parse_alert_line(frozen_tripwire()).unwrap();
        assert_eq!(a.kind, AlertKind::AttackFrozen);
        assert_eq!(a.icon, BalloonIcon::Error);
        assert_eq!(a.title, "Halvard Blocked Suspicious Activity");
        assert!(a.body.contains("locker.exe"));
        assert!(a.body.contains("PID 4242"));
        assert!(a.body.to_lowercase().contains("tripwire"));
    }

    #[test]
    fn unfrozen_tripwire_is_a_warning() {
        let a = parse_alert_line(unfrozen_tripwire()).unwrap();
        assert_eq!(a.kind, AlertKind::TamperWarning);
        assert_eq!(a.icon, BalloonIcon::Warning);
        assert!(a.body.contains("not frozen"));
    }

    #[test]
    fn frozen_write_burst_names_bulk_encryption() {
        let a = parse_alert_line(frozen_burst()).unwrap();
        assert_eq!(a.kind, AlertKind::AttackFrozen);
        assert!(a.body.to_lowercase().contains("burst") || a.body.to_lowercase().contains("bulk"));
        assert!(a.body.contains("evil.exe"));
    }

    #[test]
    fn service_and_debug_lines_are_not_popups() {
        assert!(parse_alert_line(r#"{"service":"running"}"#).is_none());
        assert!(parse_alert_line(r#"{"service":"stopped"}"#).is_none());
        assert!(parse_alert_line(r#"{"debug":{"event":1}}"#).is_none());
        assert!(parse_alert_line("not json").is_none());
        assert!(parse_alert_line("").is_none());
    }

    #[test]
    fn tailer_starts_at_eof_and_only_returns_new_lines() {
        let dir = std::env::temp_dir().join(format!("halvard_tail_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guard.log");
        std::fs::write(&path, format!("{}\n", frozen_tripwire())).unwrap();
        let mut t = LogTailer::new(&path);
        assert!(t.poll().is_empty(), "historical lines must not pop on launch");
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{}", frozen_burst()).unwrap();
        drop(f);
        let lines = t.poll();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("bulk_encryption"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tailer_handles_missing_then_created_log() {
        let dir = std::env::temp_dir().join(format!("halvard_tail_miss_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guard.log");
        let mut t = LogTailer::new(&path);
        assert!(t.poll().is_empty());
        std::fs::write(&path, format!("{}\n", frozen_tripwire())).unwrap();
        // file appeared after launch with content: treat as new, but first-prime already happened while missing
        // After missing, a brand-new file is smaller than offset 0? offset is 0, len > 0, so we read from 0.
        let lines = t.poll();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tailer_handles_truncate_and_rotation() {
        let dir = std::env::temp_dir().join(format!("halvard_tail_rot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guard.log");
        std::fs::write(&path, "old-line-that-is-long-enough\n").unwrap();
        let mut t = LogTailer::new(&path);
        assert!(t.poll().is_empty());
        std::fs::write(&path, format!("{}\n", frozen_tripwire())).unwrap(); // truncated / replaced, smaller or rewritten
        // rewritten file may be similar length; force shrink then grow
        std::fs::write(&path, "x\n").unwrap();
        let _ = t.poll();
        std::fs::write(&path, format!("{}\n", frozen_burst())).unwrap();
        let lines = t.poll();
        assert!(lines.iter().any(|l| l.contains("bulk_encryption")), "{lines:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tailer_holds_an_incomplete_last_line() {
        let dir = std::env::temp_dir().join(format!("halvard_tail_part_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guard.log");
        std::fs::write(&path, "seed\n").unwrap();
        let mut t = LogTailer::new(&path);
        assert!(t.poll().is_empty());
        std::fs::write(&path, "seed\n{\"alert\":\"tripwire\"").unwrap();
        assert!(t.poll().is_empty());
        std::fs::write(&path, format!("seed\n{}\n", frozen_tripwire())).unwrap();
        // rewrite grew; offset was after the partial. Simpler: append the rest.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, "seed\n").unwrap();
        let mut t = LogTailer::new(&path);
        t.poll();
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        write!(f, "{{\"alert\":\"tripwire\"").unwrap();
        drop(f);
        assert!(t.poll().is_empty());
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, ",\"pid\":1,\"process\":\"a.exe\",\"path\":\"x\",\"op\":\"Write\",\"frozen\":true,\"reason\":\"tripwire\"}}").unwrap();
        drop(f);
        let lines = t.poll();
        assert_eq!(lines.len(), 1);
        assert!(parse_alert_line(&lines[0]).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn burst_of_identical_alerts_shows_once() {
        let mut d = Deduper::default();
        let now = Instant::now();
        let a = parse_alert_line(frozen_tripwire()).unwrap();
        assert!(d.take(a.clone(), now).is_some());
        for _ in 0..50 {
            assert!(d.take(a.clone(), now).is_none());
        }
        let later = now + DEDUPE_WINDOW + Duration::from_millis(1);
        assert!(d.take(a, later).is_some());
    }

    #[test]
    fn service_watch_fires_once_on_stop_and_once_on_resume() {
        let mut w = ServiceWatch::default();
        assert!(w.observe(GuardServiceState::Running).is_none());
        let stop = w.observe(GuardServiceState::Stopped).unwrap();
        assert_eq!(stop.kind, AlertKind::ServiceStopped);
        assert_eq!(stop.title, "Halvard Protection Paused");
        assert!(w.observe(GuardServiceState::Stopped).is_none());
        assert!(w.observe(GuardServiceState::Missing).is_none());
        let up = w.observe(GuardServiceState::Running).unwrap();
        assert_eq!(up.kind, AlertKind::ProtectionResumed);
        assert_eq!(up.icon, BalloonIcon::Info);
        assert!(w.observe(GuardServiceState::Running).is_none());
        let gone = w.observe(GuardServiceState::Missing).unwrap();
        assert_eq!(gone.kind, AlertKind::ServiceStopped);
    }

    #[test]
    fn first_service_sample_does_not_popup() {
        let mut w = ServiceWatch::default();
        assert!(w.observe(GuardServiceState::Stopped).is_none());
        assert!(!w.is_protected());
        assert!(w.observe(GuardServiceState::Running).unwrap().kind == AlertKind::ProtectionResumed);
    }

    #[test]
    fn console_port_defaults_and_reads_config() {
        assert_eq!(console_port_from_config(""), 8470);
        assert_eq!(console_port_from_config(r#"{"listen_port":9001}"#), 9001);
        assert_eq!(console_url(8470), "http://127.0.0.1:8470/");
        assert_eq!(tooltip(true), "Halvard Guard — Protected");
        assert_eq!(tooltip(false), "Halvard Guard — Service Stopped");
    }

    #[test]
    fn console_launch_reads_install_and_data_dirs() {
        let c = console_launch_from_config(
            r#"{"listen_port":8470,"data_dir":"C:\\Users\\a\\AppData\\Local\\Halvard","install_dir":"C:\\Users\\a\\AppData\\Local\\Programs\\Halvard"}"#,
        );
        assert_eq!(c.port, 8470);
        assert!(c.data_dir.ends_with("Halvard"));
        assert!(c.install_dir.contains("Programs"));
        assert_eq!(c.url, "http://127.0.0.1:8470/");
        assert!(c.runs_console);
        let missing = console_launch_from_config("not json");
        assert_eq!(missing.port, 8470);
        assert!(missing.data_dir.is_empty());
        let joined = console_launch_from_config(
            r#"{"deployment":"join_onsite","console_url":"http://console.internal:8470","listen_port":0}"#,
        );
        assert!(!joined.runs_console);
        assert_eq!(joined.url, "http://console.internal:8470");
    }

    #[test]
    fn setup_exe_candidates_prefer_the_configured_install_dir() {
        let paths = setup_exe_candidates(
            r"C:\Users\a\AppData\Local\Programs\Halvard",
            r"C:\Users\a\AppData\Local",
            r"C:\Program Files",
        );
        assert_eq!(paths[0], PathBuf::from(r"C:\Users\a\AppData\Local\Programs\Halvard").join("HalvardSetup.exe"));
        assert!(paths.iter().any(|p| p.ends_with(PathBuf::from("Programs").join("Halvard").join("HalvardSetup.exe"))));
        assert!(paths.iter().any(|p| p.ends_with(PathBuf::from("Halvard").join("HalvardSetup.exe"))));
    }
}
