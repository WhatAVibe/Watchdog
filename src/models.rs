use chrono::Utc;
use serde::{Deserialize, Serialize};

pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ProcessStart,
    ProcessExit,
    NetworkConnect,
    NetworkDisconnect,
    Dns,
    Persistence,
    FileChange,
    Window,
    Bait,
    Response,
    Anomaly,
    Alert,
    System,
    Snapshot,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessStart => "process_start",
            Self::ProcessExit => "process_exit",
            Self::NetworkConnect => "network_connect",
            Self::NetworkDisconnect => "network_disconnect",
            Self::Dns => "dns",
            Self::Persistence => "persistence",
            Self::FileChange => "file_change",
            Self::Window => "window",
            Self::Bait => "bait",
            Self::Response => "response",
            Self::Anomaly => "anomaly",
            Self::Alert => "alert",
            Self::System => "system",
            Self::Snapshot => "snapshot",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "process_start" => Self::ProcessStart,
            "process_exit" => Self::ProcessExit,
            "network_connect" => Self::NetworkConnect,
            "network_disconnect" => Self::NetworkDisconnect,
            "dns" => Self::Dns,
            "persistence" => Self::Persistence,
            "file_change" => Self::FileChange,
            "window" => Self::Window,
            "bait" => Self::Bait,
            "response" => Self::Response,
            "anomaly" => Self::Anomaly,
            "alert" => Self::Alert,
            "snapshot" => Self::Snapshot,
            _ => Self::System,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub ts: i64,
    pub kind: EventKind,
    pub severity: u8,
    /// 0-100 launch risk. Stored separately from severity so a score can be shown
    /// without losing the older four-level buckets.
    #[serde(default)]
    pub risk: u8,
    pub pid: Option<u32>,
    pub process: String,
    pub command_line: String,
    pub detail: String,
    pub extra: Option<serde_json::Value>,
    pub path: String,
    pub parent_pid: Option<u32>,
    pub lifetime_ms: Option<i64>,
}

impl Event {
    pub fn new(
        kind: EventKind,
        severity: u8,
        process: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            ts: now_ms(),
            kind,
            severity,
            risk: 0,
            pid: None,
            process: process.into(),
            command_line: String::new(),
            detail: detail.into(),
            extra: None,
            path: String::new(),
            parent_pid: None,
            lifetime_ms: None,
        }
    }

    pub fn with_cmd(mut self, cmd: impl Into<String>) -> Self {
        self.command_line = cmd.into();
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub ts: i64,
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: String,
    pub command_line: String,
    pub cpu_pct: f32,
    pub mem_bytes: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub started: i64,
    pub thread_count: usize,
    pub user: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SysSample {
    pub ts: i64,
    pub cpu_pct: f32,
    pub cores: Vec<f32>,
    pub core_freq_mhz: Vec<u64>,
    pub mem_pct: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub commit_used: u64,
    pub commit_limit: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub proc_count: u32,
    pub temp_c: Option<f32>,
    pub gpu_pct: Option<f32>,
    pub gpu_vram_used: Option<u64>,
    pub gpu_vram_total: Option<u64>,
    pub gpu_temp_c: Option<f32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Connection {
    pub ts: i64,
    pub pid: u32,
    pub process: String,
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistenceItem {
    pub ts: i64,
    pub source: String,
    pub name: String,
    pub value: String,
    pub location: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    #[default]
    Log,
    Notify,
    Kill,
    KillTree,
    Hide,
}

impl RuleAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Notify => "notify",
            Self::Kill => "kill",
            Self::KillTree => "kill tree",
            Self::Hide => "hide window",
        }
    }

    pub fn all() -> [Self; 5] {
        [
            Self::Log,
            Self::Notify,
            Self::Kill,
            Self::KillTree,
            Self::Hide,
        ]
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ResponsePreset {
    /// Only record and alert; never touch the process.
    AlertOnly,
    /// Freeze a critical process tree; warn about everything else.
    #[default]
    Balanced,
    /// End a critical process tree; freeze on a warning.
    Strict,
}

impl ResponsePreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::AlertOnly => "alert only",
            Self::Balanced => "balanced (freeze critical)",
            Self::Strict => "strict (end critical)",
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::AlertOnly, Self::Balanced, Self::Strict]
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RetentionMode {
    /// Delete events/samples older than `retention_days`.
    #[default]
    Days,
    /// Never delete automatically. The user can still compact manually.
    Never,
    /// Keep the database under `database_max_mb`, deleting the oldest rows first.
    Size,
}

impl RetentionMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Days => "Delete after N days",
            Self::Never => "Never delete automatically",
            Self::Size => "Keep database under a size limit",
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::Days, Self::Never, Self::Size]
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub min_lifetime_ms: Option<i64>,
    pub match_process: String,
    pub match_cmd: String,
    pub match_parent: String,
    pub match_ancestor: String,
    pub unusual_path: bool,
    pub hidden_window: bool,
    pub elevated: bool,
    pub in_temp: bool,
    pub unsigned_only: bool,
    pub min_risk: u8,
    pub min_severity: u8,
    /// Trap style: the rule stops matching after this Unix-ms instant.
    pub expires_at: Option<i64>,
    pub action: RuleAction,
}

impl Default for AlertRule {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Short-lived console process".into(),
            enabled: true,
            min_lifetime_ms: Some(1500),
            match_process: "cmd.exe|powershell.exe|wscript.exe|cscript.exe|mshta.exe|rundll32.exe"
                .into(),
            match_cmd: String::new(),
            match_parent: String::new(),
            match_ancestor: String::new(),
            unusual_path: false,
            hidden_window: false,
            elevated: false,
            in_temp: false,
            unsigned_only: false,
            min_risk: 0,
            min_severity: 0,
            expires_at: None,
            action: RuleAction::Notify,
        }
    }
}
