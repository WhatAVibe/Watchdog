use crate::models::{AlertRule, ResponsePreset, RetentionMode};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{os::windows::process::CommandExt, path::PathBuf};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

const AUTOSTART_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE: &str = "Watchdog";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub sample_interval_ms: u64,
    pub snapshot_interval_ms: u64,
    pub retention_days: u32,
    pub retention_mode: RetentionMode,
    pub database_max_mb: u64,
    pub snapshot_retention_hours: u32,
    pub short_lived_ms: i64,
    pub network_spike_mbps: f64,
    pub clipboard: bool,
    pub clipboard_swap_ignore: Vec<String>,
    pub dns_events: bool,
    pub file_watch: bool,
    pub persistence_watch: bool,
    pub agent_mode: bool,
    pub show_window_on_start: bool,
    pub autostart: bool,
    pub notifications: bool,
    pub alerts_muted: bool,
    pub auto_export_dir: String,
    pub auto_export_minutes: u64,
    pub baits_enabled: bool,
    pub response_preset: ResponsePreset,
    pub miner_detection: bool,
    pub clipboard_swap: bool,
    pub trusted_paths: Vec<String>,
    pub trusted_hashes: Vec<String>,
    pub rules: Vec<AlertRule>,
    pub sensitive_paths: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sample_interval_ms: 5_000,
            snapshot_interval_ms: 60_000,
            retention_days: 7,
            retention_mode: RetentionMode::Days,
            database_max_mb: 2_048,
            snapshot_retention_hours: 24,
            short_lived_ms: 2_000,
            network_spike_mbps: 20.0,
            clipboard: false,
            clipboard_swap_ignore: Vec::new(),
            dns_events: true,
            file_watch: true,
            persistence_watch: true,
            agent_mode: false,
            show_window_on_start: false,
            autostart: true,
            notifications: true,
            alerts_muted: false,
            auto_export_dir: String::new(),
            auto_export_minutes: 0,
            baits_enabled: false,
            response_preset: ResponsePreset::Balanced,
            miner_detection: true,
            clipboard_swap: false,
            trusted_paths: Vec::new(),
            trusted_hashes: Vec::new(),
            rules: vec![AlertRule::default()],
            sensitive_paths: Vec::new(),
        }
    }
}

impl Config {
    /// Cutoff for event/sample pruning, or `None` when the user chose never-delete.
    pub fn event_cutoff(&self, now: i64) -> Option<i64> {
        match self.retention_mode {
            RetentionMode::Days => Some(now - (self.retention_days.max(1) as i64) * 86_400_000),
            RetentionMode::Never => None,
            RetentionMode::Size => None,
        }
    }

    pub fn database_max_bytes(&self) -> u64 {
        self.database_max_mb.max(64).saturating_mul(1024 * 1024)
    }

    pub fn auto_export_due(&self) -> bool {
        self.auto_export_minutes > 0 && !self.auto_export_dir.trim().is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct Paths {
    pub root: PathBuf,
    pub db: PathBuf,
    pub config: PathBuf,
    pub snapshots: PathBuf,
    pub exports: PathBuf,
    pub logs: PathBuf,
}

pub fn paths() -> Result<Paths> {
    let root = dirs::data_local_dir()
        .context("could not resolve local app data")?
        .join("Watchdog");
    std::fs::create_dir_all(&root)?;
    let snapshots = root.join("snapshots");
    let exports = root.join("exports");
    let logs = root.join("logs");
    std::fs::create_dir_all(&snapshots)?;
    std::fs::create_dir_all(&exports)?;
    std::fs::create_dir_all(&logs)?;
    Ok(Paths {
        db: root.join("watchdog.db"),
        config: root.join("config.json"),
        snapshots,
        exports,
        logs,
        root,
    })
}

pub fn load() -> Result<Config> {
    let paths = paths()?;
    if !paths.config.exists() {
        let config = Config::default();
        save(&config)?;
        return Ok(config);
    }
    let text = std::fs::read_to_string(&paths.config)?;
    let config: Config = match serde_json::from_str(&text) {
        Ok(config) => config,
        Err(err) => {
            let bad = paths.config.with_file_name(format!(
                "config.bad-{}.json",
                chrono::Utc::now().timestamp()
            ));
            let _ = std::fs::rename(&paths.config, &bad);
            crate::logging::log(format!(
                "config parse failed: {err}; moved to {} and using defaults",
                bad.display()
            ));
            Config::default()
        }
    };
    Ok(config)
}

pub fn save(config: &Config) -> Result<()> {
    let paths = paths()?;
    let text = serde_json::to_string_pretty(config)?;
    std::fs::write(paths.config, text)?;
    Ok(())
}

pub fn set_autostart(enabled: bool) -> Result<()> {
    let exe = std::env::current_exe().context("could not resolve executable path")?;
    let mut command = std::process::Command::new("reg.exe");
    command.creation_flags(CREATE_NO_WINDOW.0);
    if enabled {
        let output = command
            .arg("add")
            .arg(AUTOSTART_KEY)
            .arg("/v")
            .arg(AUTOSTART_VALUE)
            .arg("/t")
            .arg("REG_SZ")
            .arg("/d")
            .arg(&exe)
            .arg("/f")
            .output()
            .context("could not run reg.exe")?;
        if !output.status.success() {
            anyhow::bail!(
                "autostart registration failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    } else {
        let _ = command
            .arg("delete")
            .arg(AUTOSTART_KEY)
            .arg("/v")
            .arg(AUTOSTART_VALUE)
            .arg("/f")
            .output();
    }
    Ok(())
}

pub fn expand_path(value: &str) -> PathBuf {
    let expanded = value
        .replace(
            "%LOCALAPPDATA%",
            &dirs::data_local_dir().unwrap_or_default().to_string_lossy(),
        )
        .replace(
            "%APPDATA%",
            &dirs::config_dir().unwrap_or_default().to_string_lossy(),
        )
        .replace(
            "%USERPROFILE%",
            &dirs::home_dir().unwrap_or_default().to_string_lossy(),
        )
        .replace("%WINDIR%", "C:\\Windows")
        .replace("%PROGRAMFILES%", "C:\\Program Files")
        .replace("%PROGRAMFILES(X86)%", "C:\\Program Files (x86)");
    PathBuf::from(expanded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::RetentionMode;

    #[test]
    fn retention_modes_have_the_expected_cutoff() {
        let mut config = Config::default();
        config.retention_mode = RetentionMode::Days;
        config.retention_days = 7;
        assert_eq!(
            config.event_cutoff(100_000_000),
            Some(100_000_000 - 7 * 86_400_000)
        );

        config.retention_mode = RetentionMode::Never;
        assert_eq!(config.event_cutoff(100_000_000), None);

        config.retention_mode = RetentionMode::Size;
        assert_eq!(config.event_cutoff(100_000_000), None);
    }

    #[test]
    fn database_size_has_a_floor() {
        let mut config = Config::default();
        config.database_max_mb = 1;
        assert_eq!(config.database_max_bytes(), 64 * 1024 * 1024);
    }
}
