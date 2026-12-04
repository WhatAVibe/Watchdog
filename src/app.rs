use crate::{
    collector::CollectorStatus,
    config::{self, Config, Paths},
    models::{Connection, Event, EventKind, PersistenceItem, ProcessInfo, SysSample, now_ms},
    store::Store,
    tray::{self, TrayAction},
};
use chrono::{DateTime, Local};
use eframe::egui::{self, ViewportCommand};
use egui_plot::{HoverPosition, Legend, Line, Plot, PlotPoints};
use std::{
    path::Path,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc::Receiver,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Processes,
    Network,
    Events,
    Persistence,
    Baits,
    Alerts,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GraphMetric {
    Cpu,
    Memory,
    Net,
    Disk,
}

impl GraphMetric {
    fn label(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Memory => "memory",
            Self::Net => "network",
            Self::Disk => "disk",
        }
    }
}

#[derive(Clone, Copy)]
struct GraphSelection {
    ts: i64,
    metric: GraphMetric,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AlertSort {
    Risk,
    Time,
    Severity,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeRange {
    M15,
    H1,
    H24,
    D7,
    All,
}

impl TimeRange {
    fn label(self) -> &'static str {
        match self {
            Self::M15 => "15 min",
            Self::H1 => "1 hour",
            Self::H24 => "24 hours",
            Self::D7 => "7 days",
            Self::All => "All",
        }
    }

    fn from(self, now: i64) -> i64 {
        match self {
            Self::M15 => now - 15 * 60_000,
            Self::H1 => now - 60 * 60_000,
            Self::H24 => now - 24 * 60 * 60_000,
            Self::D7 => now - 7 * 24 * 60 * 60_000,
            Self::All => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventSort {
    Time,
    Severity,
    Kind,
    Process,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcessSort {
    Cpu,
    Memory,
    Disk,
    Network,
    Name,
    Pid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnSort {
    Process,
    Pid,
    Protocol,
    Local,
    Remote,
    State,
    Bytes,
}

pub struct WatchdogApp {
    store: Arc<Mutex<Store>>,
    config: Arc<RwLock<Config>>,
    status: Arc<RwLock<CollectorStatus>>,
    paused: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    tray_shutdown: Arc<AtomicBool>,
    paths: Paths,
    tray_rx: Receiver<TrayAction>,
    window_visible: bool,
    hide_on_first_frame: bool,
    tab: Tab,
    range: TimeRange,
    events: Vec<Event>,
    processes: Vec<ProcessInfo>,
    connections: Vec<Connection>,
    samples: Vec<SysSample>,
    persistence: Vec<PersistenceItem>,
    source_index: crate::attribution::SourceIndex,
    stats: (i64, i64, i64),
    coverage: (i64, i64),
    status_snapshot: CollectorStatus,
    last_refresh: Instant,
    last_alert_seen: String,
    filter: String,
    process_filter: String,
    min_severity: u8,
    sort_event: EventSort,
    sort_event_asc: bool,
    sort_proc: ProcessSort,
    sort_proc_asc: bool,
    sort_conn: ConnSort,
    sort_conn_asc: bool,
    selected_pid: Option<u32>,
    process_history: Vec<ProcessInfo>,
    selected_event: Option<String>,
    correlation_ts: Option<i64>,
    investigation: String,
    status_message: String,
    sensitive_paths_text: String,
    auditing_enabled: bool,
    bait_list: Vec<crate::baits::Bait>,
    bait_message: String,
    bait_events: Vec<Event>,
    trusted_paths_text: String,
    trusted_hashes_text: String,
    confirm_kill: Option<(u32, bool)>,
    dry_run: String,
    last_catchup: String,
    graph_selection: Option<GraphSelection>,
    graph_details: Vec<ProcessInfo>,
    selected_signature: Option<(u32, crate::signature::SignatureInfo, String)>,
    selected_start: Option<Event>,
    diagnostics: String,
    alert_sort: AlertSort,
    min_alert_risk: u8,
    hide_zero_risk: bool,
}

impl WatchdogApp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<Mutex<Store>>,
        config: Arc<RwLock<Config>>,
        status: Arc<RwLock<CollectorStatus>>,
        paused: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
        tray_shutdown: Arc<AtomicBool>,
        paths: Paths,
        tray_rx: Receiver<TrayAction>,
    ) -> Self {
        let sensitive_paths_text = config
            .read()
            .map(|c| c.sensitive_paths.join("\n"))
            .unwrap_or_default();
        let auditing_enabled = crate::auditing::is_enabled();
        let status_snapshot = status.read().map(|s| s.clone()).unwrap_or_default();
        let (source_index, bait_list) = if let Ok(db) = store.lock() {
            (
                db.persistence()
                    .map(|items| crate::attribution::SourceIndex::from_items(&items))
                    .unwrap_or_default(),
                db.load_baits().unwrap_or_default(),
            )
        } else {
            (Default::default(), Vec::new())
        };
        let trusted_paths_text = config
            .read()
            .map(|cfg| cfg.trusted_paths.join("\n"))
            .unwrap_or_default();
        let trusted_hashes_text = config
            .read()
            .map(|cfg| cfg.trusted_hashes.join("\n"))
            .unwrap_or_default();
        let initial_visible = config
            .read()
            .map(|cfg| cfg.show_window_on_start)
            .unwrap_or(true);
        let mut app = Self {
            store,
            config,
            status,
            paused,
            shutdown,
            tray_shutdown,
            paths,
            tray_rx,
            window_visible: true,
            hide_on_first_frame: !initial_visible,
            tab: Tab::Overview,
            range: TimeRange::H1,
            events: Vec::new(),
            processes: Vec::new(),
            connections: Vec::new(),
            samples: Vec::new(),
            persistence: Vec::new(),
            source_index,
            stats: (0, 0, 0),
            coverage: (0, 0),
            status_snapshot,
            last_refresh: Instant::now() - Duration::from_secs(10),
            last_alert_seen: String::new(),
            filter: String::new(),
            process_filter: String::new(),
            min_severity: 0,
            sort_event: EventSort::Time,
            sort_event_asc: false,
            sort_proc: ProcessSort::Cpu,
            sort_proc_asc: false,
            sort_conn: ConnSort::Bytes,
            sort_conn_asc: false,
            selected_pid: None,
            process_history: Vec::new(),
            selected_event: None,
            correlation_ts: None,
            investigation: String::new(),
            status_message: String::new(),
            sensitive_paths_text,
            auditing_enabled,
            bait_list,
            bait_message: String::new(),
            bait_events: Vec::new(),
            trusted_paths_text,
            trusted_hashes_text,
            confirm_kill: None,
            dry_run: String::new(),
            last_catchup: String::new(),
            graph_selection: None,
            graph_details: Vec::new(),
            selected_signature: None,
            selected_start: None,
            diagnostics: String::new(),
            alert_sort: AlertSort::Risk,
            min_alert_risk: 0,
            hide_zero_risk: true,
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        let to = now_ms();
        let from = self.range.from(to);
        if let Ok(store) = self.store.lock() {
            match self.tab {
                Tab::Overview => {
                    self.processes = if self.status_snapshot.last_processes.is_empty() {
                        store.processes_at(from, 500).unwrap_or_default()
                    } else {
                        self.status_snapshot.last_processes.clone()
                    };
                    self.samples = store.samples(from, to, 3_000).unwrap_or_default();
                    self.events = store
                        .events(
                            from,
                            to,
                            &[
                                EventKind::Anomaly,
                                EventKind::Alert,
                                EventKind::Bait,
                                EventKind::Response,
                            ],
                            1,
                            "",
                            500,
                        )
                        .unwrap_or_default();
                    let interval = self
                        .config
                        .read()
                        .map(|cfg| cfg.sample_interval_ms)
                        .unwrap_or(2_000)
                        .max(250) as i64;
                    if let Ok((count, first, last)) = store.sample_bounds(from, to) {
                        let expected = if last > first {
                            (last - first) / interval + 1
                        } else {
                            count.max(1)
                        };
                        self.coverage = (count, expected.max(1));
                    }
                }
                Tab::Processes => {
                    self.processes = if self.status_snapshot.last_processes.is_empty() {
                        store.processes_at(from, 500).unwrap_or_default()
                    } else {
                        self.status_snapshot.last_processes.clone()
                    };
                    if let Some(pid) = self.selected_pid {
                        self.process_history = store
                            .process_history(pid, from, to, 2_000)
                            .unwrap_or_default();
                    }
                }
                Tab::Network => {
                    self.samples = store.samples(from, to, 2_000).unwrap_or_default();
                    self.connections = if self.status_snapshot.last_connections.is_empty() {
                        store.connections(from, to, 2_000).unwrap_or_default()
                    } else {
                        self.status_snapshot.last_connections.clone()
                    };
                    self.events = store
                        .events(from, to, &[EventKind::Dns], 0, "", 500)
                        .unwrap_or_default();
                }
                Tab::Events => {
                    self.events = store
                        .events(from, to, &[], self.min_severity, &self.filter, 2_000)
                        .unwrap_or_default();
                }
                Tab::Persistence => {
                    self.persistence = store.persistence().unwrap_or_default();
                    self.source_index =
                        crate::attribution::SourceIndex::from_items(&self.persistence);
                }
                Tab::Baits => {
                    self.bait_list = store.load_baits().unwrap_or_default();
                    // The bait counter is session-wide; the log should show all
                    // retained bait events, not just the selected graph range.
                    self.bait_events = store
                        .events(0, to, &[EventKind::Bait, EventKind::Response], 0, "", 2_000)
                        .unwrap_or_default();
                }
                Tab::Alerts => {
                    self.processes = if self.status_snapshot.last_processes.is_empty() {
                        store.processes_at(from, 500).unwrap_or_default()
                    } else {
                        self.status_snapshot.last_processes.clone()
                    };
                    self.events = store
                        .events(
                            from,
                            to,
                            &[
                                EventKind::Alert,
                                EventKind::Anomaly,
                                EventKind::Bait,
                                EventKind::Response,
                            ],
                            0,
                            "",
                            2_000,
                        )
                        .unwrap_or_default();
                }
                Tab::Settings => {}
            }
            self.stats = (
                self.events.len() as i64,
                self.samples.len() as i64,
                self.connections.len() as i64,
            );
        }
        self.last_refresh = Instant::now();
    }

    fn handle_tray_action(&mut self, action: TrayAction, ctx: &egui::Context) {
        match action {
            TrayAction::Open => {
                crate::logging::log("open requested from tray");
                self.hide_on_first_frame = false;
                self.window_visible = true;
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
            }
            TrayAction::OpenAlerts => {
                crate::logging::log("alerts requested from tray notification");
                self.hide_on_first_frame = false;
                self.window_visible = true;
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
                self.tab = Tab::Alerts;
                self.correlation_ts = None;
                self.refresh();
                self.selected_event = self
                    .events
                    .iter()
                    .max_by_key(|event| event.ts)
                    .map(|event| event.id.clone());
                self.status_message = "Opened from a notification: latest alert selected".into();
            }
            TrayAction::OpenBaits => {
                crate::logging::log("baits requested from tray notification");
                self.hide_on_first_frame = false;
                self.window_visible = true;
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
                self.tab = Tab::Baits;
                self.correlation_ts = None;
                self.refresh();
                self.selected_event = self
                    .bait_events
                    .iter()
                    .max_by_key(|event| event.ts)
                    .map(|event| event.id.clone());
                self.status_message =
                    "Opened from a notification: latest bait event selected".into();
            }
            TrayAction::OpenLogs => {
                crate::logging::log("opening logs folder from tray");
                let path = self.paths.logs.clone();
                tray::open_path(&path);
            }
            TrayAction::Hide => {
                crate::logging::log("window hidden from tray");
                self.window_visible = false;
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            }
            TrayAction::TogglePause => {
                let paused = self.paused.load(Ordering::Relaxed);
                self.paused.store(!paused, Ordering::Relaxed);
                crate::logging::log(if paused {
                    "capture resumed from tray"
                } else {
                    "capture paused from tray"
                });
            }
            TrayAction::ToggleMuteAlerts => {
                let muted = self
                    .config
                    .read()
                    .map(|cfg| cfg.alerts_muted)
                    .unwrap_or(false);
                if let Ok(mut cfg) = self.config.write() {
                    cfg.alerts_muted = !muted;
                    let _ = crate::config::save(&cfg);
                }
                crate::logging::log(if muted {
                    "alerts unmuted from tray"
                } else {
                    "alerts muted from tray"
                });
                self.status_message = if muted {
                    "Alerts unmuted".into()
                } else {
                    "Alerts muted; new anomaly/rule alerts will be skipped".into()
                };
                self.refresh();
            }
            TrayAction::Exit => {
                crate::logging::log("exit requested from tray");
                self.shutdown.store(true, Ordering::Relaxed);
                self.tray_shutdown.store(true, Ordering::Relaxed);
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
    }

    fn exit(&mut self, ctx: &egui::Context) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.tray_shutdown.store(true, Ordering::Relaxed);
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    fn visible_events(&self) -> Vec<Event> {
        let mut events: Vec<Event> = self
            .events
            .iter()
            .filter(|e| {
                self.correlation_ts
                    .map_or(true, |ts| (e.ts - ts).abs() <= 5_000)
            })
            .cloned()
            .collect();
        let asc = self.sort_event_asc;
        events.sort_by(|a, b| {
            let order = match self.sort_event {
                EventSort::Time => a.ts.cmp(&b.ts),
                EventSort::Severity => a.severity.cmp(&b.severity),
                EventSort::Kind => a.kind.as_str().cmp(b.kind.as_str()),
                EventSort::Process => a.process.cmp(&b.process),
            };
            if asc { order } else { order.reverse() }
        });
        events
    }

    fn sorted_processes(&self) -> Vec<ProcessInfo> {
        let needle = self.process_filter.trim().to_ascii_lowercase();
        let mut procs: Vec<ProcessInfo> = self
            .processes
            .iter()
            .filter(|p| {
                needle.is_empty()
                    || p.name.to_ascii_lowercase().contains(&needle)
                    || p.path.to_ascii_lowercase().contains(&needle)
                    || p.command_line.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
            })
            .cloned()
            .collect();
        let asc = self.sort_proc_asc;
        procs.sort_by(|a, b| {
            let order = match self.sort_proc {
                ProcessSort::Cpu => a.cpu_pct.total_cmp(&b.cpu_pct),
                ProcessSort::Memory => a.mem_bytes.cmp(&b.mem_bytes),
                ProcessSort::Disk => (a.disk_read_bps + a.disk_write_bps)
                    .total_cmp(&(b.disk_read_bps + b.disk_write_bps)),
                ProcessSort::Network => {
                    (a.net_rx_bps + a.net_tx_bps).total_cmp(&(b.net_rx_bps + b.net_tx_bps))
                }
                ProcessSort::Name => a.name.cmp(&b.name),
                ProcessSort::Pid => a.pid.cmp(&b.pid),
            };
            if asc { order } else { order.reverse() }
        });
        procs
    }

    fn sorted_connections(&self) -> Vec<(Connection, f64, f64)> {
        let mut rows: Vec<(Connection, f64, f64)> = self
            .connections
            .iter()
            .map(|c| {
                let (rx, tx) = self
                    .processes
                    .iter()
                    .find(|p| p.pid == c.pid)
                    .map(|p| (p.net_rx_bps, p.net_tx_bps))
                    .unwrap_or((0.0, 0.0));
                (c.clone(), rx, tx)
            })
            .collect();
        let asc = self.sort_conn_asc;
        rows.sort_by(|a, b| {
            let order = match self.sort_conn {
                ConnSort::Process => a.0.process.cmp(&b.0.process),
                ConnSort::Pid => a.0.pid.cmp(&b.0.pid),
                ConnSort::Protocol => a.0.protocol.cmp(&b.0.protocol),
                ConnSort::Local => a.0.local.cmp(&b.0.local),
                ConnSort::Remote => a.0.remote.cmp(&b.0.remote),
                ConnSort::State => a.0.state.cmp(&b.0.state),
                ConnSort::Bytes => (a.1 + a.2).total_cmp(&(b.1 + b.2)),
            };
            if asc { order } else { order.reverse() }
        });
        rows
    }

    fn investigate(&mut self) {
        let mut lines = vec!["Why is my PC slow?".to_string(), String::new()];
        let mut by_cpu = self.processes.clone();
        by_cpu.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
        let mut by_mem = self.processes.clone();
        by_mem.sort_by(|a, b| b.mem_bytes.cmp(&a.mem_bytes));
        let mut by_disk = self.processes.clone();
        by_disk.sort_by(|a, b| {
            (b.disk_read_bps + b.disk_write_bps).total_cmp(&(a.disk_read_bps + a.disk_write_bps))
        });
        let mut by_net = self.processes.clone();
        by_net.sort_by(|a, b| {
            (b.net_rx_bps + b.net_tx_bps).total_cmp(&(a.net_rx_bps + a.net_tx_bps))
        });
        lines.push("Top CPU".into());
        for p in by_cpu.iter().take(5) {
            lines.push(format!(
                "  {:<24} {:>6.1}%  pid {}",
                p.name, p.cpu_pct, p.pid
            ));
        }
        lines.push(String::new());
        lines.push("Top memory".into());
        for p in by_mem.iter().take(5) {
            lines.push(format!(
                "  {:<24} {:>10}  pid {}",
                p.name,
                fmt_bytes(p.mem_bytes),
                p.pid
            ));
        }
        lines.push(String::new());
        lines.push("Top disk I/O".into());
        for p in by_disk.iter().take(5) {
            lines.push(format!(
                "  {:<24} {:>12}/s  pid {}",
                p.name,
                fmt_bytes((p.disk_read_bps + p.disk_write_bps) as u64),
                p.pid
            ));
        }
        lines.push(String::new());
        lines.push("Top network".into());
        for p in by_net.iter().take(5) {
            lines.push(format!(
                "  {:<24} {:>12}/s  pid {}",
                p.name,
                fmt_bytes((p.net_rx_bps + p.net_tx_bps) as u64),
                p.pid
            ));
        }
        lines.push(String::new());
        let anomalies: Vec<&Event> = self
            .events
            .iter()
            .filter(|e| {
                e.severity >= 2 && (e.kind == EventKind::Anomaly || e.kind == EventKind::Alert)
            })
            .collect();
        if anomalies.is_empty() {
            lines.push("No correlated anomalies in this range.".into());
        } else {
            lines.push(format!("Correlated anomalies ({}):", anomalies.len()));
            for e in anomalies.iter().take(8) {
                lines.push(format!(
                    "  {}  {:<18} {}",
                    fmt_ts(e.ts),
                    e.process,
                    e.detail
                ));
            }
        }
        self.investigation = lines.join("\n");
        self.tab = Tab::Overview;
    }

    fn export(&mut self, json: bool) {
        let from = self.range.from(now_ms());
        let to = now_ms();
        let result = if json {
            self.store
                .lock()
                .ok()
                .and_then(|db| db.export_events(from, to, true).ok())
        } else {
            self.store
                .lock()
                .ok()
                .and_then(|db| db.export_events(from, to, false).ok())
        };
        let Some(content) = result else {
            self.status_message = "Export failed".into();
            return;
        };
        let ext = if json { "json" } else { "csv" };
        let path = self.paths.exports.join(format!("events-{to}.{ext}"));
        match std::fs::write(&path, content) {
            Ok(()) => {
                crate::logging::log(format!("exported events to {}", path.display()));
                self.status_message = format!("Exported {}", path.display());
            }
            Err(err) => {
                crate::logging::log(format!("export failed: {err}"));
                self.status_message = format!("Export failed: {err}");
            }
        }
    }

    fn export_all(&mut self) {
        let to = now_ms();
        let from = self.range.from(to);
        let value = serde_json::json!({
            "from": from,
            "to": to,
            "events": self.visible_events(),
            "processes": self.processes,
            "connections": self.connections,
            "samples": self.samples,
            "persistence": self.persistence,
        });
        let path = self.paths.exports.join(format!("watchdog-{to}.json"));
        match std::fs::write(
            &path,
            serde_json::to_string_pretty(&value).unwrap_or_default(),
        ) {
            Ok(()) => {
                crate::logging::log(format!("exported full snapshot to {}", path.display()));
                self.status_message = format!("Exported {}", path.display());
            }
            Err(err) => {
                crate::logging::log(format!("full export failed: {err}"));
                self.status_message = format!("Export failed: {err}");
            }
        }
    }

    fn build_agent_report(&self) -> String {
        let to = now_ms();
        let from = self.range.from(to);
        let mut events = self.events.clone();
        events.sort_by_key(|event| event.ts);
        let mut lines = vec![
            "# Watchdog agent report".to_string(),
            String::new(),
            format!("Generated: {}", fmt_ts(to)),
            format!("Range: {} to {}", fmt_ts(from), fmt_ts(to)),
            format!("Watchdog: {}", env!("CARGO_PKG_VERSION")),
            format!("Events: {}", events.len()),
            String::new(),
            "## How to read this".into(),
            "Each event is one observation. `kind` says what happened; `risk` is 0-100; `detail` is the human summary; `cmd`, `path`, `pid` and `parent_pid` are the launch context. `extra` carries decoded commands, signatures, attribution and response actions.".into(),
            String::new(),
            "## What to look for first".into(),
            "- A short-lived `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe` or `rundll32.exe`, especially from Temp/Downloads/AppData.".into(),
            "- An unsigned process in a user-writable folder, or a signed Windows tool with an encoded command.".into(),
            "- A bait hit followed by a `response` event: something read a decoy and Watchdog froze or ended it.".into(),
            "- A new Run key, service, scheduled task or WMI subscription.".into(),
            "- A miner binary/stratum URL or a DNS lookup for a mining pool.".into(),
            String::new(),
            "## Timeline".into(),
        ];
        for event in &events {
            lines.push(format!(
                "### {} | {} | risk {}/100 | sev {}",
                fmt_ts(event.ts),
                event.kind.as_str(),
                event.risk,
                event.severity
            ));
            lines.push(format!(
                "- process: {} (pid {})",
                event.process,
                event
                    .pid
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into())
            ));
            if let Some(parent) = event.parent_pid {
                lines.push(format!("- parent_pid: {parent}"));
            }
            lines.push(format!("- detail: {}", event.detail));
            if !event.path.is_empty() {
                lines.push(format!("- path: {}", event.path));
            }
            if !event.command_line.is_empty() {
                lines.push(format!("- command: `{}`", event.command_line));
            }
            if event.lifetime_ms.is_some() {
                lines.push(format!("- lifetime_ms: {}", event.lifetime_ms.unwrap_or(0)));
            }
            if let Some(extra) = &event.extra {
                for key in [
                    "mitre",
                    "attribution",
                    "response",
                    "reasons",
                    "miner_confidence",
                    "bait_kind",
                    "sha256",
                ] {
                    if let Some(value) = extra.get(key) {
                        if !value.is_null() {
                            lines.push(format!("- {key}: {}", value));
                        }
                    }
                }
            }
            lines.push(String::new());
        }
        lines.join("\n")
    }

    fn copy_agent_report(&mut self, ctx: &egui::Context) {
        let report = self.build_agent_report();
        ctx.copy_text(report);
        self.status_message = "Copied agent report to clipboard".into();
    }

    fn export_agent_bundle(&mut self) {
        let to = now_ms();
        let from = self.range.from(to);
        let result = self
            .store
            .lock()
            .ok()
            .and_then(|db| db.export_agent_json(from, to).ok());
        let Some(json) = result else {
            self.status_message = "Agent export failed: database is busy".into();
            return;
        };
        let json_path = self.paths.exports.join(format!("watchdog-agent-{to}.json"));
        let report_path = self.paths.exports.join(format!("watchdog-agent-{to}.md"));
        let report = self.build_agent_report();
        let json_ok = std::fs::write(&json_path, json).is_ok();
        let report_ok = std::fs::write(&report_path, report).is_ok();
        if json_ok && report_ok {
            self.status_message =
                format!("Exported agent bundle to {}", self.paths.exports.display());
            crate::logging::log(format!(
                "exported agent bundle to {} and {}",
                json_path.display(),
                report_path.display()
            ));
        } else {
            self.status_message = "Agent export failed: could not write the export files".into();
        }
    }

    fn save_snapshot(&mut self) {
        let to = now_ms();
        let value = serde_json::json!({
            "ts": to,
            "events": self.visible_events(),
            "processes": self.processes,
            "connections": self.connections,
            "sample": self.samples.last(),
        });
        let path = self.paths.snapshots.join(format!("snapshot-{to}.json"));
        match std::fs::write(
            &path,
            serde_json::to_string_pretty(&value).unwrap_or_default(),
        ) {
            Ok(()) => {
                crate::logging::log(format!("saved snapshot to {}", path.display()));
                self.status_message = format!("Snapshot saved to {}", path.display());
            }
            Err(err) => {
                crate::logging::log(format!("snapshot failed: {err}"));
                self.status_message = format!("Snapshot failed: {err}");
            }
        }
    }

    fn test_rules(&self, rules: &[crate::models::AlertRule]) -> String {
        let to = now_ms();
        let from = self.range.from(to);
        let events = self
            .store
            .lock()
            .ok()
            .and_then(|db| db.events(from, to, &[], 0, "", 50_000).ok())
            .unwrap_or_default();
        let mut lines = Vec::new();
        for rule in rules.iter().filter(|rule| rule.enabled) {
            if rule.expires_at.is_some_and(|end| to > end) {
                lines.push(format!("{}: expired", rule.name));
                continue;
            }
            let count = events
                .iter()
                .filter(|event| {
                    let is_start = event.kind == EventKind::ProcessStart;
                    let is_exit = event.kind == EventKind::ProcessExit;
                    if !is_start && !is_exit {
                        return false;
                    }
                    if rule.min_lifetime_ms.is_some() != is_exit {
                        return false;
                    }
                    crate::collector::rule_matches(rule, event)
                })
                .count();
            lines.push(format!(
                "{}: would have matched {count} event(s) in this range",
                rule.name
            ));
        }
        if lines.is_empty() {
            "No enabled rules.".into()
        } else {
            lines.join("\n")
        }
    }

    fn save_settings(&mut self) {
        if let Ok(mut cfg) = self.config.write() {
            cfg.sensitive_paths = self
                .sensitive_paths_text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            cfg.trusted_paths = self
                .trusted_paths_text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            cfg.trusted_hashes = self
                .trusted_hashes_text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            match config::save(&cfg) {
                Ok(()) => match config::set_autostart(cfg.autostart) {
                    Ok(()) => {
                        crate::logging::log("settings saved");
                        self.status_message = "Settings saved".into();
                    }
                    Err(err) => {
                        crate::logging::log(format!("autostart update failed: {err}"));
                        self.status_message = format!("Settings saved, autostart failed: {err}")
                    }
                },
                Err(err) => {
                    crate::logging::log(format!("settings save failed: {err}"));
                    self.status_message = format!("Save failed: {err}");
                }
            }
        }
    }
}

impl eframe::App for WatchdogApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut opened = false;
        while let Ok(action) = self.tray_rx.try_recv() {
            if matches!(
                action,
                TrayAction::Open | TrayAction::OpenAlerts | TrayAction::OpenBaits
            ) {
                opened = true;
            }
            self.handle_tray_action(action, ctx);
        }
        if opened {
            ctx.request_repaint();
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.shutdown.load(Ordering::Relaxed) {
                return;
            }
            // The X button means "put it back in the tray", not "stop
            // monitoring". Exit is explicit (tray menu or the Exit button).
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.window_visible = false;
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            crate::logging::log("window closed to tray");
            return;
        }
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        let hidden = (!self.window_visible || minimized) && !opened;
        if self.last_refresh.elapsed() >= Duration::from_secs(5) {
            let status = self.status.read().map(|s| s.clone()).unwrap_or_default();
            if !status.last_alert.is_empty()
                && status.last_alert != self.last_alert_seen
                && status_snapshot_agent(&self.config)
            {
                self.last_alert_seen = status.last_alert.clone();
                self.investigate();
            }
            self.status_snapshot = status;
            if hidden {
                self.last_refresh = Instant::now();
            } else {
                self.refresh();
            }
        }
        if hidden {
            ctx.request_repaint_after(Duration::from_secs(2));
            return;
        }
        ctx.request_repaint_after(Duration::from_secs(2));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let minimized = ui.ctx().input(|i| i.viewport().minimized.unwrap_or(false));
        if !self.window_visible || minimized {
            return;
        }
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.heading("Watchdog");
                    ui.small("System activity monitor and local tripwire");
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let paused = self.paused.load(Ordering::Relaxed);
                    if ui
                        .button(if paused {
                            "Resume capture"
                        } else {
                            "Pause capture"
                        })
                        .clicked()
                    {
                        self.paused.store(!paused, Ordering::Relaxed);
                        crate::logging::log(if paused {
                            "capture resumed from window"
                        } else {
                            "capture paused from window"
                        });
                    }
                    if paused {
                        ui.label(
                            egui::RichText::new("PAUSED")
                                .strong()
                                .color(egui::Color32::from_rgb(240, 190, 90)),
                        );
                    }
                    if ui.button("Exit").clicked() {
                        let ctx = ui.ctx().clone();
                        self.exit(&ctx);
                    }
                    if ui.button("Hide").clicked() {
                        ui.ctx().send_viewport_cmd(ViewportCommand::Visible(false));
                    }
                    ui.label(format!("ticks {}", self.status_snapshot.ticks));
                });
            });
            ui.separator();
            ui.horizontal(|ui| {
                for (tab, label) in [
                    (Tab::Overview, "Overview"),
                    (Tab::Processes, "Processes"),
                    (Tab::Network, "Network"),
                    (Tab::Events, "Events"),
                    (Tab::Persistence, "Persistence"),
                    (Tab::Baits, "Baits"),
                    (Tab::Alerts, "Alerts"),
                    (Tab::Settings, "Settings"),
                ] {
                    if ui.selectable_label(self.tab == tab, label).clicked() {
                        self.tab = tab;
                        self.refresh();
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    for range in [
                        TimeRange::M15,
                        TimeRange::H1,
                        TimeRange::H24,
                        TimeRange::D7,
                        TimeRange::All,
                    ] {
                        if ui
                            .selectable_label(self.range == range, range.label())
                            .clicked()
                        {
                            self.range = range;
                            self.refresh();
                        }
                    }
                });
            });
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                Tab::Overview => self.overview_ui(ui),
                Tab::Processes => self.processes_ui(ui),
                Tab::Network => self.network_ui(ui),
                Tab::Events => self.events_ui(ui),
                Tab::Persistence => self.persistence_ui(ui),
                Tab::Baits => self.baits_ui(ui),
                Tab::Alerts => self.alerts_ui(ui),
                Tab::Settings => self.settings_ui(ui),
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.small(&self.status_message);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.small(format!(
                        "loaded events {} | samples {} | conns {} | {}",
                        self.stats.0,
                        self.stats.1,
                        self.stats.2,
                        if self.paused.load(Ordering::Relaxed) {
                            "capture paused"
                        } else if self.status_snapshot.running {
                            "collector running"
                        } else {
                            "collector stopped"
                        }
                    ));
                });
            });
            if !self.status_snapshot.last_error.is_empty() {
                ui.small(
                    egui::RichText::new(&self.status_snapshot.last_error)
                        .color(egui::Color32::from_rgb(240, 95, 95)),
                );
            }
        });
        if self.hide_on_first_frame {
            // The native window can be visible before eframe applies the
            // viewport visibility flag. Paint one complete frame first, then
            // hide, so a fresh launch never leaves a black window on screen.
            self.hide_on_first_frame = false;
            self.window_visible = false;
            ui.ctx().send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }
}

impl WatchdogApp {
    fn overview_ui(&mut self, ui: &mut egui::Ui) {
        let sample = self.samples.last().cloned();
        ui.horizontal_wrapped(|ui| {
            if let Some(s) = &sample {
                metric_card(ui, "CPU", format!("{:.1}%", s.cpu_pct));
                metric_card(
                    ui,
                    "RAM",
                    format!("{}/{}", fmt_bytes(s.mem_used), fmt_bytes(s.mem_total)),
                );
                metric_card(
                    ui,
                    "GPU",
                    format!(
                        "{}",
                        s.gpu_pct
                            .map(|v| format!("{v:.1}%"))
                            .unwrap_or_else(|| "n/a".into())
                    ),
                );
                metric_card(
                    ui,
                    "VRAM",
                    format!(
                        "{}/{}",
                        s.gpu_vram_used
                            .map(fmt_bytes)
                            .unwrap_or_else(|| "n/a".into()),
                        s.gpu_vram_total
                            .map(fmt_bytes)
                            .unwrap_or_else(|| "n/a".into())
                    ),
                );
                metric_card(
                    ui,
                    "NET",
                    format!(
                        "In {}/s Out {}/s",
                        fmt_bytes(s.net_rx_bps as u64),
                        fmt_bytes(s.net_tx_bps as u64)
                    ),
                );
                metric_card(
                    ui,
                    "DISK",
                    format!(
                        "R{}/s W{}/s",
                        fmt_bytes(s.disk_read_bps as u64),
                        fmt_bytes(s.disk_write_bps as u64)
                    ),
                );
                if self.coverage.1 > 0 {
                    let pct =
                        (self.coverage.0 as f64 / self.coverage.1 as f64 * 100.0).clamp(0.0, 100.0);
                    metric_card(
                        ui,
                        "COVERAGE",
                        format!(
                            "{pct:.0}% ({} / {} samples)",
                            self.coverage.0, self.coverage.1
                        ),
                    );
                }
                metric_card(
                    ui,
                    "BAIT GUARD",
                    if self.status_snapshot.guard_running {
                        format!(
                            "armed {}/{}",
                            self.status_snapshot.bait_armed, self.status_snapshot.bait_count
                        )
                    } else {
                        "off".into()
                    },
                );
                metric_card(ui, "THREATS", self.status_snapshot.bait_hits.to_string());
            } else {
                ui.label("Waiting for first sample...");
            }
        });
        ui.add_space(8.0);

        if let Some(s) = &sample {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("cores {}", s.cores.len()));
                ui.label(format!(
                    "avg freq {} MHz",
                    if s.core_freq_mhz.is_empty() {
                        0
                    } else {
                        s.core_freq_mhz.iter().sum::<u64>() / s.core_freq_mhz.len() as u64
                    }
                ));
                ui.label(format!(
                    "temp {}",
                    s.temp_c
                        .map(|v| format!("{v:.0} C"))
                        .unwrap_or_else(|| "n/a".into())
                ));
                ui.label(format!(
                    "commit {}/{}",
                    fmt_bytes(s.commit_used),
                    fmt_bytes(s.commit_limit)
                ));
                ui.label(format!("processes {}", s.proc_count));
                ui.label("power/C-states: not exposed by current sensor source");
                ui.label("GPU power/encoder/decoder: not exposed by current sensor source");
            });
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Why is my PC slow?").clicked() {
                self.investigate();
            }
            if ui.button("Explain last launch").clicked() {
                let latest = self
                    .store
                    .lock()
                    .ok()
                    .and_then(|db| {
                        db.events(
                            0,
                            now_ms(),
                            &[EventKind::ProcessStart],
                            0,
                            "",
                            1,
                        )
                        .ok()
                    })
                    .and_then(|mut events| events.drain(..).next());
                if let Some(event) = latest {
                    self.range = TimeRange::H24;
                    self.tab = Tab::Events;
                    self.correlation_ts = Some(event.ts);
                    self.selected_event = Some(event.id);
                    self.status_message = "Showing the last launch and events within 5 seconds. Use 'Show all events' to clear the filter.".into();
                    self.refresh();
                } else {
                    self.status_message = "No recorded process launches yet".into();
                }
            }
            if ui.button("Save snapshot").clicked() {
                self.save_snapshot();
            }
            if ui.button("Open baits").clicked() {
                self.tab = Tab::Baits;
                self.refresh();
            }
        });

        if !self.investigation.is_empty() {
            ui.add_space(8.0);
            ui.collapsing("Investigation", |ui| {
                egui::ScrollArea::vertical()
                    .max_height(260.0)
                    .show(ui, |ui| {
                        ui.monospace(&self.investigation);
                    });
            });
        }

        ui.add_space(8.0);
        let mut click: Option<(i64, GraphMetric)> = None;
        ui.columns(2, |columns| {
            columns[0].heading("CPU history");
            click = self.plot_ui(
                &mut columns[0],
                "cpu-overview",
                &self.samples,
                |s| s.cpu_pct as f64,
                100.0,
                GraphMetric::Cpu,
                "CPU %",
            );
            columns[1].heading("Memory history");
            if click.is_none() {
                click = self.plot_ui(
                    &mut columns[1],
                    "mem-overview",
                    &self.samples,
                    |s| s.mem_pct as f64,
                    100.0,
                    GraphMetric::Memory,
                    "RAM %",
                );
            }
        });
        ui.columns(2, |columns| {
            columns[0].heading("Network history");
            if click.is_none() {
                click = self.plot_dual_ui(
                    &mut columns[0],
                    "net-overview",
                    &self.samples,
                    |s| s.net_rx_bps,
                    |s| s.net_tx_bps,
                    GraphMetric::Net,
                    "In",
                    "Out",
                );
            }
            columns[1].heading("Disk history");
            if click.is_none() {
                click = self.plot_dual_ui(
                    &mut columns[1],
                    "disk-overview",
                    &self.samples,
                    |s| s.disk_read_bps,
                    |s| s.disk_write_bps,
                    GraphMetric::Disk,
                    "Read",
                    "Write",
                );
            }
        });
        if let Some((ts, metric)) = click {
            self.select_graph_time(ts, metric);
        }
        if self.graph_selection.is_some() {
            self.graph_detail_ui(ui);
        }
    }

    fn select_graph_time(&mut self, ts: i64, metric: GraphMetric) {
        let details = self
            .store
            .lock()
            .ok()
            .and_then(|db| db.processes_near(ts, 120_000, 500).ok())
            .unwrap_or_default();
        self.graph_details = details;
        self.graph_selection = Some(GraphSelection { ts, metric });
    }

    fn graph_detail_ui(&mut self, ui: &mut egui::Ui) {
        let Some(selection) = self.graph_selection else {
            return;
        };
        let mut sorted = self.graph_details.clone();
        sorted.sort_by(|a, b| {
            let value = |p: &ProcessInfo| match selection.metric {
                GraphMetric::Cpu => p.cpu_pct as f64,
                GraphMetric::Memory => p.mem_bytes as f64,
                GraphMetric::Net => p.net_rx_bps + p.net_tx_bps,
                GraphMetric::Disk => p.disk_read_bps + p.disk_write_bps,
            };
            value(b).total_cmp(&value(a))
        });
        ui.add_space(8.0);
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.heading(format!(
                    "{} at {}",
                    selection.metric.label(),
                    fmt_ts(selection.ts)
                ));
                if ui.button("Clear").clicked() {
                    self.graph_selection = None;
                    self.graph_details.clear();
                }
                if ui.button("Open Processes").clicked() {
                    self.tab = Tab::Processes;
                    self.selected_pid = sorted.first().map(|p| p.pid);
                    self.refresh();
                }
            });
            ui.small(
                "Closest stored process snapshot. Click another point to inspect a different moment.",
            );
            if sorted.is_empty() {
                ui.label("No process snapshot was stored near this point.");
                return;
            }
            egui::Grid::new("graph-detail-grid")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Process");
                    ui.strong("PID");
                    ui.strong("CPU");
                    ui.strong("RAM");
                    ui.strong("Net");
                    ui.strong("Disk");
                    ui.end_row();
                    for process in sorted.iter().take(12) {
                        if ui
                            .selectable_label(false, &process.name)
                            .on_hover_text(&process.path)
                            .clicked()
                        {
                            self.selected_pid = Some(process.pid);
                            self.tab = Tab::Processes;
                        }
                        ui.label(process.pid.to_string());
                        ui.label(format!("{:.1}%", process.cpu_pct));
                        ui.label(fmt_bytes(process.mem_bytes));
                        ui.label(format!(
                            "{}/s",
                            fmt_bytes((process.net_rx_bps + process.net_tx_bps) as u64)
                        ));
                        ui.label(format!(
                            "{}/s",
                            fmt_bytes((process.disk_read_bps + process.disk_write_bps) as u64)
                        ));
                        ui.end_row();
                    }
                });
        });
    }

    fn plot_ui<F: Fn(&SysSample) -> f64>(
        &self,
        ui: &mut egui::Ui,
        id: &str,
        samples: &[SysSample],
        value: F,
        max: f64,
        metric: GraphMetric,
        series_name: &'static str,
    ) -> Option<(i64, GraphMetric)> {
        let base = samples.first().map(|s| s.ts).unwrap_or(0);
        let points: Vec<[f64; 2]> = samples
            .iter()
            .map(|s| [((s.ts - base) as f64) / 1000.0, value(s)])
            .collect();
        let response = Plot::new(id)
            .height(150.0)
            .include_y(0.0)
            .include_y(max)
            .legend(Legend::default())
            .label_formatter(move |position| match position {
                HoverPosition::NearDataPoint { position, .. } => Some(format!(
                    "{}\n{:.2}",
                    fmt_ts(base + (position.x * 1000.0) as i64),
                    position.y
                )),
                HoverPosition::Elsewhere { .. } => None,
            })
            .show(ui, |plot| {
                plot.line(
                    Line::new(series_name, PlotPoints::new(points))
                        .width(1.5)
                        .name(series_name),
                );
            });
        if response.response.clicked() {
            if let Some(pos) = response.response.interact_pointer_pos() {
                let target = response.transform.value_from_position(pos).x;
                if let Some(sample) = samples.iter().min_by(|a, b| {
                    let ax = ((a.ts - base) as f64 / 1000.0 - target).abs();
                    let bx = ((b.ts - base) as f64 / 1000.0 - target).abs();
                    ax.total_cmp(&bx)
                }) {
                    return Some((sample.ts, metric));
                }
            }
        }
        None
    }

    fn plot_dual_ui<F: Fn(&SysSample) -> f64, G: Fn(&SysSample) -> f64>(
        &self,
        ui: &mut egui::Ui,
        id: &str,
        samples: &[SysSample],
        value_a: F,
        value_b: G,
        metric: GraphMetric,
        name_a: &'static str,
        name_b: &'static str,
    ) -> Option<(i64, GraphMetric)> {
        let base = samples.first().map(|s| s.ts).unwrap_or(0);
        let points_a: Vec<[f64; 2]> = samples
            .iter()
            .map(|s| [((s.ts - base) as f64) / 1000.0, value_a(s)])
            .collect();
        let points_b: Vec<[f64; 2]> = samples
            .iter()
            .map(|s| [((s.ts - base) as f64) / 1000.0, value_b(s)])
            .collect();
        let response = Plot::new(id)
            .height(150.0)
            .include_y(0.0)
            .legend(Legend::default())
            .label_formatter(move |position| match position {
                HoverPosition::NearDataPoint { position, .. } => Some(format!(
                    "{}\n{:.2}",
                    fmt_ts(base + (position.x * 1000.0) as i64),
                    position.y
                )),
                HoverPosition::Elsewhere { .. } => None,
            })
            .show(ui, |plot| {
                plot.line(
                    Line::new(name_a, PlotPoints::new(points_a))
                        .width(1.5)
                        .name(name_a),
                );
                plot.line(
                    Line::new(name_b, PlotPoints::new(points_b))
                        .width(1.5)
                        .name(name_b),
                );
            });
        if response.response.clicked() {
            if let Some(pos) = response.response.interact_pointer_pos() {
                let target = response.transform.value_from_position(pos).x;
                if let Some(sample) = samples.iter().min_by(|a, b| {
                    let ax = ((a.ts - base) as f64 / 1000.0 - target).abs();
                    let bx = ((b.ts - base) as f64 / 1000.0 - target).abs();
                    ax.total_cmp(&bx)
                }) {
                    return Some((sample.ts, metric));
                }
            }
        }
        None
    }

    fn processes_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.text_edit_singleline(&mut self.process_filter);
            if ui.button("Clear").clicked() {
                self.process_filter.clear();
            }
            ui.small("Click a PID to inspect it on the right.");
        });
        ui.horizontal_wrapped(|ui| {
            sort_button(
                ui,
                &mut self.sort_proc,
                &mut self.sort_proc_asc,
                ProcessSort::Name,
                "Name",
            );
            sort_button(
                ui,
                &mut self.sort_proc,
                &mut self.sort_proc_asc,
                ProcessSort::Pid,
                "PID",
            );
            sort_button(
                ui,
                &mut self.sort_proc,
                &mut self.sort_proc_asc,
                ProcessSort::Cpu,
                "CPU",
            );
            sort_button(
                ui,
                &mut self.sort_proc,
                &mut self.sort_proc_asc,
                ProcessSort::Memory,
                "RAM",
            );
            sort_button(
                ui,
                &mut self.sort_proc,
                &mut self.sort_proc_asc,
                ProcessSort::Disk,
                "Disk",
            );
            sort_button(
                ui,
                &mut self.sort_proc,
                &mut self.sort_proc_asc,
                ProcessSort::Network,
                "Network",
            );
        });
        ui.small("CPU is percent of total system, matching Task Manager.");
        ui.separator();
        ui.columns(2, |columns| {
            egui::ScrollArea::vertical()
                .id_salt("process-table-scroll")
                .max_height(560.0)
                .show(&mut columns[0], |ui| {
                    self.process_table_ui(ui);
                });
            egui::ScrollArea::vertical()
                .id_salt("process-detail-scroll")
                .max_height(560.0)
                .show(&mut columns[1], |ui| {
                    self.process_detail_ui(ui);
                });
        });
    }

    fn process_table_ui(&mut self, ui: &mut egui::Ui) {
        let procs = self.sorted_processes();
        egui::Grid::new("process-grid")
            .num_columns(9)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("PID");
                ui.strong("Name");
                ui.strong("CPU");
                ui.strong("RAM");
                ui.strong("Disk R");
                ui.strong("Disk W");
                ui.strong("Net in");
                ui.strong("Net out");
                ui.strong("Threads");
                ui.end_row();
                for p in procs.iter().take(400) {
                    let selected = self.selected_pid == Some(p.pid);
                    if ui.selectable_label(selected, p.pid.to_string()).clicked() {
                        self.select_process(p.pid);
                    }
                    let name = ui.label(&p.name).on_hover_text(if p.path.is_empty() {
                        "path not captured".to_string()
                    } else {
                        p.path.clone()
                    });
                    if p.path.is_empty() {
                        name.on_hover_text("path not captured");
                    }
                    ui.label(format!("{:.1}%", p.cpu_pct));
                    ui.label(fmt_bytes(p.mem_bytes));
                    ui.label(format!("{}/s", fmt_bytes(p.disk_read_bps as u64)));
                    ui.label(format!("{}/s", fmt_bytes(p.disk_write_bps as u64)));
                    ui.label(format!("{}/s", fmt_bytes(p.net_rx_bps as u64)));
                    ui.label(format!("{}/s", fmt_bytes(p.net_tx_bps as u64)));
                    ui.label(p.thread_count.to_string());
                    ui.end_row();
                }
            });
    }

    fn select_process(&mut self, pid: u32) {
        self.selected_pid = Some(pid);
        let to = now_ms();
        let from = self.range.from(to);
        if let Ok(db) = self.store.lock() {
            self.process_history = db.process_history(pid, from, to, 5_000).unwrap_or_default();
            self.selected_start = db.process_start_before(pid, to).ok().flatten();
        }
        let process = self.processes.iter().find(|p| p.pid == pid).cloned();
        if let Some(process) = process {
            if !process.path.is_empty() {
                let signature = crate::signature::verify(&process.path);
                let hash = crate::hash::sha256_file(&process.path).unwrap_or_default();
                self.selected_signature = Some((pid, signature, hash));
            } else {
                self.selected_signature = None;
            }
        } else {
            self.selected_signature = None;
        }
    }

    fn process_detail_ui(&mut self, ui: &mut egui::Ui) {
        let Some(pid) = self.selected_pid else {
            ui.label("Select a process to see its executable, signature, ancestry, trust status and history.");
            return;
        };
        let Some(p) = self.processes.iter().find(|p| p.pid == pid).cloned() else {
            ui.label(format!(
                "Process {pid} is no longer in the current snapshot."
            ));
            return;
        };
        ui.heading(format!("{} | pid {}", p.name, p.pid));
        let trusted = is_trusted_path(&self.config, &p.path);
        ui.horizontal_wrapped(|ui| {
            if trusted {
                egui::Frame::NONE
                    .fill(egui::Color32::from_rgb(28, 70, 45))
                    .inner_margin(4.0)
                    .show(ui, |ui| ui.label("TRUSTED"));
            } else if p.path.is_empty() {
                ui.colored_label(egui::Color32::from_rgb(240, 190, 90), "PATH UNKNOWN");
            } else if is_unusual_path(&p.path) {
                ui.colored_label(egui::Color32::from_rgb(240, 95, 95), "USER-WRITABLE PATH");
            } else {
                ui.colored_label(egui::Color32::from_rgb(120, 210, 180), "NORMAL PATH");
            }
            ui.monospace(format!("started {}", fmt_ts(p.started)));
            ui.monospace(format!("{} threads", p.thread_count));
        });
        let path_text = format!(
            "path: {}",
            if p.path.is_empty() {
                "not captured"
            } else {
                &p.path
            }
        );
        ui.add(egui::Label::new(egui::RichText::new(path_text).monospace()).truncate())
            .on_hover_text(&p.path);
        let cmd_text = format!(
            "cmd: {}",
            if p.command_line.is_empty() {
                "not captured"
            } else {
                &p.command_line
            }
        );
        ui.add(egui::Label::new(egui::RichText::new(cmd_text).monospace()).truncate())
            .on_hover_text(&p.command_line);
        ui.monospace(format!("parent: {} | user: {}", p.parent_pid, p.user));
        if let Some(start) = &self.selected_start {
            ui.monospace(format!(
                "launch risk: {}/100 | severity {}",
                start.risk, start.severity
            ));
            if let Some(extra) = &start.extra {
                if let Some(attribution) = extra.get("attribution") {
                    if !attribution.is_null() {
                        ui.monospace(format!(
                            "why it started: {} {} [{}]",
                            attribution
                                .get("kind")
                                .and_then(|v| v.as_str())
                                .unwrap_or("?"),
                            attribution
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("?"),
                            attribution
                                .get("confidence")
                                .and_then(|v| v.as_str())
                                .unwrap_or("?")
                        ));
                    }
                }
            }
        }
        if let Some((cached_pid, signature, hash)) = self.selected_signature.clone() {
            if cached_pid == pid {
                ui.separator();
                ui.strong("Authenticode / trust");
                ui.monospace(format!("signature: {}", signature.status));
                if let Some(publisher) = &signature.publisher {
                    ui.monospace(format!("publisher: {publisher}"));
                }
                if let Some(detail) = &signature.detail {
                    ui.small(detail);
                }
                if !hash.is_empty() {
                    ui.monospace(format!("sha256: {hash}"));
                    let hash_trusted = is_trusted_hash(&self.config, &hash);
                    ui.small(if hash_trusted {
                        "this exact file hash is trusted"
                    } else {
                        "this exact file hash is not trusted"
                    });
                    if ui.button("Trust this SHA-256").clicked() {
                        self.trust_hash(hash.clone());
                    }
                }
                if signature.unsigned() {
                    ui.colored_label(
                        egui::Color32::from_rgb(240, 190, 90),
                        "Unsigned. Watchdog itself is unsigned in this build; trust it explicitly or trust its hash.",
                    );
                }
            }
        }
        ui.horizontal_wrapped(|ui| {
            if !p.path.is_empty() && ui.button("Trust this program").clicked() {
                self.trust_program(p.path.clone());
            }
            if ui.button("Copy path").clicked() {
                ui.ctx().copy_text(p.path.clone());
            }
            if ui.button("Open folder").clicked() {
                if let Some(folder) = Path::new(&p.path).parent() {
                    tray::open_path(folder);
                }
            }
        });
        if let Ok(db) = self.store.lock() {
            let chain = db.process_chain(pid, now_ms());
            if !chain.is_empty() {
                ui.separator();
                ui.strong("Ancestry");
                let text = chain
                    .iter()
                    .map(|(name, pid, _)| format!("{name} ({pid})"))
                    .collect::<Vec<_>>()
                    .join("  ->  ");
                ui.monospace(text);
                for (name, pid, cmd) in chain.iter().rev().take(5) {
                    ui.small(format!("{name} [{pid}] {cmd}"));
                }
            }
        }
        ui.separator();
        let history = self.process_history.clone();
        let mut graph_click = None;
        ui.columns(2, |columns| {
            columns[0].heading("CPU history");
            graph_click = process_plot(
                &mut columns[0],
                "proc-cpu",
                &history,
                |p| p.cpu_pct as f64,
                100.0,
            );
            columns[1].heading("Memory history");
            if graph_click.is_none() {
                graph_click = process_plot(
                    &mut columns[1],
                    "proc-mem",
                    &history,
                    |p| p.mem_bytes as f64,
                    0.0,
                );
            }
        });
        ui.columns(2, |columns| {
            columns[0].heading("Network in/out");
            if graph_click.is_none() {
                graph_click = process_plot(
                    &mut columns[0],
                    "proc-net-in",
                    &history,
                    |p| p.net_rx_bps,
                    0.0,
                );
            }
            if graph_click.is_none() {
                graph_click = process_plot(
                    &mut columns[0],
                    "proc-net-out",
                    &history,
                    |p| p.net_tx_bps,
                    0.0,
                );
            }
            columns[1].heading("Disk read/write");
            if graph_click.is_none() {
                graph_click = process_plot(
                    &mut columns[1],
                    "proc-disk-r",
                    &history,
                    |p| p.disk_read_bps,
                    0.0,
                );
            }
            if graph_click.is_none() {
                graph_click = process_plot(
                    &mut columns[1],
                    "proc-disk-w",
                    &history,
                    |p| p.disk_write_bps,
                    0.0,
                );
            }
        });
        if let Some(ts) = graph_click {
            if let Some(point) = history.iter().min_by_key(|p| (p.ts - ts).abs()) {
                self.status_message = format!(
                    "{} at {}: CPU {:.1}% | RAM {} | disk {}/s | net {}/s",
                    point.name,
                    fmt_ts(point.ts),
                    point.cpu_pct,
                    fmt_bytes(point.mem_bytes),
                    fmt_bytes((point.disk_read_bps + point.disk_write_bps) as u64),
                    fmt_bytes((point.net_rx_bps + point.net_tx_bps) as u64)
                );
            }
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("End process").clicked() {
                self.confirm_kill = Some((pid, false));
            }
            if ui.button("End tree").clicked() {
                self.confirm_kill = Some((pid, true));
            }
            if ui.button("Hide window").clicked() {
                match crate::actions::hide_window(pid) {
                    Ok(count) => self.status_message = format!("hid {count} window(s)"),
                    Err(err) => self.status_message = format!("hide failed: {err}"),
                }
            }
        });
        if let Some((pending, tree)) = self.confirm_kill {
            if pending == pid {
                let mut confirmed = false;
                let mut cancelled = false;
                ui.horizontal(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(240, 95, 95),
                        if tree {
                            "End this process and all of its children?"
                        } else {
                            "End this process?"
                        },
                    );
                    if ui.button("Confirm end").clicked() {
                        confirmed = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancelled = true;
                    }
                });
                if confirmed {
                    let result = if tree {
                        crate::actions::kill_tree(pid).map(|count| count as i32)
                    } else {
                        crate::actions::kill(pid).map(|_| 1)
                    };
                    match result {
                        Ok(count) => {
                            self.status_message = format!("ended {count} process(es)");
                            crate::logging::log(format!(
                                "ended {count} process(es), root pid {pid}"
                            ));
                        }
                        Err(err) => self.status_message = format!("end failed: {err}"),
                    }
                    self.confirm_kill = None;
                    self.refresh();
                } else if cancelled {
                    self.confirm_kill = None;
                }
            }
        }
    }

    fn trust_program(&mut self, path: String) {
        if let Ok(mut cfg) = self.config.write() {
            if !cfg
                .trusted_paths
                .iter()
                .any(|known| known.eq_ignore_ascii_case(&path))
            {
                cfg.trusted_paths.push(path.clone());
            }
            let _ = crate::config::save(&cfg);
        }
        self.trusted_paths_text = self
            .config
            .read()
            .map(|cfg| cfg.trusted_paths.join("\n"))
            .unwrap_or_default();
        self.status_message = format!("trusted {path}");
    }

    fn trust_hash(&mut self, hash: String) {
        if let Ok(mut cfg) = self.config.write() {
            if !cfg
                .trusted_hashes
                .iter()
                .any(|known| known.eq_ignore_ascii_case(&hash))
            {
                cfg.trusted_hashes.push(hash.clone());
            }
            let _ = crate::config::save(&cfg);
        }
        self.trusted_hashes_text = self
            .config
            .read()
            .map(|cfg| cfg.trusted_hashes.join("\n"))
            .unwrap_or_default();
        self.status_message = format!("trusted sha256 {hash}");
    }

    fn network_ui(&mut self, ui: &mut egui::Ui) {
        if let Some(s) = self.samples.last() {
            ui.horizontal_wrapped(|ui| {
                metric_card(ui, "In", format!("{}/s", fmt_bytes(s.net_rx_bps as u64)));
                metric_card(ui, "Out", format!("{}/s", fmt_bytes(s.net_tx_bps as u64)));
                metric_card(ui, "Connections", self.connections.len().to_string());
            });
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            sort_button(
                ui,
                &mut self.sort_conn,
                &mut self.sort_conn_asc,
                ConnSort::Bytes,
                "Size",
            );
            sort_button(
                ui,
                &mut self.sort_conn,
                &mut self.sort_conn_asc,
                ConnSort::Process,
                "Process",
            );
            sort_button(
                ui,
                &mut self.sort_conn,
                &mut self.sort_conn_asc,
                ConnSort::Pid,
                "PID",
            );
            sort_button(
                ui,
                &mut self.sort_conn,
                &mut self.sort_conn_asc,
                ConnSort::Protocol,
                "Proto",
            );
            sort_button(
                ui,
                &mut self.sort_conn,
                &mut self.sort_conn_asc,
                ConnSort::Local,
                "Local",
            );
            sort_button(
                ui,
                &mut self.sort_conn,
                &mut self.sort_conn_asc,
                ConnSort::Remote,
                "Remote",
            );
            sort_button(
                ui,
                &mut self.sort_conn,
                &mut self.sort_conn_asc,
                ConnSort::State,
                "State",
            );
        });
        ui.separator();
        let rows = self.sorted_connections();
        egui::Grid::new("conn-grid")
            .num_columns(8)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Process");
                ui.strong("PID");
                ui.strong("Proto");
                ui.strong("Local");
                ui.strong("Remote");
                ui.strong("State");
                ui.strong("In/s");
                ui.strong("Out/s");
                ui.end_row();
                for (conn, rx, tx) in rows.iter().take(400) {
                    ui.label(&conn.process);
                    ui.label(conn.pid.to_string());
                    ui.label(&conn.protocol);
                    ui.monospace(&conn.local);
                    ui.monospace(&conn.remote);
                    ui.label(&conn.state);
                    ui.label(fmt_bytes(*rx as u64));
                    ui.label(fmt_bytes(*tx as u64));
                    ui.end_row();
                }
            });

        ui.add_space(12.0);
        ui.heading("DNS queries");
        let dns: Vec<&Event> = self
            .events
            .iter()
            .filter(|e| e.kind == EventKind::Dns)
            .take(150)
            .collect();
        for event in dns {
            ui.horizontal(|ui| {
                ui.small(fmt_ts(event.ts));
                ui.monospace(&event.detail);
            });
        }
    }

    fn events_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Search");
            ui.text_edit_singleline(&mut self.filter);
            ui.label("Min severity");
            ui.add(egui::DragValue::new(&mut self.min_severity).range(0..=3));
            if ui.button("Refresh").clicked() {
                self.refresh();
            }
        });
        ui.horizontal(|ui| {
            sort_button(
                ui,
                &mut self.sort_event,
                &mut self.sort_event_asc,
                EventSort::Time,
                "Time",
            );
            sort_button(
                ui,
                &mut self.sort_event,
                &mut self.sort_event_asc,
                EventSort::Severity,
                "Severity",
            );
            sort_button(
                ui,
                &mut self.sort_event,
                &mut self.sort_event_asc,
                EventSort::Kind,
                "Kind",
            );
            sort_button(
                ui,
                &mut self.sort_event,
                &mut self.sort_event_asc,
                EventSort::Process,
                "Process",
            );
            if ui.button("Export CSV").clicked() {
                self.export(false);
            }
            if ui.button("Export JSON").clicked() {
                self.export(true);
            }
            if ui.button("Export all").clicked() {
                self.export_all();
            }
            if ui.button("Export agent report").clicked() {
                self.export_agent_bundle();
            }
            if ui.button("Open exports").clicked() {
                let path = self.paths.exports.clone();
                tray::open_path(&path);
            }
        });
        if let Some(ts) = self.correlation_ts {
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(240, 190, 90),
                        format!(
                            "Correlation filter is ON: showing only events within 5 seconds of {}.",
                            fmt_ts(ts)
                        ),
                    );
                    if ui.button("Show all events").clicked() {
                        self.correlation_ts = None;
                    }
                });
            });
        }
        ui.horizontal(|ui| {
            if ui.button("Correlate +/-5s").clicked() {
                if let Some(id) = &self.selected_event {
                    self.correlation_ts = self
                        .events
                        .iter()
                        .find(|e| &e.id == id)
                        .map(|e| e.ts);
                }
            }
            if ui.button("Clear correlation").clicked() {
                self.correlation_ts = None;
            }
            if let Some(ts) = self.correlation_ts {
                ui.label(format!("correlated at {}", fmt_ts(ts)));
            }
            ui.separator();
            if ui.button("Catch up from Windows logs").clicked() {
                let since = self.range.from(now_ms());
                let recovered = crate::forensic::catch_up(since, 500, &self.source_index);
                let count = recovered.len();
                let result = self
                    .store
                    .lock()
                    .ok()
                    .map(|db| db.insert_events(&recovered));
                match result {
                    Some(Ok(())) => {
                        self.last_catchup = format!(
                            "imported {count} event(s) from Security 4688/4689, Sysmon and PowerShell logs (Security needs administrator)"
                        );
                        crate::logging::log(&self.last_catchup);
                        self.refresh();
                    }
                    Some(Err(err)) => {
                        self.last_catchup = format!("catch-up failed: {err}");
                    }
                    None => {
                        self.last_catchup = "catch-up failed: database is busy".into();
                    }
                }
            }
            if !self.last_catchup.is_empty() {
                ui.small(&self.last_catchup);
            }
        });
        ui.separator();
        let events = self.visible_events();
        egui::ScrollArea::vertical()
            .id_salt("event-table-scroll")
            .max_height(360.0)
            .show(ui, |ui| {
                egui::Grid::new("event-grid")
                    .num_columns(7)
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Time");
                        ui.strong("Risk");
                        ui.strong("Sev");
                        ui.strong("Kind");
                        ui.strong("Process");
                        ui.strong("PID");
                        ui.strong("Detail");
                        ui.end_row();
                        for event in events.iter().take(1_000) {
                            let selected =
                                self.selected_event.as_deref() == Some(event.id.as_str());
                            if ui.selectable_label(selected, fmt_ts(event.ts)).clicked() {
                                self.selected_event = Some(event.id.clone());
                            }
                            ui.colored_label(
                                severity_color(event.severity),
                                format!("{}/100", event.risk),
                            );
                            ui.label(
                                egui::RichText::new(event.severity.to_string())
                                    .color(severity_color(event.severity)),
                            );
                            ui.label(event.kind.as_str());
                            ui.label(&event.process);
                            ui.label(event.pid.map(|v| v.to_string()).unwrap_or_default());
                            ui.label(&event.detail);
                            ui.end_row();
                        }
                    });
            });
        if let Some(event) = self
            .selected_event
            .as_ref()
            .and_then(|id| self.events.iter().find(|e| &e.id == id))
            .cloned()
        {
            self.event_detail_ui(ui, &event);
        }
    }

    fn event_detail_ui(&mut self, ui: &mut egui::Ui, event: &Event) {
        let mut path = event.path.clone();
        let mut cmd = event.command_line.clone();
        let mut parent = event.parent_pid;
        if path.is_empty() || cmd.is_empty() || parent.is_none() {
            if let Some(pid) = event.pid {
                let start = self
                    .store
                    .lock()
                    .ok()
                    .and_then(|db| db.nearest_process_start(pid, event.ts).ok().flatten())
                    .or_else(|| {
                        self.events
                            .iter()
                            .filter(|e| e.kind == EventKind::ProcessStart && e.pid == Some(pid))
                            .min_by_key(|e| (e.ts - event.ts).abs())
                            .cloned()
                    });
                if let Some(start) = start {
                    if path.is_empty() {
                        path = start.path.clone();
                    }
                    if cmd.is_empty() {
                        cmd = start.command_line.clone();
                    }
                    if parent.is_none() {
                        parent = start.parent_pid;
                    }
                }
            }
        }
        let parent_name = parent
            .and_then(|ppid| {
                self.processes
                    .iter()
                    .find(|p| p.pid == ppid)
                    .map(|p| p.name.clone())
                    .or_else(|| {
                        self.events
                            .iter()
                            .find(|e| e.kind == EventKind::ProcessStart && e.pid == Some(ppid))
                            .map(|e| e.process.clone())
                    })
            })
            .unwrap_or_else(|| "unknown".into());
        let parent_cmd = parent
            .and_then(|ppid| {
                self.events
                    .iter()
                    .find(|e| e.kind == EventKind::ProcessStart && e.pid == Some(ppid))
                    .map(|e| e.command_line.clone())
            })
            .unwrap_or_default();

        let pid = event.pid;
        let chain = self.chain_for(event, pid);
        let analysis = crate::decode::analyze(&cmd);
        let sig = crate::signature::verify(&path);
        let attribution =
            self.source_index
                .attribute(&event.process, &cmd, &path, Some(parent_name.as_str()));
        let hidden = extra_bool(event, "hidden");
        let elevated = extra_bool(event, "elevated");
        let in_temp = extra_bool(event, "in_temp") || is_temp_path(&path);
        let facts = crate::risk::Facts {
            signed: if sig.signed() {
                Some(true)
            } else if sig.unsigned() {
                Some(false)
            } else {
                None
            },
            hidden,
            elevated,
            unusual_path: is_unusual_path(&path),
            in_temp,
            has_parent: parent.is_some(),
            download_cradle: analysis.reasons.contains(&"download_cradle"),
            in_memory: analysis.reasons.contains(&"in_memory"),
            encoded: analysis.reasons.contains(&"encoded_command"),
            lolbin: analysis.reasons.contains(&"lolbin"),
            policy_bypass: analysis.reasons.contains(&"policy_bypass"),
            hidden_interpreter: analysis.reasons.contains(&"hidden_interpreter"),
            recently_created: false,
            short_lived_ms: event.lifetime_ms,
        };
        let computed = crate::risk::score(&facts);
        let factors = {
            let stored = extra_factors(event);
            if stored.is_empty() {
                computed.factors
            } else {
                stored
            }
        };
        let risk_score = if event.risk > 0 {
            event.risk
        } else {
            computed.score
        };
        let techniques = {
            let stored = extra_techniques(event);
            if stored.is_empty() {
                crate::attribution::techniques(
                    attribution.as_ref(),
                    &analysis.reasons,
                    analysis.interpreter.as_deref(),
                )
            } else {
                stored
            }
        };

        let related: Vec<Event> = self
            .events
            .iter()
            .filter(|e| {
                e.id != event.id
                    && (e.ts - event.ts).abs() <= 30_000
                    && (e.pid == event.pid
                        || (event.pid.is_some() && e.parent_pid == event.pid)
                        || (event.parent_pid.is_some() && e.pid == event.parent_pid))
            })
            .take(20)
            .cloned()
            .collect();

        let mut kill_request: Option<(u32, bool)> = None;
        let mut hide_request: Option<u32> = None;
        let mut freeze_request: Option<u32> = None;
        let mut resume_request: Option<u32> = None;
        let mut trust_request: Option<String> = None;

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.heading(format!("{} | {}", event.process, event.kind.as_str()));
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("time {}", fmt_ts(event.ts)));
                ui.monospace(format!("severity {}", event.severity));
                ui.monospace(format!(
                    "pid {}",
                    pid.map(|v| v.to_string()).unwrap_or_else(|| "n/a".into())
                ));
                if let Some(lifetime) = event.lifetime_ms {
                    ui.monospace(format!("lifetime {lifetime} ms"));
                }
            });
            ui.monospace(format!("detail: {}", event.detail));

            ui.separator();
            ui.strong("Risk");
            ui.horizontal(|ui| {
                ui.add(
                    egui::ProgressBar::new(risk_score as f32 / 100.0)
                        .desired_width(220.0)
                        .text(format!("{risk_score}/100")),
                );
                if factors.is_empty() {
                    ui.small("no risk factors");
                }
            });
            for (reason, weight) in &factors {
                ui.monospace(format!("+{weight:<3} {reason}"));
            }
            if let Some(extra) = &event.extra {
                if let Some(reasons) = extra.get("reasons").and_then(|value| value.as_array()) {
                    if !reasons.is_empty() {
                        ui.strong("Verdict");
                        for reason in reasons {
                            if let Some(text) = reason.as_str() {
                                ui.monospace(format!("- {text}"));
                            }
                        }
                    }
                }
                if let Some(response) = extra.get("response") {
                    let action = response
                        .get("action")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?");
                    let detail = response
                        .get("detail")
                        .and_then(|value| value.as_str())
                        .unwrap_or("");
                    ui.horizontal_wrapped(|ui| {
                        ui.strong("Response:");
                        ui.monospace(format!("{action} {detail}"));
                    });
                }
            }

            ui.separator();
            ui.strong("Why it started");
            if let Some(attribution) = &attribution {
                ui.monospace(format!(
                    "{}: {}  [{}]",
                    attribution.kind, attribution.name, attribution.confidence
                ));
                ui.small(&attribution.evidence);
            } else {
                ui.monospace(format!(
                    "started by: {} (pid {})",
                    parent_name,
                    parent
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "n/a".into())
                ));
            }
            if !chain.is_empty() {
                let mut text: Vec<String> = chain
                    .iter()
                    .map(|(name, pid)| format!("{name} ({pid})"))
                    .collect();
                text.push(format!(
                    "{} ({})",
                    event.process,
                    pid.map(|v| v.to_string()).unwrap_or_else(|| "?".into())
                ));
                ui.monospace(format!("chain: {}", text.join(" -> ")));
            }
            if !parent_cmd.is_empty() {
                ui.small(format!("parent command: {parent_cmd}"));
            }

            if path.is_empty() {
                ui.monospace("file: not captured");
            } else {
                ui.monospace(format!("file: {path}"));
                match std::fs::metadata(&path) {
                    Ok(meta) => {
                        let modified = meta
                            .modified()
                            .map(fmt_system_time)
                            .unwrap_or_else(|_| "unknown".into());
                        let created = meta
                            .created()
                            .map(fmt_system_time)
                            .unwrap_or_else(|_| "unknown".into());
                        ui.monospace(format!(
                            "size {} | modified {} | created {}",
                            fmt_bytes(meta.len()),
                            modified,
                            created
                        ));
                        if ui.button("Open containing folder").clicked() {
                            if let Some(folder) = Path::new(&path).parent() {
                                tray::open_path(folder);
                            }
                        }
                    }
                    Err(_) => {
                        ui.monospace("file is not present now");
                    }
                }
            }
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("signature: {}", sig.status));
                if let Some(publisher) = &sig.publisher {
                    ui.monospace(format!("publisher: {publisher}"));
                }
                if let Some(detail) = &sig.detail {
                    ui.small(detail);
                }
                if hidden {
                    ui.monospace("window: no visible window");
                }
                if elevated {
                    ui.monospace("elevated");
                }
                if in_temp {
                    ui.monospace("temp path");
                }
            });

            ui.separator();
            ui.strong("Launch command");
            if cmd.is_empty() {
                ui.monospace("not captured");
            } else {
                ui.add(egui::Label::new(egui::RichText::new(&cmd).monospace()).wrap());
                let args = split_command_line(&cmd);
                if args.len() > 1 {
                    ui.label("Launch arguments");
                    for (index, arg) in args.iter().enumerate().skip(1) {
                        ui.monospace(format!("[{index}] {arg}"));
                    }
                }
                ui.horizontal(|ui| {
                    if ui.button("Copy command").clicked() {
                        ui.ctx().copy_text(cmd.clone());
                    }
                    if let Some(decoded) = &analysis.decoded {
                        if ui.button("Copy decoded").clicked() {
                            ui.ctx().copy_text(decoded.clone());
                        }
                    }
                });
                if let Some(decoded) = &analysis.decoded {
                    ui.separator();
                    ui.strong("Decoded command");
                    ui.add(egui::Label::new(egui::RichText::new(decoded).monospace()).wrap());
                }
                if !analysis.flags.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.small("flags:");
                        for flag in &analysis.flags {
                            ui.monospace(flag);
                        }
                    });
                }
            }

            if !techniques.is_empty() {
                ui.separator();
                ui.strong("MITRE ATT&CK");
                for (id, name) in &techniques {
                    ui.monospace(format!("{id}  {name}"));
                }
            }

            if let Some(pid) = pid {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Freeze").clicked() {
                        freeze_request = Some(pid);
                    }
                    if ui.button("Resume").clicked() {
                        resume_request = Some(pid);
                    }
                    if ui.button("End process").clicked() {
                        kill_request = Some((pid, false));
                    }
                    if ui.button("End tree").clicked() {
                        kill_request = Some((pid, true));
                    }
                    if ui.button("Hide window").clicked() {
                        hide_request = Some(pid);
                    }
                    if !path.is_empty() && ui.button("Trust this program").clicked() {
                        trust_request = Some(path.clone());
                    }
                });
            }

            if let Some(extra) = &event.extra {
                ui.collapsing("Raw context", |ui| {
                    ui.monospace(
                        serde_json::to_string_pretty(extra).unwrap_or_else(|_| extra.to_string()),
                    );
                });
            }

            if !related.is_empty() {
                ui.collapsing(
                    format!("Related activity ({} events, 30s)", related.len()),
                    |ui| {
                        for related_event in &related {
                            ui.horizontal(|ui| {
                                ui.small(fmt_ts(related_event.ts));
                                ui.monospace(related_event.kind.as_str());
                                ui.label(&related_event.detail);
                            });
                        }
                    },
                );
            }
        });

        if let Some(request) = kill_request {
            self.confirm_kill = Some(request);
        }
        if let Some(pid) = hide_request {
            match crate::actions::hide_window(pid) {
                Ok(count) => {
                    self.status_message = format!("hid {count} window(s)");
                    crate::logging::log(format!("hid window for pid {pid}"));
                }
                Err(err) => {
                    self.status_message = format!("hide failed: {err}");
                }
            }
        }
        if let Some(pid) = freeze_request {
            match crate::actions::suspend_tree(pid) {
                Ok(count) => {
                    self.status_message = format!("froze {count} process(es)");
                    crate::logging::log(format!("froze {count} process(es), root pid {pid}"));
                }
                Err(err) => self.status_message = format!("freeze failed: {err}"),
            }
            self.refresh();
        }
        if let Some(pid) = resume_request {
            match crate::actions::resume_tree(pid) {
                Ok(count) => {
                    self.status_message = format!("resumed {count} process(es)");
                    crate::logging::log(format!("resumed {count} process(es), root pid {pid}"));
                }
                Err(err) => self.status_message = format!("resume failed: {err}"),
            }
            self.refresh();
        }
        if let Some(path) = trust_request {
            if let Ok(mut cfg) = self.config.write() {
                if !cfg
                    .trusted_paths
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(&path))
                {
                    cfg.trusted_paths.push(path.clone());
                }
                let _ = crate::config::save(&cfg);
            }
            self.trusted_paths_text = self
                .config
                .read()
                .map(|cfg| cfg.trusted_paths.join("\n"))
                .unwrap_or_default();
            self.status_message = format!("trusted {path}");
        }
        if let Some((pending, tree)) = self.confirm_kill {
            if pid == Some(pending) {
                let mut confirmed = false;
                let mut cancelled = false;
                ui.horizontal(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(240, 95, 95),
                        if tree {
                            "End this process and all of its children?"
                        } else {
                            "End this process?"
                        },
                    );
                    if ui.button("Confirm end").clicked() {
                        confirmed = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancelled = true;
                    }
                });
                if confirmed {
                    let result = if tree {
                        crate::actions::kill_tree(pending).map(|count| count as i32)
                    } else {
                        crate::actions::kill(pending).map(|_| 1)
                    };
                    match result {
                        Ok(count) => {
                            self.status_message = format!("ended {count} process(es)");
                            crate::logging::log(format!(
                                "ended {count} process(es), root pid {pending}"
                            ));
                        }
                        Err(err) => {
                            self.status_message = format!("end failed: {err}");
                        }
                    }
                    self.confirm_kill = None;
                    self.refresh();
                } else if cancelled {
                    self.confirm_kill = None;
                }
            }
        }
    }

    fn chain_for(&self, event: &Event, pid: Option<u32>) -> Vec<(String, u32)> {
        let from_extra = extra_chain(event);
        if !from_extra.is_empty() {
            return from_extra;
        }
        if let Some(pid) = pid {
            if let Ok(db) = self.store.lock() {
                return db
                    .process_chain(pid, event.ts)
                    .into_iter()
                    .map(|(name, pid, _)| (name, pid))
                    .collect();
            }
        }
        Vec::new()
    }

    fn persistence_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Refresh").clicked() {
                self.refresh();
            }
            ui.label(format!("{} entries", self.persistence.len()));
            ui.small(format!(
                "{} sources indexed for launch attribution",
                self.source_index.len()
            ));
        });
        ui.separator();
        egui::Grid::new("persist-grid")
            .num_columns(5)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Source");
                ui.strong("Name");
                ui.strong("Value");
                ui.strong("Location");
                ui.strong("Seen");
                ui.end_row();
                for item in self.persistence.iter().take(1_000) {
                    ui.label(&item.source);
                    ui.label(&item.name);
                    ui.monospace(&item.value);
                    ui.label(&item.location);
                    ui.small(fmt_ts(item.ts));
                    ui.end_row();
                }
            });
    }

    fn baits_ui(&mut self, ui: &mut egui::Ui) {
        let status = self.status_snapshot.clone();
        ui.horizontal_wrapped(|ui| {
            metric_card(
                ui,
                "GUARD",
                if status.guard_running {
                    format!("armed {}/{}", status.bait_armed, status.bait_count)
                } else if self
                    .config
                    .read()
                    .map(|cfg| cfg.baits_enabled)
                    .unwrap_or(false)
                {
                    "starting".into()
                } else {
                    "off".into()
                },
            );
            metric_card(ui, "BAIT HITS", status.bait_hits.to_string());
            metric_card(
                ui,
                "STORED",
                self.bait_events
                    .iter()
                    .filter(|event| event.kind == EventKind::Bait)
                    .count()
                    .to_string(),
            );
            metric_card(
                ui,
                "RESPONSES",
                if status.guard_running { "on" } else { "off" }.to_string(),
            );
        });
        if !status.last_bait_hit.is_empty() {
            ui.label(
                egui::RichText::new(format!("Last: {}", status.last_bait_hit))
                    .color(egui::Color32::from_rgb(240, 95, 95)),
            );
        }
        if !status.guard_note.is_empty() {
            ui.colored_label(
                egui::Color32::from_rgb(240, 190, 90),
                format!("Guard note: {}", status.guard_note),
            );
        }
        if !status.guard_running {
            ui.colored_label(
                egui::Color32::from_rgb(240, 190, 90),
                "The guard only runs while Watchdog is running. Plant baits and leave it in the tray.",
            );
        }
        ui.add_space(6.0);
        ui.small(
            "Decoy files planted where stealers look. Do not open them; this page shows what is armed.",
        );
        ui.horizontal_wrapped(|ui| {
            if ui.button("Plant recommended baits").clicked() {
                match crate::baits::plant_recommended() {
                    Ok(planted) => {
                        let mut existing = self
                            .store
                            .lock()
                            .ok()
                            .and_then(|db| db.load_baits().ok())
                            .unwrap_or_default();
                        let before = existing.len();
                        existing.extend(planted);
                        if let Ok(db) = self.store.lock() {
                            let _ = db.replace_baits(&existing);
                        }
                        if let Ok(mut cfg) = self.config.write() {
                            cfg.baits_enabled = true;
                            let _ = crate::config::save(&cfg);
                        }
                        self.bait_list = existing;
                        self.bait_message =
                            format!("planted {} bait(s)", self.bait_list.len() - before);
                        self.refresh();
                    }
                    Err(err) => self.bait_message = format!("could not plant baits: {err}"),
                }
            }
            if ui.button("Repair missing").clicked() {
                let repaired = crate::baits::repair(&self.bait_list);
                self.bait_message = format!("repaired {} bait(s)", repaired.len());
            }
            if ui.button("Remove all baits").clicked() {
                let removed = crate::baits::remove_all(&self.bait_list);
                if let Ok(db) = self.store.lock() {
                    let _ = db.clear_baits();
                }
                if let Ok(mut cfg) = self.config.write() {
                    cfg.baits_enabled = false;
                    let _ = crate::config::save(&cfg);
                }
                self.bait_list.clear();
                self.bait_message = format!("removed {} bait(s)", removed.len());
            }
            if ui.button("Guard self-test").clicked() {
                match crate::guard::self_test() {
                    Ok(text) => self.bait_message = text,
                    Err(err) => self.bait_message = format!("guard self-test failed: {err}"),
                }
            }
        });
        if !self.bait_message.is_empty() {
            ui.small(&self.bait_message);
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            let mut cfg = self
                .config
                .read()
                .map(|cfg| cfg.clone())
                .unwrap_or_default();
            let mut changed = false;
            changed |= ui.checkbox(&mut cfg.baits_enabled, "Bait guard").changed();
            changed |= ui
                .checkbox(&mut cfg.miner_detection, "Miner detection")
                .changed();
            changed |= ui
                .checkbox(&mut cfg.clipboard_swap, "Clipboard wallet-swap detection")
                .changed();
            if changed {
                if let Ok(mut global) = self.config.write() {
                    *global = cfg;
                    let _ = crate::config::save(&global);
                }
            }
        });
        ui.horizontal(|ui| {
            let current = self
                .config
                .read()
                .map(|cfg| cfg.response_preset)
                .unwrap_or_default();
            let mut preset = current;
            ui.label("Response");
            egui::ComboBox::from_id_salt("response-preset")
                .selected_text(preset.label())
                .show_ui(ui, |ui| {
                    for option in crate::models::ResponsePreset::all() {
                        if ui
                            .selectable_label(preset == option, option.label())
                            .clicked()
                        {
                            preset = option;
                        }
                    }
                });
            if preset != current {
                if let Ok(mut cfg) = self.config.write() {
                    cfg.response_preset = preset;
                    let _ = crate::config::save(&cfg);
                }
            }
            ui.small(match preset {
                crate::models::ResponsePreset::AlertOnly => "record only",
                crate::models::ResponsePreset::Balanced => "freeze critical process trees",
                crate::models::ResponsePreset::Strict => "end critical, freeze warnings",
            });
        });
        ui.separator();
        ui.heading(format!("{} bait(s)", self.bait_list.len()));
        egui::Grid::new("bait-grid")
            .num_columns(4)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Kind");
                ui.strong("Path");
                ui.strong("Status");
                ui.strong("Planted");
                ui.end_row();
                for bait in &self.bait_list {
                    ui.label(crate::baits::kind_label(&bait.kind));
                    ui.monospace(&bait.path);
                    let state = if !bait.active {
                        "inactive".to_string()
                    } else if crate::baits::exists(&bait.path) {
                        "present".to_string()
                    } else {
                        "missing".to_string()
                    };
                    ui.label(state);
                    ui.small(fmt_ts(bait.created));
                    ui.end_row();
                }
            });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.heading("Bait activity");
            if ui.button("Refresh log").clicked() {
                self.refresh();
            }
            ui.small(format!(
                "{} stored bait/response event(s). The hit counter above is this session; this log is all retained events.",
                self.bait_events.len()
            ));
        });
        if self.bait_events.is_empty() {
            ui.label("No bait or response events are stored yet.");
        } else {
            egui::Grid::new("bait-event-grid")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Time");
                    ui.strong("Process");
                    ui.strong("Bait");
                    ui.strong("Risk");
                    ui.strong("Response");
                    ui.strong("Detail");
                    ui.end_row();
                    for event in self.bait_events.iter().take(200) {
                        let selected = self.selected_event.as_deref() == Some(event.id.as_str());
                        if ui.selectable_label(selected, fmt_ts(event.ts)).clicked() {
                            self.selected_event = Some(event.id.clone());
                        }
                        ui.label(format!(
                            "{} ({})",
                            event.process,
                            event
                                .pid
                                .map(|pid| pid.to_string())
                                .unwrap_or_else(|| "?".into())
                        ));
                        let bait = event
                            .extra
                            .as_ref()
                            .and_then(|extra| extra.get("bait_kind"))
                            .and_then(|value| value.as_str())
                            .map(crate::baits::kind_label)
                            .unwrap_or_else(|| event.kind.as_str());
                        ui.label(bait);
                        ui.colored_label(
                            severity_color(event.severity),
                            format!("{}/100", event.risk),
                        );
                        let response = event
                            .extra
                            .as_ref()
                            .and_then(|extra| extra.get("response"))
                            .and_then(|value| value.get("action"))
                            .and_then(|value| value.as_str())
                            .unwrap_or("-");
                        ui.monospace(response);
                        ui.small(&event.detail);
                        ui.end_row();
                    }
                });
            if let Some(event) = self
                .selected_event
                .as_ref()
                .and_then(|id| self.bait_events.iter().find(|e| &e.id == id))
                .cloned()
            {
                self.event_detail_ui(ui, &event);
            }
        }
        ui.add_space(8.0);
        ui.collapsing("How the guard works", |ui| {
            ui.small(
                "Watchdog holds an opportunistic lock on each bait. When a program opens one, Windows pauses it inside the open and Watchdog identifies the opener from the file handle, then classifies it. Unsigned programs in user folders and script hosts are frozen or ended by the response preset. Signed, installed software is left alone.",
            );
        });
    }

    fn alerts_ui(&mut self, ui: &mut egui::Ui) {
        if let Ok(status) = self.status.read() {
            if !status.last_alert.is_empty() {
                ui.label(
                    egui::RichText::new(format!("Latest: {}", status.last_alert))
                        .color(egui::Color32::from_rgb(240, 95, 95)),
                );
                ui.label(format!("alerts fired: {}", status.alerts));
            }
        }
        let mut muted = self
            .config
            .read()
            .map(|cfg| cfg.alerts_muted)
            .unwrap_or(false);
        let mut mute_changed = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .checkbox(&mut muted, "Mute new alerts (stop anomaly spam)")
                .changed()
            {
                mute_changed = true;
            }
            if muted {
                ui.colored_label(
                    egui::Color32::from_rgb(240, 190, 90),
                    "MUTED - new anomaly/rule alerts are not recorded, and historical alert rows are hidden here. Bait hits and responses still appear.",
                );
            }
        });
        if mute_changed {
            if let Ok(mut cfg) = self.config.write() {
                cfg.alerts_muted = muted;
                let _ = crate::config::save(&cfg);
            }
            crate::logging::log(if muted {
                "alerts muted"
            } else {
                "alerts unmuted"
            });
            self.status_message = if muted {
                "Alerts muted. New anomaly/rule alerts will be skipped; bait responses still record."
                    .into()
            } else {
                "Alerts unmuted".into()
            };
            self.refresh();
        }
        ui.small("Mute stops new anomaly and rule Alert rows at the collector. Existing history stays, and bait hits/responses are never muted.");
        ui.horizontal_wrapped(|ui| {
            ui.label("Sort by");
            if ui
                .selectable_label(self.alert_sort == AlertSort::Risk, "Risk")
                .clicked()
            {
                self.alert_sort = AlertSort::Risk;
            }
            if ui
                .selectable_label(self.alert_sort == AlertSort::Time, "Time")
                .clicked()
            {
                self.alert_sort = AlertSort::Time;
            }
            if ui
                .selectable_label(self.alert_sort == AlertSort::Severity, "Severity")
                .clicked()
            {
                self.alert_sort = AlertSort::Severity;
            }
            ui.separator();
            ui.label("Min risk");
            ui.add(egui::DragValue::new(&mut self.min_alert_risk).range(0..=100));
            ui.checkbox(&mut self.hide_zero_risk, "Hide zero-risk");
        });
        let mut alerts: Vec<Event> = self
            .events
            .iter()
            .filter(|e| {
                let kind_ok = if muted {
                    matches!(e.kind, EventKind::Bait | EventKind::Response)
                } else {
                    matches!(
                        e.kind,
                        EventKind::Alert
                            | EventKind::Anomaly
                            | EventKind::Bait
                            | EventKind::Response
                    )
                };
                kind_ok && e.risk >= self.min_alert_risk && !(self.hide_zero_risk && e.risk == 0)
            })
            .cloned()
            .collect();
        alerts.sort_by(|a, b| match self.alert_sort {
            AlertSort::Risk => b.risk.cmp(&a.risk).then(b.ts.cmp(&a.ts)),
            AlertSort::Time => b.ts.cmp(&a.ts),
            AlertSort::Severity => b.severity.cmp(&a.severity).then(b.ts.cmp(&a.ts)),
        });
        alerts.truncate(500);
        ui.label(format!(
            "{} alert(s) shown for this range. Click one to inspect the launch and response.",
            alerts.len()
        ));
        egui::ScrollArea::vertical()
            .id_salt("alert-list-scroll")
            .max_height(260.0)
            .show(ui, |ui| {
                for event in &alerts {
                    let selected = self.selected_event.as_deref() == Some(event.id.as_str());
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            severity_color(event.severity),
                            format!("{}/100", event.risk),
                        );
                        if ui.selectable_label(selected, fmt_ts(event.ts)).clicked() {
                            self.selected_event = Some(event.id.clone());
                        }
                        if ui
                            .selectable_label(
                                selected,
                                egui::RichText::new(&event.process)
                                    .color(severity_color(event.severity)),
                            )
                            .clicked()
                        {
                            self.selected_event = Some(event.id.clone());
                        }
                        ui.small(&event.detail);
                    });
                }
            });
        if let Some(event) = self
            .selected_event
            .as_ref()
            .and_then(|id| self.events.iter().find(|e| &e.id == id))
            .cloned()
        {
            if matches!(
                event.kind,
                EventKind::Alert | EventKind::Anomaly | EventKind::Bait | EventKind::Response
            ) {
                self.event_detail_ui(ui, &event);
            }
        }
        ui.separator();
        ui.heading("Alert rules");
        let mut rules = self
            .config
            .read()
            .map(|cfg| cfg.rules.clone())
            .unwrap_or_default();
        let mut remove_index = None;
        let mut save_rules = false;
        let mut test_rules = false;
        let now = now_ms();
        for index in 0..rules.len() {
            ui.horizontal(|ui| {
                ui.checkbox(&mut rules[index].enabled, "");
                ui.text_edit_singleline(&mut rules[index].name);
                if ui.button("Remove").clicked() {
                    remove_index = Some(index);
                }
            });
            if remove_index.is_some() {
                continue;
            }
            ui.horizontal(|ui| {
                ui.label("Process");
                ui.text_edit_singleline(&mut rules[index].match_process);
                ui.label("Command");
                ui.text_edit_singleline(&mut rules[index].match_cmd);
            });
            ui.horizontal(|ui| {
                ui.label("Parent");
                ui.text_edit_singleline(&mut rules[index].match_parent);
                ui.label("Any ancestor");
                ui.text_edit_singleline(&mut rules[index].match_ancestor);
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut rules[index].unusual_path, "Unusual path");
                ui.checkbox(&mut rules[index].hidden_window, "Hidden");
                ui.checkbox(&mut rules[index].elevated, "Elevated");
                ui.checkbox(&mut rules[index].in_temp, "Temp path");
                ui.checkbox(&mut rules[index].unsigned_only, "Unsigned");
                ui.label("Min severity");
                ui.add(egui::DragValue::new(&mut rules[index].min_severity).range(0..=3));
                ui.label("Min risk");
                ui.add(egui::DragValue::new(&mut rules[index].min_risk).range(0..=100));
            });
            ui.horizontal_wrapped(|ui| {
                let mut limited = rules[index].min_lifetime_ms.is_some();
                if ui.checkbox(&mut limited, "Short-lived only").changed() {
                    rules[index].min_lifetime_ms = if limited { Some(1500) } else { None };
                }
                if let Some(ms) = rules[index].min_lifetime_ms {
                    let mut value = ms;
                    ui.label("max lifetime ms");
                    if ui
                        .add(egui::DragValue::new(&mut value).range(0..=60_000))
                        .changed()
                    {
                        rules[index].min_lifetime_ms = Some(value);
                    }
                }
                ui.label("Action");
                egui::ComboBox::from_id_salt(format!("rule-action-{index}"))
                    .selected_text(rules[index].action.label())
                    .show_ui(ui, |ui| {
                        for action in crate::models::RuleAction::all() {
                            if ui
                                .selectable_label(rules[index].action == action, action.label())
                                .clicked()
                            {
                                rules[index].action = action;
                                // Acting on a launch only makes sense at start time.
                                if !matches!(
                                    action,
                                    crate::models::RuleAction::Log
                                        | crate::models::RuleAction::Notify
                                ) {
                                    rules[index].min_lifetime_ms = None;
                                }
                            }
                        }
                    });
                let mut trap = rules[index].expires_at.is_some();
                if ui.checkbox(&mut trap, "Trap").changed() {
                    rules[index].expires_at = if trap { Some(now + 30 * 60_000) } else { None };
                }
                if let Some(end) = rules[index].expires_at {
                    let mut minutes = ((end - now).max(0) / 60_000).clamp(1, 1440);
                    if ui
                        .add(egui::DragValue::new(&mut minutes).range(1..=1440))
                        .changed()
                    {
                        rules[index].expires_at = Some(now + minutes * 60_000);
                    }
                    ui.small("min");
                }
            });
            ui.separator();
        }
        if let Some(index) = remove_index {
            rules.remove(index);
        }
        ui.horizontal(|ui| {
            if ui.button("Add rule").clicked() {
                rules.push(Default::default());
            }
            if ui.button("Save rules").clicked() {
                save_rules = true;
            }
            if ui.button("Test against history").clicked() {
                test_rules = true;
            }
        });
        if save_rules {
            if let Ok(mut cfg) = self.config.write() {
                cfg.rules = rules.clone();
                match config::save(&cfg) {
                    Ok(()) => self.status_message = "Rules saved".into(),
                    Err(err) => self.status_message = format!("Save failed: {err}"),
                }
            }
        }
        if test_rules {
            self.dry_run = self.test_rules(&rules);
        }
        if !self.dry_run.is_empty() {
            ui.collapsing("Rule test", |ui| {
                ui.monospace(&self.dry_run);
            });
        }
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        let mut cfg = self
            .config
            .read()
            .map(|cfg| cfg.clone())
            .unwrap_or_default();
        let mut changed = false;
        ui.heading("Settings");
        ui.label("Hover any option for a plain-language explanation. Most changes apply immediately; the text lists at the bottom save with the button.");
        ui.add_space(6.0);

        egui::CollapsingHeader::new("Capture")
            .default_open(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Sample interval (ms)")
                        .on_hover_text("How often CPU, memory, disk and network are sampled. 5000 ms is the lightweight default. 1000 ms is more detailed but noticeably heavier.");
                    if ui.add(egui::DragValue::new(&mut cfg.sample_interval_ms).range(1_000..=60_000)).changed() {
                        changed = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Process/connection snapshot interval (ms)")
                        .on_hover_text("How often the full process and connection lists are written to SQLite. These snapshots power the graphs and process history.");
                    if ui.add(egui::DragValue::new(&mut cfg.snapshot_interval_ms).range(5_000..=300_000)).changed() {
                        changed = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Short-lived process threshold (ms)")
                        .on_hover_text("A process that exits sooner than this is recorded as short-lived. This is how Watchdog catches console windows that flash open and close.");
                    if ui.add(egui::DragValue::new(&mut cfg.short_lived_ms).range(0..=60_000)).changed() {
                        changed = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Network spike alert (Mbps)")
                        .on_hover_text("A new process that moves this much traffic shortly after starting is flagged. Set it high if you stream or download often.");
                    if ui.add(egui::DragValue::new(&mut cfg.network_spike_mbps).range(0.0..=10_000.0)).changed() {
                        changed = true;
                    }
                });
                changed |= ui.checkbox(&mut cfg.dns_events, "Collect DNS query events")
                    .on_hover_text("Reads the Windows DNS-Client operational log. Useful for spotting miner pools and unexpected lookups.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.persistence_watch, "Watch persistence locations")
                    .on_hover_text("Checks Run keys, services, scheduled tasks, WMI subscriptions, IFEO, Winlogon and Active Setup for new entries.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.file_watch, "Watch sensitive paths")
                    .on_hover_text("Watches the folders listed under Sensitive paths for new, changed or deleted files. It does not scan Program Files or AppData anymore unless you add them.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.show_window_on_start, "Show the window on start")
                    .on_hover_text("Otherwise Watchdog starts in the tray. The X button always hides it; use Exit to stop monitoring.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.autostart, "Start Watchdog when I sign in")
                    .on_hover_text("Writes HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Watchdog. Disabling removes that value.")
                    .changed();
            });

        egui::CollapsingHeader::new("Storage and retention")
            .default_open(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Retention mode")
                        .on_hover_text("Days deletes old events automatically. Never keeps everything. Size deletes the oldest rows when the database exceeds the cap.");
                    let current = cfg.retention_mode;
                    egui::ComboBox::from_id_salt("retention-mode")
                        .selected_text(current.label())
                        .show_ui(ui, |ui| {
                            for mode in crate::models::RetentionMode::all() {
                                if ui.selectable_label(current == mode, mode.label()).clicked() {
                                    cfg.retention_mode = mode;
                                    changed = true;
                                }
                            }
                        });
                });
                match cfg.retention_mode {
                    crate::models::RetentionMode::Days => {
                        ui.horizontal(|ui| {
                            ui.label("Delete events/samples after (days)")
                                .on_hover_text("Default is 7 days. The collector checks hourly and removes anything older.");
                            if ui.add(egui::DragValue::new(&mut cfg.retention_days).range(1..=365)).changed() {
                                changed = true;
                            }
                        });
                    }
                    crate::models::RetentionMode::Size => {
                        ui.horizontal(|ui| {
                            ui.label("Maximum database size (MB)")
                                .on_hover_text("When the database grows past this, the oldest events, samples, process snapshots and connections are deleted, then the file is compacted.");
                            if ui.add(egui::DragValue::new(&mut cfg.database_max_mb).range(64..=20_480)).changed() {
                                changed = true;
                            }
                        });
                    }
                    crate::models::RetentionMode::Never => {
                        ui.small("Nothing is deleted automatically. Use Compact now if the file grows too large.");
                    }
                }
                ui.horizontal(|ui| {
                    ui.label("Process/connection history (hours)")
                        .on_hover_text("How long detailed process and connection snapshots are kept. 24 hours is enough for most investigations.");
                    if ui.add(egui::DragValue::new(&mut cfg.snapshot_retention_hours).range(1..=720)).changed() {
                        changed = true;
                    }
                });
                let db_bytes = std::fs::metadata(&self.paths.db).map(|m| m.len()).unwrap_or(0);
                ui.label(format!(
                    "Database: %LOCALAPPDATA%\\Watchdog\\watchdog.db ({})",
                    fmt_bytes(db_bytes)
                ));
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Compact database now").on_hover_text("Runs SQLite VACUUM. This can take a few seconds on a large database and temporarily pauses writes.").clicked() {
                        match self.store.lock().ok().map(|db| db.compact()) {
                            Some(Ok(())) => self.status_message = "Database compacted".into(),
                            Some(Err(err)) => self.status_message = format!("Compact failed: {err}"),
                            None => self.status_message = "Database is busy".into(),
                        }
                    }
                    if ui.button("Open data folder").clicked() {
                        tray::open_path(&self.paths.root);
                    }
                });
            });

        egui::CollapsingHeader::new("Agent / export")
            .default_open(true)
            .show(ui, |ui| {
                ui.label("Watchdog is built to hand a readable dump to an AI agent or to a person.")
                    .on_hover_text("The agent bundle is JSON with a schema header, the time range, processes, events and samples. The report is Markdown for a human or an agent to read directly.");
                ui.horizontal(|ui| {
                    ui.label("Auto-export folder");
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut cfg.auto_export_dir)
                                .desired_width(360.0)
                                .hint_text("e.g. a Syncthing or OneDrive folder"),
                        )
                        .on_hover_text("Any local or synced folder. Watchdog writes a gzipped JSON bundle there on the interval below. No cloud account is built in; use the sync tool you already trust.")
                        .changed()
                    {
                        changed = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Auto-export every (minutes, 0 = off)");
                    if ui.add(egui::DragValue::new(&mut cfg.auto_export_minutes).range(0..=1440)).changed() {
                        changed = true;
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Export agent bundle now").clicked() {
                        self.export_agent_bundle();
                    }
                    if ui.button("Copy agent report").clicked() {
                        self.copy_agent_report(ui.ctx());
                    }
                    if ui.button("Open exports").clicked() {
                        tray::open_path(&self.paths.exports);
                    }
                });
            });

        egui::CollapsingHeader::new("Notifications and privacy")
            .default_open(true)
            .show(ui, |ui| {
                changed |= ui.checkbox(&mut cfg.notifications, "Show Windows tray notifications for alerts")
                    .on_hover_text("Default on. A critical bait hit, miner response or rule alert raises a tray balloon even when the window is hidden.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.alerts_muted, "Mute new alerts (stop anomaly spam)")
                    .on_hover_text("Stops new anomaly and rule Alert rows at the collector. Existing history stays, and bait hits/responses are still recorded.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.agent_mode, "Agent mode (auto-build an investigation)")
                    .on_hover_text("When a new alert fires, Watchdog runs the 'Why is my PC slow?' analysis automatically and fills the Overview report.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.clipboard, "Log clipboard changes as hashes")
                    .on_hover_text("Stores only a hash of clipboard text, never the text. Off by default.")
                    .changed();
                changed |= ui.checkbox(&mut cfg.clipboard_swap, "Detect clipboard wallet-address swaps")
                    .on_hover_text("Reads clipboard text in memory only while enabled. Flags a crypto address replaced by a different address of the same coin.")
                    .changed();
                ui.label("Clipboard ignore list (one process name or path part per line)")
                    .on_hover_text("Processes that legitimately touch the clipboard, such as password managers or browsers. Matching swaps are not treated as an attack.");
                let mut ignore_text = cfg.clipboard_swap_ignore.join("\n");
                if ui
                    .add(
                        egui::TextEdit::multiline(&mut ignore_text)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY),
                    )
                    .changed()
                {
                    cfg.clipboard_swap_ignore = ignore_text
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(str::to_string)
                        .collect();
                    changed = true;
                }
            });

        egui::CollapsingHeader::new("Trusted paths, hashes and sensitive paths")
            .default_open(false)
            .show(ui, |ui| {
                ui.label("Sensitive paths (one folder or file per line)")
                    .on_hover_text("Watchdog records new, modified and deleted files in these locations. Use a path you care about, not a whole drive. %USERPROFILE%, %APPDATA% and %LOCALAPPDATA% are expanded.");
                ui.add(
                    egui::TextEdit::multiline(&mut self.sensitive_paths_text)
                        .desired_rows(5)
                        .desired_width(f32::INFINITY),
                );
                ui.label("Trusted program paths (one file or folder prefix per line)")
                    .on_hover_text("A trusted program is never frozen or ended for touching a bait. A folder entry matches that folder and its children, not a similarly named folder next door.");
                ui.add(
                    egui::TextEdit::multiline(&mut self.trusted_paths_text)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY),
                );
                ui.label("Trusted SHA-256 hashes (one per line)")
                    .on_hover_text("Pins an exact file. Prefer this over trusting a whole folder when you only trust one build.");
                ui.add(
                    egui::TextEdit::multiline(&mut self.trusted_hashes_text)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY),
                );
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Save settings and lists").clicked() {
                        self.save_settings();
                    }
                    if ui.button("Reset to defaults").clicked() {
                        cfg = Config::default();
                        changed = true;
                    }
                });
            });

        egui::CollapsingHeader::new("Windows auditing")
            .default_open(false)
            .show(ui, |ui| {
                ui.label("What it does").on_hover_text("Turns on native Windows process creation/termination auditing and the command-line policy value, so Watchdog can import launches that happened while it was not running.");
                ui.label("Why admin is needed").on_hover_text("auditpol and HKLM policy writes are system-wide. Watchdog asks Windows for elevation (UAC) instead of storing a password.");
                ui.label("What stays on").on_hover_text("Disabling removes the process audit policy and command-line value, but leaves the DNS, Task Scheduler, PowerShell, Defender and Shell-Core operational logs enabled so the Network tab keeps working.");
                ui.checkbox(&mut self.auditing_enabled, "Enable process command-line auditing");
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Apply auditing change (UAC)").clicked() {
                        match crate::auditing::apply(self.auditing_enabled) {
                            Ok(()) => {
                                crate::logging::log(format!(
                                    "requested windows auditing {}",
                                    if self.auditing_enabled { "enable" } else { "disable" }
                                ));
                                self.status_message = "Auditing change requested. Approve UAC, then refresh status.".into();
                            }
                            Err(err) => {
                                crate::logging::log(format!("windows auditing request failed: {err}"));
                                self.auditing_enabled = crate::auditing::is_enabled();
                                self.status_message = format!("Auditing change failed: {err}");
                            }
                        }
                    }
                    if ui.button("Refresh status").clicked() {
                        self.auditing_enabled = crate::auditing::is_enabled();
                        self.status_message = format!(
                            "Windows process auditing is {}",
                            if self.auditing_enabled { "enabled" } else { "disabled" }
                        );
                    }
                });
            });

        egui::CollapsingHeader::new("Diagnostics")
            .default_open(false)
            .show(ui, |ui| {
                ui.label("Checks the parts that are easy to misconfigure: oplock support, bait presence, database access and capture state.");
                if ui.button("Run diagnostics").clicked() {
                    let mut lines = Vec::new();
                    lines.push(format!("Watchdog version: {}", env!("CARGO_PKG_VERSION")));
                    lines.push(format!(
                        "Collector: {}",
                        if self.status_snapshot.running { "running" } else { "stopped" }
                    ));
                    lines.push(format!(
                        "Guard: {}",
                        if self.status_snapshot.guard_running { "armed" } else { "off" }
                    ));
                    lines.push(format!(
                        "Baits: {} total, {} present",
                        self.bait_list.len(),
                        self.bait_list.iter().filter(|bait| bait.active && crate::baits::exists(&bait.path)).count()
                    ));
                    match crate::guard::self_test() {
                        Ok(text) => lines.push(format!("Oplock: {text}")),
                        Err(err) => lines.push(format!("Oplock: FAILED - {err}")),
                    }
                    match self.store.lock() {
                        Ok(db) => {
                            lines.push(format!(
                                "Database: %LOCALAPPDATA%\\Watchdog\\watchdog.db ({})",
                                fmt_bytes(db.database_bytes())
                            ));
                            match db.samples(0, now_ms(), 1) {
                                Ok(_) => lines.push("Database read: OK".into()),
                                Err(err) => lines.push(format!("Database read: FAILED - {err}")),
                            }
                        }
                        Err(_) => lines.push("Database: BUSY".into()),
                    }
                    lines.push(format!(
                        "Notifications: {}",
                        if cfg.notifications { "on" } else { "off" }
                    ));
                    self.diagnostics = lines.join("\n");
                }
                if !self.diagnostics.is_empty() {
                    ui.monospace(&self.diagnostics);
                }
            });

        egui::CollapsingHeader::new("About Watchdog")
            .default_open(false)
            .show(ui, |ui| {
                ui.label(format!("Watchdog {} - local Windows activity monitor and tripwire", env!("CARGO_PKG_VERSION")));
                ui.label("License: GPL-3.0-or-later. Contact: admin@whatavibe.net.");
                ui.label("GitHub: https://github.com/WhatAVibe/Watchdog");
                ui.label("Watchdog is unsigned in this build. Windows SmartScreen may warn on first run; verify the SHA-256 published with the release.");
                ui.label("It runs in your tray, stores data locally under %LOCALAPPDATA%\\Watchdog, and sends nothing to a server unless you configure an export folder.");
            });

        if changed {
            if let Ok(mut global) = self.config.write() {
                *global = cfg;
                let _ = crate::config::save(&global);
            }
        }
    }
}

fn status_snapshot_agent(config: &Arc<RwLock<Config>>) -> bool {
    config.read().map(|c| c.agent_mode).unwrap_or(false)
}

fn is_trusted_path(config: &Arc<RwLock<Config>>, path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    if path.is_empty() {
        return false;
    }
    if let Ok(current) = std::env::current_exe() {
        if path == current.to_string_lossy().to_ascii_lowercase() {
            return true;
        }
    }
    config
        .read()
        .map(|cfg| {
            cfg.trusted_paths.iter().any(|pattern| {
                let pattern = pattern.trim().to_ascii_lowercase();
                if pattern.is_empty() {
                    return false;
                }
                if pattern.ends_with('*') {
                    path.starts_with(pattern.trim_end_matches('*'))
                } else {
                    path == pattern
                        || path.starts_with(&format!("{pattern}\\"))
                        || path.starts_with(&format!("{pattern}/"))
                }
            })
        })
        .unwrap_or(false)
}

fn is_trusted_hash(config: &Arc<RwLock<Config>>, hash: &str) -> bool {
    config
        .read()
        .map(|cfg| {
            cfg.trusted_hashes
                .iter()
                .any(|known| known.eq_ignore_ascii_case(hash))
        })
        .unwrap_or(false)
}

fn sort_button<T: PartialEq, S: Into<egui::WidgetText>>(
    ui: &mut egui::Ui,
    current: &mut T,
    asc: &mut bool,
    value: T,
    label: S,
) {
    let selected = *current == value;
    if ui.selectable_label(selected, label).clicked() {
        if selected {
            *asc = !*asc;
        } else {
            *current = value;
            *asc = false;
        }
    }
}

fn process_plot<F: Fn(&ProcessInfo) -> f64>(
    ui: &mut egui::Ui,
    id: &str,
    history: &[ProcessInfo],
    value: F,
    max: f64,
) -> Option<i64> {
    let base = history.first().map(|p| p.ts).unwrap_or(0);
    let points: Vec<[f64; 2]> = history
        .iter()
        .map(|p| [((p.ts - base) as f64) / 1000.0, value(p)])
        .collect();
    let response = Plot::new(id)
        .height(130.0)
        .include_y(0.0)
        .include_y(max)
        .legend(Legend::default())
        .label_formatter(move |position| match position {
            HoverPosition::NearDataPoint { position, .. } => Some(format!(
                "{}\n{:.2}",
                fmt_ts(base + (position.x * 1000.0) as i64),
                position.y
            )),
            HoverPosition::Elsewhere { .. } => None,
        })
        .show(ui, |plot| {
            plot.line(
                Line::new(id.to_string(), PlotPoints::new(points))
                    .width(1.5)
                    .name(id),
            );
        });
    if response.response.clicked() {
        if let Some(pos) = response.response.interact_pointer_pos() {
            let target = response.transform.value_from_position(pos).x;
            if let Some(point) = history.iter().min_by(|a, b| {
                let ax = ((a.ts - base) as f64 / 1000.0 - target).abs();
                let bx = ((b.ts - base) as f64 / 1000.0 - target).abs();
                ax.total_cmp(&bx)
            }) {
                return Some(point.ts);
            }
        }
    }
    None
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: String) {
    ui.group(|ui| {
        ui.vertical(|ui| {
            ui.small(label);
            ui.strong(value);
        });
    });
}

fn severity_color(severity: u8) -> egui::Color32 {
    match severity {
        0 => egui::Color32::from_rgb(120, 170, 220),
        1 => egui::Color32::from_rgb(120, 210, 180),
        2 => egui::Color32::from_rgb(240, 190, 90),
        _ => egui::Color32::from_rgb(240, 95, 95),
    }
}

fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn fmt_ts(ts: i64) -> String {
    DateTime::from_timestamp_millis(ts)
        .map(|d| {
            d.with_timezone(&Local)
                .format("%m-%d %H:%M:%S%.3f")
                .to_string()
        })
        .unwrap_or_default()
}

fn fmt_system_time(time: std::time::SystemTime) -> String {
    let dt: DateTime<Local> = time.into();
    dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

fn split_command_line(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in cmd.chars() {
        match ch {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn extra_bool(event: &Event, key: &str) -> bool {
    event
        .extra
        .as_ref()
        .and_then(|extra| extra.get(key))
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn extra_chain(event: &Event) -> Vec<(String, u32)> {
    event
        .extra
        .as_ref()
        .and_then(|extra| extra.get("ancestors"))
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some((
                        item.get("name")?.as_str()?.to_string(),
                        item.get("pid")?.as_u64()? as u32,
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn extra_factors(event: &Event) -> Vec<(String, u8)> {
    event
        .extra
        .as_ref()
        .and_then(|extra| extra.get("factors"))
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some((
                        item.get("reason")?.as_str()?.to_string(),
                        item.get("weight")?.as_u64()? as u8,
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn extra_techniques(event: &Event) -> Vec<(String, String)> {
    event
        .extra
        .as_ref()
        .and_then(|extra| extra.get("techniques"))
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some((
                        item.get("id")?.as_str()?.to_string(),
                        item.get("name")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn is_temp_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\"]
        .iter()
        .any(|part| lower.contains(part))
}

fn is_unusual_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "\\temp\\",
        "\\appdata\\",
        "\\downloads\\",
        "\\programdata\\",
        "\\users\\public\\",
        "\\windows\\tasks\\",
    ]
    .iter()
    .any(|part| lower.contains(part))
}
