use crate::{
    config::{Config, Paths},
    models::{Connection, Event, EventKind, PersistenceItem, ProcessInfo, SysSample, now_ms},
    store::Store,
};
use anyhow::Result;
use flate2::{Compression, write::GzEncoder};
use std::os::windows::process::CommandExt;
use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    io::Write,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use sysinfo::{
    Components, CpuRefreshKind, Gpus, Networks, ProcessRefreshKind, ProcessesToUpdate, System,
    UpdateKind, Users,
};
use windows::Win32::{
    Foundation::{
        CloseHandle, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, HGLOBAL, HWND, LPARAM, MAX_PATH,
    },
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE, MIB_TCP_STATE_CLOSE_WAIT,
        MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB,
        MIB_TCP_STATE_FIN_WAIT1, MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK,
        MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT,
        MIB_TCP_STATE_TIME_WAIT, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
            TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPTHREAD, THREADENTRY32,
            Thread32First, Thread32Next,
        },
        EventLog::{
            EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
            EvtRender, EvtRenderEventXml,
        },
        Memory::{GlobalLock, GlobalUnlock},
        Registry::{
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumKeyExW,
            RegEnumValueW, RegOpenKeyExW,
        },
        Services::{
            CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW,
            OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
            SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DRIVER,
            SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL, SERVICE_WIN32,
        },
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::{
            CREATE_NO_WINDOW, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
    UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
        IsWindowVisible,
    },
};
use windows::core::PCWSTR;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const CF_UNICODETEXT: u32 = 13;
const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[derive(Clone, Debug, Default)]
pub struct CollectorStatus {
    pub running: bool,
    pub paused: bool,
    pub ticks: u64,
    pub last_error: String,
    pub last_alert: String,
    pub alerts: u32,
    pub bait_count: usize,
    pub bait_armed: usize,
    pub bait_hits: u64,
    pub guard_running: bool,
    pub guard_note: String,
    pub last_bait_hit: String,
    pub last_sample: Option<SysSample>,
    pub last_processes: Vec<ProcessInfo>,
    pub last_connections: Vec<Connection>,
}

pub struct Collector;

impl Collector {
    pub fn spawn(
        store: Arc<Mutex<Store>>,
        config: Arc<RwLock<Config>>,
        paths: Paths,
        shutdown: Arc<AtomicBool>,
        paused: Arc<AtomicBool>,
        status: Arc<RwLock<CollectorStatus>>,
    ) -> JoinHandle<()> {
        thread::spawn(move || {
            if let Err(err) = run(&store, &config, &paths, &shutdown, &paused, &status) {
                crate::logging::log(format!("collector error: {err}"));
                if let Ok(mut s) = status.write() {
                    s.last_error = err.to_string();
                }
            }
        })
    }
}

#[derive(Clone)]
struct ProcessTrack {
    first_seen: i64,
    started_ms: Option<i64>,
    name: String,
    path: String,
    cmd: String,
    parent: u32,
    exited: bool,
    analysis: Option<serde_json::Value>,
    risk: u8,
}

#[derive(Clone)]
#[allow(dead_code)]
struct AncestorRecord {
    parent: u32,
    name: String,
    path: String,
    cmd: String,
    started_ms: i64,
    seen_ms: i64,
}

#[derive(Clone)]
struct WindowTrack {
    first_seen: i64,
    title: String,
    pid: u32,
}

#[derive(Default)]
struct State {
    processes: HashMap<u32, ProcessTrack>,
    ancestors: HashMap<u32, AncestorRecord>,
    sig_cache: HashMap<String, (u64, i64, crate::signature::SignatureInfo)>,
    subsystem_cache: HashMap<String, bool>,
    source_index: crate::attribution::SourceIndex,
    windows: HashMap<isize, WindowTrack>,
    sockets: HashSet<String>,
    socket_alerted: HashSet<u32>,
    dns_seen: HashSet<String>,
    file_state: HashMap<String, (u64, i64)>,
    persistence_state: HashSet<String>,
    clipboard_hash: Option<u64>,
    last_clipboard_text: String,
    last_dns: Option<Instant>,
    last_persistence: Option<Instant>,
    last_files: Option<Instant>,
    last_prune: Option<Instant>,
    last_snapshot: Option<Instant>,
    last_bait_check: Option<Instant>,
    last_threads: Option<Instant>,
    thread_cache: HashMap<u32, usize>,
    last_visible: Option<Instant>,
    visible_owners: HashSet<u32>,
    recent_short_lived: HashMap<u32, Vec<i64>>,
    last_auto_export: Option<Instant>,
    last_auto_export_ts: i64,
    last_slow_metrics: Option<Instant>,
    last_window_scan: Option<Instant>,
    last_anomaly_snapshot: Option<Instant>,
    users: Option<Users>,
    guard: Option<crate::guard::GuardHandle>,
    bait_fingerprint: String,
}

fn run(
    store: &Arc<Mutex<Store>>,
    config: &Arc<RwLock<Config>>,
    paths: &Paths,
    shutdown: &Arc<AtomicBool>,
    paused: &Arc<AtomicBool>,
    status: &Arc<RwLock<CollectorStatus>>,
) -> Result<()> {
    let mut sys = System::new_all()?;
    let mut networks = Networks::new_with_refreshed_list()?;
    let mut gpus = Gpus::new_with_refreshed_list().ok();
    let mut components = Components::new_with_refreshed_list().ok();
    let mut state = State::default();
    let mut interval = current_interval(config);

    refresh_metrics(&mut sys, &mut networks, &mut gpus, &mut components, true);
    state.last_slow_metrics = Some(Instant::now());
    let now = now_ms();
    let conns = collect_connections(&pid_names(&sys));
    state.thread_cache = thread_counts();
    state.last_threads = Some(Instant::now());
    state.users = Users::new_with_refreshed_list().ok();
    let procs = build_process_infos(
        &sys,
        &networks,
        &conns,
        interval as f64 / 1000.0,
        now,
        &state.thread_cache,
        state.users.as_ref(),
    );
    state.processes = baseline_processes(&procs, now);
    record_ancestors(&mut state.ancestors, &procs, now);
    state.sockets = conns.iter().map(connection_key).collect();
    state.windows = baseline_windows(now);
    state.visible_owners = visible_console_owners(&procs);
    state.last_visible = Some(Instant::now());
    let initial_config = config.read().unwrap().clone();
    state.file_state = scan_paths(&initial_config.sensitive_paths);
    let initial_persistence = collect_persistence(&initial_config);
    state.persistence_state = initial_persistence
        .iter()
        .map(persistence_fingerprint)
        .collect();
    state.source_index = crate::attribution::SourceIndex::from_items(&initial_persistence);
    state.last_persistence = Some(Instant::now());
    state.clipboard_hash = if initial_config.clipboard {
        clipboard_text().map(|text| fnv1a(text.as_bytes()))
    } else {
        None
    };
    let _ = paths;

    if let Ok(mut s) = status.write() {
        s.running = true;
    }
    crate::logging::log("collector running");

    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(interval.max(250)));
        if paused.load(Ordering::Relaxed) {
            if let Ok(mut s) = status.write() {
                s.paused = true;
            }
            continue;
        }
        let started = Instant::now();
        interval = current_interval(config);
        let cfg = config.read().unwrap().clone();
        let slow_metrics = state
            .last_slow_metrics
            .map_or(true, |last| last.elapsed() >= Duration::from_secs(15));
        manage_guard(&mut state, config, store, status, &cfg);
        let secs = interval.max(250) as f64 / 1000.0;

        refresh_metrics(
            &mut sys,
            &mut networks,
            &mut gpus,
            &mut components,
            slow_metrics,
        );
        if slow_metrics {
            state.last_slow_metrics = Some(Instant::now());
        }
        let now = now_ms();
        if state
            .last_threads
            .map_or(true, |last| last.elapsed() >= Duration::from_secs(15))
        {
            state.thread_cache = thread_counts();
            state.last_threads = Some(Instant::now());
        }
        let names = pid_names(&sys);
        let conns = collect_connections(&names);
        let procs = build_process_infos(
            &sys,
            &networks,
            &conns,
            secs,
            now,
            &state.thread_cache,
            state.users.as_ref(),
        );
        record_ancestors(&mut state.ancestors, &procs, now);
        if state
            .last_visible
            .map_or(true, |last| last.elapsed() >= Duration::from_secs(5))
        {
            state.visible_owners = visible_console_owners(&procs);
            state.last_visible = Some(Instant::now());
        }
        let visible = state.visible_owners.clone();
        let mut events = Vec::new();

        events.extend(process_events(
            &mut state, &procs, &conns, &cfg, now, &visible,
        ));
        state
            .ancestors
            .retain(|_, record| now.saturating_sub(record.seen_ms) < 1_800_000);
        events.extend(socket_events(&mut state, &conns, &procs, &cfg, now));
        if state
            .last_window_scan
            .map_or(true, |last| last.elapsed() >= Duration::from_secs(3))
        {
            events.extend(window_events(&mut state, &names, now));
            state.last_window_scan = Some(Instant::now());
        }
        events.extend(window_events(&mut state, &names, now));

        if cfg.dns_events
            && state
                .last_dns
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(30))
        {
            events.extend(dns_events(&mut state));
            state.last_dns = Some(Instant::now());
        }
        if cfg.persistence_watch
            && state
                .last_persistence
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(900))
        {
            events.extend(persistence_events(&mut state, &cfg, store));
            state.last_persistence = Some(Instant::now());
        }
        if cfg.file_watch
            && state
                .last_files
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(30))
        {
            events.extend(file_events(&mut state, &cfg.sensitive_paths, now));
            state.last_files = Some(Instant::now());
        }
        if cfg.clipboard || cfg.clipboard_swap {
            events.extend(clipboard_events(&mut state, &cfg, status));
        }
        if state
            .last_prune
            .map_or(true, |t| t.elapsed() >= Duration::from_secs(3600))
        {
            let snapshots_cutoff = now - (cfg.snapshot_retention_hours as i64) * 3_600_000;
            if let Ok(db) = store.lock() {
                match cfg.retention_mode {
                    crate::models::RetentionMode::Days => {
                        if let Some(cutoff) = cfg.event_cutoff(now) {
                            let _ = db.prune(cutoff, snapshots_cutoff);
                        }
                    }
                    crate::models::RetentionMode::Never => {}
                    crate::models::RetentionMode::Size => {
                        let _ = db.trim_to_size(cfg.database_max_bytes());
                    }
                }
            }
            state.last_prune = Some(Instant::now());
            prune_snapshots(paths, now, cfg.snapshot_retention_hours);
        }

        let sample = build_sample(
            &sys,
            &networks,
            &gpus,
            &components,
            &procs,
            &conns,
            secs,
            now,
        );
        if !cfg.alerts_muted {
            apply_rules(&cfg, &mut events);
        }
        let miner_alerts = miner_responses(&cfg, &events);
        events.extend(miner_alerts);
        if cfg.alerts_muted {
            // Keep process/network history and bait/response rows, but stop the
            // anomaly/rule alert feed at the source. This is the "mute alerts"
            // switch exposed in the Alerts tab and the tray menu.
            events.retain(|event| !matches!(event.kind, EventKind::Alert | EventKind::Anomaly));
        }
        let anomalies: Vec<Event> = events
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    EventKind::Anomaly | EventKind::Alert | EventKind::Bait | EventKind::Response
                )
            })
            .cloned()
            .collect();

        let snapshot_interval = cfg.snapshot_interval_ms.clamp(5_000, 300_000);
        let snapshot_due = state.last_snapshot.map_or(true, |t| {
            t.elapsed() >= Duration::from_millis(snapshot_interval)
        });
        let mut db_error: Option<String> = None;
        if let Ok(db) = store.lock() {
            if let Err(err) = db.insert_sample(&sample) {
                db_error = Some(format!("sample: {err}"));
            }
            if snapshot_due {
                if let Err(err) = db.insert_processes(&procs) {
                    db_error = Some(format!("process snapshot: {err}"));
                }
                if let Err(err) = db.insert_connections(&conns) {
                    db_error = Some(format!("connection snapshot: {err}"));
                }
            }
            if let Err(err) = db.insert_events(&events) {
                db_error = Some(format!("events: {err}"));
            }
        }
        if snapshot_due {
            state.last_snapshot = Some(Instant::now());
        }
        if cfg.auto_export_due()
            && state.last_auto_export.map_or(true, |t| {
                t.elapsed() >= Duration::from_secs(cfg.auto_export_minutes * 60)
            })
        {
            let span = (cfg.auto_export_minutes as i64 * 60_000).max(60_000);
            let from = state.last_auto_export_ts.max(now - span);
            if let Ok(db) = store.lock() {
                if let Ok(json) = db.export_agent_json(from, now) {
                    let dir = PathBuf::from(cfg.auto_export_dir.trim());
                    if std::fs::create_dir_all(&dir).is_ok() {
                        let path = dir.join(format!("watchdog-agent-{now}.json.gz"));
                        match std::fs::File::create(&path)
                            .map_err(anyhow::Error::from)
                            .and_then(|file| {
                                let mut encoder = GzEncoder::new(file, Compression::default());
                                encoder.write_all(json.as_bytes())?;
                                encoder.finish()?;
                                Ok(())
                            }) {
                            Ok(()) => crate::logging::log(format!(
                                "auto-exported agent bundle to {}",
                                path.display()
                            )),
                            Err(err) => crate::logging::log(format!("auto-export failed: {err}")),
                        }
                    }
                }
            }
            state.last_auto_export = Some(Instant::now());
            state.last_auto_export_ts = now;
        }
        if !anomalies.is_empty()
            && state
                .last_anomaly_snapshot
                .map_or(true, |last| last.elapsed() >= Duration::from_secs(30))
        {
            write_snapshot(paths, &procs, &conns, &events, now);
            state.last_anomaly_snapshot = Some(Instant::now());
        }

        if let Ok(mut s) = status.write() {
            s.paused = false;
            s.ticks += 1;
            s.last_sample = Some(sample);
            s.last_processes = procs;
            s.last_connections = conns;
            if let Some(e) = events.iter().find(|e| {
                matches!(
                    e.kind,
                    EventKind::Alert | EventKind::Anomaly | EventKind::Bait | EventKind::Response
                )
            }) {
                s.last_alert = format!("{}: {}", e.process, e.detail);
                s.alerts += 1;
            }
            if let Some(err) = db_error {
                s.last_error = format!("database write failed: {err}");
            } else {
                s.last_error.clear();
            }
        }
        let _ = started;
    }

    if let Some(guard) = state.guard.take() {
        guard.stop();
    }
    if let Ok(mut s) = status.write() {
        s.running = false;
        s.paused = false;
        s.guard_running = false;
    }
    crate::logging::log("collector stopped");
    Ok(())
}

fn current_interval(config: &Arc<RwLock<Config>>) -> u64 {
    config
        .read()
        .map(|c| c.sample_interval_ms)
        .unwrap_or(2_000)
        .clamp(500, 60_000)
}

/// Keep the oplock guard in step with the bait list and the config toggle.
fn manage_guard(
    state: &mut State,
    config: &Arc<RwLock<Config>>,
    store: &Arc<Mutex<Store>>,
    status: &Arc<RwLock<CollectorStatus>>,
    cfg: &Config,
) {
    if state
        .last_bait_check
        .is_some_and(|checked| checked.elapsed() < Duration::from_secs(5))
    {
        return;
    }
    state.last_bait_check = Some(Instant::now());

    if !cfg.baits_enabled {
        if let Some(guard) = state.guard.take() {
            guard.stop();
        }
        state.bait_fingerprint.clear();
        if let Ok(mut snapshot) = status.write() {
            snapshot.guard_running = false;
            snapshot.bait_count = 0;
            snapshot.bait_armed = 0;
        }
        return;
    }

    let baits = store
        .lock()
        .ok()
        .and_then(|store| store.load_baits().ok())
        .unwrap_or_default();
    let present = crate::baits::present(&baits);
    let fingerprint = crate::baits::fingerprint(&present);

    if state.guard.is_none() || fingerprint != state.bait_fingerprint {
        if let Some(guard) = state.guard.take() {
            guard.stop();
        }
        if present.is_empty() {
            state.bait_fingerprint.clear();
        } else {
            match crate::guard::self_test() {
                Ok(text) => crate::logging::log(format!("bait guard self-test: {text}")),
                Err(err) => crate::logging::log(format!("bait guard self-test failed: {err}")),
            }
            state.guard = Some(crate::guard::spawn(
                present.clone(),
                config.clone(),
                store.clone(),
                status.clone(),
            ));
            state.bait_fingerprint = fingerprint;
            crate::logging::log(format!("bait guard started on {} bait(s)", present.len()));
        }
    }

    if let Ok(mut snapshot) = status.write() {
        snapshot.guard_running = state.guard.is_some();
        snapshot.bait_count = baits.len();
        snapshot.bait_armed = present.len();
    }
}

/// Apply the configured response to a miner found in the process list.
fn miner_responses(cfg: &Config, events: &[Event]) -> Vec<Event> {
    let already: HashSet<u32> = events
        .iter()
        .filter(|event| event.kind == EventKind::Response)
        .filter_map(|event| event.pid)
        .collect();
    let mut out = Vec::new();
    for event in events
        .iter()
        .filter(|event| event.kind == EventKind::ProcessStart)
    {
        let is_miner = event
            .extra
            .as_ref()
            .and_then(|extra| extra.get("miner_confidence"))
            .and_then(|value| value.as_str())
            .map(|value| value == "high")
            .unwrap_or(false);
        if !is_miner {
            continue;
        }
        let Some(pid) = event.pid else {
            continue;
        };
        if already.contains(&pid) {
            continue;
        }
        let response =
            crate::response::apply(cfg.response_preset, crate::classify::Tier::Critical, pid);
        if response.action == "none" || response.action == "alert" {
            continue;
        }
        let mut response_event = Event::new(
            EventKind::Response,
            3,
            &event.process,
            format!("miner response {}: {}", response.action, response.detail),
        )
        .with_cmd(&event.command_line);
        response_event.pid = Some(pid);
        response_event.path = event.path.clone();
        response_event.risk = 100;
        response_event.extra = Some(serde_json::json!({
            "reason": "response",
            "action": response.action,
            "ok": response.ok,
            "detail": response.detail,
            "miner": true,
        }));
        out.push(response_event);
    }
    out
}

fn refresh_metrics(
    sys: &mut System,
    networks: &mut Networks,
    gpus: &mut Option<Gpus>,
    components: &mut Option<Components>,
    slow: bool,
) {
    // Only fields the UI actually renders. The old `everything()` refresh also
    // walked cwd/root/environ/gpu per process, which is a lot of work every tick.
    sys.refresh_cpu_specifics(CpuRefreshKind::nothing().with_usage());
    sys.refresh_memory();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cpu()
            .with_memory()
            .with_disk_usage()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet),
    );
    networks.refresh(true);
    if slow {
        if let Some(list) = gpus.as_mut() {
            list.refresh(false);
        }
        if let Some(list) = components.as_mut() {
            list.refresh(false);
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn pid_names(sys: &System) -> HashMap<u32, String> {
    sys.processes()
        .iter()
        .map(|(pid, p)| (pid.as_u32(), p.name().to_string_lossy().into_owned()))
        .collect()
}

fn thread_counts() -> HashMap<u32, usize> {
    let mut out = HashMap::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) else {
            return out;
        };
        let mut entry = THREADENTRY32::default();
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        if Thread32First(snap, &mut entry).is_ok() {
            loop {
                *out.entry(entry.th32OwnerProcessID).or_insert(0) += 1;
                if Thread32Next(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

fn build_process_infos(
    sys: &System,
    networks: &Networks,
    conns: &[Connection],
    secs: f64,
    ts: i64,
    threads: &HashMap<u32, usize>,
    users: Option<&Users>,
) -> Vec<ProcessInfo> {
    let mut conn_counts: HashMap<u32, usize> = HashMap::new();
    for conn in conns {
        *conn_counts.entry(conn.pid).or_insert(0) += 1;
    }
    let total_conns: usize = conn_counts.values().sum();
    let mut rx_total = 0.0;
    let mut tx_total = 0.0;
    for (_name, net) in networks.iter() {
        rx_total += net.received() as f64;
        tx_total += net.transmitted() as f64;
    }
    let rx_bps = rx_total / secs;
    let tx_bps = tx_total / secs;
    let cpu_div = sys.cpus().len().max(1) as f32;

    sys.processes()
        .iter()
        .map(|(pid, p)| {
            let pid_num = pid.as_u32();
            let usage = p.disk_usage();
            let share = if total_conns == 0 {
                0.0
            } else {
                conn_counts.get(&pid_num).copied().unwrap_or(0) as f64 / total_conns as f64
            };
            let cmd = p
                .cmd()
                .iter()
                .map(|c| c.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let user = p
                .user_id()
                .and_then(|id| {
                    users.and_then(|list| {
                        list.get_user_by_id(id).map(|user| user.name().to_string())
                    })
                })
                .or_else(|| p.user_id().map(|id| format!("{id:?}")))
                .unwrap_or_default();
            ProcessInfo {
                ts,
                pid: pid_num,
                parent_pid: p.parent().map(|v| v.as_u32()).unwrap_or(0),
                name: p.name().to_string_lossy().into_owned(),
                path: p
                    .exe()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                command_line: cmd,
                cpu_pct: (p.cpu_usage() / cpu_div).clamp(0.0, 100.0),
                mem_bytes: p.memory(),
                disk_read_bps: usage.read_bytes as f64 / secs,
                disk_write_bps: usage.written_bytes as f64 / secs,
                net_rx_bps: rx_bps * share,
                net_tx_bps: tx_bps * share,
                started: (p.start_time() as i64) * 1000,
                thread_count: threads.get(&pid_num).copied().unwrap_or(0),
                user,
            }
        })
        .collect()
}

fn build_sample(
    sys: &System,
    networks: &Networks,
    gpus: &Option<Gpus>,
    components: &Option<Components>,
    procs: &[ProcessInfo],
    _conns: &[Connection],
    secs: f64,
    ts: i64,
) -> SysSample {
    let mut rx = 0.0;
    let mut tx = 0.0;
    for (_name, net) in networks.iter() {
        rx += net.received() as f64;
        tx += net.transmitted() as f64;
    }
    let mut commit_used = 0u64;
    let mut commit_limit = 0u64;
    unsafe {
        let mut mem = MEMORYSTATUSEX::default();
        mem.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut mem).is_ok() {
            commit_limit = mem.ullTotalPageFile;
            commit_used = mem.ullTotalPageFile.saturating_sub(mem.ullAvailPageFile);
        }
    }
    let gpu = gpus.as_ref().and_then(|list| list.iter().next());
    let temp = components.as_ref().and_then(|list| {
        list.iter()
            .filter_map(|c| c.temperature())
            .filter(|t| *t > 0.0)
            .fold(None, |acc, t| Some(acc.map_or(t, |a: f32| a.max(t))))
    });
    SysSample {
        ts,
        cpu_pct: sys.global_cpu_usage(),
        cores: sys.cpus().iter().map(|c| c.usage()).collect(),
        core_freq_mhz: sys.cpus().iter().map(|c| c.frequency()).collect(),
        mem_pct: if sys.total_memory() == 0 {
            0.0
        } else {
            sys.used_memory() as f32 / sys.total_memory() as f32 * 100.0
        },
        mem_used: sys.used_memory(),
        mem_total: sys.total_memory(),
        commit_used,
        commit_limit,
        disk_read_bps: procs.iter().map(|p| p.disk_read_bps).sum(),
        disk_write_bps: procs.iter().map(|p| p.disk_write_bps).sum(),
        net_rx_bps: rx / secs,
        net_tx_bps: tx / secs,
        proc_count: procs.len() as u32,
        temp_c: temp,
        gpu_pct: gpu.and_then(|g| g.usage()),
        gpu_vram_used: gpu.and_then(|g| g.used_memory()),
        gpu_vram_total: gpu.and_then(|g| g.total_memory()),
        gpu_temp_c: None,
    }
}

fn baseline_processes(procs: &[ProcessInfo], now: i64) -> HashMap<u32, ProcessTrack> {
    procs
        .iter()
        .map(|p| {
            (
                p.pid,
                ProcessTrack {
                    first_seen: now,
                    started_ms: valid_start(p.started, now),
                    name: p.name.clone(),
                    path: p.path.clone(),
                    cmd: p.command_line.clone(),
                    parent: p.parent_pid,
                    exited: false,
                    analysis: None,
                    risk: 0,
                },
            )
        })
        .collect()
}

fn valid_start(started: i64, now: i64) -> Option<i64> {
    if started > 0 && started <= now + 5_000 && started >= now - 86_400_000 {
        Some(started)
    } else {
        None
    }
}

fn process_events(
    state: &mut State,
    procs: &[ProcessInfo],
    conns: &[Connection],
    cfg: &Config,
    now: i64,
    visible: &HashSet<u32>,
) -> Vec<Event> {
    let mut events = Vec::new();
    let mut current = HashSet::new();
    let by_pid: HashMap<u32, String> = procs.iter().map(|p| (p.pid, p.name.clone())).collect();

    for p in procs {
        current.insert(p.pid);
        if state.processes.contains_key(&p.pid) {
            continue;
        }
        let unusual = is_unusual_path(&p.path);
        let elevated = is_elevated(p.pid);
        let signed = signature_for(&mut state.sig_cache, &p.path);
        let newly_signed = signed.signed() && recently_created(&p.path, 7);
        let in_temp = is_temp_path(&p.path);
        let console = is_console_cached(&mut state.subsystem_cache, &p.path);
        let chain = ancestor_chain(&state.ancestors, p.parent_pid);
        let visible_ancestor = chain.iter().any(|(_, pid)| visible.contains(pid));
        let hidden = console
            && !visible.contains(&p.pid)
            && !visible.contains(&p.parent_pid)
            && !visible_ancestor;
        let parent_name = chain
            .first()
            .map(|(name, _)| name.clone())
            .or_else(|| by_pid.get(&p.parent_pid).cloned());
        let analysis = crate::decode::analyze(&p.command_line);
        let attribution =
            state
                .source_index
                .attribute(&p.name, &p.command_line, &p.path, parent_name.as_deref());
        let mut techniques = crate::attribution::techniques(
            attribution.as_ref(),
            &analysis.reasons,
            analysis.interpreter.as_deref(),
        );
        let miner_signal = crate::miners::miner_command(&p.command_line)
            .or_else(|| crate::miners::miner_pool_in_command(&p.command_line));
        // A pool name in a signed Windows tool's argument is not enough: only a
        // known miner binary, an unsigned program, or one in a user-writable
        // folder is treated as a miner. The DNS signal still catches the rest.
        let user_writable =
            crate::classify::location(&p.path, p.pid) == crate::classify::Location::UserWritable;
        let miner = miner_signal
            .filter(|reason| *reason == "known miner binary" || user_writable || signed.unsigned());
        // Only a known miner binary or an unsigned program may be frozen
        // automatically. A signed tool that merely mentions a pool is a lead,
        // not a verdict.
        let miner_high =
            miner.is_some() && (miner_signal == Some("known miner binary") || signed.unsigned());
        if miner.is_some() && miner_high && !techniques.iter().any(|(id, _)| id == "T1496") {
            techniques.push(("T1496".to_string(), "Resource Hijacking".to_string()));
        }
        let facts = crate::risk::Facts {
            signed: if signed.signed() {
                Some(true)
            } else if signed.unsigned() {
                Some(false)
            } else {
                None
            },
            hidden,
            elevated,
            unusual_path: unusual,
            in_temp,
            has_parent: p.parent_pid != 0,
            download_cradle: analysis.reasons.contains(&"download_cradle"),
            in_memory: analysis.reasons.contains(&"in_memory"),
            encoded: analysis.reasons.contains(&"encoded_command"),
            lolbin: analysis.reasons.contains(&"lolbin"),
            policy_bypass: analysis.reasons.contains(&"policy_bypass"),
            hidden_interpreter: analysis.reasons.contains(&"hidden_interpreter"),
            recently_created: recently_created(&p.path, 1),
            short_lived_ms: None,
        };
        let mut risk = crate::risk::score(&facts);
        if let Some(reason) = miner {
            if miner_high {
                risk.score = 100;
                risk.factors.push((format!("crypto miner: {reason}"), 60));
            } else {
                risk.score = risk.score.saturating_add(25).min(100);
                risk.factors
                    .push((format!("miner-like command line: {reason}"), 25));
            }
        }
        let severity = crate::risk::severity_for(risk.score)
            .max(if unusual { 2 } else { 0 })
            .max(if miner_high { 3 } else { 0 });

        let mut root_first = chain.clone();
        root_first.reverse();
        let ancestors_json: Vec<serde_json::Value> = root_first
            .iter()
            .map(|(name, pid)| serde_json::json!({"name": name, "pid": pid}))
            .collect();
        let techniques_json: Vec<serde_json::Value> = techniques
            .iter()
            .map(|(id, name)| serde_json::json!({"id": id, "name": name}))
            .collect();

        let extra = serde_json::json!({
            "risk": risk.score,
            "factors": risk.factors.iter().map(|(reason, weight)| {
                serde_json::json!({"reason": reason, "weight": weight})
            }).collect::<Vec<_>>(),
            "attribution": match &attribution {
                Some(a) => serde_json::json!({
                    "kind": a.kind, "name": a.name,
                    "confidence": a.confidence, "evidence": a.evidence,
                }),
                None => serde_json::Value::Null,
            },
            "ancestors": ancestors_json,
            "techniques": techniques_json,
            "hidden": hidden,
            "elevated": elevated,
            "in_temp": in_temp,
            "signature": signed.status,
            "signature_detail": signed.detail,
            "signature_publisher": signed.publisher,
            "parent_name": parent_name,
            "decoded": analysis.decoded,
            "interpreter": analysis.interpreter,
            "flags": analysis.flags,
            "analysis_reasons": analysis.reasons,
            "miner": miner.is_some(),
            "miner_reason": miner,
            "miner_confidence": if miner_high { "high" } else { "low" },
        });

        let track = ProcessTrack {
            first_seen: now,
            started_ms: valid_start(p.started, now),
            name: p.name.clone(),
            path: p.path.clone(),
            cmd: p.command_line.clone(),
            parent: p.parent_pid,
            exited: false,
            analysis: Some(extra.clone()),
            risk: risk.score,
        };

        let mut detail = format!("pid {} | parent {}", p.pid, p.parent_pid);
        if !p.path.is_empty() {
            detail.push_str(&format!(" | {}", p.path));
        }
        if let Some(a) = &attribution {
            detail.push_str(&format!(" | started by {} {}", a.kind, a.name));
        }
        let mut event = Event::new(EventKind::ProcessStart, severity, &p.name, detail)
            .with_cmd(&p.command_line);
        event.pid = Some(p.pid);
        event.parent_pid = Some(p.parent_pid);
        event.path = p.path.clone();
        event.risk = risk.score;
        event.extra = Some(extra);

        if unusual {
            events.push(anomaly(
                &p.name,
                "started from an unusual location",
                &p.path,
                p.pid,
                p.parent_pid,
                &p.command_line,
                serde_json::json!({"reason": "unusual_path"}),
            ));
        }
        if elevated {
            events.push(anomaly(
                &p.name,
                "elevated process started",
                &p.path,
                p.pid,
                p.parent_pid,
                &p.command_line,
                serde_json::json!({"reason": "elevated"}),
            ));
        }
        if signed.unsigned() {
            events.push(anomaly(
                &p.name,
                "unsigned executable started",
                &p.path,
                p.pid,
                p.parent_pid,
                &p.command_line,
                serde_json::json!({"reason": "unsigned"}),
            ));
        }
        if newly_signed {
            events.push(anomaly(
                &p.name,
                "newly created signed executable started",
                &p.path,
                p.pid,
                p.parent_pid,
                &p.command_line,
                serde_json::json!({"reason": "newly_signed"}),
            ));
        }
        if p.name.eq_ignore_ascii_case("consent.exe") {
            events.push(anomaly(
                &p.name,
                "UAC consent prompt appeared",
                &p.path,
                p.pid,
                p.parent_pid,
                &p.command_line,
                serde_json::json!({"reason": "uac"}),
            ));
        }
        let modules = unusual_modules(p.pid);
        if !modules.is_empty() {
            events.push(anomaly(
                &p.name,
                format!("loaded unusual modules: {}", modules.join(", ")),
                &p.path,
                p.pid,
                p.parent_pid,
                &p.command_line,
                serde_json::json!({"reason": "unusual_modules", "modules": modules}),
            ));
        }

        events.push(event);
        state.processes.insert(p.pid, track);
    }

    let gone: Vec<u32> = state
        .processes
        .keys()
        .filter(|pid| !current.contains(pid))
        .copied()
        .collect();
    for pid in gone {
        let Some(track) = state.processes.remove(&pid) else {
            continue;
        };
        if track.exited {
            continue;
        }
        let lifetime = track
            .started_ms
            .map(|s| now.saturating_sub(s))
            .unwrap_or_else(|| now.saturating_sub(track.first_seen));
        let lifetime = if lifetime < 0 || lifetime > 86_400_000 {
            now.saturating_sub(track.first_seen)
        } else {
            lifetime
        };
        let mut event = Event::new(
            EventKind::ProcessExit,
            0,
            &track.name,
            format!("pid {pid} | lifetime {} ms", lifetime),
        )
        .with_cmd(&track.cmd);
        event.pid = Some(pid);
        event.parent_pid = Some(track.parent);
        event.path = track.path.clone();
        event.lifetime_ms = Some(lifetime);
        event.risk = track.risk;
        event.extra = track.analysis.clone();
        events.push(event);

        if lifetime <= cfg.short_lived_ms.max(0) {
            events.push(anomaly(
                &track.name,
                format!("short-lived process: exited after {} ms", lifetime),
                &track.path,
                pid,
                track.parent,
                &track.cmd,
                serde_json::json!({"reason": "short_lived", "lifetime_ms": lifetime}),
            ));
            // A loader or script often spawns several short-lived children in a
            // burst. Three within a minute is a useful, low-noise signal.
            let burst = {
                let recent = state.recent_short_lived.entry(track.parent).or_default();
                recent.retain(|seen| now.saturating_sub(*seen) < 60_000);
                recent.push(now);
                if recent.len() >= 3 {
                    let count = recent.len();
                    recent.clear();
                    Some(count)
                } else {
                    None
                }
            };
            if let Some(count) = burst {
                let parent_name = state
                    .ancestors
                    .get(&track.parent)
                    .map(|record| record.name.clone())
                    .unwrap_or_else(|| format!("pid {}", track.parent));
                events.push(anomaly(
                    &parent_name,
                    format!(
                        "spawned {count} short-lived children within 60 seconds (loader or script behaviour)"
                    ),
                    "",
                    track.parent,
                    state
                        .ancestors
                        .get(&track.parent)
                        .map(|record| record.parent)
                        .unwrap_or(0),
                    "",
                    serde_json::json!({
                        "reason": "short_lived_children",
                        "children": count,
                        "window_ms": 60_000,
                    }),
                ));
            }
        }
        let _ = conns;
    }
    events
}

fn signature_for(
    cache: &mut HashMap<String, (u64, i64, crate::signature::SignatureInfo)>,
    path: &str,
) -> crate::signature::SignatureInfo {
    if path.is_empty() {
        return crate::signature::SignatureInfo::default();
    }
    let meta = std::fs::metadata(path).ok();
    let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let modified = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    if let Some((cached_size, cached_modified, info)) = cache.get(path) {
        if *cached_size == size && *cached_modified == modified {
            return info.clone();
        }
    }
    let info = crate::signature::verify(path);
    if meta.is_some() {
        cache.insert(path.to_string(), (size, modified, info.clone()));
    }
    info
}

fn is_console_cached(cache: &mut HashMap<String, bool>, path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if let Some(value) = cache.get(path) {
        return *value;
    }
    let value = crate::signature::is_console_image(path);
    if std::path::Path::new(path).exists() {
        cache.insert(path.to_string(), value);
    }
    value
}

fn record_ancestors(ancestors: &mut HashMap<u32, AncestorRecord>, procs: &[ProcessInfo], now: i64) {
    for p in procs {
        ancestors.insert(
            p.pid,
            AncestorRecord {
                parent: p.parent_pid,
                name: p.name.clone(),
                path: p.path.clone(),
                cmd: p.command_line.clone(),
                started_ms: p.started,
                seen_ms: now,
            },
        );
    }
}

/// Walk up from a parent pid, returning `(name, pid)` with the immediate parent first.
fn ancestor_chain(ancestors: &HashMap<u32, AncestorRecord>, parent: u32) -> Vec<(String, u32)> {
    let mut chain = Vec::new();
    let mut current = parent;
    let mut seen = HashSet::new();
    for _ in 0..10 {
        if current == 0 || !seen.insert(current) {
            break;
        }
        let Some(record) = ancestors.get(&current) else {
            break;
        };
        chain.push((record.name.clone(), current));
        current = record.parent;
    }
    chain
}

/// Pids that own a visible window, plus console owners: conhost owns the console
/// window, so credit its parent process as visible too.
fn visible_console_owners(procs: &[ProcessInfo]) -> HashSet<u32> {
    let windows = visible_windows();
    let mut set: HashSet<u32> = windows.iter().map(|(_, pid, _)| *pid).collect();
    let parents: HashMap<u32, (String, u32)> = procs
        .iter()
        .map(|p| (p.pid, (p.name.clone(), p.parent_pid)))
        .collect();
    for pid in set.clone() {
        if let Some((name, parent)) = parents.get(&pid) {
            if name.eq_ignore_ascii_case("conhost.exe") {
                set.insert(*parent);
            }
        }
    }
    set
}

fn is_temp_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\"]
        .iter()
        .any(|part| lower.contains(part))
}

fn socket_events(
    state: &mut State,
    conns: &[Connection],
    procs: &[ProcessInfo],
    cfg: &Config,
    now: i64,
) -> Vec<Event> {
    let mut events = Vec::new();
    let mut current = HashSet::new();
    for conn in conns {
        let key = connection_key(conn);
        current.insert(key.clone());
        if state.sockets.contains(&key) {
            continue;
        }
        let Some(track) = state.processes.get(&conn.pid) else {
            continue;
        };
        let age = track
            .started_ms
            .map(|s| now.saturating_sub(s))
            .unwrap_or(now.saturating_sub(track.first_seen));
        if age <= 10_000 && !state.socket_alerted.contains(&conn.pid) {
            state.socket_alerted.insert(conn.pid);
            events.push(anomaly(
                &conn.process,
                format!("opened a socket {} ms after start: {} -> {}", age, conn.local, conn.remote),
                &track.path,
                conn.pid,
                track.parent,
                &track.cmd,
                serde_json::json!({"reason": "socket_after_start", "local": conn.local, "remote": conn.remote}),
            ));
        }
    }
    if state.sockets.len() > 20_000 {
        state.sockets.clear();
    }
    state.sockets = current;

    let spike_bps = cfg.network_spike_mbps.max(0.0) * 1_000_000.0 / 8.0;
    let mut sample_rx = 0.0;
    let mut sample_tx = 0.0;
    for p in procs {
        sample_rx += p.net_rx_bps;
        sample_tx += p.net_tx_bps;
    }
    if sample_rx + sample_tx >= spike_bps {
        for conn in conns {
            let Some(track) = state.processes.get(&conn.pid) else {
                continue;
            };
            let age = track
                .started_ms
                .map(|s| now.saturating_sub(s))
                .unwrap_or(now.saturating_sub(track.first_seen));
            if age <= 15_000 && !state.socket_alerted.contains(&conn.pid) {
                state.socket_alerted.insert(conn.pid);
                events.push(anomaly(
                    &conn.process,
                    "high network activity shortly after process start",
                    &track.path,
                    conn.pid,
                    track.parent,
                    &track.cmd,
                    serde_json::json!({"reason": "high_network"}),
                ));
            }
        }
    }
    events
}

fn connection_key(conn: &Connection) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        conn.protocol, conn.pid, conn.local, conn.remote, conn.state
    )
}

fn collect_connections(names: &HashMap<u32, String>) -> Vec<Connection> {
    let ts = now_ms();
    let mut out = Vec::new();
    out.extend(tcp_connections(names, AF_INET, false, ts));
    out.extend(tcp_connections(names, AF_INET6, true, ts));
    out.extend(udp_connections(names, AF_INET, false, ts));
    out.extend(udp_connections(names, AF_INET6, true, ts));
    out
}

fn tcp_connections(
    names: &HashMap<u32, String>,
    family: u32,
    ipv6: bool,
    ts: i64,
) -> Vec<Connection> {
    let mut out = Vec::new();
    unsafe {
        let mut size = 0u32;
        let status =
            GetExtendedTcpTable(None, &mut size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);
        if (status != NO_ERROR && status != ERROR_INSUFFICIENT_BUFFER) || size == 0 {
            return out;
        }
        let mut buf = vec![0u8; size as usize];
        if GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            &mut size,
            false,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return out;
        }
        let count = (buf.as_ptr() as *const u32).read_unaligned() as usize;
        if ipv6 {
            let rows = buf.as_ptr().add(4) as *const MIB_TCP6ROW_OWNER_PID;
            for i in 0..count {
                let row = rows.add(i).read_unaligned();
                let state = tcp_state(row.dwState);
                if state == "TIME_WAIT" {
                    continue;
                }
                out.push(Connection {
                    ts,
                    pid: row.dwOwningPid,
                    process: names
                        .get(&row.dwOwningPid)
                        .cloned()
                        .unwrap_or_else(|| format!("pid {}", row.dwOwningPid)),
                    protocol: "TCP".into(),
                    local: format!(
                        "[{}]:{}",
                        std::net::Ipv6Addr::from(row.ucLocalAddr),
                        port_of(row.dwLocalPort)
                    ),
                    remote: format!(
                        "[{}]:{}",
                        std::net::Ipv6Addr::from(row.ucRemoteAddr),
                        port_of(row.dwRemotePort)
                    ),
                    state,
                });
            }
        } else {
            let rows = buf.as_ptr().add(4) as *const MIB_TCPROW_OWNER_PID;
            for i in 0..count {
                let row = rows.add(i).read_unaligned();
                let state = tcp_state(row.dwState);
                if state == "TIME_WAIT" {
                    continue;
                }
                out.push(Connection {
                    ts,
                    pid: row.dwOwningPid,
                    process: names
                        .get(&row.dwOwningPid)
                        .cloned()
                        .unwrap_or_else(|| format!("pid {}", row.dwOwningPid)),
                    protocol: "TCP".into(),
                    local: format!(
                        "{}:{}",
                        std::net::Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                        port_of(row.dwLocalPort)
                    ),
                    remote: format!(
                        "{}:{}",
                        std::net::Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                        port_of(row.dwRemotePort)
                    ),
                    state,
                });
            }
        }
    }
    out
}

fn udp_connections(
    names: &HashMap<u32, String>,
    family: u32,
    ipv6: bool,
    ts: i64,
) -> Vec<Connection> {
    let mut out = Vec::new();
    unsafe {
        let mut size = 0u32;
        let status = GetExtendedUdpTable(None, &mut size, false, family, UDP_TABLE_OWNER_PID, 0);
        if (status != NO_ERROR && status != ERROR_INSUFFICIENT_BUFFER) || size == 0 {
            return out;
        }
        let mut buf = vec![0u8; size as usize];
        if GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            &mut size,
            false,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR
        {
            return out;
        }
        let count = (buf.as_ptr() as *const u32).read_unaligned() as usize;
        if ipv6 {
            let rows = buf.as_ptr().add(4) as *const MIB_UDP6ROW_OWNER_PID;
            for i in 0..count {
                let row = rows.add(i).read_unaligned();
                let name = names
                    .get(&row.dwOwningPid)
                    .cloned()
                    .unwrap_or_else(|| format!("pid {}", row.dwOwningPid));
                out.push(Connection {
                    ts,
                    pid: row.dwOwningPid,
                    process: name,
                    protocol: "UDP".into(),
                    local: format!(
                        "[{}]:{}",
                        std::net::Ipv6Addr::from(row.ucLocalAddr),
                        port_of(row.dwLocalPort)
                    ),
                    remote: "*".into(),
                    state: "LISTEN".into(),
                });
            }
        } else {
            let rows = buf.as_ptr().add(4) as *const MIB_UDPROW_OWNER_PID;
            for i in 0..count {
                let row = rows.add(i).read_unaligned();
                let name = names
                    .get(&row.dwOwningPid)
                    .cloned()
                    .unwrap_or_else(|| format!("pid {}", row.dwOwningPid));
                out.push(Connection {
                    ts,
                    pid: row.dwOwningPid,
                    process: name,
                    protocol: "UDP".into(),
                    local: format!(
                        "{}:{}",
                        std::net::Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                        port_of(row.dwLocalPort)
                    ),
                    remote: "*".into(),
                    state: "LISTEN".into(),
                });
            }
        }
    }
    out
}

fn port_of(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn tcp_state(raw: u32) -> String {
    let state = MIB_TCP_STATE(raw as i32);
    let name = if state == MIB_TCP_STATE_CLOSED {
        "CLOSED"
    } else if state == MIB_TCP_STATE_LISTEN {
        "LISTEN"
    } else if state == MIB_TCP_STATE_SYN_SENT {
        "SYN_SENT"
    } else if state == MIB_TCP_STATE_SYN_RCVD {
        "SYN_RCVD"
    } else if state == MIB_TCP_STATE_ESTAB {
        "ESTABLISHED"
    } else if state == MIB_TCP_STATE_FIN_WAIT1 {
        "FIN_WAIT_1"
    } else if state == MIB_TCP_STATE_FIN_WAIT2 {
        "FIN_WAIT_2"
    } else if state == MIB_TCP_STATE_CLOSE_WAIT {
        "CLOSE_WAIT"
    } else if state == MIB_TCP_STATE_CLOSING {
        "CLOSING"
    } else if state == MIB_TCP_STATE_LAST_ACK {
        "LAST_ACK"
    } else if state == MIB_TCP_STATE_TIME_WAIT {
        "TIME_WAIT"
    } else if state == MIB_TCP_STATE_DELETE_TCB {
        "DELETE_TCB"
    } else {
        "UNKNOWN"
    };
    name.to_string()
}

fn is_unusual_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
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

fn recently_created(path: &str, days: u64) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(created) = meta.created() else {
        return false;
    };
    let Ok(age) = SystemTime::now().duration_since(created) else {
        return false;
    };
    age <= Duration::from_secs(days * 86_400)
}

fn is_elevated(pid: u32) -> bool {
    unsafe {
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut token = HANDLE::default();
        let ok = OpenProcessToken(process, TOKEN_QUERY, &mut token).is_ok();
        let _ = CloseHandle(process);
        if !ok {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        result.is_ok() && elevation.TokenIsElevated != 0
    }
}

fn unusual_modules(pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let flags = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32;
        let Ok(snap) = CreateToolhelp32Snapshot(flags, pid) else {
            return out;
        };
        let mut entry = MODULEENTRY32W::default();
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut ok = Module32FirstW(snap, &mut entry).is_ok();
        while ok && out.len() < 8 {
            let len = entry
                .szExePath
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExePath.len());
            let path = String::from_utf16_lossy(&entry.szExePath[..len]);
            if is_unusual_path(&path) {
                let name = Path::new(&path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or(path);
                if !out.contains(&name) {
                    out.push(name);
                }
            }
            ok = Module32NextW(snap, &mut entry).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

fn anomaly(
    process: &str,
    detail: impl Into<String>,
    path: &str,
    pid: u32,
    parent_pid: u32,
    cmd: &str,
    extra: serde_json::Value,
) -> Event {
    let mut event = Event::new(EventKind::Anomaly, 2, process, detail);
    event.pid = Some(pid);
    event.parent_pid = Some(parent_pid);
    event.path = path.to_string();
    event.command_line = cmd.to_string();
    event.extra = Some(extra);
    event
}

fn apply_rules(cfg: &Config, events: &mut Vec<Event>) {
    let now = crate::models::now_ms();
    let mut alerts = Vec::new();
    for rule in cfg.rules.iter().filter(|r| r.enabled) {
        if rule.expires_at.is_some_and(|end| now > end) {
            continue;
        }
        for event in events.iter() {
            let is_start = event.kind == EventKind::ProcessStart;
            let is_exit = event.kind == EventKind::ProcessExit;
            if !is_start && !is_exit {
                continue;
            }
            // Lifetime rules need the exit; everything else fires when it starts.
            if rule.min_lifetime_ms.is_some() != is_exit {
                continue;
            }
            if !rule_matches(rule, event) {
                continue;
            }

            let mut alert = Event::new(
                EventKind::Alert,
                3,
                &event.process,
                format!("rule '{}' matched: {}", rule.name, event.detail),
            )
            .with_cmd(&event.command_line);
            alert.pid = event.pid;
            alert.parent_pid = event.parent_pid;
            alert.path = event.path.clone();
            alert.lifetime_ms = event.lifetime_ms;
            alert.risk = event.risk.max(rule.min_risk);

            // Carry the launch analysis forward so the detail pane still explains
            // the launch that fired the rule.
            alert.extra = match &event.extra {
                Some(serde_json::Value::Object(object)) => {
                    let mut merged = object.clone();
                    merged.insert("reason".into(), serde_json::json!("rule"));
                    merged.insert("rule".into(), serde_json::json!(rule.name));
                    merged.insert("action".into(), serde_json::json!(rule.action.label()));
                    Some(serde_json::Value::Object(merged))
                }
                _ => Some(serde_json::json!({
                    "reason": "rule",
                    "rule": rule.name,
                    "source_event": event.id,
                    "source_kind": event.kind.as_str(),
                })),
            };
            alerts.push(alert);

            // Opt-in actions. The protect-list guard inside `actions` wins.
            if is_start {
                match rule.action {
                    crate::models::RuleAction::Kill => {
                        if let Some(pid) = event.pid {
                            let _ = crate::actions::kill(pid);
                        }
                    }
                    crate::models::RuleAction::KillTree => {
                        if let Some(pid) = event.pid {
                            let _ = crate::actions::kill_tree(pid);
                        }
                    }
                    crate::models::RuleAction::Hide => {
                        if let Some(pid) = event.pid {
                            let _ = crate::actions::hide_window(pid);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    events.extend(alerts);
}

pub(crate) fn rule_matches(rule: &crate::models::AlertRule, event: &Event) -> bool {
    if rule.min_severity > event.severity {
        return false;
    }
    if rule.min_risk > 0 && event.risk < rule.min_risk {
        return false;
    }
    if let Some(max_life) = rule.min_lifetime_ms {
        if event.lifetime_ms.map_or(true, |l| l > max_life) {
            return false;
        }
    }
    if !matches_list(&rule.match_process, &event.process) {
        return false;
    }
    if !matches_list(&rule.match_cmd, &event.command_line) {
        return false;
    }
    if !rule.match_parent.trim().is_empty() {
        let parent = extra_str(event, "parent_name").unwrap_or_default();
        if !matches_list(&rule.match_parent, &parent) {
            return false;
        }
    }
    if !rule.match_ancestor.trim().is_empty() {
        let ancestors = extra_names(event, "ancestors").join(" ");
        if !matches_list(&rule.match_ancestor, &ancestors) {
            return false;
        }
    }
    if rule.unusual_path && !is_unusual_path(&event.path) {
        return false;
    }
    if rule.hidden_window && !extra_bool(event, "hidden") {
        return false;
    }
    if rule.elevated && !extra_bool(event, "elevated") {
        return false;
    }
    if rule.in_temp && !extra_bool(event, "in_temp") {
        return false;
    }
    if rule.unsigned_only && extra_str(event, "signature").as_deref() != Some("unsigned") {
        return false;
    }
    true
}

fn matches_list(pattern: &str, haystack: &str) -> bool {
    if pattern.trim().is_empty() {
        return true;
    }
    let haystack = haystack.to_ascii_lowercase();
    pattern
        .split('|')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .any(|part| haystack.contains(&part.to_ascii_lowercase()))
}

fn extra_bool(event: &Event, key: &str) -> bool {
    event
        .extra
        .as_ref()
        .and_then(|extra| extra.get(key))
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn extra_str(event: &Event, key: &str) -> Option<String> {
    event
        .extra
        .as_ref()
        .and_then(|extra| extra.get(key))
        .and_then(|value| value.as_str())
        .map(str::to_string)
}

fn extra_names(event: &Event, key: &str) -> Vec<String> {
    event
        .extra
        .as_ref()
        .and_then(|extra| extra.get(key))
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("name").and_then(|name| name.as_str()))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn write_snapshot(
    paths: &Paths,
    procs: &[ProcessInfo],
    conns: &[Connection],
    events: &[Event],
    ts: i64,
) {
    let value = serde_json::json!({
        "ts": ts,
        "processes": procs,
        "connections": conns,
        "events": events,
    });
    let path = paths.snapshots.join(format!("snapshot-{ts}.json"));
    let _ = std::fs::write(
        path,
        serde_json::to_string_pretty(&value).unwrap_or_default(),
    );
}

/// Snapshot files are useful evidence but can pile up quickly. Keep the
/// configured retention window and a hard cap so a noisy machine cannot fill the
/// disk with JSON.
fn prune_snapshots(paths: &Paths, now: i64, retention_hours: u32) {
    let cutoff = now - (retention_hours.max(1) as i64) * 3_600_000;
    let Ok(entries) = std::fs::read_dir(&paths.snapshots) else {
        return;
    };
    let mut files: Vec<(i64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(rest) = name.strip_prefix("snapshot-") else {
            continue;
        };
        let Some(ts) = rest
            .strip_suffix(".json")
            .and_then(|value| value.parse::<i64>().ok())
        else {
            continue;
        };
        files.push((ts, path));
    }
    files.sort_by_key(|(ts, _)| *ts);
    let keep_from = files.len().saturating_sub(500);
    for (index, (ts, path)) in files.iter().enumerate() {
        if *ts < cutoff || index < keep_from {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn baseline_windows(now: i64) -> HashMap<isize, WindowTrack> {
    visible_windows()
        .into_iter()
        .filter(|(_, _, title)| !title.is_empty())
        .map(|(hwnd, pid, title)| {
            (
                hwnd,
                WindowTrack {
                    first_seen: now,
                    title,
                    pid,
                },
            )
        })
        .collect()
}

fn window_events(state: &mut State, names: &HashMap<u32, String>, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    let current = visible_windows();
    let mut current_ids = HashSet::new();
    for (hwnd, pid, title) in current {
        if title.is_empty() {
            continue;
        }
        current_ids.insert(hwnd);
        match state.windows.get_mut(&hwnd) {
            Some(track) => track.title = title.clone(),
            None => {
                state.windows.insert(
                    hwnd,
                    WindowTrack {
                        first_seen: now,
                        title: title.clone(),
                        pid,
                    },
                );
            }
        }
    }
    let gone: Vec<isize> = state
        .windows
        .keys()
        .filter(|id| !current_ids.contains(id))
        .copied()
        .collect();
    for hwnd in gone {
        let Some(track) = state.windows.remove(&hwnd) else {
            continue;
        };
        let lifetime = now - track.first_seen;
        if lifetime <= 3_000 {
            let process = names
                .get(&track.pid)
                .cloned()
                .unwrap_or_else(|| format!("pid {}", track.pid));
            events.push(
                Event::new(
                    EventKind::Window,
                    1,
                    process,
                    format!("short-lived window '{}' ({lifetime} ms)", track.title),
                )
                .with_cmd(format!("pid {}", track.pid)),
            );
        }
    }
    events
}

fn visible_windows() -> Vec<(isize, u32, String)> {
    let mut out = Vec::new();
    unsafe {
        let _ = EnumWindows(
            Some(enum_window),
            LPARAM(&mut out as *mut Vec<(isize, u32, String)> as isize),
        );
    }
    out
}

unsafe extern "system" fn enum_window(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() {
            return true.into();
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return true.into();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let got = GetWindowTextW(hwnd, &mut buf);
        if got <= 0 {
            return true.into();
        }
        let title = String::from_utf16_lossy(&buf[..got as usize]);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let list = &mut *(lparam.0 as *mut Vec<(isize, u32, String)>);
        list.push((hwnd.0 as isize, pid, title));
        true.into()
    }
}

fn dns_events(state: &mut State) -> Vec<Event> {
    let mut events = Vec::new();
    unsafe {
        let path = windows::core::w!("Microsoft-Windows-DNS-Client/Operational");
        let query = windows::core::w!("*");
        let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
        let Ok(result) = EvtQuery(None, path, query, flags) else {
            return events;
        };
        let mut handles = [0isize; 64];
        let mut returned = 0u32;
        let ok = EvtNext(result, &mut handles, 1000, 0, &mut returned).is_ok();
        if ok {
            for handle in handles[..returned as usize].iter() {
                if let Some(xml) = render_event(EVT_HANDLE(*handle)) {
                    let record = xml_value(&xml, "EventRecordID").unwrap_or_default();
                    let fresh = !record.is_empty() && !state.dns_seen.contains(&record);
                    if fresh {
                        state.dns_seen.insert(record);
                        let id = xml_value(&xml, "EventID").unwrap_or_default();
                        if id == "3006" || id == "3008" {
                            let name = xml_data(&xml, "QueryName")
                                .or_else(|| xml_data(&xml, "ServerName"))
                                .unwrap_or_default();
                            let status = xml_data(&xml, "QueryStatus").unwrap_or_default();
                            events.push(
                                Event::new(
                                    EventKind::Dns,
                                    0,
                                    "dns-client",
                                    format!("query {name} (event {id}, status {status})"),
                                )
                                .with_cmd(&name),
                            );
                            if let Some(pool) = crate::miners::is_pool(&name) {
                                let mut miner_event = Event::new(
                                    EventKind::Anomaly,
                                    3,
                                    "dns-client",
                                    format!("DNS query for mining pool {pool}: {name}"),
                                )
                                .with_cmd(&name);
                                miner_event.risk = 100;
                                miner_event.extra = Some(serde_json::json!({
                                    "reason": "miner_dns",
                                    "pool": pool,
                                    "query": name,
                                }));
                                events.push(miner_event);
                            }
                        }
                    }
                }
                let _ = EvtClose(EVT_HANDLE(*handle));
            }
        }
        let _ = EvtClose(result);
    }
    if state.dns_seen.len() > 20_000 {
        state.dns_seen.clear();
    }
    events
}

fn render_event(event: EVT_HANDLE) -> Option<String> {
    unsafe {
        let mut used = 0u32;
        let mut count = 0u32;
        let _ = EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut count,
        );
        if used == 0 {
            return None;
        }
        let mut buf = vec![0u8; used as usize];
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            used,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            &mut used,
            &mut count,
        )
        .ok()?;
        let units = used as usize / 2;
        let text: Vec<u16> = buf[..units * 2]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&text))
    }
}

fn xml_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let end_open = xml[start..].find('>')? + start + 1;
    let end = xml[end_open..].find(&format!("</{tag}>"))? + end_open;
    Some(xml[end_open..end].trim().to_string())
}

fn xml_data(xml: &str, name: &str) -> Option<String> {
    let marker = format!("Name=\"{name}\">");
    let start = xml.find(&marker)? + marker.len();
    let end = xml[start..].find("</Data>")? + start;
    Some(xml[start..end].trim().to_string())
}

fn collect_persistence(cfg: &Config) -> Vec<PersistenceItem> {
    let mut out = Vec::new();
    let ts = now_ms();
    for (root, subkey, source) in [
        (
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKCU Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKLM Run",
        ),
        (
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "HKCU RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "HKLM RunOnce",
        ),
    ] {
        for item in registry_values(root, subkey, source, ts) {
            out.push(item);
        }
    }
    let startup = dirs::data_dir()
        .map(|d| d.join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"))
        .unwrap_or_else(|| PathBuf::from("C:\\Startup"));
    if startup.exists() {
        if let Ok(entries) = std::fs::read_dir(startup) {
            for entry in entries.flatten() {
                let path = entry.path();
                out.push(PersistenceItem {
                    ts,
                    source: "Startup folder".into(),
                    name: entry.file_name().to_string_lossy().into_owned(),
                    value: path.to_string_lossy().into_owned(),
                    location: "Startup".into(),
                });
            }
        }
    }
    for item in services(ts) {
        out.push(item);
    }
    for item in scheduled_tasks(ts) {
        out.push(item);
    }
    for item in wmi_subscriptions(ts) {
        out.push(item);
    }
    out.extend(ifeo_entries(ts));
    out.extend(winlogon_entries(ts));
    out.extend(active_setup_entries(ts));
    for extra in &cfg.sensitive_paths {
        let path = crate::config::expand_path(extra);
        if path.exists() {
            out.push(PersistenceItem {
                ts,
                source: "Watch path".into(),
                name: path.to_string_lossy().into_owned(),
                value: String::new(),
                location: "Custom".into(),
            });
        }
    }
    out
}

fn registry_values(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    source: &str,
    ts: i64,
) -> Vec<PersistenceItem> {
    let mut out = Vec::new();
    let path = wide(subkey);
    unsafe {
        let mut key = windows::Win32::System::Registry::HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR::from_raw(path.as_ptr()),
            None,
            KEY_READ,
            &mut key,
        ) != ERROR_SUCCESS
        {
            return out;
        }
        for index in 0..256u32 {
            let mut name = [0u16; 256];
            let mut name_len = name.len() as u32;
            let mut data = [0u8; 4096];
            let mut data_len = data.len() as u32;
            let mut kind = 0u32;
            let status = RegEnumValueW(
                key,
                index,
                Some(windows::core::PWSTR::from_raw(name.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut data_len),
            );
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                continue;
            }
            let value_name = String::from_utf16_lossy(&name[..name_len as usize]);
            let value = if kind == 1 || kind == 2 {
                let units = (data_len as usize / 2).min(2048);
                let chars: Vec<u16> = data[..units * 2]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&chars)
            } else {
                data[..data_len.min(512) as usize]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            };
            out.push(PersistenceItem {
                ts,
                source: source.into(),
                name: value_name,
                value,
                location: source.into(),
            });
        }
        let _ = RegCloseKey(key);
    }
    out
}

fn services(ts: i64) -> Vec<PersistenceItem> {
    let mut out = Vec::new();
    unsafe {
        let Ok(manager) = OpenSCManagerW(
            None,
            None,
            SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT,
        ) else {
            return out;
        };
        let mut needed = 0u32;
        let mut returned = 0u32;
        let _ = EnumServicesStatusExW(
            manager,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32 | SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            None,
            &mut needed,
            &mut returned,
            None,
            None,
        );
        if needed > 0 {
            let mut buf = vec![0u8; needed as usize];
            if EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32 | SERVICE_DRIVER,
                SERVICE_STATE_ALL,
                Some(&mut buf),
                &mut needed,
                &mut returned,
                None,
                None,
            )
            .is_ok()
            {
                let entries = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
                for i in 0..returned as usize {
                    let entry = entries.add(i).read_unaligned();
                    let name = wide_ptr(entry.lpServiceName.0);
                    let display = wide_ptr(entry.lpDisplayName.0);
                    let binary = service_binary(manager, &name);
                    out.push(PersistenceItem {
                        ts,
                        source: "Service".into(),
                        name: name.clone(),
                        value: if binary.is_empty() {
                            display.clone()
                        } else {
                            binary
                        },
                        location: display,
                    });
                }
            }
        }
        let _ = CloseServiceHandle(manager);
    }
    out
}

fn wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0;
        while *ptr.add(len) != 0 && len < MAX_PATH as usize {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn service_binary(manager: windows::Win32::System::Services::SC_HANDLE, name: &str) -> String {
    let name_w = wide(name);
    unsafe {
        let Ok(service) = OpenServiceW(
            manager,
            PCWSTR::from_raw(name_w.as_ptr()),
            SERVICE_QUERY_CONFIG,
        ) else {
            return String::new();
        };
        let mut needed = 0u32;
        let _ = QueryServiceConfigW(service, None, 0, &mut needed);
        let result = if needed > 0 {
            let mut buf = vec![0u8; needed as usize];
            let pointer = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
            if QueryServiceConfigW(service, Some(pointer), needed, &mut needed).is_ok() {
                let config = pointer.read();
                wide_ptr(config.lpBinaryPathName.0)
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let _ = CloseServiceHandle(service);
        result
    }
}

fn enum_subkeys(root: windows::Win32::System::Registry::HKEY, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    let path = wide(subkey);
    unsafe {
        let mut key = windows::Win32::System::Registry::HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR::from_raw(path.as_ptr()),
            None,
            KEY_READ,
            &mut key,
        ) != ERROR_SUCCESS
        {
            return out;
        }
        for index in 0..512u32 {
            let mut name = [0u16; 512];
            let mut len = name.len() as u32;
            let status = RegEnumKeyExW(
                key,
                index,
                Some(windows::core::PWSTR::from_raw(name.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            );
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                continue;
            }
            out.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        let _ = RegCloseKey(key);
    }
    out
}

fn ifeo_entries(ts: i64) -> Vec<PersistenceItem> {
    let base = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    let mut out = Vec::new();
    for sub in enum_subkeys(HKEY_LOCAL_MACHINE, base) {
        let path = format!("{base}\\{sub}");
        for item in registry_values(HKEY_LOCAL_MACHINE, &path, "IFEO", ts) {
            if item.name.eq_ignore_ascii_case("Debugger") && !item.value.trim().is_empty() {
                out.push(PersistenceItem {
                    ts,
                    source: "IFEO".into(),
                    name: sub.clone(),
                    value: item.value,
                    location: path.clone(),
                });
            }
        }
    }
    out
}

fn winlogon_entries(ts: i64) -> Vec<PersistenceItem> {
    let path = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    registry_values(HKEY_LOCAL_MACHINE, path, "Winlogon", ts)
        .into_iter()
        .filter(|item| {
            item.name.eq_ignore_ascii_case("Shell") || item.name.eq_ignore_ascii_case("Userinit")
        })
        .map(|mut item| {
            item.location = format!("Winlogon:{}", item.name);
            item
        })
        .collect()
}

fn active_setup_entries(ts: i64) -> Vec<PersistenceItem> {
    let base = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Active Setup\\Installed Components";
    let mut out = Vec::new();
    for sub in enum_subkeys(HKEY_LOCAL_MACHINE, base) {
        let path = format!("{base}\\{sub}");
        for item in registry_values(HKEY_LOCAL_MACHINE, &path, "Active Setup", ts) {
            if item.name.eq_ignore_ascii_case("StubPath") && !item.value.trim().is_empty() {
                out.push(PersistenceItem {
                    ts,
                    source: "Active Setup".into(),
                    name: sub.clone(),
                    value: item.value,
                    location: path.clone(),
                });
            }
        }
    }
    out
}

fn hidden_output(program: &str, args: &[&str]) -> String {
    let output = std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW.0)
        .output();
    match output {
        Ok(o) => {
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&o.stderr));
            text
        }
        Err(_) => String::new(),
    }
}

fn scheduled_tasks(ts: i64) -> Vec<PersistenceItem> {
    let text = hidden_output("schtasks.exe", &["/query", "/fo", "LIST", "/v"]);
    let mut out = Vec::new();
    let mut name = String::new();
    let mut command = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Task Name:") {
            if !name.is_empty() {
                out.push(PersistenceItem {
                    ts,
                    source: "Scheduled task".into(),
                    name: name.clone(),
                    value: command.clone(),
                    location: "Task Scheduler".into(),
                });
            }
            name = value.trim().to_string();
            command.clear();
        } else if let Some(value) = line.strip_prefix("Task To Run:") {
            command = value.trim().to_string();
        }
    }
    if !name.is_empty() {
        out.push(PersistenceItem {
            ts,
            source: "Scheduled task".into(),
            name,
            value: command,
            location: "Task Scheduler".into(),
        });
    }
    out
}

fn wmi_subscriptions(ts: i64) -> Vec<PersistenceItem> {
    let mut out = Vec::new();
    let script = "Get-CimInstance -Namespace root\\subscription -ClassName __EventFilter | ForEach-Object { \"FILTER|\" + $_.Name + \"|\" + $_.Query }";
    let text = hidden_output("powershell.exe", &["-NoProfile", "-Command", script]);
    for line in text.lines() {
        let parts: Vec<&str> = line.trim().splitn(3, '|').collect();
        if parts.len() == 3 && parts[0] == "FILTER" {
            out.push(PersistenceItem {
                ts,
                source: "WMI subscription".into(),
                name: parts[1].to_string(),
                value: parts[2].to_string(),
                location: "root\\subscription".into(),
            });
        }
    }
    out
}

fn persistence_fingerprint(item: &PersistenceItem) -> String {
    format!(
        "{}|{}|{}|{}",
        item.source, item.name, item.value, item.location
    )
}

fn persistence_events(state: &mut State, cfg: &Config, store: &Arc<Mutex<Store>>) -> Vec<Event> {
    let items = collect_persistence(cfg);
    let mut events = Vec::new();
    let current: HashSet<String> = items.iter().map(persistence_fingerprint).collect();
    for item in &items {
        let fp = persistence_fingerprint(item);
        if !state.persistence_state.contains(&fp) {
            events.push(
                Event::new(
                    EventKind::Persistence,
                    2,
                    &item.source,
                    format!("new persistence entry '{}' -> {}", item.name, item.value),
                )
                .with_cmd(&item.value),
            );
        }
    }
    for old in state
        .persistence_state
        .iter()
        .filter(|fp| !current.contains(*fp))
    {
        events.push(Event::new(
            EventKind::Persistence,
            1,
            "persistence",
            format!("persistence entry removed: {old}"),
        ));
    }
    state.persistence_state = current;
    state.source_index = crate::attribution::SourceIndex::from_items(&items);
    if let Ok(mut db) = store.lock() {
        let _ = db.replace_persistence(&items);
    }
    events
}

fn scan_paths(extra: &[String]) -> HashMap<String, (u64, i64)> {
    let mut out = HashMap::new();
    // Only paths the user asked us to watch. The old default walked all of
    // Program Files and AppData/Local every 30 seconds, which was a large part
    // of the idle CPU cost. Startup is small and genuinely interesting.
    let mut roots = Vec::new();
    if let Some(config) = dirs::data_dir() {
        roots.push(config.join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
    }
    for item in extra {
        roots.push(crate::config::expand_path(item));
    }
    for root in roots {
        walk_path(&root, 2, &mut out);
    }
    out
}

fn walk_path(path: &Path, depth: usize, out: &mut HashMap<String, (u64, i64)>) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.is_file() {
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        out.insert(path.to_string_lossy().into_owned(), (meta.len(), modified));
        return;
    }
    if depth == 0 || !meta.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        walk_path(&entry.path(), depth - 1, out);
    }
}

fn file_events(state: &mut State, extra: &[String], now: i64) -> Vec<Event> {
    let current = scan_paths(extra);
    let mut events = Vec::new();
    for (path, meta) in &current {
        match state.file_state.get(path) {
            None => events.push(Event::new(
                EventKind::FileChange,
                1,
                "file-watch",
                format!("new file: {path}"),
            )),
            Some(old) if old != meta => events.push(Event::new(
                EventKind::FileChange,
                1,
                "file-watch",
                format!("modified: {path}"),
            )),
            _ => {}
        }
    }
    for path in state
        .file_state
        .keys()
        .filter(|p| !current.contains_key(*p))
    {
        events.push(Event::new(
            EventKind::FileChange,
            1,
            "file-watch",
            format!("deleted: {path}"),
        ));
    }
    let _ = now;
    state.file_state = current;
    events
}

fn clipboard_text() -> Option<String> {
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() || OpenClipboard(None).is_err() {
            return None;
        }
        let result = (|| {
            let data = GetClipboardData(CF_UNICODETEXT).ok()?;
            let global = HGLOBAL(data.0);
            let ptr = GlobalLock(global) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < 100_000 && *ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            let _ = GlobalUnlock(global);
            Some(text)
        })();
        let _ = CloseClipboard();
        result
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn clipboard_events(
    state: &mut State,
    cfg: &Config,
    status: &Arc<RwLock<CollectorStatus>>,
) -> Vec<Event> {
    let Some(text) = clipboard_text() else {
        return Vec::new();
    };
    let mut events = Vec::new();

    if cfg.clipboard_swap {
        if let Some((coin, old, new)) = crate::clipbait::swap(&state.last_clipboard_text, &text) {
            let owner = crate::clipbait::owner_pid();
            let owner_image = if owner > 0 {
                crate::actions::image_path(owner)
            } else {
                String::new()
            };
            let ignored = !owner_image.is_empty()
                && cfg.clipboard_swap_ignore.iter().any(|pattern| {
                    let pattern = pattern.trim().to_ascii_lowercase();
                    !pattern.is_empty()
                        && owner_image
                            .to_ascii_lowercase()
                            .contains(&pattern.trim_end_matches('*').to_string())
                });
            if ignored {
                state.last_clipboard_text = text;
                return events;
            }
            let response = if owner > 0 {
                crate::response::apply(cfg.response_preset, crate::classify::Tier::Critical, owner)
            } else {
                crate::response::ResponseResult {
                    action: "none".into(),
                    ok: false,
                    detail: "clipboard owner unknown".into(),
                }
            };

            let mut event = Event::new(
                EventKind::Bait,
                3,
                "clipboard",
                format!("clipboard {} address changed: {old} -> {new}", coin.label()),
            )
            .with_cmd(&text);
            event.risk = 95;
            event.extra = Some(serde_json::json!({
                "reason": "clipboard_swap",
                "coin": coin.label(),
                "previous": old,
                "current": new,
                "owner_pid": owner,
                "response": {
                    "action": response.action,
                    "ok": response.ok,
                    "detail": response.detail,
                },
            }));
            events.push(event);

            if response.action != "none" && response.action != "alert" {
                let mut response_event = Event::new(
                    EventKind::Response,
                    3,
                    "clipboard",
                    format!(
                        "clipboard response {}: {}",
                        response.action, response.detail
                    ),
                )
                .with_cmd(&text);
                response_event.pid = if owner > 0 { Some(owner) } else { None };
                response_event.risk = 95;
                response_event.extra = Some(serde_json::json!({
                    "reason": "response",
                    "action": response.action,
                    "ok": response.ok,
                    "detail": response.detail,
                    "clipboard": true,
                }));
                events.push(response_event);
            }
            if let Ok(mut snapshot) = status.write() {
                snapshot.last_alert = format!("clipboard {} address swap", coin.label());
                snapshot.alerts = snapshot.alerts.saturating_add(1);
            }
        }
    }

    if cfg.clipboard {
        let hash = fnv1a(text.as_bytes());
        if state.clipboard_hash != Some(hash) {
            let previous = state.clipboard_hash;
            state.clipboard_hash = Some(hash);
            if previous.is_some() {
                events.push(Event::new(
                    EventKind::System,
                    0,
                    "clipboard",
                    format!("clipboard content changed | fnv1a {hash:016x}"),
                ));
            }
        }
    }

    state.last_clipboard_text = text;
    events
}

use windows::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
};
