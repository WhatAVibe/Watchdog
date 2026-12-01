//! Instant bait guard: an opportunistic lock on every decoy.
//!
//! When a program opens a bait, Windows pauses it inside the open and signals
//! our overlapped I/O. We find who holds the file (and who woke when we let go)
//! without a driver or a SYSTEM service. This is the Rust port of ABA's
//! `internal/instant` idea, kept small: it identifies the opener by file
//! holders, which is reliable for ordinary and ghost opens; a rare ambiguous
//! open is left to the event log.

use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, c_void},
    os::windows::ffi::OsStrExt,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::Result;
use windows::Win32::{
    Foundation::{CloseHandle, ERROR_IO_PENDING, GetLastError, HANDLE, WAIT_OBJECT_0},
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::{
        IO::{DeviceIoControl, IO_STATUS_BLOCK, OVERLAPPED},
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Threading::{CreateEventW, WaitForSingleObject},
    },
};
use windows::core::{PCSTR, PCWSTR, w};

use crate::{
    actions,
    baits::Bait,
    classify,
    config::Config,
    hash, logging, miners,
    models::{Event, EventKind},
    response, signature,
    store::Store,
};

const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;
const OPLOCK_LEVEL_CACHE_RW_HANDLE: u32 = 0x7;
const OPLOCK_FLAG_REQUEST: u32 = 0x1;
const FILE_PROCESS_IDS_USING_FILE_INFORMATION: u32 = 47;
const MODES_PROVIDED: u32 = 0x2;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct OplockIn {
    version: u16,
    length: u16,
    level: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct OplockOut {
    version: u16,
    length: u16,
    original_level: u32,
    new_level: u32,
    flags: u32,
    access_mode: u32,
    share_mode: u16,
    _pad: u16,
}

#[allow(dead_code)]
struct Armed {
    handle: HANDLE,
    event: HANDLE,
    overlapped: Box<OVERLAPPED>,
    input: Box<OplockIn>,
    output: Box<OplockOut>,
}

impl Drop for Armed {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
            let _ = CloseHandle(self.event);
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn arm(path: &str) -> Option<Armed> {
    let wide_path = wide(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_path.as_ptr()),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;

    let event = unsafe { CreateEventW(None, true, false, None) }.ok()?;
    let mut overlapped = Box::new(OVERLAPPED::default());
    overlapped.hEvent = event;
    let mut input = Box::new(OplockIn {
        version: 1,
        length: std::mem::size_of::<OplockIn>() as u16,
        level: OPLOCK_LEVEL_CACHE_RW_HANDLE,
        flags: OPLOCK_FLAG_REQUEST,
    });
    let mut output = Box::new(OplockOut::default());

    let result = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_REQUEST_OPLOCK,
            Some(&*input as *const OplockIn as *const c_void),
            std::mem::size_of::<OplockIn>() as u32,
            Some(&mut *output as *mut OplockOut as *mut c_void),
            std::mem::size_of::<OplockOut>() as u32,
            None,
            Some(&mut *overlapped),
        )
    };

    if result.is_ok() {
        // Completed immediately: no lock was held.
        unsafe {
            let _ = CloseHandle(handle);
            let _ = CloseHandle(event);
        }
        return None;
    }
    if unsafe { GetLastError() } != ERROR_IO_PENDING {
        unsafe {
            let _ = CloseHandle(handle);
            let _ = CloseHandle(event);
        }
        return None;
    }

    let _ = (&mut input, &mut output);
    Some(Armed {
        handle,
        event,
        overlapped,
        input,
        output,
    })
}

type NtQueryInformationFileFn =
    unsafe extern "system" fn(HANDLE, *mut IO_STATUS_BLOCK, *mut c_void, u32, u32) -> i32;

fn nt_query_information_file() -> Option<NtQueryInformationFileFn> {
    static FN: std::sync::OnceLock<Option<NtQueryInformationFileFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let address = GetProcAddress(ntdll, PCSTR::from_raw(b"NtQueryInformationFile\0".as_ptr()))?;
        Some(std::mem::transmute(address))
    })
}

/// PIDs holding a handle to the file, excluding this process.
fn holders(handle: HANDLE) -> HashSet<u32> {
    let Some(query) = nt_query_information_file() else {
        return HashSet::new();
    };
    let self_pid = std::process::id();
    let mut buffer = vec![0u8; 8 + 8 * 64];
    loop {
        let mut status_block = IO_STATUS_BLOCK::default();
        let status = unsafe {
            query(
                handle,
                &mut status_block,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                FILE_PROCESS_IDS_USING_FILE_INFORMATION,
            )
        };
        let status = status as u32;
        if status == 0xC000_0004 || status == 0x8000_0005 {
            buffer.resize(buffer.len() * 8, 0);
            continue;
        }
        if (status as i32) < 0 {
            return HashSet::new();
        }
        let count = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
        let mut out = HashSet::new();
        for index in 0..count {
            let offset = 8 + 8 * index;
            if offset + 8 > buffer.len() {
                break;
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&buffer[offset..offset + 8]);
            let pid = u64::from_le_bytes(bytes) as u32;
            if pid > 4 && pid != self_pid {
                out.insert(pid);
            }
        }
        return out;
    }
}

fn holders_path(path: &str) -> HashSet<u32> {
    let wide_path = wide(path);
    let Ok(handle) = (unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_path.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }) else {
        return HashSet::new();
    };
    let out = holders(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }
    out
}

// ---- finding the opener by which thread wakes when the oplock is released ----

#[derive(Clone, Copy)]
struct SysThread {
    pid: u32,
    tid: u32,
    wait_time: u32,
    ctx_switches: u32,
    state: u32,
    wait_reason: u32,
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

fn nt_query_system_information() -> Option<NtQuerySystemInformationFn> {
    static FN: std::sync::OnceLock<Option<NtQuerySystemInformationFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let address = GetProcAddress(
            ntdll,
            PCSTR::from_raw(b"NtQuerySystemInformation\0".as_ptr()),
        )?;
        Some(std::mem::transmute(address))
    })
}

fn read_u32(buffer: &[u8], offset: usize) -> u32 {
    if offset + 4 > buffer.len() {
        return 0;
    }
    u32::from_le_bytes([
        buffer[offset],
        buffer[offset + 1],
        buffer[offset + 2],
        buffer[offset + 3],
    ])
}

fn read_u64(buffer: &[u8], offset: usize) -> u64 {
    if offset + 8 > buffer.len() {
        return 0;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buffer[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

/// x64/arm64 layout of SYSTEM_PROCESS_INFORMATION / SYSTEM_THREAD_INFORMATION.
const SPI_SIZE: usize = 0x100;
const SPI_THREADS: usize = 0x04;
const SPI_PID: usize = 0x50;
const STI_SIZE: usize = 0x50;
const STI_WAIT_TIME: usize = 0x18;
const STI_TID: usize = 0x30;
const STI_CTX_SWITCHES: usize = 0x40;
const STI_STATE: usize = 0x44;
const STI_WAIT_REASON: usize = 0x48;
const THREAD_WAITING: u32 = 5;
const WAIT_EXECUTIVE: u32 = 0;

fn system_threads() -> Vec<SysThread> {
    let Some(query) = nt_query_system_information() else {
        return Vec::new();
    };
    let mut size: u32 = 1 << 20;
    let mut buffer;
    loop {
        buffer = vec![0u8; size as usize];
        let mut returned = 0u32;
        let status = unsafe {
            query(
                5, // SystemProcessInformation
                buffer.as_mut_ptr() as *mut c_void,
                size,
                &mut returned,
            )
        };
        if status >= 0 {
            break;
        }
        if status as u32 != 0xC000_0004 {
            return Vec::new();
        }
        size = size
            .saturating_mul(2)
            .max(returned.saturating_add(64 * 1024));
        if size > 64 * 1024 * 1024 {
            return Vec::new();
        }
    }

    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + SPI_SIZE <= buffer.len() {
        let base = &buffer[offset..];
        let next = read_u32(base, 0) as usize;
        let pid = read_u64(base, SPI_PID) as u32;
        let thread_count = read_u32(base, SPI_THREADS) as usize;
        for index in 0..thread_count {
            let start = SPI_SIZE + index * STI_SIZE;
            if start + STI_SIZE > base.len() {
                break;
            }
            let thread = &base[start..];
            out.push(SysThread {
                pid,
                tid: read_u64(thread, STI_TID) as u32,
                wait_time: read_u32(thread, STI_WAIT_TIME),
                ctx_switches: read_u32(thread, STI_CTX_SWITCHES),
                state: read_u32(thread, STI_STATE),
                wait_reason: read_u32(thread, STI_WAIT_REASON),
            });
        }
        if next == 0 {
            break;
        }
        offset = offset.saturating_add(next);
    }
    out
}

fn stuck_threads(skip: u32) -> Vec<SysThread> {
    system_threads()
        .into_iter()
        .filter(|thread| {
            thread.pid > 4
                && thread.pid != skip
                && thread.state == THREAD_WAITING
                && thread.wait_reason == WAIT_EXECUTIVE
        })
        .collect()
}

/// Threads that entered a kernel wait at the moment of the break and are still
/// in that same wait. The opener is among them.
fn find_stuck(tick0: u32, settle: Duration, skip: u32) -> Vec<SysThread> {
    thread::sleep(settle / 3);
    let first = stuck_threads(skip);
    thread::sleep(settle - settle / 3);
    let later: HashMap<(u32, u32), SysThread> = stuck_threads(skip)
        .into_iter()
        .map(|thread| ((thread.pid, thread.tid), thread))
        .collect();

    first
        .into_iter()
        .filter(|thread| {
            if thread.wait_time.wrapping_add(3) < tick0 || thread.wait_time > tick0.wrapping_add(2)
            {
                return false;
            }
            match later.get(&(thread.pid, thread.tid)) {
                Some(still) => {
                    still.wait_time == thread.wait_time && still.ctx_switches == thread.ctx_switches
                }
                None => false,
            }
        })
        .collect()
}

/// PIDs that left their wait right after the oplock was released: the opener.
fn woke_after(stuck: &[SysThread], after: Duration, skip: u32) -> Vec<u32> {
    if stuck.is_empty() {
        return Vec::new();
    }
    thread::sleep(after);
    let still: HashMap<(u32, u32), SysThread> = stuck_threads(skip)
        .into_iter()
        .map(|thread| ((thread.pid, thread.tid), thread))
        .collect();
    let mut pids = HashSet::new();
    for thread in stuck {
        if let Some(current) = still.get(&(thread.pid, thread.tid)) {
            if current.wait_time == thread.wait_time && current.ctx_switches == thread.ctx_switches
            {
                continue;
            }
        }
        pids.insert(thread.pid);
    }
    pids.into_iter().collect()
}

/// KUSER_SHARED_DATA.TickCount, the same clock the kernel puts in WaitTime.
fn tick_count() -> u32 {
    unsafe { *(0x7FFE_0320usize as *const u32) }
}

struct Context {
    config: Arc<RwLock<Config>>,
    store: Arc<Mutex<Store>>,
    status: Arc<RwLock<crate::collector::CollectorStatus>>,
    sweep: Mutex<HashMap<u32, Vec<(Instant, String)>>>,
    responded: Mutex<HashMap<u32, Instant>>,
}

pub struct GuardHandle {
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl GuardHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in std::mem::take(&mut self.threads) {
            let _ = thread.join();
        }
    }
}

impl Drop for GuardHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Start one watcher per bait. The returned handle stops and joins them.
pub fn spawn(
    baits: Vec<Bait>,
    config: Arc<RwLock<Config>>,
    store: Arc<Mutex<Store>>,
    status: Arc<RwLock<crate::collector::CollectorStatus>>,
) -> GuardHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let context = Arc::new(Context {
        config,
        store,
        status,
        sweep: Mutex::new(HashMap::new()),
        responded: Mutex::new(HashMap::new()),
    });
    let threads = baits
        .into_iter()
        .map(|bait| {
            let stop = stop.clone();
            let context = context.clone();
            thread::spawn(move || watch(bait, stop, context))
        })
        .collect();
    GuardHandle { stop, threads }
}

fn watch(bait: Bait, stop: Arc<AtomicBool>, context: Arc<Context>) {
    let self_pid = std::process::id();
    let mut complained = false;
    while !stop.load(Ordering::Relaxed) {
        let Some(armed) = arm(&bait.path) else {
            if !complained {
                complained = true;
                logging::log(format!(
                    "bait guard: could not arm {} (retrying)",
                    bait.path
                ));
                if let Ok(mut status) = context.status.write() {
                    status.guard_note =
                        format!("one bait is blocked and cannot be armed: {}", bait.path);
                }
            }
            thread::sleep(Duration::from_millis(1_000));
            continue;
        };
        complained = false;
        if let Ok(mut status) = context.status.write() {
            status.guard_note.clear();
        }
        let before = holders(armed.handle);
        let mut broken = false;
        while !stop.load(Ordering::Relaxed) {
            let wait = unsafe { WaitForSingleObject(armed.event, 500) };
            if wait == WAIT_OBJECT_0 {
                broken = true;
                break;
            }
        }
        if !broken {
            drop(armed);
            break;
        }

        let known = armed.output.flags & MODES_PROVIDED != 0;
        let access = armed.output.access_mode;
        let tick0 = tick_count();
        // The opener is paused inside the open right now. Who entered a kernel
        // wait at the break and is still there is the candidate set.
        let stuck = find_stuck(tick0, Duration::from_millis(60), self_pid);
        // A "ghost" open (FILE_COMPLETE_IF_OPLOCKED) never pauses; it holds a
        // handle instead, which is visible once the open has completed.
        let after_settle = holders(armed.handle);
        drop(armed);

        let woke = woke_after(&stuck, Duration::from_millis(3), self_pid);
        let fresh_holders: Vec<u32> = after_settle.difference(&before).copied().collect();
        let mut opener: Option<u32> = if woke.len() == 1 {
            Some(woke[0])
        } else if fresh_holders.len() == 1 {
            Some(fresh_holders[0])
        } else {
            None
        };
        if opener.is_none() && woke.is_empty() && fresh_holders.is_empty() {
            // The handle may have appeared just after release.
            thread::sleep(Duration::from_millis(2));
            let after = holders_path(&bait.path);
            let fresh: Vec<u32> = after.difference(&before).copied().collect();
            if fresh.len() == 1 {
                opener = Some(fresh[0]);
            }
        }

        match opener {
            Some(pid) => logging::log(format!(
                "bait guard: {} opened by pid {pid} (woke {woke:?})",
                bait.path
            )),
            None if woke.len() > 1 => {
                logging::log(format!(
                    "bait guard: {} opened by several candidates {woke:?}; left to the event log",
                    bait.path
                ));
                if let Ok(mut status) = context.status.write() {
                    status.guard_note = format!(
                        "ambiguous bait open on {} (several candidate processes)",
                        bait.path
                    );
                }
            }
            None => {
                logging::log(format!(
                    "bait guard: {} broke but the opener could not be identified (stuck {}, holders {:?})",
                    bait.path,
                    stuck.len(),
                    after_settle
                ));
                if let Ok(mut status) = context.status.write() {
                    status.guard_note = format!(
                        "bait open on {} but the opener could not be identified",
                        bait.path
                    );
                }
            }
        }
        if let Some(pid) = opener {
            process_hit(&bait, pid, access, known, &context);
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn process_hit(bait: &Bait, pid: u32, access: u32, known: bool, context: &Arc<Context>) {
    if pid <= 4 || pid == std::process::id() {
        return;
    }
    let config = context
        .config
        .read()
        .map(|config| config.clone())
        .unwrap_or_default();
    let image = actions::image_path(pid);
    let exited = image.is_empty();
    let name = if exited {
        format!("pid {pid}")
    } else {
        image
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&image)
            .to_string()
    };

    let (command_line, parent_name) = if exited {
        (String::new(), None)
    } else {
        let status = context
            .status
            .read()
            .map(|status| status.last_processes.clone())
            .unwrap_or_default();
        let process = status.iter().find(|process| process.pid == pid);
        let command_line = process
            .map(|process| process.command_line.clone())
            .unwrap_or_default();
        let parent = process.and_then(|process| {
            status
                .iter()
                .find(|candidate| candidate.pid == process.parent_pid)
                .map(|candidate| candidate.name.clone())
        });
        (command_line, parent)
    };

    let signature = if exited {
        signature::SignatureInfo::default()
    } else {
        signature::verify(&image)
    };
    let signed = if exited {
        None
    } else if signature.signed() {
        Some(true)
    } else if signature.unsigned() {
        Some(false)
    } else {
        None
    };

    let mut verdict = if exited {
        classify::Verdict {
            tier: classify::Tier::Warn,
            reasons: vec![
                "bait opened by a process that exited before it could be inspected".into(),
            ],
        }
    } else {
        classify::assess(&image, &name, &command_line, signed)
    };
    let sha256 = if exited {
        String::new()
    } else {
        hash::sha256_file(&image).unwrap_or_default()
    };

    if !exited && trusted(&config, &image, &sha256) {
        verdict = classify::Verdict {
            tier: classify::Tier::Info,
            reasons: vec!["trusted by the user".into()],
        };
    }

    if !exited && config.miner_detection {
        if let Some(reason) = miners::miner_command(&command_line) {
            verdict = classify::Verdict {
                tier: classify::Tier::Critical,
                reasons: vec![format!("crypto miner: {reason}")],
            };
        }
    }

    if verdict.tier < classify::Tier::Critical {
        if let Some(reason) = note_sweep(context, pid, &bait.kind) {
            verdict = classify::Verdict {
                tier: classify::Tier::Critical,
                reasons: vec![reason],
            };
        }
    }

    let detail = format!(
        "{} opened a {} bait ({})",
        name,
        crate::baits::kind_label(&bait.kind),
        verdict.reasons.join("; ")
    );
    let mut event =
        Event::new(EventKind::Bait, verdict.tier.severity(), &name, detail).with_cmd(&command_line);
    event.pid = Some(pid);
    event.path = image.clone();
    event.risk = verdict.tier.risk();
    event.extra = Some(serde_json::json!({
        "reason": "bait",
        "bait_id": bait.id,
        "bait_kind": bait.kind,
        "bait_path": bait.path,
        "tier": verdict.tier.label(),
        "reasons": verdict.reasons,
        "access": access,
        "access_known": known,
        "signature": signature.status,
        "signature_detail": signature.detail,
        "signature_publisher": signature.publisher,
        "sha256": sha256,
        "parent_name": parent_name,
        "guard": "oplock",
        "exited_before_inspection": exited,
    }));

    // Only respond once per process in a short window, so a sweep does not get
    // suspended/frozen repeatedly.
    let should_respond = {
        let mut responded = match context.responded.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        responded.retain(|_, at| at.elapsed() < Duration::from_secs(60));
        if responded.contains_key(&pid) {
            false
        } else {
            responded.insert(pid, Instant::now());
            true
        }
    };

    let response = if should_respond && !exited {
        response::apply(config.response_preset, verdict.tier, pid)
    } else if exited {
        response::ResponseResult {
            action: "none".into(),
            ok: true,
            detail: "process already exited".into(),
        }
    } else {
        response::ResponseResult {
            action: "none".into(),
            ok: true,
            detail: "already handled".into(),
        }
    };

    if let Some(object) = event.extra.as_mut().and_then(|extra| extra.as_object_mut()) {
        object.insert(
            "response".into(),
            serde_json::json!({
                "action": response.action,
                "ok": response.ok,
                "detail": response.detail,
            }),
        );
    }

    if let Ok(store) = context.store.lock() {
        let _ = store.insert_events(&[event.clone()]);
    }

    if response.action != "none" && response.action != "alert" {
        let mut response_event = Event::new(
            EventKind::Response,
            3,
            &name,
            format!("response {}: {}", response.action, response.detail),
        )
        .with_cmd(&command_line);
        response_event.pid = Some(pid);
        response_event.path = image.clone();
        response_event.risk = verdict.tier.risk();
        response_event.extra = Some(serde_json::json!({
            "reason": "response",
            "action": response.action,
            "ok": response.ok,
            "detail": response.detail,
            "bait_kind": bait.kind,
        }));
        if let Ok(store) = context.store.lock() {
            let _ = store.insert_events(&[response_event]);
        }
    }

    if let Ok(mut status) = context.status.write() {
        status.last_alert = format!("{name}: {}", verdict.reasons.join("; "));
        status.alerts = status.alerts.saturating_add(1);
        status.bait_hits = status.bait_hits.saturating_add(1);
        status.guard_note.clear();
        status.last_bait_hit = format!(
            "{} {} ({})",
            name,
            crate::baits::kind_label(&bait.kind),
            response.action
        );
    }
    logging::log(format!(
        "bait hit: pid {pid} {name} opened {} bait, tier {}, response {}",
        bait.kind,
        verdict.tier.label(),
        response.action
    ));
}

fn trusted(config: &Config, image: &str, sha256: &str) -> bool {
    let image = image.to_ascii_lowercase();
    if !sha256.is_empty()
        && config
            .trusted_hashes
            .iter()
            .any(|hash| hash.eq_ignore_ascii_case(sha256))
    {
        return true;
    }
    if let Ok(current) = std::env::current_exe() {
        if image == current.to_string_lossy().to_ascii_lowercase() {
            return true;
        }
    }
    config.trusted_paths.iter().any(|pattern| {
        let pattern = pattern.trim().to_ascii_lowercase();
        if pattern.is_empty() {
            return false;
        }
        if pattern.ends_with('*') {
            let prefix = pattern.trim_end_matches('*');
            image.starts_with(prefix)
        } else {
            image == pattern
                || image.starts_with(&format!("{pattern}\\"))
                || image.starts_with(&format!("{pattern}/"))
        }
    })
}

/// Record this bait kind for the process and describe a sweep when it crosses a
/// threshold. Both breadth (different kinds) and depth (many hits of one kind)
/// count; a fast burst is more interesting than a slow one.
fn note_sweep(context: &Arc<Context>, pid: u32, kind: &str) -> Option<String> {
    let mut sweep = context.sweep.lock().ok()?;
    let entries = sweep.entry(pid).or_default();
    entries.retain(|(at, _)| at.elapsed() < Duration::from_secs(120));
    entries.push((Instant::now(), kind.to_string()));
    let mut kinds: Vec<&str> = entries.iter().map(|(_, kind)| kind.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    let same_kind = entries.iter().filter(|(_, seen)| seen == kind).count();
    if kinds.len() >= 3 {
        Some(format!(
            "sweep: opened {} different kinds of bait within 2 minutes",
            kinds.len()
        ))
    } else if same_kind >= 3 {
        Some(format!(
            "sweep: opened {same_kind} {kind} baits within 2 minutes"
        ))
    } else {
        None
    }
}

/// Quick check used by the UI: is the guard likely to work here?
pub fn self_test() -> Result<String> {
    let probe = std::env::temp_dir().join(format!(
        "watchdog-oplock-{}.txt",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&probe, b"probe")?;
    let armed = arm(probe.to_string_lossy().as_ref());
    let available = armed.is_some();
    drop(armed); // release the oplock before deleting the probe
    let _ = std::fs::remove_file(&probe);
    if available {
        Ok("oplock available".into())
    } else {
        Err(anyhow::anyhow!("this file or volume refused an oplock"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oplock_can_be_armed() {
        let result = self_test();
        println!("guard self-test: {result:?}");
        assert!(result.is_ok(), "oplock unavailable: {result:?}");
    }
}
