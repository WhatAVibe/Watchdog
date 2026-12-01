//! Explicit, user-initiated process actions with a protect-list guard.
//!
//! These are only called when the user clicks a button; nothing in the collector uses
//! them automatically. Critical system processes are refused by name and pid, and
//! Watchdog will not end itself.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use anyhow::{Result, bail};
use windows::Win32::{
    Foundation::{CloseHandle, HANDLE, HWND, LPARAM},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Threading::{
            OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, QueryFullProcessImageNameW,
            TerminateProcess,
        },
    },
    UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible, SW_HIDE, ShowWindow,
    },
};
use windows::core::{PCSTR, PWSTR, w};

const PROTECTED: &[&str] = &[
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "smss.exe",
    "system",
    "registry",
    "memory compression",
];

pub fn is_protected(pid: u32) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    PROTECTED.contains(&image_name(pid).to_ascii_lowercase().as_str())
}

pub fn image_path(pid: u32) -> String {
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR::from_raw(buffer.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        if result.is_err() {
            return String::new();
        }
        String::from_utf16_lossy(&buffer[..size as usize])
    }
}

pub fn image_name(pid: u32) -> String {
    let path = image_path(pid);
    path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string()
}

pub fn kill(pid: u32) -> Result<()> {
    if is_protected(pid) {
        bail!("refusing to end a protected process ({pid})");
    }
    unsafe {
        let handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )?;
        if PROTECTED.contains(&image_name(pid).to_ascii_lowercase().as_str()) {
            let _ = CloseHandle(handle);
            bail!("refusing to end a protected process");
        }
        let result = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        result?;
    }
    Ok(())
}

type NtProcessFn = unsafe extern "system" fn(HANDLE) -> i32;

fn nt_function(name: &'static [u8]) -> Option<NtProcessFn> {
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let address = GetProcAddress(ntdll, PCSTR::from_raw(name.as_ptr()))?;
        Some(std::mem::transmute(address))
    }
}

fn nt_suspend() -> Option<NtProcessFn> {
    static FN: OnceLock<Option<NtProcessFn>> = OnceLock::new();
    *FN.get_or_init(|| nt_function(b"NtSuspendProcess\0"))
}

fn nt_resume() -> Option<NtProcessFn> {
    static FN: OnceLock<Option<NtProcessFn>> = OnceLock::new();
    *FN.get_or_init(|| nt_function(b"NtResumeProcess\0"))
}

/// Freeze a process (all its threads) without killing it. This is the preferred
/// "stop" for a suspected stealer: the evidence stays and the user can resume.
pub fn suspend(pid: u32) -> Result<()> {
    if is_protected(pid) {
        bail!("refusing to freeze a protected process ({pid})");
    }
    let Some(nt) = nt_suspend() else {
        bail!("NtSuspendProcess is unavailable");
    };
    unsafe {
        let handle = OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )?;
        let status = nt(handle);
        let _ = CloseHandle(handle);
        if status < 0 {
            bail!("NtSuspendProcess failed (0x{status:08X})");
        }
    }
    Ok(())
}

pub fn resume(pid: u32) -> Result<()> {
    let Some(nt) = nt_resume() else {
        bail!("NtResumeProcess is unavailable");
    };
    unsafe {
        let handle = OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )?;
        let status = nt(handle);
        let _ = CloseHandle(handle);
        if status < 0 {
            bail!("NtResumeProcess failed (0x{status:08X})");
        }
    }
    Ok(())
}

/// Freeze a process and everything it started, root first so it cannot spawn
/// replacements while the children are being frozen.
pub fn suspend_tree(root: u32) -> Result<usize> {
    if is_protected(root) {
        bail!("refusing to freeze a protected process ({root})");
    }
    let parents = snapshot();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, parent) in parents {
        children.entry(parent).or_default().push(pid);
    }
    let mut order = Vec::new();
    let mut visited = HashSet::new();
    collect_pre_order(root, &children, &mut visited, &mut order);

    let mut frozen = 0;
    for pid in order {
        if is_protected(pid) {
            continue;
        }
        if suspend(pid).is_ok() {
            frozen += 1;
        }
    }
    Ok(frozen)
}

pub fn resume_tree(root: u32) -> Result<usize> {
    let parents = snapshot();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, parent) in parents {
        children.entry(parent).or_default().push(pid);
    }
    let mut order = Vec::new();
    let mut visited = HashSet::new();
    collect_pre_order(root, &children, &mut visited, &mut order);

    let mut resumed = 0;
    for pid in order {
        if pid == std::process::id() {
            continue;
        }
        if resume(pid).is_ok() {
            resumed += 1;
        }
    }
    Ok(resumed)
}

fn collect_pre_order(
    pid: u32,
    children: &HashMap<u32, Vec<u32>>,
    visited: &mut HashSet<u32>,
    out: &mut Vec<u32>,
) {
    if !visited.insert(pid) {
        return;
    }
    out.push(pid);
    if let Some(list) = children.get(&pid) {
        for child in list {
            collect_pre_order(*child, children, visited, out);
        }
    }
}

/// End a process and its descendants, leaves first.
pub fn kill_tree(root: u32) -> Result<usize> {
    if is_protected(root) {
        bail!("refusing to end a protected process ({root})");
    }
    let parents = snapshot();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, parent) in parents {
        children.entry(parent).or_default().push(pid);
    }

    let mut order = Vec::new();
    let mut visited = HashSet::new();
    collect_post_order(root, &children, &mut visited, &mut order);

    let mut killed = 0;
    for pid in order {
        if is_protected(pid) {
            continue;
        }
        if kill(pid).is_ok() {
            killed += 1;
        }
    }
    Ok(killed)
}

fn collect_post_order(
    pid: u32,
    children: &HashMap<u32, Vec<u32>>,
    visited: &mut HashSet<u32>,
    out: &mut Vec<u32>,
) {
    if !visited.insert(pid) {
        return;
    }
    if let Some(list) = children.get(&pid) {
        for child in list {
            collect_post_order(*child, children, visited, out);
        }
    }
    out.push(pid);
}

fn snapshot() -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                out.push((entry.th32ProcessID, entry.th32ParentProcessID));
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    out
}

pub fn hide_window(pid: u32) -> Result<usize> {
    let mut windows: Vec<HWND> = Vec::new();
    unsafe {
        let _ = EnumWindows(
            Some(collect_window),
            LPARAM(&mut windows as *mut Vec<HWND> as isize),
        );
    }
    let mut hidden = 0;
    for hwnd in windows {
        let mut owner = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, Some(&mut owner)) };
        if owner == pid && unsafe { IsWindowVisible(hwnd).as_bool() } {
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            hidden += 1;
        }
    }
    if hidden == 0 {
        bail!("no visible window for pid {pid}");
    }
    Ok(hidden)
}

unsafe extern "system" fn collect_window(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
    unsafe {
        if IsWindowVisible(hwnd).as_bool() {
            let list = &mut *(lparam.0 as *mut Vec<HWND>);
            list.push(hwnd);
        }
        true.into()
    }
}

#[allow(dead_code)]
fn _handle_is_not_used(_: HANDLE) {}
