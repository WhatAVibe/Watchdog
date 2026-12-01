use anyhow::Result;
use std::{
    ffi::OsStr,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicIsize, Ordering},
        mpsc::Sender,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use windows::Win32::{
    Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
            NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW, ShellExecuteW,
        },
        WindowsAndMessaging::{
            AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
            DispatchMessageW, GWLP_USERDATA, GetCursorPos, GetWindowLongPtrW, IDI_APPLICATION,
            LoadIconW, MF_STRING, PM_REMOVE, PeekMessageW, RegisterClassW, SW_SHOWNORMAL,
            SetForegroundWindow, SetWindowLongPtrW, TPM_LEFTALIGN, TPM_RIGHTBUTTON,
            TrackPopupMenuEx, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_COMMAND,
            WM_QUIT, WNDCLASSW,
        },
    },
};
use windows::core::PCWSTR;

#[derive(Clone, Copy, Debug)]
pub enum TrayAction {
    Open,
    OpenLogs,
    Hide,
    TogglePause,
    Exit,
}

static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);

/// Show a Windows notification balloon from the tray icon. This is the
/// dependency-free equivalent of a toast and works even when the window is
/// hidden.
pub fn notify(title: &str, text: &str, warning: bool) {
    let hwnd = TRAY_HWND.load(Ordering::Relaxed);
    if hwnd == 0 {
        return;
    }
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: HWND(hwnd as *mut core::ffi::c_void),
        uID: 1,
        uFlags: NIF_INFO,
        dwInfoFlags: if warning { NIIF_WARNING } else { NIIF_INFO },
        ..Default::default()
    };
    copy_wide(&mut data.szInfo, text);
    copy_wide(&mut data.szInfoTitle, title);
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

fn copy_wide(dst: &mut [u16], text: &str) {
    let source = wide(text);
    let len = source.len().min(dst.len());
    if len == 0 {
        return;
    }
    dst[..len].copy_from_slice(&source[..len]);
    if len == dst.len() {
        if let Some(last) = dst.last_mut() {
            *last = 0;
        }
    }
}

pub fn spawn(tx: Sender<TrayAction>, shutdown: Arc<AtomicBool>) -> Result<JoinHandle<()>> {
    Ok(thread::spawn(move || {
        if let Err(err) = run(tx, shutdown) {
            crate::logging::log(format!("tray error: {err}"));
            let path = crate::config::paths()
                .map(|p| p.logs.join("tray-error.txt"))
                .unwrap_or_default();
            let _ = std::fs::write(path, err.to_string());
        }
    }))
}

fn run(tx: Sender<TrayAction>, shutdown: Arc<AtomicBool>) -> Result<()> {
    unsafe {
        let module = GetModuleHandleW(None)?;
        let instance = HINSTANCE(module.0);
        let class_name = wide("WatchdogTrayWindow");
        let window_name = wide("Watchdog tray");
        let window_class = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: instance,
            lpszClassName: PCWSTR::from_raw(class_name.as_ptr()),
            ..Default::default()
        };
        let atom = RegisterClassW(&window_class);
        if atom == 0 {
            anyhow::bail!("could not register tray window class");
        }
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            PCWSTR::from_raw(class_name.as_ptr()),
            PCWSTR::from_raw(window_name.as_ptr()),
            WINDOW_STYLE::default(),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )?;
        TRAY_HWND.store(hwnd.0 as isize, Ordering::Relaxed);

        let icon = LoadIconW(Some(instance), PCWSTR::from_raw(1usize as *const u16))
            .or_else(|_| LoadIconW(None, IDI_APPLICATION))?;
        let tip = wide("Watchdog - system monitor");
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
            uCallbackMessage: WM_APP + 1,
            hIcon: icon,
            ..Default::default()
        };
        for (slot, unit) in data.szTip.iter_mut().zip(tip.iter()) {
            *slot = *unit;
        }
        let _ = Shell_NotifyIconW(NIM_ADD, &data);

        let tx_ptr = Box::into_raw(Box::new(tx));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, tx_ptr as isize);

        let mut msg = std::mem::zeroed();
        while !shutdown.load(Ordering::Relaxed) {
            if PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            } else {
                thread::sleep(Duration::from_millis(120));
            }
        }

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        TRAY_HWND.store(0, Ordering::Relaxed);
        drop(Box::from_raw(tx_ptr));
        let _ = Shell_NotifyIconW(NIM_DELETE, &data);
    }
    Ok(())
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        if message == WM_APP + 1 {
            let event = (lparam.0 as usize & 0xffff) as u32;
            if event == 514 || event == 517 {
                show_menu(hwnd);
            }
            return LRESULT(0);
        }
        if message == WM_COMMAND {
            let command = (wparam.0 & 0xffff) as usize;
            let sender = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Sender<TrayAction>;
            if !sender.is_null() {
                let action = match command {
                    1 => Some(TrayAction::Open),
                    2 => Some(TrayAction::OpenLogs),
                    3 => Some(TrayAction::Hide),
                    4 => Some(TrayAction::TogglePause),
                    5 => Some(TrayAction::Exit),
                    _ => None,
                };
                if let Some(action) = action {
                    let _ = (*sender).send(action);
                }
            }
            return LRESULT(0);
        }
        DefWindowProcW(hwnd, message, wparam, lparam)
    }
}

unsafe fn show_menu(hwnd: HWND) {
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };
        let _ = AppendMenuW(menu, MF_STRING, 1, windows::core::w!("Open Watchdog"));
        let _ = AppendMenuW(menu, MF_STRING, 2, windows::core::w!("Open logs folder"));
        let _ = AppendMenuW(menu, MF_STRING, 3, windows::core::w!("Hide window"));
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            4,
            windows::core::w!("Pause / resume capture"),
        );
        let _ = AppendMenuW(menu, MF_STRING, 5, windows::core::w!("Exit Watchdog"));
        let _ = SetForegroundWindow(hwnd);
        let mut point = POINT::default();
        let _ = GetCursorPos(&mut point);
        let _ = TrackPopupMenuEx(
            menu,
            (TPM_LEFTALIGN | TPM_RIGHTBUTTON).0,
            point.x,
            point.y,
            hwnd,
            None,
        );
        let _ = DestroyMenu(menu);
    }
}

pub fn open_path(path: &Path) {
    let text = wide(&path.to_string_lossy());
    unsafe {
        ShellExecuteW(
            None,
            windows::core::w!("open"),
            PCWSTR::from_raw(text.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        );
    }
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
