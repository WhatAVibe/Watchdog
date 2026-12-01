use anyhow::Result;
use std::{
    ffi::OsStr,
    os::windows::{ffi::OsStrExt, process::CommandExt},
    process::Command,
};
use windows::{
    Win32::{
        System::Threading::CREATE_NO_WINDOW,
        UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_HIDE},
    },
    core::{PCWSTR, w},
};

const REG_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const REG_VALUE: &str = "IncludeCmdLineInProcessCreationEvents";
const DNS_CHANNEL: &str = "Microsoft-Windows-DNS-Client/Operational";

const ENABLE_COMMAND: &str = r#"$ErrorActionPreference='Continue'; auditpol /set /subcategory:'Process Creation' /success:enable; auditpol /set /subcategory:'Process Termination' /success:enable; New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name IncludeCmdLineInProcessCreationEvents -PropertyType DWord -Value 1 -Force | Out-Null; wevtutil sl 'Microsoft-Windows-DNS-Client/Operational' /e:true /ms:16777216; wevtutil sl 'Microsoft-Windows-TaskScheduler/Operational' /e:true /ms:16777216; wevtutil sl 'Microsoft-Windows-PowerShell/Operational' /e:true /ms:16777216; wevtutil sl 'Microsoft-Windows-Windows Defender/Operational' /e:true /ms:16777216; wevtutil sl 'Microsoft-Windows-Shell-Core/Operational' /e:true /ms:16777216"#;

const DISABLE_COMMAND: &str = r#"$ErrorActionPreference='Continue'; auditpol /set /subcategory:'Process Creation' /success:disable; auditpol /set /subcategory:'Process Termination' /success:disable; Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name IncludeCmdLineInProcessCreationEvents -ErrorAction SilentlyContinue"#;

pub fn is_enabled() -> bool {
    let cmdline = hidden_output("reg.exe", &["query", REG_KEY, "/v", REG_VALUE])
        .map(|text| text.to_ascii_lowercase().contains("0x1"))
        .unwrap_or(false);
    let dns = hidden_output("wevtutil", &["gl", DNS_CHANNEL])
        .map(|text| text.to_ascii_lowercase().contains("enabled: true"))
        .unwrap_or(false);
    cmdline && dns
}

pub fn apply(enable: bool) -> Result<()> {
    let command = if enable {
        ENABLE_COMMAND
    } else {
        DISABLE_COMMAND
    };
    let parameters =
        format!("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"{command}\"");
    let file = wide("powershell.exe");
    let params = wide(&parameters);
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR::from_raw(file.as_ptr()),
            PCWSTR::from_raw(params.as_ptr()),
            None,
            SW_HIDE,
        )
    };
    if result.0 as isize <= 32 {
        anyhow::bail!("elevation was cancelled or blocked");
    }
    Ok(())
}

fn hidden_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()
        .ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Some(text)
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
