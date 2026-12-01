//! Deciding how bad a bait hit is.
//!
//! Ported from ABA's Windows rules: who the program is, where it lives, what it
//! was started as, and whether Windows signed it. Signed, installed software
//! reading a decoy is a note; an unsigned program in a user folder or a script
//! host is critical. The checks are deliberately conservative so a legitimate
//! program is not frozen.

use std::collections::HashSet;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Info,
    Warn,
    Critical,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Critical => "critical",
        }
    }

    pub fn severity(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warn => 2,
            Self::Critical => 3,
        }
    }

    pub fn risk(self) -> u8 {
        match self {
            Self::Info => 10,
            Self::Warn => 55,
            Self::Critical => 90,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub tier: Tier,
    pub reasons: Vec<String>,
}

impl Verdict {
    fn new(tier: Tier, reason: impl Into<String>) -> Self {
        Self {
            tier,
            reasons: vec![reason.into()],
        }
    }

    fn add(mut self, reason: impl Into<String>) -> Self {
        self.reasons.push(reason.into());
        self
    }
}

fn set(items: &[&'static str]) -> HashSet<&'static str> {
    items.iter().copied().collect()
}

fn system_critical() -> HashSet<&'static str> {
    set(&[
        "csrss.exe",
        "lsass.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "smss.exe",
        "svchost.exe",
        "explorer.exe",
        "dwm.exe",
        "msmpeng.exe",
        "fontdrvhost.exe",
        "lsaiso.exe",
        "sihost.exe",
        "ctfmon.exe",
        "audiodg.exe",
    ])
}

fn kernel_names() -> HashSet<&'static str> {
    set(&["system", "registry", "memory compression", "secure system"])
}

fn lolbins() -> HashSet<&'static str> {
    set(&[
        "powershell.exe",
        "powershell_ise.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msbuild.exe",
        "installutil.exe",
        "regasm.exe",
        "regsvcs.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "curl.exe",
        "tar.exe",
        "forfiles.exe",
        "cmstp.exe",
        "wmic.exe",
        "xcopy.exe",
        "robocopy.exe",
        "findstr.exe",
        "msxsl.exe",
        "hh.exe",
        "pcalua.exe",
        "scriptrunner.exe",
        "msdt.exe",
        "esentutl.exe",
        "expand.exe",
        "makecab.exe",
        "extrac32.exe",
        "replace.exe",
        "print.exe",
        "diantz.exe",
        "certreq.exe",
        "clip.exe",
        "sort.exe",
        "ftp.exe",
        "scp.exe",
        "sftp.exe",
        "ssh.exe",
        "wsl.exe",
        "bash.exe",
        "more.com",
        "choice.exe",
        "mavinject.exe",
        "applaunch.exe",
        "vbc.exe",
        "csc.exe",
        "jsc.exe",
        "aspnet_compiler.exe",
        "addinprocess.exe",
        "addinprocess32.exe",
        "addinutil.exe",
        "cvtres.exe",
        "caspol.exe",
        "ilasm.exe",
        "ieexec.exe",
    ])
}

fn runtimes() -> HashSet<&'static str> {
    set(&[
        "python.exe",
        "pythonw.exe",
        "py.exe",
        "pyw.exe",
        "node.exe",
        "java.exe",
        "javaw.exe",
        "ruby.exe",
        "rubyw.exe",
        "perl.exe",
        "php.exe",
        "bun.exe",
        "deno.exe",
        "autoit3.exe",
        "autohotkey.exe",
        "autohotkey64.exe",
        "autohotkeyu64.exe",
        "dotnet.exe",
        "lua.exe",
        "tclsh.exe",
        "wish.exe",
        "autoit3_x64.exe",
        "luajit.exe",
        "electron.exe",
        "nw.exe",
    ])
}

fn builtin_ignored(image: &str, name: &str) -> bool {
    let image = image.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    if image.contains("\\windows defender\\")
        || image.contains("\\microsoft\\windows defender\\")
        || image.contains("\\platform\\msmpeng.exe")
        || image.contains("\\platform\\mpdefendercore")
        || image.contains("\\platform\\nissrv")
    {
        return true;
    }
    matches!(
        name.as_str(),
        "searchprotocolhost.exe" | "searchindexer.exe" | "searchfilterhost.exe"
    ) || name == "watchdog.exe"
}

/// True when the real file (not just the name) is a Windows process ABA/Watchdog
/// must never freeze. A stealer naming itself svchost.exe in Temp is not one.
pub fn is_protected(image: &str, name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if kernel_names().contains(name.as_str()) {
        return true;
    }
    if !system_critical().contains(name.as_str()) {
        return false;
    }
    let image = image.to_ascii_lowercase();
    if image.is_empty() {
        return false;
    }
    let dir = Path::new(&image)
        .parent()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name == "explorer.exe" {
        return dir == "c:\\windows";
    }
    if name == "msmpeng.exe" {
        return image.contains("\\windows defender\\");
    }
    dir == "c:\\windows\\system32"
}

/// The folder a program landed in, matching ABA's `loc*` buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Windows,
    ProgramFiles,
    UserWritable,
    Kernel,
}

pub fn location(image: &str, pid: u32) -> Location {
    if pid == 4 || image.is_empty() || image.eq_ignore_ascii_case("System") {
        return Location::Kernel;
    }
    let lower = image.to_ascii_lowercase();
    if lower.starts_with("c:\\windows\\") {
        Location::Windows
    } else if lower.starts_with("c:\\program files\\")
        || lower.starts_with("c:\\program files (x86)\\")
    {
        Location::ProgramFiles
    } else {
        Location::UserWritable
    }
}

/// A runtime (`python.exe`, `java.exe`, ...) that was handed a script from a
/// drop zone: that is how a double-clicked "game" is run.
pub fn dropped_script(cmdline: &str) -> Option<(String, String)> {
    let args = crate::decode::split_args(cmdline);
    for arg in args.iter().skip(1) {
        if arg.len() < 3 {
            continue;
        }
        if !(arg.as_bytes()[1] == b':' && (arg.as_bytes()[2] == b'\\' || arg.as_bytes()[2] == b'/'))
            && !arg.starts_with("\\\\")
        {
            continue;
        }
        let normalized = arg.replace('/', "\\").to_ascii_lowercase() + "\\";
        for (segment, label) in [
            ("\\desktop\\", "Desktop"),
            ("\\downloads\\", "Downloads folder"),
            ("\\appdata\\local\\temp\\", "Temp folder"),
            ("\\windows\\temp\\", "Temp folder"),
        ] {
            if normalized.contains(segment) {
                return Some((arg.clone(), label.to_string()));
            }
        }
    }
    None
}

/// Judge a program that opened a bait.
pub fn assess(image: &str, name: &str, cmdline: &str, signed: Option<bool>) -> Verdict {
    let name_lower = name.to_ascii_lowercase();
    if builtin_ignored(image, name) {
        return Verdict::new(Tier::Info, "ignored: antivirus or search indexer");
    }
    if is_protected(image, name) {
        return Verdict::new(Tier::Info, "Windows component (protected)");
    }
    if name_lower.is_empty() {
        return Verdict::new(Tier::Warn, "unknown process");
    }

    let location = location(image, 0);
    let signed_now = signed.unwrap_or(false);
    let signature_note = match signed {
        Some(true) => "signed",
        Some(false) => "unsigned",
        None => "signature unknown",
    };

    if location == Location::Kernel {
        return Verdict::new(Tier::Info, "kernel or network-share process");
    }

    if lolbins().contains(name_lower.as_str()) {
        return Verdict::new(
            Tier::Critical,
            format!(
                "{name_lower} is a script host or living-off-the-land binary ({signature_note})"
            ),
        );
    }
    if runtimes().contains(name_lower.as_str()) {
        if let Some((path, zone)) = dropped_script(cmdline) {
            return Verdict::new(
                Tier::Critical,
                format!("runtime {name_lower} is running a script from {zone}: {path}"),
            );
        }
        return Verdict::new(
            Tier::Warn,
            format!("script runtime {name_lower} ({signature_note})"),
        );
    }

    match location {
        Location::Windows => {
            if signed_now {
                Verdict::new(
                    Tier::Warn,
                    format!("{name_lower} is part of Windows but has no reason to read app data ({signature_note})"),
                )
            } else {
                Verdict::new(
                    Tier::Critical,
                    format!("unsigned program inside the Windows folder ({signature_note})"),
                )
            }
        }
        Location::ProgramFiles => {
            if signed_now {
                Verdict::new(Tier::Info, format!("installed program in Program Files ({signature_note})"))
            } else {
                Verdict::new(Tier::Warn, format!("unsigned program in Program Files ({signature_note})"))
            }
        }
        Location::UserWritable => {
            if signed.now() {
                Verdict::new(
                    Tier::Warn,
                    format!("signed program running from a user-writable folder ({signature_note})"),
                )
            } else if signed == Some(false) {
                Verdict::new(
                    Tier::Critical,
                    format!("unsigned program running from a user-writable folder: typical of stealers ({signature_note})"),
                )
            } else {
                Verdict::new(
                    Tier::Warn,
                    format!("program from a user-writable folder with an unknown signature ({signature_note})"),
                )
            }
        }
        Location::Kernel => Verdict::new(Tier::Info, "kernel process"),
    }
    .add(format!("location: {location:?}"))
}

// Small helper so the `if signed.now()` branch reads naturally without
// shadowing the `signed` variable's meaning.
trait SignedExt {
    fn now(self) -> bool;
}
impl SignedExt for Option<bool> {
    fn now(self) -> bool {
        self == Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_user_folder_is_critical() {
        let verdict = assess(
            "C:\\Users\\bob\\AppData\\Local\\Temp\\steal.exe",
            "steal.exe",
            "steal.exe",
            Some(false),
        );
        assert_eq!(verdict.tier, Tier::Critical);
    }

    #[test]
    fn signed_installed_app_is_info() {
        let verdict = assess(
            "C:\\Program Files\\App\\app.exe",
            "app.exe",
            "app.exe",
            Some(true),
        );
        assert_eq!(verdict.tier, Tier::Info);
    }

    #[test]
    fn defender_is_ignored() {
        let verdict = assess(
            "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
            "MsMpEng.exe",
            "",
            Some(true),
        );
        assert_eq!(verdict.tier, Tier::Info);
        assert!(verdict.reasons[0].contains("ignored"));
    }

    #[test]
    fn powershell_is_critical_even_signed() {
        let verdict = assess(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe",
            "powershell.exe -EncodedCommand AAAA",
            Some(true),
        );
        assert_eq!(verdict.tier, Tier::Critical);
    }

    #[test]
    fn runtime_with_desktop_script_is_critical() {
        let verdict = assess(
            "C:\\Program Files\\Python\\python.exe",
            "python.exe",
            "python.exe C:\\Users\\bob\\Desktop\\game.py",
            Some(true),
        );
        assert_eq!(verdict.tier, Tier::Critical);
    }

    #[test]
    fn a_fake_system_name_in_temp_is_not_protected() {
        assert!(!is_protected(
            "C:\\Users\\bob\\Temp\\svchost.exe",
            "svchost.exe"
        ));
        assert!(is_protected(
            "C:\\Windows\\System32\\svchost.exe",
            "svchost.exe"
        ));
    }
}
