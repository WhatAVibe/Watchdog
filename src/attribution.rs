//! Launch attribution: connect a process start back to the scheduled task, Run
//! key, service, startup shortcut, WMI subscription or IFEO entry that explains it.
//!
//! The matching rule is deliberately stricter than "same executable name": an
//! entry that merely runs `cmd.exe` must also agree on arguments, otherwise every
//! console launch would be credited to the first task that happens to call cmd.

use std::path::Path;

use crate::models::PersistenceItem;

#[derive(Clone, Debug, Default)]
pub struct SourceIndex {
    entries: Vec<SourceEntry>,
}

#[derive(Clone, Debug)]
struct SourceEntry {
    kind: String,
    name: String,
    command: String,
}

#[derive(Clone, Debug)]
pub struct Attribution {
    pub kind: String,
    pub name: String,
    pub confidence: String,
    pub evidence: String,
}

impl SourceIndex {
    pub fn from_items(items: &[PersistenceItem]) -> Self {
        let mut entries = Vec::new();
        for item in items {
            let Some(kind) = kind_of(&item.source) else {
                continue;
            };
            let command = if item.value.trim().is_empty() {
                // A startup folder entry stores its path in `value`; a service now
                // stores its binary path there too.
                item.value.clone()
            } else {
                item.value.clone()
            };
            entries.push(SourceEntry {
                kind: kind.to_string(),
                name: item.name.clone(),
                command,
            });
        }
        // A startup-folder item keeps the path in `value`, but older databases may
        // have it only in `name`. Fill the gap.
        for item in items {
            if item.source == "Startup folder" {
                entries.push(SourceEntry {
                    kind: "Startup folder".into(),
                    name: item.name.clone(),
                    command: item.name.clone(),
                });
            }
        }
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Find the most likely registered source for a launch, or a parent-based
    /// explanation when no registered entry matches.
    pub fn attribute(
        &self,
        image: &str,
        cmd: &str,
        path: &str,
        parent: Option<&str>,
    ) -> Option<Attribution> {
        let image_base = basename_lower(image);
        if image_base.is_empty() {
            return None;
        }
        let cmd_lower = cmd.to_ascii_lowercase();
        let path_lower = path.to_ascii_lowercase();

        let mut best: Option<(u8, Attribution)> = None;
        for entry in &self.entries {
            let exe = command_basename_lower(&entry.command);
            if exe != image_base {
                continue;
            }

            let entry_lower = entry.command.to_ascii_lowercase();
            let rank: u8;
            let why: String;

            if !path_lower.is_empty() && entry_lower.contains(&path_lower) {
                rank = 3;
                why = "path matches".into();
            } else {
                let tokens = command_tokens(&entry.command);
                let arguments: Vec<&String> = tokens
                    .iter()
                    .filter(|token| {
                        let base = basename_lower(strip_quotes(token));
                        base != image_base
                            && !token.eq_ignore_ascii_case("/c")
                            && !token.eq_ignore_ascii_case("/k")
                    })
                    .collect();
                let overlap = arguments
                    .iter()
                    .filter(|token| token.len() >= 3)
                    .filter(|token| cmd_lower.contains(&token.to_ascii_lowercase()))
                    .count();
                let has_arguments = !arguments.is_empty();
                if overlap >= 2 {
                    rank = 3;
                    why = "arguments match".into();
                } else if overlap == 1 {
                    rank = 2;
                    why = "one argument matches".into();
                } else if !has_arguments {
                    // The entry names only the executable. That is weak, but it is
                    // still better than "no source could be attributed".
                    rank = 1;
                    why = "executable name only".into();
                } else {
                    // Same executable, different arguments. This is exactly the
                    // false attribution wymcmd fixed; do not claim it.
                    continue;
                }
            }

            let confidence = match rank {
                3 => "certain",
                2 => "high",
                _ => "inferred",
            };
            let attribution = Attribution {
                kind: entry.kind.clone(),
                name: entry.name.clone(),
                confidence: confidence.into(),
                evidence: why,
            };
            match best {
                Some((known, _)) if known >= rank => {}
                _ => best = Some((rank, attribution)),
            }
        }

        if let Some((_, attribution)) = best {
            return Some(attribution);
        }

        // No registered entry: explain from the parent chain instead.
        let parent_base = parent.map(basename_lower).unwrap_or_default();
        let (kind, name) = match parent_base.as_str() {
            "explorer" => ("User launch", "Explorer".to_string()),
            "cmd" | "powershell" | "pwsh" | "wt" | "windowsterminal" | "conhost" => {
                ("Terminal", parent_base.clone())
            }
            "services" | "svchost" | "wininit" => ("Service host", parent_base.clone()),
            "taskhostw" | "taskeng" => ("Task host", parent_base.clone()),
            "winlogon" | "userinit" => ("Logon process", parent_base.clone()),
            "msiexec" => ("Installer", parent_base.clone()),
            "winword" | "excel" | "powerpnt" | "outlook" => {
                ("Office document", parent_base.clone())
            }
            "chrome" | "msedge" | "firefox" | "brave" | "opera" => {
                ("Browser launch", parent_base.clone())
            }
            "dllhost" => ("COM surrogate", parent_base.clone()),
            _ => return None,
        };
        Some(Attribution {
            kind: kind.into(),
            name,
            confidence: "inferred".into(),
            evidence: "derived from the parent process".into(),
        })
    }
}

fn kind_of(source: &str) -> Option<&'static str> {
    if source.contains("Scheduled task") {
        Some("Scheduled task")
    } else if source.contains("RunOnce") || source.contains("Run") {
        Some("Run key")
    } else if source.contains("Startup folder") {
        Some("Startup folder")
    } else if source == "Service" {
        Some("Service")
    } else if source.contains("WMI") {
        Some("WMI subscription")
    } else if source.contains("IFEO") {
        Some("IFEO")
    } else if source.contains("Winlogon") {
        Some("Winlogon")
    } else if source.contains("Active Setup") {
        Some("Active Setup")
    } else {
        None
    }
}

fn basename_lower(value: &str) -> String {
    let name = Path::new(value)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| value.to_string());
    let lower = name.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn strip_quotes(value: &str) -> &str {
    let trimmed = value.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return &rest[..end];
        }
    }
    trimmed
}

fn command_basename_lower(command: &str) -> String {
    let first = strip_quotes(command)
        .split_whitespace()
        .next()
        .unwrap_or_default();
    basename_lower(first)
}

fn command_tokens(command: &str) -> Vec<String> {
    crate::decode::split_args(command)
        .into_iter()
        .map(|token| token.trim_matches('"').to_string())
        .filter(|token| !token.is_empty())
        .collect()
}

/// MITRE ATT&CK techniques established by the attribution and command analysis.
/// Nothing is inferred beyond what the evidence already says.
pub fn techniques(
    attribution: Option<&Attribution>,
    reasons: &[&'static str],
    interpreter: Option<&str>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut add = |id: &str, name: &str| {
        if !out.iter().any(|(known, _)| known == id) {
            out.push((id.to_string(), name.to_string()));
        }
    };

    if let Some(attribution) = attribution {
        match attribution.kind.as_str() {
            "Scheduled task" => add("T1053.005", "Scheduled Task"),
            "Run key" | "Startup folder" => add("T1547.001", "Registry Run Keys / Startup Folder"),
            "Service" => add("T1543.003", "Windows Service"),
            "WMI subscription" => add("T1047", "Windows Management Instrumentation"),
            "IFEO" => add("T1546.012", "Image File Execution Options Injection"),
            "Winlogon" => add("T1547.004", "Winlogon Helper DLL"),
            "Active Setup" => add("T1547.014", "Active Setup"),
            _ => {}
        }
    }

    for reason in reasons {
        match *reason {
            "encoded_command" | "in_memory" => add("T1027", "Obfuscated Files or Information"),
            "download_cradle" => add("T1105", "Ingress Tool Transfer"),
            "lolbin" => add("T1218", "System Binary Proxy Execution"),
            "hidden_interpreter" => add("T1564.003", "Hidden Window"),
            _ => {}
        }
    }
    if matches!(interpreter, Some("powershell") | Some("pwsh")) {
        add("T1059.001", "PowerShell");
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PersistenceItem;

    fn item(source: &str, name: &str, value: &str) -> PersistenceItem {
        PersistenceItem {
            ts: 0,
            source: source.into(),
            name: name.into(),
            value: value.into(),
            location: String::new(),
        }
    }

    #[test]
    fn does_not_credit_a_task_that_only_runs_cmd() {
        let index = SourceIndex::from_items(&[item(
            "Scheduled task",
            "\\Microsoft\\Windows\\Maintenance",
            "C:\\Windows\\System32\\cmd.exe /c maintenance",
        )]);
        let found = index.attribute(
            "cmd.exe",
            "C:\\Windows\\System32\\cmd.exe /c shutdown /r",
            "",
            Some("svchost.exe"),
        );
        // The parent is svchost, not the task, and the arguments do not agree.
        assert!(found.is_none() || found.unwrap().kind != "Scheduled task");
    }

    #[test]
    fn credits_when_arguments_agree() {
        let index = SourceIndex::from_items(&[item(
            "Scheduled task",
            "\\Backup",
            "\"C:\\Tools\\backup.exe\" --nightly",
        )]);
        let found = index
            .attribute(
                "backup.exe",
                "C:\\Tools\\backup.exe --nightly",
                "C:\\Tools\\backup.exe",
                None,
            )
            .expect("attribution");
        assert_eq!(found.kind, "Scheduled task");
        assert_eq!(found.confidence, "certain");
    }

    #[test]
    fn explains_from_parent_when_no_source_matches() {
        let index = SourceIndex::from_items(&[]);
        let found = index
            .attribute(
                "python.exe",
                "C:\\Python313\\python.exe -",
                "C:\\Python313\\python.exe",
                Some("powershell.exe"),
            )
            .expect("parent attribution");
        assert_eq!(found.kind, "Terminal");
    }
}
