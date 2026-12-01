//! Retroactive answers from what Windows already recorded.
//!
//! The live collector polls; this module reads the event logs after the fact, so a
//! launch that happened while Watchdog was not looking can still be explained:
//! Security 4688/4689 (needs process auditing), Sysmon event 1 (if installed), and
//! PowerShell script-block logging 4104.

use std::{ffi::OsStr, os::windows::ffi::OsStrExt, path::Path};

use chrono::DateTime;
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};
use windows::core::PCWSTR;

use crate::{
    attribution::{SourceIndex, techniques},
    decode,
    models::Event,
    models::EventKind,
    risk, signature,
};

const SECURITY: &str = "Security";
const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn format_time(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".into())
}

fn parse_time(value: &str) -> i64 {
    DateTime::parse_from_rfc3339(value)
        .map(|d| d.timestamp_millis())
        .unwrap_or_else(|_| crate::models::now_ms())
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

fn query(channel: &str, xpath: &str, max: usize) -> Vec<String> {
    let channel_w = wide(channel);
    let xpath_w = wide(xpath);
    let result = unsafe {
        EvtQuery(
            None,
            PCWSTR::from_raw(channel_w.as_ptr()),
            PCWSTR::from_raw(xpath_w.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    };
    let Ok(result) = result else {
        return Vec::new();
    };

    let mut out = Vec::new();
    loop {
        let mut handles = [0isize; 64];
        let mut returned = 0u32;
        let ok = unsafe { EvtNext(result, &mut handles, 1000, 0, &mut returned) }.is_ok();
        if !ok || returned == 0 {
            break;
        }
        for handle in &handles[..returned as usize] {
            if let Some(xml) = render_event(EVT_HANDLE(*handle)) {
                out.push(xml);
            }
            let _ = unsafe { EvtClose(EVT_HANDLE(*handle)) };
        }
        if out.len() >= max {
            break;
        }
    }
    let _ = unsafe { EvtClose(result) };
    out.truncate(max);
    out
}

fn xml_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let end_open = xml[start..].find('>')? + start + 1;
    let end = xml[end_open..].find(&format!("</{tag}>"))? + end_open;
    Some(xml[end_open..end].trim().to_string())
}

fn xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}"))?;
    let slice = &xml[start..];
    let end = slice.find('>')?;
    let element = &slice[..end];
    let needle = format!("{attr}=\"");
    let value_start = element.find(&needle)? + needle.len();
    let value_end = element[value_start..].find('"')? + value_start;
    Some(element[value_start..value_end].to_string())
}

fn xml_data(xml: &str, name: &str) -> Option<String> {
    let marker = format!("Name=\"{name}\">");
    let start = xml.find(&marker)? + marker.len();
    let end = xml[start..].find("</Data>")? + start;
    Some(xml[start..end].trim().to_string())
}

fn hex_to_u32(value: &str) -> Option<u32> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse().ok()
    }
}

fn basename(value: &str) -> String {
    Path::new(value)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| value.to_string())
}

fn record_id(xml: &str) -> String {
    xml_value(xml, "EventRecordID").unwrap_or_else(|| "0".into())
}

fn event_time(xml: &str) -> i64 {
    xml_attr(xml, "TimeCreated", "SystemTime")
        .map(|value| parse_time(&value))
        .unwrap_or_else(crate::models::now_ms)
}

/// Enrich a reconstructed event with the same analysis the live collector applies.
fn enrich(
    mut event: Event,
    image: &str,
    cmd: &str,
    parent_name: Option<&str>,
    index: &SourceIndex,
) -> Event {
    let analysis = decode::analyze(cmd);
    let sig = signature::verify(image);
    let signed = if sig.status == "signed" {
        Some(true)
    } else if sig.unsigned() {
        Some(false)
    } else {
        None
    };
    let attribution = index.attribute(&basename(image), cmd, image, parent_name);
    let in_temp = is_temp_path(image);
    let unusual = is_unusual_path(image);
    let facts = risk::Facts {
        signed,
        hidden: false,
        elevated: false,
        unusual_path: unusual,
        in_temp,
        has_parent: parent_name.is_some(),
        download_cradle: analysis.reasons.contains(&"download_cradle"),
        in_memory: analysis.reasons.contains(&"in_memory"),
        encoded: analysis.reasons.contains(&"encoded_command"),
        lolbin: analysis.reasons.contains(&"lolbin"),
        policy_bypass: analysis.reasons.contains(&"policy_bypass"),
        hidden_interpreter: analysis.reasons.contains(&"hidden_interpreter"),
        recently_created: false,
        short_lived_ms: None,
    };
    let risk = risk::score(&facts);
    event.risk = risk.score;
    event.severity = risk::severity_for(risk.score);

    let mut extra = event.extra.take().unwrap_or_else(|| serde_json::json!({}));
    if let Some(object) = extra.as_object_mut() {
        object.insert("risk".into(), serde_json::json!(risk.score));
        object.insert(
            "factors".into(),
            serde_json::json!(
                risk.factors
                    .iter()
                    .map(|(reason, weight)| serde_json::json!({"reason": reason, "weight": weight}))
                    .collect::<Vec<_>>()
            ),
        );
        object.insert(
            "attribution".into(),
            match &attribution {
                Some(a) => serde_json::json!({
                    "kind": a.kind,
                    "name": a.name,
                    "confidence": a.confidence,
                    "evidence": a.evidence,
                }),
                None => serde_json::Value::Null,
            },
        );
        if let Some(parent) = parent_name {
            object.insert("parent_name".into(), serde_json::json!(parent));
        }
        object.insert("hidden".into(), serde_json::json!(false));
        object.insert("elevated".into(), serde_json::json!(false));
        object.insert("in_temp".into(), serde_json::json!(in_temp));
        object.insert("signature".into(), serde_json::json!(sig.status));
        if let Some(decoded) = &analysis.decoded {
            object.insert("decoded".into(), serde_json::json!(decoded));
        }
        if let Some(interpreter) = &analysis.interpreter {
            object.insert("interpreter".into(), serde_json::json!(interpreter));
        }
        object.insert("flags".into(), serde_json::json!(analysis.flags));
        object.insert(
            "techniques".into(),
            serde_json::json!(
                techniques(
                    attribution.as_ref(),
                    &analysis.reasons,
                    analysis.interpreter.as_deref()
                )
                .into_iter()
                .map(|(id, name)| serde_json::json!({"id": id, "name": name}))
                .collect::<Vec<_>>()
            ),
        );
    }
    event.extra = Some(extra);
    event
}

fn parse_security(xml: &str, index: &SourceIndex) -> Option<Event> {
    let id = xml_value(xml, "EventID")?;
    let ts = event_time(xml);
    let record = record_id(xml);

    match id.trim() {
        "4688" => {
            let pid = hex_to_u32(&xml_data(xml, "NewProcessId")?)?;
            let parent = xml_data(xml, "CreatorProcessId").and_then(|v| hex_to_u32(&v));
            let image = xml_data(xml, "NewProcessName").unwrap_or_default();
            let parent_image = xml_data(xml, "CreatorProcessName").unwrap_or_default();
            let cmd = xml_data(xml, "CommandLine").unwrap_or_default();
            let user = xml_data(xml, "TargetUserName")
                .or_else(|| xml_data(xml, "SubjectUserName"))
                .unwrap_or_default();
            let name = basename(&image);
            let mut event = Event::new(
                EventKind::ProcessStart,
                1,
                if name.is_empty() { "process" } else { &name },
                format!(
                    "pid {} | parent {} | {}{}",
                    pid,
                    parent.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                    image,
                    if user.is_empty() {
                        String::new()
                    } else {
                        format!(" | {user}")
                    }
                ),
            )
            .with_cmd(&cmd);
            event.id = format!("forensic:security:{record}");
            event.ts = ts;
            event.pid = Some(pid);
            event.parent_pid = parent;
            event.path = image.clone();
            event.extra = Some(serde_json::json!({
                "forensic": true,
                "channel": SECURITY,
                "record": record,
                "reason": "forensic",
            }));
            Some(enrich(
                event,
                &image,
                &cmd,
                Some(basename(&parent_image).as_str()).filter(|s| !s.is_empty()),
                index,
            ))
        }
        "4689" => {
            let pid = xml_data(xml, "ProcessId").and_then(|v| hex_to_u32(&v))?;
            let image = xml_data(xml, "ProcessName").unwrap_or_default();
            let name = basename(&image);
            let mut event = Event::new(
                EventKind::ProcessExit,
                0,
                if name.is_empty() { "process" } else { &name },
                format!("pid {pid} exited | {image}"),
            );
            event.id = format!("forensic:security:{record}");
            event.ts = ts;
            event.pid = Some(pid);
            event.path = image;
            event.extra = Some(serde_json::json!({
                "forensic": true,
                "channel": SECURITY,
                "record": record,
                "reason": "forensic",
            }));
            Some(event)
        }
        _ => None,
    }
}

fn parse_sysmon(xml: &str, index: &SourceIndex) -> Option<Event> {
    let id = xml_value(xml, "EventID")?;
    if id.trim() != "1" {
        return None;
    }
    let pid = xml_data(xml, "ProcessId").and_then(|v| hex_to_u32(&v))?;
    let parent = xml_data(xml, "ParentProcessId").and_then(|v| hex_to_u32(&v));
    let image = xml_data(xml, "Image").unwrap_or_default();
    let parent_image = xml_data(xml, "ParentImage").unwrap_or_default();
    let cmd = xml_data(xml, "CommandLine").unwrap_or_default();
    let user = xml_data(xml, "User").unwrap_or_default();
    let hashes = xml_data(xml, "Hashes").unwrap_or_default();
    let integrity = xml_data(xml, "IntegrityLevel").unwrap_or_default();
    let name = basename(&image);
    let mut event = Event::new(
        EventKind::ProcessStart,
        1,
        if name.is_empty() { "process" } else { &name },
        format!(
            "pid {} | parent {} | {}{}{}",
            pid,
            parent.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
            image,
            if user.is_empty() {
                String::new()
            } else {
                format!(" | {user}")
            },
            if integrity.is_empty() {
                String::new()
            } else {
                format!(" | {integrity}")
            }
        ),
    )
    .with_cmd(&cmd);
    event.id = format!("forensic:sysmon:{}", record_id(xml));
    event.ts = event_time(xml);
    event.pid = Some(pid);
    event.parent_pid = parent;
    event.path = image.clone();
    event.extra = Some(serde_json::json!({
        "forensic": true,
        "channel": SYSMON,
        "record": record_id(xml),
        "reason": "forensic",
        "hashes": hashes,
    }));
    Some(enrich(
        event,
        &image,
        &cmd,
        Some(basename(&parent_image).as_str()).filter(|s| !s.is_empty()),
        index,
    ))
}

fn parse_powershell(xml: &str) -> Option<Event> {
    let id = xml_value(xml, "EventID")?;
    if id.trim() != "4104" {
        return None;
    }
    let script = xml_data(xml, "ScriptBlockText").unwrap_or_default();
    if script.trim().is_empty() {
        return None;
    }
    let path = xml_data(xml, "Path").unwrap_or_default();
    let analysis = decode::analyze(&script);
    let severity = if analysis.reasons.is_empty() { 1 } else { 2 };
    let summary: String = script
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(160)
        .collect();
    let mut event = Event::new(
        EventKind::System,
        severity,
        "powershell",
        format!(
            "script block recorded{}{} | {}",
            if path.is_empty() {
                String::new()
            } else {
                format!(" | {path}")
            },
            String::new(),
            summary
        ),
    )
    .with_cmd(&script);
    event.id = format!("forensic:powershell:{}", record_id(xml));
    event.ts = event_time(xml);
    event.risk = if analysis.reasons.is_empty() { 0 } else { 30 };
    event.extra = Some(serde_json::json!({
        "forensic": true,
        "channel": POWERSHELL,
        "record": record_id(xml),
        "reason": "forensic",
        "flags": analysis.flags,
        "techniques": analysis.techniques
            .iter()
            .map(|(id, name)| serde_json::json!({"id": id, "name": name}))
            .collect::<Vec<_>>(),
    }));
    Some(event)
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

/// Read the newest reconstructed events since `since_ms`, newest-last.
pub fn catch_up(since_ms: i64, max: usize, index: &SourceIndex) -> Vec<Event> {
    let since = format_time(since_ms);
    let mut out = Vec::new();

    let security = format!(
        "*[System[(EventID=4688 or EventID=4689) and TimeCreated[@SystemTime>='{since}']]]"
    );
    for xml in query(SECURITY, &security, max) {
        if let Some(event) = parse_security(&xml, index) {
            out.push(event);
        }
    }

    let sysmon = format!("*[System[(EventID=1) and TimeCreated[@SystemTime>='{since}']]]");
    for xml in query(SYSMON, &sysmon, max) {
        if let Some(event) = parse_sysmon(&xml, index) {
            out.push(event);
        }
    }

    let powershell = format!("*[System[(EventID=4104) and TimeCreated[@SystemTime>='{since}']]]");
    for xml in query(POWERSHELL, &powershell, max / 2) {
        if let Some(event) = parse_powershell(&xml) {
            out.push(event);
        }
    }

    out.sort_by_key(|event| event.ts);
    out
}
