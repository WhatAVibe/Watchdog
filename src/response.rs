//! What to do about a bait hit, by preset.
//!
//! `AlertOnly` never touches anything. `Balanced` freezes a critical process
//! tree and leaves it for the user. `Strict` ends a critical tree and freezes a
//! warning. Freezing is always preferred over killing: the evidence stays and
//! the user can resume a false positive.

use crate::{actions, classify::Tier, models::ResponsePreset};

#[derive(Clone, Debug)]
pub struct ResponseResult {
    pub action: String,
    pub ok: bool,
    pub detail: String,
}

impl ResponseResult {
    fn none(action: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            ok: true,
            detail: detail.into(),
        }
    }

    fn done(action: impl Into<String>, count: usize) -> Self {
        Self {
            action: action.into(),
            ok: true,
            detail: format!("{count} process(es)"),
        }
    }

    fn failed(action: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            ok: false,
            detail: detail.into(),
        }
    }
}

pub fn apply(preset: ResponsePreset, tier: Tier, pid: u32) -> ResponseResult {
    if pid == 0 || pid <= 4 {
        return ResponseResult::none("none", "no actionable process");
    }
    if actions::is_protected(pid) {
        return ResponseResult::none("none", "protected Windows process");
    }

    match (preset, tier) {
        (ResponsePreset::AlertOnly, _) => {
            ResponseResult::none("alert", "alert only: process left alone")
        }
        (ResponsePreset::Balanced, Tier::Critical) => match actions::suspend_tree(pid) {
            Ok(count) => ResponseResult::done("suspend", count),
            Err(err) => ResponseResult::failed("suspend", err.to_string()),
        },
        (ResponsePreset::Balanced, _) => {
            ResponseResult::none("alert", "below the freeze threshold")
        }
        (ResponsePreset::Strict, Tier::Critical) => match actions::kill_tree(pid) {
            Ok(count) => ResponseResult::done("kill tree", count),
            Err(err) => ResponseResult::failed("kill tree", err.to_string()),
        },
        (ResponsePreset::Strict, Tier::Warn) => match actions::suspend_tree(pid) {
            Ok(count) => ResponseResult::done("suspend", count),
            Err(err) => ResponseResult::failed("suspend", err.to_string()),
        },
        (ResponsePreset::Strict, Tier::Info) => ResponseResult::none("alert", "information only"),
    }
}
