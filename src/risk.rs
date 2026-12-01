//! A 0-100 launch risk score that always carries its reasons.
//!
//! Ported from wymcmd's `RiskScorer`: a score without an explanation is not useful,
//! so every point added has a key and a weight attached.

#[derive(Clone, Debug, Default)]
pub struct Risk {
    pub score: u8,
    pub factors: Vec<(String, u8)>,
}

#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub signed: Option<bool>,
    pub hidden: bool,
    pub elevated: bool,
    pub unusual_path: bool,
    pub in_temp: bool,
    pub has_parent: bool,
    pub download_cradle: bool,
    pub in_memory: bool,
    pub encoded: bool,
    pub lolbin: bool,
    pub policy_bypass: bool,
    pub hidden_interpreter: bool,
    pub recently_created: bool,
    pub short_lived_ms: Option<i64>,
}

impl Risk {
    fn add(&mut self, reason: &str, weight: u8) {
        if self.factors.iter().any(|(known, _)| known == reason) {
            return;
        }
        self.factors.push((reason.to_string(), weight));
        self.score = self.score.saturating_add(weight).min(100);
    }
}

/// Score a launch. The weights are deliberately readable rather than precise; the
/// point is that the user can see why an event sits where it does.
pub fn score(facts: &Facts) -> Risk {
    let mut risk = Risk::default();

    if facts.signed == Some(false) {
        risk.add("unsigned binary", 30);
    }
    if facts.hidden {
        risk.add("no visible window", 25);
    }
    if facts.in_temp {
        risk.add("runs from a temporary or user-writable path", 20);
    }
    if facts.download_cradle {
        risk.add("download cradle", 25);
    }
    if facts.in_memory {
        risk.add("in-memory execution", 20);
    }
    if facts.encoded {
        risk.add("encoded command", 15);
    }
    if facts.lolbin {
        risk.add("signed system binary used as a launcher (LOLBin)", 15);
    }
    if facts.policy_bypass {
        risk.add("execution policy bypass", 10);
    }
    if facts.hidden_interpreter {
        risk.add("interpreter asked to hide its window", 10);
    }
    if facts.unusual_path {
        risk.add("unusual executable path", 15);
    }
    if facts.elevated {
        risk.add("elevated process", 10);
    }
    if !facts.has_parent {
        risk.add("no parent process recorded", 10);
    }
    if facts.recently_created {
        risk.add("executable created recently", 10);
    }
    if facts.short_lived_ms.is_some_and(|ms| ms <= 1_500) {
        risk.add("short-lived console process", 5);
    }

    risk
}

/// Map the 0-100 score onto the existing four-level severity used by the UI.
pub fn severity_for(score: u8) -> u8 {
    match score {
        0..=14 => 0,
        15..=39 => 1,
        40..=69 => 2,
        _ => 3,
    }
}
