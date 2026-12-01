//! Lightweight crypto-miner signals.
//!
//! ABA uses a full fake-pool trap with a DNS rule and a local listener. Watchdog
//! does not need to intercept traffic to be useful: a miner has to name a pool,
//! and a hidden miner usually carries a stratum URL or a known miner binary name
//! in its command line. Both are cheap to spot from events Watchdog already
//! records, with no extra process, driver or listener.

/// Well-known public mining pools. Kept short on purpose: a long embedded list
/// is exactly what makes antivirus engines call a program a miner.
const POOLS: &[&str] = &[
    "hashvault.pro",
    "supportxmr.com",
    "moneroocean.stream",
    "nanopool.org",
    "c3pool.com",
    "2miners.com",
    "herominers.com",
    "unmineable.com",
    "minexmr.com",
    "nicehash.com",
    "minergate.com",
    "xmrpool.eu",
    "monerohash.com",
    "woolypooly.com",
    "kryptex.com",
    "ravenminer.com",
];

const MINER_BINARIES: &[&str] = &[
    "xmrig",
    "xmrig-notls",
    "ethminer",
    "nbminer",
    "lolminer",
    "trex",
    "phoenixminer",
    "teamredminer",
    "gminer",
    "srbminer",
    "cpuminer",
    "minerd",
    "kawpowminer",
];

const CMDLINE_HINTS: &[&str] = &[
    "stratum+tcp://",
    "stratum+ssl://",
    "stratum+tcps://",
    "--donate-level",
    "cryptonight",
    "randomx",
    "minergate",
    "nicehash",
    "ethminer",
    "nbminer",
    "--algo=",
    "--coin=",
];

/// True when a DNS query name points at a known pool.
pub fn is_pool(name: &str) -> Option<&'static str> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    POOLS
        .iter()
        .copied()
        .find(|pool| name == *pool || name.ends_with(&format!(".{pool}")))
}

/// A command line that is unmistakably a miner. `None` for ordinary programs.
pub fn miner_command(cmdline: &str) -> Option<&'static str> {
    let lower = cmdline.to_ascii_lowercase();
    let first = lower
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .trim_end_matches(".exe");
    if MINER_BINARIES.iter().any(|name| first == *name) {
        return Some("known miner binary");
    }
    CMDLINE_HINTS
        .iter()
        .copied()
        .find(|hint| lower.contains(hint))
}

/// A command line that names a pool by hostname, even without a stratum URL.
pub fn miner_pool_in_command(cmdline: &str) -> Option<&'static str> {
    let lower = cmdline.to_ascii_lowercase();
    POOLS.iter().copied().find(|pool| lower.contains(pool))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spots_pool_dns() {
        assert_eq!(is_pool("pool.supportxmr.com"), Some("supportxmr.com"));
        assert_eq!(is_pool("supportxmr.com."), Some("supportxmr.com"));
        assert_eq!(is_pool("example.com"), None);
    }

    #[test]
    fn spots_xmrig_command() {
        assert!(miner_command("xmrig.exe -o stratum+tcp://pool:3333 -u wallet").is_some());
        assert!(miner_command("C:\\Users\\bob\\xmrig.exe").is_some());
        assert!(miner_command("notepad.exe C:\\notes.txt").is_none());
    }

    #[test]
    fn spots_pool_in_command() {
        assert!(miner_pool_in_command("miner --url moneroocean.stream:443").is_some());
    }
}
