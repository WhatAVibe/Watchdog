//! Clipboard wallet-swap detection.
//!
//! Clippers replace a crypto address on the clipboard with the attacker's. ABA
//! plants an address of its own while the PC is idle; Watchdog takes the safer
//! route: it remembers the last address and reports when one address is replaced
//! by a different address of the same coin. No address is ever planted, so a
//! paste can never send funds to a burn address.

use windows::Win32::{
    System::DataExchange::GetClipboardOwner, UI::WindowsAndMessaging::GetWindowThreadProcessId,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coin {
    Bitcoin,
    Ethereum,
    Monero,
    Litecoin,
    Tron,
}

impl Coin {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bitcoin => "Bitcoin",
            Self::Ethereum => "Ethereum",
            Self::Monero => "Monero",
            Self::Litecoin => "Litecoin",
            Self::Tron => "Tron",
        }
    }
}

fn is_base58(text: &str) -> bool {
    const ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    !text.is_empty() && text.chars().all(|c| ALPHABET.contains(c))
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_hexdigit())
}

fn looks_like(token: &str) -> Option<Coin> {
    let len = token.len();
    if token.starts_with("0x") && len == 42 && is_hex(&token[2..]) {
        return Some(Coin::Ethereum);
    }
    if (token.starts_with("bc1") || token.starts_with("BC1"))
        && (42..=62).contains(&len)
        && token.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some(Coin::Bitcoin);
    }
    if (token.starts_with('1') || token.starts_with('3'))
        && (26..=35).contains(&len)
        && is_base58(token)
    {
        return Some(Coin::Bitcoin);
    }
    if (token.starts_with('L') || token.starts_with('M'))
        && (26..=34).contains(&len)
        && is_base58(token)
    {
        return Some(Coin::Litecoin);
    }
    if (token.starts_with('4') || token.starts_with('8')) && len == 95 && is_base58(token) {
        return Some(Coin::Monero);
    }
    if token.starts_with('T') && len == 34 && is_base58(token) {
        return Some(Coin::Tron);
    }
    None
}

/// First address-looking token in a clipboard value.
pub fn detect(text: &str) -> Option<(Coin, String)> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if let Some(coin) = looks_like(cleaned) {
            return Some((coin, cleaned.to_string()));
        }
    }
    None
}

/// A different address of the same coin replaced the previous one.
pub fn swap(previous: &str, current: &str) -> Option<(Coin, String, String)> {
    let (old_coin, old_address) = detect(previous)?;
    let (new_coin, new_address) = detect(current)?;
    if old_coin == Coin::Ethereum && new_coin == Coin::Ethereum {
        // Ethereum comparisons are case-insensitive.
        if old_address.eq_ignore_ascii_case(&new_address) {
            return None;
        }
    } else if old_coin != new_coin || old_address == new_address {
        return None;
    }
    Some((new_coin, old_address, new_address))
}

/// PID that owns the clipboard, or 0 when Windows will not say.
pub fn owner_pid() -> u32 {
    unsafe {
        let Ok(window) = GetClipboardOwner() else {
            return 0;
        };
        let mut pid = 0u32;
        GetWindowThreadProcessId(window, Some(&mut pid));
        pid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BTC1: &str = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
    const BTC2: &str = "1BitcoinEaterAddressDontSendf59kuE";
    const ETH: &str = "0x52908400098527886E0F7030069857D2E4169EE7";

    #[test]
    fn detects_addresses() {
        assert_eq!(detect(BTC1).map(|(coin, _)| coin), Some(Coin::Bitcoin));
        assert_eq!(detect(ETH).map(|(coin, _)| coin), Some(Coin::Ethereum));
        assert!(detect("no address here").is_none());
    }

    #[test]
    fn a_swap_is_two_different_addresses_of_the_same_coin() {
        assert!(swap(BTC1, BTC2).is_some());
        assert!(swap(BTC1, BTC1).is_none());
        assert!(swap(BTC1, ETH).is_none());
    }

    #[test]
    fn accepts_an_address_inside_a_sentence() {
        let text = format!("pay to {BTC2} thanks");
        assert!(detect(&text).is_some());
    }
}
