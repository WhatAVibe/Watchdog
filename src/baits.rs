//! Decoy "bait" files.
//!
//! A stealer sweeps known places for passwords, wallets, tokens and cloud keys.
//! These files sit in those places, have names a grabber looks for, and contain
//! nothing real. Watchdog only ever creates a file when the path does not exist,
//! so a real file is never touched.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bait {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub created: i64,
    pub active: bool,
}

impl Bait {
    fn new(kind: &str, path: PathBuf) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            kind: kind.to_string(),
            path: path.to_string_lossy().into_owned(),
            created: chrono::Utc::now().timestamp_millis(),
            active: true,
        }
    }
}

fn suffix() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..6].to_string()
}

fn content_for(kind: &str) -> &'static str {
    match kind {
        "passwords" => {
            "Personal accounts (do not lose)\n\
             ----------------------------------------\n\
             mail      alice.hale@example.com     Summer2019!\n\
             bank      alice.hale                Mon3y-Tree#42\n\
             shop      ahale1987                 qwerty-1987\n\
             vpn       alice                     SpaceNeedle-77\n"
        }
        "wallet" => {
            "recovery phrase - keep offline\n\
             ----------------------------------------\n\
             harbor cotton needle silent orbit marble\n\
             gentle ladder window pigeon velvet anchor\n"
        }
        "twofactor" => {
            "2FA backup codes\n\
             ----------------------------------------\n\
             JBSW Y3DP EHPK 3PXP\n\
             KRSX G5CT MFRG GY3L\n\
             MZXW 6ZDF ONQK 5DBA\n\
             ONSW G3DF OJUX I4TF\n"
        }
        "keepass" => "SQLite format 3\0kdbx decoy - nothing here opens\n",
        "aws" => {
            "[default]\n\
             aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n\
             aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n\
             region = us-east-1\n"
        }
        "discord" => {
            "{\"token\":\"mfa.abcdefghijklmnopqrstuvwxyz0123456789.ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\",\
             \"user\":\"decoy#0000\"}\n"
        }
        "exodus" => "\\x00decoy wallet seed\\n\\x00",
        "browser" => "SQLite format 3\0decoy Chrome Login Data - no real credentials\n",
        "ssh" => {
            "-----BEGIN OPENSSH PRIVATE KEY-----\n\
             b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n\
             NhAAAAAwEAAQAAAYEA0decoy0watchdog0not0a0real0key000000000000000000000\n\
             -----END OPENSSH PRIVATE KEY-----\n"
        }
        "env" => {
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n\
             AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n\
             GITHUB_TOKEN=ghp_decoywatchdog0000000000000000000000\n\
             DISCORD_TOKEN=decoy.token.value\n"
        }
        _ => "decoy\n",
    }
}

fn write_new(path: &Path, kind: &str) -> bool {
    if path.exists() {
        return false;
    }
    if let Some(parent) = path.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    std::fs::write(path, content_for(kind)).is_ok()
}

fn unique_path(dir: &Path, stem: &str, extension: &str) -> Option<PathBuf> {
    for _ in 0..6 {
        let path = dir.join(format!("{stem}-{}.{extension}", suffix()));
        if !path.exists() {
            return Some(path);
        }
    }
    None
}

/// Plant the recommended set. Only paths that do not already exist are used;
/// a real `.aws` or `discord` folder is never touched.
pub fn plant_recommended() -> Result<Vec<Bait>> {
    let mut baits = Vec::new();

    let desktop = dirs::desktop_dir();
    let documents = dirs::document_dir();
    let downloads = dirs::download_dir();
    let home = dirs::home_dir();
    let appdata = dirs::data_dir();

    if let Some(dir) = &desktop {
        if let Some(path) = unique_path(dir, "passwords", "txt") {
            if write_new(&path, "passwords") {
                baits.push(Bait::new("passwords", path));
            }
        }
    }
    if let Some(dir) = &documents {
        if let Some(path) = unique_path(dir, "wallet-recovery", "txt") {
            if write_new(&path, "wallet") {
                baits.push(Bait::new("wallet", path));
            }
        }
        if let Some(path) = unique_path(dir, "Passwords", "kdbx") {
            if write_new(&path, "keepass") {
                baits.push(Bait::new("keepass", path));
            }
        }
    }
    if let Some(dir) = &downloads {
        if let Some(path) = unique_path(dir, "2fa-backup-codes", "txt") {
            if write_new(&path, "twofactor") {
                baits.push(Bait::new("twofactor", path));
            }
        }
    }

    if let Some(home) = &home {
        let aws_dir = home.join(".aws");
        if !aws_dir.exists() {
            let path = aws_dir.join("credentials");
            if write_new(&path, "aws") {
                baits.push(Bait::new("aws", path));
            }
        }
        let ssh_dir = home.join(".ssh");
        if !ssh_dir.exists() {
            let path = ssh_dir.join("id_rsa");
            if write_new(&path, "ssh") {
                baits.push(Bait::new("ssh", path));
            }
        }
        let env_file = home.join(".env");
        if !env_file.exists() && write_new(&env_file, "env") {
            baits.push(Bait::new("env", env_file));
        }
    }

    if let Some(appdata) = &appdata {
        let discord = appdata.join("discord");
        if !discord.exists() {
            let path = discord
                .join("Local Storage")
                .join("leveldb")
                .join("000003.log");
            if write_new(&path, "discord") {
                baits.push(Bait::new("discord", path));
            }
        }
        let exodus = appdata.join("Exodus");
        if !exodus.exists() {
            let path = exodus.join("exodus.wallet").join("seed.seco");
            if write_new(&path, "exodus") {
                baits.push(Bait::new("exodus", path));
            }
        }
        let chrome = appdata
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Default")
            .join("Login Data");
        if !chrome.exists() && write_new(&chrome, "browser") {
            baits.push(Bait::new("browser", chrome));
        }
    }

    Ok(baits)
}

/// Put a bait file back if it was deleted or emptied.
pub fn repair(baits: &[Bait]) -> Vec<String> {
    let mut repaired = Vec::new();
    for bait in baits.iter().filter(|bait| bait.active) {
        let path = Path::new(&bait.path);
        let missing = match std::fs::metadata(path) {
            Ok(meta) => meta.len() == 0,
            Err(_) => true,
        };
        if !missing {
            continue;
        }
        let fixed = if path.exists() {
            // An emptied bait still exists. write_new refuses to overwrite it,
            // so restore the known decoy content directly.
            std::fs::write(path, content_for(&bait.kind)).is_ok()
        } else {
            write_new(path, &bait.kind)
        };
        if fixed {
            repaired.push(bait.path.clone());
        }
    }
    repaired
}

/// Delete only the files Watchdog planted and that still contain the decoy
/// content. A user-created file at the same path is left alone.
pub fn remove_all(baits: &[Bait]) -> Vec<String> {
    let mut removed = Vec::new();
    for bait in baits {
        let path = Path::new(&bait.path);
        let expected = content_for(&bait.kind).as_bytes();
        let ours = std::fs::read(path)
            .map(|data| data == expected)
            .unwrap_or(false);
        if ours && std::fs::remove_file(path).is_ok() {
            removed.push(bait.path.clone());
        }
    }
    removed
}

pub fn fingerprint(baits: &[Bait]) -> String {
    let mut paths: Vec<&str> = baits
        .iter()
        .filter(|bait| bait.active)
        .map(|bait| bait.path.as_str())
        .collect();
    paths.sort_unstable();
    paths.join("|")
}

/// The guard cares about files that still exist.
pub fn present(baits: &[Bait]) -> Vec<Bait> {
    baits
        .iter()
        .filter(|bait| bait.active && Path::new(&bait.path).is_file())
        .cloned()
        .collect()
}

pub fn exists(path: &str) -> bool {
    Path::new(path).is_file()
}

pub fn kind_label(kind: &str) -> &'static str {
    match kind {
        "passwords" => "passwords",
        "wallet" => "wallet recovery",
        "twofactor" => "2FA backup",
        "keepass" => "KeePass database",
        "aws" => "AWS credentials",
        "discord" => "Discord token",
        "exodus" => "wallet seed",
        "browser" => "browser passwords",
        "ssh" => "SSH private key",
        "env" => "API keys (.env)",
        _ => "decoy",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_order_independent() {
        let a = Bait::new("wallet", PathBuf::from("C:\\a"));
        let b = Bait::new("passwords", PathBuf::from("C:\\b"));
        let f1 = fingerprint(&[a.clone(), b.clone()]);
        let f2 = fingerprint(&[b, a]);
        assert_eq!(f1, f2);
    }

    #[test]
    fn never_overwrites_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("watchdog-bait-test-{}", suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("passwords.txt");
        std::fs::write(&path, "real file").unwrap();
        assert!(!write_new(&path, "passwords"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "real file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_all_leaves_a_user_file_alone() {
        let dir = std::env::temp_dir().join(format!("watchdog-bait-test-{}", suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let bait = Bait::new("passwords", dir.join("passwords.txt"));
        std::fs::write(&bait.path, content_for("passwords")).unwrap();
        let removed = remove_all(&[bait.clone()]);
        assert_eq!(removed, vec![bait.path.clone()]);
        assert!(!Path::new(&bait.path).exists());

        let user = Bait::new("passwords", dir.join("user.txt"));
        std::fs::write(&user.path, "my real notes").unwrap();
        let removed = remove_all(&[user.clone()]);
        assert!(removed.is_empty());
        assert!(Path::new(&user.path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repair_restores_an_emptied_bait() {
        let dir = std::env::temp_dir().join(format!("watchdog-bait-test-{}", suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let bait = Bait::new("twofactor", dir.join("codes.txt"));
        std::fs::write(&bait.path, "").unwrap();
        let repaired = repair(&[bait.clone()]);
        assert_eq!(repaired, vec![bait.path.clone()]);
        assert_eq!(
            std::fs::read_to_string(&bait.path).unwrap(),
            content_for("twofactor")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
