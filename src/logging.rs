use chrono::Local;
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::Duration,
};

static LOG_DIR: OnceLock<PathBuf> = OnceLock::new();
static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn init(dir: &Path) {
    let _ = LOG_DIR.set(dir.to_path_buf());
    log(format!("watchdog {} starting", env!("CARGO_PKG_VERSION")));
}

pub fn log(message: impl AsRef<str>) {
    let Some(dir) = LOG_DIR.get() else {
        return;
    };
    let Ok(_guard) = LOG_LOCK.lock() else {
        return;
    };
    let path = dir.join("watchdog.log");
    let rotate = std::fs::metadata(&path)
        .map(|meta| {
            meta.len() > 2_000_000
                || meta
                    .modified()
                    .ok()
                    .and_then(|time| time.elapsed().ok())
                    .is_some_and(|age| age >= Duration::from_secs(24 * 3600))
        })
        .unwrap_or(false);
    if rotate {
        let old = dir.join("watchdog.old.log");
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::rename(&path, &old);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let stamp = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let _ = writeln!(file, "{stamp} {}", message.as_ref());
    }
}
