#![windows_subsystem = "windows"]

mod actions;
mod app;
mod attribution;
mod auditing;
mod baits;
mod classify;
mod clipbait;
mod collector;
mod config;
mod decode;
mod forensic;
mod guard;
mod hash;
mod logging;
mod miners;
mod models;
mod response;
mod risk;
mod signature;
mod store;
mod tray;

use app::WatchdogApp;
use collector::{Collector, CollectorStatus};
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::Duration;
use store::Store;

fn main() {
    if let Err(err) = run() {
        logging::log(format!("startup error: {err:?}"));
        let path = config::paths()
            .map(|p| p.logs.join("startup-error.txt"))
            .unwrap_or_default();
        let _ = std::fs::write(path, format!("{err:?}"));
    }
}

fn run() -> anyhow::Result<()> {
    let paths = config::paths()?;
    logging::init(&paths.logs);
    logging::log(format!("data root: {}", paths.root.display()));
    let cfg = config::load()?;
    logging::log(format!(
        "config loaded: autostart={} show_window_on_start={} sample_interval_ms={}",
        cfg.autostart, cfg.show_window_on_start, cfg.sample_interval_ms
    ));
    match config::set_autostart(cfg.autostart) {
        Ok(()) => logging::log(format!("autostart={}", cfg.autostart)),
        Err(err) => {
            logging::log(format!("autostart error: {err}"));
            let _ = std::fs::write(paths.logs.join("autostart-error.txt"), err.to_string());
        }
    }
    let store = Arc::new(Mutex::new(Store::open(&paths.db)?));
    let config = Arc::new(RwLock::new(cfg.clone()));
    let status = Arc::new(RwLock::new(CollectorStatus::default()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(AtomicBool::new(false));
    let tray_shutdown = Arc::new(AtomicBool::new(false));
    let (tray_tx, tray_rx) = mpsc::channel();

    let _collector = Collector::spawn(
        store.clone(),
        config.clone(),
        paths.clone(),
        shutdown.clone(),
        paused.clone(),
        status.clone(),
    );
    logging::log("collector thread started");
    let _tray = tray::spawn(tray_tx, tray_shutdown.clone())?;
    logging::log("tray thread started");
    let _notifier = spawn_notifier(status.clone(), config.clone(), shutdown.clone());
    logging::log("notification thread started");

    let viewport = egui::ViewportBuilder::default()
        .with_title("Watchdog")
        .with_app_id("watchdog")
        .with_inner_size((1320.0, 820.0))
        .with_visible(cfg.show_window_on_start)
        .with_icon(app_icon().unwrap_or_default());
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    let app_store = store.clone();
    let app_config = config.clone();
    let app_status = status.clone();
    let app_paths = paths.clone();
    let app_shutdown = shutdown.clone();
    let app_tray_shutdown = tray_shutdown.clone();
    let app_paused = paused.clone();

    logging::log("starting gui");
    eframe::run_native(
        "Watchdog",
        options,
        Box::new(move |cc| {
            egui_extras::install_image_loaders(&cc.egui_ctx);
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok::<Box<dyn eframe::App>, Box<dyn std::error::Error + Send + Sync>>(Box::new(
                WatchdogApp::new(
                    app_store,
                    app_config,
                    app_status,
                    app_paused,
                    app_shutdown,
                    app_tray_shutdown,
                    app_paths,
                    tray_rx,
                ),
            ))
        }),
    )
    .map_err(|err| anyhow::anyhow!("{err}"))?;

    shutdown.store(true, Ordering::Relaxed);
    tray_shutdown.store(true, Ordering::Relaxed);
    logging::log("gui exited");
    Ok(())
}

fn spawn_notifier(
    status: Arc<RwLock<CollectorStatus>>,
    config: Arc<RwLock<config::Config>>,
    shutdown: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut last_alert = String::new();
        let mut last_bait_hits = status.read().map(|s| s.bait_hits).unwrap_or(0);
        while !shutdown.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(2));
            let snapshot = status.read().map(|s| s.clone()).unwrap_or_default();
            let should_notify = config
                .read()
                .map(|c| c.notifications && !c.alerts_muted)
                .unwrap_or(true);
            if !should_notify {
                last_alert = snapshot.last_alert.clone();
                last_bait_hits = snapshot.bait_hits;
                continue;
            }
            if snapshot.bait_hits > last_bait_hits && !snapshot.last_bait_hit.is_empty() {
                last_bait_hits = snapshot.bait_hits;
                last_alert = snapshot.last_alert.clone();
                tray::notify(
                    "Watchdog bait hit",
                    &snapshot.last_bait_hit,
                    true,
                    tray::NotificationTarget::Baits,
                );
            } else if !snapshot.last_alert.is_empty() && snapshot.last_alert != last_alert {
                last_alert = snapshot.last_alert.clone();
                tray::notify(
                    "Watchdog alert",
                    &snapshot.last_alert,
                    false,
                    tray::NotificationTarget::Alerts,
                );
            }
        }
    })
}

fn app_icon() -> Option<egui::IconData> {
    let image = image::load_from_memory(include_bytes!("../assets/logo.png")).ok()?;
    let rgba = image.to_rgba8();
    Some(egui::IconData {
        rgba: rgba.as_raw().clone(),
        width: rgba.width(),
        height: rgba.height(),
    })
}
