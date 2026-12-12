mod api;
mod checker;
mod config;
mod engine;
mod ninehits;
mod parser;

use api::{build_router, AppState};
use checker::BulkCheckerState;
use clap::Parser;
use config::load_config;
use engine::{start_all_tunnels, supervisor_tick, EngineState, SharedEngine};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

#[derive(Parser, Debug)]
#[command(name = "ninehits-mod", version, about = "Pure-Rust TunnelBridge + 9Hits v6.0.2 1:1 Sync")]
struct Cli {
    /// Base directory for config.json, tunnels_store.json, bin/, runtime_bridges/
    #[arg(long)]
    base_dir: Option<PathBuf>,
    /// Override HTTP dashboard bind host
    #[arg(long)]
    host: Option<String>,
    /// Override HTTP dashboard port
    #[arg(long)]
    port: Option<u16>,
}

fn resolve_base_dir(cli_dir: Option<PathBuf>) -> PathBuf {
    if let Some(d) = cli_dir {
        return d;
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("bin").is_dir() || cwd.join("config.json").is_file() {
            return cwd;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            // If running from target/release/ or bin/, walk up if needed
            if parent.join("bin").is_dir() || parent.join("config.json").is_file() {
                return parent.to_path_buf();
            }
            if let Some(gp) = parent.parent() {
                if gp.join("bin").is_dir() {
                    return gp.to_path_buf();
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let base_dir = resolve_base_dir(cli.base_dir);
    let config_path = base_dir.join("config.json");
    let store_path = base_dir.join("tunnels_store.json");

    let mut cfg = load_config(&config_path);
    if let Some(h) = cli.host {
        cfg.host = h;
    }
    if let Some(p) = cli.port {
        cfg.dashboard_port = p;
    }

    let bind_addr = format!("{}:{}", cfg.host, cfg.dashboard_port);
    let auto_resume = cfg.tunnels_auto_resume;
    let sup_interval = cfg.supervisor_interval_sec.max(5);

    let engine: SharedEngine = Arc::new(RwLock::new(EngineState::new(
        base_dir,
        config_path,
        store_path,
        cfg,
    )));
    {
        let mut st = engine.write().await;
        st.push_log(format!("[BOOT] 9hitsMOD Pure-Rust Engine ready on http://{bind_addr}"));
    }

    let checker = BulkCheckerState::new();
    let app_state = AppState {
        engine: engine.clone(),
        checker: checker.clone(),
        started_at: Instant::now(),
    };

    if auto_resume {
        let eng_resume = engine.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let _ = start_all_tunnels(&eng_resume).await;
        });
    }

    let eng_sup = engine.clone();
    let sup_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(sup_interval));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            supervisor_tick(&eng_sup).await;
            ninehits::auto_clean_duplicate_sessions(&eng_sup).await;
        }
    });

    let router = build_router(app_state);
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind {bind_addr}: {e}");
            std::process::exit(1);
        });

    println!("9hitsMOD listening on http://{bind_addr}");

    let shutdown_eng = engine.clone();
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let mut st = shutdown_eng.write().await;
            // Graceful shutdown stops child binaries WITHOUT clearing tunnels_auto_resume
            st.stop_children_only();
        })
        .await
        .ok();

    sup_handle.abort();
}
