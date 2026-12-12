use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub host: String,
    pub dashboard_port: u16,
    pub dashboard_user: String,
    pub dashboard_pass: String,
    pub auth_enabled: bool,
    pub start_port: u16,
    pub bind_host: String,
    pub proxy_user: String,
    pub proxy_pass: String,
    pub surfshark_private_key: String,
    pub max_xray_per_shard: usize,
    pub stage_batch_size: usize,
    pub stage_batch_delay_ms: u64,
    pub ram_guard_min_mb: u64,
    pub supervisor_interval_sec: u64,
    pub check_timeout_sec: u64,
    pub checker_concurrency: usize,
    pub tunnels_auto_resume: bool,
    pub url_logger_enabled: bool,
    pub ninehits_api_url: String,
    pub ninehits_api_key: String,
    pub ninehits_session_note: String,
    pub ninehits_only_live: bool,
    pub ninehits_only_residential: bool,
    pub ninehits_dedupe_exit_ip: bool,
    pub ninehits_max_sessions: usize,
    pub ninehits_auto_clean_duplicate: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            dashboard_port: 8899,
            dashboard_user: env::var("NINEHITSMOD_USER").unwrap_or_else(|_| "admin".to_string()),
            dashboard_pass: env::var("NINEHITSMOD_PASS").unwrap_or_else(|_| "changeme".to_string()),
            auth_enabled: false,
            start_port: 14901,
            bind_host: "127.0.0.1".to_string(),
            proxy_user: String::new(),
            proxy_pass: String::new(),
            surfshark_private_key: String::new(),
            max_xray_per_shard: 150,
            stage_batch_size: 25,
            stage_batch_delay_ms: 200,
            ram_guard_min_mb: 500,
            supervisor_interval_sec: 15,
            check_timeout_sec: 6,
            checker_concurrency: 300,
            tunnels_auto_resume: false,
            url_logger_enabled: false,
            ninehits_api_url: "http://127.0.0.1:37288".to_string(),
            ninehits_api_key: String::new(),
            ninehits_session_note: "9hitsMOD".to_string(),
            ninehits_only_live: true,
            ninehits_only_residential: false,
            ninehits_dedupe_exit_ip: true,
            ninehits_max_sessions: 0,
            ninehits_auto_clean_duplicate: true,
        }
    }
}

pub fn load_config(path: &Path) -> AppConfig {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw) {
            if let Ok(u) = env::var("NINEHITSMOD_USER") {
                if !u.is_empty() {
                    cfg.dashboard_user = u;
                }
            }
            if let Ok(p) = env::var("NINEHITSMOD_PASS") {
                if !p.is_empty() {
                    cfg.dashboard_pass = p;
                }
            }
            return cfg;
        }
    }
    let cfg = AppConfig::default();
    let _ = save_config(path, &cfg);
    cfg
}

pub fn save_config(path: &Path, cfg: &AppConfig) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let body = serde_json::to_string_pretty(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, body)?;
    fs::rename(tmp, path)?;
    Ok(())
}
