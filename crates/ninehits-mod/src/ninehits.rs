use crate::config::AppConfig;
use crate::engine::{is_residential_type, SharedEngine, TunnelRecord};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
pub struct SyncRequest {
    #[serde(default)]
    pub only_live: Option<bool>,
    #[serde(default)]
    pub only_residential: Option<bool>,
    #[serde(default)]
    pub dedupe_exit_ip: Option<bool>,
    #[serde(default)]
    pub max_sessions: Option<usize>,
    #[serde(default)]
    pub prune_stale: Option<bool>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncSummary {
    pub ok: bool,
    pub selected_tunnels: usize,
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub started: usize,
    pub pruned_stale: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NineHitsStatus {
    pub connected: bool,
    pub api_url: String,
    pub error: String,
    pub viewer: Value,
    pub sessions: Vec<Value>,
}

pub fn select_tunnels_for_9hits(
    tunnels: &[TunnelRecord],
    only_live: bool,
    only_residential: bool,
    dedupe_exit_ip: bool,
    max_sessions: usize,
) -> Vec<TunnelRecord> {
    let mut candidates: Vec<TunnelRecord> = tunnels
        .iter()
        .filter(|t| {
            if only_live {
                t.status == "LIVE"
            } else {
                t.status != "STOPPED"
            }
        })
        .filter(|t| !only_residential || is_residential_type(&t.ip_type))
        .cloned()
        .collect();

    // Prefer LIVE and lowest latency first
    candidates.sort_by_key(|t| {
        let live_rank = if t.status == "LIVE" { 0u64 } else { 1u64 };
        let lat = if t.latency_ms == 0 { 99_999 } else { t.latency_ms };
        (live_rank, lat, t.assigned_port as u64)
    });

    if dedupe_exit_ip {
        let mut seen_ips = HashSet::new();
        candidates.retain(|t| {
            let ip = t.exit_ip.trim();
            if ip.is_empty() {
                !only_live
            } else {
                seen_ips.insert(ip.to_string())
            }
        });
    }

    if max_sessions > 0 && candidates.len() > max_sessions {
        candidates.truncate(max_sessions);
    }

    candidates
}

pub fn format_proxy_lines(
    tunnels: &[TunnelRecord],
    bind_host: &str,
    proxy_user: &str,
    proxy_pass: &str,
    format: &str,
) -> String {
    let host = if bind_host.is_empty() || bind_host == "0.0.0.0" {
        "127.0.0.1"
    } else {
        bind_host
    };
    let has_auth = !proxy_user.is_empty() && !proxy_pass.is_empty();

    match format {
        "9hits" => tunnels
            .iter()
            .map(|t| {
                if has_auth {
                    format!("socks5;{host}:{};{proxy_user};{proxy_pass}", t.assigned_port)
                } else {
                    format!("socks5;{host}:{}", t.assigned_port)
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "9hits_cli" => tunnels
            .iter()
            .map(|t| {
                if has_auth {
                    format!("{host}:{};{proxy_user};{proxy_pass}", t.assigned_port)
                } else {
                    format!("{host}:{}", t.assigned_port)
                }
            })
            .collect::<Vec<_>>()
            .join("|"),
        _ => tunnels
            .iter()
            .map(|t| {
                if has_auth {
                    format!("socks5://{proxy_user}:{proxy_pass}@{host}:{}", t.assigned_port)
                } else {
                    format!("socks5://{host}:{}", t.assigned_port)
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .http1_only()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn nh_get(client: &reqwest::Client, base_url: &str, api_key: &str, path: &str) -> Result<Value, String> {
    let url = format!("{}{path}", base_url.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .map_err(|e| format!("9Hits API unreachable: {e}"))?;
    let status = resp.status();
    let v: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid JSON from 9Hits API ({status}): {e}"))?;
    if !status.is_success() || v.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = v
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("9Hits API error");
        return Err(format!("HTTP {status}: {msg}"));
    }
    Ok(v)
}

async fn nh_post(
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
    path: &str,
    body: &Value,
) -> Result<Value, String> {
    let url = format!("{}{path}", base_url.trim_end_matches('/'));
    let json_bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let resp = client
        .post(&url)
        .header("Authorization", format!("Bearer {api_key}"))
        .header("Content-Type", "application/json")
        .header("Content-Length", json_bytes.len().to_string())
        .body(json_bytes)
        .send()
        .await
        .map_err(|e| format!("9Hits API unreachable: {e}"))?;
    let status = resp.status();
    let v: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid JSON from 9Hits API ({status}): {e}"))?;
    if !status.is_success() || v.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = v
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("9Hits API error");
        return Err(format!("HTTP {status}: {msg}"));
    }
    Ok(v)
}

pub async fn fetch_ninehits_status(cfg: &AppConfig) -> NineHitsStatus {
    let base_url = cfg.ninehits_api_url.trim().to_string();
    let api_key = cfg.ninehits_api_key.trim().to_string();
    if api_key.is_empty() {
        return NineHitsStatus {
            connected: false,
            api_url: base_url,
            error: "9Hits API Key belum diisi (aktifkan Settings -> API di 9Hits Viewer atau --enable-api)".to_string(),
            viewer: Value::Null,
            sessions: Vec::new(),
        };
    }

    let client = build_http_client();
    let viewer = match nh_get(&client, &base_url, &api_key, "/v1/status").await {
        Ok(v) => v.get("data").cloned().unwrap_or(Value::Null),
        Err(e) => {
            return NineHitsStatus {
                connected: false,
                api_url: base_url,
                error: e,
                viewer: Value::Null,
                sessions: Vec::new(),
            };
        }
    };

    let sessions = match nh_get(&client, &base_url, &api_key, "/v1/sessions?limit=1000").await {
        Ok(v) => v
            .get("data")
            .and_then(|d| d.get("items"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };

    NineHitsStatus {
        connected: true,
        api_url: base_url,
        error: String::new(),
        viewer,
        sessions,
    }
}

pub async fn sync_tunnels_to_ninehits(
    cfg: &AppConfig,
    tunnels: &[TunnelRecord],
    req: &SyncRequest,
) -> Result<SyncSummary, String> {
    let base_url = cfg.ninehits_api_url.trim();
    let api_key = cfg.ninehits_api_key.trim();
    if api_key.is_empty() {
        return Err("9Hits API Key kosong. Isi 32-hex API key dari 9Hits Viewer terlebih dahulu.".to_string());
    }

    let only_live = req.only_live.unwrap_or(cfg.ninehits_only_live);
    let only_res = req.only_residential.unwrap_or(cfg.ninehits_only_residential);
    let dedupe = req.dedupe_exit_ip.unwrap_or(cfg.ninehits_dedupe_exit_ip);
    let max_sess = req.max_sessions.unwrap_or(cfg.ninehits_max_sessions);
    let prune_stale = req.prune_stale.unwrap_or(false);
    let auto_start = req.auto_start.unwrap_or(true);
    let note = req
        .note
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cfg.ninehits_session_note.clone());

    let selected = select_tunnels_for_9hits(tunnels, only_live, only_res, dedupe, max_sess);
    if selected.is_empty() {
        return Ok(SyncSummary {
            ok: true,
            selected_tunnels: 0,
            added: 0,
            updated: 0,
            skipped: 0,
            started: 0,
            pruned_stale: 0,
            message: "Tidak ada tunnel yang memenuhi filter (pastikan tunnel sudah dijalankan & LIVE).".to_string(),
        });
    }

    let client = build_http_client();
    let bind_host = if cfg.bind_host.is_empty() || cfg.bind_host == "0.0.0.0" {
        "127.0.0.1"
    } else {
        cfg.bind_host.as_str()
    };

    let mut pruned_stale = 0usize;
    if prune_stale {
        if let Ok(sess_resp) = nh_get(&client, base_url, api_key, "/v1/sessions?limit=1000").await {
            let target_servers: HashSet<String> = selected
                .iter()
                .map(|t| format!("{bind_host}:{}", t.assigned_port))
                .collect();
            let mut to_delete = Vec::new();
            if let Some(items) = sess_resp
                .get("data")
                .and_then(|d| d.get("items"))
                .and_then(Value::as_array)
            {
                for s in items {
                    let ptype = s
                        .get("proxy")
                        .and_then(|p| p.get("type"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let server = s
                        .get("proxy")
                        .and_then(|p| p.get("server"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if ptype == "socks5"
                        && server.starts_with(&format!("{bind_host}:"))
                        && !target_servers.contains(server)
                    {
                        if let Some(id) = s.get("id").and_then(Value::as_str) {
                            to_delete.push(id.to_string());
                        }
                    }
                }
            }
            if !to_delete.is_empty() {
                if let Ok(del_res) = nh_post(
                    &client,
                    base_url,
                    api_key,
                    "/v1/sessions/delete",
                    &json!({ "ids": to_delete }),
                )
                .await
                {
                    pruned_stale = del_res
                        .get("data")
                        .and_then(|d| d.get("deleted"))
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                }
            }
        }
    }

    let import_text = format_proxy_lines(&selected, bind_host, &cfg.proxy_user, &cfg.proxy_pass, "9hits");
    let imp_res = nh_post(
        &client,
        base_url,
        api_key,
        "/v1/sessions/import",
        &json!({
            "text": import_text,
            "type": "socks5",
            "note": note
        }),
    )
    .await?;

    let added_ids: Vec<String> = imp_res
        .get("data")
        .and_then(|d| d.get("added"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let updated = imp_res
        .get("data")
        .and_then(|d| d.get("updated"))
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let skipped = imp_res
        .get("data")
        .and_then(|d| d.get("skipped"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;

    let mut started = 0usize;
    if auto_start && !added_ids.is_empty() {
        if let Ok(st_res) = nh_post(
            &client,
            base_url,
            api_key,
            "/v1/sessions/start",
            &json!({ "ids": added_ids }),
        )
        .await
        {
            started = st_res
                .get("data")
                .and_then(|d| d.get("started"))
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
        }
    }

    Ok(SyncSummary {
        ok: true,
        selected_tunnels: selected.len(),
        added: added_ids.len(),
        updated,
        skipped,
        started,
        pruned_stale,
        message: format!(
            "Synced {} unique-IP tunnels -> added {}, skipped {} existing, started {}",
            selected.len(),
            added_ids.len(),
            skipped,
            started
        ),
    })
}

pub async fn session_bulk_action(cfg: &AppConfig, action: &str) -> Result<Value, String> {
    let base_url = cfg.ninehits_api_url.trim();
    let api_key = cfg.ninehits_api_key.trim();
    if api_key.is_empty() {
        return Err("9Hits API Key belum diisi.".to_string());
    }
    let client = build_http_client();
    match action {
        "start_all" => nh_post(&client, base_url, api_key, "/v1/sessions/start", &json!({ "all": true })).await,
        "stop_all" => nh_post(&client, base_url, api_key, "/v1/sessions/stop", &json!({ "all": true })).await,
        "delete_all" => {
            let sess = nh_get(&client, base_url, api_key, "/v1/sessions?limit=1000").await?;
            let ids: Vec<String> = sess
                .get("data")
                .and_then(|d| d.get("items"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.get("id").and_then(Value::as_str).map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if ids.is_empty() {
                return Ok(json!({ "ok": true, "data": { "deleted": [] } }));
            }
            nh_post(&client, base_url, api_key, "/v1/sessions/delete", &json!({ "ids": ids })).await
        }
        _ => Err(format!("Unknown action: {action}")),
    }
}

pub async fn session_ids_action(
    cfg: &AppConfig,
    action: &str,
    ids: &[String],
) -> Result<Value, String> {
    let base_url = cfg.ninehits_api_url.trim();
    let api_key = cfg.ninehits_api_key.trim();
    if api_key.is_empty() {
        return Err("9Hits API Key belum diisi.".to_string());
    }
    if ids.is_empty() {
        return Err("Tidak ada session id yang dipilih.".to_string());
    }
    let path = match action {
        "start" => "/v1/sessions/start",
        "stop" => "/v1/sessions/stop",
        "delete" => "/v1/sessions/delete",
        _ => return Err(format!("Unknown session action: {action}")),
    };
    let client = build_http_client();
    nh_post(&client, base_url, api_key, path, &json!({ "ids": ids })).await
}

pub fn is_auto_clean_status(status: &str) -> bool {
    let low = status.to_ascii_lowercase();
    low.contains("duplicate user")
        || low.contains("tlserror")
        || low.contains("ssl certificate")
        || low.contains("tls connect error")
}

pub fn extract_local_port(server: &str) -> Option<u16> {
    let s = server.trim();
    let port_str = s
        .strip_prefix("127.0.0.1:")
        .or_else(|| s.strip_prefix("localhost:"))?;
    let port: u16 = port_str.parse().ok()?;
    (port > 0).then_some(port)
}

pub async fn fetch_active_ninehits_ports(cfg: &AppConfig) -> Option<HashSet<u16>> {
    let api_key = cfg.ninehits_api_key.trim();
    if api_key.is_empty() {
        return None;
    }
    let client = build_http_client();
    let resp = nh_get(&client, cfg.ninehits_api_url.trim(), api_key, "/v1/sessions?limit=1000")
        .await
        .ok()?;
    let mut ports = HashSet::new();
    if let Some(items) = resp
        .get("data")
        .and_then(|d| d.get("items"))
        .and_then(Value::as_array)
    {
        for item in items {
            let proxy_type = item
                .get("proxy")
                .and_then(|p| p.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if proxy_type.eq_ignore_ascii_case("system") {
                continue;
            }
            if let Some(srv) = item
                .get("proxy")
                .and_then(|p| p.get("server"))
                .and_then(Value::as_str)
            {
                if let Some(port) = extract_local_port(srv) {
                    ports.insert(port);
                }
            }
        }
    }
    Some(ports)
}

pub async fn auto_clean_duplicate_sessions(engine: &SharedEngine) -> usize {
    let cfg = { engine.read().await.config.clone() };
    let api_key = cfg.ninehits_api_key.trim();
    if !cfg.ninehits_auto_clean_duplicate || api_key.is_empty() {
        return 0;
    }

    let client = build_http_client();
    let Ok(resp) = nh_get(&client, cfg.ninehits_api_url.trim(), api_key, "/v1/sessions?limit=1000").await else {
        return 0;
    };

    let Some(items) = resp
        .get("data")
        .and_then(|d| d.get("items"))
        .and_then(Value::as_array)
    else {
        return 0;
    };

    let mut ids = Vec::new();
    let mut remove_ports = Vec::new();
    for item in items {
        let proxy_type = item
            .get("proxy")
            .and_then(|p| p.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if proxy_type.eq_ignore_ascii_case("system") {
            continue;
        }
        let status = item.get("status").and_then(Value::as_str).unwrap_or("");
        if !is_auto_clean_status(status) {
            continue;
        }
        let Some(id) = item.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            continue;
        };
        ids.push(id.to_string());
        if let Some(srv) = item.get("proxy").and_then(|p| p.get("server")).and_then(Value::as_str) {
            if let Some(port) = extract_local_port(srv) {
                remove_ports.push(port);
            }
        }
    }

    if ids.is_empty() {
        return 0;
    }

    if session_ids_action(&cfg, "delete", &ids).await.is_err() {
        return 0;
    }

    let deleted_sessions = ids.len();
    let port_set: HashSet<u16> = remove_ports.iter().copied().collect();
    let mut st = engine.write().await;
    let before = st.tunnels.len();
    if !port_set.is_empty() {
        st.tunnels.retain(|t| !port_set.contains(&t.assigned_port));
    }
    let removed_tunnels = before.saturating_sub(st.tunnels.len());
    if removed_tunnels > 0 {
        st.save_store();
    }
    st.push_log(format!(
        "[9HITS AUTO-CLEAN] Removed {deleted_sessions} duplicate/auth-error session(s) and {removed_tunnels} tunnel(s) (ports: {remove_ports:?})"
    ));

    deleted_sessions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupes_duplicate_exit_ips_and_prefers_lowest_latency() {
        let t1 = TunnelRecord {
            id: "a".into(),
            assigned_port: 14901,
            status: "LIVE".into(),
            exit_ip: "1.2.3.4".into(),
            latency_ms: 250,
            ip_type: "Residential".into(),
            ..Default::default()
        };
        let t2 = TunnelRecord {
            id: "b".into(),
            assigned_port: 14902,
            status: "LIVE".into(),
            exit_ip: "1.2.3.4".into(),
            latency_ms: 80,
            ip_type: "Residential".into(),
            ..Default::default()
        };
        let t3 = TunnelRecord {
            id: "c".into(),
            assigned_port: 14903,
            status: "LIVE".into(),
            exit_ip: "5.6.7.8".into(),
            latency_ms: 120,
            ip_type: "Hosting/DC".into(),
            ..Default::default()
        };

        let sel = select_tunnels_for_9hits(&[t1, t2, t3], true, false, true, 0);
        assert_eq!(sel.len(), 2);
        assert_eq!(sel[0].assigned_port, 14902);
        assert_eq!(sel[1].assigned_port, 14903);

        let lines = format_proxy_lines(&sel, "127.0.0.1", "", "", "9hits");
        assert_eq!(lines, "socks5;127.0.0.1:14902\nsocks5;127.0.0.1:14903");
        let cli = format_proxy_lines(&sel, "127.0.0.1", "u", "p", "9hits_cli");
        assert_eq!(cli, "127.0.0.1:14902;u;p|127.0.0.1:14903;u;p");
    }

    #[test]
    fn auto_clean_status_and_port_extraction() {
        assert!(is_auto_clean_status(
            "Auth: Duplicate USER on IP [210.176.45.229] - Retry in 30s"
        ));
        assert!(is_auto_clean_status(
            "Auth: TlsError: SSL certificate problem"
        ));
        assert!(!is_auto_clean_status("Working: #46321285 (30s)"));
        assert!(!is_auto_clean_status(
            "Camp: No campaign available! - Retry in 30s"
        ));
        assert!(!is_auto_clean_status("Connection refused"));

        assert_eq!(extract_local_port("127.0.0.1:14903"), Some(14903));
        assert_eq!(extract_local_port("localhost:14908"), Some(14908));
        assert_eq!(extract_local_port("10.0.0.1:1080"), None);
    }
}
