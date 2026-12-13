use crate::checker::{
    bulk_items_to_tunnel_records_selected, check_all_active_tunnels, run_bulk_check,
    BulkCheckerState,
};
use crate::config::AppConfig;
use crate::engine::{
    delete_tunnels_by_ids, is_residential_type, reconcile_xray_shards, sample_system_metrics,
    start_all_tunnels, start_missing_tunnels, start_single_tunnel, start_tunnels_by_ids,
    stop_all_tunnels, stop_tunnels_by_ids, SharedEngine,
};
use crate::ninehits::{
    fetch_active_ninehits_ports, fetch_ninehits_status, format_proxy_lines,
    select_tunnels_for_9hits, session_bulk_action, session_ids_action, sync_tunnels_to_ninehits,
    SyncRequest,
};
use crate::parser::{parse_text_content, parse_uploaded_files};
use axum::extract::{DefaultBodyLimit, FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

const INDEX_HTML: &str = include_str!("../static/index.html");

#[derive(Clone)]
pub struct AppState {
    pub engine: SharedEngine,
    pub checker: Arc<BulkCheckerState>,
    pub started_at: Instant,
}

pub fn build_router(state: AppState) -> Router {
    let app_state = state.clone();
    Router::new()
        .route("/", get(serve_index))
        .route("/api/healthz", get(healthz))
        .route("/api/url-log", post(url_log))
        .route("/api/state", get(get_state))
        .route("/api/tunnels/import", post(import_tunnels))
        .route("/api/tunnels/start", post(start_tunnels))
        .route("/api/tunnels/stop", post(stop_tunnels))
        .route("/api/tunnels/check-active", post(check_active_tunnels))
        .route("/api/tunnels/clear-dead", post(clear_dead))
        .route("/api/tunnels/clear-unused", post(clear_unused_tunnels))
        .route("/api/tunnels/batch", post(batch_tunnels))
        .route("/api/tunnels/:id/start", post(start_single_tunnel_handler))
        .route("/api/tunnels/:id", delete(delete_tunnel))
        .route("/api/checker/start", post(start_checker))
        .route("/api/checker/status", get(checker_status))
        .route("/api/checker/stop", post(stop_checker))
        .route("/api/checker/remove-dead", post(remove_dead_checker))
        .route("/api/checker/hot-add", post(hot_add_checker))
        .route("/api/export/proxies.txt", get(export_proxies_txt))
        .route("/api/9hits/status", get(ninehits_status))
        .route("/api/9hits/sync", post(ninehits_sync))
        .route("/api/9hits/sessions/ids", post(ninehits_session_ids_action))
        .route("/api/9hits/sessions/:action", post(ninehits_session_action))
        .route("/api/settings", get(get_settings).post(update_settings))
        .layer(middleware::from_fn_with_state(app_state, auth_middleware))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(state)
}

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path == "/api/healthz" || path == "/api/url-log" {
        return next.run(req).await;
    }

    let (enabled, expected_user, expected_pass) = {
        let st = state.engine.read().await;
        (
            st.config.auth_enabled,
            st.config.dashboard_user.clone(),
            st.config.dashboard_pass.clone(),
        )
    };
    if !enabled {
        return next.run(req).await;
    }

    if let Some(auth_val) = req.headers().get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()) {
        if let Some(b64) = auth_val.strip_prefix("Basic ") {
            if let Ok(decoded) = general_purpose::STANDARD.decode(b64.trim()) {
                let creds = String::from_utf8_lossy(&decoded);
                if let Some((u, p)) = creds.split_once(':') {
                    if u == expected_user && p == expected_pass {
                        return next.run(req).await;
                    }
                }
            }
        }
    }

    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, "Basic realm=\"9hitsMOD\"")
        .body("Unauthorized".into())
        .unwrap()
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    let (total, active) = {
        let mut st = state.engine.write().await;
        let tot = st.tunnels.len();
        let act = st.active_ports_set().len();
        (tot, act)
    };
    Json(json!({
        "ok": true,
        "uptime_sec": state.started_at.elapsed().as_secs(),
        "total_tunnels": total,
        "active_ports": active
    }))
}

#[derive(Deserialize)]
struct UrlLogBody {
    url: String,
}

async fn url_log(State(state): State<AppState>, Json(body): Json<UrlLogBody>) -> StatusCode {
    let (enabled, base_dir) = {
        let st = state.engine.read().await;
        (st.config.url_logger_enabled, st.base_dir.clone())
    };
    if !enabled {
        return StatusCode::NO_CONTENT;
    }
    let clean = body.url.trim();
    if !clean.is_empty() && !clean.starts_with("chrome://") {
        let log_path = base_dir.join("visited_urls.txt");
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
            let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = writeln!(f, "{ts} | {clean}");
        }
    }
    StatusCode::NO_CONTENT
}

async fn get_state(State(state): State<AppState>) -> Json<Value> {
    let mut st = state.engine.write().await;
    let active_ports = st.active_ports_set();
    let total = st.tunnels.len();
    let live = st.tunnels.iter().filter(|t| t.status == "LIVE").count();
    let residential = st
        .tunnels
        .iter()
        .filter(|t| t.status == "LIVE" && is_residential_type(&t.ip_type))
        .count();
    let unique_ips: HashSet<&str> = st
        .tunnels
        .iter()
        .filter(|t| t.status == "LIVE" && !t.exit_ip.is_empty())
        .map(|t| t.exit_ip.as_str())
        .collect();

    let sys = sample_system_metrics();

    Json(json!({
        "ok": true,
        "desired_running": st.desired_running,
        "stats": {
            "total": total,
            "running_ports": active_ports.len(),
            "live": live,
            "residential": residential,
            "unique_exit_ips": unique_ips.len(),
            "ram_avail_mb": sys.ram_avail_mb,
            "uptime_sec": state.started_at.elapsed().as_secs()
        },
        "sys": sys,
        "tunnels": st.tunnels,
        "logs": st.logs
    }))
}

async fn read_import_payload(req: Request) -> Result<Vec<crate::parser::ParsedTunnel>, (StatusCode, String)> {
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if ct.starts_with("multipart/form-data") {
        let mut mp = Multipart::from_request(req, &())
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid multipart: {e}")))?;
        let mut raw_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut raw_text = String::new();
        while let Ok(Some(field)) = mp.next_field().await {
            let name = field.name().unwrap_or("").to_string();
            let fname = field.file_name().unwrap_or("upload.txt").to_string();
            if let Ok(bytes) = field.bytes().await {
                if name == "text" {
                    raw_text.push_str(&String::from_utf8_lossy(&bytes));
                    raw_text.push('\n');
                } else {
                    raw_files.push((fname, bytes.to_vec()));
                }
            }
        }
        let refs: Vec<(&str, &[u8])> = raw_files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
        let (mut parsed, _) = parse_uploaded_files(&refs);
        if !raw_text.trim().is_empty() {
            parsed.extend(parse_text_content(&raw_text, "pasted.txt"));
        }
        Ok(parsed)
    } else {
        let bytes = axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Read error: {e}")))?;
        let text = if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            v.get("text").and_then(Value::as_str).unwrap_or("").to_string()
        } else {
            String::from_utf8_lossy(&bytes).into_owned()
        };
        Ok(parse_text_content(&text, "pasted.txt"))
    }
}

async fn import_tunnels(State(state): State<AppState>, req: Request) -> impl IntoResponse {
    let parsed = match read_import_payload(req).await {
        Ok(v) => v,
        Err((code, msg)) => return (code, Json(json!({ "ok": false, "error": msg }))),
    };
    let count = parsed.len();
    let (added, skipped) = {
        let mut st = state.engine.write().await;
        let res = st.add_tunnels(parsed);
        st.push_log(format!("[IMPORT] Parsed {count} -> added {}, skipped {} dupes", res.0, res.1));
        res
    };
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "parsed": count, "added": added, "skipped": skipped })),
    )
}

async fn start_tunnels(State(state): State<AppState>) -> impl IntoResponse {
    match start_all_tunnels(&state.engine).await {
        Ok(count) => (StatusCode::OK, Json(json!({ "ok": true, "started_ports": count }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "ok": false, "error": e }))),
    }
}

async fn stop_tunnels(State(state): State<AppState>) -> Json<Value> {
    stop_all_tunnels(&state.engine).await;
    Json(json!({ "ok": true }))
}

async fn check_active_tunnels(State(state): State<AppState>) -> Json<Value> {
    let live = check_all_active_tunnels(&state.engine).await;
    Json(json!({ "ok": true, "live": live }))
}

async fn clear_dead(State(state): State<AppState>) -> Json<Value> {
    let mut st = state.engine.write().await;
    let removed = st.clear_dead();
    st.push_log(format!("[CLEANUP] Removed {removed} DEAD_UPSTREAM tunnels"));
    Json(json!({ "ok": true, "removed": removed }))
}

async fn clear_unused_tunnels(State(state): State<AppState>) -> Json<Value> {
    let cfg = { state.engine.read().await.config.clone() };
    let nh_ports = fetch_active_ninehits_ports(&cfg).await;
    let (removed, kept, mode) = {
        let mut st = state.engine.write().await;
        let (removed, mode) = match nh_ports {
            Some(ports) if !ports.is_empty() => (st.clear_unused(&ports), "ninehits"),
            _ => {
                let active = st.active_ports_set();
                (st.clear_unused(&active), "stopped")
            }
        };
        let kept = st.tunnels.len();
        st.push_log(format!(
            "[CLEANUP] Removed {removed} unused tunnel(s) (kept {kept}, mode: {mode})"
        ));
        (removed, kept, mode)
    };
    let pruned_ports = reconcile_xray_shards(&state.engine).await;
    Json(json!({
        "ok": true,
        "removed": removed,
        "pruned_ports": pruned_ports,
        "kept": kept,
        "mode": mode
    }))
}

#[derive(Deserialize)]
struct BatchTunnelsReq {
    action: String,
    #[serde(default)]
    ids: Vec<String>,
}

async fn batch_tunnels(
    State(state): State<AppState>,
    Json(body): Json<BatchTunnelsReq>,
) -> impl IntoResponse {
    let res = match body.action.as_str() {
        "start" => start_tunnels_by_ids(&state.engine, &body.ids).await,
        "stop" => stop_tunnels_by_ids(&state.engine, &body.ids).await,
        "delete" => delete_tunnels_by_ids(&state.engine, &body.ids).await,
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Unknown batch action: {other}") })),
            );
        }
    };
    match res {
        Ok(affected) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "action": body.action, "affected": affected })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

async fn start_single_tunnel_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match start_single_tunnel(&state.engine, &id).await {
        Ok(port) => (StatusCode::OK, Json(json!({ "ok": true, "port": port }))),
        Err(e) => {
            let status = if e.starts_with("Tunnel not found") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, Json(json!({ "ok": false, "error": e })))
        }
    }
}

async fn delete_tunnel(State(state): State<AppState>, Path(id): Path<String>) -> Json<Value> {
    let ok = {
        let mut st = state.engine.write().await;
        st.delete_tunnel(&id)
    };
    if ok {
        reconcile_xray_shards(&state.engine).await;
    }
    Json(json!({ "ok": ok }))
}

#[derive(Deserialize)]
struct StartCheckerQuery {
    #[serde(default)]
    ninehits: Option<u8>,
}

async fn start_checker(
    State(state): State<AppState>,
    Query(q): Query<StartCheckerQuery>,
    req: Request,
) -> impl IntoResponse {
    {
        let p = state.checker.progress.read().await;
        if p.is_running {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": "Checker already running" })),
            );
        }
    }
    let parsed = match read_import_payload(req).await {
        Ok(v) => v,
        Err((code, msg)) => return (code, Json(json!({ "ok": false, "error": msg }))),
    };
    let count = parsed.len();
    let ninehits_check = q.ninehits.map(|v| v != 0).unwrap_or(true);
    let (base_dir, timeout, conc) = {
        let st = state.engine.read().await;
        (
            st.base_dir.clone(),
            st.config.check_timeout_sec,
            st.config.checker_concurrency,
        )
    };
    let checker_c = state.checker.clone();
    tokio::spawn(async move {
        run_bulk_check(checker_c, base_dir, parsed, timeout, conc, ninehits_check).await;
    });
    (StatusCode::OK, Json(json!({ "ok": true, "queued": count })))
}

async fn checker_status(State(state): State<AppState>) -> Json<Value> {
    let p = state.checker.progress.read().await;
    Json(json!({ "ok": true, "progress": &*p }))
}

async fn stop_checker(State(state): State<AppState>) -> Json<Value> {
    state.checker.cancel();
    Json(json!({ "ok": true }))
}

async fn remove_dead_checker(State(state): State<AppState>) -> impl IntoResponse {
    let mut p = state.checker.progress.write().await;
    if p.is_running {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "ok": false, "error": "Checker is currently running" })),
        );
    }
    let before = p.results.len();
    p.results.retain(|r| r.live);
    let remaining = p.results.len();
    let removed = before.saturating_sub(remaining);
    p.dead = 0;
    p.total = remaining;
    p.checked = remaining;
    p.live = remaining;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "removed": removed, "remaining": remaining })),
    )
}

#[derive(Deserialize)]
struct HotAddReq {
    #[serde(default)]
    only_residential: bool,
    #[serde(default)]
    ids: Vec<String>,
}

async fn hot_add_checker(
    State(state): State<AppState>,
    Json(body): Json<HotAddReq>,
) -> Json<Value> {
    let selected_ids: Option<HashSet<String>> =
        (!body.ids.is_empty()).then(|| body.ids.into_iter().collect());
    let records = {
        let p = state.checker.progress.read().await;
        bulk_items_to_tunnel_records_selected(
            &p.results,
            body.only_residential,
            selected_ids.as_ref(),
        )
    };
    let total_live = records.len();
    let (added, skipped) = {
        let mut st = state.engine.write().await;
        let res = st.add_live_checked_tunnels(records);
        st.push_log(format!(
            "[CHECKER] Hot-added {} LIVE tunnels ({} skipped dupes)",
            res.0, res.1
        ));
        res
    };
    let started = if added > 0 {
        start_missing_tunnels(&state.engine).await.unwrap_or(0)
    } else {
        0
    };
    Json(json!({
        "ok": true,
        "candidates": total_live,
        "added": added,
        "skipped": skipped,
        "started": started
    }))
}

#[derive(Deserialize)]
pub struct ExportQuery {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub ip_type: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub unique_ip: Option<u8>,
}

async fn export_proxies_txt(
    State(state): State<AppState>,
    Query(q): Query<ExportQuery>,
) -> impl IntoResponse {
    let (tunnels, cfg) = {
        let st = state.engine.read().await;
        (st.tunnels.clone(), st.config.clone())
    };
    let only_live = q.status.eq_ignore_ascii_case("live");
    let only_res = q.ip_type.eq_ignore_ascii_case("residential");
    let fmt = if q.format.is_empty() { "uri" } else { q.format.as_str() };
    let dedupe = q.unique_ip.map(|v| v != 0).unwrap_or(fmt == "9hits" || fmt == "9hits_cli");

    let selected = select_tunnels_for_9hits(&tunnels, only_live, only_res, dedupe, 0);
    let body = format_proxy_lines(&selected, &cfg.bind_host, &cfg.proxy_user, &cfg.proxy_pass, fmt);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
}

async fn ninehits_status(State(state): State<AppState>) -> Json<Value> {
    let cfg = { state.engine.read().await.config.clone() };
    let st = fetch_ninehits_status(&cfg).await;
    Json(json!(st))
}

async fn ninehits_sync(
    State(state): State<AppState>,
    Json(req): Json<SyncRequest>,
) -> impl IntoResponse {
    let (cfg, tunnels) = {
        let st = state.engine.read().await;
        (st.config.clone(), st.tunnels.clone())
    };
    match sync_tunnels_to_ninehits(&cfg, &tunnels, &req).await {
        Ok(summary) => {
            let mut st = state.engine.write().await;
            st.push_log(format!("[9HITS SYNC] {}", summary.message));
            (StatusCode::OK, Json(json!(summary)))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

async fn ninehits_session_action(
    State(state): State<AppState>,
    Path(action): Path<String>,
) -> impl IntoResponse {
    let cfg = { state.engine.read().await.config.clone() };
    match session_bulk_action(&cfg, &action).await {
        Ok(res) => (StatusCode::OK, Json(res)),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

#[derive(Deserialize)]
struct SessionIdsReq {
    action: String,
    ids: Vec<String>,
    #[serde(default)]
    remove_ports: Vec<u16>,
}

async fn ninehits_session_ids_action(
    State(state): State<AppState>,
    Json(body): Json<SessionIdsReq>,
) -> impl IntoResponse {
    let cfg = { state.engine.read().await.config.clone() };
    match session_ids_action(&cfg, &body.action, &body.ids).await {
        Ok(res) => {
            if !body.remove_ports.is_empty() {
                let port_set: HashSet<u16> = body.remove_ports.iter().copied().collect();
                let mut st = state.engine.write().await;
                let before = st.tunnels.len();
                st.tunnels.retain(|t| !port_set.contains(&t.assigned_port));
                let removed = before.saturating_sub(st.tunnels.len());
                if removed > 0 {
                    st.save_store();
                    st.push_log(format!("[9HITS CLEAN] Removed {removed} bad/duplicate local tunnel(s)"));
                }
            }
            (StatusCode::OK, Json(res))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

async fn get_settings(State(state): State<AppState>) -> Json<Value> {
    let mut cfg = state.engine.read().await.config.clone();
    cfg.dashboard_pass = String::new();
    Json(json!({ "ok": true, "config": cfg }))
}

async fn update_settings(
    State(state): State<AppState>,
    Json(incoming): Json<AppConfig>,
) -> Json<Value> {
    let mut st = state.engine.write().await;
    let keep_pass = if incoming.dashboard_pass.is_empty() {
        st.config.dashboard_pass.clone()
    } else {
        incoming.dashboard_pass.clone()
    };
    st.config = incoming;
    st.config.dashboard_pass = keep_pass;
    st.save_cfg();
    st.push_log("[SETTINGS] Configuration updated");
    Json(json!({ "ok": true }))
}
