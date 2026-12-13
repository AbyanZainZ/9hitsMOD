use crate::engine::{
    build_verified_xray_shard, find_binary, now_unix, wait_port_open, SharedEngine, TunnelRecord,
};
use crate::parser::{build_wireproxy_config, ParsedTunnel};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{RwLock, Semaphore};
use tokio::task::JoinSet;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const DEFAULT_AUTH_V6_PAYLOAD: &[u8] = include_bytes!("../assets/auth-v6.bin");

pub fn load_auth_v6_payload(base_dir: &std::path::Path) -> Vec<u8> {
    let custom_path = base_dir.join("auth-v6.bin");
    if let Ok(bytes) = fs::read(&custom_path) {
        if !bytes.is_empty() {
            return bytes;
        }
    }
    DEFAULT_AUTH_V6_PAYLOAD.to_vec()
}

#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

pub fn parse_raw_http_response(raw: &[u8]) -> RawHttpResponse {
    let boundary = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head_bytes, body_bytes) = match boundary {
        Some(idx) => (&raw[..idx], &raw[idx + 4..]),
        None => (raw, &[][..]),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let mut content_type = String::new();
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-type") {
                content_type = val.trim().to_string();
                break;
            }
        }
    }
    RawHttpResponse {
        status,
        content_type,
        body: body_bytes.to_vec(),
    }
}

pub fn is_ninehits_auth_ok(resp: &RawHttpResponse) -> bool {
    resp.status == 200
        && !resp.body.is_empty()
        && resp
            .content_type
            .to_ascii_lowercase()
            .contains("application/octet-stream")
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BulkCheckItem {
    pub id: String,
    pub protocol: String,
    pub label: String,
    pub endpoint: String,
    pub raw_config: String,
    pub source_file: String,
    pub live: bool,
    #[serde(default)]
    pub ninehits_stage: String,
    pub exit_ip: String,
    pub country: String,
    pub country_code: String,
    pub isp: String,
    pub ip_type: String,
    pub latency_ms: u64,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CheckerProgress {
    pub is_running: bool,
    pub total: usize,
    pub checked: usize,
    pub live: usize,
    pub dead: usize,
    pub residential: usize,
    pub items_per_sec: f64,
    pub phase: String,
    pub error: String,
    pub results: Vec<BulkCheckItem>,
}

#[derive(Debug, Clone, Default)]
pub struct IpGeoInfo {
    pub country: String,
    pub country_code: String,
    pub isp: String,
    pub ip_type: String,
}

pub fn extract_ip_from_http_body(body: &str) -> Option<String> {
    // Handle /cdn-cgi/trace format (ip=1.2.3.4) or plain IP body
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ip=") {
            let cand = val.trim();
            if cand.parse::<IpAddr>().is_ok() {
                return Some(cand.to_string());
            }
        }
        if trimmed.parse::<IpAddr>().is_ok() {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub async fn socks5h_http_request(
    method: &str,
    socks_host: &str,
    socks_port: u16,
    target_host: &str,
    target_port: u16,
    path: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    proxy_user: &str,
    proxy_pass: &str,
    timeout: Duration,
) -> Result<RawHttpResponse, String> {
    let connect_host = if socks_host.is_empty() || socks_host == "0.0.0.0" || socks_host == "::" {
        "127.0.0.1"
    } else {
        socks_host
    };

    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect((connect_host, socks_port))
            .await
            .map_err(|e| format!("SOCKS connect failed: {e}"))?;

        let use_auth = !proxy_user.is_empty() || !proxy_pass.is_empty();
        if use_auth {
            stream
                .write_all(&[0x05, 0x02, 0x00, 0x02])
                .await
                .map_err(|e| e.to_string())?;
        } else {
            stream
                .write_all(&[0x05, 0x01, 0x00])
                .await
                .map_err(|e| e.to_string())?;
        }

        let mut greeting = [0u8; 2];
        stream
            .read_exact(&mut greeting)
            .await
            .map_err(|e| format!("SOCKS greeting failed: {e}"))?;
        if greeting[0] != 0x05 {
            return Err("Invalid SOCKS5 version".to_string());
        }
        if greeting[1] == 0x02 {
            if !use_auth {
                return Err("SOCKS5 auth required".to_string());
            }
            let ub = proxy_user.as_bytes();
            let pb = proxy_pass.as_bytes();
            let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_req.push(0x01);
            auth_req.push(ub.len().min(255) as u8);
            auth_req.extend_from_slice(&ub[..ub.len().min(255)]);
            auth_req.push(pb.len().min(255) as u8);
            auth_req.extend_from_slice(&pb[..pb.len().min(255)]);
            stream.write_all(&auth_req).await.map_err(|e| e.to_string())?;
            let mut auth_rep = [0u8; 2];
            stream
                .read_exact(&mut auth_rep)
                .await
                .map_err(|e| format!("SOCKS auth reply failed: {e}"))?;
            if auth_rep[1] != 0x00 {
                return Err("SOCKS5 auth rejected".to_string());
            }
        } else if greeting[1] != 0x00 {
            return Err(format!("Unsupported SOCKS5 auth method {}", greeting[1]));
        }

        // CONNECT with ATYP=0x03 (domain name -> remote DNS resolution)
        let hb = target_host.as_bytes();
        let hlen = hb.len().min(255);
        let mut req = Vec::with_capacity(7 + hlen);
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hlen as u8]);
        req.extend_from_slice(&hb[..hlen]);
        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).await.map_err(|e| e.to_string())?;

        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| format!("SOCKS connect reply failed: {e}"))?;
        if hdr[1] != 0x00 {
            return Err(format!("SOCKS5 connect code {}", hdr[1]));
        }
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                let _ = stream.read_exact(&mut skip).await;
            }
            0x03 => {
                let mut len = [0u8; 1];
                let _ = stream.read_exact(&mut len).await;
                let mut skip = vec![0u8; len[0] as usize + 2];
                let _ = stream.read_exact(&mut skip).await;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                let _ = stream.read_exact(&mut skip).await;
            }
            _ => {}
        }

        let mut http_req = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n");
        let mut has_ua = false;
        let mut has_accept = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            } else if k.eq_ignore_ascii_case("accept") {
                has_accept = true;
            }
            http_req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_ua {
            http_req.push_str("User-Agent: curl/8.7.1\r\n");
        }
        if !has_accept {
            http_req.push_str("Accept: */*\r\n");
        }
        if !body.is_empty() {
            http_req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        http_req.push_str("Connection: close\r\n\r\n");

        stream
            .write_all(http_req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if !body.is_empty() {
            stream.write_all(body).await.map_err(|e| e.to_string())?;
        }

        let mut resp_buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 1024];
        while resp_buf.len() < 16384 {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => resp_buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        Ok(parse_raw_http_response(&resp_buf))
    })
    .await
    .map_err(|_| "Timeout".to_string())?
}

#[allow(clippy::too_many_arguments)]
pub async fn socks5h_http_get(
    socks_host: &str,
    socks_port: u16,
    target_host: &str,
    target_port: u16,
    path: &str,
    proxy_user: &str,
    proxy_pass: &str,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let resp = socks5h_http_request(
        "GET",
        socks_host,
        socks_port,
        target_host,
        target_port,
        path,
        target_host,
        &[],
        &[],
        proxy_user,
        proxy_pass,
        timeout,
    )
    .await?;
    Ok((resp.status, String::from_utf8_lossy(&resp.body).into_owned()))
}

pub async fn probe_socks5_exit(
    socks_host: &str,
    socks_port: u16,
    proxy_user: &str,
    proxy_pass: &str,
    timeout: Duration,
) -> Result<(String, u64), String> {
    const TARGETS: [(&str, u16, &str); 4] = [
        ("checkip.amazonaws.com", 80, "/"),
        ("icanhazip.com", 80, "/"),
        ("api.ipify.org", 80, "/"),
        ("1.1.1.1", 80, "/cdn-cgi/trace"),
    ];

    let started = Instant::now();
    let mut last_err = String::from("All probe targets failed");
    for (host, port, path) in TARGETS {
        match socks5h_http_get(
            socks_host,
            socks_port,
            host,
            port,
            path,
            proxy_user,
            proxy_pass,
            timeout,
        )
        .await
        {
            Ok((status, body)) => {
                if let Some(ip) = extract_ip_from_http_body(&body) {
                    let ms = started.elapsed().as_millis().max(1) as u64;
                    return Ok((ip, ms));
                }
                last_err = format!("{host} HTTP {status} without IP");
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

pub async fn probe_socks5_for_ninehits(
    socks_host: &str,
    socks_port: u16,
    proxy_user: &str,
    proxy_pass: &str,
    timeout: Duration,
    auth_payload: &[u8],
) -> Result<(String, u64), String> {
    let (exit_ip, _) = probe_socks5_exit(socks_host, socks_port, proxy_user, proxy_pass, timeout).await?;
    let auth_started = Instant::now();

    let sess_resp = socks5h_http_request(
        "GET",
        socks_host,
        socks_port,
        "serv1.apiv4.9hits.com",
        80,
        "/v6/session",
        "serv1.apiv4.9hits.com",
        &[(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
        )],
        &[],
        proxy_user,
        proxy_pass,
        timeout,
    )
    .await
    .map_err(|e| format!("9Hits session: {e}"))?;
    if sess_resp.status == 0 || sess_resp.status == 407 {
        return Err(format!("9Hits session: HTTP {}", sess_resp.status));
    }

    let auth_resp = socks5h_http_request(
        "POST",
        socks_host,
        socks_port,
        "api.9hits.com",
        80,
        "/v6/agent",
        "serv1.api.9hits.com",
        &[
            ("Content-Type", "application/octet-stream"),
            ("Referer", "http://app.9hits.com/"),
            (
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/146.0.0.0 Safari/537.36",
            ),
        ],
        auth_payload,
        proxy_user,
        proxy_pass,
        timeout,
    )
    .await
    .map_err(|e| format!("9Hits auth: {e}"))?;

    if !is_ninehits_auth_ok(&auth_resp) {
        let ct = auth_resp
            .content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        return Err(format!("9Hits auth: HTTP {} {}", auth_resp.status, ct));
    }

    let ms = auth_started.elapsed().as_millis().max(1) as u64;
    Ok((exit_ip, ms))
}

pub async fn fetch_ip_info_batch(ips: &[String]) -> HashMap<String, IpGeoInfo> {
    let mut out = HashMap::new();
    let unique: Vec<String> = ips
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if unique.is_empty() {
        return out;
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    for chunk in unique.chunks(100) {
        let payload: Vec<Value> = chunk
            .iter()
            .map(|ip| serde_json::json!({ "query": ip }))
            .collect();
        let Ok(resp) = client
            .post("http://ip-api.com/batch?fields=query,country,countryCode,isp,org,hosting,mobile,status")
            .json(&payload)
            .send()
            .await
        else {
            continue;
        };
        let Ok(rows) = resp.json::<Vec<Value>>().await else {
            continue;
        };
        for r in rows {
            if r.get("status").and_then(Value::as_str) != Some("success") {
                continue;
            }
            let Some(query) = r.get("query").and_then(Value::as_str) else {
                continue;
            };
            let mobile = r.get("mobile").and_then(Value::as_bool).unwrap_or(false);
            let hosting = r.get("hosting").and_then(Value::as_bool).unwrap_or(false);
            let ip_type = if mobile {
                "Mobile"
            } else if hosting {
                "Hosting/DC"
            } else {
                "Residential"
            };
            let isp = r
                .get("isp")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| r.get("org").and_then(Value::as_str))
                .unwrap_or("Unknown")
                .to_string();
            out.insert(
                query.to_string(),
                IpGeoInfo {
                    country: r.get("country").and_then(Value::as_str).unwrap_or("Unknown").to_string(),
                    country_code: r.get("countryCode").and_then(Value::as_str).unwrap_or("XX").to_string(),
                    isp,
                    ip_type: ip_type.to_string(),
                },
            );
        }
    }
    out
}

pub struct BulkCheckerState {
    pub progress: RwLock<CheckerProgress>,
    pub cancel_flag: AtomicBool,
}

impl BulkCheckerState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            progress: RwLock::new(CheckerProgress::default()),
            cancel_flag: AtomicBool::new(false),
        })
    }

    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
    }
}

async fn flush_progress(
    checker: &BulkCheckerState,
    started_at: Instant,
    all_results: &[BulkCheckItem],
) {
    let elapsed = started_at.elapsed().as_secs_f64().max(0.1);
    let live_cnt = all_results.iter().filter(|r| r.live).count();
    let mut p = checker.progress.write().await;
    p.checked = all_results.len();
    p.live = live_cnt;
    p.dead = all_results.len() - live_cnt;
    p.items_per_sec = (all_results.len() as f64 / elapsed * 10.0).round() / 10.0;
    p.results = all_results.to_vec();
}

pub async fn run_bulk_check(
    checker: Arc<BulkCheckerState>,
    base_dir: std::path::PathBuf,
    items: Vec<ParsedTunnel>,
    timeout_secs: u64,
    concurrency: usize,
    ninehits_check: bool,
) {
    checker.cancel_flag.store(false, Ordering::Relaxed);
    let total = items.len();
    let initial_phase = if ninehits_check {
        "Checking nodes (9Hits v6 auth)...".to_string()
    } else {
        "Checking nodes...".to_string()
    };
    {
        let mut p = checker.progress.write().await;
        *p = CheckerProgress {
            is_running: true,
            total,
            phase: initial_phase,
            ..Default::default()
        };
    }

    if total == 0 {
        let mut p = checker.progress.write().await;
        p.is_running = false;
        p.phase = "Done".to_string();
        return;
    }

    let auth_payload = Arc::new(load_auth_v6_payload(&base_dir));
    let xray_bin = find_binary(&base_dir, "xray");
    let wp_bin = find_binary(&base_dir, "wireproxy");
    let tmp_dir = base_dir.join("runtime_bridges").join("checker_tmp");
    let _ = fs::create_dir_all(&tmp_dir);

    let mut xray_items = Vec::new();
    let mut wg_items = Vec::new();
    for it in items {
        if it.protocol == "WireGuard" {
            wg_items.push(it);
        } else {
            xray_items.push(it);
        }
    }

    let started_at = Instant::now();
    let probe_timeout = Duration::from_secs(timeout_secs.clamp(2, 20));
    let mut all_results: Vec<BulkCheckItem> = Vec::with_capacity(total);

    // Process Xray items in shards of up to 100 ports (ports 22100..23900), keeping shard alive until all probes complete
    if !xray_items.is_empty() {
        if let Some(xb) = xray_bin.as_ref() {
            let shard_size = 100usize;
            let sem = Arc::new(Semaphore::new(concurrency.clamp(1, 600)));
            let mut base_port = 22100u16;

            for (s_idx, chunk) in xray_items.chunks(shard_size).enumerate() {
                if checker.cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                let entries: Vec<(u16, String)> = chunk
                    .iter()
                    .enumerate()
                    .map(|(i, it)| (base_port + i as u16, it.raw_config.clone()))
                    .collect();
                let conf_path = tmp_dir.join(format!("probe_shard_{s_idx}.json"));
                let mut child_opt = None;
                let (valid_entries, _) = build_verified_xray_shard(
                    xb,
                    &conf_path,
                    &entries,
                    "127.0.0.1",
                    "",
                    "",
                );
                if !valid_entries.is_empty() {
                    let mut cmd = Command::new(xb);
                    cmd.args(["run", "-c"])
                        .arg(&conf_path)
                        .env("GOGC", "40")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    #[cfg(windows)]
                    cmd.creation_flags(CREATE_NO_WINDOW);
                    if let Ok(ch) = cmd.spawn() {
                        let _ = wait_port_open("127.0.0.1", valid_entries[0].0, 4).await;
                        child_opt = Some(ch);
                    }
                }

                let mut set = JoinSet::new();
                for (i, item) in chunk.iter().cloned().enumerate() {
                    let port = base_port + i as u16;
                    let sem_c = sem.clone();
                    let checker_c = checker.clone();
                    let payload_c = auth_payload.clone();
                    set.spawn(async move {
                        let _permit = sem_c.acquire_owned().await.ok();
                        if checker_c.cancel_flag.load(Ordering::Relaxed) {
                            return BulkCheckItem {
                                id: item.id,
                                protocol: item.protocol,
                                label: item.label,
                                endpoint: item.endpoint,
                                raw_config: item.raw_config,
                                source_file: item.source_file,
                                error: "Cancelled".to_string(),
                                ..Default::default()
                            };
                        }
                        let probe_res = if ninehits_check {
                            probe_socks5_for_ninehits("127.0.0.1", port, "", "", probe_timeout, &payload_c).await
                        } else {
                            probe_socks5_exit("127.0.0.1", port, "", "", probe_timeout).await
                        };
                        match probe_res {
                            Ok((ip, ms)) => BulkCheckItem {
                                id: item.id,
                                protocol: item.protocol,
                                label: item.label,
                                endpoint: item.endpoint,
                                raw_config: item.raw_config,
                                source_file: item.source_file,
                                live: true,
                                ninehits_stage: if ninehits_check { "9HITS_FULL" } else { "LIVE" }.to_string(),
                                exit_ip: ip,
                                latency_ms: ms,
                                ..Default::default()
                            },
                            Err(e) => BulkCheckItem {
                                id: item.id,
                                protocol: item.protocol,
                                label: item.label,
                                endpoint: item.endpoint,
                                raw_config: item.raw_config,
                                source_file: item.source_file,
                                live: false,
                                ninehits_stage: if ninehits_check { "9HITS_FAIL" } else { "DEAD" }.to_string(),
                                error: e,
                                ..Default::default()
                            },
                        }
                    });
                }

                let mut last_flush = Instant::now();
                let mut since_flush = 0usize;
                while let Some(res) = set.join_next().await {
                    if let Ok(item_res) = res {
                        all_results.push(item_res);
                        since_flush += 1;
                        if since_flush >= 5 || last_flush.elapsed() >= Duration::from_millis(400) {
                            flush_progress(&checker, started_at, &all_results).await;
                            since_flush = 0;
                            last_flush = Instant::now();
                        }
                    }
                }

                if let Some(mut ch) = child_opt {
                    let _ = ch.kill();
                    let _ = ch.wait();
                }
                let _ = fs::remove_file(&conf_path);

                flush_progress(&checker, started_at, &all_results).await;

                base_port += shard_size as u16;
                if base_port > 23700 {
                    base_port = 22100;
                }
            }
        } else {
            for item in xray_items {
                all_results.push(BulkCheckItem {
                    id: item.id,
                    protocol: item.protocol,
                    label: item.label,
                    endpoint: item.endpoint,
                    raw_config: item.raw_config,
                    source_file: item.source_file,
                    error: "xray binary missing".to_string(),
                    ..Default::default()
                });
            }
        }
    }

    // Check WireGuard items using wireproxy
    if !wg_items.is_empty() {
        if let Some(wb) = wp_bin.as_ref() {
            let sem = Arc::new(Semaphore::new(24));
            let mut set = JoinSet::new();
            for (idx, item) in wg_items.into_iter().enumerate() {
                let port = 23800 + (idx % 100) as u16;
                let sem_c = sem.clone();
                let wb_c = wb.clone();
                let tmp_c = tmp_dir.clone();
                let checker_c = checker.clone();
                let payload_c = auth_payload.clone();
                set.spawn(async move {
                    let _permit = sem_c.acquire_owned().await.ok();
                    if checker_c.cancel_flag.load(Ordering::Relaxed) {
                        return BulkCheckItem {
                            id: item.id,
                            protocol: item.protocol,
                            label: item.label,
                            endpoint: item.endpoint,
                            raw_config: item.raw_config,
                            source_file: item.source_file,
                            error: "Cancelled".to_string(),
                            ..Default::default()
                        };
                    }
                    let conf_path = tmp_c.join(format!("wg_probe_{idx}_{port}.conf"));
                    let Some(ini) = build_wireproxy_config(&item.raw_config, port, "127.0.0.1", "", "") else {
                        return BulkCheckItem {
                            id: item.id,
                            protocol: item.protocol,
                            label: item.label,
                            endpoint: item.endpoint,
                            raw_config: item.raw_config,
                            source_file: item.source_file,
                            error: "Invalid WireGuard config".to_string(),
                            ..Default::default()
                        };
                    };
                    let _ = fs::write(&conf_path, ini);
                    let mut cmd = Command::new(&wb_c);
                    cmd.args(["-c"]).arg(&conf_path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
                    #[cfg(windows)]
                    cmd.creation_flags(CREATE_NO_WINDOW);
                    let mut child = match cmd.spawn() {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = fs::remove_file(&conf_path);
                            return BulkCheckItem {
                                id: item.id,
                                protocol: item.protocol,
                                label: item.label,
                                endpoint: item.endpoint,
                                raw_config: item.raw_config,
                                source_file: item.source_file,
                                error: e.to_string(),
                                ..Default::default()
                            };
                        }
                    };
                    let _ = wait_port_open("127.0.0.1", port, 4).await;
                    let res = if ninehits_check {
                        probe_socks5_for_ninehits("127.0.0.1", port, "", "", probe_timeout, &payload_c).await
                    } else {
                        probe_socks5_exit("127.0.0.1", port, "", "", probe_timeout).await
                    };
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = fs::remove_file(&conf_path);
                    match res {
                        Ok((ip, ms)) => BulkCheckItem {
                            id: item.id,
                            protocol: item.protocol,
                            label: item.label,
                            endpoint: item.endpoint,
                            raw_config: item.raw_config,
                            source_file: item.source_file,
                            live: true,
                            ninehits_stage: if ninehits_check { "9HITS_FULL" } else { "LIVE" }.to_string(),
                            exit_ip: ip,
                            latency_ms: ms,
                            ..Default::default()
                        },
                        Err(e) => BulkCheckItem {
                            id: item.id,
                            protocol: item.protocol,
                            label: item.label,
                            endpoint: item.endpoint,
                            raw_config: item.raw_config,
                            source_file: item.source_file,
                            live: false,
                            ninehits_stage: if ninehits_check { "9HITS_FAIL" } else { "DEAD" }.to_string(),
                            error: e,
                            ..Default::default()
                        },
                    }
                });
            }
            let mut last_flush = Instant::now();
            let mut since_flush = 0usize;
            while let Some(res) = set.join_next().await {
                if let Ok(item_res) = res {
                    all_results.push(item_res);
                    since_flush += 1;
                    if since_flush >= 5 || last_flush.elapsed() >= Duration::from_millis(400) {
                        flush_progress(&checker, started_at, &all_results).await;
                        since_flush = 0;
                        last_flush = Instant::now();
                    }
                }
            }
            flush_progress(&checker, started_at, &all_results).await;
        }
    }

    // GeoIP enrichment for all LIVE exit IPs
    {
        let mut p = checker.progress.write().await;
        p.phase = "Enriching GeoIP & Residential classification...".to_string();
    }
    let live_ips: Vec<String> = all_results
        .iter()
        .filter(|r| r.live && !r.exit_ip.is_empty())
        .map(|r| r.exit_ip.clone())
        .collect();
    let geo_map = fetch_ip_info_batch(&live_ips).await;
    for r in &mut all_results {
        if let Some(info) = geo_map.get(&r.exit_ip) {
            r.country = info.country.clone();
            r.country_code = info.country_code.clone();
            r.isp = info.isp.clone();
            r.ip_type = info.ip_type.clone();
        }
    }

    let live_cnt = all_results.iter().filter(|r| r.live).count();
    let res_cnt = all_results
        .iter()
        .filter(|r| r.live && (r.ip_type == "Residential" || r.ip_type == "Mobile"))
        .count();
    let elapsed = started_at.elapsed().as_secs_f64().max(0.1);
    let mut p = checker.progress.write().await;
    p.is_running = false;
    p.checked = all_results.len();
    p.live = live_cnt;
    p.dead = all_results.len() - live_cnt;
    p.residential = res_cnt;
    p.items_per_sec = (all_results.len() as f64 / elapsed * 10.0).round() / 10.0;
    p.phase = "Done".to_string();
    p.results = all_results;
}

pub async fn check_all_active_tunnels(shared: &SharedEngine) -> usize {
    let (targets, bind_host, proxy_user, proxy_pass, timeout_secs, base_dir) = {
        let st = shared.read().await;
        let list: Vec<(String, u16)> = st
            .tunnels
            .iter()
            .filter(|t| t.status != "STOPPED")
            .map(|t| (t.id.clone(), t.assigned_port))
            .collect();
        (
            list,
            st.config.bind_host.clone(),
            st.config.proxy_user.clone(),
            st.config.proxy_pass.clone(),
            st.config.check_timeout_sec,
            st.base_dir.clone(),
        )
    };
    if targets.is_empty() {
        return 0;
    }

    let auth_payload = Arc::new(load_auth_v6_payload(&base_dir));
    let sem = Arc::new(Semaphore::new(200));
    let timeout = Duration::from_secs(timeout_secs.clamp(2, 20));
    let mut handles = Vec::with_capacity(targets.len());

    for (id, port) in targets {
        let sem_c = sem.clone();
        let bh = bind_host.clone();
        let pu = proxy_user.clone();
        let pp = proxy_pass.clone();
        let payload_c = auth_payload.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let res = probe_socks5_for_ninehits(&bh, port, &pu, &pp, timeout, &payload_c).await;
            (id, res)
        }));
    }

    let mut outcomes = HashMap::new();
    let mut ips = Vec::new();
    for h in handles {
        if let Ok((id, res)) = h.await {
            if let Ok((ref ip, _)) = res {
                ips.push(ip.clone());
            }
            outcomes.insert(id, res);
        }
    }

    let geo_map = fetch_ip_info_batch(&ips).await;
    let now = now_unix();
    let mut live_count = 0;

    let mut st = shared.write().await;
    for t in &mut st.tunnels {
        if let Some(res) = outcomes.get(&t.id) {
            t.last_checked = now;
            match res {
                Ok((ip, ms)) => {
                    t.status = "LIVE".to_string();
                    t.exit_ip = ip.clone();
                    t.latency_ms = *ms;
                    t.last_error.clear();
                    if let Some(info) = geo_map.get(ip) {
                        t.country = info.country.clone();
                        t.country_code = info.country_code.clone();
                        t.isp = info.isp.clone();
                        t.ip_type = info.ip_type.clone();
                    }
                    live_count += 1;
                }
                Err(err) => {
                    // ZERO AUTO-OFF: never stop the tunnel process, only update status
                    t.status = "DEAD_UPSTREAM".to_string();
                    t.last_error = err.clone();
                }
            }
        }
    }
    st.save_store();
    st.push_log(format!("[CHECKER] Active port probe: {live_count} LIVE"));
    live_count
}

pub fn bulk_items_to_tunnel_records_selected(
    items: &[BulkCheckItem],
    only_residential: bool,
    selected_ids: Option<&HashSet<String>>,
) -> Vec<TunnelRecord> {
    let filter_ids = selected_ids.filter(|s| !s.is_empty());
    items
        .iter()
        .filter(|i| {
            if let Some(set) = filter_ids {
                i.live && set.contains(&i.id)
            } else {
                i.live
                    && (!only_residential || i.ip_type == "Residential" || i.ip_type == "Mobile")
            }
        })
        .map(|i| TunnelRecord {
            id: i.id.clone(),
            protocol: i.protocol.clone(),
            label: i.label.clone(),
            endpoint: i.endpoint.clone(),
            raw_config: i.raw_config.clone(),
            source_file: i.source_file.clone(),
            assigned_port: 0,
            status: "STOPPED".to_string(),
            exit_ip: i.exit_ip.clone(),
            country: i.country.clone(),
            country_code: i.country_code.clone(),
            isp: i.isp.clone(),
            ip_type: i.ip_type.clone(),
            latency_ms: i.latency_ms,
            last_checked: now_unix(),
            restart_count: 0,
            last_error: String::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ip_from_plain_and_cloudflare_trace() {
        assert_eq!(extract_ip_from_http_body("203.0.113.45\n"), Some("203.0.113.45".into()));
        assert_eq!(
            extract_ip_from_http_body("fl=12f\nip=198.51.100.2\nts=123\n"),
            Some("198.51.100.2".into())
        );
        assert_eq!(extract_ip_from_http_body("<html>429 Too Many Requests</html>"), None);
    }

    #[test]
    fn selected_ids_filters_only_live_selected_items() {
        let items = vec![
            BulkCheckItem {
                id: "live_dc".into(),
                live: true,
                ip_type: "Hosting/DC".into(),
                ..Default::default()
            },
            BulkCheckItem {
                id: "dead_sel".into(),
                live: false,
                ip_type: "Residential".into(),
                ..Default::default()
            },
            BulkCheckItem {
                id: "live_unselected".into(),
                live: true,
                ip_type: "Residential".into(),
                ..Default::default()
            },
        ];
        let mut selected = HashSet::new();
        selected.insert("live_dc".to_string());
        selected.insert("dead_sel".to_string());

        let out = bulk_items_to_tunnel_records_selected(&items, true, Some(&selected));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "live_dc");
    }

    #[test]
    fn parses_raw_http_response_and_validates_ninehits_auth() {
        let ok_raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\n\xde\xad\xbe\xef";
        let ok_resp = parse_raw_http_response(ok_raw);
        assert_eq!(ok_resp.status, 200);
        assert_eq!(ok_resp.content_type, "application/octet-stream");
        assert_eq!(ok_resp.body, vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(is_ninehits_auth_ok(&ok_resp));

        let html_raw = b"HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\n\r\n<html>Blocked</html>";
        let html_resp = parse_raw_http_response(html_raw);
        assert_eq!(html_resp.status, 200);
        assert!(!is_ninehits_auth_ok(&html_resp));

        let not_found_raw = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\n\r\nNot Found";
        let nf_resp = parse_raw_http_response(not_found_raw);
        assert_eq!(nf_resp.status, 404);
        assert!(!is_ninehits_auth_ok(&nf_resp));
    }
}
