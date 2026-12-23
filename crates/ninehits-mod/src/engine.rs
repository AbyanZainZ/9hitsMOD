use crate::config::{save_config, AppConfig};
use crate::parser::{
    build_multiplex_xray_config, build_wireproxy_config, flatten_xray_config_outbounds, ParsedTunnel,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelRecord {
    pub id: String,
    pub protocol: String,
    pub label: String,
    pub endpoint: String,
    pub raw_config: String,
    pub source_file: String,
    pub assigned_port: u16,
    pub status: String, // STOPPED | STARTING | LIVE | DEGRADED | DEAD_UPSTREAM
    pub exit_ip: String,
    pub country: String,
    pub country_code: String,
    pub isp: String,
    pub ip_type: String,
    pub latency_ms: u64,
    pub last_checked: u64,
    pub restart_count: u32,
    pub last_error: String,
}

impl Default for TunnelRecord {
    fn default() -> Self {
        Self {
            id: String::new(),
            protocol: String::new(),
            label: String::new(),
            endpoint: String::new(),
            raw_config: String::new(),
            source_file: String::new(),
            assigned_port: 0,
            status: "STOPPED".to_string(),
            exit_ip: String::new(),
            country: String::new(),
            country_code: String::new(),
            isp: String::new(),
            ip_type: String::new(),
            latency_ms: 0,
            last_checked: 0,
            restart_count: 0,
            last_error: String::new(),
        }
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn is_residential_type(ip_type: &str) -> bool {
    let low = ip_type.to_ascii_lowercase();
    low.contains("residential") || low.contains("mobile")
}

pub fn find_binary(base_dir: &Path, name: &str) -> Option<PathBuf> {
    let candidates = if cfg!(windows) {
        vec![format!("{name}.exe"), name.to_string()]
    } else {
        vec![name.to_string(), format!("{name}.exe")]
    };
    let bin_dir = base_dir.join("bin");
    for c in &candidates {
        let p = bin_dir.join(c);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for c in &candidates {
                let p = dir.join(c);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SystemMetrics {
    pub cpu_percent: Option<f64>,
    pub ram_used_gb: Option<f64>,
    pub ram_total_gb: Option<f64>,
    pub ram_percent: Option<f64>,
    pub ram_avail_mb: Option<f64>,
    pub swap_used_gb: Option<f64>,
    pub swap_total_gb: Option<f64>,
    pub net_rx_mbps: Option<f64>,
    pub net_tx_mbps: Option<f64>,
    pub net_total_gb: Option<f64>,
}

struct MetricsCache {
    last_ts: Option<Instant>,
    #[cfg(target_os = "linux")]
    prev_cpu: Option<(u64, u64)>,
    #[cfg(target_os = "linux")]
    prev_net: Option<(u64, u64, Instant)>,
    cached: SystemMetrics,
}

fn metrics_cache() -> &'static Mutex<MetricsCache> {
    static CACHE: OnceLock<Mutex<MetricsCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(MetricsCache {
            last_ts: None,
            #[cfg(target_os = "linux")]
            prev_cpu: None,
            #[cfg(target_os = "linux")]
            prev_net: None,
            cached: SystemMetrics::default(),
        })
    })
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(target_os = "linux")]
fn read_linux_cpu_ticks() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = parts.filter_map(|s| s.parse::<u64>().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    let total: u64 = vals.iter().sum();
    Some((idle, total))
}

#[cfg(target_os = "linux")]
fn read_linux_net_bytes() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/net/dev").ok()?;
    let mut rx_sum = 0u64;
    let mut tx_sum = 0u64;
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let name = iface.trim();
        if name == "lo" || name.is_empty() {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_sum = rx_sum.saturating_add(cols[0]);
            tx_sum = tx_sum.saturating_add(cols[8]);
        }
    }
    Some((rx_sum, tx_sum))
}

pub fn sample_system_metrics() -> SystemMetrics {
    let Ok(mut state) = metrics_cache().lock() else {
        return SystemMetrics::default();
    };
    let now = Instant::now();
    if let Some(last) = state.last_ts {
        if now.duration_since(last) < Duration::from_millis(1500) {
            return state.cached.clone();
        }
    }

    let mut m = SystemMetrics::default();

    #[cfg(target_os = "linux")]
    {
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            let mut mem_total = 0.0f64;
            let mut mem_avail = 0.0f64;
            let mut swap_total = 0.0f64;
            let mut swap_free = 0.0f64;
            for line in meminfo.lines() {
                let mut sp = line.split_whitespace();
                let key = sp.next().unwrap_or("");
                let kb = sp.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                match key {
                    "MemTotal:" => mem_total = kb,
                    "MemAvailable:" => mem_avail = kb,
                    "SwapTotal:" => swap_total = kb,
                    "SwapFree:" => swap_free = kb,
                    _ => {}
                }
            }
            if mem_total > 0.0 {
                let used = (mem_total - mem_avail).max(0.0);
                m.ram_total_gb = Some(round2(mem_total / (1024.0 * 1024.0)));
                m.ram_used_gb = Some(round2(used / (1024.0 * 1024.0)));
                m.ram_percent = Some(round1((used / mem_total) * 100.0));
                m.ram_avail_mb = Some(round1(mem_avail / 1024.0));
            }
            if swap_total > 0.0 {
                let s_used = (swap_total - swap_free).max(0.0);
                m.swap_total_gb = Some(round1(swap_total / (1024.0 * 1024.0)));
                m.swap_used_gb = Some(round2(s_used / (1024.0 * 1024.0)));
            }
        }

        if let Some((idle, total)) = read_linux_cpu_ticks() {
            if let Some((p_idle, p_total)) = state.prev_cpu {
                let d_total = total.saturating_sub(p_total);
                let d_idle = idle.saturating_sub(p_idle);
                if d_total > 0 {
                    let pct = (1.0 - (d_idle as f64 / d_total as f64)) * 100.0;
                    m.cpu_percent = Some(round1(pct.clamp(0.0, 100.0)));
                }
            }
            state.prev_cpu = Some((idle, total));
        }

        if let Some((rx, tx)) = read_linux_net_bytes() {
            m.net_total_gb = Some(round2((rx.saturating_add(tx) as f64) / (1024.0 * 1024.0 * 1024.0)));
            if let Some((p_rx, p_tx, p_ts)) = state.prev_net {
                let dt = now.duration_since(p_ts).as_secs_f64();
                if dt > 0.2 {
                    let rx_mbps = (rx.saturating_sub(p_rx) as f64 * 8.0) / (dt * 1_000_000.0);
                    let tx_mbps = (tx.saturating_sub(p_tx) as f64 * 8.0) / (dt * 1_000_000.0);
                    m.net_rx_mbps = Some(round2(rx_mbps));
                    m.net_tx_mbps = Some(round2(tx_mbps));
                }
            }
            state.prev_net = Some((rx, tx, now));
        }
    }

    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        let mut st = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
        if ok != 0 && st.ull_total_phys > 0 {
            let total_gb = st.ull_total_phys as f64 / (1024.0 * 1024.0 * 1024.0);
            let used_bytes = st.ull_total_phys.saturating_sub(st.ull_avail_phys);
            let used_gb = used_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            m.ram_total_gb = Some(round2(total_gb));
            m.ram_used_gb = Some(round2(used_gb));
            m.ram_percent = Some(round1((used_gb / total_gb) * 100.0));
            m.ram_avail_mb = Some(round1(st.ull_avail_phys as f64 / (1024.0 * 1024.0)));
        }
    }

    state.last_ts = Some(now);
    state.cached = m.clone();
    m
}

pub fn avail_ram_mb() -> Option<f64> {
    sample_system_metrics().ram_avail_mb
}

pub async fn wait_port_open(host: &str, port: u16, timeout_secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let check_host = if host.is_empty() || host == "0.0.0.0" || host == "::" {
        "127.0.0.1".to_string()
    } else {
        host.to_string()
    };
    while Instant::now() < deadline {
        if tokio::time::timeout(
            Duration::from_millis(500),
            tokio::net::TcpStream::connect((check_host.as_str(), port)),
        )
        .await
        .is_ok_and(|r| r.is_ok())
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    false
}

struct ManagedXrayShard {
    shard_id: String,
    conf_path: PathBuf,
    entries: Vec<(u16, String)>,
    child: Child,
    backoff_idx: usize,
    next_retry_at: Option<Instant>,
}

struct ManagedWireProxy {
    port: u16,
    conf_path: PathBuf,
    raw_config: String,
    child: Child,
    backoff_idx: usize,
    next_retry_at: Option<Instant>,
}

pub struct EngineState {
    pub base_dir: PathBuf,
    pub store_path: PathBuf,
    pub config_path: PathBuf,
    pub work_dir: PathBuf,
    pub config: AppConfig,
    pub tunnels: Vec<TunnelRecord>,
    pub logs: Vec<String>,
    pub desired_running: bool,
    xray_shards: Vec<ManagedXrayShard>,
    wireproxies: HashMap<String, ManagedWireProxy>,
}

pub type SharedEngine = Arc<RwLock<EngineState>>;

impl EngineState {
    pub fn new(base_dir: PathBuf, config_path: PathBuf, store_path: PathBuf, config: AppConfig) -> Self {
        let work_dir = base_dir.join("runtime_bridges");
        let tunnels: Vec<TunnelRecord> = fs::read_to_string(&store_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            base_dir,
            store_path,
            config_path,
            work_dir,
            config,
            tunnels,
            logs: Vec::new(),
            desired_running: false,
            xray_shards: Vec::new(),
            wireproxies: HashMap::new(),
        }
    }

    pub fn push_log(&mut self, msg: impl Into<String>) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{ts}] {}", msg.into()));
        if self.logs.len() > 300 {
            let excess = self.logs.len() - 300;
            self.logs.drain(0..excess);
        }
    }

    pub fn save_store(&self) {
        if let Some(parent) = self.store_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = PathBuf::from(format!("{}.tmp", self.store_path.display()));
        if let Ok(body) = serde_json::to_string_pretty(&self.tunnels) {
            if fs::write(&tmp, body).is_ok() {
                let _ = fs::rename(tmp, &self.store_path);
            }
        }
    }

    pub fn save_cfg(&self) {
        let _ = save_config(&self.config_path, &self.config);
    }

    pub fn next_free_port(&self) -> u16 {
        let used: HashSet<u16> = self.tunnels.iter().map(|t| t.assigned_port).collect();
        let mut p = self.config.start_port.max(1024);
        while used.contains(&p) && p < u16::MAX {
            p += 1;
        }
        p
    }

    pub fn add_tunnels(&mut self, items: Vec<ParsedTunnel>) -> (usize, usize) {
        let mut existing: HashSet<String> = self.tunnels.iter().map(|t| t.id.clone()).collect();
        let mut added = 0;
        let mut skipped = 0;
        for item in items {
            if existing.contains(&item.id) {
                skipped += 1;
                continue;
            }
            let port = self.next_free_port();
            existing.insert(item.id.clone());
            self.tunnels.push(TunnelRecord {
                id: item.id,
                protocol: item.protocol,
                label: item.label,
                endpoint: item.endpoint,
                raw_config: item.raw_config,
                source_file: item.source_file,
                assigned_port: port,
                status: "STOPPED".to_string(),
                ..Default::default()
            });
            added += 1;
        }
        if added > 0 {
            self.save_store();
        }
        (added, skipped)
    }

    pub fn add_live_checked_tunnels(&mut self, items: Vec<TunnelRecord>) -> (usize, usize) {
        let mut existing: HashSet<String> = self.tunnels.iter().map(|t| t.id.clone()).collect();
        let mut added = 0;
        let mut skipped = 0;
        for mut item in items {
            if existing.contains(&item.id) {
                skipped += 1;
                continue;
            }
            item.assigned_port = self.next_free_port();
            item.status = "STOPPED".to_string();
            existing.insert(item.id.clone());
            self.tunnels.push(item);
            added += 1;
        }
        if added > 0 {
            self.save_store();
        }
        (added, skipped)
    }

    pub fn delete_tunnel(&mut self, id: &str) -> bool {
        let before = self.tunnels.len();
        self.tunnels.retain(|t| t.id != id);
        if self.tunnels.len() != before {
            if let Some(mut wp) = self.wireproxies.remove(id) {
                let _ = wp.child.kill();
                let _ = wp.child.wait();
                let _ = fs::remove_file(&wp.conf_path);
            }
            self.save_store();
            return true;
        }
        false
    }

    pub fn clear_dead(&mut self) -> usize {
        let before = self.tunnels.len();
        let dead_ids: Vec<String> = self
            .tunnels
            .iter()
            .filter(|t| t.status == "DEAD_UPSTREAM")
            .map(|t| t.id.clone())
            .collect();
        for id in &dead_ids {
            if let Some(mut wp) = self.wireproxies.remove(id) {
                let _ = wp.child.kill();
                let _ = wp.child.wait();
                let _ = fs::remove_file(&wp.conf_path);
            }
        }
        self.tunnels.retain(|t| t.status != "DEAD_UPSTREAM");
        let removed = before - self.tunnels.len();
        if removed > 0 {
            self.save_store();
        }
        removed
    }

    pub fn clear_unused(&mut self, keep_ports: &HashSet<u16>) -> usize {
        let before = self.tunnels.len();
        let remove_ids: Vec<String> = self
            .tunnels
            .iter()
            .filter(|t| !keep_ports.contains(&t.assigned_port))
            .map(|t| t.id.clone())
            .collect();
        for id in &remove_ids {
            if let Some(mut wp) = self.wireproxies.remove(id) {
                let _ = wp.child.kill();
                let _ = wp.child.wait();
                let _ = fs::remove_file(&wp.conf_path);
            }
        }
        self.tunnels.retain(|t| keep_ports.contains(&t.assigned_port));
        let removed = before - self.tunnels.len();
        if removed > 0 {
            self.save_store();
        }
        removed
    }

    pub fn stop_children_only(&mut self) {
        for mut shard in self.xray_shards.drain(..) {
            let _ = shard.child.kill();
            let _ = shard.child.wait();
            let _ = fs::remove_file(&shard.conf_path);
        }
        for (_id, mut wp) in self.wireproxies.drain() {
            let _ = wp.child.kill();
            let _ = wp.child.wait();
            let _ = fs::remove_file(&wp.conf_path);
        }
        for t in &mut self.tunnels {
            t.status = "STOPPED".to_string();
        }
        self.save_store();
    }

    pub fn active_ports_set(&mut self) -> HashSet<u16> {
        let mut active = HashSet::new();
        for shard in &mut self.xray_shards {
            if let Ok(None) = shard.child.try_wait() {
                for (p, _) in &shard.entries {
                    active.insert(*p);
                }
            }
        }
        for wp in self.wireproxies.values_mut() {
            if let Ok(None) = wp.child.try_wait() {
                active.insert(wp.port);
            }
        }
        active
    }
}

fn spawn_xray_process(xray_bin: &Path, conf_path: &Path) -> std::io::Result<Child> {
    let mut cmd = Command::new(xray_bin);
    cmd.args(["run", "-c"])
        .arg(conf_path)
        .env("GOGC", "40")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.spawn()
}

fn spawn_wireproxy_process(wp_bin: &Path, conf_path: &Path) -> std::io::Result<Child> {
    let mut cmd = Command::new(wp_bin);
    cmd.args(["-c"])
        .arg(conf_path)
        .env("GOGC", "40")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.spawn()
}

pub type ShardEntries = Vec<(u16, String)>;

pub fn filter_shard_entries(
    entries: &[(u16, String)],
    allowed_ports: &HashSet<u16>,
) -> Vec<(u16, String)> {
    entries
        .iter()
        .filter(|(p, _)| allowed_ports.contains(p))
        .cloned()
        .collect()
}

static XRAY_FLAT_SETTINGS: OnceLock<bool> = OnceLock::new();

/// Xray-core >= 26.12 removed `settings.vnext` / `settings.servers` in favor of flat `settings`.
fn xray_uses_flat_settings(xray_bin: &Path) -> bool {
    *XRAY_FLAT_SETTINGS.get_or_init(|| {
        let mut cmd = Command::new(xray_bin);
        cmd.arg("version").stdin(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let Ok(out) = cmd.output() else {
            return false;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        for tok in text.split_whitespace() {
            let parts: Vec<&str> = tok.split('.').collect();
            if parts.len() >= 2 {
                if let (Ok(maj), Ok(min)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                    return maj > 26 || (maj == 26 && min >= 12);
                }
            }
        }
        false
    })
}

/// Validates a multiplexed Xray config with `xray run -test -c` and quarantines any
/// individual `tag out-<port>` rejected by Xray so one bad node never poisons a shard.
pub fn build_verified_xray_shard(
    xray_bin: &Path,
    conf_path: &Path,
    entries: &[(u16, String)],
    bind_host: &str,
    proxy_user: &str,
    proxy_pass: &str,
) -> (ShardEntries, ShardEntries) {
    let mut working = entries.to_vec();
    let mut rejected = Vec::new();
    let mut force_flat = xray_uses_flat_settings(xray_bin);

    for _ in 0..entries.len().max(1) {
        if working.is_empty() {
            break;
        }
        let Some(mut json_cfg) =
            build_multiplex_xray_config(&working, bind_host, proxy_user, proxy_pass)
        else {
            break;
        };
        if force_flat {
            flatten_xray_config_outbounds(&mut json_cfg);
        }
        if fs::write(conf_path, serde_json::to_string(&json_cfg).unwrap_or_default()).is_err() {
            break;
        }
        let mut cmd = Command::new(xray_bin);
        cmd.args(["run", "-test", "-c"])
            .arg(conf_path)
            .stdin(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let Ok(out) = cmd.output() else {
            break;
        };
        if out.status.success() {
            return (working, rejected);
        }
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !force_flat && combined.contains("migrated to flat") {
            force_flat = true;
            continue;
        }
        let mut bad_port: Option<u16> = None;
        if let Some(pos) = combined.find("tag out-") {
            let digits: String = combined[pos + 8..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            bad_port = digits.parse::<u16>().ok();
        }
        let Some(port) = bad_port else {
            break;
        };
        let reason = combined
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("Xray config rejected")
            .trim()
            .to_string();
        let before = working.len();
        working.retain(|(p, _)| *p != port);
        if working.len() == before {
            break;
        }
        rejected.push((port, reason));
    }

    (working, rejected)
}

pub async fn start_all_tunnels(shared: &SharedEngine) -> Result<usize, String> {
    let (base_dir, work_dir, cfg, tunnels) = {
        let mut st = shared.write().await;
        st.stop_children_only();
        st.desired_running = true;
        st.config.tunnels_auto_resume = true;
        st.save_cfg();
        let _ = fs::create_dir_all(&st.work_dir);
        for t in &mut st.tunnels {
            t.status = "STARTING".to_string();
            t.last_error.clear();
        }
        st.save_store();
        (st.base_dir.clone(), st.work_dir.clone(), st.config.clone(), st.tunnels.clone())
    };

    if tunnels.is_empty() {
        return Ok(0);
    }

    let xray_bin = find_binary(&base_dir, "xray");
    let wp_bin = find_binary(&base_dir, "wireproxy");

    let mut xray_entries: Vec<(u16, String)> = Vec::new();
    let mut wg_items: Vec<TunnelRecord> = Vec::new();
    for t in tunnels {
        if t.protocol == "WireGuard" {
            wg_items.push(t);
        } else {
            xray_entries.push((t.assigned_port, t.raw_config));
        }
    }

    let shard_cap = cfg.max_xray_per_shard.clamp(1, 250);
    let mut started_ports: HashSet<u16> = HashSet::new();
    let mut new_shards: Vec<ManagedXrayShard> = Vec::new();
    let mut new_wps: HashMap<String, ManagedWireProxy> = HashMap::new();

    if !xray_entries.is_empty() {
        let Some(xb) = xray_bin.as_ref() else {
            let mut st = shared.write().await;
            st.push_log("[ERROR] xray binary missing in bin/");
            return Err("xray binary not found in bin/".to_string());
        };
        for (idx, chunk) in xray_entries.chunks(shard_cap).enumerate() {
            if let Some(avail) = avail_ram_mb() {
                if avail < cfg.ram_guard_min_mb as f64 {
                    let mut st = shared.write().await;
                    st.push_log(format!(
                        "[RAM GUARD] Available RAM {avail:.0} MB < {} MB, stopping staging",
                        cfg.ram_guard_min_mb
                    ));
                    break;
                }
            }
            let shard_id = format!("{}", idx + 1);
            let conf_path = work_dir.join(format!("xray_shard_{shard_id}.json"));
            let (valid_chunk, rejected) = build_verified_xray_shard(
                xb,
                &conf_path,
                chunk,
                &cfg.bind_host,
                &cfg.proxy_user,
                &cfg.proxy_pass,
            );
            if !rejected.is_empty() {
                let mut st = shared.write().await;
                for (p, rsn) in &rejected {
                    st.push_log(format!("[XRAY] Quarantined port {p}: {rsn}"));
                }
            }
            if valid_chunk.is_empty() {
                continue;
            }
            match spawn_xray_process(xb, &conf_path) {
                Ok(child) => {
                    let first_port = valid_chunk[0].0;
                    let bound = wait_port_open(&cfg.bind_host, first_port, 5).await;
                    if bound {
                        for (p, _) in &valid_chunk {
                            started_ports.insert(*p);
                        }
                    }
                    new_shards.push(ManagedXrayShard {
                        shard_id,
                        conf_path,
                        entries: valid_chunk,
                        child,
                        backoff_idx: 0,
                        next_retry_at: None,
                    });
                }
                Err(e) => {
                    let mut st = shared.write().await;
                    st.push_log(format!("[XRAY] Spawn error shard {shard_id}: {e}"));
                }
            }
            tokio::time::sleep(Duration::from_millis(cfg.stage_batch_delay_ms)).await;
        }
    }

    if !wg_items.is_empty() {
        if let Some(wb) = wp_bin.as_ref() {
            for (idx, item) in wg_items.into_iter().enumerate() {
                if let Some(avail) = avail_ram_mb() {
                    if avail < cfg.ram_guard_min_mb as f64 {
                        break;
                    }
                }
                let conf_path = work_dir.join(format!("wg_{}.conf", item.assigned_port));
                let Some(ini) = build_wireproxy_config(
                    &item.raw_config,
                    item.assigned_port,
                    &cfg.bind_host,
                    &cfg.proxy_user,
                    &cfg.proxy_pass,
                ) else {
                    continue;
                };
                if fs::write(&conf_path, ini).is_err() {
                    continue;
                }
                if let Ok(child) = spawn_wireproxy_process(wb, &conf_path) {
                    if wait_port_open(&cfg.bind_host, item.assigned_port, 5).await {
                        started_ports.insert(item.assigned_port);
                    }
                    new_wps.insert(
                        item.id.clone(),
                        ManagedWireProxy {
                            port: item.assigned_port,
                            conf_path,
                            raw_config: item.raw_config,
                            child,
                            backoff_idx: 0,
                            next_retry_at: None,
                        },
                    );
                }
                if (idx + 1) % cfg.stage_batch_size.max(1) == 0 {
                    tokio::time::sleep(Duration::from_millis(cfg.stage_batch_delay_ms)).await;
                }
            }
        } else {
            let mut st = shared.write().await;
            st.push_log("[WARN] wireproxy binary missing; WireGuard tunnels skipped");
        }
    }

    let count = started_ports.len();
    {
        let mut st = shared.write().await;
        st.xray_shards = new_shards;
        st.wireproxies = new_wps;
        for t in &mut st.tunnels {
            if started_ports.contains(&t.assigned_port) {
                if t.status == "STARTING" || t.status == "STOPPED" {
                    t.status = if t.exit_ip.is_empty() {
                        "LIVE".to_string()
                    } else {
                        t.status.clone()
                    };
                    if t.status == "STARTING" {
                        t.status = "LIVE".to_string();
                    }
                }
            } else {
                t.status = "DEGRADED".to_string();
                t.last_error = "Local port did not bind".to_string();
            }
        }
        st.save_store();
        st.push_log(format!("[ENGINE] Started {count} local SOCKS5 ports"));
    }
    Ok(count)
}

async fn spawn_incremental_tunnels(
    shared: &SharedEngine,
    base_dir: &Path,
    work_dir: &Path,
    cfg: &AppConfig,
    missing: Vec<TunnelRecord>,
    log_fn: impl FnOnce(usize) -> String,
) -> Result<usize, String> {
    let missing_ports: HashSet<u16> = missing.iter().map(|t| t.assigned_port).collect();
    let xray_bin = find_binary(base_dir, "xray");
    let wp_bin = find_binary(base_dir, "wireproxy");

    let mut xray_entries: Vec<(u16, String)> = Vec::new();
    let mut wg_items: Vec<TunnelRecord> = Vec::new();
    for t in missing {
        if t.protocol == "WireGuard" {
            wg_items.push(t);
        } else {
            xray_entries.push((t.assigned_port, t.raw_config));
        }
    }

    let shard_cap = cfg.max_xray_per_shard.clamp(1, 250);
    let mut started_ports: HashSet<u16> = HashSet::new();
    let mut new_shards: Vec<ManagedXrayShard> = Vec::new();
    let mut new_wps: HashMap<String, ManagedWireProxy> = HashMap::new();

    if !xray_entries.is_empty() {
        let Some(xb) = xray_bin.as_ref() else {
            let mut st = shared.write().await;
            st.push_log("[ERROR] xray binary missing in bin/");
            return Err("xray binary not found in bin/".to_string());
        };
        for (idx, chunk) in xray_entries.chunks(shard_cap).enumerate() {
            if let Some(avail) = avail_ram_mb() {
                if avail < cfg.ram_guard_min_mb as f64 {
                    let mut st = shared.write().await;
                    st.push_log(format!(
                        "[RAM GUARD] Available RAM {avail:.0} MB < {} MB, stopping staging",
                        cfg.ram_guard_min_mb
                    ));
                    break;
                }
            }
            let shard_id = format!("hot_{}_{}", now_unix(), idx + 1);
            let conf_path = work_dir.join(format!("xray_shard_{shard_id}.json"));
            let (valid_chunk, rejected) = build_verified_xray_shard(
                xb,
                &conf_path,
                chunk,
                &cfg.bind_host,
                &cfg.proxy_user,
                &cfg.proxy_pass,
            );
            if !rejected.is_empty() {
                let mut st = shared.write().await;
                for (p, rsn) in &rejected {
                    st.push_log(format!("[XRAY] Quarantined port {p}: {rsn}"));
                }
            }
            if valid_chunk.is_empty() {
                continue;
            }
            match spawn_xray_process(xb, &conf_path) {
                Ok(child) => {
                    let first_port = valid_chunk[0].0;
                    if wait_port_open(&cfg.bind_host, first_port, 5).await {
                        for (p, _) in &valid_chunk {
                            started_ports.insert(*p);
                        }
                    }
                    new_shards.push(ManagedXrayShard {
                        shard_id,
                        conf_path,
                        entries: valid_chunk,
                        child,
                        backoff_idx: 0,
                        next_retry_at: None,
                    });
                }
                Err(e) => {
                    let mut st = shared.write().await;
                    st.push_log(format!("[XRAY] Spawn error shard {shard_id}: {e}"));
                }
            }
            tokio::time::sleep(Duration::from_millis(cfg.stage_batch_delay_ms)).await;
        }
    }

    if !wg_items.is_empty() {
        if let Some(wb) = wp_bin.as_ref() {
            for (idx, item) in wg_items.into_iter().enumerate() {
                if let Some(avail) = avail_ram_mb() {
                    if avail < cfg.ram_guard_min_mb as f64 {
                        break;
                    }
                }
                let conf_path = work_dir.join(format!("wg_{}.conf", item.assigned_port));
                let Some(ini) = build_wireproxy_config(
                    &item.raw_config,
                    item.assigned_port,
                    &cfg.bind_host,
                    &cfg.proxy_user,
                    &cfg.proxy_pass,
                ) else {
                    continue;
                };
                if fs::write(&conf_path, ini).is_err() {
                    continue;
                }
                if let Ok(child) = spawn_wireproxy_process(wb, &conf_path) {
                    if wait_port_open(&cfg.bind_host, item.assigned_port, 5).await {
                        started_ports.insert(item.assigned_port);
                    }
                    new_wps.insert(
                        item.id.clone(),
                        ManagedWireProxy {
                            port: item.assigned_port,
                            conf_path,
                            raw_config: item.raw_config,
                            child,
                            backoff_idx: 0,
                            next_retry_at: None,
                        },
                    );
                }
                if (idx + 1) % cfg.stage_batch_size.max(1) == 0 {
                    tokio::time::sleep(Duration::from_millis(cfg.stage_batch_delay_ms)).await;
                }
            }
        } else {
            let mut st = shared.write().await;
            st.push_log("[WARN] wireproxy binary missing; WireGuard tunnels skipped");
        }
    }

    let count = started_ports.len();
    {
        let mut st = shared.write().await;
        st.xray_shards.extend(new_shards);
        st.wireproxies.extend(new_wps);
        for t in &mut st.tunnels {
            if !missing_ports.contains(&t.assigned_port) {
                continue;
            }
            if started_ports.contains(&t.assigned_port) {
                t.status = "LIVE".to_string();
                t.last_error.clear();
            } else {
                t.status = "DEGRADED".to_string();
                t.last_error = "Local port did not bind".to_string();
            }
        }
        st.save_store();
        st.push_log(log_fn(count));
    }
    Ok(count)
}

pub async fn start_missing_tunnels(shared: &SharedEngine) -> Result<usize, String> {
    let (base_dir, work_dir, cfg, missing) = {
        let mut st = shared.write().await;
        let active = st.active_ports_set();
        let missing: Vec<TunnelRecord> = st
            .tunnels
            .iter()
            .filter(|t| !active.contains(&t.assigned_port))
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(0);
        }
        st.desired_running = true;
        st.config.tunnels_auto_resume = true;
        st.save_cfg();
        let _ = fs::create_dir_all(&st.work_dir);
        let missing_ports: HashSet<u16> = missing.iter().map(|t| t.assigned_port).collect();
        for t in &mut st.tunnels {
            if missing_ports.contains(&t.assigned_port) {
                t.status = "STARTING".to_string();
                t.last_error.clear();
            }
        }
        st.save_store();
        (st.base_dir.clone(), st.work_dir.clone(), st.config.clone(), missing)
    };

    spawn_incremental_tunnels(shared, &base_dir, &work_dir, &cfg, missing, |count| {
        format!("[ENGINE] Hot-started {count} new local SOCKS5 port(s)")
    })
    .await
}

pub async fn reconcile_xray_shards(shared: &SharedEngine) -> usize {
    let (base_dir, cfg, to_respawn, pruned_ports) = {
        let mut st = shared.write().await;
        let allowed_ports: HashSet<u16> = st
            .tunnels
            .iter()
            .filter(|t| t.status != "STOPPED" && t.protocol != "WireGuard")
            .map(|t| t.assigned_port)
            .collect();

        let old_shards = std::mem::take(&mut st.xray_shards);
        let mut kept_shards = Vec::with_capacity(old_shards.len());
        let mut to_respawn: Vec<(String, PathBuf, ShardEntries)> = Vec::new();
        let mut pruned_ports = 0usize;

        for mut shard in old_shards {
            let kept = filter_shard_entries(&shard.entries, &allowed_ports);
            if kept.len() == shard.entries.len() {
                kept_shards.push(shard);
                continue;
            }
            let _ = shard.child.kill();
            let _ = shard.child.wait();
            let _ = fs::remove_file(&shard.conf_path);
            pruned_ports += shard.entries.len().saturating_sub(kept.len());
            if !kept.is_empty() {
                to_respawn.push((shard.shard_id, shard.conf_path, kept));
            }
        }
        st.xray_shards = kept_shards;

        if to_respawn.is_empty() {
            if pruned_ports > 0 {
                st.push_log(format!(
                    "[ENGINE] Reconciled Xray shards: closed {pruned_ports} orphan/stopped port(s)"
                ));
            }
            return pruned_ports;
        }
        (st.base_dir.clone(), st.config.clone(), to_respawn, pruned_ports)
    };

    let xray_bin = find_binary(&base_dir, "xray");
    let mut respawned: Vec<ManagedXrayShard> = Vec::new();
    let mut log_msgs: Vec<String> = Vec::new();

    if let Some(xb) = xray_bin.as_ref() {
        for (shard_id, conf_path, kept) in to_respawn {
            let (valid_chunk, rejected) = build_verified_xray_shard(
                xb,
                &conf_path,
                &kept,
                &cfg.bind_host,
                &cfg.proxy_user,
                &cfg.proxy_pass,
            );
            for (p, rsn) in &rejected {
                log_msgs.push(format!("[XRAY] Quarantined port {p}: {rsn}"));
            }
            if valid_chunk.is_empty() {
                continue;
            }
            match spawn_xray_process(xb, &conf_path) {
                Ok(child) => {
                    let first_port = valid_chunk[0].0;
                    let _ = wait_port_open(&cfg.bind_host, first_port, 5).await;
                    respawned.push(ManagedXrayShard {
                        shard_id,
                        conf_path,
                        entries: valid_chunk,
                        child,
                        backoff_idx: 0,
                        next_retry_at: None,
                    });
                }
                Err(e) => {
                    log_msgs.push(format!("[XRAY] Spawn error shard {shard_id}: {e}"));
                }
            }
        }
    } else {
        log_msgs.push("[ERROR] xray binary missing in bin/ during reconcile".to_string());
    }

    let mut st = shared.write().await;
    st.xray_shards.extend(respawned);
    for msg in log_msgs {
        st.push_log(msg);
    }
    if pruned_ports > 0 {
        st.push_log(format!(
            "[ENGINE] Reconciled Xray shards: closed {pruned_ports} orphan/stopped port(s)"
        ));
    }
    pruned_ports
}

pub async fn start_tunnels_by_ids(shared: &SharedEngine, ids: &[String]) -> Result<usize, String> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    if id_set.is_empty() {
        return Ok(0);
    }

    let (base_dir, work_dir, cfg, missing, already_live) = {
        let mut st = shared.write().await;
        let active = st.active_ports_set();
        let mut missing: Vec<TunnelRecord> = Vec::new();
        let mut already_live = 0usize;
        let mut store_dirty = false;

        for t in &mut st.tunnels {
            if !id_set.contains(t.id.as_str()) {
                continue;
            }
            if active.contains(&t.assigned_port) {
                already_live += 1;
                if t.status != "LIVE" || !t.last_error.is_empty() {
                    t.status = "LIVE".to_string();
                    t.last_error.clear();
                    store_dirty = true;
                }
            } else {
                missing.push(t.clone());
            }
        }

        if missing.is_empty() {
            if store_dirty {
                st.save_store();
            }
            return Ok(already_live);
        }

        st.desired_running = true;
        st.config.tunnels_auto_resume = true;
        st.save_cfg();
        let _ = fs::create_dir_all(&st.work_dir);
        let missing_ports: HashSet<u16> = missing.iter().map(|t| t.assigned_port).collect();
        for t in &mut st.tunnels {
            if missing_ports.contains(&t.assigned_port) {
                t.status = "STARTING".to_string();
                t.last_error.clear();
            }
        }
        st.save_store();
        (
            st.base_dir.clone(),
            st.work_dir.clone(),
            st.config.clone(),
            missing,
            already_live,
        )
    };

    let started = spawn_incremental_tunnels(shared, &base_dir, &work_dir, &cfg, missing, |n| {
        format!("[ENGINE] Started {} selected tunnel(s)", already_live + n)
    })
    .await?;
    Ok(already_live + started)
}

pub async fn stop_tunnels_by_ids(shared: &SharedEngine, ids: &[String]) -> Result<usize, String> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    if id_set.is_empty() {
        return Ok(0);
    }

    let count = {
        let mut st = shared.write().await;
        let mut matched_ids: Vec<String> = Vec::new();
        for t in &mut st.tunnels {
            if id_set.contains(t.id.as_str()) {
                t.status = "STOPPED".to_string();
                t.last_error.clear();
                matched_ids.push(t.id.clone());
            }
        }
        for id in &matched_ids {
            if let Some(mut wp) = st.wireproxies.remove(id) {
                let _ = wp.child.kill();
                let _ = wp.child.wait();
                let _ = fs::remove_file(&wp.conf_path);
            }
        }
        if !matched_ids.is_empty() {
            st.save_store();
        }
        matched_ids.len()
    };

    reconcile_xray_shards(shared).await;
    {
        let mut st = shared.write().await;
        st.push_log(format!("[ENGINE] Stopped {count} tunnel(s)"));
    }
    Ok(count)
}

pub async fn delete_tunnels_by_ids(shared: &SharedEngine, ids: &[String]) -> Result<usize, String> {
    let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
    if id_set.is_empty() {
        return Ok(0);
    }

    let count = {
        let mut st = shared.write().await;
        for id in &id_set {
            if let Some(mut wp) = st.wireproxies.remove(*id) {
                let _ = wp.child.kill();
                let _ = wp.child.wait();
                let _ = fs::remove_file(&wp.conf_path);
            }
        }
        let before = st.tunnels.len();
        st.tunnels.retain(|t| !id_set.contains(t.id.as_str()));
        let removed = before.saturating_sub(st.tunnels.len());
        if removed > 0 {
            st.save_store();
        }
        removed
    };

    reconcile_xray_shards(shared).await;
    {
        let mut st = shared.write().await;
        st.push_log(format!("[ENGINE] Deleted {count} tunnel(s)"));
    }
    Ok(count)
}

pub async fn start_single_tunnel(shared: &SharedEngine, tunnel_id: &str) -> Result<u16, String> {
    let (base_dir, work_dir, cfg, tunnel) = {
        let mut st = shared.write().await;
        let active = st.active_ports_set();
        let Some(pos) = st.tunnels.iter().position(|t| t.id == tunnel_id) else {
            return Err(format!("Tunnel not found: {tunnel_id}"));
        };
        let port = st.tunnels[pos].assigned_port;
        if active.contains(&port) {
            st.tunnels[pos].status = "LIVE".to_string();
            st.tunnels[pos].last_error.clear();
            st.save_store();
            return Ok(port);
        }
        st.desired_running = true;
        st.config.tunnels_auto_resume = true;
        st.save_cfg();
        let _ = fs::create_dir_all(&st.work_dir);
        st.tunnels[pos].status = "STARTING".to_string();
        st.tunnels[pos].last_error.clear();
        let t = st.tunnels[pos].clone();
        st.save_store();
        (st.base_dir.clone(), st.work_dir.clone(), st.config.clone(), t)
    };

    let port = tunnel.assigned_port;
    if tunnel.protocol == "WireGuard" {
        let Some(wb) = find_binary(&base_dir, "wireproxy") else {
            let mut st = shared.write().await;
            if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.status = "DEGRADED".to_string();
                t.last_error = "wireproxy binary missing".to_string();
            }
            st.save_store();
            return Err("wireproxy binary not found in bin/".to_string());
        };
        let conf_path = work_dir.join(format!("wg_{port}.conf"));
        let Some(ini) = build_wireproxy_config(
            &tunnel.raw_config,
            port,
            &cfg.bind_host,
            &cfg.proxy_user,
            &cfg.proxy_pass,
        ) else {
            let mut st = shared.write().await;
            if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.status = "DEGRADED".to_string();
                t.last_error = "Invalid WireGuard config".to_string();
            }
            st.save_store();
            return Err("Invalid WireGuard config".to_string());
        };
        if let Err(e) = fs::write(&conf_path, ini) {
            return Err(format!("Failed to write wireproxy config: {e}"));
        }
        let mut child = spawn_wireproxy_process(&wb, &conf_path)
            .map_err(|e| format!("Wireproxy spawn failed: {e}"))?;
        let bound = wait_port_open(&cfg.bind_host, port, 5).await;
        let mut st = shared.write().await;
        if bound {
            st.wireproxies.insert(
                tunnel.id.clone(),
                ManagedWireProxy {
                    port,
                    conf_path,
                    raw_config: tunnel.raw_config,
                    child,
                    backoff_idx: 0,
                    next_retry_at: None,
                },
            );
            if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
                t.status = "LIVE".to_string();
                t.last_error.clear();
            }
            st.save_store();
            st.push_log(format!("[ENGINE] Started single WireGuard port :{port}"));
            return Ok(port);
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(&conf_path);
        if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
            t.status = "DEGRADED".to_string();
            t.last_error = "Local port did not bind".to_string();
        }
        st.save_store();
        return Err("Local port did not bind".to_string());
    }

    let Some(xb) = find_binary(&base_dir, "xray") else {
        let mut st = shared.write().await;
        if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
            t.status = "DEGRADED".to_string();
            t.last_error = "xray binary missing".to_string();
        }
        st.save_store();
        return Err("xray binary not found in bin/".to_string());
    };

    let shard_id = format!("one_{port}_{}", now_unix());
    let conf_path = work_dir.join(format!("xray_shard_{shard_id}.json"));
    let entries = vec![(port, tunnel.raw_config)];
    let (valid_chunk, rejected) = build_verified_xray_shard(
        &xb,
        &conf_path,
        &entries,
        &cfg.bind_host,
        &cfg.proxy_user,
        &cfg.proxy_pass,
    );
    if valid_chunk.is_empty() {
        let reason = rejected
            .first()
            .map(|(_, r)| r.clone())
            .unwrap_or_else(|| "Xray config rejected".to_string());
        let mut st = shared.write().await;
        if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
            t.status = "DEGRADED".to_string();
            t.last_error = reason.clone();
        }
        st.save_store();
        return Err(reason);
    }

    let mut child = spawn_xray_process(&xb, &conf_path).map_err(|e| format!("Xray spawn failed: {e}"))?;
    let bound = wait_port_open(&cfg.bind_host, port, 5).await;
    let mut st = shared.write().await;
    if bound {
        st.xray_shards.push(ManagedXrayShard {
            shard_id,
            conf_path,
            entries: valid_chunk,
            child,
            backoff_idx: 0,
            next_retry_at: None,
        });
        if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
            t.status = "LIVE".to_string();
            t.last_error.clear();
        }
        st.save_store();
        st.push_log(format!("[ENGINE] Started single tunnel port :{port}"));
        return Ok(port);
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(&conf_path);
    if let Some(t) = st.tunnels.iter_mut().find(|t| t.id == tunnel_id) {
        t.status = "DEGRADED".to_string();
        t.last_error = "Local port did not bind".to_string();
    }
    st.save_store();
    Err("Local port did not bind".to_string())
}

pub async fn stop_all_tunnels(shared: &SharedEngine) {
    let mut st = shared.write().await;
    st.desired_running = false;
    st.config.tunnels_auto_resume = false;
    st.save_cfg();
    st.stop_children_only();
    st.push_log("[ENGINE] Stopped all tunnels");
}

pub async fn supervisor_tick(shared: &SharedEngine) {
    const BACKOFFS: [u64; 3] = [5, 15, 30];
    let (base_dir, bind_host, proxy_user, proxy_pass) = {
        let st = shared.read().await;
        if !st.desired_running {
            return;
        }
        (
            st.base_dir.clone(),
            st.config.bind_host.clone(),
            st.config.proxy_user.clone(),
            st.config.proxy_pass.clone(),
        )
    };

    let xray_bin = find_binary(&base_dir, "xray");
    let wp_bin = find_binary(&base_dir, "wireproxy");

    let mut st = shared.write().await;
    if !st.desired_running {
        return;
    }

    let mut restarted_ports: Vec<u16> = Vec::new();
    let mut log_msgs: Vec<String> = Vec::new();

    if let Some(xb) = xray_bin.as_ref() {
        for shard in &mut st.xray_shards {
            let exited = matches!(shard.child.try_wait(), Ok(Some(_)) | Err(_));
            if !exited {
                shard.backoff_idx = 0;
                shard.next_retry_at = None;
                continue;
            }
            let now = Instant::now();
            if let Some(wait_until) = shard.next_retry_at {
                if now < wait_until {
                    continue;
                }
            }
            if let Some(mut json_cfg) =
                build_multiplex_xray_config(&shard.entries, &bind_host, &proxy_user, &proxy_pass)
            {
                if xray_uses_flat_settings(xb) {
                    flatten_xray_config_outbounds(&mut json_cfg);
                }
                let _ = fs::write(
                    &shard.conf_path,
                    serde_json::to_string(&json_cfg).unwrap_or_default(),
                );
            }
            match spawn_xray_process(xb, &shard.conf_path) {
                Ok(new_child) => {
                    shard.child = new_child;
                    let delay = BACKOFFS[shard.backoff_idx.min(BACKOFFS.len() - 1)];
                    shard.backoff_idx = (shard.backoff_idx + 1).min(BACKOFFS.len() - 1);
                    shard.next_retry_at = Some(now + Duration::from_secs(delay));
                    for (p, _) in &shard.entries {
                        restarted_ports.push(*p);
                    }
                    log_msgs.push(format!(
                        "[SUPERVISOR] Respawned Xray shard {} ({} ports)",
                        shard.shard_id,
                        shard.entries.len()
                    ));
                }
                Err(e) => {
                    let delay = BACKOFFS[shard.backoff_idx.min(BACKOFFS.len() - 1)];
                    shard.next_retry_at = Some(now + Duration::from_secs(delay));
                    log_msgs.push(format!(
                        "[SUPERVISOR] Failed respawning Xray shard {}: {e}",
                        shard.shard_id
                    ));
                }
            }
        }
    }

    if let Some(wb) = wp_bin.as_ref() {
        for wp in st.wireproxies.values_mut() {
            let exited = matches!(wp.child.try_wait(), Ok(Some(_)) | Err(_));
            if !exited {
                wp.backoff_idx = 0;
                wp.next_retry_at = None;
                continue;
            }
            let now = Instant::now();
            if let Some(wait_until) = wp.next_retry_at {
                if now < wait_until {
                    continue;
                }
            }
            if let Some(ini) =
                build_wireproxy_config(&wp.raw_config, wp.port, &bind_host, &proxy_user, &proxy_pass)
            {
                let _ = fs::write(&wp.conf_path, ini);
            }
            if let Ok(new_child) = spawn_wireproxy_process(wb, &wp.conf_path) {
                wp.child = new_child;
                let delay = BACKOFFS[wp.backoff_idx.min(BACKOFFS.len() - 1)];
                wp.backoff_idx = (wp.backoff_idx + 1).min(BACKOFFS.len() - 1);
                wp.next_retry_at = Some(now + Duration::from_secs(delay));
                restarted_ports.push(wp.port);
                log_msgs.push(format!("[SUPERVISOR] Respawned WireProxy :{}", wp.port));
            }
        }
    }

    if !restarted_ports.is_empty() {
        let set: HashSet<u16> = restarted_ports.into_iter().collect();
        for t in &mut st.tunnels {
            if set.contains(&t.assigned_port) {
                t.restart_count += 1;
            }
        }
        st.save_store();
    }
    for m in log_msgs {
        st.push_log(m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_shard_entries_keeps_allowed_and_drops_orphans() {
        let entries = vec![
            (10801, "vless://a".to_string()),
            (10802, "vless://b".to_string()),
            (10803, "vmess://c".to_string()),
            (10804, "trojan://d".to_string()),
        ];
        let allowed: HashSet<u16> = [10801, 10803].into_iter().collect();

        let kept = filter_shard_entries(&entries, &allowed);
        assert_eq!(
            kept,
            vec![
                (10801, "vless://a".to_string()),
                (10803, "vmess://c".to_string()),
            ]
        );

        let empty_allowed = HashSet::new();
        assert!(filter_shard_entries(&entries, &empty_allowed).is_empty());
    }
}
