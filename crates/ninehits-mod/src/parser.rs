use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;
use url::Url;

const MAX_ARCHIVE_DEPTH: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedTunnel {
    pub id: String,
    pub protocol: String,   // WireGuard | VLESS | VMess | Trojan | Shadowsocks | Hysteria2 | HTTP | SOCKS5
    pub label: String,
    pub endpoint: String,
    pub raw_config: String,
    pub source_file: String,
}

pub fn decode_b64_str(val: &str) -> Option<String> {
    let mut s = val.trim().replace('-', "+").replace('_', "/");
    if s.is_empty() {
        return None;
    }
    let rem = s.len() % 4;
    if rem != 0 {
        s.push_str(&"=".repeat(4 - rem));
    }
    let bytes = general_purpose::STANDARD.decode(&s).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn make_fingerprint(protocol: &str, endpoint: &str, secret: &str) -> String {
    let mut hasher = Sha1::new();
    let raw = format!(
        "{}|{}|{}",
        protocol.trim().to_lowercase(),
        endpoint.trim().to_lowercase(),
        secret.trim()
    );
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn decode_component(s: &str) -> String {
    // Decode %XX sequences without turning '+' into space (important for base64/passwords)
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            let key = decode_component(k).trim().to_string();
            let val = decode_component(v).trim().to_string();
            if !key.is_empty() {
                map.entry(key).or_insert(val);
            }
        }
    }
    map
}

fn json_val_to_u16(v: Option<&Value>, default: u16) -> u16 {
    match v {
        Some(Value::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()).unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(default),
        _ => default,
    }
}

fn json_val_to_i64(v: Option<&Value>, default: i64) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(default),
        _ => default,
    }
}

fn is_truthy(v: Option<&String>) -> bool {
    matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn is_private_or_local_host(host: &str) -> bool {
    let low = host.trim().to_ascii_lowercase();
    if low == "localhost" || low.ends_with(".local") || low.ends_with(".internal") {
        return true;
    }
    if let Ok(ip) = low.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        };
    }
    false
}

fn split_host_port(hostport: &str) -> Option<(String, u16)> {
    let hp = hostport.trim();
    if let Some(stripped) = hp.strip_prefix('[') {
        let (h, p) = stripped.split_once("]:")?;
        let port = p.trim().parse::<u16>().ok()?;
        if h.is_empty() || port == 0 {
            return None;
        }
        return Some((h.to_string(), port));
    }
    let (h, p) = hp.rsplit_once(':')?;
    let port = p.trim().parse::<u16>().ok()?;
    if h.is_empty() || port == 0 {
        return None;
    }
    Some((h.to_string(), port))
}

pub fn sanitize_wireguard_ini(raw_ini: &str) -> Option<(String, String, String)> {
    let norm = raw_ini.replace("\r\n", "\n").replace('\r', "\n");
    let mut section = "";
    let mut iface_lines: Vec<String> = Vec::new();
    let mut peer_lines: Vec<String> = Vec::new();
    let mut private_key = String::new();
    let mut public_key = String::new();
    let mut endpoint = String::new();
    let mut has_keepalive = false;

    for raw_line in norm.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let low = line.to_ascii_lowercase();
        if low.starts_with('[') {
            section = match low.as_str() {
                "[interface]" => "interface",
                "[peer]" => "peer",
                _ => "other",
            };
            continue;
        }
        if section != "interface" && section != "peer" {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let key_low = key.to_ascii_lowercase();
        if matches!(
            key_low.as_str(),
            "preup" | "postup" | "predown" | "postdown" | "table" | "saveconfig"
        ) {
            continue;
        }

        if section == "interface" {
            if key_low == "privatekey" {
                private_key = val.to_string();
            }
            iface_lines.push(format!("{key} = {val}"));
        } else {
            if key_low == "publickey" {
                public_key = val.to_string();
            } else if key_low == "endpoint" {
                endpoint = val.to_string();
            } else if key_low == "persistentkeepalive" {
                has_keepalive = true;
            }
            peer_lines.push(format!("{key} = {val}"));
        }
    }

    if private_key.is_empty() || public_key.is_empty() || endpoint.is_empty() {
        return None;
    }
    if !has_keepalive {
        peer_lines.push("PersistentKeepalive = 25".to_string());
    }

    let full = format!(
        "[Interface]\n{}\n\n[Peer]\n{}\n",
        iface_lines.join("\n"),
        peer_lines.join("\n")
    );
    Some((full, endpoint, private_key))
}

pub fn parse_xray_outbound(uri: &str, tag: &str) -> Option<Value> {
    let raw = uri.trim();
    if raw.is_empty() {
        return None;
    }
    let low = raw.to_ascii_lowercase();

    if low.starts_with("http://") || low.starts_with("https://") {
        let u = Url::parse(raw).ok()?;
        let host = u.host_str()?.to_string();
        let port = u.port_or_known_default()?;
        let mut server = json!({ "address": host, "port": port });
        let user = decode_component(u.username());
        let pwd = decode_component(u.password().unwrap_or(""));
        if !user.is_empty() || !pwd.is_empty() {
            server["users"] = json!([{ "user": user, "pass": pwd }]);
        }
        let mut obj = json!({
            "tag": tag,
            "protocol": "http",
            "settings": { "servers": [server] }
        });
        if low.starts_with("https://") {
            obj["streamSettings"] = json!({ "security": "tls" });
        }
        return Some(obj);
    }

    if low.starts_with("socks5://") || low.starts_with("socks5h://") || low.starts_with("socks://") {
        let norm = if low.starts_with("socks5h://") {
            format!("socks5://{}", &raw[10..])
        } else {
            raw.to_string()
        };
        let u = Url::parse(&norm).ok()?;
        let host = u.host_str()?.to_string();
        let port = u.port().unwrap_or(1080);
        let mut server = json!({ "address": host, "port": port });
        let user = decode_component(u.username());
        let pwd = decode_component(u.password().unwrap_or(""));
        if !user.is_empty() || !pwd.is_empty() {
            server["users"] = json!([{ "user": user, "pass": pwd }]);
        }
        return Some(json!({
            "tag": tag,
            "protocol": "socks",
            "settings": { "servers": [server] }
        }));
    }

    if low.starts_with("vmess://") {
        let b64_part = raw[8..].split('#').next().unwrap_or("");
        let decoded = decode_b64_str(b64_part)?;
        let cfg: Value = serde_json::from_str(&decoded).ok()?;
        let host = cfg.get("add").and_then(Value::as_str)?.trim().to_string();
        let port = json_val_to_u16(cfg.get("port"), 0);
        let uid = cfg.get("id").and_then(Value::as_str)?.trim().to_string();
        if host.is_empty() || port == 0 || uid.is_empty() {
            return None;
        }
        let aid = json_val_to_i64(cfg.get("aid"), 0);
        let scy = cfg
            .get("scy")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("auto");
        let net = cfg
            .get("net")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        let tls = cfg
            .get("tls")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let sni = cfg
            .get("sni")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| cfg.get("host").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_string();
        let ws_host = cfg.get("host").and_then(Value::as_str).unwrap_or("").trim();
        let path = cfg
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("/");

        let mut stream = json!({ "network": net });
        match net.as_str() {
            "ws" => {
                let mut ws_s = json!({ "path": path });
                if !ws_host.is_empty() {
                    ws_s["headers"] = json!({ "Host": ws_host });
                }
                stream["wsSettings"] = ws_s;
            }
            "grpc" => {
                let svc = cfg.get("path").and_then(Value::as_str).unwrap_or("");
                stream["grpcSettings"] = json!({ "serviceName": svc });
            }
            "h2" | "http" => {
                stream["httpSettings"] = json!({ "path": path });
            }
            "httpupgrade" => {
                let mut hp = json!({ "path": path });
                if !ws_host.is_empty() {
                    hp["host"] = json!(ws_host);
                }
                stream["httpupgradeSettings"] = hp;
            }
            "xhttp" | "splithttp" => {
                let mut xh = json!({ "path": path });
                if !ws_host.is_empty() {
                    xh["host"] = json!(ws_host);
                }
                stream["splithttpSettings"] = xh;
            }
            _ => {}
        }

        if tls == "tls" {
            stream["security"] = json!("tls");
            let mut tls_set = serde_json::Map::new();
            if !sni.is_empty() {
                tls_set.insert("serverName".into(), json!(sni));
            }
            if let Some(fp) = cfg.get("fp").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                tls_set.insert("fingerprint".into(), json!(fp.trim()));
            }
            if !tls_set.is_empty() {
                stream["tlsSettings"] = Value::Object(tls_set);
            }
        }

        return Some(json!({
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": port,
                    "users": [{
                        "id": uid,
                        "alterId": aid,
                        "security": scy
                    }]
                }]
            },
            "streamSettings": stream
        }));
    }

    if low.starts_with("vless://") {
        let u = Url::parse(raw).ok()?;
        let host = u.host_str()?.to_string();
        let port = u.port().unwrap_or(443);
        let uid = decode_component(u.username());
        if host.is_empty() || uid.is_empty() {
            return None;
        }
        let q = parse_query_map(u.query().unwrap_or(""));
        let net = q
            .get("type")
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "tcp".to_string());
        let sec = q
            .get("security")
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "none".to_string());
        let enc = q
            .get("encryption")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| "none".to_string());

        if sec == "none" && enc.eq_ignore_ascii_case("none") && !is_private_or_local_host(&host) {
            return None;
        }

        let mut user_obj = json!({ "id": uid, "encryption": enc });
        if let Some(flow) = q.get("flow").filter(|s| !s.is_empty()) {
            if matches!(net.as_str(), "tcp" | "raw" | "kcp") && matches!(sec.as_str(), "tls" | "reality") {
                user_obj["flow"] = json!(flow);
            }
        }

        let mut stream = json!({ "network": net });
        let path_val = q.get("path").filter(|s| !s.is_empty()).map(String::as_str).unwrap_or("/");
        let host_hdr = q.get("host").map(String::as_str).unwrap_or("");
        match net.as_str() {
            "ws" => {
                let mut ws_s = json!({ "path": path_val });
                if !host_hdr.is_empty() {
                    ws_s["headers"] = json!({ "Host": host_hdr });
                }
                stream["wsSettings"] = ws_s;
            }
            "grpc" => {
                let svc = q
                    .get("serviceName")
                    .or_else(|| q.get("path"))
                    .map(String::as_str)
                    .unwrap_or("");
                stream["grpcSettings"] = json!({ "serviceName": svc });
            }
            "httpupgrade" => {
                let mut hp = json!({ "path": path_val });
                if !host_hdr.is_empty() {
                    hp["host"] = json!(host_hdr);
                }
                stream["httpupgradeSettings"] = hp;
            }
            "xhttp" | "splithttp" => {
                let mut xh = json!({ "path": path_val });
                if !host_hdr.is_empty() {
                    xh["host"] = json!(host_hdr);
                }
                stream["splithttpSettings"] = xh;
            }
            "h2" | "http" => {
                stream["httpSettings"] = json!({ "path": path_val });
            }
            _ => {}
        }

        let sni = q
            .get("sni")
            .filter(|s| !s.is_empty())
            .or_else(|| q.get("host").filter(|s| !s.is_empty()))
            .map(String::as_str)
            .unwrap_or("");
        let fp = q.get("fp").map(String::as_str).unwrap_or("");

        if sec == "tls" {
            stream["security"] = json!("tls");
            let mut tls_s = serde_json::Map::new();
            if !sni.is_empty() {
                tls_s.insert("serverName".into(), json!(sni));
            }
            if !fp.is_empty() {
                tls_s.insert("fingerprint".into(), json!(fp));
            }
            if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
                let list: Vec<&str> = alpn.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
                if !list.is_empty() {
                    tls_s.insert("alpn".into(), json!(list));
                }
            }
            if is_truthy(q.get("allowInsecure")) || is_truthy(q.get("insecure")) {
                tls_s.insert("allowInsecure".into(), json!(true));
            }
            if !tls_s.is_empty() {
                stream["tlsSettings"] = Value::Object(tls_s);
            }
        } else if sec == "reality" {
            stream["security"] = json!("reality");
            let mut real_s = json!({
                "serverName": if sni.is_empty() { host.as_str() } else { sni },
                "fingerprint": if fp.is_empty() { "chrome" } else { fp },
                "publicKey": q.get("pbk").map(String::as_str).unwrap_or(""),
                "shortId": q.get("sid").map(String::as_str).unwrap_or("")
            });
            if let Some(spx) = q.get("spx").filter(|s| !s.is_empty()) {
                real_s["spiderX"] = json!(spx);
            }
            stream["realitySettings"] = real_s;
        }

        return Some(json!({
            "tag": tag,
            "protocol": "vless",
            "settings": { "vnext": [{ "address": host, "port": port, "users": [user_obj] }] },
            "streamSettings": stream
        }));
    }

    if low.starts_with("trojan://") {
        let u = Url::parse(raw).ok()?;
        let host = u.host_str()?.to_string();
        let port = u.port().unwrap_or(443);
        let pwd = decode_component(u.username());
        if host.is_empty() || pwd.is_empty() {
            return None;
        }
        let q = parse_query_map(u.query().unwrap_or(""));
        let net = q
            .get("type")
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "tcp".to_string());
        let sec = q
            .get("security")
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "tls".to_string());

        if sec == "none" && !is_private_or_local_host(&host) {
            return None;
        }

        let mut stream = json!({ "network": net });
        let path_val = q.get("path").filter(|s| !s.is_empty()).map(String::as_str).unwrap_or("/");
        let host_hdr = q.get("host").map(String::as_str).unwrap_or("");
        if net == "ws" {
            let mut ws_s = json!({ "path": path_val });
            if !host_hdr.is_empty() {
                ws_s["headers"] = json!({ "Host": host_hdr });
            }
            stream["wsSettings"] = ws_s;
        } else if net == "grpc" {
            let svc = q.get("serviceName").or_else(|| q.get("path")).map(String::as_str).unwrap_or("");
            stream["grpcSettings"] = json!({ "serviceName": svc });
        } else if net == "httpupgrade" {
            let mut hp = json!({ "path": path_val });
            if !host_hdr.is_empty() {
                hp["host"] = json!(host_hdr);
            }
            stream["httpupgradeSettings"] = hp;
        }

        if sec == "tls" || sec == "reality" {
            stream["security"] = json!(sec);
            let sni = q
                .get("sni")
                .filter(|s| !s.is_empty())
                .or_else(|| q.get("peer").filter(|s| !s.is_empty()))
                .map(String::as_str)
                .unwrap_or(host.as_str());
            let fp = q.get("fp").filter(|s| !s.is_empty()).map(String::as_str).unwrap_or("");
            if sec == "tls" {
                let mut tls_s = json!({ "serverName": sni });
                if !fp.is_empty() {
                    tls_s["fingerprint"] = json!(fp);
                }
                if is_truthy(q.get("allowInsecure")) || is_truthy(q.get("insecure")) {
                    tls_s["allowInsecure"] = json!(true);
                }
                stream["tlsSettings"] = tls_s;
            } else {
                stream["realitySettings"] = json!({
                    "serverName": sni,
                    "fingerprint": if fp.is_empty() { "chrome" } else { fp },
                    "publicKey": q.get("pbk").map(String::as_str).unwrap_or(""),
                    "shortId": q.get("sid").map(String::as_str).unwrap_or("")
                });
            }
        }

        return Some(json!({
            "tag": tag,
            "protocol": "trojan",
            "settings": { "servers": [{ "address": host, "port": port, "password": pwd }] },
            "streamSettings": stream
        }));
    }

    if low.starts_with("ss://") {
        let before_frag = raw[5..].split('#').next().unwrap_or("");
        let (body, query_part) = before_frag.split_once('?').unwrap_or((before_frag, ""));
        let (method, pwd, host, port) = if let Some((userinfo, hostport)) = body.rsplit_once('@') {
            let (m, p) = if let Some((m, p)) = userinfo.split_once(':') {
                (decode_component(m), decode_component(p))
            } else {
                let dec = decode_b64_str(&decode_component(userinfo))?;
                let (m, p) = dec.split_once(':')?;
                (m.to_string(), p.to_string())
            };
            let (h, pt) = split_host_port(hostport)?;
            (m, p, h, pt)
        } else {
            let dec = decode_b64_str(body)?;
            let (userinfo, hostport) = dec.rsplit_once('@')?;
            let (m, p) = userinfo.split_once(':')?;
            let (h, pt) = split_host_port(hostport)?;
            (m.to_string(), p.to_string(), h, pt)
        };

        let method = method.trim().to_ascii_lowercase();
        let host = host.trim().to_string();
        if host.is_empty() || method.is_empty() || pwd.is_empty() || port == 0 {
            return None;
        }
        if !matches!(
            method.as_str(),
            "aes-128-gcm"
                | "aes-256-gcm"
                | "chacha20-poly1305"
                | "chacha20-ietf-poly1305"
                | "xchacha20-poly1305"
                | "xchacha20-ietf-poly1305"
                | "2022-blake3-aes-128-gcm"
                | "2022-blake3-aes-256-gcm"
                | "2022-blake3-chacha20-poly1305"
        ) {
            return None;
        }
        let mut obj = json!({
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": { "servers": [{ "address": host, "port": port, "method": method, "password": pwd }] }
        });
        let q = parse_query_map(query_part);
        if let Some(plugin) = q.get("plugin") {
            let p_low = plugin.to_ascii_lowercase();
            if p_low.contains("v2ray-plugin") && p_low.contains("mode=websocket") {
                let mut ws_path = "/";
                let mut ws_host = "";
                let mut use_tls = false;
                for seg in plugin.split(';') {
                    let s = seg.trim();
                    if s.eq_ignore_ascii_case("tls") {
                        use_tls = true;
                    } else if let Some(v) = s.strip_prefix("path=") {
                        ws_path = v;
                    } else if let Some(v) = s.strip_prefix("host=") {
                        ws_host = v;
                    }
                }
                let mut stream = json!({ "network": "ws", "wsSettings": { "path": ws_path } });
                if !ws_host.is_empty() {
                    stream["wsSettings"]["headers"] = json!({ "Host": ws_host });
                }
                if use_tls {
                    stream["security"] = json!("tls");
                    if !ws_host.is_empty() {
                        stream["tlsSettings"] = json!({ "serverName": ws_host });
                    }
                }
                obj["streamSettings"] = stream;
            }
        }
        return Some(obj);
    }

    if low.starts_with("hysteria2://") || low.starts_with("hy2://") {
        let norm = if low.starts_with("hy2://") {
            format!("hysteria2://{}", &raw[6..])
        } else {
            raw.to_string()
        };
        let u = Url::parse(&norm).ok().or_else(|| {
            // Handle port-hopping syntax like host:443-8443 by normalizing to first port
            let after_scheme = &norm[12..];
            let (auth_host, rest) = match after_scheme.find(['?', '#']) {
                Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
                None => (after_scheme, ""),
            };
            if let Some((auth, hp)) = auth_host.rsplit_once('@') {
                if let Some((h, pr)) = hp.rsplit_once(':') {
                    let first_p = pr.split(['-', ',']).next().unwrap_or("443");
                    return Url::parse(&format!("hysteria2://{auth}@{h}:{first_p}{rest}")).ok();
                }
            }
            None
        })?;
        let host = u.host_str()?.trim().to_string();
        let user = decode_component(u.username());
        let auth = match u.password() {
            Some(p) => format!("{user}:{}", decode_component(p)),
            None => user,
        };
        if host.is_empty() || auth.is_empty() {
            return None;
        }
        let port = u.port().unwrap_or(443);
        let q = parse_query_map(u.query().unwrap_or(""));

        let sni = q.get("sni").or_else(|| q.get("peer")).map(String::as_str).unwrap_or("").trim();
        let pcs = q.get("pcs").or_else(|| q.get("pinSHA256")).or_else(|| q.get("pinsha256")).map(String::as_str).unwrap_or("").trim();
        let vcn = q.get("vcn").map(String::as_str).unwrap_or("").trim();
        let obfs = q.get("obfs").map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
        let obfs_pwd = q.get("obfs-password").map(String::as_str).unwrap_or("");
        if !obfs.is_empty() && obfs != "none" && obfs != "salamander" {
            return None;
        }
        if obfs == "salamander" && obfs_pwd.is_empty() {
            return None;
        }

        let mut tls_s = serde_json::Map::new();
        if !sni.is_empty() {
            tls_s.insert("serverName".into(), json!(sni));
        }
        if !pcs.is_empty() {
            tls_s.insert("pinnedPeerCertSha256".into(), json!(pcs));
        }
        if !vcn.is_empty() {
            tls_s.insert("verifyPeerCertByName".into(), json!(vcn));
        }
        if is_truthy(q.get("insecure")) || is_truthy(q.get("allowInsecure")) {
            tls_s.insert("allowInsecure".into(), json!(true));
        }

        let mut hy_s = json!({ "version": 2, "auth": auth });
        if let Some(up_v) = q.get("upmbps").or_else(|| q.get("up")).map(String::as_str).filter(|s| !s.trim().is_empty()) {
            let t = up_v.trim();
            hy_s["up"] = json!(if t.chars().all(|c| c.is_ascii_digit()) { format!("{t} Mbps") } else { t.to_string() });
        }
        if let Some(dn_v) = q.get("downmbps").or_else(|| q.get("down")).map(String::as_str).filter(|s| !s.trim().is_empty()) {
            let t = dn_v.trim();
            hy_s["down"] = json!(if t.chars().all(|c| c.is_ascii_digit()) { format!("{t} Mbps") } else { t.to_string() });
        }

        let mut stream = json!({
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": hy_s
        });
        if !tls_s.is_empty() {
            stream["tlsSettings"] = Value::Object(tls_s);
        }
        if obfs == "salamander" {
            stream["finalmask"] = json!({
                "udp": [{ "type": "salamander", "settings": { "password": obfs_pwd } }]
            });
        }

        return Some(json!({
            "tag": tag,
            "protocol": "hysteria",
            "settings": { "version": 2, "address": host, "port": port },
            "streamSettings": stream
        }));
    }

    None
}

pub fn build_wireproxy_config(
    raw_config: &str,
    local_socks_port: u16,
    bind_host: &str,
    proxy_user: &str,
    proxy_pass: &str,
) -> Option<String> {
    let (norm_ini, _, _) = sanitize_wireguard_ini(raw_config)?;
    let mut socks = format!("\n[Socks5]\nBindAddress = {bind_host}:{local_socks_port}\n");
    if !proxy_user.is_empty() && !proxy_pass.is_empty() {
        socks.push_str(&format!("Username = {proxy_user}\nPassword = {proxy_pass}\n"));
    }
    Some(format!("{norm_ini}{socks}"))
}

/// Flattens legacy `settings.vnext` / `settings.servers` outbound objects to the flat
/// `settings` layout required by Xray-core >= 26.12.22.
pub fn flatten_xray_outbound_settings(out: &mut Value) {
    let Some(settings) = out.get_mut("settings").and_then(Value::as_object_mut) else {
        return;
    };
    let first_entry = settings
        .remove("vnext")
        .or_else(|| settings.remove("servers"))
        .and_then(|v| v.as_array().and_then(|arr| arr.first().cloned()));
    let Some(Value::Object(mut entry)) = first_entry else {
        return;
    };
    if let Some(Value::Array(users)) = entry.remove("users") {
        if let Some(Value::Object(user)) = users.into_iter().next() {
            for (k, v) in user {
                entry.entry(k).or_insert(v);
            }
        }
    }
    for (k, v) in entry {
        settings.insert(k, v);
    }
}

pub fn flatten_xray_config_outbounds(cfg: &mut Value) {
    if let Some(outbounds) = cfg.get_mut("outbounds").and_then(Value::as_array_mut) {
        for out in outbounds {
            flatten_xray_outbound_settings(out);
        }
    }
}

pub fn build_multiplex_xray_config(
    entries: &[(u16, String)],
    bind_host: &str,
    proxy_user: &str,
    proxy_pass: &str,
) -> Option<Value> {
    let mut inbounds = Vec::with_capacity(entries.len());
    let mut outbounds = Vec::with_capacity(entries.len());
    let mut rules = Vec::with_capacity(entries.len());
    let use_auth = !proxy_user.is_empty() && !proxy_pass.is_empty();

    for (port, uri) in entries {
        let out_tag = format!("out-{port}");
        let in_tag = format!("in-{port}");
        let Some(out) = parse_xray_outbound(uri, &out_tag) else {
            continue;
        };
        let ib_settings = if use_auth {
            json!({
                "udp": true,
                "auth": "password",
                "accounts": [{ "user": proxy_user, "pass": proxy_pass }]
            })
        } else {
            json!({ "udp": true, "auth": "noauth" })
        };
        inbounds.push(json!({
            "tag": in_tag,
            "listen": bind_host,
            "port": port,
            "protocol": "socks",
            "settings": ib_settings
        }));
        outbounds.push(out);
        rules.push(json!({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": out_tag
        }));
    }

    if inbounds.is_empty() {
        return None;
    }

    Some(json!({
        "log": { "loglevel": "none" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules }
    }))
}

fn parse_wireguard_uri(uri: &str, source_file: &str) -> Option<ParsedTunnel> {
    let u = Url::parse(uri.trim()).ok()?;
    let host = u.host_str()?.to_string();
    let port = u.port().unwrap_or(51820);
    let priv_key = decode_component(u.username());
    let q = parse_query_map(u.query().unwrap_or(""));
    let pub_key = q.get("publickey").or_else(|| q.get("pubkey")).cloned().unwrap_or_default();
    if priv_key.is_empty() || pub_key.is_empty() {
        return None;
    }
    let address = q.get("address").cloned().unwrap_or_else(|| "10.14.0.2/16".to_string());
    let mtu = q.get("mtu").cloned().unwrap_or_else(|| "1280".to_string());
    let dns = q.get("dns").cloned().unwrap_or_default();
    let mut ini = format!("[Interface]\nPrivateKey = {priv_key}\nAddress = {address}\nMTU = {mtu}\n");
    if !dns.is_empty() {
        ini.push_str(&format!("DNS = {dns}\n"));
    }
    let endpoint = format!("{host}:{port}");
    ini.push_str(&format!(
        "\n[Peer]\nPublicKey = {pub_key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}\nPersistentKeepalive = 25\n"
    ));
    let label = u.fragment().map(decode_component).filter(|s| !s.is_empty()).unwrap_or_else(|| endpoint.clone());
    Some(ParsedTunnel {
        id: make_fingerprint("wireguard", &endpoint, &priv_key),
        protocol: "WireGuard".to_string(),
        label,
        endpoint,
        raw_config: ini,
        source_file: source_file.to_string(),
    })
}

fn parse_single_uri_line(line: &str, source_file: &str) -> Option<ParsedTunnel> {
    let s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let low = s.to_ascii_lowercase();

    if low.starts_with("wireguard://") || low.starts_with("wg://") {
        let norm = if low.starts_with("wg://") {
            format!("wireguard://{}", &s[5..])
        } else {
            s.to_string()
        };
        return parse_wireguard_uri(&norm, source_file);
    }

    if low.starts_with("vless://")
        || low.starts_with("vmess://")
        || low.starts_with("trojan://")
        || low.starts_with("ss://")
        || low.starts_with("hysteria2://")
        || low.starts_with("hy2://")
        || low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("socks5://")
        || low.starts_with("socks5h://")
        || low.starts_with("socks://")
    {
        let out = parse_xray_outbound(s, "probe")?;
        let proto_raw = out.get("protocol").and_then(Value::as_str).unwrap_or("");
        let (protocol, endpoint, secret) = match proto_raw {
            "vless" => {
                let v = &out["settings"]["vnext"][0];
                let ep = format!("{}:{}", v["address"].as_str().unwrap_or(""), v["port"].as_u64().unwrap_or(0));
                let sec = v["users"][0]["id"].as_str().unwrap_or("").to_string();
                ("VLESS", ep, sec)
            }
            "vmess" => {
                let v = &out["settings"]["vnext"][0];
                let ep = format!("{}:{}", v["address"].as_str().unwrap_or(""), v["port"].as_u64().unwrap_or(0));
                let sec = v["users"][0]["id"].as_str().unwrap_or("").to_string();
                ("VMess", ep, sec)
            }
            "trojan" => {
                let srv = &out["settings"]["servers"][0];
                let ep = format!("{}:{}", srv["address"].as_str().unwrap_or(""), srv["port"].as_u64().unwrap_or(0));
                let sec = srv["password"].as_str().unwrap_or("").to_string();
                ("Trojan", ep, sec)
            }
            "shadowsocks" => {
                let srv = &out["settings"]["servers"][0];
                let ep = format!("{}:{}", srv["address"].as_str().unwrap_or(""), srv["port"].as_u64().unwrap_or(0));
                let sec = format!("{}:{}", srv["method"].as_str().unwrap_or(""), srv["password"].as_str().unwrap_or(""));
                ("Shadowsocks", ep, sec)
            }
            "hysteria" => {
                let st = &out["settings"];
                let ep = format!("{}:{}", st["address"].as_str().unwrap_or(""), st["port"].as_u64().unwrap_or(0));
                let sec = out["streamSettings"]["hysteriaSettings"]["auth"].as_str().unwrap_or("").to_string();
                ("Hysteria2", ep, sec)
            }
            "http" => {
                let srv = &out["settings"]["servers"][0];
                let ep = format!("{}:{}", srv["address"].as_str().unwrap_or(""), srv["port"].as_u64().unwrap_or(0));
                let sec = srv["users"][0]["user"].as_str().unwrap_or("").to_string();
                ("HTTP", ep, sec)
            }
            "socks" => {
                let srv = &out["settings"]["servers"][0];
                let ep = format!("{}:{}", srv["address"].as_str().unwrap_or(""), srv["port"].as_u64().unwrap_or(0));
                let sec = srv["users"][0]["user"].as_str().unwrap_or("").to_string();
                ("SOCKS5", ep, sec)
            }
            _ => return None,
        };
        let label = s
            .split('#')
            .nth(1)
            .map(decode_component)
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| endpoint.clone());
        return Some(ParsedTunnel {
            id: make_fingerprint(protocol, &endpoint, &secret),
            protocol: protocol.to_string(),
            label,
            endpoint,
            raw_config: s.to_string(),
            source_file: source_file.to_string(),
        });
    }

    // Strict IPv4:port[:user:pass] or socks5;ip:port;user;pass
    let parts: Vec<&str> = if s.contains(';') {
        s.split(';').map(str::trim).collect()
    } else {
        s.split(':').map(str::trim).collect()
    };

    if parts.len() == 2 {
        if let (Ok(_ip), Ok(port)) = (parts[0].parse::<Ipv4Addr>(), parts[1].parse::<u16>()) {
            if port > 0 {
                let uri = format!("http://{}:{}", parts[0], port);
                let ep = format!("{}:{}", parts[0], port);
                return Some(ParsedTunnel {
                    id: make_fingerprint("HTTP", &ep, ""),
                    protocol: "HTTP".to_string(),
                    label: ep.clone(),
                    endpoint: ep,
                    raw_config: uri,
                    source_file: source_file.to_string(),
                });
            }
        }
    } else if parts.len() == 4 {
        if let (Ok(_ip), Ok(port)) = (parts[0].parse::<Ipv4Addr>(), parts[1].parse::<u16>()) {
            if port > 0 {
                let ep = format!("{}:{}", parts[0], port);
                let uri = format!("http://{}:{}@{}:{}", parts[2], parts[3], parts[0], port);
                return Some(ParsedTunnel {
                    id: make_fingerprint("HTTP", &ep, parts[2]),
                    protocol: "HTTP".to_string(),
                    label: ep.clone(),
                    endpoint: ep,
                    raw_config: uri,
                    source_file: source_file.to_string(),
                });
            }
        }
    }

    None
}

pub fn parse_text_content(content: &str, source_file: &str) -> Vec<ParsedTunnel> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let norm = content.replace("\r\n", "\n").replace('\r', "\n");

    // 1. JSON Surfshark / array detection
    let trimmed = norm.trim();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let items = if let Some(arr) = val.as_array() {
                arr.clone()
            } else {
                vec![val]
            };
            for obj in items {
                let pub_k = obj.get("pubKey").or_else(|| obj.get("pubkey")).and_then(Value::as_str).unwrap_or("");
                let priv_k = obj.get("private_key").or_else(|| obj.get("privateKey")).and_then(Value::as_str).unwrap_or("");
                let host = obj.get("connectionName").or_else(|| obj.get("endpoint")).or_else(|| obj.get("host")).and_then(Value::as_str).unwrap_or("");
                if !pub_k.is_empty() && !priv_k.is_empty() && !host.is_empty() {
                    let ep = if host.contains(':') { host.to_string() } else { format!("{host}:51820") };
                    let ini = format!(
                        "[Interface]\nPrivateKey = {priv_k}\nAddress = 10.14.0.2/16\nMTU = 1280\n\n[Peer]\nPublicKey = {pub_k}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {ep}\nPersistentKeepalive = 25\n"
                    );
                    let id = make_fingerprint("WireGuard", &ep, priv_k);
                    if seen.insert(id.clone()) {
                        results.push(ParsedTunnel {
                            id,
                            protocol: "WireGuard".to_string(),
                            label: ep.clone(),
                            endpoint: ep,
                            raw_config: ini,
                            source_file: source_file.to_string(),
                        });
                    }
                }
            }
            if !results.is_empty() {
                return results;
            }
        }
    }

    // 2. Separate WireGuard INI blocks from URI/proxy lines
    let mut wg_block: Vec<String> = Vec::new();
    let mut in_wg = false;
    let mut other_lines: Vec<&str> = Vec::new();

    let flush_wg = |block: &mut Vec<String>, out: &mut Vec<ParsedTunnel>, seen: &mut HashSet<String>| {
        if block.is_empty() {
            return;
        }
        let raw_ini = block.join("\n");
        block.clear();
        if let Some((clean_ini, ep, priv_k)) = sanitize_wireguard_ini(&raw_ini) {
            let id = make_fingerprint("WireGuard", &ep, &priv_k);
            if seen.insert(id.clone()) {
                out.push(ParsedTunnel {
                    id,
                    protocol: "WireGuard".to_string(),
                    label: ep.clone(),
                    endpoint: ep,
                    raw_config: clean_ini,
                    source_file: source_file.to_string(),
                });
            }
        }
    };

    for line in norm.lines() {
        let s = line.trim();
        let low = s.to_ascii_lowercase();
        if low == "[interface]" {
            flush_wg(&mut wg_block, &mut results, &mut seen);
            in_wg = true;
            wg_block.push(s.to_string());
            continue;
        }
        if in_wg {
            if low.contains("://") && !low.starts_with('#') {
                flush_wg(&mut wg_block, &mut results, &mut seen);
                in_wg = false;
                other_lines.push(s);
            } else {
                wg_block.push(line.to_string());
            }
        } else {
            other_lines.push(s);
        }
    }
    flush_wg(&mut wg_block, &mut results, &mut seen);

    for line in other_lines {
        if let Some(item) = parse_single_uri_line(line, source_file) {
            if seen.insert(item.id.clone()) {
                results.push(item);
            }
        }
    }

    results
}

fn find_rar_extractor() -> Option<(&'static str, String)> {
    let candidates = ["unrar", "unar", "7z", "7za", "bsdtar", "tar"];
    for exe in candidates {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = if cfg!(windows) {
                    dir.join(format!("{exe}.exe"))
                } else {
                    dir.join(exe)
                };
                if candidate.is_file() {
                    return Some((exe, candidate.to_string_lossy().into_owned()));
                }
            }
        }
    }
    None
}

fn extract_rar_bytes(data: &[u8], filename: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let (exe_name, exe_path) = find_rar_extractor().ok_or_else(|| {
        format!("Cannot extract '{filename}': no RAR tool (unrar/unar/7z/bsdtar/tar) found in PATH")
    })?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("nhm_rar_{}_{}", std::process::id(), stamp));
    let out_dir = tmp_dir.join("out");
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let rar_path = tmp_dir.join("archive.rar");
    fs::write(&rar_path, data).map_err(|e| e.to_string())?;

    let mut cmd = Command::new(&exe_path);
    match exe_name {
        "unrar" => {
            cmd.args(["x", "-y", "-inul"])
                .arg(&rar_path)
                .arg(format!("{}{}", out_dir.display(), std::path::MAIN_SEPARATOR));
        }
        "unar" => {
            cmd.args(["-f", "-q", "-o"]).arg(&out_dir).arg(&rar_path);
        }
        "7z" | "7za" => {
            cmd.args(["x", "-y", &format!("-o{}", out_dir.display())])
                .arg(&rar_path);
        }
        _ => {
            cmd.arg("-xf").arg(&rar_path).arg("-C").arg(&out_dir);
        }
    }

    let output = cmd.output().map_err(|e| e.to_string())?;
    let mut collected = Vec::new();
    if output.status.success() {
        fn walk(dir: &Path, base: &Path, acc: &mut Vec<(String, Vec<u8>)>) {
            if let Ok(rd) = fs::read_dir(dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        walk(&p, base, acc);
                    } else if let Ok(bytes) = fs::read(&p) {
                        let rel = p
                            .strip_prefix(base)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .replace('\\', "/");
                        acc.push((rel, bytes));
                    }
                }
            }
        }
        walk(&out_dir, &out_dir, &mut collected);
    } else {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("Failed extracting RAR '{filename}': {err}"));
    }

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(collected)
}

fn unpack_archive_recursive(
    filename: &str,
    data: &[u8],
    depth: usize,
    out: &mut Vec<(String, Vec<u8>)>,
    warnings: &mut Vec<String>,
) {
    let lower = filename.to_ascii_lowercase();
    if !lower.ends_with(".zip") && !lower.ends_with(".rar") {
        out.push((filename.to_string(), data.to_vec()));
        return;
    }
    if depth > MAX_ARCHIVE_DEPTH {
        warnings.push(format!("Skipped nested archive '{filename}' (depth > {MAX_ARCHIVE_DEPTH})."));
        return;
    }

    let entries: Vec<(String, Vec<u8>)> = if lower.ends_with(".zip") {
        match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(mut zf) => {
                let mut list = Vec::new();
                for i in 0..zf.len() {
                    if let Ok(mut file) = zf.by_index(i) {
                        if file.is_dir() {
                            continue;
                        }
                        let name = file.name().to_string();
                        let mut buf = Vec::new();
                        if file.read_to_end(&mut buf).is_ok() {
                            list.push((name, buf));
                        }
                    }
                }
                list
            }
            Err(e) => {
                warnings.push(format!("Invalid ZIP '{filename}': {e}"));
                return;
            }
        }
    } else {
        match extract_rar_bytes(data, filename) {
            Ok(v) => v,
            Err(e) => {
                warnings.push(e);
                return;
            }
        }
    };

    for (inner_name, inner_bytes) in entries {
        let inner_low = inner_name.to_ascii_lowercase();
        let vpath = format!("{filename}/{inner_name}");
        if inner_low.ends_with(".zip") || inner_low.ends_with(".rar") {
            unpack_archive_recursive(&vpath, &inner_bytes, depth + 1, out, warnings);
        } else {
            out.push((vpath, inner_bytes));
        }
    }
}

pub fn parse_uploaded_files(files: &[(&str, &[u8])]) -> (Vec<ParsedTunnel>, Vec<String>) {
    let mut raw_files = Vec::new();
    let mut warnings = Vec::new();
    for (name, bytes) in files {
        unpack_archive_recursive(name, bytes, 0, &mut raw_files, &mut warnings);
    }

    let mut all = Vec::new();
    let mut seen = HashSet::new();
    for (vpath, bytes) in raw_files {
        let low = vpath.to_ascii_lowercase();
        let ext = Path::new(&low)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !matches!(ext, "txt" | "conf" | "json" | "wg" | "") {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for item in parse_text_content(&text, &vpath) {
            if seen.insert(item.id.clone()) {
                all.push(item);
            }
        }
    }
    (all, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_vmess_trojan_ss_hy2_and_wg() {
        let sample = "\
vless://4d8c4a3b-eb7a-47ee-b0a6-18597bca5c11@144.31.130.140:443?&security=reality&flow=xtls-rprx-vision&pbk=nvdzu8ldQpQG4mvSQO9qOaePyHmaezdqB7VI80y4sFo&sid=eda3#rel
ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpvWklvQTY5UTh5aGNRVjhrYTNQYTNB@82.38.31.46:8080#ss1
ss://MjAyMi1ibGFrZTMtY2hhY2hhMjAtcG9seTEzMDU6OHlPM0FOV2VmdXVHczFsUktYRUNRQTFGRWh4bFdGVjJwcFFNY0JhWm81WT0@47.254.174.203:443#ss2022
trojan://0ab6c98dae3b48e8b9c4a776b6c9c19a@66.163.112.242:443?sni=example.com&type=tcp&fp=chrome#tr1
hysteria2://mysecret@1.2.3.4:443-8443?sni=example.com&obfs=salamander&obfs-password=obfspw#hy
";
        let items = parse_text_content(sample, "test.txt");
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].protocol, "VLESS");
        assert_eq!(items[1].protocol, "Shadowsocks");
        assert_eq!(items[2].protocol, "Shadowsocks");
        assert_eq!(items[3].protocol, "Trojan");
        assert_eq!(items[4].protocol, "Hysteria2");

        let cfg = build_multiplex_xray_config(
            &items
                .iter()
                .enumerate()
                .map(|(i, t)| (14901 + i as u16, t.raw_config.clone()))
                .collect::<Vec<_>>(),
            "127.0.0.1",
            "",
            "",
        )
        .unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 5);
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 5);
        assert_eq!(cfg["routing"]["rules"].as_array().unwrap().len(), 5);
    }

    #[test]
    fn wireguard_strips_hooks_and_adds_keepalive() {
        let wg = "[Interface]\nPrivateKey = ABC=\nPostUp = iptables -A\n[Peer]\nPublicKey = XYZ=\nEndpoint = 1.1.1.1:51820\n";
        let (clean, ep, pk) = sanitize_wireguard_ini(wg).unwrap();
        assert_eq!(ep, "1.1.1.1:51820");
        assert_eq!(pk, "ABC=");
        assert!(!clean.contains("PostUp"));
        assert!(clean.contains("PersistentKeepalive = 25"));
    }

    #[test]
    fn rejects_xray26_prohibited_unencrypted_public_nodes() {
        assert!(parse_xray_outbound("vless://75af387f-99c5-47a8-9f1b-1eb9703a5707@aisplay.ais.co.th:80?security=none&type=ws", "p").is_none());
        assert!(parse_xray_outbound("trojan://MiTiVPN@199.232.1.2:80?security=none", "p").is_none());
        assert!(parse_xray_outbound("ss://bm9uZTozZTk2ZWY3ZC04NjM3LTQyYzItYWM3My03NTE4MjE5NmU3NTU@18.138.34.221:443", "p").is_none());
        // Localhost unencrypted vless & ss2022 must succeed
        assert!(parse_xray_outbound("vless://75af387f-99c5-47a8-9f1b-1eb9703a5707@127.0.0.1:80?security=none&type=tcp", "p").is_some());
        assert!(parse_xray_outbound("ss://MjAyMi1ibGFrZTMtY2hhY2hhMjAtcG9seTEzMDU6OHlPM0FOV2VmdXVHczFsUktYRUNRQTFGRWh4bFdGVjJwcFFNY0JhWm81WT0@47.254.174.203:443", "p").is_some());
    }

    #[test]
    fn flattens_xray26_12_outbound_settings() {
        let mut cfg = build_multiplex_xray_config(
            &[
                (14901, "vless://652c1a22-1b2a-42f0-8b01-16de5ca99da3@178.83.114.34:52014?flow=xtls-rprx-vision&fp=chrome&pbk=JUkCK2CiHZ92Em3r49FEwQ8HXflDOnPXYWnrSmDG22s&security=reality&sid=d4b7e8c1a9f2b3e5&sni=cloudflare.com&type=tcp#v".into()),
                (14902, "ss://YWVzLTI1Ni1nY206MTIzNDU2@8.216.17.189:5555#s".into()),
                (14903, "socks5://u:p@1.2.3.4:1080#k".into()),
            ],
            "127.0.0.1",
            "",
            "",
        )
        .unwrap();
        flatten_xray_config_outbounds(&mut cfg);
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outs[0]["settings"]["address"], "178.83.114.34");
        assert_eq!(outs[0]["settings"]["id"], "652c1a22-1b2a-42f0-8b01-16de5ca99da3");
        assert!(outs[0]["settings"].get("vnext").is_none());
        assert_eq!(outs[1]["settings"]["method"], "aes-256-gcm");
        assert!(outs[1]["settings"].get("servers").is_none());
        assert_eq!(outs[2]["settings"]["user"], "u");
        assert_eq!(outs[2]["settings"]["pass"], "p");
    }
}
