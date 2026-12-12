# 9hitsMOD

**Pure-Rust TunnelBridge + 9Hits Viewer v6 (`v6.0.2+`) Adblock Patcher & 1:1 Session Sync**

`9hitsMOD` menggabungkan tiga komponen ringan dalam satu workspace Rust tanpa bloat provider monetisasi:
1. **`ninehits-mod` (`crates/ninehits-mod`)**: Daemon TunnelBridge async berbasis **Tokio + Axum** (`http://127.0.0.1:8899`) yang mengubah config **VLESS** (Reality/WS/gRPC/XHTTP), **VMess**, **Trojan**, **Shadowsocks** (termasuk `SS-2022`), **Hysteria2** (`hy2://`), **WireGuard** (`.conf`, `wireguard://`, Surfshark JSON), dan **HTTP/SOCKS5** menjadi endpoint SOCKS5 lokal berurutan (`127.0.0.1:14901..`).
2. **1:1 Session Sync ke 9Hits Viewer v6 (`:37288`) & Bulk Import**: Sinkronisasi langsung ke **9Hits Local API** (`/v1/sessions/import` + `/v1/sessions/start`) dengan deduplikasi `exit_ip` otomatis (mencegah error `409 duplicate`), plus export `socks5;127.0.0.1:14901` & format `--bulk-add-proxy-list`.
3. **`may-shim` (`crates/may-shim`) + `adblock-plugin`**: Wrapper native pengganti `may` / `may.exe` yang menyuntikkan ekstensi adblock MV3 (blokir jaringan iklan, media/video `.m3u8`/`.mp4`, font/image/stylesheet, halaman blank putih tanpa merusak timer poin 9Hits, max 2 tab internal), lengkap dengan *systemd drop-in* `ensure_patch.sh` agar patch tetap bertahan setelah *self-update* 9Hits.

---

## Hard Invariants Engine Tunnel
- **ZERO AUTO-OFF**: Probe gagal hanya mengubah status (`DEGRADED` / `DEAD_UPSTREAM`), tidak pernah mematikan shard atau melepas port lokal.
- **Permanent Port Pinning (`14901..`)**: Disimpan di `tunnels_store.json`.
- **Self-Healing Supervisor (15s)**: Otomatis me-restart proses `xray` shard / `wireproxy` yang mati pada port yang sama (`5s -> 15s -> 30s` backoff).
- **Auto-Resume**: `Start All` menyimpan `tunnels_auto_resume: true`; restart/reboot otomatis menyalakan ulang seluruh tunnel.

---

## Instalasi Cepat

### Linux (Ubuntu / Debian) — `installer.sh`
Satu perintah (build, install ke `/opt/9hitsmod`, auto-start via systemd, watchdog cron):
```bash
curl -fsSL https://raw.githubusercontent.com/AbyanZainZ/9hitsMOD/main/installer.sh | sudo bash -s -- --access-key=<9HITS_ACCESS_KEY>
```
Atau dari hasil clone:
```bash
git clone https://github.com/AbyanZainZ/9hitsMOD.git && cd 9hitsMOD
sudo bash installer.sh --access-key=<9HITS_ACCESS_KEY>
```
Tanpa `--access-key` / `--with-9hits`, hanya 9hitsMOD yang dipasang (9Hits yang sudah ada di `/opt/9hits` tetap otomatis di-patch adblock). Password dashboard dibuat acak dan dicetak di akhir instalasi. Opsi lain: `sudo bash installer.sh --help`.
- Dashboard TunnelBridge: `http://127.0.0.1:8899`
- Health endpoint: `GET http://127.0.0.1:8899/api/healthz`
- Export list 9Hits: `http://127.0.0.1:8899/api/export/proxies.txt?status=live&format=9hits`

### Windows
1. Jalankan `start_windows.bat` (otomatis menyiapkan `xray.exe`, `wireproxy.exe`, build `ninehits-mod.exe` & `may-shim.exe`, lalu membuka `http://127.0.0.1:8899`).
2. Tutup 9Hits Viewer, lalu jalankan `patch_windows.bat "D:\9HITS"` untuk memasang `may-shim.exe` + `adblock-plugin`.
3. Di `9Hits Viewer -> Settings -> API`, aktifkan **API: On**, salin **Key (32 hex)** ke tab **Settings** di `9hitsMOD`, lalu klik **Sync 1:1 LIVE Tunnels -> 9Hits**.

---

## Build & Test Manual
```bash
cargo test --workspace
cargo build --release --workspace
```
