#![cfg_attr(windows, windows_subsystem = "windows")]

use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

pub fn resolve_extension_dir(exe_dir: &Path, env_override: Option<&OsStr>) -> PathBuf {
    if let Some(p) = env_override {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    exe_dir.join("adblock-plugin")
}

pub fn build_child_args(
    _exe_dir: &Path,
    raw_args: &[OsString],
    ext_dir: &Path,
    is_linux: bool,
) -> Vec<OsString> {
    let is_child_proc = raw_args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--type="));
    if is_child_proc {
        return raw_args.to_vec();
    }

    let has_manifest = ext_dir.join("manifest.json").is_file();
    let ext_str = ext_dir.to_string_lossy();
    let mut out = Vec::with_capacity(raw_args.len() + 2);

    if is_linux
        && !raw_args
            .iter()
            .any(|a| a.to_string_lossy() == "--no-sandbox")
    {
        out.push(OsString::from("--no-sandbox"));
    }

    let mut injected_load_ext = false;
    let mut i = 0;
    while i < raw_args.len() {
        let s = raw_args[i].to_string_lossy();
        if has_manifest && s == "--disable-extensions" {
            i += 1;
            continue;
        }
        if has_manifest && s.starts_with("--load-extension=") {
            let val = &s["--load-extension=".len()..];
            if val.split(',').any(|p| p == ext_str.as_ref()) {
                out.push(raw_args[i].clone());
            } else {
                let mut combined = OsString::from("--load-extension=");
                if !val.is_empty() {
                    combined.push(val);
                    combined.push(",");
                }
                combined.push(ext_dir.as_os_str());
                out.push(combined);
            }
            injected_load_ext = true;
            i += 1;
            continue;
        }
        if has_manifest && s == "--load-extension" && i + 1 < raw_args.len() {
            let val = raw_args[i + 1].to_string_lossy();
            let mut combined = OsString::from("--load-extension=");
            if val.split(',').any(|p| p == ext_str.as_ref()) {
                combined.push(&raw_args[i + 1]);
            } else {
                if !val.is_empty() {
                    combined.push(&raw_args[i + 1]);
                    combined.push(",");
                }
                combined.push(ext_dir.as_os_str());
            }
            out.push(combined);
            injected_load_ext = true;
            i += 2;
            continue;
        }
        if has_manifest && s.starts_with("--disable-extensions-except=") {
            let val = &s["--disable-extensions-except=".len()..];
            if val.split(',').any(|p| p == ext_str.as_ref()) {
                out.push(raw_args[i].clone());
            } else {
                let mut combined = OsString::from("--disable-extensions-except=");
                if !val.is_empty() {
                    combined.push(val);
                    combined.push(",");
                }
                combined.push(ext_dir.as_os_str());
                out.push(combined);
            }
            i += 1;
            continue;
        }
        out.push(raw_args[i].clone());
        i += 1;
    }

    if has_manifest && !injected_load_ext {
        let mut flag = OsString::from("--load-extension=");
        flag.push(ext_dir.as_os_str());
        let insert_at = usize::from(is_linux && out.first().is_some_and(|a| a == "--no-sandbox"));
        out.insert(insert_at, flag);
    }

    out
}

fn main() {
    let self_exe = match env::current_exe() {
        Ok(p) => p,
        Err(_) => exit(1),
    };
    let exe_dir = self_exe.parent().unwrap_or_else(|| Path::new("."));

    let orig_name = if cfg!(windows) {
        "may.orig.exe"
    } else {
        "may.orig"
    };
    let orig_path = exe_dir.join(orig_name);
    if !orig_path.is_file() {
        eprintln!("may-shim: missing original binary at {}", orig_path.display());
        exit(127);
    }

    let raw_args: Vec<OsString> = env::args_os().skip(1).collect();
    let env_ext = env::var_os("NINEHITS_ADBLOCK_DIR");
    let ext_dir = resolve_extension_dir(exe_dir, env_ext.as_deref());
    let final_args = build_child_args(exe_dir, &raw_args, &ext_dir, cfg!(target_os = "linux"));

    let mut cmd = Command::new(&orig_path);
    cmd.args(&final_args);

    #[cfg(unix)]
    {
        cmd.arg0(&self_exe);
        let err = cmd.exec();
        eprintln!("may-shim: exec failed: {err}");
        exit(126);
    }

    #[cfg(not(unix))]
    {
        match cmd.status() {
            Ok(status) => exit(status.code().unwrap_or(1)),
            Err(err) => {
                eprintln!("may-shim: failed to launch {}: {err}", orig_path.display());
                exit(126);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn injects_extension_for_main_browser_process() {
        let tmp = env::temp_dir().join(format!("may_shim_test_main_{}", std::process::id()));
        let ext = tmp.join("adblock-plugin");
        fs::create_dir_all(&ext).unwrap();
        fs::write(ext.join("manifest.json"), "{}").unwrap();

        let raw = vec![
            OsString::from("--proxy-server=socks5://127.0.0.1:14901"),
            OsString::from("https://9hits.com/test path"),
        ];

        let res_win = build_child_args(&tmp, &raw, &ext, false);
        assert_eq!(res_win.len(), 3);
        assert_eq!(
            res_win[0],
            OsString::from(format!("--load-extension={}", ext.display()))
        );
        assert_eq!(res_win[1], raw[0]);
        assert_eq!(res_win[2], raw[1]);

        let res_linux = build_child_args(&tmp, &raw, &ext, true);
        assert_eq!(res_linux.len(), 4);
        assert_eq!(res_linux[0], OsString::from("--no-sandbox"));
        assert_eq!(
            res_linux[1],
            OsString::from(format!("--load-extension={}", ext.display()))
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn skips_injection_for_chromium_child_processes() {
        let tmp = env::temp_dir().join(format!("may_shim_test_child_{}", std::process::id()));
        let ext = tmp.join("adblock-plugin");
        fs::create_dir_all(&ext).unwrap();
        fs::write(ext.join("manifest.json"), "{}").unwrap();

        let raw = vec![
            OsString::from("--type=renderer"),
            OsString::from("--lang=en-US"),
        ];
        let res = build_child_args(&tmp, &raw, &ext, true);
        assert_eq!(res, raw);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn appends_to_existing_load_extension_and_strips_disable_flag() {
        let tmp = env::temp_dir().join(format!("may_shim_test_idem_{}", std::process::id()));
        let ext = tmp.join("adblock-plugin");
        fs::create_dir_all(&ext).unwrap();
        fs::write(ext.join("manifest.json"), "{}").unwrap();

        let raw = vec![
            OsString::from("--disable-extensions"),
            OsString::from("--load-extension=/custom/ext"),
        ];
        let res = build_child_args(&tmp, &raw, &ext, false);
        assert_eq!(
            res,
            vec![OsString::from(format!(
                "--load-extension=/custom/ext,{}",
                ext.display()
            ))]
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
