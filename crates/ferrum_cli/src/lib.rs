use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub use ferrum_crypter::pe_pack::{find_clang_bin, find_ferrum_llvm_bin, find_lld_link_bin};

pub fn exe_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn find_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn find_ferrum_rustc_bin() -> Option<PathBuf> {
    if let Ok(p) = env::var("FERRUM_RUSTC_BIN") {
        let pb = PathBuf::from(p.trim());
        if pb.is_file() {
            return Some(pb);
        }
    }
    let sibling = exe_dir().join("ferrum-rustc.exe");
    if sibling.is_file() {
        return Some(sibling);
    }
    find_in_path("ferrum-rustc.exe")
}

pub fn find_msvc_tool(tool_name: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path(tool_name) {
        return Some(p);
    }
    for edition in ["Community", "Professional", "Enterprise", "BuildTools"] {
        let msvc_root = PathBuf::from(format!(
            r"C:\Program Files\Microsoft Visual Studio\2022\{edition}\VC\Tools\MSVC"
        ));
        if let Ok(entries) = fs::read_dir(&msvc_root) {
            let mut versions: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            versions.sort();
            for ver_dir in versions.into_iter().rev() {
                let candidate = ver_dir
                    .join("bin")
                    .join("Hostx64")
                    .join("x64")
                    .join(tool_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

pub fn archive_objs_to_lib(obj_paths: &[PathBuf], target_lib: &Path) -> Result<(), String> {
    if let Some((lld_link, needs_flavor)) = find_lld_link_bin() {
        let mut cmd = Command::new(&lld_link);
        if needs_flavor {
            cmd.arg("-flavor").arg("link");
        }
        cmd.arg("/lib")
            .arg("/NOLOGO")
            .arg(format!("/OUT:{}", target_lib.display()));
        for p in obj_paths {
            cmd.arg(p);
        }
        let st = cmd
            .status()
            .map_err(|e| format!("failed to launch lld-link /lib: {e}"))?;
        if st.success() {
            return Ok(());
        }
        return Err(format!("lld-link /lib exited with {:?}", st.code()));
    }
    if let Some(lib_exe) = find_msvc_tool("lib.exe") {
        let mut cmd = Command::new(lib_exe);
        cmd.arg("/NOLOGO")
            .arg(format!("/OUT:{}", target_lib.display()));
        for p in obj_paths {
            cmd.arg(p);
        }
        let st = cmd
            .status()
            .map_err(|e| format!("failed to launch lib.exe: {e}"))?;
        if st.success() {
            return Ok(());
        }
        return Err(format!("lib.exe exited with {:?}", st.code()));
    }
    Err("No Windows staticlib archiver (lld-link.exe, rust-lld.exe, or lib.exe) found".to_string())
}

pub fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim())
        .replace('_', "");
    u64::from_str_radix(&clean, 16).map_err(|_| format!("Invalid hex u64 value: {s}"))
}

pub fn parse_hex_32(s: &str) -> Result<[u8; 32], String> {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    if clean.len() != 64 {
        return Err("Expected 64 hex chars for 32-byte key".to_string());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Invalid hex digit in key".to_string())?;
    }
    Ok(out)
}
