use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

use ferrum_cli::{archive_objs_to_lib, find_ferrum_llvm_bin, find_lld_link_bin, find_msvc_tool};

fn fnv1a_seed(base: u64, tag: &str) -> u64 {
    let mut h = base ^ 0xCBF2_9CE4_8422_2325u64;
    for &b in tag.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3u64);
    }
    if h == 0 {
        0x4645_5252_554D_5253u64
    } else {
        h
    }
}

struct ExtractedArchive {
    metadata: Vec<(String, Vec<u8>)>,
    native_objs: Vec<(String, Vec<u8>)>,
}

fn resolve_ar_member_name(raw_name: &str, longnames: &[u8]) -> String {
    if let Some(off_str) = raw_name.strip_prefix('/') {
        if !off_str.is_empty() && off_str.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(off) = off_str.parse::<usize>() {
                if off < longnames.len() {
                    let tail = &longnames[off..];
                    let end = tail
                        .iter()
                        .position(|&b| b == 0 || b == b'\n' || b == b'/')
                        .unwrap_or(tail.len());
                    return String::from_utf8_lossy(&tail[..end]).to_string();
                }
            }
        }
    }
    raw_name.trim_end_matches('/').to_string()
}

fn extract_archive_parts(ar_bytes: &[u8]) -> Result<ExtractedArchive, String> {
    if ar_bytes.len() < 8 || &ar_bytes[..8] != b"!<arch>\n" {
        return Err("Invalid archive header".to_string());
    }
    let mut metadata = Vec::new();
    let mut native_objs = Vec::new();
    let mut longnames = Vec::new();
    let mut pos = 8usize;
    while pos + 60 <= ar_bytes.len() {
        let hdr = &ar_bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return Err("Corrupt ar member header".to_string());
        }
        let raw_name = std::str::from_utf8(&hdr[..16])
            .unwrap_or("")
            .trim_end_matches(' ');
        let size_str = std::str::from_utf8(&hdr[48..58]).unwrap_or("0").trim();
        let size = size_str
            .parse::<usize>()
            .map_err(|_| "Invalid member size in archive".to_string())?;
        let body_start = pos + 60;
        let body_end = body_start
            .checked_add(size)
            .ok_or_else(|| "Archive member overflow".to_string())?;
        if body_end > ar_bytes.len() {
            return Err("Truncated archive member".to_string());
        }
        let body = &ar_bytes[body_start..body_end];
        if raw_name == "//" {
            longnames = body.to_vec();
        } else if raw_name != "/" {
            let clean_name = resolve_ar_member_name(raw_name, &longnames);
            if clean_name == "lib.rmeta" || clean_name == "lib.rmeta-link" {
                metadata.push((clean_name, body.to_vec()));
            } else if (clean_name.ends_with(".o") || clean_name.ends_with(".obj"))
                && !clean_name.contains(".rcgu.")
            {
                native_objs.push((clean_name, body.to_vec()));
            }
        }
        pos = body_end + (size & 1);
    }
    Ok(ExtractedArchive {
        metadata,
        native_objs,
    })
}

fn append_ar_member(buf: &mut Vec<u8>, name: &str, body: &[u8]) {
    let mut nm = format!("{name}/");
    while nm.len() < 16 {
        nm.push(' ');
    }
    let hdr = format!(
        "{:<16}0           0     0     100644  {:<10}`\n",
        &nm[..16],
        body.len()
    );
    buf.extend_from_slice(hdr.as_bytes());
    buf.extend_from_slice(body);
    if (body.len() & 1) == 1 {
        buf.push(b'\n');
    }
}

fn run_ferrum_llvm_pass(
    bc_path: &Path,
    obj_path: &Path,
    seed: u64,
    level: &str,
    scope: &str,
) -> Result<(), String> {
    let ferrum_llvm = find_ferrum_llvm_bin().ok_or_else(|| {
        "ferrum-llvm.exe not found (set FERRUM_LLVM_BIN or build compiler pass)".to_string()
    })?;
    let mut cmd = Command::new(&ferrum_llvm);
    cmd.arg(bc_path)
        .arg("-o")
        .arg(obj_path)
        .arg(format!("--ferrum-seed={seed:#018x}"))
        .arg(format!("--ferrum-level={level}"));
    if !scope.is_empty() {
        cmd.arg(format!("--ferrum-scope={scope}"));
    }
    let show_report = env::var("FERRUM_REPORT").as_deref() == Ok("1");
    if show_report {
        cmd.arg("--ferrum-report");
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to launch ferrum-llvm: {e}"))?;
    if show_report && !out.stdout.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&out.stdout));
    }
    if !out.status.success() {
        return Err(format!(
            "ferrum-llvm exited with {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn run_build_staticlib(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("Usage: ferrum-rustc build-staticlib <input.rs> <out.lib> [--seed <hex>] [--level <1..3>] [rustc-args...]");
        return 2;
    }
    let input_rs = PathBuf::from(&args[0]);
    let out_lib = PathBuf::from(&args[1]);
    let mut seed_str = "0x46455252554D5253".to_string();
    let mut level = "3".to_string();
    let mut scope = String::new();
    let mut extra_rustc = Vec::new();
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == "--seed" && i + 1 < args.len() {
            seed_str = args[i + 1].clone();
            i += 2;
        } else if args[i] == "--level" && i + 1 < args.len() {
            level = args[i + 1].clone();
            i += 2;
        } else if args[i] == "--scope" && i + 1 < args.len() {
            scope = args[i + 1].clone();
            i += 2;
        } else {
            extra_rustc.push(args[i].clone());
            i += 1;
        }
    }

    let work_dir = out_lib
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let _ = fs::create_dir_all(&work_dir);
    let stem = input_rs
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("ferrum_core");

    let mut rustc_cmd = Command::new("rustc");
    rustc_cmd
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("rlib")
        .arg("-C")
        .arg("opt-level=2")
        .arg("-C")
        .arg("panic=abort")
        .arg("--emit=llvm-bc")
        .arg(&input_rs)
        .arg("--out-dir")
        .arg(&work_dir)
        .args(&extra_rustc);

    let st1 = match rustc_cmd.status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to invoke rustc: {e}");
            return 1;
        }
    };
    if !st1.success() {
        return st1.code().unwrap_or(1);
    }

    let bc_path = work_dir.join(format!("{stem}.bc"));
    let obj_path = work_dir.join(format!("{stem}_ferrum.obj"));
    let clean_seed = seed_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| seed_str.trim().strip_prefix("0X"))
        .unwrap_or(seed_str.trim());
    let seed = u64::from_str_radix(clean_seed, 16).unwrap_or(0x4645_5252_554D_5253u64);

    if let Err(err) = run_ferrum_llvm_pass(&bc_path, &obj_path, seed, &level, &scope) {
        eprintln!("{err}");
        return 1;
    }

    let archive_name = out_lib
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ferrum_core.lib");
    let target_lib = work_dir.join(archive_name);
    if let Err(err) = archive_objs_to_lib(std::slice::from_ref(&obj_path), &target_lib) {
        eprintln!("{err}");
        return 1;
    }
    let _ = fs::remove_file(&bc_path);
    let _ = fs::remove_file(&obj_path);
    0
}

struct ArchiveObfJob<'a> {
    out_dir: &'a Path,
    crate_name: &'a str,
    extra_filename: &'a str,
    archive_path: &'a Path,
    keep_metadata: bool,
    seed: u64,
    level: &'a str,
    scope: &'a str,
}

fn obfuscate_archive_artifact(job: &ArchiveObfJob<'_>) -> Result<(), String> {
    let bc_path = job
        .out_dir
        .join(format!("{}{}.bc", job.crate_name, job.extra_filename));
    if !bc_path.is_file() || !job.archive_path.is_file() {
        return Ok(());
    }

    let obj_path = job.out_dir.join(format!(
        "{}{}_ferrum.obj",
        job.crate_name, job.extra_filename
    ));
    let sym_lib_path = job.out_dir.join(format!(
        "lib{}{}_sym.lib",
        job.crate_name, job.extra_filename
    ));

    run_ferrum_llvm_pass(&bc_path, &obj_path, job.seed, job.level, job.scope)?;

    let orig_bytes = fs::read(job.archive_path).map_err(|e| format!("read archive: {e}"))?;
    let extracted = extract_archive_parts(&orig_bytes)?;
    let mut all_objs = vec![obj_path.clone()];
    let mut temp_native_paths = Vec::new();
    for (idx, (_, nbytes)) in extracted.native_objs.iter().enumerate() {
        let np = job.out_dir.join(format!(
            "{}{}_nat_{idx}.obj",
            job.crate_name, job.extra_filename
        ));
        fs::write(&np, nbytes).map_err(|e| format!("write native obj: {e}"))?;
        temp_native_paths.push(np.clone());
        all_objs.push(np);
    }

    let arc_res = archive_objs_to_lib(&all_objs, &sym_lib_path);
    for tp in &temp_native_paths {
        let _ = fs::remove_file(tp);
    }
    arc_res?;

    let mut final_bytes = fs::read(&sym_lib_path).map_err(|e| format!("read sym.lib: {e}"))?;
    if job.keep_metadata {
        for (nm, body) in extracted.metadata {
            append_ar_member(&mut final_bytes, &nm, &body);
        }
    }

    fs::write(job.archive_path, &final_bytes)
        .map_err(|e| format!("write obfuscated archive: {e}"))?;
    let _ = fs::remove_file(&obj_path);
    let _ = fs::remove_file(&sym_lib_path);
    let _ = fs::remove_file(&bc_path);
    Ok(())
}

fn decode_response_file(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(bytes).to_string()
}

fn parse_rsp_tokens(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in content.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if (c == '\r' || c == '\n' || c == ' ' || c == '\t') && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn format_rsp_token(tok: &str) -> String {
    if tok.contains(' ') || tok.contains('\t') {
        format!("\"{tok}\"")
    } else {
        tok.to_string()
    }
}

fn is_cgu_object_arg(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    lower.contains("-cgu.") && (lower.ends_with(".rcgu.o") || lower.ends_with(".rcgu.obj"))
}

fn is_stripped_linker_arg(arg: &str) -> bool {
    let upper = arg.to_ascii_uppercase();
    upper == "/DEBUG"
        || upper.starts_with("/DEBUG:")
        || upper.starts_with("/PDB:")
        || upper.starts_with("/PDBALTPATH:")
        || upper.starts_with("/NATVIS:")
}

fn run_linker_proxy(args: &[String]) -> i32 {
    let bc_path = match env::var("FERRUM_LINK_BC") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            eprintln!("ferrum-rustc linker proxy missing FERRUM_LINK_BC");
            return 1;
        }
    };
    let obj_path = match env::var("FERRUM_LINK_OBJ") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            eprintln!("ferrum-rustc linker proxy missing FERRUM_LINK_OBJ");
            return 1;
        }
    };
    let seed = env::var("FERRUM_LINK_SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim().strip_prefix("0x").unwrap_or(s.trim()), 16).ok())
        .unwrap_or(0x4645_5252_554D_5253u64);
    let level = env::var("FERRUM_LINK_LEVEL").unwrap_or_else(|_| "3".to_string());
    let scope = env::var("FERRUM_LINK_SCOPE").unwrap_or_default();

    if bc_path.is_file() {
        if let Err(err) = run_ferrum_llvm_pass(&bc_path, &obj_path, seed, &level, &scope) {
            eprintln!("ferrum-rustc IR pass error: {err}");
            return 4;
        }
    }

    let obj_str = obj_path.to_string_lossy().to_string();
    let mut forwarded_args = Vec::with_capacity(args.len() + 1);
    let mut temp_rsps = Vec::new();
    let mut replaced_cgu = false;

    for arg in args {
        if let Some(rsp_file) = arg.strip_prefix('@') {
            if let Ok(raw) = fs::read(rsp_file) {
                let text = decode_response_file(&raw);
                let tokens = parse_rsp_tokens(&text);
                let mut new_lines = Vec::with_capacity(tokens.len() + 1);
                for tok in tokens {
                    if is_stripped_linker_arg(&tok) {
                        continue;
                    }
                    if obj_path.is_file() && is_cgu_object_arg(&tok) {
                        if !replaced_cgu {
                            new_lines.push(format_rsp_token(&obj_str));
                            replaced_cgu = true;
                        }
                    } else {
                        new_lines.push(format_rsp_token(&tok));
                    }
                }
                new_lines.push("/DEBUG:NONE".to_string());
                let mod_rsp = obj_path.with_extension("linker.rsp");
                if fs::write(&mod_rsp, new_lines.join("\n")).is_ok() {
                    forwarded_args.push(format!("@{}", mod_rsp.display()));
                    temp_rsps.push(mod_rsp);
                    continue;
                }
            }
            forwarded_args.push(arg.clone());
        } else if is_stripped_linker_arg(arg) {
            continue;
        } else if obj_path.is_file() && is_cgu_object_arg(arg) {
            if !replaced_cgu {
                forwarded_args.push(obj_str.clone());
                replaced_cgu = true;
            }
        } else {
            forwarded_args.push(arg.clone());
        }
    }
    if temp_rsps.is_empty() {
        forwarded_args.push("/DEBUG:NONE".to_string());
    }

    let status = if let Ok(real) = env::var("FERRUM_REAL_LINKER") {
        Command::new(real).args(&forwarded_args).status()
    } else if let Some(link_exe) = find_msvc_tool("link.exe") {
        Command::new(link_exe).args(&forwarded_args).status()
    } else if let Some((lld_link, needs_flavor)) = find_lld_link_bin() {
        let mut cmd = Command::new(lld_link);
        if needs_flavor {
            cmd.arg("-flavor").arg("link");
        }
        cmd.args(&forwarded_args).status()
    } else {
        eprintln!("No Windows linker (link.exe, lld-link.exe, or rust-lld.exe) found");
        return 3;
    };

    for rsp in temp_rsps {
        let _ = fs::remove_file(rsp);
    }
    let _ = fs::remove_file(&obj_path);
    let _ = fs::remove_file(&bc_path);

    match status {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("failed to run real linker: {e}");
            1
        }
    }
}

fn run_wrapper(args: &[String]) -> i32 {
    if args.is_empty() {
        return 1;
    }
    let real_rustc = &args[0];
    let rest = &args[1..];

    let mut crate_name = String::new();
    let mut extra_filename = String::new();
    let mut out_dir = PathBuf::new();
    let mut crate_types: Vec<String> = Vec::new();
    let mut emit_has_link = false;
    let mut is_proc_macro = false;
    let mut is_build_script = false;
    let mut is_test = false;
    let mut user_linker: Option<String> = None;

    let mut i = 0usize;
    while i < rest.len() {
        let cur = &rest[i];
        if cur == "--crate-name" && i + 1 < rest.len() {
            crate_name = rest[i + 1].clone();
            if crate_name == "build_script_build" {
                is_build_script = true;
            }
            i += 2;
        } else if cur == "--crate-type" && i + 1 < rest.len() {
            for ct in rest[i + 1].split(',') {
                if ct == "proc-macro" {
                    is_proc_macro = true;
                }
                crate_types.push(ct.to_string());
            }
            i += 2;
        } else if let Some(val) = cur.strip_prefix("--crate-type=") {
            for ct in val.split(',') {
                if ct == "proc-macro" {
                    is_proc_macro = true;
                }
                crate_types.push(ct.to_string());
            }
            i += 1;
        } else if cur == "--out-dir" && i + 1 < rest.len() {
            out_dir = PathBuf::from(&rest[i + 1]);
            i += 2;
        } else if let Some(val) = cur.strip_prefix("--out-dir=") {
            out_dir = PathBuf::from(val);
            i += 1;
        } else if cur == "--test" {
            is_test = true;
            i += 1;
        } else if let Some(emit_val) = cur.strip_prefix("--emit=") {
            if emit_val.split(',').any(|p| p == "link") {
                emit_has_link = true;
            }
            i += 1;
        } else if cur == "--emit" && i + 1 < rest.len() {
            if rest[i + 1].split(',').any(|p| p == "link") {
                emit_has_link = true;
            }
            i += 2;
        } else if cur == "-C" && i + 1 < rest.len() {
            if let Some(val) = rest[i + 1].strip_prefix("extra-filename=") {
                extra_filename = val.to_string();
            } else if let Some(val) = rest[i + 1].strip_prefix("linker=") {
                user_linker = Some(val.to_string());
            }
            i += 2;
        } else if let Some(val) = cur.strip_prefix("-Cextra-filename=") {
            extra_filename = val.to_string();
            i += 1;
        } else if let Some(val) = cur.strip_prefix("-Clinker=") {
            user_linker = Some(val.to_string());
            i += 1;
        } else {
            i += 1;
        }
    }

    let protected_list = env::var("FERRUM_CRATES").unwrap_or_default();
    let protect_all = protected_list
        .split(',')
        .map(str::trim)
        .any(|s| s == "*" || s.eq_ignore_ascii_case("all"));
    let matches_crate = if protect_all {
        !crate_name.is_empty()
    } else {
        protected_list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|c| c == crate_name)
    };

    let has_rlib_type = crate_types.iter().any(|t| t == "lib" || t == "rlib");
    let has_staticlib_type = crate_types.iter().any(|t| t == "staticlib");
    let has_linked_bin_type = crate_types.is_empty()
        || crate_types
            .iter()
            .any(|t| t == "bin" || t == "cdylib" || t == "dylib");

    let enable_ir_obf = matches_crate
        && !is_proc_macro
        && !is_build_script
        && !is_test
        && emit_has_link
        && !out_dir.as_os_str().is_empty()
        && (has_rlib_type || has_staticlib_type || has_linked_bin_type);

    let base_seed = env::var("FERRUM_BUILD_SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim().strip_prefix("0x").unwrap_or(s.trim()), 16).ok())
        .unwrap_or(0x4645_5252_554D_5253u64);
    let crate_seed = fnv1a_seed(base_seed, &format!("{crate_name}{extra_filename}"));
    let level = env::var("FERRUM_LEVEL").unwrap_or_else(|_| "3".to_string());
    let scope = env::var("FERRUM_SCOPE").unwrap_or_default();

    let mut cmd = Command::new(real_rustc);
    let remap_root = env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| ".".to_string());

    if enable_ir_obf {
        let mut idx = 0usize;
        while idx < rest.len() {
            let cur = &rest[idx];
            if cur == "-C" && idx + 1 < rest.len() {
                let next = &rest[idx + 1];
                if next.starts_with("codegen-units=")
                    || next.starts_with("debuginfo=")
                    || (has_linked_bin_type && next.starts_with("linker="))
                {
                    idx += 2;
                    continue;
                }
            } else if cur.starts_with("-Ccodegen-units=")
                || cur.starts_with("-Cdebuginfo=")
                || (has_linked_bin_type && cur.starts_with("-Clinker="))
            {
                idx += 1;
                continue;
            } else if let Some(base) = cur.strip_prefix("--emit=") {
                if !base.split(',').any(|e| e == "llvm-bc") {
                    cmd.arg(format!("--emit={base},llvm-bc"));
                } else {
                    cmd.arg(cur);
                }
                idx += 1;
                continue;
            } else if cur == "--emit" && idx + 1 < rest.len() {
                let base = &rest[idx + 1];
                if !base.split(',').any(|e| e == "llvm-bc") {
                    cmd.arg("--emit").arg(format!("{base},llvm-bc"));
                } else {
                    cmd.arg("--emit").arg(base);
                }
                idx += 2;
                continue;
            }
            cmd.arg(cur);
            idx += 1;
        }
        cmd.arg("-C").arg("codegen-units=1");
        cmd.arg("-C").arg("strip=symbols");
        cmd.arg("-C").arg("debuginfo=0");
        cmd.arg(format!("--remap-path-prefix={remap_root}=."));

        if has_linked_bin_type {
            if let Ok(self_exe) = env::current_exe() {
                let bc_path = out_dir.join(format!("{crate_name}{extra_filename}.bc"));
                let obj_path = out_dir.join(format!("{crate_name}{extra_filename}_ferrum.obj"));
                cmd.arg("-C").arg(format!("linker={}", self_exe.display()));
                cmd.env("FERRUM_LINKER_MODE", "1");
                cmd.env("FERRUM_LINK_BC", &bc_path);
                cmd.env("FERRUM_LINK_OBJ", &obj_path);
                cmd.env("FERRUM_LINK_SEED", format!("{crate_seed:#018x}"));
                cmd.env("FERRUM_LINK_LEVEL", &level);
                cmd.env("FERRUM_LINK_SCOPE", &scope);
                if let Some(ul) = &user_linker {
                    cmd.env("FERRUM_REAL_LINKER", ul);
                }
            }
        }
    } else {
        cmd.args(rest);
        if matches_crate && !is_proc_macro && !is_build_script {
            cmd.arg("-C").arg("strip=symbols");
            cmd.arg("-C").arg("debuginfo=0");
            cmd.arg(format!("--remap-path-prefix={remap_root}=."));
        }
    }

    let status = match cmd.status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to execute rustc: {e}");
            return 1;
        }
    };
    let rc = status.code().unwrap_or(1);
    if rc != 0 {
        return rc;
    }

    if enable_ir_obf && has_rlib_type {
        let rlib_path = out_dir.join(format!("lib{crate_name}{extra_filename}.rlib"));
        let job = ArchiveObfJob {
            out_dir: &out_dir,
            crate_name: &crate_name,
            extra_filename: &extra_filename,
            archive_path: &rlib_path,
            keep_metadata: true,
            seed: crate_seed,
            level: &level,
            scope: &scope,
        };
        if let Err(err) = obfuscate_archive_artifact(&job) {
            eprintln!("ferrum-rustc rlib obfuscation error on {crate_name}: {err}");
            return 4;
        }
    } else if enable_ir_obf && has_staticlib_type {
        let candidates = [
            out_dir.join(format!("{crate_name}{extra_filename}.lib")),
            out_dir.join(format!("lib{crate_name}{extra_filename}.a")),
        ];
        for cand in candidates {
            if cand.is_file() {
                let job = ArchiveObfJob {
                    out_dir: &out_dir,
                    crate_name: &crate_name,
                    extra_filename: &extra_filename,
                    archive_path: &cand,
                    keep_metadata: false,
                    seed: crate_seed,
                    level: &level,
                    scope: &scope,
                };
                if let Err(err) = obfuscate_archive_artifact(&job) {
                    eprintln!("ferrum-rustc staticlib obfuscation error on {crate_name}: {err}");
                    return 4;
                }
                break;
            }
        }
    }

    0
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if env::var("FERRUM_LINKER_MODE").as_deref() == Ok("1") {
        process::exit(run_linker_proxy(&args[1..]));
    }
    if args.len() >= 2 && args[1] == "build-staticlib" {
        process::exit(run_build_staticlib(&args[2..]));
    }
    process::exit(run_wrapper(&args[1..]));
}
