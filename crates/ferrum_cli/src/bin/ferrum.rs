use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};

use ferrum_asset_shield::seal_directory_to_bytes;
use ferrum_cli::{
    find_clang_bin, find_ferrum_llvm_bin, find_ferrum_rustc_bin, find_in_path, find_lld_link_bin,
    find_msvc_tool, parse_hex_32, parse_hex_u64,
};
use ferrum_crypter::pe_pack::pack_pe64_file;
use ferrum_pe_audit::audit_pe_bytes;

const VERSION: &str = "0.1.0";

fn print_help() {
    println!(
        "FerrumLLVM {VERSION} — Copyright (c) 2026-2027 BOZO

USAGE:
    ferrum <command> [options]

COMMANDS:
    build [options] [-- <cargo-args...>]
        Build a Cargo binary, library, workspace, or GUI project with LLVM IR obfuscation.
    staticlib <input.rs> <out.lib> [options]
        Compile a single Rust source file into an obfuscated static library.
    pass <input.bc/.ll> -o <out.obj/.bc> [options]
        Run FerrumLLVM IR obfuscation passes directly on LLVM bitcode/IR.
    pack <input.exe> <output.exe> [--seed <hex>]
        Pack and encrypt a PE64 executable (console or GUI) with an obfuscated loader stub.
    seal-assets <dir> <out.fas1> --seed <hex> --key <64-hex>
        Encrypt and authenticate a directory of UI/frontend assets into a FAS1 archive.
    audit <exe> [--json] [--forbid <pat>...]
        Inspect a PE binary for security flags, PDB leaks, section entropy, and forbidden patterns.
    doctor [--json]
        Verify available Rust, LLVM, Clang, Linker, and Windows SDK toolchain components.
    version
        Print version and copyright information.
    help
        Print this help message."
    );
}

fn discover_workspace_crates(manifest_path: Option<&str>) -> Vec<String> {
    let mut cmd = Command::new("cargo");
    cmd.arg("metadata")
        .arg("--no-deps")
        .arg("--format-version")
        .arg("1");
    if let Some(mp) = manifest_path {
        cmd.arg("--manifest-path").arg(mp);
    }
    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return Vec::new();
    };
    let mut names = BTreeSet::new();
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_array()) {
        for pkg in pkgs {
            if let Some(targets) = pkg.get("targets").and_then(|v| v.as_array()) {
                for t in targets {
                    if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
                        names.insert(n.replace('-', "_"));
                    }
                }
            }
            if let Some(n) = pkg.get("name").and_then(|v| v.as_str()) {
                names.insert(n.replace('-', "_"));
            }
        }
    }
    names.into_iter().collect()
}

fn cmd_build(args: &[String]) -> i32 {
    let mut crates: Option<String> = None;
    let mut all_crates = false;
    let mut level = "3".to_string();
    let mut seed: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut report = false;
    let mut pack_after = false;
    let mut cargo_args: Vec<String> = Vec::new();
    let mut manifest_path: Option<String> = None;

    let mut i = 0usize;
    let mut passthrough = false;
    while i < args.len() {
        let a = &args[i];
        if !passthrough && (a == "-h" || a == "--help") {
            println!(
                "USAGE:
    ferrum build [options] [-- <cargo-args...>]

OPTIONS:
    --crates <a,b|*>    Comma-separated crate names to protect (default: workspace packages)
    --all-crates        Protect all crates in the dependency graph
    --level <1..3>      Obfuscation level (default: 3)
    --seed <hex>        64-bit hex build seed
    --scope <substr>    Only obfuscate functions containing <substr>
    --pack              Also pack produced PE64 .exe artifacts using ferrum_crypter
    --report            Print per-crate pass counters to stderr"
            );
            return 0;
        } else if !passthrough && a == "--" {
            passthrough = true;
            i += 1;
        } else if !passthrough && a == "--crates" && i + 1 < args.len() {
            crates = Some(args[i + 1].clone());
            i += 2;
        } else if !passthrough && a == "--all-crates" {
            all_crates = true;
            i += 1;
        } else if !passthrough && a == "--level" && i + 1 < args.len() {
            level = args[i + 1].clone();
            i += 2;
        } else if !passthrough && a == "--seed" && i + 1 < args.len() {
            seed = Some(args[i + 1].clone());
            i += 2;
        } else if !passthrough && a == "--scope" && i + 1 < args.len() {
            scope = Some(args[i + 1].clone());
            i += 2;
        } else if !passthrough && a == "--report" {
            report = true;
            i += 1;
        } else if !passthrough && a == "--pack" {
            pack_after = true;
            i += 1;
        } else {
            if a == "--manifest-path" && i + 1 < args.len() {
                manifest_path = Some(args[i + 1].clone());
            } else if let Some(v) = a.strip_prefix("--manifest-path=") {
                manifest_path = Some(v.to_string());
            }
            cargo_args.push(a.clone());
            i += 1;
        }
    }

    let Some(wrapper) = find_ferrum_rustc_bin() else {
        eprintln!("ferrum-rustc.exe not found next to ferrum.exe or in PATH");
        return 1;
    };

    let crate_list = if all_crates {
        "*".to_string()
    } else if let Some(c) = crates {
        c
    } else {
        let discovered = discover_workspace_crates(manifest_path.as_deref());
        if discovered.is_empty() {
            "*".to_string()
        } else {
            discovered.join(",")
        }
    };

    let has_message_format = cargo_args
        .iter()
        .any(|a| a == "--message-format" || a.starts_with("--message-format="));

    let mut cmd = Command::new("cargo");
    cmd.arg("build");
    if pack_after && !has_message_format {
        cmd.arg("--message-format=json-render-diagnostics");
        cmd.stdout(Stdio::piped());
    }
    cmd.args(&cargo_args);
    cmd.env("RUSTC_WRAPPER", &wrapper);
    cmd.env("FERRUM_CRATES", &crate_list);
    cmd.env("FERRUM_LEVEL", &level);
    if let Some(s) = &seed {
        cmd.env("FERRUM_BUILD_SEED", s);
    }
    if let Some(sc) = &scope {
        cmd.env("FERRUM_SCOPE", sc);
    }
    if report {
        cmd.env("FERRUM_REPORT", "1");
    }

    if pack_after && !has_message_format {
        let out = match cmd.output() {
            Ok(o) => o,
            Err(e) => {
                eprintln!("failed to invoke cargo build: {e}");
                return 1;
            }
        };
        if !out.stderr.is_empty() {
            eprint!("{}", String::from_utf8_lossy(&out.stderr));
        }
        if !out.status.success() {
            return out.status.code().unwrap_or(1);
        }
        let parsed_seed = seed.as_deref().and_then(|s| parse_hex_u64(s).ok());
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if v.get("reason").and_then(|r| r.as_str()) != Some("compiler-artifact") {
                continue;
            }
            if let Some(exe_str) = v.get("executable").and_then(|e| e.as_str()) {
                let exe_path = Path::new(exe_str);
                if exe_path.extension().and_then(|e| e.to_str()) == Some("exe")
                    && exe_path.is_file()
                {
                    let stem = exe_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("app");
                    let packed_path = exe_path.with_file_name(format!("{stem}_packed.exe"));
                    if let Err(err) = pack_pe64_file(exe_path, &packed_path, parsed_seed) {
                        eprintln!("pack failed for {}: {err}", exe_path.display());
                        return 1;
                    }
                    println!("Packed: {}", packed_path.display());
                }
            }
        }
        0
    } else {
        match cmd.status() {
            Ok(st) => st.code().unwrap_or(1),
            Err(e) => {
                eprintln!("failed to invoke cargo build: {e}");
                1
            }
        }
    }
}

fn cmd_staticlib(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("USAGE:\n    ferrum staticlib <input.rs> <out.lib> [--seed <hex>] [--level <1..3>] [rustc-args...]");
        return 0;
    }
    let Some(wrapper) = find_ferrum_rustc_bin() else {
        eprintln!("ferrum-rustc.exe not found next to ferrum.exe or in PATH");
        return 1;
    };
    match Command::new(wrapper)
        .arg("build-staticlib")
        .args(args)
        .status()
    {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("failed to invoke ferrum-rustc: {e}");
            1
        }
    }
}

fn cmd_pass(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "USAGE:
    ferrum pass <input.bc/.ll> -o <out.obj/.bc> [--seed <hex>] [--level <1..3>] [--scope <substr>] [--no-cff] [--no-rodata] [--emit-bc] [--report]"
        );
        return 0;
    }
    let Some(ferrum_llvm) = find_ferrum_llvm_bin() else {
        eprintln!("ferrum-llvm.exe not found (build compiler pass or set FERRUM_LLVM_BIN)");
        return 1;
    };
    let mut mapped = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" if i + 1 < args.len() => {
                mapped.push(format!("--ferrum-seed={}", args[i + 1]));
                i += 2;
            }
            "--level" if i + 1 < args.len() => {
                mapped.push(format!("--ferrum-level={}", args[i + 1]));
                i += 2;
            }
            "--scope" if i + 1 < args.len() => {
                mapped.push(format!("--ferrum-scope={}", args[i + 1]));
                i += 2;
            }
            "--emit-bc" => {
                mapped.push("--emit-obj=false".to_string());
                i += 1;
            }
            "--report" => {
                mapped.push("--ferrum-report".to_string());
                i += 1;
            }
            other => {
                mapped.push(other.to_string());
                i += 1;
            }
        }
    }
    match Command::new(ferrum_llvm).args(&mapped).status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("failed to invoke ferrum-llvm: {e}");
            1
        }
    }
}

fn cmd_pack(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("USAGE:\n    ferrum pack <input.exe> <output.exe> [--seed <hex>]");
        return 0;
    }
    if args.len() < 2 {
        eprintln!("Usage: ferrum pack <input.exe> <output.exe> [--seed <hex>]");
        return 2;
    }
    let input = Path::new(&args[0]);
    let output = Path::new(&args[1]);
    let mut seed: Option<u64> = None;
    if args.len() >= 4 && args[2] == "--seed" {
        match parse_hex_u64(&args[3]) {
            Ok(v) => seed = Some(v),
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        }
    }
    if let Err(err) = pack_pe64_file(input, output, seed) {
        eprintln!("ferrum pack failed: {err}");
        return 1;
    }
    let in_len = fs::metadata(input).map(|m| m.len()).unwrap_or(0);
    let out_len = fs::metadata(output).map(|m| m.len()).unwrap_or(0);
    println!(
        "FerrumLLVM PE Crypter complete: {} ({in_len} bytes) -> {} ({out_len} bytes)",
        input.display(),
        output.display()
    );
    0
}

fn cmd_seal_assets(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("USAGE:\n    ferrum seal-assets <dir> <out.fas1> --seed <hex> --key <64-hex>");
        return 0;
    }
    if args.len() < 2 {
        eprintln!("Usage: ferrum seal-assets <dir> <out.fas1> --seed <hex> --key <64-hex>");
        return 2;
    }
    let dir = Path::new(&args[0]);
    let out_file = Path::new(&args[1]);
    let mut seed_arg: Option<String> = None;
    let mut key_arg: Option<String> = None;
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == "--seed" && i + 1 < args.len() {
            seed_arg = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--key" && i + 1 < args.len() {
            key_arg = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("Unknown argument: {}", args[i]);
            return 2;
        }
    }
    let (Some(s_raw), Some(k_raw)) = (seed_arg, key_arg) else {
        eprintln!("Both --seed and --key are required");
        return 2;
    };
    let seed = match parse_hex_u64(&s_raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let key = match parse_hex_32(&k_raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let blob = match seal_directory_to_bytes(dir, &key, seed) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Asset seal failed: {e}");
            return 1;
        }
    };
    if let Err(e) = fs::write(out_file, &blob) {
        eprintln!("Write failed: {e}");
        return 1;
    }
    println!("Sealed {} bytes into {}", blob.len(), out_file.display());
    0
}

fn cmd_audit(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("USAGE:\n    ferrum audit <exe> [--json] [--forbid <pat>...]");
        return 0;
    }
    if args.is_empty() {
        eprintln!("Usage: ferrum audit <exe> [--json] [--forbid <pat>...]");
        return 2;
    }
    let exe_path = Path::new(&args[0]);
    let mut json_mode = false;
    let mut forbidden: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "--json" {
            json_mode = true;
            i += 1;
        } else if args[i] == "--forbid" && i + 1 < args.len() {
            forbidden.push(args[i + 1].clone());
            i += 2;
        } else {
            forbidden.push(args[i].clone());
            i += 1;
        }
    }
    let data = match fs::read(exe_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Read failed: {e}");
            return 1;
        }
    };
    let frefs: Vec<&str> = forbidden.iter().map(String::as_str).collect();
    let report = match audit_pe_bytes(&data, &frefs) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("PE audit failed: {e}");
            return 1;
        }
    };
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("File: {}", exe_path.display());
        println!(
            "Format: {} | ASLR: {} | NX/DEP: {} | CFG: {} | DebugDir: {}",
            if report.is_pe64 { "PE32+" } else { "PE32" },
            report.has_aslr,
            report.has_nx_dep,
            report.has_cfg,
            report.has_debug_dir
        );
        println!("PDB Leaks: {}", report.pdb_paths.len());
        for s in &report.sections {
            println!(
                "  Section {:<8} raw={:<8} virt={:<8} entropy={:.4}",
                s.name, s.raw_size, s.virtual_size, s.entropy
            );
        }
        if !report.matched_forbidden.is_empty() {
            println!("Forbidden Hits: {:?}", report.matched_forbidden);
        }
    }
    if !report.matched_forbidden.is_empty() || !report.pdb_paths.is_empty() {
        return 1;
    }
    0
}

fn cmd_doctor(args: &[String]) -> i32 {
    let json_mode = args.iter().any(|a| a == "--json");
    let rustc = find_in_path("rustc.exe");
    let cargo = find_in_path("cargo.exe");
    let ferrum_llvm = find_ferrum_llvm_bin();
    let ferrum_rustc = find_ferrum_rustc_bin();
    let clang = find_clang_bin();
    let lld_link = find_lld_link_bin().map(|(p, _)| p);
    let msvc_link = find_msvc_tool("link.exe");
    let msvc_lib = find_msvc_tool("lib.exe");

    let fmt_opt = |o: &Option<PathBuf>| -> serde_json::Value {
        match o {
            Some(p) => serde_json::Value::String(p.display().to_string()),
            None => serde_json::Value::Null,
        }
    };

    let core_ok =
        rustc.is_some() && cargo.is_some() && ferrum_llvm.is_some() && ferrum_rustc.is_some();

    if json_mode {
        let obj = serde_json::json!({
            "ready": core_ok,
            "rustc": fmt_opt(&rustc),
            "cargo": fmt_opt(&cargo),
            "ferrum_llvm": fmt_opt(&ferrum_llvm),
            "ferrum_rustc": fmt_opt(&ferrum_rustc),
            "clang": fmt_opt(&clang),
            "lld_link": fmt_opt(&lld_link),
            "msvc_link": fmt_opt(&msvc_link),
            "msvc_lib": fmt_opt(&msvc_lib),
        });
        println!("{}", serde_json::to_string_pretty(&obj).unwrap());
    } else {
        let show = |name: &str, o: &Option<PathBuf>| match o {
            Some(p) => println!("[OK]   {:<14} {}", name, p.display()),
            None => println!("[MISS] {:<14} not found", name),
        };
        show("rustc", &rustc);
        show("cargo", &cargo);
        show("ferrum-llvm", &ferrum_llvm);
        show("ferrum-rustc", &ferrum_rustc);
        show("clang", &clang);
        show("lld-link", &lld_link);
        show("link.exe", &msvc_link);
        show("lib.exe", &msvc_lib);
    }

    if core_ok {
        0
    } else {
        1
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_help();
        process::exit(2);
    }
    let rc = match args[1].as_str() {
        "build" => cmd_build(&args[2..]),
        "staticlib" => cmd_staticlib(&args[2..]),
        "pass" => cmd_pass(&args[2..]),
        "pack" => cmd_pack(&args[2..]),
        "seal-assets" => cmd_seal_assets(&args[2..]),
        "audit" => cmd_audit(&args[2..]),
        "doctor" => cmd_doctor(&args[2..]),
        "version" | "--version" | "-V" => {
            println!("FerrumLLVM {VERSION} — Copyright (c) 2026-2027 BOZO");
            0
        }
        "help" | "--help" | "-h" => {
            print_help();
            0
        }
        other => {
            eprintln!("Unknown command: {other}");
            2
        }
    };
    process::exit(rc);
}
