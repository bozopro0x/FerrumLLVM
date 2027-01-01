use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ferrum_krypt::duplex::{ferrum_aead_seal, ferrum_digest256};
use ferrum_krypt::os_csprng_fill;
use ferrum_krypt::shares::SplitKey3;
use ferrum_krypt::vault_seed::sip_domain_u64;
use thiserror::Error;
use zeroize::Zeroize;

use crate::lzss::compress_lzss;

#[derive(Debug, Error)]
pub enum CrypterError {
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid PE64 image: {0}")]
    InvalidPe(String),
    #[error("Toolchain build failure: {0}")]
    Toolchain(String),
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct PeSection {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
}

#[allow(dead_code)]
struct ParsedPe64 {
    nt_off: usize,
    opt_off: usize,
    opt_size: usize,
    sec_table_off: usize,
    num_sections: usize,
    image_base: u64,
    sec_align: u32,
    file_align: u32,
    size_of_headers: u32,
    subsystem: u16,
    data_dirs: [(u32, u32); 16],
    sections: Vec<PeSection>,
}

fn r_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn r_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn r_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn w_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn w_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn w_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn align_up(v: u32, a: u32) -> u32 {
    if a == 0 {
        return v;
    }
    let rem = v % a;
    if rem == 0 {
        v
    } else {
        v + (a - rem)
    }
}

impl ParsedPe64 {
    fn parse(data: &[u8]) -> Result<Self, CrypterError> {
        if data.len() < 0x180 || &data[0..2] != b"MZ" {
            return Err(CrypterError::InvalidPe("Missing MZ header".to_string()));
        }
        let nt_off = r_u32(data, 0x3C) as usize;
        if nt_off + 0x108 > data.len() || &data[nt_off..nt_off + 4] != b"PE\0\0" {
            return Err(CrypterError::InvalidPe("Missing PE signature".to_string()));
        }
        let num_sections = r_u16(data, nt_off + 6) as usize;
        let opt_size = r_u16(data, nt_off + 20) as usize;
        let opt_off = nt_off + 24;
        if opt_off + opt_size > data.len() || r_u16(data, opt_off) != 0x020B {
            return Err(CrypterError::InvalidPe(
                "Not a valid PE32+ binary".to_string(),
            ));
        }
        let image_base = r_u64(data, opt_off + 24);
        let sec_align = r_u32(data, opt_off + 32);
        let file_align = r_u32(data, opt_off + 36);
        let size_of_headers = r_u32(data, opt_off + 60);
        let subsystem = r_u16(data, opt_off + 68);
        let num_dirs = r_u32(data, opt_off + 108).min(16) as usize;

        let mut data_dirs = [(0u32, 0u32); 16];
        for (i, slot) in data_dirs.iter_mut().enumerate().take(num_dirs) {
            *slot = (
                r_u32(data, opt_off + 112 + i * 8),
                r_u32(data, opt_off + 112 + i * 8 + 4),
            );
        }

        let sec_table_off = opt_off + opt_size;
        if sec_table_off + num_sections * 40 > data.len() {
            return Err(CrypterError::InvalidPe(
                "Truncated section headers".to_string(),
            ));
        }
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let off = sec_table_off + i * 40;
            let mut name = [0u8; 8];
            name.copy_from_slice(&data[off..off + 8]);
            sections.push(PeSection {
                name,
                virtual_size: r_u32(data, off + 8),
                virtual_address: r_u32(data, off + 12),
                raw_size: r_u32(data, off + 16),
                raw_offset: r_u32(data, off + 20),
                characteristics: r_u32(data, off + 36),
            });
        }

        Ok(Self {
            nt_off,
            opt_off,
            opt_size,
            sec_table_off,
            num_sections,
            image_base,
            sec_align,
            file_align,
            size_of_headers,
            subsystem,
            data_dirs,
            sections,
        })
    }

    fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                let delta = rva - s.virtual_address;
                if delta < s.raw_size {
                    return Some(s.raw_offset as usize + delta as usize);
                }
            }
        }
        None
    }

    fn section_containing_rva(&self, rva: u32) -> Option<&PeSection> {
        self.sections.iter().find(|s| {
            let span = s.virtual_size.max(s.raw_size);
            rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span)
        })
    }
}

fn ferrum_fnv_salted(bytes: &[u8], salt: u64, to_lower: bool) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325u64 ^ salt;
    for &b in bytes {
        let c = if to_lower && b.is_ascii_uppercase() {
            b + 32
        } else {
            b
        };
        h ^= c as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3u64);
        h ^= h >> 33;
    }
    h
}

fn sec_name_le(name: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*name)
}

fn make_low_entropy_lut(seed: u64) -> [u8; 64] {
    let mut deck = [0u8; 256];
    for (i, slot) in deck.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for i in (1..256).rev() {
        let rnd = sip_domain_u64(seed, 0x4C55_5431u64, i as u64) as usize;
        let j = rnd % (i + 1);
        deck.swap(i, j);
    }
    let mut lut = [0u8; 64];
    lut.copy_from_slice(&deck[..64]);
    lut
}

fn encode_low_entropy(raw: &[u8], lut: &[u8; 64]) -> Vec<u8> {
    let full = raw.len() / 3;
    let rem = raw.len() % 3;
    let out_len = full * 4
        + match rem {
            1 => 2,
            2 => 3,
            _ => 0,
        };
    let mut out = Vec::with_capacity(out_len);
    let (chunks3, tail) = raw.as_chunks::<3>();
    for chunk in chunks3 {
        let b0 = chunk[0];
        let b1 = chunk[1];
        let b2 = chunk[2];
        out.push(lut[((b0 >> 2) & 0x3F) as usize]);
        out.push(lut[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(lut[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize]);
        out.push(lut[(b2 & 0x3F) as usize]);
    }
    if rem == 1 {
        let b0 = tail[0];
        out.push(lut[((b0 >> 2) & 0x3F) as usize]);
        out.push(lut[((b0 & 0x03) << 4) as usize]);
    } else if rem == 2 {
        let b0 = tail[0];
        let b1 = tail[1];
        out.push(lut[((b0 >> 2) & 0x3F) as usize]);
        out.push(lut[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(lut[((b1 & 0x0F) << 2) as usize]);
    }
    out
}

#[derive(Clone)]
struct RsrcLeaf {
    type_id: u32,
    name_id: u32,
    lang_id: u32,
    codepage: u32,
    data: Vec<u8>,
}

fn parse_id_rsrc_leaves(
    rsrc: &[u8],
    rsrc_va: u32,
    dir_off: usize,
    level: u8,
    ids: [u32; 3],
    out: &mut Vec<RsrcLeaf>,
) -> bool {
    if level > 3 || dir_off + 16 > rsrc.len() {
        return false;
    }
    let named = r_u16(rsrc, dir_off + 12) as usize;
    let id_cnt = r_u16(rsrc, dir_off + 14) as usize;
    if named != 0 {
        return false;
    }
    let total = id_cnt.min(4096);
    let entries_off = dir_off + 16;
    if entries_off + total * 8 > rsrc.len() {
        return false;
    }
    for i in 0..total {
        let pos = entries_off + i * 8;
        let id = r_u32(rsrc, pos);
        let off_data = r_u32(rsrc, pos + 4);
        if (id & 0x8000_0000) != 0 {
            return false;
        }
        let mut next_ids = ids;
        if (level as usize) < 3 {
            next_ids[level as usize] = id;
        }
        if (off_data & 0x8000_0000) != 0 {
            if level >= 2 {
                return false;
            }
            if !parse_id_rsrc_leaves(
                rsrc,
                rsrc_va,
                (off_data & 0x7FFF_FFFF) as usize,
                level + 1,
                next_ids,
                out,
            ) {
                return false;
            }
        } else {
            if level != 2 {
                return false;
            }
            let leaf_off = off_data as usize;
            if leaf_off + 16 > rsrc.len() {
                return false;
            }
            let data_rva = r_u32(rsrc, leaf_off);
            let data_sz = r_u32(rsrc, leaf_off + 4) as usize;
            let codepage = r_u32(rsrc, leaf_off + 8);
            if data_rva < rsrc_va {
                return false;
            }
            let rel = (data_rva - rsrc_va) as usize;
            if rel + data_sz > rsrc.len() {
                return false;
            }
            out.push(RsrcLeaf {
                type_id: next_ids[0],
                name_id: next_ids[1],
                lang_id: next_ids[2],
                codepage,
                data: rsrc[rel..rel + data_sz].to_vec(),
            });
        }
    }
    true
}

type RsrcLangEntry = (u32, u32, bool, Vec<u8>);
type RsrcTree = BTreeMap<u32, BTreeMap<u32, Vec<RsrcLangEntry>>>;

fn build_rsrc_section_with_rcdata(
    existing_leaves: &[RsrcLeaf],
    rcdata_payload: &[u8],
    rsrc_va: u32,
) -> (Vec<u8>, u32) {
    let mut tree: RsrcTree = BTreeMap::new();
    for leaf in existing_leaves {
        tree.entry(leaf.type_id)
            .or_default()
            .entry(leaf.name_id)
            .or_default()
            .push((leaf.lang_id, leaf.codepage, false, leaf.data.clone()));
    }
    tree.entry(10u32)
        .or_default()
        .entry(101u32)
        .or_default()
        .push((1033u32, 0u32, true, rcdata_payload.to_vec()));

    let mut leaf_count = 0usize;
    let type_cnt = tree.len();
    let l2_off = 16 + type_cnt * 8;
    let mut l3_off = l2_off;
    for names in tree.values() {
        l3_off += 16 + names.len() * 8;
    }
    let mut data_entry_off = l3_off;
    for names in tree.values() {
        for langs in names.values() {
            data_entry_off += 16 + langs.len() * 8;
            leaf_count += langs.len();
        }
    }
    let header_total = data_entry_off + leaf_count * 16;
    let first_data_off = header_total.div_ceil(16) * 16;

    let mut total_data_len = 0usize;
    for names in tree.values() {
        for langs in names.values() {
            for (_, _, _, data) in langs {
                total_data_len = total_data_len.div_ceil(16) * 16 + data.len();
            }
        }
    }

    let mut sec = vec![0u8; first_data_off + total_data_len];
    w_u16(&mut sec, 14, type_cnt as u16);

    let mut cur_l2 = l2_off;
    let mut cur_l3 = l3_off;
    let mut cur_de = data_entry_off;
    let mut cur_data = first_data_off;
    let mut rcdata_rva = 0u32;

    for (t_idx, (&type_id, names)) in tree.iter().enumerate() {
        let t_entry = 16 + t_idx * 8;
        w_u32(&mut sec, t_entry, type_id);
        w_u32(&mut sec, t_entry + 4, 0x8000_0000u32 | (cur_l2 as u32));

        w_u16(&mut sec, cur_l2 + 14, names.len() as u16);
        let this_l2 = cur_l2;
        cur_l2 += 16 + names.len() * 8;

        for (n_idx, (&name_id, langs)) in names.iter().enumerate() {
            let n_entry = this_l2 + 16 + n_idx * 8;
            w_u32(&mut sec, n_entry, name_id);
            w_u32(&mut sec, n_entry + 4, 0x8000_0000u32 | (cur_l3 as u32));

            w_u16(&mut sec, cur_l3 + 14, langs.len() as u16);
            let this_l3 = cur_l3;
            cur_l3 += 16 + langs.len() * 8;

            for (l_idx, (lang_id, cp, is_rcdata, data)) in langs.iter().enumerate() {
                cur_data = cur_data.div_ceil(16) * 16;
                let data_rva = rsrc_va + cur_data as u32;
                if *is_rcdata {
                    rcdata_rva = data_rva;
                }
                sec[cur_data..cur_data + data.len()].copy_from_slice(data);

                let l_entry = this_l3 + 16 + l_idx * 8;
                w_u32(&mut sec, l_entry, *lang_id);
                w_u32(&mut sec, l_entry + 4, cur_de as u32);

                w_u32(&mut sec, cur_de, data_rva);
                w_u32(&mut sec, cur_de + 4, data.len() as u32);
                w_u32(&mut sec, cur_de + 8, *cp);
                w_u32(&mut sec, cur_de + 12, 0);

                cur_data += data.len();
                cur_de += 16;
            }
        }
    }

    (sec, rcdata_rva)
}

fn rebase_resource_tree(
    rsrc: &mut [u8],
    dir_off: usize,
    old_rsrc_rva: u32,
    new_rsrc_rva: u32,
    depth: u8,
) {
    if depth > 4 || dir_off + 16 > rsrc.len() {
        return;
    }
    let named = r_u16(rsrc, dir_off + 12) as usize;
    let id_cnt = r_u16(rsrc, dir_off + 14) as usize;
    let total = named.saturating_add(id_cnt).min(4096);
    let entries_off = dir_off + 16;
    if entries_off + total * 8 > rsrc.len() {
        return;
    }
    for i in 0..total {
        let entry_pos = entries_off + i * 8;
        let off_data = r_u32(rsrc, entry_pos + 4);
        if (off_data & 0x8000_0000) != 0 {
            let sub_off = (off_data & 0x7FFF_FFFF) as usize;
            rebase_resource_tree(rsrc, sub_off, old_rsrc_rva, new_rsrc_rva, depth + 1);
        } else {
            let leaf_off = off_data as usize;
            if leaf_off + 16 <= rsrc.len() {
                let data_rva = r_u32(rsrc, leaf_off);
                let end_rva = old_rsrc_rva.saturating_add(rsrc.len() as u32);
                if data_rva >= old_rsrc_rva && data_rva < end_rva {
                    w_u32(rsrc, leaf_off, (data_rva - old_rsrc_rva) + new_rsrc_rva);
                }
            }
        }
    }
}

fn find_win_sdk_x64_dir() -> Result<PathBuf, CrypterError> {
    let base = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\Lib");
    let mut dirs = Vec::new();
    if let Ok(entries) = fs::read_dir(&base) {
        for e in entries.flatten() {
            let x64 = e.path().join("um").join("x64");
            if x64.join("kernel32.Lib").is_file() || x64.join("kernel32.lib").is_file() {
                dirs.push(x64);
            }
        }
    }
    dirs.sort();
    dirs.pop()
        .ok_or_else(|| CrypterError::Toolchain("Windows SDK um/x64 not found".to_string()))
}

fn resolve_sdk_lib(dir: &Path, stem: &str) -> Result<PathBuf, CrypterError> {
    let upper = dir.join(format!("{stem}.Lib"));
    if upper.is_file() {
        return Ok(upper);
    }
    let lower = dir.join(format!("{stem}.lib"));
    if lower.is_file() {
        return Ok(lower);
    }
    Err(CrypterError::Toolchain(format!(
        "Missing SDK library {stem}.lib in {}",
        dir.display()
    )))
}

fn find_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_llvm_bin_tool(exe_name: &str) -> Option<PathBuf> {
    for var in ["FERRUM_LLVM_DIR", "LLVM_DIR"] {
        if let Ok(base) = env::var(var) {
            let b = PathBuf::from(base.trim());
            let c1 = b.join("bin").join(exe_name);
            if c1.is_file() {
                return Some(c1);
            }
            let c2 = b.join(exe_name);
            if c2.is_file() {
                return Some(c2);
            }
        }
    }
    if let Some(p) = find_in_path(exe_name) {
        return Some(p);
    }
    let prog_llvm = PathBuf::from(r"C:\Program Files\LLVM\bin").join(exe_name);
    if prog_llvm.is_file() {
        return Some(prog_llvm);
    }
    for edition in ["Community", "Professional", "Enterprise", "BuildTools"] {
        let vs_llvm = PathBuf::from(format!(
            r"C:\Program Files\Microsoft Visual Studio\2022\{edition}\VC\Tools\Llvm\x64\bin"
        ))
        .join(exe_name);
        if vs_llvm.is_file() {
            return Some(vs_llvm);
        }
    }
    None
}

pub fn find_ferrum_llvm_bin() -> Option<PathBuf> {
    if let Ok(p) = env::var("FERRUM_LLVM_BIN") {
        let pb = PathBuf::from(p.trim());
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("ferrum-llvm.exe");
            if sibling.is_file() {
                return Some(sibling);
            }
            let mut cur = Some(dir);
            while let Some(d) = cur {
                let comp = d.join("compiler").join("bin").join("ferrum-llvm.exe");
                if comp.is_file() {
                    return Some(comp);
                }
                cur = d.parent();
            }
        }
    }
    let manifest_comp = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("compiler")
        .join("bin")
        .join("ferrum-llvm.exe");
    if manifest_comp.is_file() {
        return Some(manifest_comp);
    }
    find_in_path("ferrum-llvm.exe")
}

pub fn find_clang_bin() -> Option<PathBuf> {
    if let Ok(p) = env::var("FERRUM_CLANG") {
        let pb = PathBuf::from(p.trim());
        if pb.is_file() {
            return Some(pb);
        }
    }
    find_llvm_bin_tool("clang.exe")
}

pub fn find_lld_link_bin() -> Option<(PathBuf, bool)> {
    if let Ok(p) = env::var("FERRUM_LLD_LINK") {
        let pb = PathBuf::from(p.trim());
        if pb.is_file() {
            let needs_flavor = pb
                .file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.eq_ignore_ascii_case("rust-lld.exe"))
                .unwrap_or(false);
            return Some((pb, needs_flavor));
        }
    }
    if let Some(p) = find_llvm_bin_tool("lld-link.exe") {
        return Some((p, false));
    }
    if let Ok(out) = Command::new("rustc").arg("--print").arg("sysroot").output() {
        if out.status.success() {
            let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let rust_lld = PathBuf::from(sysroot)
                .join("lib")
                .join("rustlib")
                .join("x86_64-pc-windows-msvc")
                .join("bin")
                .join("rust-lld.exe");
            if rust_lld.is_file() {
                return Some((rust_lld, true));
            }
        }
    }
    None
}

struct StubBuildConfig {
    anc0: u64,
    anc1: u64,
    hash_salt: u64,
    text_sec_hash: u64,
    pack_magic: u64,
    h_k32: u64,
    h_ntdll: u64,
    h_idp: u64,
    h_raf: u64,
    h_nqip: u64,
    tok0: u64,
    tok1: u64,
    tok2: u64,
    tok3: u64,
    stub_seed: u64,
    subsystem: u16,
}

fn build_obfuscated_stub_exe(
    work_dir: &Path,
    cfg: &StubBuildConfig,
) -> Result<Vec<u8>, CrypterError> {
    let clang_exe = find_clang_bin().ok_or_else(|| {
        CrypterError::Toolchain(
            "clang.exe not found (set FERRUM_CLANG or FERRUM_LLVM_DIR)".to_string(),
        )
    })?;
    let (lld_link, needs_flavor) = find_lld_link_bin().ok_or_else(|| {
        CrypterError::Toolchain("lld-link.exe / rust-lld.exe not found".to_string())
    })?;
    let ferrum_llvm = find_ferrum_llvm_bin().ok_or_else(|| {
        CrypterError::Toolchain(
            "ferrum-llvm.exe not found (build compiler pass or set FERRUM_LLVM_BIN)".to_string(),
        )
    })?;

    let sdk_dir = find_win_sdk_x64_dir()?;
    let kernel32_lib = resolve_sdk_lib(&sdk_dir, "kernel32")?;
    let user32_lib = resolve_sdk_lib(&sdk_dir, "user32")?;
    let advapi32_lib = resolve_sdk_lib(&sdk_dir, "advapi32")?;

    let stub_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("stub")
        .join("ferrum_stub.cpp");
    if !stub_src.is_file() {
        return Err(CrypterError::Toolchain(
            "Missing ferrum_stub.cpp".to_string(),
        ));
    }

    let bc_path = work_dir.join("ferrum_stub.bc");
    let obj_path = work_dir.join("ferrum_stub_obf.obj");
    let exe_path = work_dir.join("ferrum_stub_base.exe");

    let st1 = Command::new(&clang_exe)
        .arg("--target=x86_64-pc-windows-msvc")
        .arg("-std=c++17")
        .arg("-O2")
        .arg("-fno-stack-protector")
        .arg("-fno-exceptions")
        .arg("-fno-rtti")
        .arg("-fno-builtin")
        .arg("-emit-llvm")
        .arg("-c")
        .arg(format!("-DFERRUM_ANC0={:#018x}ULL", cfg.anc0))
        .arg(format!("-DFERRUM_ANC1={:#018x}ULL", cfg.anc1))
        .arg(format!("-DFERRUM_HASH_SALT={:#018x}ULL", cfg.hash_salt))
        .arg(format!(
            "-DFERRUM_TEXT_SEC_HASH={:#018x}ULL",
            cfg.text_sec_hash
        ))
        .arg(format!("-DFERRUM_PACK_MAGIC={:#018x}ULL", cfg.pack_magic))
        .arg(format!("-DFERRUM_H_K32={:#018x}ULL", cfg.h_k32))
        .arg(format!("-DFERRUM_H_NTDLL={:#018x}ULL", cfg.h_ntdll))
        .arg(format!("-DFERRUM_H_IDP={:#018x}ULL", cfg.h_idp))
        .arg(format!("-DFERRUM_H_RAF={:#018x}ULL", cfg.h_raf))
        .arg(format!("-DFERRUM_H_NQIP={:#018x}ULL", cfg.h_nqip))
        .arg(format!("-DFERRUM_TOK_0={:#018x}ULL", cfg.tok0))
        .arg(format!("-DFERRUM_TOK_1={:#018x}ULL", cfg.tok1))
        .arg(format!("-DFERRUM_TOK_2={:#018x}ULL", cfg.tok2))
        .arg(format!("-DFERRUM_TOK_3={:#018x}ULL", cfg.tok3))
        .arg(&stub_src)
        .arg("-o")
        .arg(&bc_path)
        .output()?;
    if !st1.status.success() {
        return Err(CrypterError::Toolchain(format!(
            "clang failed: {}",
            String::from_utf8_lossy(&st1.stderr)
        )));
    }

    let st2 = Command::new(&ferrum_llvm)
        .arg(&bc_path)
        .arg("-o")
        .arg(&obj_path)
        .arg("--ferrum-level=3")
        .arg(format!("--ferrum-seed={:#018x}", cfg.stub_seed))
        .arg("--ferrum-report")
        .output()?;
    if !st2.status.success() {
        return Err(CrypterError::Toolchain(format!(
            "ferrum-llvm failed: {}",
            String::from_utf8_lossy(&st2.stderr)
        )));
    }

    let sub_flag = if cfg.subsystem == 3 {
        "/SUBSYSTEM:CONSOLE"
    } else {
        "/SUBSYSTEM:WINDOWS"
    };
    let mut link_cmd = Command::new(&lld_link);
    if needs_flavor {
        link_cmd.arg("-flavor").arg("link");
    }
    let st3 = link_cmd
        .arg("/NOLOGO")
        .arg("/NODEFAULTLIB")
        .arg("/ENTRY:FerrumStubEntry")
        .arg(sub_flag)
        .arg("/BASE:0x140000000")
        .arg("/DYNAMICBASE")
        .arg("/NXCOMPAT")
        .arg("/FIXED:NO")
        .arg("/DEBUG:NONE")
        .arg("/OPT:REF")
        .arg("/OPT:ICF")
        .arg(format!("/OUT:{}", exe_path.display()))
        .arg(&obj_path)
        .arg(&kernel32_lib)
        .arg(&user32_lib)
        .arg(&advapi32_lib)
        .output()?;
    if !st3.status.success() {
        return Err(CrypterError::Toolchain(format!(
            "lld-link stub failed: {} {}",
            String::from_utf8_lossy(&st3.stdout),
            String::from_utf8_lossy(&st3.stderr)
        )));
    }

    Ok(fs::read(&exe_path)?)
}

fn append_section(
    pe_bytes: &mut Vec<u8>,
    name: [u8; 8],
    data: &[u8],
    virtual_size: u32,
    characteristics: u32,
) -> Result<(u32, u32), CrypterError> {
    let parsed = ParsedPe64::parse(pe_bytes)?;
    let last_sec_off = parsed.sec_table_off + parsed.num_sections * 40;
    if last_sec_off + 40 > parsed.size_of_headers as usize {
        return Err(CrypterError::InvalidPe(
            "No header room to append section".to_string(),
        ));
    }

    let next_va = parsed
        .sections
        .iter()
        .map(|s| {
            align_up(
                s.virtual_address + s.virtual_size.max(s.raw_size),
                parsed.sec_align,
            )
        })
        .max()
        .unwrap_or(parsed.sec_align);
    let next_va = align_up(next_va, parsed.sec_align);

    let file_len_aligned = align_up(pe_bytes.len() as u32, parsed.file_align);
    pe_bytes.resize(file_len_aligned as usize, 0u8);
    let raw_off = pe_bytes.len() as u32;
    let raw_size = align_up(data.len() as u32, parsed.file_align);
    pe_bytes.extend_from_slice(data);
    pe_bytes.resize((raw_off + raw_size) as usize, 0u8);

    pe_bytes[last_sec_off..last_sec_off + 8].copy_from_slice(&name);
    w_u32(pe_bytes, last_sec_off + 8, virtual_size);
    w_u32(pe_bytes, last_sec_off + 12, next_va);
    w_u32(pe_bytes, last_sec_off + 16, raw_size);
    w_u32(pe_bytes, last_sec_off + 20, raw_off);
    w_u32(pe_bytes, last_sec_off + 24, 0);
    w_u32(pe_bytes, last_sec_off + 28, 0);
    w_u16(pe_bytes, last_sec_off + 32, 0);
    w_u16(pe_bytes, last_sec_off + 34, 0);
    w_u32(pe_bytes, last_sec_off + 36, characteristics);

    w_u16(
        pe_bytes,
        parsed.nt_off + 6,
        (parsed.num_sections + 1) as u16,
    );
    let new_img_sz = align_up(next_va + virtual_size.max(raw_size), parsed.sec_align);
    w_u32(pe_bytes, parsed.opt_off + 56, new_img_sz);

    Ok((next_va, raw_off))
}

fn compute_text_digest_clean(pe_bytes: &[u8], domain_seed: u64) -> Result<[u8; 32], CrypterError> {
    let pe = ParsedPe64::parse(pe_bytes)?;
    let text_sec = pe
        .sections
        .iter()
        .find(|s| &s.name[..5] == b".text")
        .ok_or_else(|| CrypterError::InvalidPe("Stub missing .text".to_string()))?;

    let text_va = text_sec.virtual_address;
    let text_len = text_sec.virtual_size.min(text_sec.raw_size) as usize;
    let raw_start = text_sec.raw_offset as usize;
    if text_len == 0 || raw_start + text_len > pe_bytes.len() {
        return Err(CrypterError::InvalidPe(
            "Invalid stub .text bounds".to_string(),
        ));
    }
    let mut text_buf = pe_bytes[raw_start..raw_start + text_len].to_vec();

    let (rel_va, rel_sz) = pe.data_dirs[5];
    if rel_va != 0 && rel_sz >= 8 {
        if let Some(rel_sec) = pe.section_containing_rva(rel_va) {
            let rel_delta = (rel_va - rel_sec.virtual_address) as usize;
            let base_off = rel_sec.raw_offset as usize + rel_delta;
            if base_off + (rel_sz as usize) <= pe_bytes.len() {
                let rel_bytes = &pe_bytes[base_off..base_off + rel_sz as usize];
                let mut pos = 0usize;
                while pos + 8 <= rel_bytes.len() {
                    let page_rva = r_u32(rel_bytes, pos);
                    let blk_sz = r_u32(rel_bytes, pos + 4) as usize;
                    if blk_sz < 8 || pos + blk_sz > rel_bytes.len() {
                        break;
                    }
                    let mut epos = pos + 8;
                    while epos + 2 <= pos + blk_sz {
                        let e = r_u16(rel_bytes, epos);
                        if (e >> 12) == 10 {
                            let r_start = page_rva + (e & 0x0FFF) as u32;
                            let r_end = r_start + 8;
                            let t_end = text_va + text_len as u32;
                            if r_end > text_va && r_start < t_end {
                                let os = r_start.max(text_va) - text_va;
                                let oe = r_end.min(t_end) - text_va;
                                for p in os..oe {
                                    text_buf[p as usize] = 0u8;
                                }
                            }
                        }
                        epos += 2;
                    }
                    pos += blk_sz;
                }
            }
        }
    }

    Ok(ferrum_digest256(&text_buf, domain_seed, 0x5445u32))
}

fn find_anchor_in_data(pe_bytes: &[u8], anc0: u64, anc1: u64) -> Result<usize, CrypterError> {
    let pe = ParsedPe64::parse(pe_bytes)?;
    let data_sec = pe
        .sections
        .iter()
        .find(|s| &s.name[..5] == b".data")
        .ok_or_else(|| CrypterError::InvalidPe("Stub missing .data".to_string()))?;

    let start = data_sec.raw_offset as usize;
    let end = (start + data_sec.raw_size as usize).min(pe_bytes.len());
    let mut pat = [0u8; 16];
    pat[0..8].copy_from_slice(&anc0.to_le_bytes());
    pat[8..16].copy_from_slice(&anc1.to_le_bytes());

    let slice = &pe_bytes[start..end];
    let pos = slice
        .windows(16)
        .position(|w| w == pat)
        .ok_or_else(|| CrypterError::InvalidPe("Stub seal struct not located".to_string()))?;
    Ok(start + pos)
}

pub fn pack_pe64_file(
    input_path: &Path,
    output_path: &Path,
    build_seed: Option<u64>,
) -> Result<(), CrypterError> {
    let inner_bytes = fs::read(input_path)?;
    let inner_pe = ParsedPe64::parse(&inner_bytes)?;

    let mut rand_words = [0u8; 176];
    os_csprng_fill(&mut rand_words)
        .map_err(|_| CrypterError::Toolchain("OS CSPRNG unavailable".to_string()))?;

    let mut hdr_key = [0u8; 32];
    hdr_key.copy_from_slice(&rand_words[0..32]);
    let domain_seed = build_seed.unwrap_or_else(|| r_u64(&rand_words, 32) | 1);
    let mut base_nonce = [0u8; 16];
    base_nonce.copy_from_slice(&rand_words[40..56]);
    let mut root_key = [0u8; 32];
    root_key.copy_from_slice(&rand_words[56..88]);
    let stub_seed = r_u64(&rand_words, 88) | 1;
    let anc0 = r_u64(&rand_words, 96) | 1;
    let anc1 = r_u64(&rand_words, 104) | 1;
    let hash_salt = r_u64(&rand_words, 112) | 1;
    let pack_magic = r_u64(&rand_words, 120) | 1;
    let tok0 = r_u64(&rand_words, 128) | 1;
    let tok1 = r_u64(&rand_words, 136) | 1;
    let tok2 = r_u64(&rand_words, 144) | 1;
    let tok3 = r_u64(&rand_words, 152) | 1;
    let scrub0 = r_u64(&rand_words, 160);
    let scrub1 = r_u64(&rand_words, 168);
    rand_words.zeroize();

    let mut text_name = [0u8; 8];
    text_name[..5].copy_from_slice(b".text");
    let text_sec_hash = sip_domain_u64(hash_salt, sec_name_le(&text_name), 0x534543u64);

    let stub_cfg = StubBuildConfig {
        anc0,
        anc1,
        hash_salt,
        text_sec_hash,
        pack_magic,
        h_k32: ferrum_fnv_salted(b"kernel32.dll", hash_salt, true),
        h_ntdll: ferrum_fnv_salted(b"ntdll.dll", hash_salt, true),
        h_idp: ferrum_fnv_salted(b"IsDebuggerPresent", hash_salt, false),
        h_raf: ferrum_fnv_salted(b"RtlAddFunctionTable", hash_salt, false),
        h_nqip: ferrum_fnv_salted(b"NtQueryInformationProcess", hash_salt, false),
        tok0,
        tok1,
        tok2,
        tok3,
        stub_seed,
        subsystem: inner_pe.subsystem,
    };

    let tmp_dir = std::env::temp_dir().join(format!("ferrum_crypter_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;
    let build_res = build_obfuscated_stub_exe(&tmp_dir, &stub_cfg);
    let _ = fs::remove_dir_all(&tmp_dir);
    let mut outer_bytes = build_res?;

    let (inner_tls_rva, inner_tls_sz) = inner_pe.data_dirs[9];
    if inner_tls_rva != 0 && inner_tls_sz >= 40 {
        let in_tls_off = inner_pe
            .rva_to_offset(inner_tls_rva)
            .ok_or_else(|| CrypterError::InvalidPe("Invalid inner TLS RVA".to_string()))?;
        let in_start_va = r_u64(&inner_bytes, in_tls_off);
        let in_end_va = r_u64(&inner_bytes, in_tls_off + 8);
        let in_zfill = r_u32(&inner_bytes, in_tls_off + 32);
        let in_raw_len = in_end_va.saturating_sub(in_start_va) as usize;

        let outer_pe = ParsedPe64::parse(&outer_bytes)?;
        let (out_tls_rva, out_tls_sz) = outer_pe.data_dirs[9];
        if out_tls_rva == 0 || out_tls_sz < 40 {
            return Err(CrypterError::InvalidPe(
                "Stub missing TLS template".to_string(),
            ));
        }
        let out_tls_off = outer_pe
            .rva_to_offset(out_tls_rva)
            .ok_or_else(|| CrypterError::InvalidPe("Invalid outer TLS RVA".to_string()))?;
        let out_start_va = r_u64(&outer_bytes, out_tls_off);
        let out_end_va = r_u64(&outer_bytes, out_tls_off + 8);
        let out_cap = out_end_va.saturating_sub(out_start_va) as usize;
        if in_raw_len > out_cap {
            return Err(CrypterError::InvalidPe(format!(
                "Inner TLS raw size ({in_raw_len}) exceeds stub reserve ({out_cap})"
            )));
        }

        let out_raw_off = outer_pe
            .rva_to_offset((out_start_va - outer_pe.image_base) as u32)
            .ok_or_else(|| {
                CrypterError::InvalidPe("Invalid outer TLS raw data offset".to_string())
            })?;
        for b in &mut outer_bytes[out_raw_off..out_raw_off + out_cap] {
            *b = 0;
        }
        if in_raw_len > 0 {
            let in_raw_off = inner_pe
                .rva_to_offset((in_start_va - inner_pe.image_base) as u32)
                .ok_or_else(|| {
                    CrypterError::InvalidPe("Invalid inner TLS raw data offset".to_string())
                })?;
            let slice = inner_bytes[in_raw_off..in_raw_off + in_raw_len].to_vec();
            outer_bytes[out_raw_off..out_raw_off + in_raw_len].copy_from_slice(&slice);
        }
        w_u64(
            &mut outer_bytes,
            out_tls_off + 8,
            out_start_va + in_raw_len as u64,
        );
        w_u32(&mut outer_bytes, out_tls_off + 32, in_zfill);
    }

    let h_text = compute_text_digest_clean(&outer_bytes, domain_seed)?;
    let mut unlock_in = [0u8; 64];
    unlock_in[0..32].copy_from_slice(&h_text);
    unlock_in[32..40].copy_from_slice(&tok0.to_le_bytes());
    unlock_in[40..48].copy_from_slice(&tok1.to_le_bytes());
    unlock_in[48..56].copy_from_slice(&tok2.to_le_bytes());
    unlock_in[56..64].copy_from_slice(&tok3.to_le_bytes());
    let mut master_unlock = ferrum_digest256(&unlock_in, domain_seed, 0x464Bu32);
    unlock_in.zeroize();

    let compressed = compress_lzss(&inner_bytes);
    let (use_comp, payload_plain) = if compressed.len() < inner_bytes.len() {
        (true, compressed)
    } else {
        (false, inner_bytes.clone())
    };

    let uncompressed_size = inner_bytes.len() as u32;
    let compressed_size = payload_plain.len() as u32;
    let chunk_count = payload_plain.len().div_ceil(65536).max(1) as u32;
    let flags: u32 = if use_comp { 1 } else { 0 } | 2 | 4;

    let splits = SplitKey3::from_secret(&root_key, domain_seed);
    let (s_xor, s_add, s_rot) = splits.raw_parts();

    let mut raw_hdr = vec![0u8; 176];
    raw_hdr[0..8].copy_from_slice(&pack_magic.to_le_bytes());
    raw_hdr[8..16].copy_from_slice(&domain_seed.to_le_bytes());
    raw_hdr[16..20].copy_from_slice(&compressed_size.to_le_bytes());
    raw_hdr[20..24].copy_from_slice(&uncompressed_size.to_le_bytes());
    raw_hdr[24..28].copy_from_slice(&chunk_count.to_le_bytes());
    raw_hdr[28..32].copy_from_slice(&flags.to_le_bytes());
    raw_hdr[32..48].copy_from_slice(&base_nonce);
    for i in 0..32 {
        raw_hdr[48 + i] = s_xor[i] ^ master_unlock[i];
    }
    raw_hdr[80..112].copy_from_slice(s_add);
    raw_hdr[112..144].copy_from_slice(s_rot);
    let hdr_digest = ferrum_digest256(&raw_hdr[0..144], domain_seed, 0x4648u32);
    raw_hdr[144..176].copy_from_slice(&hdr_digest);

    let aad_slice = raw_hdr[0..144].to_vec();
    let mut hdr_nonce = [0u8; 16];
    hdr_nonce[0..8].copy_from_slice(&sip_domain_u64(domain_seed, 0x484452u64, 0u64).to_le_bytes());
    hdr_nonce[8..16].copy_from_slice(&sip_domain_u64(domain_seed, 0x484452u64, 1u64).to_le_bytes());
    let (enc_hdr, hdr_tag) =
        ferrum_aead_seal(&hdr_key, &hdr_nonce, &[], &raw_hdr, domain_seed, 0x4648u32);

    let mut sealed_hdr_key = [0u8; 32];
    for i in 0..32 {
        sealed_hdr_key[i] = hdr_key[i] ^ master_unlock[i];
    }
    hdr_key.zeroize();
    master_unlock.zeroize();

    let h_text_w0 = u64::from_le_bytes(h_text[0..8].try_into().unwrap());
    let chk_word = sip_domain_u64(h_text_w0 ^ tok0 ^ tok2, domain_seed, 0x434Bu64);

    let mut cur_key = root_key;
    root_key.zeroize();
    let mut tags = Vec::with_capacity(chunk_count as usize * 16);
    let mut enc_chunks = Vec::with_capacity(payload_plain.len());

    for (ci, chunk) in payload_plain.chunks(65536).enumerate() {
        let idx = ci as u32;
        let mut cnonce = base_nonce;
        let idx_bytes = idx.to_le_bytes();
        for k in 0..4 {
            cnonce[k] ^= idx_bytes[k];
        }
        let (ct, tag) = ferrum_aead_seal(
            &cur_key,
            &cnonce,
            &aad_slice,
            chunk,
            domain_seed,
            0x4650u32 + idx,
        );
        tags.extend_from_slice(&tag);
        enc_chunks.extend_from_slice(&ct);

        if idx + 1 < chunk_count {
            let mut rbuf = [0u8; 56];
            rbuf[0..32].copy_from_slice(&cur_key);
            rbuf[32..48].copy_from_slice(&tag);
            if (idx & 63) == 63 {
                rbuf[48..56].copy_from_slice(&chk_word.to_le_bytes());
                cur_key = ferrum_digest256(&rbuf, domain_seed, 0x5241u32 + idx);
            } else {
                cur_key = ferrum_digest256(&rbuf[..48], domain_seed, 0x5241u32 + idx);
            }
            rbuf.zeroize();
        }
    }
    cur_key.zeroize();

    let mut raw_container = Vec::with_capacity(176 + 16 + tags.len() + enc_chunks.len());
    raw_container.extend_from_slice(&enc_hdr);
    raw_container.extend_from_slice(&hdr_tag);
    raw_container.extend_from_slice(&tags);
    raw_container.extend_from_slice(&enc_chunks);

    let enc_lut = make_low_entropy_lut(domain_seed);
    let enc_container = encode_low_entropy(&raw_container, &enc_lut);

    let next_va = {
        let cur = ParsedPe64::parse(&outer_bytes)?;
        let end = cur
            .sections
            .iter()
            .map(|s| {
                align_up(
                    s.virtual_address + s.virtual_size.max(s.raw_size),
                    cur.sec_align,
                )
            })
            .max()
            .unwrap_or(cur.sec_align);
        align_up(end, cur.sec_align)
    };

    let mut existing_leaves = Vec::new();
    let mut parsed_id_ok = false;
    let (inner_rsrc_rva, inner_rsrc_sz) = inner_pe.data_dirs[2];
    let mut fallback_rsrc: Option<(Vec<u8>, u32, u32)> = None;
    if inner_rsrc_rva != 0 && inner_rsrc_sz >= 16 {
        if let Some(sec) = inner_pe.section_containing_rva(inner_rsrc_rva) {
            let start = sec.raw_offset as usize;
            let len = sec.raw_size as usize;
            if start + len <= inner_bytes.len() && len >= 16 {
                let slice = &inner_bytes[start..start + len];
                if parse_id_rsrc_leaves(
                    slice,
                    sec.virtual_address,
                    0,
                    0,
                    [0; 3],
                    &mut existing_leaves,
                ) {
                    parsed_id_ok = true;
                } else {
                    fallback_rsrc = Some((
                        slice.to_vec(),
                        sec.virtual_address,
                        sec.virtual_size.max(len as u32),
                    ));
                }
            }
        }
    }

    let (payload_rva, rsrc_sec_bytes, rsrc_dir_size) = match fallback_rsrc {
        Some((mut rsrc_blob, old_va, old_vsz)) if !parsed_id_ok => {
            rebase_resource_tree(&mut rsrc_blob, 0, old_va, next_va, 0);
            let off = align_up(rsrc_blob.len().max(old_vsz as usize) as u32, 64) as usize;
            rsrc_blob.resize(off, 0);
            let rc_rva = next_va + off as u32;
            rsrc_blob.extend_from_slice(&enc_container);
            (rc_rva, rsrc_blob, inner_rsrc_sz)
        }
        _ => {
            let (rsrc_sec, rc_rva) =
                build_rsrc_section_with_rcdata(&existing_leaves, &enc_container, next_va);
            let len = rsrc_sec.len() as u32;
            (rc_rva, rsrc_sec, len)
        }
    };

    let (actual_va, _) = append_section(
        &mut outer_bytes,
        *b".rsrc\0\0\0",
        &rsrc_sec_bytes,
        rsrc_sec_bytes.len() as u32,
        0x4000_0040,
    )?;
    if actual_va != next_va {
        return Err(CrypterError::InvalidPe(
            "Unexpected .rsrc VA shift".to_string(),
        ));
    }
    let cur_opt_off = ParsedPe64::parse(&outer_bytes)?.opt_off;
    w_u32(&mut outer_bytes, cur_opt_off + 112 + 2 * 8, actual_va);
    w_u32(
        &mut outer_bytes,
        cur_opt_off + 112 + 2 * 8 + 4,
        rsrc_dir_size,
    );

    let seal_off = find_anchor_in_data(&outer_bytes, anc0, anc1)?;
    outer_bytes[seal_off..seal_off + 8].copy_from_slice(&scrub0.to_le_bytes());
    outer_bytes[seal_off + 8..seal_off + 16].copy_from_slice(&scrub1.to_le_bytes());
    w_u64(&mut outer_bytes, seal_off + 16, payload_rva as u64);
    w_u64(&mut outer_bytes, seal_off + 24, enc_container.len() as u64);
    w_u64(&mut outer_bytes, seal_off + 32, domain_seed);
    outer_bytes[seal_off + 40..seal_off + 72].copy_from_slice(&sealed_hdr_key);
    outer_bytes[seal_off + 72..seal_off + 136].copy_from_slice(&enc_lut);

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_path, &outer_bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_low_entropy_ref(enc: &[u8], lut: &[u8; 64]) -> Vec<u8> {
        let mut rev = [0xFFu8; 256];
        for (i, &b) in lut.iter().enumerate() {
            rev[b as usize] = i as u8;
        }
        let rem = enc.len() % 4;
        let mut out = Vec::new();
        let (chunks4, tail) = enc.as_chunks::<4>();
        for c in chunks4 {
            let v0 = rev[c[0] as usize];
            let v1 = rev[c[1] as usize];
            let v2 = rev[c[2] as usize];
            let v3 = rev[c[3] as usize];
            assert!((v0 | v1 | v2 | v3) < 64);
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
        if rem == 2 {
            let v0 = rev[tail[0] as usize];
            let v1 = rev[tail[1] as usize];
            out.push((v0 << 2) | (v1 >> 4));
        } else if rem == 3 {
            let v0 = rev[tail[0] as usize];
            let v1 = rev[tail[1] as usize];
            let v2 = rev[tail[2] as usize];
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        out
    }

    #[test]
    fn low_entropy_roundtrip_and_shannon_bound() {
        let lut = make_low_entropy_lut(0x1234_5678_9ABC_DEF1u64);
        for len in [0usize, 1, 2, 3, 4, 5, 17, 255, 4096] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
            let enc = encode_low_entropy(&data, &lut);
            let dec = decode_low_entropy_ref(&enc, &lut);
            assert_eq!(dec, data);
        }

        let mut prng_data = vec![0u8; 65536];
        os_csprng_fill(&mut prng_data).unwrap();
        let enc = encode_low_entropy(&prng_data, &lut);
        let mut counts = [0usize; 256];
        for &b in &enc {
            counts[b as usize] += 1;
        }
        let n = enc.len() as f64;
        let entropy: f64 = counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = (c as f64) / n;
                -p * p.log2()
            })
            .sum();
        assert!(entropy <= 6.05, "unexpected high entropy: {entropy}");
    }
}
