use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PeError {
    #[error("Invalid MZ or PE signature")]
    InvalidPe,
    #[error("Unsupported PE optional magic")]
    UnsupportedMagic,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeAuditReport {
    pub is_pe64: bool,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    pub has_aslr: bool,
    pub has_nx_dep: bool,
    pub has_cfg: bool,
    pub has_debug_dir: bool,
    pub pdb_paths: Vec<String>,
    pub sections: Vec<PeSectionInfo>,
    pub matched_forbidden: Vec<String>,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

pub fn audit_pe_bytes(data: &[u8], forbidden: &[&str]) -> Result<PeAuditReport, PeError> {
    if data.len() < 0x80 || data[0..2] != [0x4D, 0x5A] {
        return Err(PeError::InvalidPe);
    }
    let lfanew = read_u32(data, 0x3C).ok_or(PeError::InvalidPe)? as usize;
    if data.get(lfanew..lfanew + 4) != Some(&[0x50, 0x45, 0x00, 0x00]) {
        return Err(PeError::InvalidPe);
    }
    let nsec = read_u16(data, lfanew + 6).ok_or(PeError::InvalidPe)? as usize;
    let opt_sz = read_u16(data, lfanew + 20).ok_or(PeError::InvalidPe)? as usize;
    let chars = read_u16(data, lfanew + 22).ok_or(PeError::InvalidPe)?;

    let opt_off = lfanew + 24;
    if opt_off + opt_sz > data.len() {
        return Err(PeError::InvalidPe);
    }
    let opt_magic = read_u16(data, opt_off).ok_or(PeError::InvalidPe)?;
    let (is_pe64, dll_chars, debug_rva, debug_sz) = match opt_magic {
        0x20B => {
            let dc = read_u16(data, opt_off + 70).unwrap_or(0);
            let drva = read_u32(data, opt_off + 112 + 6 * 8).unwrap_or(0);
            let dsz = read_u32(data, opt_off + 112 + 6 * 8 + 4).unwrap_or(0);
            (true, dc, drva, dsz)
        }
        0x10B => {
            let dc = read_u16(data, opt_off + 70).unwrap_or(0);
            let drva = read_u32(data, opt_off + 96 + 6 * 8).unwrap_or(0);
            let dsz = read_u32(data, opt_off + 96 + 6 * 8 + 4).unwrap_or(0);
            (false, dc, drva, dsz)
        }
        _ => return Err(PeError::UnsupportedMagic),
    };

    let mut sections = Vec::with_capacity(nsec);
    let sec_base = opt_off + opt_sz;
    for i in 0..nsec {
        let off = sec_base + i * 40;
        let Some(hdr) = data.get(off..off + 40) else {
            break;
        };
        let raw_name = &hdr[0..8];
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_string();
        let v_size = read_u32(hdr, 8).unwrap_or(0);
        let v_addr = read_u32(hdr, 12).unwrap_or(0);
        let r_size = read_u32(hdr, 16).unwrap_or(0);
        let r_off = read_u32(hdr, 20).unwrap_or(0);
        let slice = data
            .get(
                r_off as usize
                    ..(r_off as usize)
                        .saturating_add(r_size as usize)
                        .min(data.len()),
            )
            .unwrap_or(&[]);
        sections.push(PeSectionInfo {
            name,
            virtual_address: v_addr,
            virtual_size: v_size,
            raw_offset: r_off,
            raw_size: r_size,
            entropy: shannon_entropy(slice),
        });
    }

    let mut pdb_paths = Vec::new();
    for pos in 0..data.len().saturating_sub(4) {
        if &data[pos..pos + 4] == b"RSDS" {
            let tail_start = pos + 24;
            if tail_start < data.len() {
                let end = data[tail_start..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| tail_start + p.min(260))
                    .unwrap_or((tail_start + 64).min(data.len()));
                let candidate = String::from_utf8_lossy(&data[tail_start..end]).to_string();
                if candidate.contains(".pdb") || candidate.contains("\\") {
                    pdb_paths.push(candidate);
                }
            }
        }
    }

    let mut matched_forbidden = Vec::new();
    for &pat in forbidden {
        if pat.is_empty() {
            continue;
        }
        let pb = pat.as_bytes();
        if data.windows(pb.len()).any(|w| w == pb) {
            matched_forbidden.push(pat.to_string());
        }
    }

    Ok(PeAuditReport {
        is_pe64,
        characteristics: chars,
        dll_characteristics: dll_chars,
        has_aslr: (dll_chars & 0x0040) != 0,
        has_nx_dep: (dll_chars & 0x0100) != 0,
        has_cfg: (dll_chars & 0x4000) != 0,
        has_debug_dir: debug_rva != 0 && debug_sz != 0,
        pdb_paths,
        sections,
        matched_forbidden,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pe_bytes() {
        assert!(matches!(
            audit_pe_bytes(b"NOTAPE", &[]),
            Err(PeError::InvalidPe)
        ));
    }
}
