use std::collections::HashMap;
use std::fs;
use std::path::Path;

use ferrum_krypt::duplex::{ferrum_aead_open, ferrum_aead_seal};
use ferrum_krypt::vault_seed::sip_domain_u64;
use thiserror::Error;
use zeroize::Zeroize;

pub const FAS1_MAGIC: [u8; 4] = [0x46, 0x41, 0x53, 0x31];
pub const FAS1_VERSION: u16 = 1;

#[derive(Debug, Error)]
pub enum ShieldError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid FAS1 archive header or layout")]
    InvalidArchive,
    #[error("FAS1 integrity authentication failed")]
    Tampered,
    #[error("Invalid or unsafe asset path")]
    InvalidPath,
}

#[derive(Clone)]
struct SealedAsset {
    mime: String,
    nonce: [u8; 16],
    ciphertext: Vec<u8>,
    tag: [u8; 16],
}

pub struct Fas1Archive {
    domain_seed: u64,
    root_key: [u8; 32],
    entries: HashMap<String, SealedAsset>,
}

impl Drop for Fas1Archive {
    fn drop(&mut self) {
        self.root_key.zeroize();
    }
}

pub fn normalize_web_path(raw: &str) -> Result<String, ShieldError> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(ShieldError::InvalidPath);
    }
    let clean = raw.split('?').next().unwrap_or(raw).trim();
    let trimmed = clean.trim_start_matches('/');
    if trimmed.is_empty() {
        return Ok("index.html".to_string());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ShieldError::InvalidPath);
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

pub fn guess_mime(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}

fn collect_files_recursive(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), ShieldError> {
    let mut items: Vec<_> = fs::read_dir(cur)?.filter_map(Result::ok).collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let p = entry.path();
        if p.is_dir() {
            collect_files_recursive(root, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|_| ShieldError::InvalidPath)?
                .to_string_lossy()
                .replace('\\', "/");
            if rel.ends_with(".map") {
                continue;
            }
            let norm = normalize_web_path(&rel)?;
            let data = fs::read(&p)?;
            out.push((norm, data));
        }
    }
    Ok(())
}

pub fn seal_directory_to_bytes(
    dist_dir: &Path,
    root_key: &[u8; 32],
    domain_seed: u64,
) -> Result<Vec<u8>, ShieldError> {
    let mut files = Vec::new();
    collect_files_recursive(dist_dir, dist_dir, &mut files)?;
    if files.is_empty() {
        return Err(ShieldError::InvalidArchive);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&(files.len() as u32).to_le_bytes());

    let mut master_nonce = [0u8; 16];
    let n0 = sip_domain_u64(domain_seed, files.len() as u64, 0x4641_5331);
    let n1 = sip_domain_u64(domain_seed, 0x5348_4945u64, files.len() as u64);
    master_nonce[0..8].copy_from_slice(&n0.to_le_bytes());
    master_nonce[8..16].copy_from_slice(&n1.to_le_bytes());

    for (idx, (rel, mut plain)) in files.into_iter().enumerate() {
        let mime = guess_mime(&rel);
        let mut entry_nonce = master_nonce;
        let step_mix = sip_domain_u64(domain_seed, idx as u64, 0xAA01);
        for (k, b) in step_mix.to_le_bytes().iter().enumerate() {
            entry_nonce[k] ^= *b;
        }
        let mut aad = Vec::with_capacity(rel.len() + mime.len() + 8);
        aad.extend_from_slice(&(idx as u32).to_le_bytes());
        aad.extend_from_slice(rel.as_bytes());
        aad.push(0);
        aad.extend_from_slice(mime.as_bytes());

        let (ct, tag) = ferrum_aead_seal(
            root_key,
            &entry_nonce,
            &aad,
            &plain,
            domain_seed,
            (idx as u32).wrapping_add(200),
        );
        plain.zeroize();

        let path_bytes = rel.as_bytes();
        let mime_bytes = mime.as_bytes();
        body.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        body.extend_from_slice(&(mime_bytes.len() as u16).to_le_bytes());
        body.extend_from_slice(&entry_nonce);
        body.extend_from_slice(&tag);
        body.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        body.extend_from_slice(path_bytes);
        body.extend_from_slice(mime_bytes);
        body.extend_from_slice(&ct);
    }

    let (sealed_body, master_tag) = ferrum_aead_seal(
        root_key,
        &master_nonce,
        b"FAS1-ARCHIVE-V1",
        &body,
        domain_seed,
        199,
    );
    body.zeroize();

    let mut out = Vec::with_capacity(2 + 4 + 8 + 16 + 4 + sealed_body.len() + 16);
    out.extend_from_slice(&FAS1_MAGIC);
    out.extend_from_slice(&FAS1_VERSION.to_le_bytes());
    out.extend_from_slice(&domain_seed.to_le_bytes());
    out.extend_from_slice(&master_nonce);
    out.extend_from_slice(&(sealed_body.len() as u32).to_le_bytes());
    out.extend_from_slice(&sealed_body);
    out.extend_from_slice(&master_tag);
    Ok(out)
}

impl Fas1Archive {
    pub fn open_from_bytes(blob: &[u8], root_key: &[u8; 32]) -> Result<Self, ShieldError> {
        if blob.len() < 50 || blob[0..4] != FAS1_MAGIC {
            return Err(ShieldError::InvalidArchive);
        }
        let ver = u16::from_le_bytes([blob[4], blob[5]]);
        if ver != FAS1_VERSION {
            return Err(ShieldError::InvalidArchive);
        }
        let domain_seed = u64::from_le_bytes(blob[6..14].try_into().unwrap());
        let mut master_nonce = [0u8; 16];
        master_nonce.copy_from_slice(&blob[14..30]);
        let body_len = u32::from_le_bytes(blob[30..34].try_into().unwrap()) as usize;
        let expected = 34usize
            .checked_add(body_len)
            .and_then(|v| v.checked_add(16))
            .ok_or(ShieldError::InvalidArchive)?;
        if blob.len() != expected {
            return Err(ShieldError::InvalidArchive);
        }
        let sealed_body = &blob[34..34 + body_len];
        let mut master_tag = [0u8; 16];
        master_tag.copy_from_slice(&blob[34 + body_len..34 + body_len + 16]);

        let body = ferrum_aead_open(
            root_key,
            &master_nonce,
            b"FAS1-ARCHIVE-V1",
            sealed_body,
            &master_tag,
            domain_seed,
            199,
        )
        .ok_or(ShieldError::Tampered)?;

        if body.len() < 4 {
            return Err(ShieldError::InvalidArchive);
        }
        let count = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
        if count > 4096 {
            return Err(ShieldError::InvalidArchive);
        }
        let mut entries = HashMap::with_capacity(count);
        let mut pos = 4usize;
        for _ in 0..count {
            if pos + 40 > body.len() {
                return Err(ShieldError::InvalidArchive);
            }
            let plen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
            let mlen = u16::from_le_bytes([body[pos + 2], body[pos + 3]]) as usize;
            let mut entry_nonce = [0u8; 16];
            entry_nonce.copy_from_slice(&body[pos + 4..pos + 20]);
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&body[pos + 20..pos + 36]);
            let ct_len = u32::from_le_bytes(body[pos + 36..pos + 40].try_into().unwrap()) as usize;
            pos += 40;
            let need = plen
                .checked_add(mlen)
                .and_then(|v| v.checked_add(ct_len))
                .ok_or(ShieldError::InvalidArchive)?;
            if pos + need > body.len() {
                return Err(ShieldError::InvalidArchive);
            }
            let rel = std::str::from_utf8(&body[pos..pos + plen])
                .map_err(|_| ShieldError::InvalidArchive)?
                .to_string();
            pos += plen;
            let mime = std::str::from_utf8(&body[pos..pos + mlen])
                .map_err(|_| ShieldError::InvalidArchive)?
                .to_string();
            pos += mlen;
            let ciphertext = body[pos..pos + ct_len].to_vec();
            pos += ct_len;
            entries.insert(
                rel,
                SealedAsset {
                    mime,
                    nonce: entry_nonce,
                    ciphertext,
                    tag,
                },
            );
        }

        let mut indexed = Vec::with_capacity(entries.len());
        let mut keys: Vec<String> = entries.keys().cloned().collect();
        keys.sort();
        for (i, k) in keys.into_iter().enumerate() {
            let v = entries.remove(&k).unwrap();
            indexed.push((k, (i as u32, v)));
        }

        let mut final_map = HashMap::with_capacity(indexed.len());
        for (k, (_, v)) in indexed {
            final_map.insert(k, v);
        }

        Ok(Self {
            domain_seed,
            root_key: *root_key,
            entries: final_map,
        })
    }

    pub fn load_asset(&self, req_path: &str) -> Result<Option<(Vec<u8>, String)>, ShieldError> {
        let norm = normalize_web_path(req_path)?;
        let Some(entry) = self.entries.get(&norm) else {
            return Ok(None);
        };
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort();
        let idx = keys
            .iter()
            .position(|k| *k == &norm)
            .ok_or(ShieldError::InvalidArchive)?;
        let mut aad = Vec::with_capacity(norm.len() + entry.mime.len() + 8);
        aad.extend_from_slice(&(idx as u32).to_le_bytes());
        aad.extend_from_slice(norm.as_bytes());
        aad.push(0);
        aad.extend_from_slice(entry.mime.as_bytes());

        let pt = ferrum_aead_open(
            &self.root_key,
            &entry.nonce,
            &aad,
            &entry.ciphertext,
            &entry.tag,
            self.domain_seed,
            (idx as u32).wrapping_add(200),
        )
        .ok_or(ShieldError::Tampered)?;
        Ok(Some((pt, entry.mime.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_open_and_reject_traversal_or_tamper() {
        let dir = std::env::temp_dir().join("ferrum_asset_shield_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::write(
            dir.join("index.html"),
            b"<html><body>FerrumLLVM</body></html>",
        )
        .unwrap();
        fs::write(dir.join("assets").join("app.js"), b"console.log('ok');").unwrap();
        fs::write(dir.join("assets").join("app.js.map"), b"{}").unwrap();

        let key = [0x6Au8; 32];
        let seed = 0x7788_99AA_BBCC_DDEEu64;
        let blob = seal_directory_to_bytes(&dir, &key, seed).unwrap();
        let archive = Fas1Archive::open_from_bytes(&blob, &key).unwrap();

        let (html, mime) = archive.load_asset("/").unwrap().unwrap();
        assert_eq!(mime, "text/html; charset=utf-8");
        assert!(String::from_utf8_lossy(&html).contains("FerrumLLVM"));

        let (js, js_mime) = archive.load_asset("/assets/app.js").unwrap().unwrap();
        assert_eq!(js_mime, "application/javascript; charset=utf-8");
        assert_eq!(js, b"console.log('ok');");

        assert!(archive.load_asset("/assets/app.js.map").unwrap().is_none());
        assert!(matches!(
            archive.load_asset("/../secret"),
            Err(ShieldError::InvalidPath)
        ));

        let mut bad_blob = blob.clone();
        bad_blob[40] ^= 0xFF;
        assert!(matches!(
            Fas1Archive::open_from_bytes(&bad_blob, &key),
            Err(ShieldError::Tampered)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
