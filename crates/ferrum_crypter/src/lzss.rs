pub fn compress_lzss(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    let mut pos = 0usize;
    let len = input.len();
    const WIN_SIZE: usize = 4095;
    const MIN_MATCH: usize = 3;
    const MAX_MATCH: usize = 18;

    let mut head = vec![usize::MAX; 65536];

    while pos < len {
        let flag_idx = out.len();
        out.push(0u8);
        let mut flags = 0u8;

        for bit in 0..8 {
            if pos >= len {
                break;
            }
            let mut best_len = 0usize;
            let mut best_dist = 0usize;

            if pos + MIN_MATCH <= len {
                let h = ((input[pos] as usize) << 8)
                    ^ ((input[pos + 1] as usize) << 4)
                    ^ (input[pos + 2] as usize);
                let bucket = h & 0xFFFF;
                let prev = head[bucket];
                head[bucket] = pos;

                if prev != usize::MAX && pos > prev && (pos - prev) <= WIN_SIZE {
                    let dist = pos - prev;
                    let limit = MAX_MATCH.min(len - pos);
                    let mut mlen = 0usize;
                    while mlen < limit && input[prev + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen >= MIN_MATCH {
                        best_len = mlen;
                        best_dist = dist;
                    }
                }
            }

            if best_len >= MIN_MATCH {
                flags |= 1u8 << bit;
                let token: u16 = ((best_dist as u16) << 4) | ((best_len - MIN_MATCH) as u16 & 0x0F);
                out.extend_from_slice(&token.to_le_bytes());
                let step = best_len;
                for k in 1..step {
                    if pos + k + MIN_MATCH <= len {
                        let hk = ((input[pos + k] as usize) << 8)
                            ^ ((input[pos + k + 1] as usize) << 4)
                            ^ (input[pos + k + 2] as usize);
                        head[hk & 0xFFFF] = pos + k;
                    }
                }
                pos += step;
            } else {
                out.push(input[pos]);
                pos += 1;
            }
        }
        out[flag_idx] = flags;
    }
    out
}

pub fn decompress_lzss(compressed: &[u8], expected_len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len);
    let mut ip = 0usize;
    while out.len() < expected_len && ip < compressed.len() {
        let flags = compressed[ip];
        ip += 1;
        for bit in 0..8 {
            if out.len() >= expected_len || ip >= compressed.len() {
                break;
            }
            if (flags & (1u8 << bit)) != 0 {
                if ip + 2 > compressed.len() {
                    return None;
                }
                let tok = u16::from_le_bytes([compressed[ip], compressed[ip + 1]]);
                ip += 2;
                let dist = (tok >> 4) as usize;
                let mlen = ((tok & 0x0F) as usize) + 3;
                if dist == 0 || dist > out.len() || out.len() + mlen > expected_len {
                    return None;
                }
                let start = out.len() - dist;
                for i in 0..mlen {
                    let b = out[start + i];
                    out.push(b);
                }
            } else {
                out.push(compressed[ip]);
                ip += 1;
            }
        }
    }
    if out.len() == expected_len {
        Some(out)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzss_roundtrip_mixed_data() {
        let mut src = Vec::new();
        for i in 0..128 {
            src.extend_from_slice(b"FERRUM_CRYPTER_BLOCK_PATTERN_2027_");
            src.push(i as u8);
        }
        let comp = compress_lzss(&src);
        assert!(comp.len() < src.len());
        let dec = decompress_lzss(&comp, src.len()).unwrap();
        assert_eq!(dec, src);
    }
}
