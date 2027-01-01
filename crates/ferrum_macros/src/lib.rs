extern crate proc_macro;

use proc_macro::{Delimiter, Group, Punct, Spacing, TokenStream, TokenTree};

fn build_seed() -> u64 {
    let raw = env!("FERRUM_INTERNAL_SEED");
    let clean = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(clean, 16).unwrap_or(0x4645_5252_5641_554Cu64) | 1
}

#[inline(always)]
fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

fn sip_prf(seed: u64, domain: u64, bytes: &[u8]) -> u64 {
    let k0 = seed ^ 0x4645_5252_5348_4945u64;
    let k1 = seed.rotate_left(23) ^ 0x4C44_4B52_5950_5431u64;
    let mut v = [
        k0 ^ 0x736F_6D65_7073_6575u64,
        k1 ^ 0x646F_7261_6E64_6F6Du64,
        k0 ^ domain ^ 0x6C79_6765_6E65_7261u64,
        k1 ^ (bytes.len() as u64) ^ 0x7465_6462_7974_6573u64,
    ];
    for chunk in bytes.chunks(8) {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        let m = u64::from_le_bytes(buf);
        v[3] ^= m;
        for _ in 0..2 {
            sip_round(&mut v);
        }
        v[0] ^= m;
    }
    v[2] ^= 0xFFu64;
    for _ in 0..4 {
        sip_round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

fn emit_volatile_feistel_u64(target: u64, salt: u64) -> String {
    let k1 = sip_prf(salt, 1, &target.to_le_bytes());
    let k2 = sip_prf(salt, 2, &k1.to_le_bytes()) | 1;
    let rot = ((k1 % 49) + 5) as u32;
    let encoded = target.wrapping_add(k1).rotate_left(rot) ^ k2;
    format!(
        "{{ \
            let __e: u64 = unsafe {{ core::ptr::read_volatile(&{encoded:#018x}u64) }}; \
            let __k2: u64 = unsafe {{ core::ptr::read_volatile(&{k2:#018x}u64) }}; \
            let __k1: u64 = unsafe {{ core::ptr::read_volatile(&{k1:#018x}u64) }}; \
            let __u = __e ^ __k2; \
            __u.rotate_right({rot}u32).wrapping_sub(__k1) \
        }}"
    )
}

#[proc_macro]
pub fn ferrum_build_seed(_input: TokenStream) -> TokenStream {
    let seed = build_seed();
    emit_volatile_feistel_u64(seed, seed ^ 0x3A9C_71E4_2281_9905u64)
        .parse()
        .unwrap()
}

#[proc_macro]
pub fn ferrum_opaque_u64(input: TokenStream) -> TokenStream {
    let raw = input.to_string().trim().replace('_', "");
    let cleaned = raw
        .trim_end_matches("u64")
        .trim_end_matches("usize")
        .to_string();
    let val = if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).expect("ferrum_opaque_u64!: invalid hex")
    } else {
        cleaned
            .parse::<u64>()
            .expect("ferrum_opaque_u64!: invalid decimal")
    };
    let salt = sip_prf(build_seed(), 0x4F50_4151u64, raw.as_bytes());
    emit_volatile_feistel_u64(val, salt).parse().unwrap()
}

#[proc_macro]
pub fn ferrum_bytes(input: TokenStream) -> TokenStream {
    let raw = input.to_string();
    let inner = raw
        .trim()
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .expect("ferrum_bytes!: expected string literal");
    let plain = inner.as_bytes();
    let n = plain.len();
    let seed = sip_prf(build_seed(), 0x4259_5445u64 ^ (n as u64), plain);
    let mut enc = Vec::with_capacity(n);
    let mut st = seed;
    for (i, &b) in plain.iter().enumerate() {
        st = sip_prf(st, i as u64, &[(i & 0xFF) as u8]);
        let key_byte = ((st >> ((i & 7) * 8)) as u8) ^ ((i as u8).wrapping_mul(41));
        enc.push(b.wrapping_add(key_byte) ^ ((st >> 56) as u8));
    }
    let items: Vec<String> = enc.iter().map(|b| format!("{b:#04x}u8")).collect();
    let seed_expr = emit_volatile_feistel_u64(seed, seed ^ 0x1144_77AA_2255_88BBu64);
    let code = format!(
        "{{ \
            #[inline(always)] \
            fn __sip_r(v: &mut [u64; 4]) {{ \
                v[0] = v[0].wrapping_add(v[1]); v[1] = v[1].rotate_left(13) ^ v[0]; v[0] = v[0].rotate_left(32); \
                v[2] = v[2].wrapping_add(v[3]); v[3] = v[3].rotate_left(16) ^ v[2]; \
                v[0] = v[0].wrapping_add(v[3]); v[3] = v[3].rotate_left(21) ^ v[0]; \
                v[2] = v[2].wrapping_add(v[1]); v[1] = v[1].rotate_left(17) ^ v[2]; v[2] = v[2].rotate_left(32); \
            }} \
            let __enc: [u8; {n}] = [{}]; \
            let mut __out = [0u8; {n}]; \
            let mut __st: u64 = {seed_expr}; \
            let mut __i = 0usize; \
            while __i < {n} {{ \
                let __k0 = __st ^ 0x4645_5252_5348_4945u64; \
                let __k1 = __st.rotate_left(23) ^ 0x4C44_4B52_5950_5431u64; \
                let mut __v = [ \
                    __k0 ^ 0x736F_6D65_7073_6575u64, \
                    __k1 ^ 0x646F_7261_6E64_6F6Du64, \
                    __k0 ^ (__i as u64) ^ 0x6C79_6765_6E65_7261u64, \
                    __k1 ^ 1u64 ^ 0x7465_6462_7974_6573u64, \
                ]; \
                let __m = ((__i & 0xFF) as u64); \
                __v[3] ^= __m; \
                __sip_r(&mut __v); __sip_r(&mut __v); \
                __v[0] ^= __m; \
                __v[2] ^= 0xFFu64; \
                __sip_r(&mut __v); __sip_r(&mut __v); __sip_r(&mut __v); __sip_r(&mut __v); \
                __st = __v[0] ^ __v[1] ^ __v[2] ^ __v[3]; \
                let __kb = ((__st >> ((__i & 7) * 8)) as u8) ^ ((__i as u8).wrapping_mul(41)); \
                let __eb = unsafe {{ core::ptr::read_volatile(&__enc[__i]) }}; \
                __out[__i] = (__eb ^ ((__st >> 56) as u8)).wrapping_sub(__kb); \
                __i += 1; \
            }} \
            __out \
        }}",
        items.join(", ")
    );
    code.parse().unwrap()
}

#[proc_macro_attribute]
pub fn ferrum_reorder(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let tokens: Vec<TokenTree> = item.into_iter().collect();
    let mut prefix = Vec::new();
    let mut body: Option<Group> = None;
    for tt in tokens {
        if body.is_none() {
            if let TokenTree::Group(ref g) = tt {
                if g.delimiter() == Delimiter::Brace {
                    body = Some(g.clone());
                    continue;
                }
            }
            prefix.push(tt);
        }
    }
    let Some(g) = body else {
        let mut out = TokenStream::new();
        out.extend(prefix);
        return out;
    };
    let mut fields: Vec<Vec<TokenTree>> = Vec::new();
    let mut cur: Vec<TokenTree> = Vec::new();
    let mut depth: i32 = 0;
    let mut prev_minus = false;
    for tt in g.stream() {
        match &tt {
            TokenTree::Punct(p) if p.as_char() == '-' => {
                prev_minus = true;
                cur.push(tt);
            }
            TokenTree::Punct(p) if p.as_char() == '<' => {
                prev_minus = false;
                depth += 1;
                cur.push(tt);
            }
            TokenTree::Punct(p) if p.as_char() == '>' => {
                if !prev_minus {
                    depth = (depth - 1).max(0);
                }
                prev_minus = false;
                cur.push(tt);
            }
            TokenTree::Punct(p) if p.as_char() == ',' && depth == 0 => {
                prev_minus = false;
                if !cur.is_empty() {
                    fields.push(core::mem::take(&mut cur));
                }
            }
            _ => {
                prev_minus = false;
                cur.push(tt);
            }
        }
    }
    if !cur.is_empty() {
        fields.push(cur);
    }
    let hdr: String = prefix.iter().map(|t| t.to_string()).collect();
    let mut rng = sip_prf(build_seed(), 0x5245_4F52u64, hdr.as_bytes());
    if fields.len() > 1 {
        for i in (1..fields.len()).rev() {
            rng = sip_prf(rng, i as u64, hdr.as_bytes());
            let j = (rng as usize) % (i + 1);
            fields.swap(i, j);
        }
    }
    let mut inner_stream = TokenStream::new();
    for f in fields {
        inner_stream.extend(f);
        inner_stream.extend([TokenTree::Punct(Punct::new(',', Spacing::Alone))]);
    }
    let mut out = TokenStream::new();
    out.extend(prefix);
    out.extend([TokenTree::Group(Group::new(Delimiter::Brace, inner_stream))]);
    out
}
