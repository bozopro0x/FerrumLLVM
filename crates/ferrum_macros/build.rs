use std::collections::hash_map::RandomState;
use std::env;
use std::hash::{BuildHasher, Hasher};

fn main() {
    println!("cargo:rerun-if-env-changed=FERRUM_BUILD_SEED");
    let seed: u64 = if let Ok(raw) = env::var("FERRUM_BUILD_SEED") {
        let cleaned = raw
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw.trim().strip_prefix("0X"))
            .unwrap_or(raw.trim())
            .replace('_', "");
        u64::from_str_radix(&cleaned, 16)
            .or_else(|_| cleaned.parse::<u64>())
            .unwrap_or(0x4645_5252_5641_554Cu64)
            | 1
    } else {
        let s1 = RandomState::new().build_hasher().finish();
        let s2 = RandomState::new().build_hasher().finish();
        (s1 ^ s2.rotate_left(19)) | 1
    };
    println!("cargo:rustc-env=FERRUM_INTERNAL_SEED={seed:#018x}");
}
