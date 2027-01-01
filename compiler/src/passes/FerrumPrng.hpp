#pragma once

#include <cstdint>
#include <string>

namespace ferrum_llvm {

class FerrumPrng {
public:
  explicit FerrumPrng(uint64_t seed) noexcept : state_(seed | 1ULL), step_(0ULL) {}

  static inline uint64_t rotl64(uint64_t x, unsigned n) noexcept {
    n &= 63u;
    return n ? ((x << n) | (x >> (64u - n))) : x;
  }

  static inline void sip_round(uint64_t v[4]) noexcept {
    v[0] += v[1];
    v[1] = rotl64(v[1], 13u) ^ v[0];
    v[0] = rotl64(v[0], 32u);
    v[2] += v[3];
    v[3] = rotl64(v[3], 16u) ^ v[2];
    v[0] += v[3];
    v[3] = rotl64(v[3], 21u) ^ v[0];
    v[2] += v[1];
    v[1] = rotl64(v[1], 17u) ^ v[2];
    v[2] = rotl64(v[2], 32u);
  }

  static uint64_t mix_bytes(uint64_t seed, uint64_t domain, const char *data, size_t len) noexcept {
    const uint64_t k0 = seed ^ 0x46455252554D5631ULL;
    const uint64_t k1 = rotl64(seed, 23u) ^ 0x5255535450415353ULL;
    uint64_t v[4] = {
        k0 ^ 0x736f6d6570736575ULL,
        k1 ^ 0x646f72616e646f6dULL,
        k0 ^ domain ^ 0x6c7967656e657261ULL,
        k1 ^ static_cast<uint64_t>(len) ^ 0x7465646279746573ULL,
    };
    size_t i = 0;
    while (i + 8 <= len) {
      uint64_t m = 0;
      for (size_t b = 0; b < 8; ++b) {
        m |= static_cast<uint64_t>(static_cast<uint8_t>(data[i + b])) << (8u * b);
      }
      v[3] ^= m;
      sip_round(v);
      sip_round(v);
      v[0] ^= m;
      i += 8;
    }
    uint64_t tail = static_cast<uint64_t>(len) << 56u;
    for (size_t b = 0; i + b < len; ++b) {
      tail |= static_cast<uint64_t>(static_cast<uint8_t>(data[i + b])) << (8u * b);
    }
    v[3] ^= tail;
    sip_round(v);
    sip_round(v);
    v[0] ^= tail;
    v[2] ^= 0xffULL;
    for (int r = 0; r < 4; ++r) {
      sip_round(v);
    }
    return v[0] ^ v[1] ^ v[2] ^ v[3];
  }

  uint64_t next_u64() noexcept {
    ++step_;
    const char *p = reinterpret_cast<const char *>(&step_);
    state_ = mix_bytes(state_, step_, p, sizeof(step_));
    return state_;
  }

  bool chance_percent(uint32_t pct) noexcept {
    if (pct >= 100u)
      return true;
    if (pct == 0u)
      return false;
    return (next_u64() % 100u) < pct;
  }

  FerrumPrng fork(const std::string &tag) const noexcept {
    return FerrumPrng(mix_bytes(state_, step_ ^ 0xA11Fu, tag.data(), tag.size()));
  }

private:
  uint64_t state_;
  uint64_t step_;
};

}
