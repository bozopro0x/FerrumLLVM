import json
import math
import os
import struct
import sys


FORBIDDEN_DEFAULT = [
    b"DEV_TEST_KEY",
    b"FERRUM_PRIVATE_SIGNING_KEY",
    b"MASTER_ADMIN_PASSWORD",
]


def shannon_entropy(chunk: bytes) -> float:
    if not chunk:
        return 0.0
    counts = [0] * 256
    for b in chunk:
        counts[b] += 1
    n = len(chunk)
    return -sum((c / n) * math.log2(c / n) for c in counts if c > 0)


def inspect_pe(path: str, extra_forbidden=None):
    data = open(path, "rb").read()
    if len(data) < 0x80 or data[:2] != b"MZ":
        raise ValueError(f"Not an MZ executable: {path}")
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[lfanew : lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"Invalid PE header: {path}")
    _, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, lfanew + 4)
    opt_off = lfanew + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20B), got 0x{magic:x}")
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
    dbg_rva, dbg_sz = struct.unpack_from("<II", data, opt_off + 112 + 6 * 8)

    sections = []
    sec_off = opt_off + opt_sz
    for i in range(nsec):
        off = sec_off + i * 40
        name = data[off : off + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsz, _, rsz, ra = struct.unpack_from("<IIII", data, off + 8)
        sections.append(
            {
                "name": name,
                "virtual_size": vsz,
                "raw_size": rsz,
                "entropy": round(shannon_entropy(data[ra : ra + rsz]), 4),
            }
        )

    rsds_hits = []
    idx = 0
    while True:
        idx = data.find(b"RSDS", idx)
        if idx == -1:
            break
        frag = data[idx + 24 : idx + 180].split(b"\x00", 1)[0]
        if b".pdb" in frag.lower() or b"\\" in frag:
            rsds_hits.append(frag.decode("utf-8", errors="replace"))
        idx += 4

    forbidden = list(FORBIDDEN_DEFAULT)
    if extra_forbidden:
        for pat in extra_forbidden:
            forbidden.append(pat.encode("utf-8"))

    hits = []
    for pat in forbidden:
        if pat in data:
            hits.append(pat.decode("utf-8", errors="replace"))

    return {
        "file": os.path.abspath(path),
        "size_bytes": len(data),
        "aslr": bool(dll_chars & 0x0040),
        "nx_dep": bool(dll_chars & 0x0100),
        "cfg": bool(dll_chars & 0x4000),
        "debug_dir_present": bool(dbg_rva or dbg_sz),
        "rsds_pdb_leaks": rsds_hits,
        "sections": sections,
        "forbidden_hits": hits,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage: verify_pe_purity.py <exe_path> [extra_forbidden...]", file=sys.stderr)
        return 2
    rep = inspect_pe(sys.argv[1], sys.argv[2:])
    print(json.dumps(rep, indent=2))
    if rep["forbidden_hits"] or rep["rsds_pdb_leaks"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
