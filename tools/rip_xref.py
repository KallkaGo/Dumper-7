"""Statically locate GObjects by its FChunkedFixedUObjectArray field-access signature.

Scans executable sections for RIP-relative references (lea/mov/cmp reg, [rip+disp])
that target the writable data section, then looks for the tell-tale shape of a
chunked object array: four consecutive 4-byte-apart slots being referenced
(MaxElements/NumElements/MaxChunks/NumChunks at +0x10/+0x14/+0x18/+0x1C).

Usage:
    python rip_xref.py <image> [--top 20]
"""

import argparse
import struct
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pe_probe import PeImage  # noqa: E402

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

CHUNK = 16 * 1024 * 1024
REX_LEA_PREFIXES = (b"\x48\x8d", b"\x4c\x8d", b"\x49\x8d", b"\x4d\x8d")


def make_checker(ranges):
    def check(value):
        for start, end in ranges:
            if start <= value < end:
                return start, end
        return None
    return check


def scan(img, code_sections, target_ranges, progress=True):
    in_target = make_checker(target_ranges)
    xref_count = defaultdict(int)
    xref_sites = defaultdict(list)
    total = 0
    kept = 0

    with open(img.path, "rb") as f:
        for sec in code_sections:
            raw_start = sec["rawptr"]
            size = min(sec["rawsize"], sec["vsize"] or sec["rawsize"])
            pos = 0
            while pos < size:
                f.seek(raw_start + pos)
                buf = f.read(min(CHUNK + 16, size - pos))
                if not buf:
                    break
                limit = min(CHUNK, size - pos)
                base_va = img.image_base + sec["va"] + pos

                for prefix in REX_LEA_PREFIXES:
                    i = buf.find(prefix)
                    while i != -1 and i < limit:
                        total += 1
                        if i + 7 <= len(buf):
                            modrm = buf[i + 2]
                            if (modrm & 0xC7) == 0x05:
                                disp = struct.unpack_from("<i", buf, i + 3)[0]
                                site = base_va + i
                                target = site + 7 + disp
                                if in_target(target):
                                    xref_count[target] += 1
                                    if len(xref_sites[target]) < 6:
                                        xref_sites[target].append(site)
                                    kept += 1
                        i = buf.find(prefix, i + 1)

                pos += limit
            if progress:
                print(f"  scanned {sec['name']} RVA {sec['va']:#x} size {size:#x}", file=sys.stderr)

    return xref_count, xref_sites, total, kept


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--top", type=int, default=20)
    args = ap.parse_args()

    img = PeImage(args.image)
    img.describe()

    code = [s for s in img.sections if s["chars"] & IMAGE_SCN_MEM_EXECUTE and s["rawsize"]]
    writable = [s for s in img.sections if s["chars"] & IMAGE_SCN_MEM_WRITE and s["vsize"]]
    if not code or not writable:
        print("error: no executable or writable sections", file=sys.stderr)
        return 1

    print("executable sections:")
    for s in code:
        print(f"   {s['name']:<8} RVA {s['va']:#012x} vsize {s['vsize']:#012x} raw {s['rawsize']:#012x}")
    print("writable sections:")
    for s in writable:
        bss_start = s["rawptr"] + s["rawsize"]
        print(f"   {s['name']:<8} RVA {s['va']:#012x} vsize {s['vsize']:#012x} raw {s['rawsize']:#012x} "
              f"(initialized up to RVA {s['va'] + s['rawsize']:#x})")
    print()

    target_ranges = [(img.image_base + s["va"], img.image_base + s["va"] + s["vsize"]) for s in writable]

    xref_count, xref_sites, total, kept = scan(img, code, target_ranges)

    print(f"\nRIP-relative instruction candidates : {total}")
    print(f"targeting writable sections         : {kept} ({len(xref_count)} distinct addresses)")

    targets = set(xref_count)
    candidates = []
    for t in targets:
        slots = [t + 4 * k for k in range(4)]
        if all(s in targets for s in slots):
            score = sum(xref_count[s] for s in slots)
            candidates.append((score, t, slots))

    # also probe the UE5.8-style layout where the group starts at NumElements (+0x8)
    alt = []
    for t in targets:
        slots = [t + 4 * k for k in range(4)]
        if all(s in targets for s in slots) and t not in [c[1] for c in candidates]:
            alt.append((sum(xref_count[s] for s in slots), t, slots))

    candidates.sort(reverse=True)

    print(f"\nfour-slot signature groups: {len(candidates)}")
    print("\n=== top candidates (group base = GObjects + groupOffset) ===")
    for score, t, slots in candidates[: args.top]:
        owner = None
        for s in writable:
            start = img.image_base + s["va"]
            if start <= t < start + s["vsize"]:
                owner = s
                break
        rva = t - img.image_base
        bss_rva = owner["va"] + owner["rawsize"] if owner else 0
        where = "BSS" if owner and rva >= bss_rva else "init-data"
        print(f"\n score {score:>6}  base VA {t:#x}  RVA {rva:#x}  [{owner['name'] if owner else '?'} / {where}]")
        for k, s in enumerate(slots):
            print(f"    +{4 * k:#04x} -> VA {s:#x}  refs={xref_count[s]:<4} "
                  f"sites={[hex(x) for x in xref_sites[s][:4]]}")
        print(f"    => if layout is chunked(+0x10 maxElems), GObjects RVA = {t - img.image_base - 0x10:#x}")
        print(f"    => if layout is chunked(+0x8 numElems),  GObjects RVA = {t - img.image_base - 0x08:#x}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
