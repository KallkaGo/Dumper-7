"""Validate leaked UE offsets against the image on disk.

Given RVAs that are supposed to be functions (e.g. FName::AppendString), dump the
bytes and decode every RIP-relative reference inside the first window. A valid
match means the offsets belong to this exact build: AppendString must reference
GNames, and the decoded targets must land in the writable data range.

Usage:
    python verify_offsets.py <image> <rva> [<rva> ...] [--window 0x200]
"""

import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pe_probe import PeImage  # noqa: E402

REX = set(range(0x48, 0x50))
ONE_BYTE_MEM_OPS = {0x8D, 0x8B, 0x89, 0x3B, 0x39, 0x03, 0x2B, 0x85, 0x01, 0x09, 0x31, 0x33, 0x21, 0x23, 0x63, 0x87, 0x8F, 0xFF, 0xC7, 0x0F}


def rva_to_file(img, rva):
    for s in img.sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
            delta = rva - s["va"]
            if delta >= s["rawsize"]:
                return None
            return s["rawptr"] + delta
    return None


def owner_section(img, rva):
    for s in img.sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
            return s
    return None


def decode_xrefs(buf, base_rva):
    out = []
    for i in range(len(buf) - 7):
        if buf[i] not in REX:
            continue
        op = buf[i + 1]
        if op not in ONE_BYTE_MEM_OPS:
            continue
        modrm = buf[i + 2]
        if (modrm & 0xC7) != 0x05:
            continue
        disp = struct.unpack_from("<i", buf, i + 3)[0]
        target_rva = base_rva + i + 7 + disp
        out.append((base_rva + i, op, target_rva))
    return out


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    import math
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("rvas", nargs="+", help="RVAs as hex, e.g. 0x22873050")
    ap.add_argument("--window", type=lambda v: int(v, 0), default=0x200)
    args = ap.parse_args()

    img = PeImage(args.image)
    img.describe()

    writable = [(s["va"], s["va"] + s["vsize"]) for s in img.sections if s["chars"] & 0x80000000]

    for rva_text in args.rvas:
        rva = int(rva_text, 0)
        sec = owner_section(img, rva)
        off = rva_to_file(img, rva)
        print(f"\n=== RVA {rva:#x} (VA {img.image_base + rva:#x})")
        print(f"    section: {sec['name'] if sec else '?'}  file offset: {off if off is None else hex(off)}")
        if off is None:
            print("    ! not present in file (uninitialized / virtual only)")
            continue

        with open(img.path, "rb") as f:
            f.seek(off)
            window = f.read(args.window)
            f.seek(off)
            probe = f.read(0x1000)

        print(f"    entropy(first 0x1000): {entropy(probe):.3f}")
        print(f"    first 32 bytes: {' '.join(f'{b:02x}' for b in window[:32])}")

        prologue_hits = sum(1 for b in window if b in (0x55, 0x40, 0x48, 0x4C, 0xFF, 0xE8, 0xE9))
        print(f"    prologue-ish bytes in window: {prologue_hits}/{len(window)}")

        xrefs = decode_xrefs(window, rva)
        print(f"    RIP-relative refs decoded: {len(xrefs)}")
        for site, op, target in xrefs[:24]:
            loc = next((f"{img.image_base + s:#x}.." for s, e in writable if s <= target < e), "")
            mark = "  <-- WRITABLE DATA" if loc else ""
            print(f"      @{site:#x} op={op:#04x} -> RVA {target:#x}{mark}")


if __name__ == "__main__":
    sys.exit(main())
