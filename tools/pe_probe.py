"""Minimal PE probe: section table + chunked ASCII/UTF-16 string search.

Used to locate UE globals (GObjects/GNames) candidate modules without a full
disassembler. Read-only; never writes to the target file.
"""

import argparse
import struct
import sys
from pathlib import Path

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080

CHUNK = 8 * 1024 * 1024


class PeImage:
    def __init__(self, path):
        self.path = Path(path)
        self.size = self.path.stat().st_size
        with open(self.path, "rb") as f:
            head = f.read(0x1000)

        if head[:2] != b"MZ":
            raise ValueError("not an MZ image")

        self.e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if head[self.e_lfanew:self.e_lfanew + 4] != b"PE\0\0":
            raise ValueError("not a PE image")

        coff = self.e_lfanew + 4
        (self.machine, self.num_sections, self.timestamp, _sym, _nsym,
         self.opt_hdr_size, self.characteristics) = struct.unpack_from("<HHIIIHH", head, coff)

        opt = coff + 20
        self.opt_magic = struct.unpack_from("<H", head, opt)[0]
        self.is_64 = self.opt_magic == 0x20B
        self.image_base = struct.unpack_from("<Q" if self.is_64 else "<I", head, opt + 24)[0]
        self.size_of_image = struct.unpack_from("<I", head, opt + 56)[0]
        self.entry_point = struct.unpack_from("<I", head, opt + 16)[0]

        self.sections = []
        sec_off = opt + self.opt_hdr_size
        for i in range(self.num_sections):
            raw = head[sec_off + i * 40: sec_off + (i + 1) * 40]
            name = raw[:8].rstrip(b"\0").decode("latin-1")
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", raw, 8)
            chars = struct.unpack_from("<I", raw, 36)[0]
            self.sections.append({
                "name": name, "va": va, "vsize": vsize,
                "rawptr": rawptr, "rawsize": rawsize, "chars": chars,
            })

    def flags(self, sec):
        out = []
        if sec["chars"] & IMAGE_SCN_MEM_EXECUTE:
            out.append("X")
        if sec["chars"] & IMAGE_SCN_MEM_READ:
            out.append("R")
        if sec["chars"] & IMAGE_SCN_MEM_WRITE:
            out.append("W")
        if sec["chars"] & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
            out.append("BSS")
        return "".join(out)

    def describe(self):
        print(f"== {self.path.name}")
        print(f"   size           : {self.size:#x} ({self.size} bytes)")
        print(f"   machine        : {self.machine:#06x}  {'x64' if self.machine == 0x8664 else 'x86' if self.machine == 0x14c else '?'}")
        print(f"   image base     : {self.image_base:#x}")
        print(f"   size of image  : {self.size_of_image:#x}")
        print(f"   entry point    : {self.image_base + self.entry_point:#x}")
        print(f"   sections       : {self.num_sections}")
        print(f"   {'name':<10}{'RVA':>12}{'VSize':>12}{'RawPtr':>12}{'RawSize':>12}  flags")
        for s in self.sections:
            print(f"   {s['name']:<10}{s['va']:>#12x}{s['vsize']:>#12x}{s['rawptr']:>#12x}{s['rawsize']:>#12x}  {self.flags(s)}")
        print()

    def iter_chunks(self, only_section=None):
        targets = self.sections
        if only_section:
            targets = [s for s in self.sections if s["name"] == only_section]
            if not targets:
                raise ValueError(f"section {only_section!r} not found")
        with open(self.path, "rb") as f:
            for sec in targets:
                start = sec["rawptr"]
                end = start + min(sec["rawsize"], sec["vsize"] or sec["rawsize"])
                pos = start
                carry = b""
                while pos < end:
                    f.seek(pos)
                    buf = f.read(min(CHUNK, end - pos))
                    if not buf:
                        break
                    yield sec, pos - len(carry), carry + buf
                    carry = buf[-64:]
                    pos += len(buf)

    def search_multi(self, needles, encoding="ascii", only_section=None, limit=40):
        """Single pass over the image, all needles matched per chunk."""
        if encoding == "utf16":
            pats = {n: n.encode("utf-16-le") for n in needles}
        else:
            pats = {n: n.encode("latin-1") for n in needles}

        found = {n: [] for n in needles}
        for sec, base_off, buf in self.iter_chunks(only_section):
            for needle, pat in pats.items():
                if len(found[needle]) >= limit:
                    continue
                idx = buf.find(pat)
                while idx != -1 and len(found[needle]) < limit:
                    file_off = base_off + idx
                    rva = None
                    for s in self.sections:
                        if s["rawptr"] <= file_off < s["rawptr"] + s["rawsize"]:
                            rva = s["va"] + (file_off - s["rawptr"])
                            break
                    found[needle].append((file_off, rva, sec["name"]))
                    idx = buf.find(pat, idx + 1)
        return found

    def search(self, needle, encoding="ascii", only_section=None, limit=40):
        if encoding == "utf16":
            pat = needle.encode("utf-16-le")
        else:
            pat = needle.encode("latin-1")

        hits = []
        for sec, base_off, buf in self.iter_chunks(only_section):
            idx = buf.find(pat)
            while idx != -1 and len(hits) < limit:
                file_off = base_off + idx
                rva = None
                for s in self.sections:
                    if s["rawptr"] <= file_off < s["rawptr"] + s["rawsize"]:
                        rva = s["va"] + (file_off - s["rawptr"])
                        break
                hits.append((file_off, rva, sec["name"]))
                idx = buf.find(pat, idx + 1)
            if len(hits) >= limit:
                break
        return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--find", action="append", default=[], help="ASCII string to locate")
    ap.add_argument("--find-utf16", action="append", default=[], help="UTF-16 string to locate")
    ap.add_argument("--section", default=None, help="restrict search to this section")
    ap.add_argument("--limit", type=int, default=20)
    args = ap.parse_args()

    img = PeImage(args.image)
    img.describe()

    needles = list(args.find) + [f"u16:{s}" for s in args.find_utf16]

    if needles:
        ascii_needles = [n for n in needles if not n.startswith("u16:")]
        utf16_needles = [n[4:] for n in needles if n.startswith("u16:")]

        if ascii_needles:
            res = img.search_multi(ascii_needles, "ascii", args.section, args.limit)
            for needle in ascii_needles:
                hits = res[needle]
                print(f"-- ascii {needle!r}: {len(hits)} hit(s)")
                for file_off, rva, sec in hits:
                    loc = f"RVA {img.image_base + rva:#x}" if rva is not None else "RVA ?"
                    print(f"     file {file_off:#012x}  {loc}  [{sec}]")

        if utf16_needles:
            res = img.search_multi(utf16_needles, "utf16", args.section, args.limit)
            for needle in utf16_needles:
                hits = res[needle]
                print(f"-- utf16 {needle!r}: {len(hits)} hit(s)")
                for file_off, rva, sec in hits:
                    loc = f"RVA {img.image_base + rva:#x}" if rva is not None else "RVA ?"
                    print(f"     file {file_off:#012x}  {loc}  [{sec}]")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
