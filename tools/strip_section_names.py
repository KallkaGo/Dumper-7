"""Rename every PE section to '.std' in a copy of a binary.

Used to reproduce packer/protector behaviour: when no section is called '.data', the dumper's
first scan pass finds nothing and has to fall back to walking writable sections.

Usage:
    python strip_section_names.py <in.exe> <out.exe> [newname]
"""

import struct
import sys
from pathlib import Path


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    new_name = (sys.argv[3] if len(sys.argv) > 3 else ".std").encode("latin-1")

    if len(new_name) > 8:
        print("error: section name is limited to 8 bytes", file=sys.stderr)
        return 1

    data = bytearray(src.read_bytes())

    if data[:2] != b"MZ":
        print("error: not an MZ image", file=sys.stderr)
        return 1

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        print("error: not a PE image", file=sys.stderr)
        return 1

    num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + opt_size

    print(f"{src.name}: {num_sections} section(s)")

    padded = new_name.ljust(8, b"\0")[:8]

    for i in range(num_sections):
        entry = sec_off + i * 40
        old = bytes(data[entry:entry + 8]).rstrip(b"\0").decode("latin-1")
        data[entry:entry + 8] = padded
        print(f"  [{i}] {old!r} -> {new_name.decode('latin-1')!r}")

    dst.write_bytes(bytes(data))
    print(f"written: {dst}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
