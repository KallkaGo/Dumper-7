"""Redirect Dumper-7's console output to files, so an end-to-end run can be inspected.

The dumper calls freopen_s(&d, "CONIN$", "r", stdin) and freopen_s(&d, "CONOUT$", "w", stderr).
Both literals are 8 bytes with the terminator, so they can be swapped for equal-length file
names in place. Only I/O redirection changes; the scan logic is untouched.

Usage:
    python patch_dumper_console.py <dll-in> <dll-out>
"""

import shutil
import sys
from pathlib import Path

REPLACEMENTS = {
    b"CONOUT$\0": b"out.txt\0",
    b"CONIN$\0": b"in.txt\0",
}


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])

    data = bytearray(src.read_bytes())
    print(f"input : {src}  ({len(data)} bytes)")

    total = 0
    for needle, replacement in REPLACEMENTS.items():
        assert len(needle) == len(replacement)
        count = data.count(needle)
        idx = data.find(needle)
        while idx != -1:
            data[idx:idx + len(needle)] = replacement
            idx = data.find(needle, idx + len(needle))
        print(f"  {needle!r} -> {replacement!r} : {count} replacement(s)")
        total += count

    if total == 0:
        print("error: no console literals found; the dumper may use the wide-char paths", file=sys.stderr)
        return 1

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(bytes(data))
    print(f"output: {dst}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
