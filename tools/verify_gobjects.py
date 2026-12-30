"""Verify expected GObjects / GNames / GWorld offsets against a live process.

Module bases are derived from MEM_IMAGE allocation bases instead of Toolhelp, because anti-cheat
handle protection commonly hooks the toolhelp path. Every derived base is tried, so the caller
does not need to know which module owns the engine.

Needs PROCESS_VM_READ, which handle protection only grants to elevated callers.

Usage:
    python verify_gobjects.py <pid> [rva ...]
"""

import ctypes
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gobjects_hunt as gh  # noqa: E402

DEFAULT_CANDIDATES = {
    "GObjects": 0x37E48AC0,
    "GNames": 0x37E0BE00,
    "GWorld": 0x38028F68,
}

ITEM_SHAPES = ((0x10, 0x00), (0x18, 0x00), (0x20, 0x00), (0x18, 0x08), (0x10, 0x08))
PROBES = (0x5, 0x1, 0x11, 0x2)


def i32(buf, off):
    return struct.unpack_from("<i", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def read_u64(handle, addr):
    raw = gh.read_mem(handle, addr, 8)
    return struct.unpack("<Q", raw)[0] if raw else None


def inspect_object_array(handle, mods, base, rva):
    """Return (proven, lines) for a candidate GObjects at base+rva."""
    lines = []
    address = base + rva
    buf = gh.read_mem(handle, address, 0x20)

    if not buf:
        return None, lines

    objects = u64(buf, 0x00)
    max_e = i32(buf, 0x10)
    num_e = i32(buf, 0x14)
    max_c = i32(buf, 0x18)
    num_c = i32(buf, 0x1C)

    # Cheap plausibility gate before touching more memory.
    if max_e <= 0 or num_e < 0 or num_e > max_e or max_c <= 0 or num_c < 0 or num_c > max_c:
        return False, lines

    if objects < 0x10000 or gh.in_any_module(objects, mods) is not None:
        return False, lines

    per_chunk = max_e // max_c if max_c else 0

    lines.append(f"    objects={objects:#x}  numElements={num_e:#x} ({num_e})  maxElements={max_e:#x} ({max_e})")
    lines.append(f"    numChunks={num_c:#x}  maxChunks={max_c:#x}  elementsPerChunk={per_chunk:#x}")

    chunk0 = read_u64(handle, objects)

    if not chunk0:
        lines.append("    -> chunk[0] unreadable")
        return False, lines

    lines.append(f"    chunk[0]={chunk0:#x}")

    for size, init_off in ITEM_SHAPES:
        objects_at = []
        ok = True

        for probe in PROBES:
            obj = read_u64(handle, chunk0 + init_off + probe * size)
            if not obj or obj < 0x10000:
                ok = False
                break
            objects_at.append(obj)

        if not ok:
            continue

        shared = None

        for offset in range(0x08, 0x24, 0x04):
            values = []
            for obj in objects_at:
                head = gh.read_mem(handle, obj, offset + 4)
                if not head:
                    values = None
                    break
                values.append(i32(head, offset))

            if values == list(PROBES):
                shared = offset
                break

        if shared is None:
            continue

        vtable = read_u64(handle, objects_at[0])
        vt_ok = vtable is not None and gh.in_any_module(vtable, mods) is not None

        lines.append(f"    -> itemSize={size:#x} itemObjectOffset={init_off:#x} "
                     f"uobjectIndexOffset={shared:#x} vtableInModule={vt_ok}")
        lines.append("       probed objects = " + ", ".join(f"{o:#x}" for o in objects_at))

        if not vt_ok:
            lines.append("       vtable not in any module -> rejected")
            continue

        return True, lines

    lines.append("    -> no probe shape matched")
    return False, lines


class Tee:
    """Duplicate every write to an extra stream, so an elevated run leaves a readable log."""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for stream in self.streams:
            try:
                stream.write(text)
                stream.flush()
            except Exception:  # noqa: BLE001
                pass

    def flush(self):
        for stream in self.streams:
            try:
                stream.flush()
            except Exception:  # noqa: BLE001
                pass


def install_log(path):
    handle = open(path, "w", encoding="utf-8")
    sys.stdout = Tee(sys.__stdout__, handle)
    sys.stderr = Tee(sys.__stderr__, handle)
    return handle


def get_modules(handle, pid):
    """Enumerate modules with every method that might survive handle protection.

    Anti-cheat layers hook different subsets: Toolhelp may work only for elevated callers, and the
    PEB page itself can be hidden outright, so each method is tried in turn.
    """
    attempts = (
        ("toolhelp", lambda: gh.list_modules(pid)),
        ("peb-loader-list", lambda: gh.list_modules_via_peb(handle)),
    )

    for label, attempt in attempts:
        try:
            modules = attempt()

            if modules:
                print(f"module source    : {label}")
                return modules
        except OSError as error:
            print(f"  ({label} enumeration failed: {error})")

    raise OSError("every module enumeration method failed")


def main():
    if "--log" in sys.argv:
        index = sys.argv.index("--log")
        install_log(sys.argv[index + 1])
        del sys.argv[index:index + 2]

    if len(sys.argv) < 2:
        print(__doc__)
        return 2

    pid = int(sys.argv[1], 0)
    candidates = dict(DEFAULT_CANDIDATES)

    if len(sys.argv) > 2:
        candidates = {f"rva{i}": int(argument, 0) for i, argument in enumerate(sys.argv[2:])}

    handle = gh.k32.OpenProcess(gh.PROCESS_QUERY_INFORMATION | gh.PROCESS_VM_READ, False, pid)

    if not handle:
        print(f"error: OpenProcess failed ({ctypes.get_last_error()}); run this elevated", file=sys.stderr)
        return 3

    try:
        mods = get_modules(handle, pid)
    except OSError as error:
        print(f"error: module enumeration failed: {error}", file=sys.stderr)
        return 4

    print(f"target           : pid {pid}")
    print(f"module bases     : {len(mods)}")

    for module in sorted(mods, key=lambda m: -m["size"])[:5]:
        print(f"   {module['base']:#014x}  size {module['size']:#012x}  {module['name']}")
    print()

    results = {}

    for name, rva in candidates.items():
        print(f"=== {name}  rva {rva:#x}")

        proven_base = None

        for module in mods:
            proven, lines = inspect_object_array(handle, mods, module["base"], rva)

            if proven:
                print(f"  base {module['base']:#x}  (module size {module['size']:#x})")
                for line in lines:
                    print(line)
                proven_base = module["base"]
                break

        if proven_base is not None:
            results[name] = proven_base
            print("  *** PROVEN ***")
        else:
            print("  not proven at any module base")
            # Report the first base that at least parsed, so field values are still visible.
            for module in sorted(mods, key=lambda m: -m["size"])[:3]:
                proven, lines = inspect_object_array(handle, mods, module["base"], rva)
                if lines:
                    print(f"  closest base {module['base']:#x}:")
                    for line in lines:
                        print(line)
                    break

        print()

    print("summary:")
    for name in candidates:
        print(f"   {name:<10} {'PROVEN at ' + hex(results[name]) if name in results else 'not proven'}")

    gh.k32.CloseHandle(handle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
