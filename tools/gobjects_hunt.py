"""Locate GObjects in a live UE process by scanning module image data sections.

Independent of Dumper-7: opens the target read-only, walks committed writable
image regions, filters for FChunkedFixedUObjectArray-shaped candidates and then
validates them against the UObject::InternalIndex invariant.

Usage:
    python gobjects_hunt.py <pid|process-name> [--all-regions] [--verbose]
"""

import argparse
import ctypes
import struct
import sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE_READWRITE = 0x40
WRITABLE_PROTECTS = (PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE)

MAX_SCAN_REGION = 64 * 1024 * 1024


class MODULEENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", ctypes.c_void_p),
        ("szModule", ctypes.c_char * 256),
        ("szExePath", ctypes.c_char * 260),
    ]


class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_char * 260),
    ]


class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD),
        ("__alignment1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__alignment2", wintypes.DWORD),
    ]


k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                               ctypes.POINTER(MEMORY_BASIC_INFORMATION64), ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]

# Without explicit argtypes ctypes truncates the 64-bit snapshot handle to 32 bits and the
# enumeration fails with ERROR_PARTIAL_COPY (299).
k32.Process32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32)]
k32.Process32First.restype = wintypes.BOOL
k32.Process32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32)]
k32.Process32Next.restype = wintypes.BOOL
k32.Module32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
k32.Module32First.restype = wintypes.BOOL
k32.Module32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
k32.Module32Next.restype = wintypes.BOOL


def find_pid(name):
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        raise OSError(f"CreateToolhelp32Snapshot failed: {ctypes.get_last_error()}")
    try:
        entry = PROCESSENTRY32()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
        if not k32.Process32First(snap, ctypes.byref(entry)):
            raise OSError("Process32First failed")
        while True:
            exe = entry.szExeFile.decode("latin-1")
            if exe.lower() == name.lower() or exe.lower().startswith(name.lower()):
                return entry.th32ProcessID, exe
            if not k32.Process32Next(snap, ctypes.byref(entry)):
                return None, None
    finally:
        k32.CloseHandle(snap)


def list_modules(pid):
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snap == INVALID_HANDLE_VALUE:
        raise OSError(f"module snapshot failed: {ctypes.get_last_error()}")
    mods = []
    try:
        entry = MODULEENTRY32()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32)
        if not k32.Module32First(snap, ctypes.byref(entry)):
            raise OSError("Module32First failed")
        while True:
            mods.append({
                "name": entry.szModule.decode("latin-1"),
                "base": entry.modBaseAddr or 0,
                "size": entry.modBaseSize,
            })
            if not k32.Module32Next(snap, ctypes.byref(entry)):
                break
    finally:
        k32.CloseHandle(snap)
    return mods


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Reserved1", ctypes.c_void_p),
        ("PebBaseAddress", ctypes.c_void_p),
        ("Reserved2", ctypes.c_void_p * 2),
        ("UniqueProcessId", ctypes.c_void_p),
        ("Reserved3", ctypes.c_void_p),
    ]


def list_modules_via_peb(handle):
    """Walk the target's own loader list (PEB -> Ldr -> InMemoryOrderModuleList).

    Anti-cheat handle protection usually hooks Toolhelp and PSAPI, and walking the address space
    with VirtualQueryEx becomes unusably slow once that call is hooked as well. Reading the PEB
    only needs the read rights we already hold.
    """
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long

    pbi = PROCESS_BASIC_INFORMATION()
    status = ntdll.NtQueryInformationProcess(handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None)

    if status != 0:
        raise OSError(f"NtQueryInformationProcess failed: 0x{status & 0xFFFFFFFF:08X}")

    peb = pbi.PebBaseAddress or 0

    if not peb:
        raise OSError("PEB address is null")

    ldr_raw = read_mem(handle, peb + 0x18, 8)

    if not ldr_raw:
        raise OSError("PEB->Ldr unreadable")

    ldr = struct.unpack("<Q", ldr_raw)[0]
    head_addr = ldr + 0x20

    head_raw = read_mem(handle, head_addr, 8)

    if not head_raw:
        raise OSError("loader list head unreadable")

    modules = []
    node = struct.unpack("<Q", head_raw)[0]
    seen = set()

    while node and node != head_addr and len(modules) < 1024 and node not in seen:
        seen.add(node)

        # InMemoryOrderLinks sits at +0x10 inside LDR_DATA_TABLE_ENTRY.
        entry = node - 0x10

        dll_base_raw = read_mem(handle, entry + 0x30, 8)
        size_raw = read_mem(handle, entry + 0x40, 4)
        name_len_raw = read_mem(handle, entry + 0x58, 2)
        name_ptr_raw = read_mem(handle, entry + 0x60, 8)

        if not (dll_base_raw and name_ptr_raw):
            break

        dll_base = struct.unpack("<Q", dll_base_raw)[0]
        size_of_image = struct.unpack("<I", size_raw)[0] if size_raw else 0
        name_length = struct.unpack("<H", name_len_raw)[0] if name_len_raw else 0
        name_pointer = struct.unpack("<Q", name_ptr_raw)[0]

        name = ""

        if name_pointer and name_length:
            raw_name = read_mem(handle, name_pointer, name_length)
            if raw_name:
                name = raw_name.decode("utf-16-le", "replace")

        modules.append({"name": name, "base": dll_base, "size": size_of_image})

        next_raw = read_mem(handle, node, 8)

        if not next_raw:
            break

        node = struct.unpack("<Q", next_raw)[0]

    if not modules:
        raise OSError("loader list yielded no modules")

    return modules


def query_regions(handle):
    """Walk the address space. Each entry is (base, end, state, protect, type, allocation_base)."""
    regions = []
    mbi = MEMORY_BASIC_INFORMATION64()
    addr = 0
    limit = 0x7FFFFFFF0000
    while addr < limit:
        got = k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if got == 0:
            addr += 0x1000
            continue
        base = mbi.BaseAddress
        size = mbi.RegionSize
        if size == 0:
            break
        regions.append((base, base + size, mbi.State, mbi.Protect, mbi.Type, mbi.AllocationBase))
        nxt = base + size
        if nxt <= addr:
            break
        addr = nxt
    return regions


def modules_from_regions(handle):
    """Derive module bases from MEM_IMAGE allocation bases, avoiding Toolhelp (which anti-cheat hooks).

    Returns a list of {name, base, size} entries shaped like list_modules output.
    """
    spans = {}

    for base, end, state, protect, rtype, allocation_base in query_regions(handle):
        if rtype != MEM_IMAGE or state != MEM_COMMIT or not allocation_base:
            continue
        spans[allocation_base] = max(spans.get(allocation_base, 0), end)

    return [{"name": f"image:{base:#x}", "base": base, "size": end - base}
            for base, end in sorted(spans.items())]


def read_mem(handle, addr, size):
    buf = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(read)):
        return None
    if read.value != size:
        return None
    return buf.raw


def in_any_module(addr, mods):
    for m in mods:
        if m["base"] <= addr < m["base"] + m["size"]:
            return m
    return None


LAYOUTS = [
    ("chunked/UE4.21-UE5.7", 0x00, 0x10, 0x14, 0x18, 0x1C),
    ("chunked/UE5.8-dev", 0x00, 0x0C, 0x08, 0x14, 0x10),
    ("chunked/Back4Blood", 0x10, 0x00, 0x04, 0x08, 0x0C),
    ("chunked/Multiversus", 0x18, 0x10, 0x00, 0x14, 0x20),
    ("chunked/MindsEye", 0x18, 0x00, 0x14, 0x10, 0x04),
]


def shape_filter(buf):
    """Vectorised pass over a raw region; returns candidate offsets."""
    n32 = len(buf) // 4
    try:
        import numpy as np
    except ImportError:
        np = None

    if np is not None:
        arr = np.frombuffer(buf, dtype=np.uint32)
        idx = np.arange(0, n32 - 8, 2)  # 8-byte aligned
        objects_lo = arr[idx]
        objects_hi = arr[idx + 1]
        max_e = arr[idx + 4]
        num_e = arr[idx + 5]
        max_c = arr[idx + 6]
        num_c = arr[idx + 7]
        mask = (
            (max_e % 0x10 == 0)
            & (num_e > 0x800)
            & (num_e <= max_e)
            & (max_e <= 0x1000000)
            & (num_c >= 1)
            & (num_c <= max_c)
            & (max_c <= 0x4000)
            & (objects_hi > 0)
            & (objects_lo < 0x10000)          # user-space pointer high half
            & ((max_e // np.maximum(max_c, 1)) >= 0x800)
            & ((max_e // np.maximum(max_c, 1)) <= 0x100000)
        )
        hits = idx[mask]
        return [(int(off) * 4, int(objects_lo[i]) | (int(objects_hi[i]) << 32), int(num_e[i]), int(max_e[i]), int(num_c[i]), int(max_c[i]))
                for i, off in enumerate(hits)]

    from array import array

    words = array("I")
    words.frombytes(buf[: n32 * 4])

    hits = []
    for i in range(0, n32 - 8, 2):
        max_e = words[i + 4]
        if max_e & 0xF or max_e > 0x1000000:
            continue
        num_e = words[i + 5]
        if num_e <= 0x800 or num_e > max_e:
            continue
        max_c = words[i + 6]
        if max_c < 1 or max_c > 0x4000:
            continue
        num_c = words[i + 7]
        if num_c < 1 or num_c > max_c:
            continue
        per_chunk = max_e // max_c
        if per_chunk < 0x800 or per_chunk > 0x100000:
            continue
        objects_hi = words[i + 1]
        if objects_hi == 0:
            continue
        objects_lo = words[i]
        hits.append((i * 4, objects_lo | (objects_hi << 32), num_e, max_e, num_c, max_c))
    return hits


def validate(handle, base, objects, mods, itemSizes=(0x10, 0x18, 0x20), initOffs=(0x0, 0x8)):
    """Confirm the InternalIndex invariant across several items."""
    chunks_arr = read_mem(handle, objects, 8)
    if not chunks_arr:
        return None
    chunk0 = struct.unpack("<Q", chunks_arr)[0]
    if not chunk0 or chunk0 < 0x10000:
        return None

    probes = [0, 1, 2, 3, 4, 5, 7, 11, 13, 17]
    results = []

    for size in itemSizes:
        block = read_mem(handle, chunk0, size * (max(probes) + 1) + 0x40)
        if not block:
            continue

        for initOff in initOffs:
            objects_found = []
            ok = True
            for i in probes:
                off = i * size + initOff
                if off + 8 > len(block):
                    ok = False
                    break
                obj = struct.unpack_from("<Q", block, off)[0]
                if obj < 0x10000:
                    ok = False
                    break
                vt_holder = in_any_module(obj, mods)
                if vt_holder is None:
                    # objects live on the heap, so only require readability via vtable
                    pass
                head = read_mem(handle, obj, 0x40)
                if not head:
                    ok = False
                    break
                vtable = struct.unpack_from("<Q", head, 0)[0]
                if in_any_module(vtable, mods) is None:
                    ok = False
                    break
                objects_found.append((i, obj, head))
            if not ok or len(objects_found) != len(probes):
                continue

            # find the int32 slot inside UObject that equals the object's own index for every probe
            consistent = []
            for candidate_off in range(0x8, 0x40, 4):
                good = True
                for i, _obj, head in objects_found:
                    val = struct.unpack_from("<I", head, candidate_off)[0]
                    if val != i:
                        good = False
                        break
                if good:
                    consistent.append(candidate_off)

            score = 1 + (4 if consistent else 0) + (2 if size == 0x10 else 0)
            results.append({
                "item_size": size,
                "initial_offset": initOff,
                "index_offset": consistent[0] if consistent else None,
                "all_index_offsets": consistent,
                "score": score,
                "first_objects": [hex(o) for _, o, _ in objects_found[:4]],
            })

    if not results:
        return None
    results.sort(key=lambda r: r["score"], reverse=True)
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="PID or process image name")
    ap.add_argument("--all-regions", action="store_true", help="also scan private RW regions")
    ap.add_argument("--max-hits", type=int, default=24)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if struct.calcsize("P") != 8:
        print("error: 64-bit Python required to inspect a 64-bit process", file=sys.stderr)
        return 2

    if args.target.isdigit():
        pid = int(args.target)
        name = f"pid {pid}"
    else:
        pid, exe = find_pid(args.target)
        if not pid:
            print(f"error: process {args.target!r} not found", file=sys.stderr)
            return 2
        name = f"{exe} (pid {pid})"

    handle = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        print(f"error: OpenProcess failed ({ctypes.get_last_error()}); try an elevated shell", file=sys.stderr)
        return 3

    print(f"target : {name}")
    mods = list_modules(pid)
    print(f"modules: {len(mods)}")
    for m in sorted(mods, key=lambda m: m["size"], reverse=True)[:8]:
        print(f"   {m['name']:<40} base {m['base']:#014x} size {m['size']:#012x}")

    regions = query_regions(handle)
    print(f"regions: {len(regions)}")

    scan = []
    for base, end, state, protect, rtype, _allocation in regions:
        if state != MEM_COMMIT or protect not in WRITABLE_PROTECTS:
            continue
        if not args.all_regions and rtype != MEM_IMAGE:
            continue
        size = min(end - base, MAX_SCAN_REGION)
        if size < 0x1000:
            continue
        scan.append((base, size, rtype))
    print(f"writable scan regions: {len(scan)} ({'image+private' if args.all_regions else 'image only'})")

    total_hits = 0
    confirmed = []
    for base, size, rtype in sorted(scan, key=lambda t: -t[1]):
        buf = read_mem(handle, base, size)
        if not buf:
            if args.verbose:
                print(f"  [skip unreadable] {base:#x} size {size:#x}")
            continue
        hits = shape_filter(buf)
        if not hits:
            continue
        owner = in_any_module(base, mods)
        owner_name = owner["name"] if owner else "private"
        for off, objects, num_e, max_e, num_c, max_c in hits:
            total_hits += 1
            if total_hits > args.max_hits:
                continue
            addr = base + off
            res = validate(handle, addr, objects, mods)
            flag = "CONFIRMED" if res else "shape-only"
            print(f"\n[{flag}] {owner_name} + {addr - owner['base']:#x}  (addr {addr:#x})" if owner
                  else f"\n[{flag}] private  (addr {addr:#x})")
            print(f"    objects={objects:#x} numElements={num_e:#x} maxElements={max_e:#x} "
                  f"numChunks={num_c:#x} maxChunks={max_c:#x} elemPerChunk={max_e // max(max_c,1):#x}")
            if res:
                for r in res:
                    print(f"    -> layout itemSize={r['item_size']:#x} initialOffset={r['initial_offset']:#x} "
                          f"indexOffset={r['index_offset'] if r['index_offset'] is None else hex(r['index_offset'])} "
                          f"score={r['score']} firstObjects={r['first_objects']}")
                confirmed.append((owner_name, addr - owner["base"] if owner else addr, res[0]))

    print(f"\nshape candidates: {total_hits}")
    print(f"confirmed        : {len(confirmed)}")
    if confirmed:
        print("\n=== Dumper-7 override parameters ===")
        for owner_name, off, best in confirmed:
            print(f"ModuleName          = {owner_name}")
            print(f"GObjectsOffset      = 0x{off:X}")
            print(f"FUObjectItemSize    = 0x{best['item_size']:X}")
            print(f"FUObjectItemInitial = 0x{best['initial_offset']:X}")

    k32.CloseHandle(handle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
