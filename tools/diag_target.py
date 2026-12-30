"""Probe what anti-cheat handle protection actually allows on a live target.

Answers three questions at once: can the PEB be read at all, does VirtualQueryEx still report
regions, and can PE headers be found by reading memory directly.

Usage: python diag_target.py <pid>
"""

import ctypes
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gobjects_hunt as gh  # noqa: E402


def main():
    if "--log" in sys.argv:
        from verify_gobjects import install_log
        index = sys.argv.index("--log")
        install_log(sys.argv[index + 1])
        del sys.argv[index:index + 2]

    pid = int(sys.argv[1], 0)

    handle = gh.k32.OpenProcess(gh.PROCESS_QUERY_INFORMATION | gh.PROCESS_VM_READ, False, pid)
    print(f"OpenProcess(QI|VM_READ) -> {'ok' if handle else 'denied'} (err {ctypes.get_last_error()})")

    if not handle:
        return 3

    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    ntdll.NtQueryInformationProcess.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                                                ctypes.c_ulong, ctypes.c_void_p]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long

    pbi = gh.PROCESS_BASIC_INFORMATION()
    status = ntdll.NtQueryInformationProcess(ctypes.c_void_p(handle), 0, ctypes.byref(pbi),
                                             ctypes.sizeof(pbi), None)
    print(f"NtQueryInformationProcess -> status {status & 0xFFFFFFFF:#x}")

    peb = pbi.PebBaseAddress or 0
    print(f"PEB address              -> {peb:#x}\n")

    print("PEB field readability:")
    for offset, label in ((0x00, "InheritedAddressSpace"), (0x02, "BeingDebugged"),
                          (0x10, "ImageBaseAddress"), (0x18, "Ldr"),
                          (0x20, "ProcessParameters")):
        buf = gh.read_mem(handle, peb + offset, 8)
        value = buf.hex() if buf else "READ FAILED"
        print(f"  +{offset:#04x} {label:<22} {value}")

    print("\nVirtualQueryEx probes:")
    mbi = gh.MEMORY_BASIC_INFORMATION64()

    for probe in (0x10000, 0x100000, 0x140000000, 0x7FF600000000, 0x7FFE0000):
        result = gh.k32.VirtualQueryEx(ctypes.c_void_p(handle), ctypes.c_void_p(probe),
                                       ctypes.byref(mbi), ctypes.sizeof(mbi))
        if result:
            print(f"  VQ({probe:#012x}) -> ok   base={mbi.BaseAddress:#x} size={mbi.RegionSize:#x} "
                  f"state={mbi.State:#x} type={mbi.Type:#x} protect={mbi.Protect:#x}")
        else:
            print(f"  VQ({probe:#012x}) -> FAILED (err {ctypes.get_last_error()})")

    print("\ncounting region walk (first 2000 regions, capped):")
    mbi2 = gh.MEMORY_BASIC_INFORMATION64()
    address = 0x10000
    regions = 0
    failures = 0
    images = []

    while address < 0x7FFFFFFF0000 and regions + failures < 2000:
        result = gh.k32.VirtualQueryEx(ctypes.c_void_p(handle), ctypes.c_void_p(address),
                                       ctypes.byref(mbi2), ctypes.sizeof(mbi2))

        if not result:
            failures += 1
            address += 0x10000
            continue

        regions += 1

        if mbi2.Type == gh.MEM_IMAGE and mbi2.State == gh.MEM_COMMIT:
            images.append((mbi2.AllocationBase, mbi2.BaseAddress, mbi2.RegionSize, mbi2.Protect))

        step = mbi2.RegionSize or 0x1000
        address = mbi2.BaseAddress + step

    print(f"  regions seen = {regions}, failures = {failures}")
    print(f"  MEM_IMAGE regions found = {len(images)}")

    for allocation, base, size, protect in images[:2]:
        header = gh.read_mem(handle, base, 0x40)

        if header and header[:2] == b"MZ":
            pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
            pe = gh.read_mem(handle, base + pe_offset, 4) if 0 < pe_offset < 0x1000 else None
            print(f"    alloc={allocation:#x} base={base:#x} size={size:#x} protect={protect:#x} "
                  f"PE={'yes' if pe == b'PE\\0\\0' else 'no'}")

    print("\ndirect module-base probe (reading MZ/PE without any enumeration):")
    for candidate in (0x140000000, 0x7FF600000000, 0x7FF700000000, 0x180000000):
        header = gh.read_mem(handle, candidate, 0x40)

        if not header:
            print(f"  {candidate:#012x} -> unreadable")
            continue

        marker = header[:2]
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0] if len(header) >= 0x40 else 0

        pe = gh.read_mem(handle, candidate + pe_offset, 4) if 0 < pe_offset < 0x1000 else None
        print(f"  {candidate:#012x} -> first2={marker!r} peOffset={pe_offset:#x} PE={pe == b'PE\\0\\0'}")

    gh.k32.CloseHandle(handle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
