/*
* End-to-end harness for Dumper-7's GObjects discovery.
*
* The host builds a synthetic UE object array inside *its own* writable data section and then loads
* a Dumper-7 build. Because the host is the main module, the dumper scans it exactly like it would
* scan a game, which lets the strict scan, the loosened fallback and the stripped-section-name
* fallback all be exercised for real.
*
* Usage: test_host.exe <dumper.dll> [maxElements numElements maxChunks numChunks]
*/

#include <Windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using int32 = int32_t;
using uint32 = uint32_t;

namespace
{
	constexpr int32 ItemSize = 0x18;
	constexpr int32 MaxFakeObjects = 0x400;

	struct FakeUObject
	{
		uint64_t VTable;
		uint32_t ObjectFlags;
		int32_t InternalIndex;
		uint8_t Padding[0x30];
	};

	/* All of these live in this executable's writable section. */
	alignas(0x10) uint8_t g_FakeGObjects[0x30];
	alignas(0x10) uint8_t* g_ChunkArray[0x40];
	alignas(0x10) uint8_t g_Chunk0[ItemSize * MaxFakeObjects];
	alignas(0x10) FakeUObject g_Objects[MaxFakeObjects];
	alignas(0x10) uint64_t g_VTableAnchor[0x10];

	volatile int32 g_Sink = 0;

	void BuildFakeArray(const int32 MaxElements, const int32 NumElements, const int32 MaxChunks, const int32 NumChunks)
	{
		std::memset(g_FakeGObjects, 0, sizeof(g_FakeGObjects));
		std::memset(g_ChunkArray, 0, sizeof(g_ChunkArray));
		std::memset(g_Chunk0, 0, sizeof(g_Chunk0));
		std::memset(g_Objects, 0, sizeof(g_Objects));

		const uintptr_t VTableAddress = reinterpret_cast<uintptr_t>(g_VTableAnchor);

		for (int32 i = 0; i < MaxFakeObjects; i++)
		{
			g_Objects[i].VTable = VTableAddress;
			g_Objects[i].ObjectFlags = 0;
			g_Objects[i].InternalIndex = i;

			*reinterpret_cast<uintptr_t*>(g_Chunk0 + (i * ItemSize)) = reinterpret_cast<uintptr_t>(&g_Objects[i]);
		}

		/* Every chunk slot the dumper may validate has to point at readable memory. */
		for (int32 i = 0; i < MaxChunks && i < static_cast<int32>(sizeof(g_ChunkArray) / sizeof(g_ChunkArray[0])); i++)
			g_ChunkArray[i] = g_Chunk0;

		/* FChunkedFixedUObjectArray layout: Objects=+0x00 MaxElements=+0x10 NumElements=+0x14 MaxChunks=+0x18 NumChunks=+0x1C */
		*reinterpret_cast<uintptr_t*>(g_FakeGObjects + 0x00) = reinterpret_cast<uintptr_t>(g_ChunkArray);
		*reinterpret_cast<int32*>(g_FakeGObjects + 0x10) = MaxElements;
		*reinterpret_cast<int32*>(g_FakeGObjects + 0x14) = NumElements;
		*reinterpret_cast<int32*>(g_FakeGObjects + 0x18) = MaxChunks;
		*reinterpret_cast<int32*>(g_FakeGObjects + 0x1C) = NumChunks;

		g_Sink = g_Objects[0x11].InternalIndex;
	}
}

int main(int argc, char** argv)
{
	if (argc < 2)
	{
		std::printf("usage: %s <dumper.dll> [maxElements numElements maxChunks numChunks]\n", argv[0]);
		return 2;
	}

	int32 MaxElements = 0x200000;
	int32 NumElements = 0x30000;
	int32 MaxChunks = 0x20;
	int32 NumChunks = 4;

	if (argc >= 6)
	{
		MaxElements = static_cast<int32>(std::strtoul(argv[2], nullptr, 0));
		NumElements = static_cast<int32>(std::strtoul(argv[3], nullptr, 0));
		MaxChunks = static_cast<int32>(std::strtoul(argv[4], nullptr, 0));
		NumChunks = static_cast<int32>(std::strtoul(argv[5], nullptr, 0));
	}

	BuildFakeArray(MaxElements, NumElements, MaxChunks, NumChunks);

	bool bMangleHeaders = false;

	for (int i = 2; i < argc; i++)
	{
		if (std::strcmp(argv[i], "--mangle-headers") == 0)
			bMangleHeaders = true;
	}

	if (bMangleHeaders)
	{
		/* Zero NumberOfSections: every section walk then visits nothing, while the loader still accepts
		   the image. This reproduces the observed behaviour of a protector-mangled module. */
		HMODULE Self = GetModuleHandleA(nullptr);
		DWORD OldProtect = 0;

		if (VirtualProtect(Self, 0x1000, PAGE_READWRITE, &OldProtect))
		{
			auto* DosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(Self);
			auto* NtHeaders = reinterpret_cast<IMAGE_NT_HEADERS*>(reinterpret_cast<uint8_t*>(Self) + DosHeader->e_lfanew);

			NtHeaders->FileHeader.NumberOfSections = 0;

			VirtualProtect(Self, 0x1000, OldProtect, &OldProtect);
			std::printf("host: NumberOfSections zeroed (section walk will find nothing)\n");
		}
		else
		{
			std::printf("host: could not make headers writable (%lu)\n", GetLastError());
		}
	}

	std::printf("host: fake GObjects at %p (module %p)\n",
	            static_cast<void*>(g_FakeGObjects),
	            static_cast<void*>(GetModuleHandleA(nullptr)));
	std::printf("host: max=%d num=%d maxChunks=%d numChunks=%d\n", MaxElements, NumElements, MaxChunks, NumChunks);
	std::printf("host: loading %s\n", argv[1]);
	std::fflush(stdout);

	HMODULE Module = LoadLibraryA(argv[1]);

	if (Module == nullptr)
	{
		std::printf("host: LoadLibrary failed (%lu)\n", GetLastError());
		return 3;
	}

	std::printf("host: dumper loaded, waiting for it to finish\n");
	std::fflush(stdout);

	/* The dumper exits the process on failure; if it does not, it is stuck somewhere. */
	Sleep(90000);

	std::printf("host: dumper did not exit (sink=%d)\n", g_Sink);
	return 0;
}
