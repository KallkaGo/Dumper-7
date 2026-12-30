/*
* Standalone harness for the loosened GObjects validation added to
* Dumper/Engine/Private/Unreal/ObjectArray.cpp.
*
* The functions below are copied verbatim (only Platform::* replaced by local mocks) so the
* acceptance logic can be exercised against synthetic object arrays without building the dumper.
*
* Build:  clang++ -std=c++20 -O1 tools/test_loose_scan.cpp -o tools/test_loose_scan.exe
*/

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>

typedef uint8_t uint8;
typedef uint32_t uint32;
typedef int32_t int32;

/* ------------------------------------------------------------------ mock space */

static uint8* g_Base = nullptr;
static constexpr size_t g_SpaceSize = 4u << 20;

/* A range inside the fake space that pretends to be a loaded module (where vtables live). */
static constexpr size_t g_ModuleOffset = 0x100000;
static constexpr size_t g_ModuleSize = 0x100000;

static bool Platform_IsBadReadPtr(const void* Address)
{
	const auto Value = reinterpret_cast<uintptr_t>(Address);
	const auto Base = reinterpret_cast<uintptr_t>(g_Base);

	return Value < Base || (Value + 8) > (Base + g_SpaceSize);
}

static bool Platform_IsAddressInProcessRange(const uintptr_t Address)
{
	const auto Base = reinterpret_cast<uintptr_t>(g_Base) + g_ModuleOffset;

	return Address >= Base && Address < (Base + g_ModuleSize);
}

template<typename T>
static void WriteValue(const uintptr_t Address, const T Value)
{
	std::memcpy(reinterpret_cast<void*>(Address), &Value, sizeof(T));
}

/* --------------------------------------------------- code under test (verbatim) */

struct FChunkedFixedUObjectArrayLayout
{
	int32 ObjectsOffset = -1;
	int32 MaxElementsOffset = -1;
	int32 NumElementsOffset = -1;
	int32 MaxChunksOffset = -1;
	int32 NumChunksOffset = -1;

	inline bool IsValid() const
	{
		return ObjectsOffset != -1 && MaxElementsOffset != -1 && NumElementsOffset != -1 && MaxChunksOffset != -1 && NumChunksOffset != -1;
	}
};

struct FGObjectsCandidate
{
	uintptr_t Address = 0;
	uintptr_t ObjectsPtr = 0;
	int32 NumElements = 0;
	int32 MaxElements = 0;
	int32 NumChunks = 0;
	int32 MaxChunks = 0;
	uint32 ItemSize = 0;
	uint32 ItemInitialOffset = 0;
	int32 IndexOffset = -1;
	bool bChunked = true;
	bool bProven = false;
	FChunkedFixedUObjectArrayLayout ChunkedLayout;
	int Score = 0;
};

struct FFUObjectItemShape
{
	uint32 Size;
	uint32 ObjectOffset;
};

constexpr FFUObjectItemShape FUObjectItemShapes[] =
{
	{ 0x10, 0x00 },
	{ 0x18, 0x00 },
	{ 0x20, 0x00 },
	{ 0x18, 0x08 },
	{ 0x10, 0x08 },
};

int32 FindSharedSelfIndexOffset(const uintptr_t* ObjectPointers, const int32* ExpectedIndices, const size_t Count)
{
	for (int32 Offset = 0x08; Offset <= 0x20; Offset += 0x04)
	{
		bool bMatchesAllProbes = true;

		for (size_t i = 0; i < Count; i++)
		{
			if (*reinterpret_cast<const int32*>(ObjectPointers[i] + Offset) != ExpectedIndices[i])
			{
				bMatchesAllProbes = false;
				break;
			}
		}

		if (bMatchesAllProbes)
			return Offset;
	}

	return -1;
}

bool ProveChunkedCandidate(const uintptr_t ObjectsPtr, FGObjectsCandidate& Out)
{
	if (ObjectsPtr == 0 || Platform_IsBadReadPtr(reinterpret_cast<const void*>(ObjectsPtr)))
		return false;

	const uintptr_t FirstChunk = *reinterpret_cast<const uintptr_t*>(ObjectsPtr);

	if (Platform_IsBadReadPtr(reinterpret_cast<const void*>(FirstChunk)))
		return false;

	constexpr int32 Probes[] = { 0x5, 0x1, 0x11, 0x2 };
	constexpr size_t ProbeCount = sizeof(Probes) / sizeof(Probes[0]);

	for (const FFUObjectItemShape& Shape : FUObjectItemShapes)
	{
		uintptr_t ObjectPointers[ProbeCount] = {};
		bool bAllProbesReadable = true;

		for (size_t i = 0; i < ProbeCount; i++)
		{
			const uintptr_t ItemAddress = FirstChunk + Shape.ObjectOffset + (static_cast<uintptr_t>(Probes[i]) * Shape.Size);
			const uintptr_t ObjectAddress = *reinterpret_cast<const uintptr_t*>(ItemAddress);

			if (Platform_IsBadReadPtr(reinterpret_cast<const void*>(ObjectAddress)))
			{
				bAllProbesReadable = false;
				break;
			}

			ObjectPointers[i] = ObjectAddress;
		}

		if (!bAllProbesReadable)
			continue;

		const int32 IndexOffset = FindSharedSelfIndexOffset(ObjectPointers, Probes, ProbeCount);

		if (IndexOffset == -1)
			continue;

		const uintptr_t VTable = *reinterpret_cast<const uintptr_t*>(ObjectPointers[0]);

		if (!Platform_IsAddressInProcessRange(VTable))
			continue;

		Out.ItemSize = Shape.Size;
		Out.ItemInitialOffset = Shape.ObjectOffset;
		Out.IndexOffset = IndexOffset;
		return true;
	}

	return false;
}

/* ------------------------------------------------------------------ test cases */

static int g_Failures = 0;

static void Check(const char* const Name, const bool Condition)
{
	std::printf("%-58s %s\n", Name, Condition ? "PASS" : "FAIL");

	if (!Condition)
		g_Failures++;
}

/*
* Builds a synthetic object array.
*   ItemSize          stride of FUObjectItem
*   ObjectOffset      where the UObject* sits inside the item
*   IndexOffset       where the UObject stores its own index
*   bFakeVTable       false = vtable outside any module (must be rejected)
*   bFlagsEchoIndex   true  = also mirror the index into UObject+0x8 (ObjectFlags slot)
*/
static uintptr_t BuildFakeGObjects(const uint32 ItemSize, const uint32 ObjectOffset, const int32 IndexOffset,
                                   const bool bFakeVTable, const bool bFlagsEchoIndex)
{
	std::memset(g_Base, 0, g_SpaceSize);

	const uintptr_t GObjects = reinterpret_cast<uintptr_t>(g_Base) + 0x1000;
	const uintptr_t ChunkArray = reinterpret_cast<uintptr_t>(g_Base) + 0x8000;
	const uintptr_t Chunk0 = reinterpret_cast<uintptr_t>(g_Base) + 0x10000;
	const uintptr_t Objects = reinterpret_cast<uintptr_t>(g_Base) + 0x40000;
	const uintptr_t VTable = reinterpret_cast<uintptr_t>(g_Base) + g_ModuleOffset + 0x100;

	WriteValue<uintptr_t>(GObjects, ChunkArray);
	WriteValue<uintptr_t>(ChunkArray, Chunk0);

	for (int32 i = 0; i < 0x40; i++)
	{
		const uintptr_t Object = Objects + (static_cast<uintptr_t>(i) * 0x100);

		WriteValue<uintptr_t>(Object, bFakeVTable ? VTable : 0xDEADBEEFCAFEBABEull);
		WriteValue<int32>(Object + IndexOffset, i);

		if (bFlagsEchoIndex)
			WriteValue<int32>(Object + 0x08, i);

		WriteValue<uintptr_t>(Chunk0 + ObjectOffset + (static_cast<uintptr_t>(i) * ItemSize), Object);
	}

	/* Returns the decrypted Objects pointer (the chunk array). GObjects itself holds exactly this value. */
	return ChunkArray;
}

int main()
{
	g_Base = static_cast<uint8*>(std::malloc(g_SpaceSize));

	if (g_Base == nullptr)
	{
		std::printf("allocation failed\n");
		return 2;
	}

	/* 1: the standard UE layout that the leaked SDK describes (item 0x18, object at +0, index at +0xC). */
	{
		FGObjectsCandidate Candidate;
		const uintptr_t Objects = BuildFakeGObjects(0x18, 0x00, 0x0C, true, false);

		Check("standard layout (item 0x18, index +0xC) is proven", ProveChunkedCandidate(Objects, Candidate));
		Check("standard layout reports ItemSize 0x18", Candidate.ItemSize == 0x18);
		Check("standard layout reports ObjectOffset 0x00", Candidate.ItemInitialOffset == 0x00);
		Check("standard layout reports IndexOffset 0xC", Candidate.IndexOffset == 0x0C);
	}

	/* 2: legacy stride. */
	{
		FGObjectsCandidate Candidate;
		const uintptr_t Objects = BuildFakeGObjects(0x10, 0x00, 0x0C, true, false);

		Check("legacy layout (item 0x10, index +0xC) is proven", ProveChunkedCandidate(Objects, Candidate));
		Check("legacy layout reports ItemSize 0x10", Candidate.ItemSize == 0x10);
	}

	/* 3: index slot moved (custom FName size). */
	{
		FGObjectsCandidate Candidate;
		const uintptr_t Objects = BuildFakeGObjects(0x18, 0x00, 0x10, true, false);

		Check("relocated index slot (+0x10) is proven", ProveChunkedCandidate(Objects, Candidate));
		Check("relocated index slot reports IndexOffset 0x10", Candidate.IndexOffset == 0x10);
	}

	/* 4: ObjectFlags mirroring the index must not confuse the search. */
	{
		FGObjectsCandidate Candidate;
		const uintptr_t Objects = BuildFakeGObjects(0x18, 0x00, 0x0C, true, true);

		Check("ObjectFlags == index still proves the candidate", ProveChunkedCandidate(Objects, Candidate));
	}

	/* 5: vtable outside any module => not a UObject. */
	{
		FGObjectsCandidate Candidate;
		const uintptr_t Objects = BuildFakeGObjects(0x18, 0x00, 0x0C, false, false);

		Check("vtable outside a module is rejected", !ProveChunkedCandidate(Objects, Candidate));
	}

	/* 6: zeroed memory must not pass. */
	{
		FGObjectsCandidate Candidate;
		std::memset(g_Base, 0, g_SpaceSize);

		Check("zeroed memory is rejected", !ProveChunkedCandidate(reinterpret_cast<uintptr_t>(g_Base) + 0x1000, Candidate));
	}

	/* 7: chunk pointer present but the objects are not self-describing. */
	{
		FGObjectsCandidate Candidate;
		const uintptr_t Objects = BuildFakeGObjects(0x18, 0x00, 0x0C, true, false);

		/* Corrupt one probed object so its index no longer matches. */
		const uintptr_t Chunk0 = *reinterpret_cast<const uintptr_t*>(Objects);
		const uintptr_t BadObject = *reinterpret_cast<const uintptr_t*>(Chunk0 + (0x11 * 0x18));
		WriteValue<int32>(BadObject + 0x0C, 0x7FFFFFFF);

		Check("a single mismatching probe rejects the candidate", !ProveChunkedCandidate(Objects, Candidate));
	}

	std::printf("\n%s (%d failure%s)\n", g_Failures == 0 ? "ALL TESTS PASSED" : "TESTS FAILED", g_Failures, g_Failures == 1 ? "" : "s");

	std::free(g_Base);
	return g_Failures == 0 ? 0 : 1;
}
