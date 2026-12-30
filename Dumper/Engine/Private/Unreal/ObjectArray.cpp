#include "GenerationRun.h"

#include <iostream>
#include <fstream>
#include <format>
#include <filesystem>

#include "Unreal/ObjectArray.h"
#include "OffsetFinder/Offsets.h"
#include "Utils.h"

#include "Platform.h"


namespace fs = std::filesystem;

constexpr inline std::array FFixedUObjectArrayLayouts =
{
	FFixedUObjectArrayLayout // Default UE4.11 - UE4.20
	{
		.ObjectsOffset = 0x0,								// 0x00
		.MaxObjectsOffset = sizeof(void*),					// 0x08 (64bit) OR 0x04 (32bit)
		.NumObjectsOffset = sizeof(void*) + sizeof(int)		// 0x0C (64bit) OR 0x08 (32bit)
	}
};

constexpr inline std::array FChunkedFixedUObjectArrayLayouts =
{
	FChunkedFixedUObjectArrayLayout // Default UE4.21 - UE5.7
	{
		.ObjectsOffset = 0x00,
		.MaxElementsOffset = 0x10,
		.NumElementsOffset = 0x14,
		.MaxChunksOffset = 0x18,
		.NumChunksOffset = 0x1C,
	},
	FChunkedFixedUObjectArrayLayout // UE5.8 Developement Build
	{
		.ObjectsOffset = 0x00, 
		.MaxElementsOffset = 0x0C,
		.NumElementsOffset = 0x08,
		.MaxChunksOffset = 0x14,
		.NumChunksOffset = 0x10,
	},
	FChunkedFixedUObjectArrayLayout // Back4Blood
	{
		.ObjectsOffset = 0x10, // last
		.MaxElementsOffset = 0x00,
		.NumElementsOffset = 0x04,
		.MaxChunksOffset = 0x08,
		.NumChunksOffset = 0x0C,
	},
	FChunkedFixedUObjectArrayLayout // Mutliversus
	{
		.ObjectsOffset = 0x18,
		.MaxElementsOffset = 0x10,
		.NumElementsOffset = 0x00, // first
		.MaxChunksOffset = 0x14,
		.NumChunksOffset = 0x20,
	},
	FChunkedFixedUObjectArrayLayout // MindsEye
	{
		.ObjectsOffset = 0x18,
		.MaxElementsOffset = 0x00, // first
		.NumElementsOffset = 0x14,
		.MaxChunksOffset = 0x10,
		.NumChunksOffset = 0x04,
	},
	FChunkedFixedUObjectArrayLayout // UE5.7 variant observed in Mistfall Hunter
	{
		.ObjectsOffset = 0x10,
		.MaxElementsOffset = 0x20,
		.NumElementsOffset = 0x24,
		.MaxChunksOffset = 0x04,
		.NumChunksOffset = 0x08,
	}
};

bool IsAddressValidGObjects(const uintptr_t Address, const FFixedUObjectArrayLayout& Layout)
{
	/* It is assumed that the FUObjectItem layout is constant amongst all games using FFixedUObjectArray for ObjObjects. */
	struct FUObjectItem
	{
		void* Object;
		uint8_t Pad[sizeof(void*) * 2];
	};

	void* Objects = *reinterpret_cast<void**>(Address + Layout.ObjectsOffset);
	const int32 MaxElements = *reinterpret_cast<const int32*>(Address + Layout.MaxObjectsOffset);
	const int32 NumElements = *reinterpret_cast<const int32*>(Address + Layout.NumObjectsOffset);

	FUObjectItem* ObjectsButDecrypted = reinterpret_cast<FUObjectItem*>(ObjectArray::DecryptPtr(Objects));

	if (NumElements > MaxElements)
		return false;

	if (MaxElements > 0x400000)
		return false;

	if (NumElements < 0x1000)
		return false;

	if (Platform::IsBadReadPtr(ObjectsButDecrypted))
		return false;

	/*
	* Validate the slot before reading it. Passing 'ObjectsButDecrypted[5].Object' straight to
	* IsBadReadPtr checks the pointer's *target* while the argument evaluation itself already
	* dereferences the (possibly unmapped) slot, which faults before the check can run.
	*/
	if (Platform::IsBadReadPtr(&ObjectsButDecrypted[5].Object))
		return false;

	void* FifthObjectPtr = ObjectsButDecrypted[5].Object;

	if (Platform::IsBadReadPtr(FifthObjectPtr))
		return false;

	const uintptr_t FifthObject = reinterpret_cast<uintptr_t>(FifthObjectPtr);
	const int32 IndexOfFithobject = *reinterpret_cast<int32_t*>(FifthObject + sizeof(void*) + sizeof(int32)); // FifthObject -> InternalIndex

	if (IndexOfFithobject != 0x5)
		return false;

	return true;
}

bool IsAddressValidGObjects(const uintptr_t Address, const FChunkedFixedUObjectArrayLayout& Layout)
{
	void* Objects = *reinterpret_cast<void**>(Address + Layout.ObjectsOffset);
	const int32 MaxElements = *reinterpret_cast<const int32*>(Address + Layout.MaxElementsOffset);
	const int32 NumElements = *reinterpret_cast<const int32*>(Address + Layout.NumElementsOffset);
	const int32 MaxChunks   = *reinterpret_cast<const int32*>(Address + Layout.MaxChunksOffset);
	const int32 NumChunks   = *reinterpret_cast<const int32*>(Address + Layout.NumChunksOffset);

	void** ObjectsPtrButDecrypted = reinterpret_cast<void**>(ObjectArray::DecryptPtr(Objects));

	if (NumChunks > 0x14 || NumChunks < 0x1)
		return false;

	if (MaxChunks > 0x5FF || MaxChunks < 0x6)
		return false;

	if (NumElements <= 0x800 || MaxElements <= 0x10000)
		return false;

	if (NumElements > MaxElements || NumChunks > MaxChunks)
		return false;

	if ((MaxElements % 0x10) != 0)
		return false;

	const int32_t ElementsPerChunk = MaxElements / MaxChunks;

	if ((ElementsPerChunk % 0x10) != 0)
		return false;

	if (ElementsPerChunk < 0x8000 || ElementsPerChunk > 0x80000)
		return false;

	const bool bNumChunksFitsNumElements = ((NumElements / ElementsPerChunk) + 1) == NumChunks;

	if (!bNumChunksFitsNumElements)
		return false;

	const bool bMaxChunksFitsMaxElements = (MaxElements / ElementsPerChunk) == MaxChunks;

	if (!bMaxChunksFitsMaxElements)
		return false;

	if (!ObjectsPtrButDecrypted || Platform::IsBadReadPtr(ObjectsPtrButDecrypted))
		return false;

	for (int i = 0; i < NumChunks; i++)
	{
		if (!ObjectsPtrButDecrypted[i] || Platform::IsBadReadPtr(ObjectsPtrButDecrypted[i]))
			return false;
	}

	return true;
}


void ObjectArray::InitializeFUObjectItem(uint8_t* FirstItemPtr)
{
	/*
	* Probing the stride reads through FirstItemPtr, so a single bad pointer used to fault here and took the
	* game down with it. Every read is now gated on the protection of the slot itself.
	*/
	if (FirstItemPtr == nullptr || Platform::IsBadReadPtr(FirstItemPtr))
	{
		std::cerr << "Dumper-7: skipped FUObjectItem probing, 0x" << std::hex << reinterpret_cast<uintptr_t>(FirstItemPtr)
		          << std::dec << " is not readable.\n" << std::endl;
		return;
	}

	for (int i = 0x0; i < 0x20; i += 4)
	{
		if (Platform::IsBadReadPtr(FirstItemPtr + i))
			break;

		if (!Platform::IsBadReadPtr(*reinterpret_cast<uint8_t**>(FirstItemPtr + i)))
		{
			FUObjectItemInitialOffset = i;
			break;
		}
	}

	for (int i = FUObjectItemInitialOffset + sizeof(void*); i <= 0x38; i += 4)
	{
		uint8_t* const SecondSlot = FirstItemPtr + i;
		uint8_t* const ThirdSlot = FirstItemPtr + (i * 2) - FUObjectItemInitialOffset;

		if (Platform::IsBadReadPtr(SecondSlot) || Platform::IsBadReadPtr(ThirdSlot))
			break;

		void* SecondObject = *reinterpret_cast<uint8**>(SecondSlot);
		void* ThirdObject = *reinterpret_cast<uint8**>(ThirdSlot);

		if (!Platform::IsBadReadPtr(SecondObject) && !Platform::IsBadReadPtr(*reinterpret_cast<void**>(SecondObject)) &&
			!Platform::IsBadReadPtr(ThirdObject) && !Platform::IsBadReadPtr(*reinterpret_cast<void**>(ThirdObject)))
		{
			SizeOfFUObjectItem = i - FUObjectItemInitialOffset;
			break;
		}
	}

	Off::InSDK::ObjArray::FUObjectItemInitialOffset = FUObjectItemInitialOffset;
	Off::InSDK::ObjArray::FUObjectItemSize = SizeOfFUObjectItem;

	std::cerr << "Off::InSDK::ObjArray::FUObjectItemSize: " << Off::InSDK::ObjArray::FUObjectItemSize << "\n" << std::endl;
}

void ObjectArray::InitDecryption(uint8_t* (*DecryptionFunction)(void* ObjPtr), const char* DecryptionLambdaAsStr)
{
	DecryptPtr = DecryptionFunction;
	DecryptionLambdaStr = DecryptionLambdaAsStr;
}


namespace
{
	/* An address inside this module, used to resolve the module's own handle when unloading. */
	void DumperModuleAnchor()
	{
	}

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

	/* Upper bound on collected candidates, so a wild scan cannot flood the console. */
	constexpr size_t MaxLooseCandidates = 0x40;

	/* Strides seen across UE builds: FUObjectItem size and the offset of the UObject* inside the item. */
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

	/*
	* Returns the offset at which every probed UObject stores its own index, or -1.
	* UObject keeps that index in one fixed slot, so the slot must hold for all probes at once;
	* taking the first partial match would let ObjectFlags masquerade as the index field.
	*/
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

	/*
	* Walks Chunk[0] -> FUObjectItem[probe] -> UObject and requires the object's own index field to equal
	* 'probe' for every probe at a single shared slot, plus a vtable inside a loaded module. Unrelated
	* memory cannot satisfy that consistently.
	*/
	bool ProveChunkedCandidate(const uintptr_t ObjectsPtr, FGObjectsCandidate& Out)
	{
		if (ObjectsPtr == 0 || Platform::IsBadReadPtr(ObjectsPtr))
			return false;

		const uintptr_t FirstChunk = *reinterpret_cast<const uintptr_t*>(ObjectsPtr);

		if (Platform::IsBadReadPtr(FirstChunk))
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

				/* Validate the slot before reading it, for the same reason as in IsAddressValidGObjects. */
				if (Platform::IsBadReadPtr(reinterpret_cast<const void*>(ItemAddress)))
				{
					bAllProbesReadable = false;
					break;
				}

				const uintptr_t ObjectAddress = *reinterpret_cast<const uintptr_t*>(ItemAddress);

				if (Platform::IsBadReadPtr(reinterpret_cast<const void*>(ObjectAddress)))
				{
					bAllProbesReadable = false;
					break;
				}

				/* The index probe reads up to +0x20 inside the object, so that tail must be mapped as well. */
				if (Platform::IsBadReadPtr(reinterpret_cast<const void*>(ObjectAddress + 0x20)))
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

			/* A real UObject starts with a vtable pointer that lives inside one of the loaded modules. */
			const uintptr_t VTable = *reinterpret_cast<const uintptr_t*>(ObjectPointers[0]);

			if (!Platform::IsAddressInProcessRange(VTable))
				continue;

			Out.ItemSize = Shape.Size;
			Out.ItemInitialOffset = Shape.ObjectOffset;
			Out.IndexOffset = IndexOffset;
			return true;
		}

		return false;
	}

	template<typename DecryptFnType>
	void CollectGObjectsShapedCandidates(std::vector<FGObjectsCandidate>& Out, const char* const ModuleName, DecryptFnType DecryptFn)
	{
		auto InspectAddress = [&Out, DecryptFn](void* AddressPointer) -> bool
		{
			if (Out.size() >= MaxLooseCandidates)
				return true;

			const uintptr_t Address = reinterpret_cast<uintptr_t>(AddressPointer);

			for (const FChunkedFixedUObjectArrayLayout& Layout : FChunkedFixedUObjectArrayLayouts)
			{
				const int32 MaxElements = *reinterpret_cast<const int32*>(Address + Layout.MaxElementsOffset);

				if (MaxElements <= 0x100 || MaxElements > 0x8000000 || (MaxElements % 0x10) != 0)
					continue;

				const int32 NumElements = *reinterpret_cast<const int32*>(Address + Layout.NumElementsOffset);

				if (NumElements < 0x100 || NumElements > MaxElements)
					continue;

				const int32 MaxChunks = *reinterpret_cast<const int32*>(Address + Layout.MaxChunksOffset);

				if (MaxChunks < 0x1 || MaxChunks > 0x10000)
					continue;

				const int32 NumChunks = *reinterpret_cast<const int32*>(Address + Layout.NumChunksOffset);

				if (NumChunks < 0x1 || NumChunks > MaxChunks)
					continue;

				const int32 ElementsPerChunk = MaxElements / MaxChunks;

				if (ElementsPerChunk < 0x100 || ElementsPerChunk > 0x200000)
					continue;

				FGObjectsCandidate Candidate;
				Candidate.Address = Address;
				Candidate.ObjectsPtr = reinterpret_cast<uintptr_t>(DecryptFn(*reinterpret_cast<void**>(Address + Layout.ObjectsOffset)));
				Candidate.MaxElements = MaxElements;
				Candidate.NumElements = NumElements;
				Candidate.MaxChunks = MaxChunks;
				Candidate.NumChunks = NumChunks;
				Candidate.ChunkedLayout = Layout;
				Candidate.bProven = ProveChunkedCandidate(Candidate.ObjectsPtr, Candidate);
				Candidate.Score = Candidate.bProven ? (1000 + (NumElements / 0x1000)) : static_cast<int>(NumElements / 0x10000);

				Out.push_back(Candidate);
			}

			return false;
		};

		Platform::IterateWritableSectionsWithCallback(InspectAddress, sizeof(void*), 0x50, ModuleName);

		if (Out.empty())
		{
			/* Section headers may be mangled; fall back to the OS view of the module's writable pages. */
			Platform::IterateWritableMemoryInModuleWithCallback(InspectAddress, sizeof(void*), 0x50, ModuleName);
		}
	}

	void PrintGObjectsCandidate(const FGObjectsCandidate& Candidate, const char* const ModuleName)
	{
		std::cerr << (Candidate.bProven ? "  [proven] " : "  [shape]  ")
		          << "offset 0x" << std::hex << Platform::GetOffset(Candidate.Address, ModuleName) << std::dec
		          << "  objects=0x" << std::hex << Candidate.ObjectsPtr << std::dec
		          << "  num=" << Candidate.NumElements
		          << " max=" << Candidate.MaxElements
		          << " chunks=" << Candidate.NumChunks << "/" << Candidate.MaxChunks << "\n";

		if (Candidate.bProven)
		{
			std::cerr << "            itemSize=0x" << std::hex << Candidate.ItemSize
			          << " itemObjectOffset=0x" << Candidate.ItemInitialOffset
			          << " uobjectIndexOffset=0x" << Candidate.IndexOffset
			          << std::dec << "\n";
		}
	}

	/* True when [Address, Address + Size) lies inside committed, writable memory of this process. */
	bool IsRangeWritable(const void* Address, const size_t Size)
	{
		if (Address == nullptr || Platform::IsBadReadPtr(Address))
			return false;

		MEMORY_BASIC_INFORMATION Mbi;

		if (VirtualQuery(Address, &Mbi, sizeof(Mbi)) == 0)
			return false;

		if ((Mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) == 0)
			return false;

		if ((Mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
			return false;

		const uintptr_t Start = reinterpret_cast<uintptr_t>(Address);
		const uintptr_t RegionEnd = reinterpret_cast<uintptr_t>(Mbi.BaseAddress) + Mbi.RegionSize;

		return (Start + Size) <= RegionEnd;
	}

	/* Raw qword dump of the object-array header, so a mistyped offset is visible instead of fatal. */
	void PrintHeaderWords(const uint8_t* Address, const size_t Bytes)
	{
		std::cerr << "    raw header @ 0x" << std::hex << reinterpret_cast<uintptr_t>(Address) << std::dec << ":\n";

		for (size_t i = 0; i < Bytes; i += 0x10)
		{
			const uint8_t* const Row = Address + i;

			if (Platform::IsBadReadPtr(Row) || Platform::IsBadReadPtr(Row + 0x8))
				break;

			const uint64_t Low = *reinterpret_cast<const uint64_t*>(Row);
			const uint64_t High = *reinterpret_cast<const uint64_t*>(Row + 0x8);

			std::cerr << std::format("      +0x{:02X}  {:016X}  {:016X}\n", static_cast<unsigned>(i), Low, High);
		}
	}

	/*
	* Verifies a manually configured GObjects address before anything dereferences it. A stale or mistyped
	* offset used to fault inside InitializeFUObjectItem and take the game process down with it, so the
	* header, the chunk table and the first item are all checked against memory protection first.
	* Returns false when the caller should fall back to the automatic scan.
	*/
	bool ValidateChunkedArrayAt(uint8_t* Address, const FChunkedFixedUObjectArrayLayout& Layout, const int32 ElementsPerChunk)
	{
		std::cerr << "\nDumper-7: verifying [Offsets] GObjectsOffset = 0x" << std::hex << Off::InSDK::ObjArray::GObjects << std::dec << "\n";
		PrintHeaderWords(Address, 0x20);

		if (!IsRangeWritable(Address, 0x20))
		{
			std::cerr << "    -> rejected: the header is not in committed writable memory.\n";
			return false;
		}

		const int32 MaxElements = *reinterpret_cast<const int32*>(Address + Layout.MaxElementsOffset);
		const int32 NumElements = *reinterpret_cast<const int32*>(Address + Layout.NumElementsOffset);
		const int32 MaxChunks = *reinterpret_cast<const int32*>(Address + Layout.MaxChunksOffset);
		const int32 NumChunks = *reinterpret_cast<const int32*>(Address + Layout.NumChunksOffset);
		void* const Objects = *reinterpret_cast<void**>(Address + Layout.ObjectsOffset);

		std::cerr << std::format("    Objects=0x{:016X} NumElements={} MaxElements={} NumChunks={} MaxChunks={}\n",
		                         reinterpret_cast<uintptr_t>(Objects), NumElements, MaxElements, NumChunks, MaxChunks);

		if (NumElements <= 0x0 || MaxElements < NumElements || MaxChunks <= 0x0 || NumChunks <= 0x0 || NumChunks > MaxChunks)
		{
			std::cerr << "    -> rejected: element/chunk counts are not self-consistent.\n";
			return false;
		}

		/* Bounds taken from real UE builds; keeps a garbage header from turning the chunk walk into a long loop. */
		if (MaxChunks > 0x10000 || NumChunks > 0x1000)
		{
			std::cerr << "    -> rejected: chunk counts are outside the range any UE build uses.\n";
			return false;
		}

		if (ElementsPerChunk > 0x0 && (MaxElements / MaxChunks) != ElementsPerChunk)
		{
			std::cerr << std::format("    -> note: MaxElements / MaxChunks is {}, but the configured chunk size is {}.\n",
			                         MaxElements / MaxChunks, ElementsPerChunk);
		}

		uint8_t** const ChunkTable = reinterpret_cast<uint8_t**>(ObjectArray::DecryptObjectArrayPointer(Objects));

		if (ChunkTable == nullptr || Platform::IsBadReadPtr(ChunkTable))
		{
			std::cerr << std::format("    -> rejected: the chunk table pointer 0x{:016X} is not readable.\n",
			                         reinterpret_cast<uintptr_t>(ChunkTable));
			return false;
		}

		for (int32 ChunkIndex = 0; ChunkIndex < NumChunks; ++ChunkIndex)
		{
			if (Platform::IsBadReadPtr(&ChunkTable[ChunkIndex]))
				break;

			if (Platform::IsBadReadPtr(ChunkTable[ChunkIndex]))
			{
				std::cerr << std::format("    -> rejected: chunk {} at 0x{:016X} is not readable.\n",
				                         ChunkIndex, reinterpret_cast<uintptr_t>(ChunkTable[ChunkIndex]));
				return false;
			}
		}

		if (Platform::IsBadReadPtr(ChunkTable[0]))
		{
			std::cerr << "    -> rejected: the first chunk pointer is not readable.\n";
			return false;
		}

		const uint8_t* const FirstItem = *reinterpret_cast<uint8_t**>(ChunkTable[0]);

		if (FirstItem == nullptr || Platform::IsBadReadPtr(FirstItem))
		{
			std::cerr << std::format("    -> rejected: the first FUObjectItem slot holds 0x{:016X}, which is not a readable UObject.\n",
			                         reinterpret_cast<uintptr_t>(FirstItem));
			return false;
		}

		std::cerr << std::format("    -> accepted: first item 0x{:016X}\n\n", reinterpret_cast<uintptr_t>(FirstItem));

		return true;
	}

	/* Same verification for the pre-4.21 non-chunked array. */
	bool ValidateFixedArrayAt(uint8_t* Address, const FFixedUObjectArrayLayout& Layout)
	{
		std::cerr << "\nDumper-7: verifying [Offsets] GObjectsOffset = 0x" << std::hex << Off::InSDK::ObjArray::GObjects << std::dec << "\n";
		PrintHeaderWords(Address, 0x10);

		if (!IsRangeWritable(Address, 0x10))
		{
			std::cerr << "    -> rejected: the header is not in committed writable memory.\n";
			return false;
		}

		const int32 MaxObjects = *reinterpret_cast<const int32*>(Address + Layout.MaxObjectsOffset);
		const int32 NumObjects = *reinterpret_cast<const int32*>(Address + Layout.NumObjectsOffset);
		void* const Objects = *reinterpret_cast<void**>(Address + Layout.ObjectsOffset);

		std::cerr << std::format("    Objects=0x{:016X} NumObjects={} MaxObjects={}\n",
		                         reinterpret_cast<uintptr_t>(Objects), NumObjects, MaxObjects);

		if (NumObjects <= 0x0 || MaxObjects < NumObjects)
		{
			std::cerr << "    -> rejected: object counts are not self-consistent.\n";
			return false;
		}

		const uint8_t* const FirstItem = reinterpret_cast<const uint8_t*>(ObjectArray::DecryptObjectArrayPointer(Objects));

		if (FirstItem == nullptr || Platform::IsBadReadPtr(FirstItem))
		{
			std::cerr << std::format("    -> rejected: the object table pointer 0x{:016X} is not readable.\n",
			                         reinterpret_cast<uintptr_t>(FirstItem));
			return false;
		}

		std::cerr << "    -> accepted.\n\n";

		return true;
	}
}

/*
* Fallback that runs when the strict validation found nothing. Its thresholds are wide enough for
* modified object-pool limits, and acceptance depends on the UObject index chain instead of magic bounds.
*/
bool ObjectArray::InitFromLooseScan(const char* const ModuleName)
{
	std::vector<FGObjectsCandidate> Candidates;
	CollectGObjectsShapedCandidates(Candidates, ModuleName, DecryptPtr);

	const FGObjectsCandidate* Best = nullptr;

	for (const FGObjectsCandidate& Candidate : Candidates)
	{
		if (!Candidate.bProven)
			continue;

		if (Best == nullptr || Candidate.Score > Best->Score)
			Best = &Candidate;
	}

	if (Best == nullptr)
		return false;

	const int32 ElementsPerChunk = Best->MaxElements / Best->MaxChunks;

	std::cerr << "\nDumper-7: recovered GObjects using loosened validation.\n";
	PrintGObjectsCandidate(*Best, ModuleName);

	GObjects = reinterpret_cast<uint8*>(Best->Address);
	Off::InSDK::ObjArray::GObjects = static_cast<int32>(Platform::GetOffset(Best->Address, ModuleName));

	NumElementsPerChunk = static_cast<uint32>(ElementsPerChunk);
	SizeOfFUObjectItem = Best->ItemSize;
	FUObjectItemInitialOffset = Best->ItemInitialOffset;

	Off::InSDK::ObjArray::ChunkSize = ElementsPerChunk;
	Off::InSDK::ObjArray::FUObjectItemSize = static_cast<int32>(Best->ItemSize);
	Off::InSDK::ObjArray::FUObjectItemInitialOffset = static_cast<int32>(Best->ItemInitialOffset);

	Off::FUObjectArray::bIsChunked = true;
	Off::FUObjectArray::ChunkedFixedLayout = Best->ChunkedLayout;

	ByIndex = [](void* ObjectsArray, int32 Index, uint32 FUObjectItemSize, uint32 FUObjectItemOffset, uint32 PerChunk) -> void*
	{
		if (Index < 0 || Index >= Num())
			return nullptr;

		const int32 ChunkIndex = Index / PerChunk;
		const int32 InChunkIdx = Index % PerChunk;

		uint8_t* ChunkPtr = DecryptPtr(*reinterpret_cast<uint8_t**>(ObjectsArray));

		if (Platform::IsBadReadPtr(ChunkPtr))
			return nullptr;

		uint8_t* Chunk = reinterpret_cast<uint8_t**>(ChunkPtr)[ChunkIndex];

		if (Platform::IsBadReadPtr(Chunk))
			return nullptr;

		uint8_t* ItemPtr = Chunk + (InChunkIdx * FUObjectItemSize);

		return *reinterpret_cast<void**>(ItemPtr + FUObjectItemOffset);
	};

	std::cerr << "Overwrote FChunkedFixedUObjectArray GObjects to offset 0x" << std::hex << Off::InSDK::ObjArray::GObjects << std::dec << "\n\n";

	return true;
}

void ObjectArray::ReportGObjectsDiagnostics(const char* const ModuleName)
{
	std::vector<FGObjectsCandidate> Candidates;
	CollectGObjectsShapedCandidates(Candidates, ModuleName, DecryptPtr);

	std::cerr << "\nDumper-7: GObjects diagnostics\n";
	Platform::ReportModuleHeaderState(ModuleName);

	if (Candidates.empty())
	{
		std::cerr << "  Not a single address matched even the loosened object-array shape.\n"
		             "  The object array is likely encrypted, or the target module is wrong\n"
		             "  (see Settings::General::DefaultModuleName / [Offsets] ModuleName).\n";
		return;
	}

	std::cerr << "  " << Candidates.size() << " candidate(s):\n";

	for (const FGObjectsCandidate& Candidate : Candidates)
		PrintGObjectsCandidate(Candidate, ModuleName);

	std::cerr << "\n  Put the correct one into Dumper-7.ini:\n"
	             "    [Offsets]\n"
	             "    GObjectsOffset=0x<offset>\n"
	             "    GObjectsChunked=1\n";
}


/* We don't speak about this function... */
void ObjectArray::Init(bool bScanAllMemory, const char* const ModuleName)
{
	if (!bScanAllMemory)
	{
		std::cerr << "\nDumper-7 by me, you & him\n\n\n";
		std::cerr << "Searching for GObjects...\n\n";
	}

	auto MatchesAnyLayout = []<typename ArrayLayoutType, size_t Size>(const std::array<ArrayLayoutType, Size>& ObjectArrayLayouts, uintptr_t Address)
	{
		for (const ArrayLayoutType& Layout : ObjectArrayLayouts)
		{
			if (!IsAddressValidGObjects(Address, Layout))
				continue;

			if constexpr (std::is_same_v<ArrayLayoutType, FFixedUObjectArrayLayout>)
			{
				Off::FUObjectArray::bIsChunked = false;
				Off::FUObjectArray::FixedLayout = Layout;
			}
			else
			{
				Off::FUObjectArray::bIsChunked = true;
				Off::FUObjectArray::ChunkedFixedLayout = Layout;
			}

			return true;
		}
		
		return false;
	};

	bool bIsGObjectsChunked = false;
	auto IsAddressValidGObjects = [MatchesAnyLayout, &bIsGObjectsChunked](const void* CurrentAddress) -> bool
	{
		//std::cerr << "checking addr: " << CurrentAddress << "\n";
		if (MatchesAnyLayout(FFixedUObjectArrayLayouts, reinterpret_cast<uintptr_t>(CurrentAddress)))
		{
			bIsGObjectsChunked = false;
			return true;
		}
		else if (MatchesAnyLayout(FChunkedFixedUObjectArrayLayouts, reinterpret_cast<uintptr_t>(CurrentAddress)))
		{
			bIsGObjectsChunked = true;
			return true;
		}

		return false;
	};

	void* GObjectsAddress = nullptr;

	if (bScanAllMemory)
	{
		GObjectsAddress = Platform::IterateAllSectionsWithCallback(IsAddressValidGObjects, 0x4, 0x50, ModuleName);
	}
	else
	{
		/*
		* A SectionInfo only reports whether it holds any bytes at all, not whether the named section was
		* actually found, so the result of the scan decides. Packers and protectors rename or merge sections
		* (every section being called ".std" is common), which leaves the conventional lookup empty.
		*/
		const SectionInfo DataSection = Platform::GetSectionInfo(".data", ModuleName);

		if (DataSection.IsValid())
		{
			GObjectsAddress = Platform::IterateSectionWithCallback(DataSection, IsAddressValidGObjects, 0x4, 0x50);
		}

		if (GObjectsAddress == nullptr)
		{
			std::cerr << "Dumper-7: nothing usable in \".data\", scanning all writable sections instead.\n\n";

			GObjectsAddress = Platform::IterateWritableSectionsWithCallback(IsAddressValidGObjects, 0x4, 0x50, ModuleName);
		}

		if (GObjectsAddress == nullptr)
		{
			/* Protectors wipe in-memory section headers, in which case the section walk visits nothing at all. */
			std::cerr << "Dumper-7: section walk found no candidate, asking the OS for writable memory instead.\n\n";

			GObjectsAddress = Platform::IterateWritableMemoryInModuleWithCallback(IsAddressValidGObjects, 0x4, 0x50, ModuleName);
		}
	}


	if (GObjectsAddress)
	{
		if (!bIsGObjectsChunked)
		{
			GObjects = static_cast<uint8*>(GObjectsAddress);
			NumElementsPerChunk = -1;

			Off::InSDK::ObjArray::GObjects = Platform::GetOffset(GObjectsAddress, ModuleName);

			std::cerr << "Found FFixedUObjectArray GObjects at offset 0x" << std::hex << Off::InSDK::ObjArray::GObjects << "\n\n";

			ByIndex = [](void* ObjectsArray, int32 Index, uint32 FUObjectItemSize, uint32 FUObjectItemOffset, uint32 PerChunk) -> void*
			{
				if (Index < 0 || Index >= Num())
					return nullptr;

				uint8_t* ChunkPtr = DecryptPtr(*reinterpret_cast<uint8_t**>(ObjectsArray));

				return *reinterpret_cast<void**>(ChunkPtr + FUObjectItemOffset + (Index * FUObjectItemSize));
			};

			uint8_t* FirstItem = DecryptPtr(*reinterpret_cast<uint8_t**>(GObjects + Off::FUObjectArray::GetObjectsOffset()));

			ObjectArray::InitializeFUObjectItem(FirstItem);
		}
		else
		{
			GObjects = static_cast<uint8*>(GObjectsAddress);
			
			NumElementsPerChunk = Max() / MaxChunks();
			Off::InSDK::ObjArray::ChunkSize = NumElementsPerChunk;

			SizeOfFUObjectItem = sizeof(void*) + sizeof(int32) + sizeof(int32);
			FUObjectItemInitialOffset = 0x0;

			Off::InSDK::ObjArray::GObjects = Platform::GetOffset(GObjectsAddress, ModuleName);

			std::cerr << "Found FChunkedFixedUObjectArray GObjects at offset 0x" << std::hex << Off::InSDK::ObjArray::GObjects << "\n\n";

			ByIndex = [](void* ObjectsArray, int32 Index, uint32 FUObjectItemSize, uint32 FUObjectItemOffset, uint32 PerChunk) -> void*
			{
				if (Index < 0 || Index >= Num())
					return nullptr;

				const int32 ChunkIndex = Index / PerChunk;
				const int32 InChunkIdx = Index % PerChunk;

				uint8_t* ChunkPtr = DecryptPtr(*reinterpret_cast<uint8_t**>(ObjectsArray));

				uint8_t* Chunk = reinterpret_cast<uint8_t**>(ChunkPtr)[ChunkIndex];
				uint8_t* ItemPtr = Chunk + (InChunkIdx * FUObjectItemSize);

				return *reinterpret_cast<void**>(ItemPtr + FUObjectItemOffset);
			};
			
			uint8_t* ChunksPtr = DecryptPtr(*reinterpret_cast<uint8_t**>(GObjects + Off::FUObjectArray::GetObjectsOffset()));

			ObjectArray::InitializeFUObjectItem(*reinterpret_cast<uint8_t**>(ChunksPtr));
		}

		return;
	}

	if (!bScanAllMemory)
	{
		/* The retry must keep the module, otherwise a non-default module would be scanned away on the second pass. */
		ObjectArray::Init(true, ModuleName);
		return;
	}

	if (GObjects == nullptr)
	{
		std::cerr << "\nGObjects couldn't be found by the strict scan.\n";
		std::cerr << "Dumper-7: target module: " << (ModuleName != nullptr ? ModuleName : "<main executable>")
		          << " (base 0x" << std::hex << Platform::GetModuleBase(ModuleName) << std::dec << ")\n\n";

		std::cerr << "Retrying with loosened validation thresholds...\n\n";

		if (ObjectArray::InitFromLooseScan(ModuleName))
			return;

		ObjectArray::ReportGObjectsDiagnostics(ModuleName);

		std::cerr << "\nGObjects couldn't be found.\n"
		             "Set [Offsets] GObjectsOffset / GObjectsChunked in Dumper-7.ini, then unload and re-inject.\n\n";

		/*
		* Stay resident instead of calling exit(). Terminating the process would take the game down with it,
		* forcing a full restart for every corrected offset or injection timing.
		*/
		HMODULE SelfModule = nullptr;

		GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		                   reinterpret_cast<LPCWSTR>(&DumperModuleAnchor), &SelfModule);

		std::cerr << "Dumper-7 is idle. Press F6 to unload it.\n\n";

		while (true)
		{
			if ((GetAsyncKeyState(VK_F6) & 1) != 0 && SelfModule != nullptr)
			{
				FreeConsole();
				FreeLibraryAndExitThread(SelfModule, 0);
			}

			Sleep(100);
		}
	}
}

void ObjectArray::Init(int32 GObjectsOffset, const FFixedUObjectArrayLayout& ObjectArrayLayout, const char* const ModuleName)
{
	const FFixedUObjectArrayLayout& Layout = ObjectArrayLayout.IsValid() ? ObjectArrayLayout : FFixedUObjectArrayLayouts[0];

	GObjects = reinterpret_cast<uint8_t*>(Platform::GetModuleBase(ModuleName) + GObjectsOffset);
	Off::InSDK::ObjArray::GObjects = GObjectsOffset;

	if (!ValidateFixedArrayAt(GObjects, Layout))
	{
		std::cerr << "Dumper-7: [Offsets] GObjectsOffset does not describe a usable FFixedUObjectArray.\n"
		             "           Falling back to the automatic scan (GObjectsOffset=-1 disables this check,\n"
		             "           [Diagnostics] DumpGObjectsCandidates=1 lists every candidate).\n\n";

		GObjects = nullptr;
		ObjectArray::Init(false, ModuleName);
		return;
	}

	Off::FUObjectArray::bIsChunked = false;
	Off::FUObjectArray::FixedLayout = Layout;

	ByIndex = [](void* ObjectsArray, int32 Index, uint32 FUObjectItemSize, uint32 FUObjectItemOffset, uint32 PerChunk) -> void*
	{
		if (Index < 0 || Index >= Num())
			return nullptr;

		uint8_t* ItemPtr = *reinterpret_cast<uint8_t**>(ObjectsArray) + (Index * FUObjectItemSize);

		return *reinterpret_cast<void**>(ItemPtr + FUObjectItemOffset);
	};

	uint8_t* ChunksPtr = DecryptPtr(*reinterpret_cast<uint8_t**>(GObjects + Off::FUObjectArray::GetObjectsOffset()));

	std::cerr << "Overwrote FFixedUObjectArray GObjects to offset 0x" << std::hex << Off::InSDK::ObjArray::GObjects << "\n" << std::endl;

	ObjectArray::InitializeFUObjectItem(*reinterpret_cast<uint8_t**>(ChunksPtr));
}

void ObjectArray::Init(int32 GObjectsOffset, int32 ElementsPerChunk, const FChunkedFixedUObjectArrayLayout& ObjectArrayLayout, const char* const ModuleName)
{
	const FChunkedFixedUObjectArrayLayout& Layout = ObjectArrayLayout.IsValid() ? ObjectArrayLayout : FChunkedFixedUObjectArrayLayouts[0];

	GObjects = reinterpret_cast<uint8_t*>(Platform::GetModuleBase(ModuleName) + GObjectsOffset);
	Off::InSDK::ObjArray::GObjects = GObjectsOffset;

	if (!ValidateChunkedArrayAt(GObjects, Layout, ElementsPerChunk))
	{
		std::cerr << "Dumper-7: [Offsets] GObjectsOffset does not describe a usable FChunkedFixedUObjectArray.\n"
		             "           Falling back to the automatic scan (GObjectsOffset=-1 disables this check,\n"
		             "           [Diagnostics] DumpGObjectsCandidates=1 lists every candidate).\n\n";

		GObjects = nullptr;
		ObjectArray::Init(false, ModuleName);
		return;
	}

	Off::FUObjectArray::bIsChunked = true;
	Off::FUObjectArray::ChunkedFixedLayout = Layout;

	NumElementsPerChunk = ElementsPerChunk;
	Off::InSDK::ObjArray::ChunkSize = ElementsPerChunk;

	ByIndex = [](void* ObjectsArray, int32 Index, uint32 FUObjectItemSize, uint32 FUObjectItemOffset, uint32 PerChunk) -> void*
	{
		if (Index < 0 || Index >= Num())
			return nullptr;

		const int32 ChunkIndex = Index / PerChunk;
		const int32 InChunkIdx = Index % PerChunk;

		uint8_t* Chunk = (*reinterpret_cast<uint8_t***>(ObjectsArray))[ChunkIndex];
		uint8_t* ItemPtr = reinterpret_cast<uint8_t*>(Chunk) + (InChunkIdx * FUObjectItemSize);

		return *reinterpret_cast<void**>(ItemPtr + FUObjectItemOffset);
	};

	uint8_t* ChunksPtr = DecryptPtr(*reinterpret_cast<uint8_t**>(GObjects + Off::FUObjectArray::GetObjectsOffset()));

	std::cerr << "Overwrote FChunkedFixedUObjectArray GObjects to offset 0x" << std::hex << Off::InSDK::ObjArray::GObjects << "\n" << std::endl;

	ObjectArray::InitializeFUObjectItem(*reinterpret_cast<uint8_t**>(ChunksPtr));
}

void ObjectArray::DumpObjects(const fs::path& Path, bool bWithPathname)
{
	GenerationRun::Output DumpStream(Path / "GObjects-Dump.txt");

	DumpStream << "Object dump by Dumper-7\n\n";
	DumpStream << (!Settings::Generator::GameVersion.empty() && !Settings::Generator::GameName.empty() ? (Settings::Generator::GameVersion + '-' + Settings::Generator::GameName) + "\n\n" : "");
	DumpStream << "Count: " << Num() << "\n\n\n";

	for (auto Object : ObjectArray())
	{
		if (!bWithPathname)
		{
			DumpStream << std::format("[{:08X}] {{{}}} {}\n", Object.GetIndex(), Object.GetAddress(), Object.GetFullName());
		}
		else
		{
			DumpStream << std::format("[{:08X}] {{{}}} {}\n", Object.GetIndex(), Object.GetAddress(), Object.GetPathName());
		}
	}

	DumpStream.close();
}

void ObjectArray::DumpObjectsWithProperties(const fs::path& Path, bool bWithPathname)
{
	GenerationRun::Output DumpStream(Path / "GObjects-Dump-WithProperties.txt");

	DumpStream << "Object dump by Dumper-7\n\n";
	DumpStream << (!Settings::Generator::GameVersion.empty() && !Settings::Generator::GameName.empty() ? (Settings::Generator::GameVersion + '-' + Settings::Generator::GameName) + "\n\n" : "");
	DumpStream << "Count: " << Num() << "\n\n\n";

	for (auto Object : ObjectArray())
	{
		if (!bWithPathname)
		{
			DumpStream << std::format("[{:08X}] {{{}}} {}\n", Object.GetIndex(), Object.GetAddress(), Object.GetFullName());
		}
		else
		{
			DumpStream << std::format("[{:08X}] {{{}}} {}\n", Object.GetIndex(), Object.GetAddress(), Object.GetPathName());
		}

		if (Object.IsA(EClassCastFlags::Struct))
		{
			for (UEProperty Prop : Object.Cast<UEStruct>().GetProperties())
			{
				DumpStream << std::format("[{:08X}] {{{}}}     {} {}\n", Prop.GetOffset(), Prop.GetAddress(), Prop.GetPropClassName(), Prop.GetName());
			}
		}
	}

	DumpStream.close();
}


int32 ObjectArray::Num()
{
	return *reinterpret_cast<int32*>(GObjects + Off::FUObjectArray::GetNumElementsOffset());
}

int32 ObjectArray::Max()
{
	return *reinterpret_cast<int32*>(GObjects + Off::FUObjectArray::GetMaxElementsOffset());
}

int32 ObjectArray::NumChunks()
{
	return *reinterpret_cast<int32*>(GObjects + Off::FUObjectArray::GetNumChunksOffset());
}

int32 ObjectArray::MaxChunks()
{
	return *reinterpret_cast<int32*>(GObjects + Off::FUObjectArray::GetMaxChunksOffset());
}

template<typename UEType>
static UEType ObjectArray::GetByIndex(int32 Index)
{
	return UEType(ByIndex(GObjects + Off::FUObjectArray::GetObjectsOffset(), Index, SizeOfFUObjectItem, FUObjectItemInitialOffset, NumElementsPerChunk));
}

template<typename UEType>
UEType ObjectArray::FindObject(const std::string& FullName, EClassCastFlags RequiredType)
{
	for (UEObject Object : ObjectArray())
	{
		if (Object.IsA(RequiredType) && Object.GetFullName() == FullName)
		{
			return Object.Cast<UEType>();
		}
	}

	return UEType();
}

template<typename UEType>
UEType ObjectArray::FindObjectFast(const std::string& Name, EClassCastFlags RequiredType)
{
	auto ObjArray = ObjectArray();

	for (UEObject Object : ObjArray)
	{
		if (Object.IsA(RequiredType) && Object.GetName() == Name)
		{
			return Object.Cast<UEType>();
		}
	}

	return UEType();
}

template<typename UEType>
static UEType ObjectArray::FindObjectFastInOuter(const std::string& Name, std::string Outer)
{
	auto ObjArray = ObjectArray();

	for (UEObject Object : ObjArray)
	{
		if (Object.GetName() == Name && Object.GetOuter().GetName() == Outer)
		{
			return Object.Cast<UEType>();
		}
	}

	return UEType();
}

UEStruct ObjectArray::FindStruct(const std::string& Name)
{
	return FindObjectFast<UEClass>(Name, EClassCastFlags::Struct);
}

UEStruct ObjectArray::FindStructFast(const std::string& Name)
{
	return FindObjectFast<UEClass>(Name, EClassCastFlags::Struct);
}

UEClass ObjectArray::FindClass(const std::string& FullName)
{
	return FindObject<UEClass>(FullName, EClassCastFlags::Class);
}

UEClass ObjectArray::FindClassFast(const std::string& Name)
{
	return FindObjectFast<UEClass>(Name, EClassCastFlags::Class);
}

ObjectArray::ObjectsIterator ObjectArray::begin()
{
	return ObjectsIterator();
}
ObjectArray::ObjectsIterator ObjectArray::end()
{
	return ObjectsIterator(Num());
}


ObjectArray::ObjectsIterator::ObjectsIterator(int32 StartIndex)
	: CurrentIndex(StartIndex), CurrentObject(ObjectArray::GetByIndex(StartIndex))
{
}

UEObject ObjectArray::ObjectsIterator::operator*() const
{
	return CurrentObject;
}

ObjectArray::ObjectsIterator& ObjectArray::ObjectsIterator::operator++()
{
	CurrentObject = ObjectArray::GetByIndex(++CurrentIndex);

	while (!CurrentObject && CurrentIndex < (ObjectArray::Num() - 1))
	{
		CurrentObject = ObjectArray::GetByIndex(++CurrentIndex);
	}

	if (!CurrentObject && CurrentIndex == (ObjectArray::Num() - 1)) [[unlikely]]
		CurrentIndex++;

	return *this;
}

bool ObjectArray::ObjectsIterator::operator==(const ObjectsIterator& Other) const
{
	return CurrentIndex == Other.CurrentIndex;
}

bool ObjectArray::ObjectsIterator::operator!=(const ObjectsIterator& Other) const
{
	return CurrentIndex != Other.CurrentIndex;
}

int32 ObjectArray::ObjectsIterator::GetIndex() const
{
	return CurrentIndex;
}

bool AllFieldIterator::operator!=(const AllFieldIterator& Other) const
{
	return CurrentObject != Other.CurrentObject || PropertyIndex != Other.PropertyIndex;
}

AllFieldIterator& AllFieldIterator::operator++()
{
	if (CurrenStructHasMoreMembers())
	{
		PropertyIndex++;

		return *this;
	}

	IterateToNextStructWithMembers();

	return *this;
}

UEProperty AllFieldIterator::operator*() const
{
	return Fields[PropertyIndex];
}


void AllFieldIterator::IterateToNextStruct()
{
	if (IsEndIterator())
		return;

	++CurrentObject;

	while (CurrentObject != ObjectEndIterator && !IsCurrentObjectStruct())
		++CurrentObject;
}
void AllFieldIterator::IterateToNextStructWithMembers()
{
	// Loop, in case we meet a struct wihtout any properties
	while (!CurrenStructHasMoreMembers())
	{
		IterateToNextStruct();
		PropertyIndex = 0;

		if (IsEndIterator())
			return;

		Fields = GetCurrentStruct().GetProperties();
	}
}


/*
* The compiler won't generate functions for a specific template type unless it's used in the .cpp file corresponding to the
* header it was declatred in.
*
* See https://stackoverflow.com/questions/456713/why-do-i-get-unresolved-external-symbol-errors-when-using-templates
*/
template UEObject ObjectArray::FindObject<UEObject>(const std::string& FullName, EClassCastFlags RequiredType);
template UEField ObjectArray::FindObject<UEField>(const std::string& FullName, EClassCastFlags RequiredType);
template UEEnum ObjectArray::FindObject<UEEnum>(const std::string& FullName, EClassCastFlags RequiredType);
template UEStruct ObjectArray::FindObject<UEStruct>(const std::string& FullName, EClassCastFlags RequiredType);
template UEClass ObjectArray::FindObject<UEClass>(const std::string& FullName, EClassCastFlags RequiredType);
template UEFunction ObjectArray::FindObject<UEFunction>(const std::string& FullName, EClassCastFlags RequiredType);
template UEProperty ObjectArray::FindObject<UEProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEByteProperty ObjectArray::FindObject<UEByteProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEBoolProperty ObjectArray::FindObject<UEBoolProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEObjectProperty ObjectArray::FindObject<UEObjectProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEClassProperty ObjectArray::FindObject<UEClassProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEStructProperty ObjectArray::FindObject<UEStructProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEArrayProperty ObjectArray::FindObject<UEArrayProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEMapProperty ObjectArray::FindObject<UEMapProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UESetProperty ObjectArray::FindObject<UESetProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEEnumProperty ObjectArray::FindObject<UEEnumProperty>(const std::string& FullName, EClassCastFlags RequiredType);

template UEObject ObjectArray::FindObjectFast<UEObject>(const std::string& FullName, EClassCastFlags RequiredType);
template UEField ObjectArray::FindObjectFast<UEField>(const std::string& FullName, EClassCastFlags RequiredType);
template UEEnum ObjectArray::FindObjectFast<UEEnum>(const std::string& FullName, EClassCastFlags RequiredType);
template UEStruct ObjectArray::FindObjectFast<UEStruct>(const std::string& FullName, EClassCastFlags RequiredType);
template UEClass ObjectArray::FindObjectFast<UEClass>(const std::string& FullName, EClassCastFlags RequiredType);
template UEFunction ObjectArray::FindObjectFast<UEFunction>(const std::string& FullName, EClassCastFlags RequiredType);
template UEProperty ObjectArray::FindObjectFast<UEProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEByteProperty ObjectArray::FindObjectFast<UEByteProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEBoolProperty ObjectArray::FindObjectFast<UEBoolProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEObjectProperty ObjectArray::FindObjectFast<UEObjectProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEClassProperty ObjectArray::FindObjectFast<UEClassProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEStructProperty ObjectArray::FindObjectFast<UEStructProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEArrayProperty ObjectArray::FindObjectFast<UEArrayProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEMapProperty ObjectArray::FindObjectFast<UEMapProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UESetProperty ObjectArray::FindObjectFast<UESetProperty>(const std::string& FullName, EClassCastFlags RequiredType);
template UEEnumProperty ObjectArray::FindObjectFast<UEEnumProperty>(const std::string& FullName, EClassCastFlags RequiredType);

template UEObject ObjectArray::FindObjectFastInOuter<UEObject>(const std::string& FullName, std::string Outer);
template UEField ObjectArray::FindObjectFastInOuter<UEField>(const std::string& FullName, std::string Outer);
template UEEnum ObjectArray::FindObjectFastInOuter<UEEnum>(const std::string& FullName, std::string Outer);
template UEStruct ObjectArray::FindObjectFastInOuter<UEStruct>(const std::string& FullName, std::string Outer);
template UEClass ObjectArray::FindObjectFastInOuter<UEClass>(const std::string& FullName, std::string Outer);
template UEFunction ObjectArray::FindObjectFastInOuter<UEFunction>(const std::string& FullName, std::string Outer);
template UEProperty ObjectArray::FindObjectFastInOuter<UEProperty>(const std::string& FullName, std::string Outer);
template UEByteProperty ObjectArray::FindObjectFastInOuter<UEByteProperty>(const std::string& FullName, std::string Outer);
template UEBoolProperty ObjectArray::FindObjectFastInOuter<UEBoolProperty>(const std::string& FullName, std::string Outer);
template UEObjectProperty ObjectArray::FindObjectFastInOuter<UEObjectProperty>(const std::string& FullName, std::string Outer);
template UEClassProperty ObjectArray::FindObjectFastInOuter<UEClassProperty>(const std::string& FullName, std::string Outer);
template UEStructProperty ObjectArray::FindObjectFastInOuter<UEStructProperty>(const std::string& FullName, std::string Outer);
template UEArrayProperty ObjectArray::FindObjectFastInOuter<UEArrayProperty>(const std::string& FullName, std::string Outer);
template UEMapProperty ObjectArray::FindObjectFastInOuter<UEMapProperty>(const std::string& FullName, std::string Outer);
template UESetProperty ObjectArray::FindObjectFastInOuter<UESetProperty>(const std::string& FullName, std::string Outer);
template UEEnumProperty ObjectArray::FindObjectFastInOuter<UEEnumProperty>(const std::string& FullName, std::string Outer);

template UEObject ObjectArray::GetByIndex<UEObject>(int32 Index);
template UEField ObjectArray::GetByIndex<UEField>(int32 Index);
template UEEnum ObjectArray::GetByIndex<UEEnum>(int32 Index);
template UEStruct ObjectArray::GetByIndex<UEStruct>(int32 Index);
template UEClass ObjectArray::GetByIndex<UEClass>(int32 Index);
template UEFunction ObjectArray::GetByIndex<UEFunction>(int32 Index);
template UEProperty ObjectArray::GetByIndex<UEProperty>(int32 Index);
template UEByteProperty ObjectArray::GetByIndex<UEByteProperty>(int32 Index);
template UEBoolProperty ObjectArray::GetByIndex<UEBoolProperty>(int32 Index);
template UEObjectProperty ObjectArray::GetByIndex<UEObjectProperty>(int32 Index);
template UEClassProperty ObjectArray::GetByIndex<UEClassProperty>(int32 Index);
template UEStructProperty ObjectArray::GetByIndex<UEStructProperty>(int32 Index);
template UEArrayProperty ObjectArray::GetByIndex<UEArrayProperty>(int32 Index);
template UEMapProperty ObjectArray::GetByIndex<UEMapProperty>(int32 Index);
template UESetProperty ObjectArray::GetByIndex<UESetProperty>(int32 Index);
template UEEnumProperty ObjectArray::GetByIndex<UEEnumProperty>(int32 Index);