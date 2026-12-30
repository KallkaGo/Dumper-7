#include "GenerationRun.h"
#include "Unreal/ObjectArray.h"
#include "Managers/StructManager.h"

#include <iostream>
#include <format>
#include <stdexcept>

namespace
{
	int32 CheckedSize(int32 Size, int32 Alignment)
	{
		if (Size < 0 || Size == INT_MAX || Alignment <= 0 || (Alignment & (Alignment - 1)))
			throw GenerationRun::Failure("Invalid or incomplete structure layout");

		const int64 Aligned = Align<int64>(Size, Alignment);
		if (Aligned >= INT_MAX)
			throw GenerationRun::Failure("Aligned structure size exceeds int32");
		return static_cast<int32>(Aligned);
	}

	int32 CheckedMemberEnd(int32 Offset, int32 Size)
	{
		if (Offset < 0 || Size < 0 || Offset >= INT_MAX - Size)
			throw GenerationRun::Failure("Invalid structure member extent");
		return Offset + Size;
	}

	void CheckIdentity(const StructInfo& Info, UEStruct Struct, int32 Index)
	{
		if (!Struct || Struct.GetAddress() != Info.Source || Struct.GetIndex() != Index
			|| !Struct.GetClass() || Struct.GetClass().GetAddress() != Info.SourceClass
			|| !Struct.IsA(EClassCastFlags::Struct) || Struct.GetOuter().GetAddress() != Info.SourceOuter
			|| Struct.GetFName().GetCompIdx() != Info.NameIndex || Struct.GetFName().GetNumber() != Info.NameNumber
			|| Struct.GetSuper().GetAddress() != Info.SourceSuper)
			throw GenerationRun::Failure(std::format("Structure #{} disappeared or changed during generation", Index));
	}
}

StructInfo& StructManager::RequireRegistered(UEStruct Struct)
{
	if (!Struct || !Struct.GetClass() || !Struct.IsA(EClassCastFlags::Struct))
		throw GenerationRun::Failure("Missing or invalid structure metadata");
	const int32 Index = Struct.GetIndex();
	const auto It = StructInfoOverrides.find(Index);
	if (It == StructInfoOverrides.end())
		throw GenerationRun::Failure(std::format("unregistered_type required_index={} required_name=unknown", Index));
	CheckIdentity(It->second, ObjectArray::GetByIndex<UEStruct>(Index), Index);
	CheckIdentity(It->second, Struct, Index);
	return It->second;
}

void StructManager::InitStructNameAndAlignment(UEStruct Struct, StructInfo& Info)
{
	constexpr int32 DefaultClassAlignment = sizeof(void*);
	static const UEClass InterfaceClass = ObjectArray::FindClassFast("Interface");
	static const UEClass OnlineEngineInterfaceImplClass = ObjectArray::FindClassFast("OnlineEngineInterfaceImpl");
	Info.Source = Struct.GetAddress();
	Info.SourceClass = Struct.GetClass().GetAddress();
	Info.SourceOuter = Struct.GetOuter().GetAddress();
	Info.SourceSuper = Struct.GetSuper().GetAddress();
	const FName Name = Struct.GetFName();
	Info.NameIndex = Name.GetCompIdx();
	Info.NameNumber = Name.GetNumber();
	std::string CppName = Struct.GetCppName();
	// Distinguish two classes that share this name in the same package.
	if (Struct == OnlineEngineInterfaceImplClass)
		CppName += '2';

	Info.Name = UniqueNameTable.FindOrAdd(CppName, !Struct.IsA(EClassCastFlags::Function)).first;

	if (Struct.HasType(InterfaceClass))
	{
		Info.Alignment = sizeof(void*);
		Info.bHasReusedTrailingPadding = false;
		Info.bIsFinal = false;
		Info.Size = sizeof(void*);
		return;
	}

	const int32 MinAlignment = Struct.GetMinAlignment();
	int32 HighestMemberAlignment = 1;
	for (UEProperty Property : Struct.GetProperties())
	{
		if (!Property)
			throw GenerationRun::Failure("Missing property during structure alignment");
		const int32 Alignment = Property.GetAlignment();
		HighestMemberAlignment = max(HighestMemberAlignment, Alignment);
	}

	if (Struct.IsA(EClassCastFlags::Class) && Struct.GetSuper() && HighestMemberAlignment < DefaultClassAlignment)
	{
		Info.bUseExplicitAlignment = false;
		Info.Alignment = DefaultClassAlignment;
	}
	else
	{
		Info.bUseExplicitAlignment = MinAlignment > HighestMemberAlignment;
		Info.Alignment = max(MinAlignment, HighestMemberAlignment);
	}
}

StructInfoHandle StructManager::GetInfo(UEStruct Struct)
{
	if (!Struct)
		return {};

	const StructInfo& Info = RequireRegistered(Struct);
	if (!Info.bLayoutReady)
		throw GenerationRun::Failure(std::format("Incomplete layout for structure #{}", Struct.GetIndex()));
	return Info;
}

bool StructManager::IsRegistered(UEStruct Struct)
{
	if (!Struct || !Struct.GetClass() || !Struct.IsA(EClassCastFlags::Struct))
		return false;

	const int32 Index = Struct.GetIndex();
	const auto It = StructInfoOverrides.find(Index);
	if (It == StructInfoOverrides.end() || !It->second.bLayoutReady)
		return false;

	const StructInfo& Info = It->second;
	return Struct.GetAddress() == Info.Source
		&& Struct.GetClass().GetAddress() == Info.SourceClass
		&& Struct.GetOuter().GetAddress() == Info.SourceOuter
		&& Struct.GetFName().GetCompIdx() == Info.NameIndex
		&& Struct.GetFName().GetNumber() == Info.NameNumber
		&& Struct.GetSuper().GetAddress() == Info.SourceSuper;
}

void StructManager::PackageManagerSetCycleForStruct(UEStruct Struct, int32 PackageIndex)
{
	StructInfo& Info = RequireRegistered(Struct);
	if (!Info.bLayoutReady) throw GenerationRun::Failure("cycle_layout_incomplete");
	Info.bIsPartOfCyclicPackage = true;
	CyclicStructsAndPackages[Struct.GetIndex()].insert(PackageIndex);
	if (!IsStructCyclicWithPackage(Struct.GetIndex(), PackageIndex))
		throw GenerationRun::Failure(std::format("cycle_mark_failed package_index={} required_index={}", PackageIndex, Struct.GetIndex()));
}

StructInfoHandle::StructInfoHandle(const StructInfo& InInfo)
	: Info(&InInfo)
{
}

int32 StructInfoHandle::GetLastMemberEnd() const
{
	return Info->LastMemberEnd;
}

int32 StructInfoHandle::GetSize() const
{
	const int32 Size = GetUnalignedSize();
	return CheckedSize(Size, Info->Alignment);
}

int32 StructInfoHandle::GetUnalignedSize() const
{
	if (!Info || !Info->bLayoutReady || Info->Size < 0 || Info->Size == INT_MAX)
		throw GenerationRun::Failure("Structure size requested before layout completion");
	return Info->Size;
}

int32 StructInfoHandle::GetAlignment() const
{
	return Info->Alignment;
}

bool StructInfoHandle::ShouldUseExplicitAlignment() const
{
	return Info->bUseExplicitAlignment;
}

const StringEntry& StructInfoHandle::GetName() const
{
	return StructManager::GetName(*Info);
}

bool StructInfoHandle::IsFinal() const
{
	return Info->bIsFinal;
}

bool StructInfoHandle::HasReusedTrailingPadding() const
{
	return Info->bHasReusedTrailingPadding;
}

bool StructInfoHandle::IsPartOfCyclicPackage() const
{
	return Info->bIsPartOfCyclicPackage;
}

void StructManager::InitAlignmentsAndNames()
{
	const UEClass InterfaceClass = ObjectArray::FindClassFast("Interface");

	/*
	 *  Cache all struct objects to avoid multiple full ObjectArray iterations
	 */
	std::vector<UEStruct> AllStructs;
	AllStructs.reserve(10000);
	
	for (auto Obj : ObjectArray())
	{
		if (Obj && Obj.GetClass() && Obj.IsA(EClassCastFlags::Struct))
			AllStructs.push_back(Obj.Cast<UEStruct>());
	}

	for (UEStruct ObjAsStruct : AllStructs)
		{
		auto [It, Added] = StructInfoOverrides.try_emplace(ObjAsStruct.GetIndex());
		if (!Added) throw GenerationRun::Failure("duplicate_structure_index");
		InitStructNameAndAlignment(ObjAsStruct, It->second);
	}

	// Second pass: Fix alignments based on super classes (reuse cached list)
	for (auto ObjAsStruct : AllStructs)
	{
		if (ObjAsStruct.IsA(EClassCastFlags::Function) || ObjAsStruct.HasType(InterfaceClass))
			continue;

		constexpr int MaxNumSuperClasses = 0x30;

		std::array<UEStruct, MaxNumSuperClasses> StructStack;
		int32 NumElementsInStructStack = 0x0;

		// Get a top to bottom list of a struct and all of its supers
		for (UEStruct S = ObjAsStruct; S; S = S.GetSuper())
		{
			if (NumElementsInStructStack >= MaxNumSuperClasses)
				throw GenerationRun::Failure("Structure hierarchy exceeds the supported depth");
			StructStack[NumElementsInStructStack] = S;
			NumElementsInStructStack++;
		}

		int32 CurrentHighestAlignment = 0x0;

		for (int i = NumElementsInStructStack - 1; i >= 0; i--)
		{
			StructInfo& Info = RequireRegistered(StructStack[i]);

			if (CurrentHighestAlignment < Info.Alignment)
			{
				CurrentHighestAlignment = Info.Alignment;
			}
			else
			{
				// We use the super classes' alignment, no need to explicitely set it
				Info.bUseExplicitAlignment = false; 
				Info.Alignment = CurrentHighestAlignment;
			}
		}
	}
}

void StructManager::InitSizesAndIsFinal()
{
	const UEClass InterfaceClass = ObjectArray::FindClassFast("Interface");

	for (auto& [Index, Info] : StructInfoOverrides)
	{
		const UEStruct ObjAsStruct = ObjectArray::GetByIndex<UEStruct>(Index);
		Info.bLayoutReady = false;
		CheckIdentity(Info, ObjAsStruct, Index);
		if (ObjAsStruct.HasType(InterfaceClass))
			continue;

		// Initialize struct-size if it wasn't set already
		const int32 ReflectedSize = ObjAsStruct.GetStructSize();
		CheckedSize(ReflectedSize, Info.Alignment);
		if (Info.Size > ReflectedSize)
			Info.Size = ReflectedSize;

		UEStruct Super = ObjAsStruct.GetSuper();

		if (Super) RequireRegistered(Super);
		if (Info.Size == 0x0 && Super != nullptr)
			Info.Size = Super.GetStructSize();

		int32 LastMemberEnd = 0x0;
		int32 LowestOffset = INT_MAX;

		// Find member with the lowest offset
		for (UEProperty Property : ObjAsStruct.GetProperties())
		{
			if (!Property)
				throw GenerationRun::Failure("Missing property during structure sizing");
			const int32 PropertyOffset = Property.GetOffset();
			const int32 PropertySize = Property.GetSize();

			if (PropertyOffset < LowestOffset)
				LowestOffset = PropertyOffset;

			const int32 End = CheckedMemberEnd(PropertyOffset, PropertySize);
			LastMemberEnd = max(LastMemberEnd, End);
		}

		if (ObjAsStruct.IsA(EClassCastFlags::Class))
		{
			for (const FImplementedInterface& Iface : ObjAsStruct.Cast<UEClass>().GetImplementedInterfaces())
			{
				if (Iface.bImplementedByK2 || !Iface.InterfaceClass)
					continue;

				if (Iface.PointerOffset > 0 && Iface.PointerOffset < LowestOffset)
					LowestOffset = Iface.PointerOffset;
			}
		}

		/* No need to check any other structs, as finding the LastMemberEnd only involves this struct */
		Info.LastMemberEnd = LastMemberEnd;
		CheckedSize(Info.Size, Info.Alignment);

		if (!Super || ObjAsStruct.IsA(EClassCastFlags::Function))
			continue;

		/*
		* Loop all super-structs and set their struct-size to the lowest offset we found. Sets this size on the direct Super and all higher *empty* supers
		* 
		* breaks out of the loop after encountering a super-struct which is not empty (aka. has member-variables)
		*/
		for (UEStruct S = Super; S; S = S.GetSuper())
		{
			auto It = StructInfoOverrides.find(S.GetIndex());

			if (It == StructInfoOverrides.end())
				throw GenerationRun::Failure(std::format("Missing parent #{} of structure #{}", S.GetIndex(), Index));

			StructInfo& Info = It->second;
			CheckIdentity(Info, S, S.GetIndex());

			// Struct is not final, as it is another structs' super
			Info.bIsFinal = false;

			const int32 SizeToCheck = Info.Size == INT_MAX ? S.GetStructSize() : Info.Size;

			const bool bHasMembers = S.HasMembers();

			// Only change lowest offset if it's lower than the already found lowest offset (by default: struct-size)
			if (CheckedSize(SizeToCheck, Info.Alignment) > LowestOffset)
			{
				if (Info.Size > LowestOffset)
					Info.Size = LowestOffset;

				Info.bHasReusedTrailingPadding = true;
			}

			if (bHasMembers)
				break;
		}
	}
}

void StructManager::Init()
{
	if (bIsInitialized)
		return;

	StructInfoOverrides.reserve(0x4000);

	InitAlignmentsAndNames();
	InitSizesAndIsFinal();

	/* 
	* The default class-alignment of 0x8 is only set for classes with a valid Super-class, because they inherit from UObject. 
	* UObject however doesn't have a super, so this needs to be set manually.
	*/
	const UEClass UObjectClass = ObjectArray::FindClassFast("Object");
	if (!UObjectClass)
		throw GenerationRun::Failure("Missing root object class");
	RequireRegistered(UObjectClass).Alignment = sizeof(void*);

	if (const UEClass UStructClass = ObjectArray::FindClassFast("struct"))
		RequireRegistered(UStructClass).Name = UniqueNameTable.FindOrAdd(std::string("UStruct"), false).first;

	// Publish only after the entire pass (including inherited padding) has succeeded.
	for (auto& [Index, Info] : StructInfoOverrides)
	{
		CheckedSize(Info.Size, Info.Alignment);
		CheckIdentity(Info, ObjectArray::GetByIndex<UEStruct>(Index), Index);
	}
	for (auto& [Index, Info] : StructInfoOverrides)
	{
		Info.bLayoutReady = true;
	}
	bIsInitialized = true;
}
