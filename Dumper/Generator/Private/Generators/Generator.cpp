#include "GenerationRun.h"
#include "Utf8Ini.h"

#include "Generators/Generator.h"
#include "Managers/StructManager.h"
#include "Managers/EnumManager.h"
#include "Managers/MemberManager.h"
#include "Managers/PackageManager.h"

#include "HashStringTable.h"
#include "Utils.h"

#include "Platform.h"
#include "Json/json.hpp"
#include "Encoding/UtfN.hpp"

#include <ctime>
#include <fstream>

inline void InitSettings()
{
	Settings::InitWeakObjectPtrSettings();
	Settings::InitLargeWorldCoordinateSettings();

	Settings::InitObjectPtrPropertySettings();
	Settings::InitArrayDimSizeSettings();
}


void Generator::InitEngineCore()
{
	/* manual override */
	//ObjectArray::Init(/*GObjects*/, /*Layout = Default*/); // FFixedUObjectArray (UEVersion < UE4.21)
	//ObjectArray::Init(/*GObjects*/, /*ChunkSize*/, /*Layout = Default*/); // FChunkedFixedUObjectArray (UEVersion >= UE4.21)

	//FName::Init(/*bForceGNames = false*/);
	//FName::Init(/*AppendString, FName::EOffsetOverrideType::AppendString*/);
	//FName::Init(/*ToString, FName::EOffsetOverrideType::ToString*/);
	//FName::Init(/*GNames, FName::EOffsetOverrideType::GNames, true/false*/);
 
	//Off::InSDK::ProcessEvent::InitPE(/*PEIndex*/);

	/* Back4Blood (requires manual GNames override) */
	//InitObjectArrayDecryption([](void* ObjPtr) -> uint8* { return reinterpret_cast<uint8*>(uint64(ObjPtr) ^ 0x8375); });

	/* Multiversus [Unsupported, weird GObjects-struct] */
	//InitObjectArrayDecryption([](void* ObjPtr) -> uint8* { return reinterpret_cast<uint8*>(uint64(ObjPtr) ^ 0x1B5DEAFD6B4068C); });

	/*
	* The module that owns the engine can be overridden through Dumper-7.ini ([Offsets] ModuleName=...).
	* Several titles keep the engine in a companion DLL while the executable only acts as a loader, and the
	* GObjects scan is bound to one module.
	*/
	const char* const TargetModuleName = Settings::Config::TargetModuleName.empty()
		? Settings::General::DefaultModuleName
		: Settings::Config::TargetModuleName.c_str();

	if (Settings::Config::GObjectsOffset >= 0)
	{
		/* Offsets and the layout can be supplied by the ini, so an unknown array can be fixed without a rebuild. */
		FFixedUObjectArrayLayout FixedLayout;
		FChunkedFixedUObjectArrayLayout ChunkedLayout;

		if (Settings::Config::LayoutObjects != -1)     ChunkedLayout.ObjectsOffset     = Settings::Config::LayoutObjects;
		if (Settings::Config::LayoutMaxElements != -1) ChunkedLayout.MaxElementsOffset = Settings::Config::LayoutMaxElements;
		if (Settings::Config::LayoutNumElements != -1) ChunkedLayout.NumElementsOffset = Settings::Config::LayoutNumElements;
		if (Settings::Config::LayoutMaxChunks != -1)   ChunkedLayout.MaxChunksOffset   = Settings::Config::LayoutMaxChunks;
		if (Settings::Config::LayoutNumChunks != -1)   ChunkedLayout.NumChunksOffset   = Settings::Config::LayoutNumChunks;

		if (Settings::Config::LayoutObjects != -1)     FixedLayout.ObjectsOffset     = Settings::Config::LayoutObjects;
		if (Settings::Config::LayoutMaxObjects != -1)  FixedLayout.MaxObjectsOffset  = Settings::Config::LayoutMaxObjects;
		if (Settings::Config::LayoutNumObjects != -1)  FixedLayout.NumObjectsOffset  = Settings::Config::LayoutNumObjects;

		if (Settings::Config::GObjectsChunkedOverride == 0)
		{
			ObjectArray::Init(Settings::Config::GObjectsOffset, FixedLayout, TargetModuleName);
		}
		else
		{
			const int32 ElementsPerChunk = Settings::Config::GObjectsChunkSize > 0 ? Settings::Config::GObjectsChunkSize : 0x10000;

			ObjectArray::Init(Settings::Config::GObjectsOffset, ElementsPerChunk, ChunkedLayout, TargetModuleName);
		}
	}
	else
	{
		ObjectArray::Init(false, TargetModuleName);
	}

	if (Settings::Config::bDumpGObjectsCandidates)
	{
		ObjectArray::ReportGObjectsDiagnostics(TargetModuleName);
	}

	CALL_PLATFORM_SPECIFIC_FUNCTION(FName::Init);

	Off::Init();
	PropertySizes::Init();

	CALL_PLATFORM_SPECIFIC_FUNCTION(Off::InSDK::ProcessEvent::InitPE); // Must be at this position, relies on offsets initialized in Off::Init()

	Off::InSDK::Find::InitFindFunctionChecked();

	Off::InSDK::World::InitGWorld(); // Must be at this position, relies on offsets initialized in Off::Init()

	Off::InSDK::Text::InitTextOffsets(); // Must be at this position, relies on offsets initialized in Off::InitPE()

	InitSettings();
}

void Generator::InitInternal()
{
	// Initialize PackageManager with all packages, their names, structs, classes enums, functions and dependencies
	GenerationRun::Enter("collection");
	PackageManager::Init();

	// Initialize StructManager with all structs and their names
	GenerationRun::Enter("layout");
	StructManager::Init();
	
	// Initialize EnumManager with all enums and their names
	EnumManager::Init();
	
	// Initialized all Member-Name collisions
	MemberManager::Init();

	// Post-Initialize PackageManager after StructManager has been initialized. 'PostInit()' handles Cyclic-Dependencies detection
	GenerationRun::Enter("cycles");
	PackageManager::PostInit();
}

void FetchGameNameAndVersion()
{
	/* Kismet only; a one-sided Settings.h override no longer blocks the other field. */
	if (!Settings::Generator::GameName.empty() && !Settings::Generator::GameVersion.empty())
		return;

	UEClass Kismet = ObjectArray::FindClassFast("KismetSystemLibrary");

	if (Settings::Generator::GameVersion.empty() && Kismet)
	{
		if (UEFunction GetEngineVersion = Kismet.GetFunction("KismetSystemLibrary", "GetEngineVersion"))
		{
			FString Version;
			Kismet.ProcessEvent(GetEngineVersion, &Version);
			Settings::Generator::GameVersion = Version.ToString();
		}
	}

	if (Settings::Generator::GameName.empty() && Kismet)
	{
		if (UEFunction GetGameName = Kismet.GetFunction("KismetSystemLibrary", "GetGameName"))
		{
			FString Name;
			Kismet.ProcessEvent(GetGameName, &Name);
			Settings::Generator::GameName = Name.ToString();
		}
	}
}

namespace
{
	fs::path GetTimestampedFolderName()
	{
		wchar_t Path[MAX_PATH] = {};
		const DWORD Length = GetModuleFileNameW(nullptr, Path, MAX_PATH);
		fs::path Name = Length && Length < MAX_PATH ? fs::path(Path).stem() : fs::path(L"UE");

		const std::time_t Now = std::time(nullptr);
		std::tm LocalTime = {};
		localtime_s(&LocalTime, &Now);
		char Timestamp[32] = {};
		std::strftime(Timestamp, sizeof(Timestamp), "_%Y%m%d_%H%M%S", &LocalTime);
		Name += Timestamp;
		return Name;
	}

	fs::path CreateFreshFolder(const fs::path& Base)
	{
		// Claim the directory at creation time, including when two runs start in the same second.
		fs::path Candidate = Base;
		for (unsigned Suffix = 1; !fs::create_directories(Candidate); ++Suffix)
		{
			Candidate = Base;
			Candidate += "_" + std::to_string(Suffix);
		}
		return Candidate;
	}

	fs::path CreateFolderWithBackup(const fs::path& Folder, bool bUniqueBackup)
	{
		if (fs::create_directories(Folder))
			return Folder;

		const std::string TimeSuffix = "_" + std::to_string(std::time(nullptr));
		fs::path Backup = Folder;
		Backup += bUniqueBackup ? TimeSuffix : "_OLD";

		if (!fs::exists(Backup))
		{
			std::error_code Error;
			fs::rename(Folder, Backup, Error);
			if (!Error)
			{
				std::cerr << "Backed up to: " << UtfN::WStringToString(Backup.native()) << "\n";
				return CreateFreshFolder(Folder);
			}
			std::cerr << "Could not back up the previous folder: " << Error.message() << "\n";
		}

		// A locked directory or an existing backup must not cost the previous run its files.
		fs::path Alternate = Folder;
		Alternate += TimeSuffix;
		return CreateFreshFolder(Alternate);
	}
}

bool Generator::SetupDumperFolder()
{
	try
	{
		const fs::path Root = Utf8Ini::ToPath(Settings::Generator::SDKGenerationPath);
		if (Settings::Generator::bUseTimestampedOutputFolders)
		{
			DumperFolder = CreateFreshFolder(Root / GetTimestampedFolderName());
		}
		else
		{
			std::string FolderName = Settings::Generator::GameVersion + '-' + Settings::Generator::GameName;
			FileNameHelper::MakeValidFileName(FolderName);
			DumperFolder = CreateFolderWithBackup(Root / FolderName, Settings::Generator::bCreateUniqueBackups);
		}
		std::cerr << "Output folder: " << UtfN::WStringToString(DumperFolder.native()) << "\n";
	}
	catch (const std::filesystem::filesystem_error& fe)
	{
		std::cerr << "Could not create required folders! Info: \n";
		throw GenerationRun::Failure(std::format("directory_creation file={} code={}", GenerationRun::Field(fe.path1()), fe.code().value()));
	}

	return true;
}

bool Generator::SetupFolders(std::string& FolderName, fs::path& OutFolder)
{
	fs::path Dummy;
	std::string EmptyName = "";
	return SetupFolders(FolderName, OutFolder, EmptyName, Dummy);
}

bool Generator::SetupFolders(std::string& FolderName, fs::path& OutFolder, std::string& SubfolderName, fs::path& OutSubFolder)
{
	FileNameHelper::MakeValidFileName(FolderName);
	FileNameHelper::MakeValidFileName(SubfolderName);

	try
	{
		OutFolder = CreateFolderWithBackup(DumperFolder / FolderName, false);
		OutSubFolder = OutFolder / SubfolderName;

		if (!SubfolderName.empty())
			fs::create_directories(OutSubFolder);
	}
	catch (const std::filesystem::filesystem_error& fe)
	{
		std::cerr << "Could not create required folders! Info: \n";
		throw GenerationRun::Failure(std::format("directory_creation file={} code={}", GenerationRun::Field(fe.path1()), fe.code().value()));
	}

	return true;
}


void DumpEditorOnlyMetadata(const fs::path& DumperFolder)
{
	if (Off::FField::EditorOnlyMetadata == -1)
		return;

	nlohmann::json MetadataJson;
	MetadataJson["GameName"] = Settings::Generator::GameName;
	MetadataJson["GameVersion"] = Settings::Generator::GameVersion;

	for (UEObject Obj : ObjectArray())
	{
		if (!Obj.IsA(EClassCastFlags::Struct))
			continue;

		UEStruct Struct = Obj.Cast<UEStruct>();

		std::vector<UEProperty> ChildProperties = Struct.GetProperties();
		if (ChildProperties.empty()) // Avoids allocating string for GetCppName() and prevents json from auto-creating empty objects for property-less structs
			continue;

		auto& StructMembers = MetadataJson[Struct.GetCppName()];
		for (UEProperty Prop : ChildProperties)
		{
			auto& Entries = StructMembers[Prop.GetValidName()];

			for (const auto& [Key, Value] : Prop.Cast<UEFField>().GetMetaData())
			{
				if (Key.empty() && Value.empty())
					continue;

				Entries[Key] = Value;
			}
		}
	}

	GenerationRun::Output MetadataFile(DumperFolder / "Metadata.json");
	MetadataFile << MetadataJson.dump(4);
}
