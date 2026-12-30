#include "GenerationRun.h"
#include "Utf8Ini.h"
#include "Settings.h"

#include <Windows.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "Unreal/UnrealObjects.h"
#include "Unreal/ObjectArray.h"

namespace fs = std::filesystem;

void Settings::InitWeakObjectPtrSettings()
{
	const UEStruct LoadAsset = ObjectArray::FindObjectFast<UEFunction>("LoadAsset", EClassCastFlags::Function);

	if (!LoadAsset)
	{
		std::cerr << "\nDumper-7: 'LoadAsset' wasn't found, could not determine value for 'bIsWeakObjectPtrWithoutTag'!\n" << std::endl;
		return;
	}

	const UEProperty Asset = LoadAsset.FindMember("Asset", EClassCastFlags::SoftObjectProperty);
	if (!Asset)
	{
		std::cerr << "\nDumper-7: 'Asset' wasn't found, could not determine value for 'bIsWeakObjectPtrWithoutTag'!\n" << std::endl;
		return;
	}

	const UEStruct SoftObjectPath = ObjectArray::FindStructFast("SoftObjectPath");

	constexpr int32 SizeOfFFWeakObjectPtr = 0x08;
	constexpr int32 OldUnrealAssetPtrSize = 0x10;
	const int32 SizeOfSoftObjectPath = SoftObjectPath ? SoftObjectPath.GetStructSize() : OldUnrealAssetPtrSize;

	Settings::Internal::bIsWeakObjectPtrWithoutTag = Asset.GetSize() <= (SizeOfSoftObjectPath + SizeOfFFWeakObjectPtr);

	//std::cerr << std::format("\nDumper-7: bIsWeakObjectPtrWithoutTag = {}\n", Settings::Internal::bIsWeakObjectPtrWithoutTag) << std::endl;
}

void Settings::InitLargeWorldCoordinateSettings()
{
	const UEStruct FVectorStruct = ObjectArray::FindStructFast("Vector");

	if (!FVectorStruct) [[unlikely]]
	{
		std::cerr << "\nSomething went horribly wrong, FVector wasn't even found!\n\n" << std::endl;
		return;
	}

	const UEProperty XProperty = FVectorStruct.FindMember("X");

	if (!XProperty) [[unlikely]]
	{
		std::cerr << "\nSomething went horribly wrong, FVector::X wasn't even found!\n\n" << std::endl;
		return;
	}

		/* Check the underlaying type of FVector::X. If it's double we're on UE5.0, or higher, and using large world coordinates. */
	Settings::Internal::bUseLargeWorldCoordinates = XProperty.IsA(EClassCastFlags::DoubleProperty);

	//std::cerr << std::format("\nDumper-7: bUseLargeWorldCoordinates = {}\n", Settings::Internal::bUseLargeWorldCoordinates) << std::endl;
}

void Settings::InitObjectPtrPropertySettings()
{
	const UEClass ObjectPtrPropertyClass = ObjectArray::FindClassFast("ObjectPtrProperty");

	if (!ObjectPtrPropertyClass)
	{
		// The class doesn't exist, this so FieldPathProperty couldn't have been replaced with ObjectPtrProperty
		std::cerr << std::format("\nDumper-7: bIsObjPtrInsteadOfFieldPathProperty = {}\n", Settings::Internal::bIsObjPtrInsteadOfFieldPathProperty) << std::endl;
		Settings::Internal::bIsObjPtrInsteadOfFieldPathProperty = false;
		return;
	}

	Settings::Internal::bIsObjPtrInsteadOfFieldPathProperty = ObjectPtrPropertyClass.GetDefaultObject().IsA(EClassCastFlags::FieldPathProperty);

	std::cerr << std::format("\nDumper-7: bIsObjPtrInsteadOfFieldPathProperty = {}\n", Settings::Internal::bIsObjPtrInsteadOfFieldPathProperty) << std::endl;
}

void Settings::InitArrayDimSizeSettings()
{
	/*
	 * UEProperty::GetArrayDim() is already fully functional at this point.
	 *
	 * This setting is just there to stop it from returning (int32)0xFFFFFF01 when it should be just (uint8)0x01.
	*/
	for (const UEObject Obj : ObjectArray())
	{
		if (!Obj.IsA(EClassCastFlags::Struct))
			continue;

		const UEStruct AsStruct = Obj.Cast<UEStruct>();

		for (const UEProperty Property : AsStruct.GetProperties())
		{
			// This number should just be 0x1 to indicate it's a single element, but the upper bytes aren't cleared to zero
			if (Property.GetArrayDim() >= 0x000F0001)
			{
				Settings::Internal::bUseUint8ArrayDim = true;
				std::cerr << std::format("\nDumper-7: bUseUint8ArrayDim = {}\n", Settings::Internal::bUseUint8ArrayDim) << std::endl;
				return;
			}
		}
	}

	Settings::Internal::bUseUint8ArrayDim = false;
	std::cerr << std::format("\nDumper-7: bUseUint8ArrayDim = {}\n", Settings::Internal::bUseUint8ArrayDim) << std::endl;
}

namespace
{
	std::wstring TrimWide(std::wstring_view Value)
	{
		const auto First = Value.find_first_not_of(L" \t\r\n\"");
		if (First == std::wstring_view::npos)
			return {};
		const auto Last = Value.find_last_not_of(L" \t\r\n\"");
		return std::wstring(Value.substr(First, Last - First + 1));
	}

	std::string TrimUtf8(std::string_view Value)
	{
		if (Value.starts_with("\xef\xbb\xbf"))
			Value.remove_prefix(3);
		const auto First = Value.find_first_not_of(" \t\r\n");
		if (First == std::string_view::npos)
			return {};
		const auto Last = Value.find_last_not_of(" \t\r\n");
		return std::string(Value.substr(First, Last - First + 1));
	}

	std::wstring NormalizeExeName(std::wstring_view Raw)
	{
		std::wstring Name = TrimWide(Raw);
		if (Name.empty())
			return {};
		const auto Slash = Name.find_last_of(L"\\/");
		if (Slash != std::wstring::npos)
			Name = Name.substr(Slash + 1);
		if (Name.size() < 4 || _wcsicmp(Name.c_str() + Name.size() - 4, L".exe") != 0)
			Name += L".exe";
		return Name;
	}

	bool PathsEqualInsensitive(const fs::path& Left, const fs::path& Right)
	{
		if (Left.empty() || Right.empty())
			return false;
		const std::wstring LeftNorm = Left.lexically_normal().native();
		const std::wstring RightNorm = Right.lexically_normal().native();
		return _wcsicmp(LeftNorm.c_str(), RightNorm.c_str()) == 0;
	}

	fs::path GetModulePathWide(HMODULE Module)
	{
		std::wstring Buffer(32768, L'\0');
		const DWORD Length = GetModuleFileNameW(Module, Buffer.data(), static_cast<DWORD>(Buffer.size()));
		if (Length == 0 || Length >= Buffer.size())
			return {};
		Buffer.resize(Length);
		return fs::path(Buffer);
	}

	bool ReadUtf8TextFile(const fs::path& Path, std::string& Out)
	{
		std::ifstream In(Path, std::ios::binary);
		if (!In)
			return false;
		constexpr size_t Limit = 16384;
		std::string Bytes(Limit + 1, '\0');
		In.read(Bytes.data(), Bytes.size());
		if (In.bad() || !In.eof() || In.gcount() > static_cast<std::streamsize>(Limit))
			return false;
		Bytes.resize(static_cast<size_t>(In.gcount()));
		Out = TrimUtf8(Bytes);
		return !Out.empty();
	}

	void AddUniqueDir(std::vector<fs::path>& Dirs, const fs::path& Candidate)
	{
		if (Candidate.empty())
			return;
		std::error_code Ec;
		if (!fs::is_directory(Candidate, Ec))
			return;
		const fs::path Norm = Candidate.lexically_normal();
		for (const auto& Existing : Dirs)
		{
			if (PathsEqualInsensitive(Existing, Norm))
				return;
		}
		Dirs.push_back(Norm);
	}

	fs::path ResolveConfigPathFromContext(const fs::path& DllDir, const fs::path& HostExePath,
		const fs::path& WorkingDir, DWORD Pid, const fs::path& GlobalConfig, std::vector<std::string>& EarlyWarnings)
	{
		std::error_code Ec;

		// 1) PID-bound profile written by Dumper7Launcher before LoadLibraryW.
		if (!DllDir.empty() && Pid != 0)
		{
			const fs::path ActivePointer = DllDir / ".active" / (std::to_string(Pid) + ".path");
			if (fs::is_regular_file(ActivePointer, Ec))
			{
				std::string TargetUtf8;
				if (ReadUtf8TextFile(ActivePointer, TargetUtf8))
				{
					const fs::path TargetPath = Utf8Ini::ToPath(TargetUtf8);
					if (fs::is_regular_file(TargetPath, Ec))
						return TargetPath;
				}
				EarlyWarnings.push_back("reason=active_profile_missing");
			}
		}

		// 2) Auto-match Profiles/*.ini by [Launcher] GameExe, then unique TargetProcess.
		std::vector<fs::path> ProfileDirs;
		if (!DllDir.empty())
		{
			fs::path Cur = DllDir;
			for (int Depth = 0; Depth <= 4 && !Cur.empty(); ++Depth)
			{
				AddUniqueDir(ProfileDirs, Cur / "Profiles");
				const fs::path Parent = Cur.parent_path();
				if (Parent == Cur)
					break;
				Cur = Parent;
			}
		}
		if (GlobalConfig.has_parent_path())
			AddUniqueDir(ProfileDirs, GlobalConfig.parent_path() / "Profiles");

		const std::wstring HostExeName = NormalizeExeName(HostExePath.filename().native());
		std::vector<fs::path> ExactMatches;
		std::vector<fs::path> NameMatches;
		std::vector<fs::path> SeenProfiles;

		for (const auto& Dir : ProfileDirs)
		{
			std::vector<fs::path> Entries;
			for (const auto& Entry : fs::directory_iterator(Dir, Ec))
			{
				if (Ec)
					break;
				if (!Entry.is_regular_file(Ec))
					continue;
				const std::wstring Ext = Entry.path().extension().native();
				if (_wcsicmp(Ext.c_str(), L".ini") != 0)
					continue;
				Entries.push_back(Entry.path().lexically_normal());
			}
			std::sort(Entries.begin(), Entries.end());

			for (const auto& ProfilePath : Entries)
			{
				bool bAlreadySeen = false;
				for (const auto& Seen : SeenProfiles)
				{
					if (PathsEqualInsensitive(Seen, ProfilePath))
					{
						bAlreadySeen = true;
						break;
					}
				}
				if (bAlreadySeen)
					continue;
				SeenProfiles.push_back(ProfilePath);

				Utf8Ini ProfileIni;
				if (!ProfileIni.Load(ProfilePath))
				{
					EarlyWarnings.push_back("reason=invalid_profile file=" + GenerationRun::Field(ProfilePath));
					continue;
				}

				if (const std::string* GameExe = ProfileIni.Find("Launcher", "GameExe"); GameExe && !GameExe->empty())
				{
					const fs::path ExpectedExe = Utf8Ini::ToPath(*GameExe);
					if (PathsEqualInsensitive(ExpectedExe, HostExePath))
						ExactMatches.push_back(ProfilePath);
				}

				if (!HostExeName.empty())
				{
					if (const std::string* TargetProc = ProfileIni.Find("Launcher", "TargetProcess"); TargetProc && !TargetProc->empty())
					{
						const std::wstring ExpectedName = NormalizeExeName(Utf8Ini::ToPath(*TargetProc).native());
						if (!ExpectedName.empty() && _wcsicmp(ExpectedName.c_str(), HostExeName.c_str()) == 0)
							NameMatches.push_back(ProfilePath);
					}
				}
			}
		}

		if (ExactMatches.size() == 1)
			return ExactMatches[0];
		if (ExactMatches.size() > 1)
			EarlyWarnings.push_back("reason=ambiguous_profile_exe");
		else if (NameMatches.size() == 1)
			return NameMatches[0];
		else if (NameMatches.size() > 1)
			EarlyWarnings.push_back("reason=ambiguous_profile_process");

		// 3) Upstream fallback order: working dir -> DLL dir -> global config.
		if (!WorkingDir.empty())
		{
			const fs::path LocalPath = WorkingDir / "Dumper-7.ini";
			if (fs::is_regular_file(LocalPath, Ec))
				return LocalPath;
		}

		if (!DllDir.empty())
		{
			const fs::path DllDirPath = DllDir / "Dumper-7.ini";
			if (fs::is_regular_file(DllDirPath, Ec))
				return DllDirPath;
		}

		if (!GlobalConfig.empty() && fs::is_regular_file(GlobalConfig, Ec))
			return GlobalConfig;

		return {};
	}

	int32 ReadIniInt(const Utf8Ini& Ini, const char* const Section, const char* const Key, const int32 Default)
	{
		const std::string* Raw = Ini.Find(Section, Key);
		if (!Raw || Raw->empty())
			return Default;

		if (Raw->size() >= 64)
		{
			GenerationRun::Warned = true;
			GenerationRun::Event(std::format("reason=invalid_integer section={} key={}", Section, Key));
			return Default;
		}

		const auto Parsed = Utf8Ini::Integer(*Raw);
		if (!Parsed)
		{
			GenerationRun::Warned = true;
			GenerationRun::Event(std::format("reason=invalid_integer section={} key={}", Section, Key));
			return Default;
		}

		return *Parsed;
	}

	bool ReadIniOptIn(const Utf8Ini& Ini, const char* const Key)
	{
		const std::string* Raw = Ini.Find("AesKeys", Key);
		if (!Raw || Raw->empty())
			return false;

		if (Raw->size() < 64 && (*Raw == "0" || *Raw == "1"))
			return *Raw == "1";

		GenerationRun::Warned = true;
		GenerationRun::Event("module=optional reason=invalid_config");
		return false;
	}

	void ApplyEngineCoreOverrides(const Utf8Ini& Ini)
	{
		if (const std::string* ModuleName = Ini.Find("Offsets", "ModuleName"); ModuleName && ModuleName->size() < 256)
			Settings::Config::TargetModuleName = *ModuleName;

		Settings::Config::GObjectsOffset          = ReadIniInt(Ini, "Offsets", "GObjectsOffset", -1);
		Settings::Config::GObjectsChunkSize       = ReadIniInt(Ini, "Offsets", "GObjectsChunkSize", -1);
		Settings::Config::GObjectsChunkedOverride = ReadIniInt(Ini, "Offsets", "GObjectsChunked", -1);

		Settings::Config::LayoutObjects     = ReadIniInt(Ini, "ObjArrayLayout", "Objects", -1);
		Settings::Config::LayoutMaxElements = ReadIniInt(Ini, "ObjArrayLayout", "MaxElements", -1);
		Settings::Config::LayoutNumElements = ReadIniInt(Ini, "ObjArrayLayout", "NumElements", -1);
		Settings::Config::LayoutMaxChunks   = ReadIniInt(Ini, "ObjArrayLayout", "MaxChunks", -1);
		Settings::Config::LayoutNumChunks   = ReadIniInt(Ini, "ObjArrayLayout", "NumChunks", -1);
		Settings::Config::LayoutMaxObjects  = ReadIniInt(Ini, "ObjArrayLayout", "MaxObjects", -1);
		Settings::Config::LayoutNumObjects  = ReadIniInt(Ini, "ObjArrayLayout", "NumObjects", -1);

		Settings::Config::bDumpGObjectsCandidates = ReadIniInt(Ini, "Diagnostics", "DumpGObjectsCandidates", 0) != 0;

		Settings::Config::bAesKeysEnabled            = ReadIniOptIn(Ini, "Enabled");
		Settings::Config::bAesKeysExportListing      = ReadIniOptIn(Ini, "ExportListing");
		Settings::Config::bAesKeysIncludeUnencrypted = ReadIniOptIn(Ini, "IncludeUnencrypted");

		if (!Settings::Config::bAesKeysEnabled)
			GenerationRun::Event("module=optional state=disabled");

		if (const std::string* AesRoot = Ini.Find("AesKeys", "Root"); AesRoot && AesRoot->size() < 512)
			Settings::Config::AesKeysRoot = *AesRoot;

		if (const std::string* AesOutput = Ini.Find("AesKeys", "OutputPath"); AesOutput && AesOutput->size() < 512)
			Settings::Config::AesKeysOutputPath = *AesOutput;

		if (!Settings::Config::TargetModuleName.empty())
		{
			std::cerr << "Target module override: " << Settings::Config::TargetModuleName << "\n";
		}

		if (Settings::Config::GObjectsOffset >= 0)
		{
			std::cerr << "GObjects offset override: 0x" << std::hex << Settings::Config::GObjectsOffset << std::dec << "\n";
		}
	}
}

void Settings::Config::Load(void* Module)
{
	// A reload without a configuration must not inherit a previous opt-in or override.
	SleepTimeout = 0;
	DumpKey = 0;
	SDKNamespaceName = "SDK";
	bShouldAutoUnload = false;
	TargetModuleName.clear();
	GObjectsOffset = -1;
	GObjectsChunkSize = -1;
	GObjectsChunkedOverride = -1;
	LayoutObjects = -1;
	LayoutMaxElements = -1;
	LayoutNumElements = -1;
	LayoutMaxChunks = -1;
	LayoutNumChunks = -1;
	LayoutMaxObjects = -1;
	LayoutNumObjects = -1;
	bDumpGObjectsCandidates = false;
	AesKeysRoot.clear();
	AesKeysOutputPath.clear();
	bAesKeysEnabled = false;
	bAesKeysExportListing = false;
	bAesKeysIncludeUnencrypted = false;
	ActiveConfigPath.clear();

	std::vector<std::string> EarlyWarnings;
	const fs::path DllPath = Module ? GetModulePathWide(static_cast<HMODULE>(Module)) : fs::path{};
	const fs::path DllDir = DllPath.empty() ? fs::path{} : DllPath.parent_path();
	const fs::path HostExePath = GetModulePathWide(nullptr);
	std::error_code Ec;
	const fs::path WorkingDir = fs::current_path(Ec);
	const fs::path ConfigPath = ResolveConfigPathFromContext(
		DllDir, HostExePath, WorkingDir, GetCurrentProcessId(), Utf8Ini::ToPath(Settings::GlobalConfigPath), EarlyWarnings);

	Utf8Ini Ini;
	bool bLoaded = false;
	bool InvalidPath = false;
	std::string SDKPath;
	std::string LogPath;

	if (!ConfigPath.empty())
	{
		ActiveConfigPath = Utf8Ini::FromPath(ConfigPath);
		bLoaded = Ini.Load(ConfigPath);
		if (bLoaded)
		{
			if (const std::string* Val = Ini.Find("Settings", "SDKGenerationPath"))
			{
				if (Val->size() >= 1024)
					InvalidPath = true;
				else
					SDKPath = *Val;
			}
			if (const std::string* Val = Ini.Find("Settings", "LogFilePath"))
			{
				if (Val->size() >= 1024)
					InvalidPath = true;
				else
					LogPath = *Val;
			}
		}
	}

	Settings::Generator::SDKGenerationPath = (!InvalidPath && !SDKPath.empty()) ? SDKPath : "C:/Dumper-7";
	GenerationRun::Start(Utf8Ini::ToPath(Settings::Generator::SDKGenerationPath), InvalidPath ? fs::path{} : Utf8Ini::ToPath(LogPath));
	GenerationRun::Enter("config");

	for (const std::string& Warning : EarlyWarnings)
	{
		GenerationRun::Warned = true;
		GenerationRun::Event(Warning);
	}

	if (ConfigPath.empty())
	{
		GenerationRun::Event("module=optional state=disabled");
		GenerationRun::Check();
		return;
	}

	std::cerr << "Config: " << ActiveConfigPath << "\n";

	if (!bLoaded)
		throw GenerationRun::Failure("invalid_config_file");
	if (InvalidPath)
		throw GenerationRun::Failure("truncated_path");

	if (const std::string* Namespace = Ini.Find("Settings", "SDKNamespaceName"); Namespace && !Namespace->empty() && Namespace->size() < 256)
		SDKNamespaceName = *Namespace;

	if (SDKNamespaceName != "SDK")
	{
		std::cerr << "Using custom namespace: " << SDKNamespaceName << "\n";
	}

	SleepTimeout = max(ReadIniInt(Ini, "Settings", "SleepTimeout", 0), 0);

	if (SleepTimeout > 0)
	{
		// Convert seconds to ms automatically if a value under 1 second is set
		if (SleepTimeout < 1000)
		{
			SleepTimeout *= 1000;
		}

		std::cerr << "Sleep Timeout: " << std::dec << SleepTimeout << "ms" << "\n";
	}

	// DumpKey takes VK Scancodes as integers
	DumpKey = ReadIniInt(Ini, "Settings", "DumpKey", 0);

	if (DumpKey != 0)
	{
		// Map the virtual key and print the actual name
		char KeyName[256] = {};
		LONG lParamValue = MapVirtualKeyA(DumpKey, MAPVK_VK_TO_VSC) << 16;
		if (GetKeyNameTextA(lParamValue, KeyName, sizeof(KeyName)) != 0)
		{
			std::cerr << "Press " << KeyName << " to begin dump." << "\n";
		}
	}

	bShouldAutoUnload = ReadIniInt(Ini, "Settings", "ShouldAutoUnload", 0) != 0;
	Settings::Debug::bExecuteSDKTestScript = ReadIniInt(Ini, "Settings", "ExecuteSDKTestScript", Settings::Debug::bExecuteSDKTestScript ? 1 : 0) != 0;

	ApplyEngineCoreOverrides(Ini);
	GenerationRun::Check();
}

void Settings::Config::LoadEngineCoreOverrides(const char* const ConfigPath)
{
	if (!ConfigPath || !*ConfigPath)
		return;

	Utf8Ini Ini;
	if (!Ini.Load(Utf8Ini::ToPath(ConfigPath)))
		throw GenerationRun::Failure("invalid_config_file");

	ApplyEngineCoreOverrides(Ini);
}

void Settings::Config::DelayDumperStart()
{	
	if (DumpKey == 0)
	{
		// Sleeping for the default of 0 ms has no effect here 
		Sleep(SleepTimeout);
		return;
	}

	const auto DelayStartTime = std::chrono::high_resolution_clock::now();

	while (true)
	{
		if (GetAsyncKeyState(DumpKey) & 0x8000)
		{
			return;
		}

		if (SleepTimeout > 0) 
		{
			const auto Now = std::chrono::high_resolution_clock::now(); 
			const auto ElapsedTime = std::chrono::duration<double, std::milli>(Now - DelayStartTime); 
			if (ElapsedTime.count() > SleepTimeout) 
			{
				std::cerr << "Sleep Timeout exceeded, proceeding with dump...\n"; 
				return;
			}
		}
			
		Sleep(50);
	}
}


