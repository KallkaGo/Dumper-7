/*
* Dumper7Launcher - single-entry game profile launcher and injector for Dumper-7.
*
* Replaces per-game .bat files by pairing Profiles/*.ini with an integrated
* process watcher and Unicode DLL injector (LoadLibraryW).
*
* Usage:
*   Dumper7Launcher.exe                                  interactive menu
*   Dumper7Launcher.exe --list                           list discovered profiles
*   Dumper7Launcher.exe --check <id|name>                validate a profile and paths
*   Dumper7Launcher.exe [--now] [--probe] [--timeout N] <id|name>
*   Dumper7Launcher.exe --profiles-dir <dir> ...         override Profiles directory
*
* Exit codes: 0 ok/injected, 1 injection refused/exited, 2 bad config/args, 3 timed out.
*/

#define NOMINMAX
#include <Windows.h>
#include <TlHelp32.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "Utf8Ini.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")

namespace fs = std::filesystem;

namespace
{
	std::string WideToUtf8(std::wstring_view Wide)
	{
		if (Wide.empty())
			return {};
		const int Size = WideCharToMultiByte(CP_UTF8, 0, Wide.data(), static_cast<int>(Wide.size()), nullptr, 0, nullptr, nullptr);
		if (Size <= 0)
			return {};
		std::string Out(static_cast<size_t>(Size), '\0');
		WideCharToMultiByte(CP_UTF8, 0, Wide.data(), static_cast<int>(Wide.size()), Out.data(), Size, nullptr, nullptr);
		return Out;
	}

	std::wstring Utf8ToWide(std::string_view Utf8)
	{
		if (Utf8.empty())
			return {};
		const int Size = MultiByteToWideChar(CP_UTF8, 0, Utf8.data(), static_cast<int>(Utf8.size()), nullptr, 0);
		if (Size <= 0)
			return {};
		std::wstring Out(static_cast<size_t>(Size), L'\0');
		MultiByteToWideChar(CP_UTF8, 0, Utf8.data(), static_cast<int>(Utf8.size()), Out.data(), Size);
		return Out;
	}

	std::string TrimUtf8(std::string_view Value)
	{
		const auto First = Value.find_first_not_of(" \t\r\n");
		if (First == std::string_view::npos)
			return {};
		const auto Last = Value.find_last_not_of(" \t\r\n");
		return std::string(Value.substr(First, Last - First + 1));
	}

	std::string StripQuotes(std::string_view Value)
	{
		std::string Out = TrimUtf8(Value);
		while (Out.size() >= 2 && ((Out.front() == '"' && Out.back() == '"') || (Out.front() == '\'' && Out.back() == '\'')))
		{
			Out = Out.substr(1, Out.size() - 2);
		}
		return TrimUtf8(Out);
	}

	std::string FoldAscii(std::string_view Value)
	{
		std::string Out(Value);
		for (char& C : Out)
		{
			if (C >= 'A' && C <= 'Z')
				C = static_cast<char>(C + ('a' - 'A'));
		}
		return Out;
	}

	std::wstring NormalizeExeNameW(std::wstring_view Raw)
	{
		const auto First = Raw.find_first_not_of(L" \t\r\n\"'");
		if (First == std::wstring_view::npos)
			return {};
		const auto Last = Raw.find_last_not_of(L" \t\r\n\"'");
		std::wstring Name(Raw.substr(First, Last - First + 1));
		const auto Slash = Name.find_last_of(L"\\/");
		if (Slash != std::wstring::npos)
			Name = Name.substr(Slash + 1);
		if (Name.empty())
			return {};
		if (Name.size() < 4 || _wcsicmp(Name.c_str() + Name.size() - 4, L".exe") != 0)
			Name += L".exe";
		return Name;
	}

	std::string NormalizeExeNameUtf8(std::string_view Raw)
	{
		return WideToUtf8(NormalizeExeNameW(Utf8ToWide(Raw)));
	}

	bool PathsEqualInsensitive(const fs::path& Left, const fs::path& Right)
	{
		if (Left.empty() || Right.empty())
			return false;
		const std::wstring LeftNorm = Left.lexically_normal().native();
		const std::wstring RightNorm = Right.lexically_normal().native();
		return _wcsicmp(LeftNorm.c_str(), RightNorm.c_str()) == 0;
	}

	fs::path GetSelfPath()
	{
		std::wstring Buffer(32768, L'\0');
		const DWORD Length = GetModuleFileNameW(nullptr, Buffer.data(), static_cast<DWORD>(Buffer.size()));
		if (Length == 0 || Length >= Buffer.size())
			return {};
		Buffer.resize(Length);
		return fs::path(Buffer);
	}

	bool ReadLineUtf8(std::string& Out)
	{
		Out.clear();
		HANDLE StdIn = GetStdHandle(STD_INPUT_HANDLE);
		DWORD Mode = 0;
		if (StdIn != nullptr && StdIn != INVALID_HANDLE_VALUE && GetConsoleMode(StdIn, &Mode))
		{
			std::wstring Buffer(4096, L'\0');
			DWORD ReadCount = 0;
			if (!ReadConsoleW(StdIn, Buffer.data(), static_cast<DWORD>(Buffer.size() - 1), &ReadCount, nullptr))
				return false;
			Buffer.resize(ReadCount);
			while (!Buffer.empty() && (Buffer.back() == L'\r' || Buffer.back() == L'\n'))
				Buffer.pop_back();
			Out = WideToUtf8(Buffer);
			return true;
		}
		if (!std::getline(std::cin, Out))
			return false;
		if (!Out.empty() && Out.back() == '\r')
			Out.pop_back();
		return true;
	}

	bool IsElevated()
	{
		HANDLE Token = nullptr;
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &Token))
			return false;
		TOKEN_ELEVATION Elevation{};
		DWORD Size = 0;
		const BOOL Ok = GetTokenInformation(Token, TokenElevation, &Elevation, sizeof(Elevation), &Size);
		CloseHandle(Token);
		return Ok && Elevation.TokenIsElevated != 0;
	}

	std::wstring QuoteArg(std::wstring_view Arg)
	{
		if (Arg.empty())
			return L"\"\"";
		if (Arg.find_first_of(L" \t\"") == std::wstring_view::npos)
			return std::wstring(Arg);
		std::wstring Out = L"\"";
		size_t Backslashes = 0;
		for (wchar_t Ch : Arg)
		{
			if (Ch == L'\\')
			{
				++Backslashes;
			}
			else if (Ch == L'"')
			{
				Out.append(Backslashes * 2 + 1, L'\\');
				Out.push_back(L'"');
				Backslashes = 0;
			}
			else
			{
				Out.append(Backslashes, L'\\');
				Out.push_back(Ch);
				Backslashes = 0;
			}
		}
		Out.append(Backslashes * 2, L'\\');
		Out.push_back(L'"');
		return Out;
	}

	int RelaunchElevated(int argc, wchar_t** argv)
	{
		const fs::path Self = GetSelfPath();
		std::wstring Params;
		for (int i = 1; i < argc; ++i)
		{
			if (!Params.empty())
				Params.push_back(L' ');
			Params += QuoteArg(argv[i]);
		}

		std::error_code Ec;
		const fs::path Cwd = fs::current_path(Ec);
		const HINSTANCE Result = ShellExecuteW(
			nullptr, L"runas", Self.c_str(), Params.empty() ? nullptr : Params.c_str(),
			Cwd.empty() ? nullptr : Cwd.c_str(), SW_SHOWNORMAL);

		if (reinterpret_cast<INT_PTR>(Result) <= 32)
		{
			std::printf("[失败] 需要管理员权限才能向游戏进程注入 DLL，提权被取消或失败。\n");
			return 1;
		}
		return 0;
	}

	struct GameProfile
	{
		fs::path FilePath;
		std::string Id;
		std::string DisplayName;
		std::string TargetProcess;
		std::wstring TargetProcessW;
		fs::path GameExe;
		std::string Mode = "wait_new";
		int TimeoutSeconds = 300;
		std::wstring WaitModuleW;
		std::string WaitModule;
		int DelayMs = 0;
		bool bProbe = false;
		fs::path DllPathOverride;

		std::string SdkGenerationPath = "C:/Dumper-7";
		std::string LogFilePath;
		int32_t DumpKey = 0;
		int32_t SleepTimeout = 0;
		bool bAesKeysEnabled = false;

		bool bValid = false;
		std::string Error;
	};

	GameProfile LoadProfile(const fs::path& Path)
	{
		GameProfile Profile;
		Profile.FilePath = fs::absolute(Path).lexically_normal();
		Profile.Id = Utf8Ini::FromPath(Path.stem());
		Profile.DisplayName = Profile.Id;

		Utf8Ini Ini;
		if (!Ini.Load(Profile.FilePath))
		{
			Profile.Error = "配置文件语法无效或包含非法 UTF-8 / 重复键";
			return Profile;
		}

		if (const std::string* Val = Ini.Find("Launcher", "DisplayName"); Val && !Val->empty())
			Profile.DisplayName = *Val;

		if (const std::string* Val = Ini.Find("Launcher", "TargetProcess"); Val && !Val->empty())
		{
			Profile.TargetProcess = NormalizeExeNameUtf8(*Val);
			Profile.TargetProcessW = Utf8ToWide(Profile.TargetProcess);
		}
		else
		{
			Profile.Error = "缺少 [Launcher] TargetProcess";
			return Profile;
		}

		if (const std::string* Val = Ini.Find("Launcher", "GameExe"); Val && !Val->empty())
			Profile.GameExe = Utf8Ini::ToPath(StripQuotes(*Val));

		if (const std::string* Val = Ini.Find("Launcher", "Mode"); Val && !Val->empty())
		{
			const std::string Mode = FoldAscii(*Val);
			if (Mode != "wait_new" && Mode != "attach_now")
			{
				Profile.Error = "无效的 [Launcher] Mode（仅支持 wait_new 或 attach_now）";
				return Profile;
			}
			Profile.Mode = Mode;
		}

		if (const std::string* Val = Ini.Find("Launcher", "TimeoutSeconds"); Val && !Val->empty())
		{
			const auto Parsed = Utf8Ini::Integer(*Val);
			if (!Parsed || *Parsed <= 0)
			{
				Profile.Error = "无效的 [Launcher] TimeoutSeconds（需为正整数）";
				return Profile;
			}
			Profile.TimeoutSeconds = *Parsed;
		}

		if (const std::string* Val = Ini.Find("Launcher", "WaitModule"); Val && !Val->empty())
		{
			Profile.WaitModule = *Val;
			Profile.WaitModuleW = Utf8ToWide(*Val);
		}

		if (const std::string* Val = Ini.Find("Launcher", "DelayMs"); Val && !Val->empty())
		{
			const auto Parsed = Utf8Ini::Integer(*Val);
			if (!Parsed || *Parsed < 0)
			{
				Profile.Error = "无效的 [Launcher] DelayMs（需为非负整数）";
				return Profile;
			}
			Profile.DelayMs = *Parsed;
		}

		if (const std::string* Val = Ini.Find("Launcher", "Probe"); Val && !Val->empty())
		{
			const auto Parsed = Utf8Ini::Integer(*Val);
			if (!Parsed || (*Parsed != 0 && *Parsed != 1))
			{
				Profile.Error = "无效的 [Launcher] Probe（仅支持 0 或 1）";
				return Profile;
			}
			Profile.bProbe = (*Parsed == 1);
		}

		if (const std::string* Val = Ini.Find("Launcher", "DllPath"); Val && !Val->empty())
			Profile.DllPathOverride = Utf8Ini::ToPath(StripQuotes(*Val));

		if (const std::string* Val = Ini.Find("Settings", "SDKGenerationPath"); Val && !Val->empty())
			Profile.SdkGenerationPath = *Val;
		if (const std::string* Val = Ini.Find("Settings", "LogFilePath"); Val && !Val->empty())
			Profile.LogFilePath = *Val;
		if (const std::string* Val = Ini.Find("Settings", "DumpKey"); Val && !Val->empty())
		{
			if (const auto Parsed = Utf8Ini::Integer(*Val))
				Profile.DumpKey = *Parsed;
		}
		if (const std::string* Val = Ini.Find("Settings", "SleepTimeout"); Val && !Val->empty())
		{
			if (const auto Parsed = Utf8Ini::Integer(*Val))
				Profile.SleepTimeout = *Parsed;
		}

		Profile.bAesKeysEnabled = Ini.OptIn("AesKeys", "Enabled");
		Profile.bValid = true;
		return Profile;
	}

	fs::path DiscoverProfilesDir(const fs::path& LauncherDir, const fs::path& ExplicitDir)
	{
		if (!ExplicitDir.empty())
			return fs::absolute(ExplicitDir).lexically_normal();

		std::error_code Ec;
		const fs::path Candidates[] = {
			LauncherDir / "Profiles",
			LauncherDir.parent_path() / "Profiles",
			fs::path(L"C:/Dumper-7/Profiles")
		};
		for (const auto& Dir : Candidates)
		{
			if (!Dir.empty() && fs::is_directory(Dir, Ec))
				return fs::absolute(Dir).lexically_normal();
		}
		return (LauncherDir / "Profiles").lexically_normal();
	}

	fs::path ResolveDllPath(const fs::path& LauncherDir, const GameProfile& Profile)
	{
		std::error_code Ec;
		if (!Profile.DllPathOverride.empty())
		{
			if (Profile.DllPathOverride.is_absolute())
				return Profile.DllPathOverride.lexically_normal();
			const fs::path FromProfile = (Profile.FilePath.parent_path() / Profile.DllPathOverride).lexically_normal();
			if (fs::is_regular_file(FromProfile, Ec))
				return FromProfile;
			return (LauncherDir / Profile.DllPathOverride).lexically_normal();
		}

		const fs::path Candidates[] = {
			LauncherDir / "Dumper-7.dll",
			LauncherDir / "Dumper" / "x64" / "Release" / "Dumper-7.dll",
			LauncherDir.parent_path() / "Dumper" / "x64" / "Release" / "Dumper-7.dll",
			LauncherDir / "x64" / "Release" / "Dumper-7.dll",
			LauncherDir.parent_path() / "x64" / "Release" / "Dumper-7.dll"
		};
		for (const auto& Candidate : Candidates)
		{
			if (!Candidate.empty() && fs::is_regular_file(Candidate, Ec))
				return fs::absolute(Candidate).lexically_normal();
		}
		return fs::absolute(LauncherDir / "Dumper" / "x64" / "Release" / "Dumper-7.dll").lexically_normal();
	}

	std::string ReadLastProfileId(const fs::path& StatePath)
	{
		std::ifstream In(StatePath, std::ios::binary);
		if (!In)
			return {};
		std::string Content((std::istreambuf_iterator<char>(In)), {});
		return TrimUtf8(Content);
	}

	void SaveLastProfileId(const fs::path& StatePath, std::string_view Id)
	{
		std::ofstream Out(StatePath, std::ios::binary | std::ios::trunc);
		if (Out)
			Out << Id << '\n';
	}

	std::vector<GameProfile> LoadAllProfiles(const fs::path& ProfilesDir, std::string_view LastId)
	{
		std::vector<GameProfile> Profiles;
		std::error_code Ec;
		if (!fs::is_directory(ProfilesDir, Ec))
			return Profiles;

		std::vector<fs::path> Files;
		for (const auto& Entry : fs::directory_iterator(ProfilesDir, Ec))
		{
			if (Ec)
				break;
			if (!Entry.is_regular_file(Ec))
				continue;
			const std::wstring Ext = Entry.path().extension().native();
			if (_wcsicmp(Ext.c_str(), L".ini") == 0)
				Files.push_back(Entry.path());
		}
		std::sort(Files.begin(), Files.end());

		for (const auto& File : Files)
			Profiles.push_back(LoadProfile(File));

		if (!LastId.empty())
		{
			const std::string Target = FoldAscii(LastId);
			auto It = std::find_if(Profiles.begin(), Profiles.end(), [&](const GameProfile& P)
			{
				return FoldAscii(P.Id) == Target;
			});
			if (It != Profiles.end() && It != Profiles.begin())
				std::rotate(Profiles.begin(), It, It + 1);
		}
		return Profiles;
	}

	const GameProfile* FindProfileByQuery(const std::vector<GameProfile>& Profiles, std::string_view Query)
	{
		const std::string Folded = FoldAscii(TrimUtf8(Query));
		for (const auto& P : Profiles)
		{
			if (FoldAscii(P.Id) == Folded || FoldAscii(P.DisplayName) == Folded)
				return &P;
		}
		for (const auto& P : Profiles)
		{
			if (FoldAscii(P.TargetProcess) == Folded)
				return &P;
		}
		return nullptr;
	}

	// ---- Process inspection & injection engine (Unicode port of watch_and_inject.cpp) ----

	bool GetImagePathW(const DWORD ProcessId, std::wstring& OutPath)
	{
		OutPath.clear();
		HANDLE Process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);
		if (!Process)
			return false;

		std::wstring Buffer(32768, L'\0');
		DWORD Length = static_cast<DWORD>(Buffer.size());
		const BOOL Ok = QueryFullProcessImageNameW(Process, 0, Buffer.data(), &Length);
		CloseHandle(Process);
		if (!Ok || Length == 0)
			return false;

		Buffer.resize(Length);
		OutPath = std::move(Buffer);
		return true;
	}

	std::vector<DWORD> CollectProcessesByNameW(std::wstring_view ProcessName)
	{
		std::vector<DWORD> Pids;
		HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
		if (Snapshot == INVALID_HANDLE_VALUE)
			return Pids;

		PROCESSENTRY32W Entry{};
		Entry.dwSize = sizeof(Entry);
		if (Process32FirstW(Snapshot, &Entry))
		{
			do
			{
				if (_wcsicmp(Entry.szExeFile, ProcessName.data()) == 0)
					Pids.push_back(Entry.th32ProcessID);
			} while (Process32NextW(Snapshot, &Entry));
		}
		CloseHandle(Snapshot);
		return Pids;
	}

	bool ContainsPid(const std::vector<DWORD>& Pids, DWORD Pid)
	{
		return std::find(Pids.begin(), Pids.end(), Pid) != Pids.end();
	}

	bool AcceptCandidate(const fs::path& RequiredExe, DWORD ProcessId, fs::path& FoundPath)
	{
		std::wstring Actual;
		const bool bGotPath = GetImagePathW(ProcessId, Actual);
		if (RequiredExe.empty())
		{
			if (bGotPath)
				FoundPath = fs::path(Actual);
			return true;
		}
		if (!bGotPath)
			return false;
		const fs::path Candidate(Actual);
		if (!PathsEqualInsensitive(Candidate, RequiredExe))
			return false;
		FoundPath = Candidate;
		return true;
	}

	unsigned long long GetCreationTime(DWORD ProcessId)
	{
		HANDLE Process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);
		if (!Process)
			return 0;
		FILETIME Creation{}, ExitTime{}, Kernel{}, User{};
		const BOOL Ok = GetProcessTimes(Process, &Creation, &ExitTime, &Kernel, &User);
		CloseHandle(Process);
		if (!Ok)
			return 0;
		return (static_cast<unsigned long long>(Creation.dwHighDateTime) << 32) | Creation.dwLowDateTime;
	}

	DWORD PickNewest(const fs::path& RequiredExe, const std::vector<DWORD>& Current, fs::path& FoundPath)
	{
		DWORD Newest = 0;
		unsigned long long NewestTime = 0;
		fs::path NewestPath;
		for (DWORD Pid : Current)
		{
			fs::path Path;
			if (!AcceptCandidate(RequiredExe, Pid, Path))
				continue;
			const unsigned long long Time = GetCreationTime(Pid);
			if (Newest == 0 || Time > NewestTime)
			{
				Newest = Pid;
				NewestTime = Time;
				NewestPath = std::move(Path);
			}
		}
		if (Newest != 0)
			FoundPath = std::move(NewestPath);
		return Newest;
	}

	bool IsProcessAlive(DWORD ProcessId)
	{
		HANDLE Process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);
		if (!Process)
			return false;
		const DWORD Wait = WaitForSingleObject(Process, 0);
		CloseHandle(Process);
		return Wait == WAIT_TIMEOUT;
	}

	bool FindModuleInProcessW(DWORD ProcessId, std::wstring_view ModuleName,
		unsigned long long* BaseAddress, bool* bQueryable)
	{
		if (BaseAddress)
			*BaseAddress = 0;

		HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, ProcessId);
		if (Snapshot == INVALID_HANDLE_VALUE)
		{
			if (bQueryable)
				*bQueryable = false;
			return false;
		}
		if (bQueryable)
			*bQueryable = true;

		MODULEENTRY32W Entry{};
		Entry.dwSize = sizeof(Entry);
		bool bFound = false;
		if (Module32FirstW(Snapshot, &Entry))
		{
			do
			{
				if (_wcsicmp(Entry.szModule, ModuleName.data()) == 0)
				{
					if (BaseAddress)
						*BaseAddress = reinterpret_cast<unsigned long long>(Entry.modBaseAddr);
					bFound = true;
					break;
				}
			} while (Module32NextW(Snapshot, &Entry));
		}
		CloseHandle(Snapshot);
		return bFound;
	}

	void PrintAccessProbes(DWORD ProcessId)
	{
		struct Probe { const char* Name; DWORD Access; };
		const Probe Probes[] = {
			{ "PROCESS_QUERY_LIMITED_INFORMATION", PROCESS_QUERY_LIMITED_INFORMATION },
			{ "PROCESS_QUERY_INFORMATION",         PROCESS_QUERY_INFORMATION },
			{ "PROCESS_VM_READ",                   PROCESS_VM_READ },
			{ "PROCESS_VM_WRITE|VM_OPERATION",     PROCESS_VM_WRITE | PROCESS_VM_OPERATION },
			{ "PROCESS_CREATE_THREAD",             PROCESS_CREATE_THREAD },
			{ "PROCESS_ALL_ACCESS",                PROCESS_ALL_ACCESS },
		};
		std::printf("  权限探测:\n");
		for (const Probe& P : Probes)
		{
			SetLastError(0);
			HANDLE Handle = OpenProcess(P.Access, FALSE, ProcessId);
			if (Handle)
			{
				std::printf("    [ok] %s\n", P.Name);
				CloseHandle(Handle);
			}
			else
			{
				const DWORD Error = GetLastError();
				std::printf("    [!!] %-36s error %lu%s\n", P.Name, Error,
					Error == ERROR_ACCESS_DENIED ? "  (denied)" : "");
			}
		}
	}

	void CleanupStaleActiveProfiles(const fs::path& DllDir)
	{
		std::error_code Ec;
		const fs::path ActiveDir = DllDir / ".active";
		if (!fs::is_directory(ActiveDir, Ec))
			return;
		for (const auto& Entry : fs::directory_iterator(ActiveDir, Ec))
		{
			if (Ec)
				break;
			if (!Entry.is_regular_file(Ec))
				continue;
			const std::string Stem = Utf8Ini::FromPath(Entry.path().stem());
			const auto Parsed = Utf8Ini::Integer(Stem);
			if (!Parsed || *Parsed <= 0 || !IsProcessAlive(static_cast<DWORD>(*Parsed)))
				fs::remove(Entry.path(), Ec);
		}
	}

	bool WriteActiveProfilePointer(const fs::path& DllDir, DWORD Pid, const fs::path& ProfilePath)
	{
		std::error_code Ec;
		const fs::path ActiveDir = DllDir / ".active";
		fs::create_directories(ActiveDir, Ec);
		if (Ec)
			return false;
		const fs::path PointerFile = ActiveDir / (std::to_string(Pid) + ".path");
		std::ofstream Out(PointerFile, std::ios::binary | std::ios::trunc);
		if (!Out)
			return false;
		Out << Utf8Ini::FromPath(fs::absolute(ProfilePath).lexically_normal()) << '\n';
		Out.flush();
		return static_cast<bool>(Out);
	}

	struct InjectionResult
	{
		bool bSuccess = false;
		bool bModuleListReadable = true;
		const char* FailingStep = nullptr;
		DWORD LastError = 0;
		DWORD ThreadExit = 0;
		unsigned long long ModuleBase = 0;
	};

	InjectionResult AttemptInjectionW(DWORD ProcessId, const fs::path& DllPath)
	{
		InjectionResult Result;
		const std::wstring WidePath = DllPath.native();
		const size_t ByteSize = (WidePath.size() + 1) * sizeof(wchar_t);

		SetLastError(0);
		HANDLE Process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ProcessId);
		if (!Process)
		{
			Result.LastError = GetLastError();
			SetLastError(0);
			Process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
				PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, ProcessId);
			if (!Process)
			{
				Result.FailingStep = "OpenProcess";
				Result.LastError = GetLastError();
				return Result;
			}
		}

		SetLastError(0);
		void* RemoteMemory = VirtualAllocEx(Process, nullptr, ByteSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
		if (!RemoteMemory)
		{
			Result.FailingStep = "VirtualAllocEx";
			Result.LastError = GetLastError();
			CloseHandle(Process);
			return Result;
		}

		SetLastError(0);
		const BOOL Wrote = WriteProcessMemory(Process, RemoteMemory, WidePath.c_str(), ByteSize, nullptr);
		if (!Wrote)
		{
			Result.FailingStep = "WriteProcessMemory";
			Result.LastError = GetLastError();
			VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
			CloseHandle(Process);
			return Result;
		}

		const FARPROC LoadLibraryAddr = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
		SetLastError(0);
		HANDLE Thread = CreateRemoteThread(Process, nullptr, 0,
			reinterpret_cast<LPTHREAD_START_ROUTINE>(LoadLibraryAddr), RemoteMemory, 0, nullptr);
		if (!Thread)
		{
			Result.FailingStep = "CreateRemoteThread";
			Result.LastError = GetLastError();
			VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
			CloseHandle(Process);
			return Result;
		}

		WaitForSingleObject(Thread, 30000);
		GetExitCodeThread(Thread, &Result.ThreadExit);
		CloseHandle(Thread);
		VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
		CloseHandle(Process);

		bool bModuleQueryable = true;
		unsigned long long ModuleBase = 0;
		const std::wstring DllFileName = DllPath.filename().native();
		if (!DllFileName.empty() && FindModuleInProcessW(ProcessId, DllFileName, &ModuleBase, &bModuleQueryable))
		{
			Result.bSuccess = true;
			Result.ModuleBase = ModuleBase;
			return Result;
		}

		if (!bModuleQueryable && Result.ThreadExit != 0)
		{
			Result.bSuccess = true;
			Result.bModuleListReadable = false;
			Result.ModuleBase = Result.ThreadExit;
			return Result;
		}

		Result.FailingStep = "LoadLibraryW in target";
		Result.LastError = 0;
		return Result;
	}

	void ExplainFailure(const char* Step, DWORD Error)
	{
		std::printf("\n");
		if (std::strcmp(Step, "OpenProcess") == 0)
		{
			std::printf("  [原因] OpenProcess 被拒绝 (error %lu)。\n", Error);
			if (Error == ERROR_ACCESS_DENIED)
				std::printf("  通常是句柄保护或权限不足导致；请确认已以管理员身份运行并在进程刚创建时抢注。\n");
		}
		else if (std::strcmp(Step, "VirtualAllocEx") == 0)
		{
			std::printf("  [原因] VirtualAllocEx 被拒绝 (error %lu)，远程内存分配被拦截。\n", Error);
		}
		else if (std::strcmp(Step, "WriteProcessMemory") == 0)
		{
			std::printf("  [原因] WriteProcessMemory 被拒绝 (error %lu)，远程内存写入被拦截。\n", Error);
		}
		else if (std::strcmp(Step, "CreateRemoteThread") == 0)
		{
			std::printf("  [原因] CreateRemoteThread 被拒绝 (error %lu)，远程线程创建被拦截。\n", Error);
		}
		else
		{
			std::printf("  [原因] 远程线程已执行，但目标进程模块列表中未出现 DLL。\n"
				"  请检查 DLL 架构（需为 x64）、路径权限或目标进程依赖。\n");
		}
	}

	std::string FormatKeyName(int32_t Vk)
	{
		if (Vk == 0)
			return "自动开始";
		char Name[64] = {};
		const LONG Param = MapVirtualKeyA(static_cast<UINT>(Vk), MAPVK_VK_TO_VSC) << 16;
		if (GetKeyNameTextA(Param, Name, sizeof(Name)) != 0)
			return Name;
		char Hex[32] = {};
		std::snprintf(Hex, sizeof(Hex), "0x%X", Vk);
		return Hex;
	}

	int CheckProfile(const GameProfile& Profile, const fs::path& LauncherDir)
	{
		std::printf("档案检查: %s (%s)\n", Profile.DisplayName.c_str(), Profile.Id.c_str());
		std::printf("  配置文件   : %s\n", Utf8Ini::FromPath(Profile.FilePath).c_str());
		if (!Profile.bValid)
		{
			std::printf("  [错误] %s\n", Profile.Error.c_str());
			return 2;
		}

		const fs::path DllPath = ResolveDllPath(LauncherDir, Profile);
		std::error_code Ec;
		const bool bDllExists = fs::is_regular_file(DllPath, Ec);
		const bool bHasGameExe = !Profile.GameExe.empty();
		const bool bGameExeExists = !bHasGameExe || fs::is_regular_file(Profile.GameExe, Ec);

		std::printf("  目标进程   : %s\n", Profile.TargetProcess.c_str());
		std::printf("  精确路径   : %s%s\n",
			bHasGameExe ? Utf8Ini::FromPath(Profile.GameExe).c_str() : "(未指定，按进程名匹配)",
			(bHasGameExe && !bGameExeExists) ? "  [警告: 本机未找到该文件]" : "");
		std::printf("  注入模式   : %s (超时 %d 秒)\n", Profile.Mode.c_str(), Profile.TimeoutSeconds);
		std::printf("  注入 DLL   : %s%s\n",
			Utf8Ini::FromPath(DllPath).c_str(),
			bDllExists ? "  [OK]" : "  [缺失]");
		std::printf("  SDK 输出   : %s\n", Profile.SdkGenerationPath.c_str());
		std::printf("  运行日志   : %s\n",
			Profile.LogFilePath.empty() ? (Profile.SdkGenerationPath + "/Logs/<run>.log").c_str() : Profile.LogFilePath.c_str());
		std::printf("  触发按键   : %s (SleepTimeout=%d)\n", FormatKeyName(Profile.DumpKey).c_str(), Profile.SleepTimeout);
		std::printf("  AesKeys    : %s\n", Profile.bAesKeysEnabled ? "开启" : "关闭");

		if (!bDllExists)
		{
			std::printf("\n[未通过] 未找到 Dumper-7.dll，请先编译 Release x64 或在档案中设置 [Launcher] DllPath。\n");
			return 2;
		}
		std::printf("\n[通过] 档案与 DLL 校验正常。\n");
		return 0;
	}

	int RunProfile(const GameProfile& Profile, const fs::path& LauncherDir, bool bForceNow, bool bForceProbe, int TimeoutOverride)
	{
		if (!Profile.bValid)
		{
			std::printf("[错误] 档案 %s 无效: %s\n", Profile.Id.c_str(), Profile.Error.c_str());
			return 2;
		}

		const fs::path DllPath = ResolveDllPath(LauncherDir, Profile);
		std::error_code Ec;
		if (!fs::is_regular_file(DllPath, Ec))
		{
			std::printf("[错误] 未找到注入 DLL: %s\n", Utf8Ini::FromPath(DllPath).c_str());
			return 2;
		}

		const bool bAttachNow = bForceNow || Profile.Mode == "attach_now";
		const bool bProbe = bForceProbe || Profile.bProbe;
		const int TimeoutSec = TimeoutOverride > 0 ? TimeoutOverride : Profile.TimeoutSeconds;

		std::printf("\n================================================================\n");
		std::printf("  Dumper-7 启动器 · %s (%s)\n", Profile.DisplayName.c_str(), Profile.Id.c_str());
		std::printf("================================================================\n");
		std::printf("  目标进程 : %s\n", Profile.TargetProcess.c_str());
		if (!Profile.GameExe.empty())
			std::printf("  精确路径 : %s\n", Utf8Ini::FromPath(Profile.GameExe).c_str());
		std::printf("  配置文件 : %s\n", Utf8Ini::FromPath(Profile.FilePath).c_str());
		std::printf("  注入 DLL : %s\n", Utf8Ini::FromPath(DllPath).c_str());
		std::printf("  注入模式 : %s (超时 %d 秒)\n", bAttachNow ? "立即注入已运行进程" : "等待新进程启动瞬间抢注", TimeoutSec);
		std::printf("  AesKeys  : %s\n", Profile.bAesKeysEnabled ? "开启" : "关闭");
		std::printf("----------------------------------------------------------------\n");

		CleanupStaleActiveProfiles(DllPath.parent_path());

		const ULONGLONG StartTick = GetTickCount64();
		const ULONGLONG Deadline = StartTick + static_cast<ULONGLONG>(TimeoutSec) * 1000ULL;

		const std::vector<DWORD> Existing = CollectProcessesByNameW(Profile.TargetProcessW);
		fs::path FoundPath;
		DWORD ProcessId = 0;

		if (bAttachNow)
		{
			ProcessId = PickNewest(Profile.GameExe, Existing, FoundPath);
			if (ProcessId != 0)
				std::printf("  发现已运行目标进程，选择最新实例 PID %lu\n", ProcessId);
		}
		else if (!Existing.empty())
		{
			std::printf("  检测到 %zu 个同名进程已在运行，将继续等待新启动的游戏实例。\n", Existing.size());
			std::printf("  （如需直接注入已有进程，请使用 --now 或将 Mode 改为 attach_now）\n");
		}

		if (ProcessId == 0)
		{
			std::printf("  正在等待游戏启动，请用游戏官方启动器开始游戏...\n");
			std::fflush(stdout);
			while (GetTickCount64() < Deadline)
			{
				const std::vector<DWORD> Current = CollectProcessesByNameW(Profile.TargetProcessW);
				for (DWORD Pid : Current)
				{
					if (!bAttachNow && ContainsPid(Existing, Pid))
						continue;
					if (AcceptCandidate(Profile.GameExe, Pid, FoundPath))
					{
						ProcessId = Pid;
						break;
					}
				}
				if (ProcessId != 0)
					break;
				Sleep(1);
			}
		}

		if (ProcessId == 0)
		{
			std::printf("\n[超时] 等待 %d 秒未检测到目标进程 %s。\n", TimeoutSec, Profile.TargetProcess.c_str());
			return 3;
		}

		std::printf("\n  已捕获进程: PID %lu (+%llu ms)\n", ProcessId, GetTickCount64() - StartTick);
		if (!FoundPath.empty())
			std::printf("  映像路径  : %s\n", Utf8Ini::FromPath(FoundPath).c_str());
		std::fflush(stdout);

		if (bProbe)
			PrintAccessProbes(ProcessId);

		bool bModuleQueryable = true;
		const std::wstring DllFileName = DllPath.filename().native();
		if (FindModuleInProcessW(ProcessId, DllFileName, nullptr, &bModuleQueryable))
		{
			std::printf("\n[提示] 目标进程已加载 %s，无需重复注入（按 F6 卸载后可重新注入）。\n",
				Utf8Ini::FromPath(DllPath.filename()).c_str());
			return 0;
		}

		if (!Profile.WaitModuleW.empty())
		{
			std::printf("  等待模块加载: %s ...\n", Profile.WaitModule.c_str());
			while (GetTickCount64() < Deadline)
			{
				if (FindModuleInProcessW(ProcessId, Profile.WaitModuleW, nullptr, &bModuleQueryable))
				{
					std::printf("  模块已加载 (+%llu ms)\n", GetTickCount64() - StartTick);
					break;
				}
				if (!bModuleQueryable)
				{
					std::printf("  [提示] 目标进程隐藏了模块列表，跳过模块等待。\n");
					break;
				}
				if (!IsProcessAlive(ProcessId))
				{
					std::printf("\n[失败] 等待模块期间目标进程已退出。\n");
					return 1;
				}
				Sleep(2);
			}
		}

		if (Profile.DelayMs > 0)
		{
			std::printf("  延迟等待 %d ms...\n", Profile.DelayMs);
			const ULONGLONG DelayStart = GetTickCount64();
			while (GetTickCount64() - DelayStart < static_cast<ULONGLONG>(Profile.DelayMs))
			{
				if (!IsProcessAlive(ProcessId))
				{
					std::printf("\n[失败] 延迟等待期间目标进程已退出。\n");
					return 1;
				}
				Sleep(1);
			}
		}

		if (!WriteActiveProfilePointer(DllPath.parent_path(), ProcessId, Profile.FilePath))
		{
			std::printf("  [警告] 无法写入 PID 配置绑定文件，DLL 将回退按进程路径/名称自动匹配。\n");
		}

		int Attempts = 0;
		int RetryDelayMs = 1;
		const char* LastFailure = "not attempted";
		DWORD LastError = 0;

		while (GetTickCount64() < Deadline)
		{
			if (!IsProcessAlive(ProcessId))
			{
				std::printf("\n[失败] 注入落地前目标进程已退出。\n");
				return 1;
			}

			++Attempts;
			const InjectionResult Result = AttemptInjectionW(ProcessId, DllPath);
			if (Result.bSuccess)
			{
				std::printf("\n[成功] 第 %d 次尝试注入成功 (+%llu ms)\n", Attempts, GetTickCount64() - StartTick);
				if (Result.bModuleListReadable)
					std::printf("  模块基址 : 0x%llX\n", Result.ModuleBase);
				else
					std::printf("  模块基址 : 0x%08lX (目标隐藏模块列表，仅低 32 位)\n", Result.ThreadExit);
				std::printf("  触发方式 : 进入游戏主界面后按 %s 开始生成；完成后按 F6 卸载。\n",
					FormatKeyName(Profile.DumpKey).c_str());
				std::printf("  日志位置 : %s\n",
					Profile.LogFilePath.empty() ? (Profile.SdkGenerationPath + "/Logs/").c_str() : Profile.LogFilePath.c_str());
				return 0;
			}

			LastFailure = Result.FailingStep;
			LastError = Result.LastError;

			if (Attempts <= 5)
			{
				std::printf("  第 %d 次尝试 (+%llu ms): %s 失败 (error %lu, exit 0x%08lX)\n",
					Attempts, GetTickCount64() - StartTick, Result.FailingStep, Result.LastError, Result.ThreadExit);
			}
			else if (Attempts % 200 == 0)
			{
				std::printf("  仍在重试 (+%llu ms): %s (error %lu)\n",
					GetTickCount64() - StartTick, Result.FailingStep, Result.LastError);
			}

			Sleep(static_cast<DWORD>(RetryDelayMs));
			if (RetryDelayMs < 50)
				RetryDelayMs *= 2;
		}

		std::printf("\n[失败] 尝试 %d 次后仍未注入成功，最后阻塞步骤: %s (error %lu)\n",
			Attempts, LastFailure, LastError);
		ExplainFailure(LastFailure, LastError);
		return 1;
	}

	void CreateProfileWizard(const fs::path& ProfilesDir)
	{
		std::printf("\n--- 新建游戏档案 ---\n");
		std::string Id, DisplayName, TargetProc, GameExe;

		std::printf("  档案文件名 (英文/数字，如 MyGame): ");
		std::fflush(stdout);
		if (!ReadLineUtf8(Id))
			return;
		Id = TrimUtf8(Id);
		if (Id.empty() || Id.find_first_of("\\/:*?\"<>| ") != std::string::npos)
		{
			std::printf("  [取消] 档案文件名无效。\n");
			return;
		}

		std::printf("  游戏显示名称 (支持中文，回车默认 %s): ", Id.c_str());
		std::fflush(stdout);
		if (!ReadLineUtf8(DisplayName))
			return;
		DisplayName = TrimUtf8(DisplayName);
		if (DisplayName.empty())
			DisplayName = Id;

		std::printf("  目标进程名 (如 Game-Win64-Shipping.exe): ");
		std::fflush(stdout);
		if (!ReadLineUtf8(TargetProc))
			return;
		TargetProc = NormalizeExeNameUtf8(TargetProc);
		if (TargetProc.empty())
		{
			std::printf("  [取消] 目标进程名不能为空。\n");
			return;
		}

		std::printf("  完整 GameExe 路径 (可选，直接回车跳过): ");
		std::fflush(stdout);
		if (!ReadLineUtf8(GameExe))
			return;
		GameExe = StripQuotes(GameExe);

		std::error_code Ec;
		fs::create_directories(ProfilesDir, Ec);
		const fs::path OutPath = ProfilesDir / Utf8Ini::ToPath(Id + ".ini");
		if (fs::exists(OutPath, Ec))
		{
			std::printf("  [取消] 档案已存在: %s\n", Utf8Ini::FromPath(OutPath).c_str());
			return;
		}

		std::ofstream Out(OutPath, std::ios::binary | std::ios::trunc);
		if (!Out)
		{
			std::printf("  [错误] 无法创建档案文件: %s\n", Utf8Ini::FromPath(OutPath).c_str());
			return;
		}

		Out << "; Dumper-7 游戏档案 · " << DisplayName << "\n\n"
			<< "[Launcher]\n"
			<< "DisplayName=" << DisplayName << "\n"
			<< "TargetProcess=" << TargetProc << "\n"
			<< "GameExe=" << GameExe << "\n"
			<< "Mode=wait_new\n"
			<< "TimeoutSeconds=300\n"
			<< "WaitModule=\n"
			<< "DelayMs=0\n"
			<< "Probe=0\n"
			<< "DllPath=\n\n"
			<< "[Settings]\n"
			<< "SDKGenerationPath=C:/Dumper-7/" << Id << "\n"
			<< "SDKNamespaceName=SDK\n"
			<< "SleepTimeout=120000\n"
			<< "DumpKey=0x74\n"
			<< "ShouldAutoUnload=0\n"
			<< "LogFilePath=\n\n"
			<< "[Offsets]\n"
			<< "ModuleName=\n"
			<< "GObjectsOffset=-1\n"
			<< "GObjectsChunkSize=-1\n"
			<< "GObjectsChunked=-1\n\n"
			<< "[ObjArrayLayout]\n"
			<< "Objects=-1\n"
			<< "MaxElements=-1\n"
			<< "NumElements=-1\n"
			<< "MaxChunks=-1\n"
			<< "NumChunks=-1\n"
			<< "MaxObjects=-1\n"
			<< "NumObjects=-1\n\n"
			<< "[Diagnostics]\n"
			<< "DumpGObjectsCandidates=0\n\n"
			<< "[AesKeys]\n"
			<< "Enabled=0\n"
			<< "Root=\n"
			<< "OutputPath=\n"
			<< "ExportListing=0\n"
			<< "IncludeUnencrypted=0\n";
		Out.close();

		std::printf("  [已创建] %s\n", Utf8Ini::FromPath(OutPath).c_str());
	}

	void PrintUsage()
	{
		std::printf("Dumper7Launcher - Dumper-7 游戏档案启动器\n\n"
			"用法:\n"
			"  Dumper7Launcher.exe                                     交互式选择档案\n"
			"  Dumper7Launcher.exe --list                              列出所有游戏档案\n"
			"  Dumper7Launcher.exe --check <档案ID或名称>              校验档案与 DLL 路径\n"
			"  Dumper7Launcher.exe [--now] [--probe] [--timeout 秒] <档案ID或名称>\n"
			"  Dumper7Launcher.exe --profiles-dir <目录> ...           指定 Profiles 目录\n");
	}

	void PrintList(const std::vector<GameProfile>& Profiles, const fs::path& ProfilesDir)
	{
		std::printf("Profiles 目录: %s\n", Utf8Ini::FromPath(ProfilesDir).c_str());
		if (Profiles.empty())
		{
			std::printf("  (未找到任何 .ini 游戏档案)\n");
			return;
		}
		for (size_t i = 0; i < Profiles.size(); ++i)
		{
			const auto& P = Profiles[i];
			if (!P.bValid)
			{
				std::printf("  [%zu] %s  [无效: %s]\n", i + 1, P.Id.c_str(), P.Error.c_str());
				continue;
			}
			const auto Pids = CollectProcessesByNameW(P.TargetProcessW);
			std::printf("  [%zu] %s (%s)  |  %s  |  AesKeys=%s  |  %s\n",
				i + 1, P.DisplayName.c_str(), P.Id.c_str(), P.TargetProcess.c_str(),
				P.bAesKeysEnabled ? "开" : "关",
				Pids.empty() ? "未运行" : ("运行中 PID=" + std::to_string(Pids.front())).c_str());
		}
	}

	int RunInteractive(const fs::path& LauncherDir, const fs::path& ProfilesDir)
	{
		const fs::path StatePath = ProfilesDir / ".launcher-last-profile";
		for (;;)
		{
			const std::string LastId = ReadLastProfileId(StatePath);
			const std::vector<GameProfile> Profiles = LoadAllProfiles(ProfilesDir, LastId);

			std::printf("\n================================================================\n");
			std::printf("  Dumper-7 统一启动器\n");
			std::printf("  档案目录: %s\n", Utf8Ini::FromPath(ProfilesDir).c_str());
			std::printf("================================================================\n");

			if (Profiles.empty())
			{
				std::printf("  尚未找到任何游戏档案，输入 n 可立即新建一份。\n");
			}
			else
			{
				for (size_t i = 0; i < Profiles.size(); ++i)
				{
					const auto& P = Profiles[i];
					const bool bLast = (i == 0 && !LastId.empty() && FoldAscii(P.Id) == FoldAscii(LastId));
					if (!P.bValid)
					{
						std::printf("  [%zu] %s  [无效: %s]\n", i + 1, P.Id.c_str(), P.Error.c_str());
						continue;
					}
					const auto Pids = CollectProcessesByNameW(P.TargetProcessW);
					std::string RunState = "未运行";
					if (!Pids.empty())
						RunState = "运行中 (PID " + std::to_string(Pids.front()) + ")";
					std::printf("  [%zu] %s (%s)%s  |  AesKeys=%s  |  %s\n",
						i + 1, P.DisplayName.c_str(), P.Id.c_str(),
						bLast ? " [上次]" : "", P.bAesKeysEnabled ? "开" : "关", RunState.c_str());
					std::printf("      %s\n", P.TargetProcess.c_str());
				}
			}

			std::printf("----------------------------------------------------------------\n");
			std::printf("  回车 = 启动 [1] | 编号 = 启动 | n = 新建 | e <编号> = 编辑 | r = 刷新 | q = 退出\n");
			std::printf("请选择: ");
			std::fflush(stdout);

			std::string Input;
			if (!ReadLineUtf8(Input))
				return 0;
			Input = TrimUtf8(Input);
			const std::string Lower = FoldAscii(Input);

			if (Lower == "q" || Lower == "quit" || Lower == "exit")
				return 0;
			if (Lower == "r" || Lower == "refresh")
				continue;
			if (Lower == "n" || Lower == "new")
			{
				CreateProfileWizard(ProfilesDir);
				continue;
			}
			if (Lower.starts_with("e "))
			{
				const auto Num = Utf8Ini::Integer(Input.substr(2));
				if (!Num || *Num < 1 || static_cast<size_t>(*Num) > Profiles.size())
				{
					std::printf("  [提示] 编号超出范围。\n");
					continue;
				}
				const fs::path TargetFile = Profiles[static_cast<size_t>(*Num - 1)].FilePath;
				ShellExecuteW(nullptr, L"open", TargetFile.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
				std::printf("  已打开: %s\n", Utf8Ini::FromPath(TargetFile).c_str());
				continue;
			}

			if (Profiles.empty())
				continue;

			size_t Index = 0;
			if (!Input.empty())
			{
				const auto Num = Utf8Ini::Integer(Input);
				if (Num && *Num >= 1 && static_cast<size_t>(*Num) <= Profiles.size())
				{
					Index = static_cast<size_t>(*Num - 1);
				}
				else
				{
					const GameProfile* Matched = FindProfileByQuery(Profiles, Input);
					if (!Matched)
					{
						std::printf("  [提示] 未找到匹配的编号或档案。\n");
						continue;
					}
					Index = static_cast<size_t>(Matched - Profiles.data());
				}
			}

			const GameProfile& Chosen = Profiles[Index];
			SaveLastProfileId(StatePath, Chosen.Id);
			const int Code = RunProfile(Chosen, LauncherDir, false, false, 0);
			std::printf("\n按回车返回主菜单...");
			std::fflush(stdout);
			std::string Dummy;
			if (!ReadLineUtf8(Dummy))
				return Code;
		}
	}
}

int wmain(int argc, wchar_t** argv)
{
	SetConsoleOutputCP(CP_UTF8);
	SetConsoleCP(CP_UTF8);

	bool bList = false;
	bool bCheck = false;
	bool bHelp = false;
	bool bForceNow = false;
	bool bForceProbe = false;
	int TimeoutOverride = 0;
	fs::path ExplicitProfilesDir;
	std::string TargetQuery;

	for (int i = 1; i < argc; ++i)
	{
		const std::string Arg = WideToUtf8(argv[i]);
		if (Arg == "--help" || Arg == "-h" || Arg == "/?")
		{
			bHelp = true;
		}
		else if (Arg == "--list")
		{
			bList = true;
		}
		else if (Arg == "--check")
		{
			bCheck = true;
		}
		else if (Arg == "--now")
		{
			bForceNow = true;
		}
		else if (Arg == "--probe")
		{
			bForceProbe = true;
		}
		else if (Arg == "--timeout" && i + 1 < argc)
		{
			const auto Parsed = Utf8Ini::Integer(WideToUtf8(argv[++i]));
			if (!Parsed || *Parsed <= 0)
			{
				std::printf("[错误] --timeout 需要正整数。\n");
				return 2;
			}
			TimeoutOverride = *Parsed;
		}
		else if (Arg == "--profiles-dir" && i + 1 < argc)
		{
			ExplicitProfilesDir = fs::path(argv[++i]);
		}
		else if (!Arg.empty() && Arg[0] != '-' && TargetQuery.empty())
		{
			TargetQuery = Arg;
		}
		else
		{
			std::printf("[错误] 无法识别的参数: %s\n", Arg.c_str());
			PrintUsage();
			return 2;
		}
	}

	if (bHelp)
	{
		PrintUsage();
		return 0;
	}

	const fs::path SelfPath = GetSelfPath();
	const fs::path LauncherDir = SelfPath.parent_path();
	const fs::path ProfilesDir = DiscoverProfilesDir(LauncherDir, ExplicitProfilesDir);
	const std::string LastId = ReadLastProfileId(ProfilesDir / ".launcher-last-profile");
	const std::vector<GameProfile> Profiles = LoadAllProfiles(ProfilesDir, LastId);

	if (bList)
	{
		PrintList(Profiles, ProfilesDir);
		return 0;
	}

	if (bCheck)
	{
		if (TargetQuery.empty())
		{
			std::printf("[错误] --check 需要指定档案 ID 或名称。\n");
			return 2;
		}
		const GameProfile* Found = FindProfileByQuery(Profiles, TargetQuery);
		if (!Found)
		{
			std::printf("[错误] 未找到档案: %s\n", TargetQuery.c_str());
			return 2;
		}
		return CheckProfile(*Found, LauncherDir);
	}

	if (!IsElevated())
		return RelaunchElevated(argc, argv);

	if (TargetQuery.empty())
		return RunInteractive(LauncherDir, ProfilesDir);

	const GameProfile* Found = FindProfileByQuery(Profiles, TargetQuery);
	if (!Found)
	{
		std::printf("[错误] 未找到档案: %s\n", TargetQuery.c_str());
		return 2;
	}
	SaveLastProfileId(ProfilesDir / ".launcher-last-profile", Found->Id);
	return RunProfile(*Found, LauncherDir, bForceNow, bForceProbe, TimeoutOverride);
}
