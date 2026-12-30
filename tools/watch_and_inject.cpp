/*
* Watches for a process to appear and injects a DLL the moment it does.
*
* Written for titles that only start through their own launcher: the game executable cannot be run
* directly, so the injector has to sit and wait for the launcher to spawn it.
*
* Beyond the polling loop there are three things that matter for this case:
*
*   --exe          the image path is verified as well as the name, so a same-named process elsewhere
*                  (a *_backup.exe left behind by an update, a second installation) is not hit.
*   --wait-module  injection can be held back until a module is loaded. Use this when arriving early
*                  is worse than arriving late, e.g. the DLL scans the engine on attach and the
*                  engine has not built its object array yet.
*   --probe        prints which access rights the target actually grants, which is how a refusal by
*                  handle protection is told apart from a plain timing problem.
*
* Injecting immediately is the default: handle protection is usually armed part-way through
* startup, so the first milliseconds are the widest window. Waiting for the engine is better done
* inside the DLL, which can sleep after it is loaded (Dumper-7.ini, [Settings] SleepTimeout).
*
* Usage:
*   watch_and_inject.exe <process-name> <dll-path> [timeout-seconds] [options]
*
*   --now                  inject even if the process is already running (the default waits for the
*                          current instance to exit, so a launcher-spawned one is caught at birth)
*   --exe <full-path>      only accept the process whose image path matches (case-insensitive)
*   --wait-module <name>   wait until this module is loaded in the target before injecting
*   --delay-ms <n>         wait n ms after the process appears, and after the module when one is given
*   --probe                print an access-rights report for the target, then carry on
*   --quiet                suppress per-attempt chatter
*
* Exit codes: 0 injected, 1 refused, 2 bad arguments, 3 timed out.
*/

#include <Windows.h>
#include <TlHelp32.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace
{
	struct Options
	{
		const char* ProcessName = nullptr;
		const char* DllPath = nullptr;
		const char* RequiredImagePath = nullptr;
		const char* WaitModule = nullptr;
		const char* DllModuleName = nullptr;

		int TimeoutSeconds = 300;
		int DelayMs = 0;

		bool bInjectIfPresent = false;
		bool bProbe = false;
		bool bQuiet = false;
	};

	int Fail(const char* const Message)
	{
		std::printf("%s\n", Message);
		return 2;
	}

	/*
	* A launcher passes the executable's own name, and a .bat wrapper can leave quotes behind, so the
	* name is unquoted and given its ".exe" suffix once here.
	*/
	const char* NormalizeProcessName(const char* const Raw, char* const Buffer, const size_t BufferSize)
	{
		std::snprintf(Buffer, BufferSize, "%s", Raw);

		size_t Length = std::strlen(Buffer);

		while (Length > 0 && Buffer[0] == '"')
		{
			std::memmove(Buffer, Buffer + 1, Length);
			Buffer[--Length] = '\0';
		}

		while (Length > 0 && Buffer[Length - 1] == '"')
			Buffer[--Length] = '\0';

		if (Length < 4 || _stricmp(Buffer + Length - 4, ".exe") != 0)
			std::snprintf(Buffer + Length, BufferSize - Length, ".exe");

		return Buffer;
	}

	/* Same treatment for the image path, which has its own buffer so it outlives argv processing. */
	const char* NormalizeImagePath(const char* const Raw, char* const Buffer, const size_t BufferSize)
	{
		std::snprintf(Buffer, BufferSize, "%s", Raw);

		size_t Length = std::strlen(Buffer);

		while (Length > 0 && (Buffer[0] == '"' || Buffer[Length - 1] == '"'))
		{
			if (Buffer[0] == '"')
			{
				std::memmove(Buffer, Buffer + 1, Length);
				Buffer[--Length] = '\0';
			}
			else
			{
				Buffer[--Length] = '\0';
			}
		}

		return Buffer;
	}

	const char* BaseNameOf(const char* const Path)
	{
		const char* Slash = std::strrchr(Path, '\\');
		return Slash != nullptr ? Slash + 1 : Path;
	}

	bool PathsMatch(const char* const Left, const char* const Right)
	{
		return _stricmp(Left, Right) == 0;
	}

	bool GetImagePath(const DWORD ProcessId, char* const Buffer, const size_t BufferSize)
	{
		HANDLE Process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);

		if (Process == nullptr)
			return false;

		wchar_t Wide[MAX_PATH * 2] = {};
		DWORD WideLength = static_cast<DWORD>(sizeof(Wide) / sizeof(Wide[0]));

		const BOOL bOk = QueryFullProcessImageNameW(Process, 0, Wide, &WideLength);
		CloseHandle(Process);

		if (!bOk)
			return false;

		return WideCharToMultiByte(CP_ACP, 0, Wide, -1, Buffer, static_cast<int>(BufferSize), nullptr, nullptr) != 0;
	}

	/* A pid set is enough to tell "was already running" apart from "has just started". */
	struct ProcessSet
	{
		static constexpr size_t Capacity = 128;

		DWORD Pids[Capacity] = {};
		size_t Count = 0;

		bool Contains(const DWORD ProcessId) const
		{
			for (size_t i = 0; i < Count; i++)
			{
				if (Pids[i] == ProcessId)
					return true;
			}

			return false;
		}

		void Add(const DWORD ProcessId)
		{
			if (Count < Capacity && !Contains(ProcessId))
				Pids[Count++] = ProcessId;
		}
	};

	/*
	* Name matching only: this runs inside the polling loop, so it has to stay cheap. The image path is
	* checked once a candidate has been picked.
	*/
	void CollectProcessesByName(const char* const ProcessName, ProcessSet& Out)
	{
		HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

		if (Snapshot == INVALID_HANDLE_VALUE)
			return;

		PROCESSENTRY32 Entry = {};
		Entry.dwSize = sizeof(Entry);

		if (Process32First(Snapshot, &Entry))
		{
			do
			{
				if (_stricmp(Entry.szExeFile, ProcessName) == 0)
					Out.Add(Entry.th32ProcessID);

			} while (Process32Next(Snapshot, &Entry));
		}

		CloseHandle(Snapshot);
	}

	/*
	* Deferring the path check to here keeps an OpenProcess out of the polling loop. When
	* RequiredImagePath is set, a leftover copy that merely shares the file name is rejected.
	*/
	bool AcceptCandidate(const Options& Opt, const DWORD ProcessId, char* const FoundPath, const size_t FoundPathSize)
	{
		if (Opt.RequiredImagePath == nullptr)
		{
			if (FoundPath != nullptr)
				GetImagePath(ProcessId, FoundPath, FoundPathSize);

			return true;
		}

		char ActualPath[MAX_PATH * 2] = {};

		if (!GetImagePath(ProcessId, ActualPath, sizeof(ActualPath)))
			return false;

		if (!PathsMatch(ActualPath, Opt.RequiredImagePath))
			return false;

		if (FoundPath != nullptr)
			std::snprintf(FoundPath, FoundPathSize, "%s", ActualPath);

		return true;
	}

	unsigned long long GetCreationTime(const DWORD ProcessId)
	{
		HANDLE Process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);

		if (Process == nullptr)
			return 0;

		FILETIME Creation = {}, ExitTime = {}, Kernel = {}, User = {};
		const BOOL bOk = GetProcessTimes(Process, &Creation, &ExitTime, &Kernel, &User);

		CloseHandle(Process);

		if (!bOk)
			return 0;

		return (static_cast<unsigned long long>(Creation.dwHighDateTime) << 32) | Creation.dwLowDateTime;
	}

	/*
	* Picks the newest accepted process. Injecting into a leftover instance from an earlier session is
	* the standard mistake once several processes share a name, and the one that was just started is
	* always the intended target.
	*/
	DWORD PickNewest(const Options& Opt, const ProcessSet& Current, char* const FoundPath, const size_t FoundPathSize)
	{
		DWORD Newest = 0;
		unsigned long long NewestTime = 0;
		char NewestPath[MAX_PATH * 2] = {};

		for (size_t i = 0; i < Current.Count; i++)
		{
			char Path[MAX_PATH * 2] = {};

			if (!AcceptCandidate(Opt, Current.Pids[i], Path, sizeof(Path)))
				continue;

			const unsigned long long Time = GetCreationTime(Current.Pids[i]);

			if (Newest == 0 || Time > NewestTime)
			{
				Newest = Current.Pids[i];
				NewestTime = Time;
				std::snprintf(NewestPath, sizeof(NewestPath), "%s", Path);
			}
		}

		if (Newest != 0 && FoundPath != nullptr)
			std::snprintf(FoundPath, FoundPathSize, "%s", NewestPath);

		return Newest;
	}

	bool IsProcessAlive(const DWORD ProcessId)
	{
		HANDLE Process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ProcessId);

		if (Process == nullptr)
			return false;

		const DWORD Wait = WaitForSingleObject(Process, 0);
		CloseHandle(Process);

		return Wait == WAIT_TIMEOUT;
	}

	/*
	* Module enumeration can fail outright on a protected process even when everything else works, so
	* the caller has to be able to tell "not loaded" apart from "cannot tell".
	*
	* This is also the only trustworthy way to confirm an injection: the remote thread's exit code is
	* a 32-bit truncation of LoadLibrary's 64-bit return, and a failure inside the target can surface
	* as an NTSTATUS that looks exactly like a module base (0xC0000022 is ACCESS_DENIED, not an
	* address - a real base is 64 KB aligned).
	*/
	bool FindModuleInProcess(const DWORD ProcessId, const char* const ModuleName,
	                         unsigned long long* const BaseAddress, bool* const bQueryable)
	{
		if (BaseAddress != nullptr)
			*BaseAddress = 0;

		HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, ProcessId);

		if (Snapshot == INVALID_HANDLE_VALUE)
		{
			*bQueryable = false;
			return false;
		}

		*bQueryable = true;

		MODULEENTRY32 Entry = {};
		Entry.dwSize = sizeof(Entry);

		bool bFound = false;

		if (Module32First(Snapshot, &Entry))
		{
			do
			{
				if (_stricmp(Entry.szModule, ModuleName) == 0)
				{
					if (BaseAddress != nullptr)
						*BaseAddress = reinterpret_cast<unsigned long long>(Entry.modBaseAddr);

					bFound = true;
					break;
				}

			} while (Module32Next(Snapshot, &Entry));
		}

		CloseHandle(Snapshot);
		return bFound;
	}

	void PrintAccessProbes(const DWORD ProcessId)
	{
		struct Probe
		{
			const char* Name;
			DWORD Access;
		};

		const Probe Probes[] =
		{
			{ "PROCESS_QUERY_LIMITED_INFORMATION", PROCESS_QUERY_LIMITED_INFORMATION },
			{ "PROCESS_QUERY_INFORMATION",         PROCESS_QUERY_INFORMATION },
			{ "PROCESS_VM_READ",                   PROCESS_VM_READ },
			{ "PROCESS_VM_WRITE|VM_OPERATION",     PROCESS_VM_WRITE | PROCESS_VM_OPERATION },
			{ "PROCESS_CREATE_THREAD",             PROCESS_CREATE_THREAD },
			{ "PROCESS_ALL_ACCESS",                PROCESS_ALL_ACCESS },
		};

		std::printf("  access probe:\n");

		for (const Probe& P : Probes)
		{
			SetLastError(0);
			HANDLE Handle = OpenProcess(P.Access, FALSE, ProcessId);

			if (Handle != nullptr)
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

	struct InjectionResult
	{
		bool bSuccess = false;
		bool bModuleListReadable = true;
		const char* FailingStep = nullptr;
		DWORD LastError = 0;
		DWORD ThreadExit = 0;
		unsigned long long ModuleBase = 0;
	};

	InjectionResult AttemptInjection(const DWORD ProcessId, const char* const DllPath, const char* const DllModuleName)
	{
		InjectionResult Result;

		if (std::strlen(DllPath) + 1 > MAX_PATH)
		{
			Result.FailingStep = "path too long";
			return Result;
		}

		SetLastError(0);
		HANDLE Process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ProcessId);

		if (Process == nullptr)
		{
			/* The broad mask can be denied as a whole while the individual rights are still granted. */
			Result.LastError = GetLastError();

			SetLastError(0);
			Process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
			                      PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, ProcessId);

			if (Process == nullptr)
			{
				Result.FailingStep = "OpenProcess";
				Result.LastError = GetLastError();
				return Result;
			}
		}

		const size_t PathLength = std::strlen(DllPath) + 1;

		SetLastError(0);
		void* RemoteMemory = VirtualAllocEx(Process, nullptr, PathLength, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

		if (RemoteMemory == nullptr)
		{
			Result.FailingStep = "VirtualAllocEx";
			Result.LastError = GetLastError();
			CloseHandle(Process);
			return Result;
		}

		SetLastError(0);
		const BOOL bWrote = WriteProcessMemory(Process, RemoteMemory, DllPath, PathLength, nullptr);

		if (!bWrote)
		{
			Result.FailingStep = "WriteProcessMemory";
			Result.LastError = GetLastError();
			VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
			CloseHandle(Process);
			return Result;
		}

		const FARPROC LoadLibraryAddress = GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");

		SetLastError(0);
		HANDLE Thread = CreateRemoteThread(Process, nullptr, 0,
		                                   reinterpret_cast<LPTHREAD_START_ROUTINE>(LoadLibraryAddress),
		                                   RemoteMemory, 0, nullptr);

		if (Thread == nullptr)
		{
			Result.FailingStep = "CreateRemoteThread";
			Result.LastError = GetLastError();
			VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
			CloseHandle(Process);
			return Result;
		}

		/* The remote thread stays alive for as long as the DLL takes to initialise, so this waits. */
		WaitForSingleObject(Thread, 30000);

		GetExitCodeThread(Thread, &Result.ThreadExit);

		CloseHandle(Thread);
		VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
		CloseHandle(Process);

		/*
		* The thread exit code is a 32-bit truncation of LoadLibrary's 64-bit return value, so it is
		* not used to decide the outcome. The module list of the target is authoritative, and it also
		* gives the real base address instead of the truncated low half.
		*/
		bool bModuleQueryable = true;
		unsigned long long ModuleBase = 0;

		if (DllModuleName != nullptr &&
		    FindModuleInProcess(ProcessId, DllModuleName, &ModuleBase, &bModuleQueryable))
		{
			Result.bSuccess = true;
			Result.ModuleBase = ModuleBase;
			return Result;
		}

		if (!bModuleQueryable && Result.ThreadExit != 0)
		{
			/* A protected process hides its module list; the exit code is all there is to go on. */
			Result.bSuccess = true;
			Result.bModuleListReadable = false;
			Result.ModuleBase = Result.ThreadExit;
			return Result;
		}

		Result.FailingStep = "LoadLibrary in target";
		Result.LastError = 0;
		return Result;
	}

	void ExplainFailure(const char* const Step, const DWORD Error)
	{
		std::printf("\n");

		if (std::strcmp(Step, "OpenProcess") == 0)
		{
			std::printf("OpenProcess was refused (error %lu).\n", Error);

			if (Error == ERROR_ACCESS_DENIED)
			{
				std::printf("Handle protection that strips PROCESS_VM_WRITE / PROCESS_CREATE_THREAD, or an\n"
				            "integrity level below the target's, produces this. Run elevated and retry; if it\n"
				            "still refuses, the window before the protection routine runs has to be caught instead.\n");
			}
		}
		else if (std::strcmp(Step, "VirtualAllocEx") == 0)
		{
			std::printf("VirtualAllocEx was refused (error %lu); remote allocation is being blocked.\n", Error);
		}
		else if (std::strcmp(Step, "WriteProcessMemory") == 0)
		{
			std::printf("WriteProcessMemory was refused (error %lu); remote writes are being blocked.\n", Error);
		}
		else if (std::strcmp(Step, "CreateRemoteThread") == 0)
		{
			std::printf("CreateRemoteThread was refused (error %lu); remote thread creation is being blocked.\n", Error);
		}
		else if (std::strcmp(Step, "LoadLibrary in target") == 0)
		{
			std::printf("The remote thread ran, but the module never showed up in the target.\n"
			            "Seen with a process that has only just been created, where the loader is still\n"
			            "initialising: the retry loop normally clears this on its own. If it persists, the\n"
			            "path, the architecture or the DLL's own dependencies are the next things to check.\n");
		}
	}
}

int main(int argc, char** argv)
{
	if (argc < 3)
	{
		std::printf("usage: %s <process-name> <dll-path> [timeout-seconds] [options]\n\n", argv[0]);
		std::printf("  --now                  inject even if the process is already running\n");
		std::printf("  --exe <full-path>      require this image path as well as the name\n");
		std::printf("  --wait-module <name>   wait until this module is loaded before injecting\n");
		std::printf("  --delay-ms <n>         wait n ms after the process appears / module loads\n");
		std::printf("  --probe                print an access-rights report for the target\n");
		std::printf("  --quiet                suppress per-attempt chatter\n");
		return 2;
	}

	Options Opt;
	Opt.ProcessName = argv[1];
	Opt.DllPath = argv[2];

	for (int i = 3; i < argc; i++)
	{
		const char* const Arg = argv[i];

		if (std::strcmp(Arg, "--now") == 0)
		{
			Opt.bInjectIfPresent = true;
		}
		else if (std::strcmp(Arg, "--probe") == 0)
		{
			Opt.bProbe = true;
		}
		else if (std::strcmp(Arg, "--quiet") == 0)
		{
			Opt.bQuiet = true;
		}
		else if (std::strcmp(Arg, "--exe") == 0 && i + 1 < argc)
		{
			Opt.RequiredImagePath = argv[++i];
		}
		else if (std::strcmp(Arg, "--wait-module") == 0 && i + 1 < argc)
		{
			Opt.WaitModule = argv[++i];
		}
		else if (std::strcmp(Arg, "--delay-ms") == 0 && i + 1 < argc)
		{
			Opt.DelayMs = std::atoi(argv[++i]);
		}
		else if (Arg[0] != '-' && Opt.TimeoutSeconds == 300)
		{
			Opt.TimeoutSeconds = std::atoi(Arg);
		}
		else
		{
			return Fail("error: unrecognised argument");
		}
	}

	char ProcessNameBuffer[MAX_PATH] = {};
	Opt.ProcessName = NormalizeProcessName(Opt.ProcessName, ProcessNameBuffer, sizeof(ProcessNameBuffer));
	Opt.DllModuleName = BaseNameOf(Opt.DllPath);

	char ImagePathBuffer[MAX_PATH * 2] = {};

	if (Opt.RequiredImagePath != nullptr)
		Opt.RequiredImagePath = NormalizeImagePath(Opt.RequiredImagePath, ImagePathBuffer, sizeof(ImagePathBuffer));

	const DWORD StartTick = GetTickCount();
	const DWORD Deadline = StartTick + static_cast<DWORD>(Opt.TimeoutSeconds) * 1000;

	std::printf("watch_and_inject\n");
	std::printf("  process    : %s\n", Opt.ProcessName);
	std::printf("  dll        : %s\n", Opt.DllPath);

	if (Opt.RequiredImagePath != nullptr)
		std::printf("  image path : %s\n", Opt.RequiredImagePath);
	if (Opt.WaitModule != nullptr)
		std::printf("  wait for   : module '%s' + %d ms\n", Opt.WaitModule, Opt.DelayMs);
	else if (Opt.DelayMs > 0)
		std::printf("  wait for   : %d ms after launch\n", Opt.DelayMs);

	std::printf("  timeout    : %d s, %s\n\n", Opt.TimeoutSeconds,
	            Opt.bInjectIfPresent ? "inject if already running" : "wait for a fresh instance");

	/*
	* Whatever is already running is recorded first, so a fresh launch can be told apart from it. A
	* leftover instance from an earlier session then neither blocks the watch nor gets hijacked.
	*/
	ProcessSet Existing;
	CollectProcessesByName(Opt.ProcessName, Existing);

	char FoundPath[MAX_PATH * 2] = {};
	DWORD ProcessId = 0;

	if (Opt.bInjectIfPresent)
	{
		ProcessId = PickNewest(Opt, Existing, FoundPath, sizeof(FoundPath));

		if (ProcessId != 0)
			std::printf("  %zu matching process(es) already running; taking the newest\n", Existing.Count);
	}
	else if (Existing.Count > 0)
	{
		std::printf("  %zu matching process(es) already running; waiting for a new one\n", Existing.Count);
		std::printf("  (--now injects into the running one instead)\n");
	}

	if (ProcessId == 0)
	{
		std::printf("  waiting for the launcher to start it...\n");

		while (GetTickCount() < Deadline)
		{
			ProcessSet Current;
			CollectProcessesByName(Opt.ProcessName, Current);

			for (size_t i = 0; i < Current.Count; i++)
			{
				if (Existing.Contains(Current.Pids[i]))
					continue;

				/* Only a pid that was not there when the watch began counts as the new launch. */
				if (AcceptCandidate(Opt, Current.Pids[i], FoundPath, sizeof(FoundPath)))
				{
					ProcessId = Current.Pids[i];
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
		std::printf("\ntimed out after %d s without seeing '%s'\n", Opt.TimeoutSeconds, Opt.ProcessName);
		std::printf("if it does start, give the launcher more time: [timeout-seconds] or -TimeoutSeconds\n");
		return 3;
	}

	std::printf("\nappeared: pid %lu at +%lu ms%s%s\n",
	            ProcessId, GetTickCount() - StartTick,
	            FoundPath[0] != '\0' ? "\n  image : " : "", FoundPath);
	std::fflush(stdout);

	if (Opt.bProbe)
		PrintAccessProbes(ProcessId);

	/* Refuse to stack a second copy on top of one that is already loaded. */
	bool bModuleQueryable = true;

	if (Opt.DllModuleName != nullptr &&
	    FindModuleInProcess(ProcessId, Opt.DllModuleName, nullptr, &bModuleQueryable))
	{
		std::printf("\n'%s' is already loaded in the target; nothing to do.\n", Opt.DllModuleName);
		std::printf("unload it in the game (F6) or restart the game to inject a fresh copy.\n");
		return 0;
	}

	if (Opt.WaitModule != nullptr)
	{
		std::printf("  waiting for module '%s'...\n", Opt.WaitModule);

		while (GetTickCount() < Deadline)
		{
			if (FindModuleInProcess(ProcessId, Opt.WaitModule, nullptr, &bModuleQueryable))
			{
				std::printf("  module loaded at +%lu ms\n", GetTickCount() - StartTick);
				break;
			}

			if (!bModuleQueryable)
			{
				std::printf("  [!!] module list not readable (protected process); falling back to the delay only\n");
				break;
			}

			if (!IsProcessAlive(ProcessId))
			{
				std::printf("\nthe process exited before the module showed up\n");
				return 1;
			}

			Sleep(2);
		}
	}

	if (Opt.DelayMs > 0)
	{
		std::printf("  holding back %d ms\n", Opt.DelayMs);

		const DWORD DelayStart = GetTickCount();

		while (GetTickCount() - DelayStart < static_cast<DWORD>(Opt.DelayMs))
		{
			if (!IsProcessAlive(ProcessId))
			{
				std::printf("\nthe process exited during the delay\n");
				return 1;
			}

			Sleep(1);
		}
	}

	int Attempts = 0;
	int RetryDelayMs = 1;
	const char* LastFailure = "not attempted";
	DWORD LastError = 0;

	while (GetTickCount() < Deadline)
	{
		if (!IsProcessAlive(ProcessId))
		{
			std::printf("\nthe process exited before the injection landed\n");
			return 1;
		}

		Attempts++;

		const InjectionResult Result = AttemptInjection(ProcessId, Opt.DllPath, Opt.DllModuleName);

		if (Result.bSuccess)
		{
			std::printf("\n  injected on attempt %d at +%lu ms\n", Attempts, GetTickCount() - StartTick);

			if (Result.bModuleListReadable)
				std::printf("  module base 0x%llX\n", Result.ModuleBase);
			else
				std::printf("  module base 0x%08lX (target hides its module list, so this is the low half only)\n",
				            Result.ThreadExit);

			std::printf("\ninjection completed. Dumper-7 opens its own console window there.\n");
			return 0;
		}

		LastFailure = Result.FailingStep;
		LastError = Result.LastError;

		/* The first attempts are reported in full: they say whether the target was simply too young
		   or whether something refused the injection outright. */
		if (!Opt.bQuiet && Attempts <= 5)
			std::printf("  attempt %d at +%lu ms: %s failed (error %lu, thread exit 0x%08lX)\n",
			            Attempts, GetTickCount() - StartTick, Result.FailingStep, Result.LastError, Result.ThreadExit);

		if (!Opt.bQuiet && Attempts % 200 == 0)
			std::printf("  still retrying at +%lu ms: %s (error %lu)\n",
			            GetTickCount() - StartTick, Result.FailingStep, Result.LastError);

		/*
		* Back off rather than hammer. A target that has only just been created needs its loader to
		* finish, which takes hundreds of milliseconds; a protection routine that has not armed yet
		* needs the next attempt immediately. Tight first retries cover the second case, the widening
		* interval covers the first.
		*/
		Sleep(static_cast<DWORD>(RetryDelayMs));

		if (RetryDelayMs < 50)
			RetryDelayMs *= 2;
	}

	std::printf("\ninjection failed after %d attempt(s); last blocking step: %s (error %lu)\n",
	            Attempts, LastFailure, LastError);

	ExplainFailure(LastFailure, LastError);
	return 1;
}
