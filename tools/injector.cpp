/*
* Minimal DLL injector with step-by-step diagnostics.
*
* Every stage reports its own GetLastError value, so a refusal (anti-cheat handle protection,
* integrity level mismatch) is identifiable instead of showing up as a generic failure.
*
* Usage: injector.exe <process-name-or-pid> <dll-path>
*        injector.exe --check <process-name-or-pid>      (probe access rights only)
*/

#include <Windows.h>
#include <TlHelp32.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace
{
	/* Local implementation, so the tool does not need shell32/shlobj. */
	bool IsElevated()
	{
		BOOL bMember = FALSE;
		SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
		PSID AdminGroup = nullptr;

		if (AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
		                             0, 0, 0, 0, 0, 0, &AdminGroup))
		{
			CheckTokenMembership(nullptr, AdminGroup, &bMember);
			FreeSid(AdminGroup);
		}

		return bMember != FALSE;
	}

	void Report(const char* const Step, const bool bOk)
	{
		std::printf("  [%s] %-28s %s", bOk ? "ok" : "!!", Step, bOk ? "\n" : "");

		if (!bOk)
			std::printf("GetLastError = %lu\n", GetLastError());
	}

	DWORD FindProcessIdByName(const char* const Name)
	{
		HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

		if (Snapshot == INVALID_HANDLE_VALUE)
			return 0;

		PROCESSENTRY32 Entry = {};
		Entry.dwSize = sizeof(Entry);

		DWORD Found = 0;

		if (Process32First(Snapshot, &Entry))
		{
			do
			{
				if (_stricmp(Entry.szExeFile, Name) == 0)
				{
					Found = Entry.th32ProcessID;
					break;
				}
			} while (Process32Next(Snapshot, &Entry));
		}

		CloseHandle(Snapshot);
		return Found;
	}

	DWORD ResolveTarget(const char* const Argument)
	{
		char* End = nullptr;
		const unsigned long Parsed = std::strtoul(Argument, &End, 10);

		if (End != Argument && *End == '\0' && Parsed != 0)
			return static_cast<DWORD>(Parsed);

		return FindProcessIdByName(Argument);
	}

	void PrintAccessDiagnostics(const DWORD ProcessId)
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

		std::printf("access probe for pid %lu:\n", ProcessId);

		for (const Probe& P : Probes)
		{
			SetLastError(0);
			HANDLE Handle = OpenProcess(P.Access, FALSE, ProcessId);

			if (Handle != nullptr)
			{
				std::printf("  [ok] %s\n", P.Name);
				CloseHandle(Handle);
			}
			else
			{
				std::printf("  [!!] %-36s GetLastError = %lu\n", P.Name, GetLastError());
			}
		}
	}
}

int main(int argc, char** argv)
{
	std::printf("injector: pid=%lu, elevated=%s\n", GetCurrentProcessId(),
	            IsElevated() ? "yes" : "no");

	if (argc < 3)
	{
		std::printf("usage: %s <process-name-or-pid> <dll-path>\n", argv[0]);
		std::printf("       %s --check <process-name-or-pid>\n", argv[0]);
		return 2;
	}

	const bool bCheckOnly = (std::strcmp(argv[1], "--check") == 0);

	const char* const TargetArgument = bCheckOnly ? argv[2] : argv[1];
	const char* const DllPath = bCheckOnly ? nullptr : argv[2];

	const DWORD ProcessId = ResolveTarget(TargetArgument);

	if (ProcessId == 0)
	{
		std::printf("error: process '%s' not found\n", TargetArgument);
		return 3;
	}

	std::printf("target : %s (pid %lu)\n", TargetArgument, ProcessId);
	std::fflush(stdout);

	PrintAccessDiagnostics(ProcessId);

	if (bCheckOnly)
		return 0;

	const size_t PathLength = std::strlen(DllPath) + 1;

	if (PathLength > MAX_PATH)
	{
		std::printf("error: DLL path is too long\n");
		return 3;
	}

	SetLastError(0);
	HANDLE Process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ProcessId);
	Report("OpenProcess(ALL_ACCESS)", Process != nullptr);

	if (Process == nullptr)
	{
		/* Retry with the exact rights the injection needs, in case the broader mask was denied as a whole. */
		SetLastError(0);
		Process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
		                      PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, ProcessId);
		Report("OpenProcess(minimal set)", Process != nullptr);

		if (Process == nullptr)
		{
			std::printf("\nThe target refuses handle access. Anti-cheat handle protection or an integrity\n"
			            "level mismatch is the usual cause. Run this injector elevated and retry.\n");
			return 4;
		}
	}

	SetLastError(0);
	void* RemoteMemory = VirtualAllocEx(Process, nullptr, PathLength, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	Report("VirtualAllocEx", RemoteMemory != nullptr);

	if (RemoteMemory == nullptr)
	{
		CloseHandle(Process);
		return 5;
	}

	SetLastError(0);
	const BOOL bWrote = WriteProcessMemory(Process, RemoteMemory, DllPath, PathLength, nullptr);
	Report("WriteProcessMemory", bWrote != FALSE);

	if (!bWrote)
	{
		VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
		CloseHandle(Process);
		return 5;
	}

	const HMODULE Kernel32 = GetModuleHandleA("kernel32.dll");
	const FARPROC LoadLibraryAddress = GetProcAddress(Kernel32, "LoadLibraryA");

	SetLastError(0);
	HANDLE Thread = CreateRemoteThread(Process, nullptr, 0,
	                                   reinterpret_cast<LPTHREAD_START_ROUTINE>(LoadLibraryAddress),
	                                   RemoteMemory, 0, nullptr);
	Report("CreateRemoteThread", Thread != nullptr);

	if (Thread == nullptr)
	{
		VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
		CloseHandle(Process);
		return 6;
	}

	WaitForSingleObject(Thread, 15000);

	DWORD ModuleHandle = 0;
	GetExitCodeThread(Thread, &ModuleHandle);

	std::printf("  [%s] %-28s module base %s\n",
	            ModuleHandle != 0 ? "ok" : "??",
	            "remote LoadLibrary",
	            ModuleHandle != 0 ? "" : "(no handle returned)");

	if (ModuleHandle != 0)
		std::printf("                         0x%08lX\n", ModuleHandle);

	CloseHandle(Thread);
	VirtualFreeEx(Process, RemoteMemory, 0, MEM_RELEASE);
	CloseHandle(Process);

	std::printf("\ninjection %s. Dumper-7 opens its own console window there.\n",
	            ModuleHandle != 0 ? "completed" : "attempted");

	return ModuleHandle != 0 ? 0 : 7;
}
