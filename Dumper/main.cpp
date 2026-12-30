#include <Windows.h>
#include <iostream>
#include <chrono>
#include <fstream>
#include <exception>

#include "Generators/CppGenerator.h"
#include "Generators/MappingGenerator.h"
#include "Generators/IDAMappingGenerator.h"
#include "Generators/DumpspaceGenerator.h"

#include "Generators/Generator.h"
#include "AesKeys/AesKeys.h"
#include "Encoding/UtfN.hpp"

enum class EFortToastType : uint8
{
    Default                                  = 0,
    Subdued                                  = 1,
    Impactful                                = 2,
    Lock                                     = 3,
    EFortToastType_MAX                       = 4,
};

static int CaptureDumperFault(EXCEPTION_POINTERS* Info, EXCEPTION_RECORD& Fault)
{
	// Copy the record while it is valid. Do the logging outside the exception filter.
	Fault = *Info->ExceptionRecord;
	return EXCEPTION_EXECUTE_HANDLER;
}

static void ReportDumperFault(const EXCEPTION_RECORD& Fault)
{
	const auto Address = reinterpret_cast<uintptr_t>(Fault.ExceptionAddress);
	std::cerr << std::format("Dumper-7: structured exception code=0x{:08x} address=0x{:x}\n", Fault.ExceptionCode, Address);
	if (Fault.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && Fault.NumberParameters >= 2)
	{
		const ULONG_PTR Op = Fault.ExceptionInformation[0];
		const char* Access = Op == 0 ? "read" : Op == 1 ? "write" : Op == 8 ? "execute" : "unknown";
		std::cerr << std::format("  access: {} at 0x{:x}\n", Access, Fault.ExceptionInformation[1]);
	}

	HMODULE Module = nullptr;
	if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		reinterpret_cast<LPCWSTR>(Fault.ExceptionAddress), &Module))
	{
		std::wstring Path(32768, L'\0');
		const DWORD Length = GetModuleFileNameW(Module, Path.data(), static_cast<DWORD>(Path.size()));
		Path.resize(Length);
		std::cerr << std::format("  module: {} +0x{:x}\n", UtfN::WStringToString(Path), Address - reinterpret_cast<uintptr_t>(Module));
	}
}

static void RunOptionalModule()
{
	if (!Settings::Config::bAesKeysEnabled)
		return;

	// Keep the optional module's diagnostics and exception text out of the SDK log.
	GenerationRun::Diagnostics.ConsoleOnly = true;
	try
	{
		AesKeys::CollectAndExport();
	}
	catch (...)
	{
		GenerationRun::Diagnostics.ConsoleOnly = false;
		throw GenerationRun::Failure("optional_module_failed");
	}
	GenerationRun::Diagnostics.ConsoleOnly = false;
}

static void DumpCore(HMODULE Module)
{
	Settings::Config::Load(Module);
	Settings::Config::DelayDumperStart();

	std::cerr << "Started Generation [Dumper-7]!\n";
	auto DumpStartTime = std::chrono::high_resolution_clock::now();

	RunOptionalModule();

	GenerationRun::Enter("engine");
	Generator::InitEngineCore();
	Generator::InitInternal();

	FetchGameNameAndVersion();

	std::cerr << "GameName: " << Settings::Generator::GameName << "\n";
	std::cerr << "GameVersion: " << Settings::Generator::GameVersion << "\n\n";

	GenerationRun::Enter("Cpp");
	Generator::Generate<CppGenerator>();
	GenerationRun::Enter("Mapping");
	Generator::Generate<MappingGenerator>();
	GenerationRun::Enter("IDAMapping");
	Generator::Generate<IDAMappingGenerator>();
	GenerationRun::Enter("Dumpspace");
	Generator::Generate<DumpspaceGenerator>();

	/* Keys supplied after login may only appear while the SDK is being generated. */
	RunOptionalModule();

	GenerationRun::Complete();
	auto DumpFinishTime = std::chrono::high_resolution_clock::now();

	std::chrono::duration<double, std::milli> DumpTime = DumpFinishTime - DumpStartTime;

	std::cerr << "\n\nGenerating SDK took (" << DumpTime.count() << "ms)\n\n\n";

	if (Settings::Debug::bExecuteSDKTestScript)
	{
		/* Executes a python script to test if the SDK compiles correctly. */
		CppGenerator::ExecuteSDKCompilationTestScript();
	}
}

static std::string FailureReason;
static void RunGeneration(HMODULE Module)
{
	FailureReason.clear();
	try
	{
		DumpCore(Module);
	}
	catch (const GenerationRun::Failure& Error) { FailureReason = Error.what(); }
	catch (const std::filesystem::filesystem_error& Error) { FailureReason = "filesystem_" + std::to_string(Error.code().value()); }
	catch (const std::exception& Error) { FailureReason = Error.what(); }
	catch (...) { FailureReason = "unexpected_exception"; }
}

static EXCEPTION_RECORD RunDumpGuarded(HMODULE Module)
{
	EXCEPTION_RECORD Fault{};
	__try { RunGeneration(Module); }
	__except (CaptureDumperFault(GetExceptionInformation(), Fault)) {}
	return Fault;
}

static DWORD Finish(const EXCEPTION_RECORD& Fault)
{
	using namespace GenerationRun;
	try
	{
		if (Fault.ExceptionCode)
		{
			Diagnostics.ConsoleOnly = false;
			FailureReason = std::format("structured_exception_{:x}", Fault.ExceptionCode);
			ReportDumperFault(Fault);
		}

		// The final record is written explicitly, once per destination.
		Diagnostics.Detach();
		if (Lost && FailureReason.empty())
			FailureReason = "log_unavailable";

		std::string Summary;
		do
		{
			const char* Status = !FailureReason.empty() ? "failed" : Warned || Skipped ? "warning" : "success";
			Summary = std::format("status={} last={} written={} skipped={} reason={}", Status, Last, Written, Skipped,
				FailureReason.empty() ? "none" : FailureReason);
		} while (!Lost && LogFile && !WriteRecord(Summary, true));

		CloseLogFile();
		std::cerr << "run=" << Id << " stage=" << Stage << ' ' << Summary << '\n';
		return FailureReason.empty() ? 0 : 1;
	}
	catch (...)
	{
		Diagnostics.Detach();
		CloseLogFile();
		std::cerr << "status=failed reason=final_log\n";
		return 1;
	}
}

DWORD MainThread(HMODULE Module)
{
	AllocConsole();
	FILE* Dummy;
	freopen_s(&Dummy, "CONIN$", "r", stdin);
	freopen_s(&Dummy, "CONOUT$", "w", stderr);
	std::cerr.clear(); // clear internal error flags on cerr after redirect
	std::cerr << std::boolalpha << std::hex;

	std::cerr << "Initializing [Dumper-7]\n";
	const DWORD Result = Finish(RunDumpGuarded(Module));

	if (!Settings::Config::bShouldAutoUnload)
		std::cerr << "\n\nPress F6 to unload\n\n\n";

	while (true)
	{
		if ((GetAsyncKeyState(VK_F6) & 0x8000) != 0 || Settings::Config::bShouldAutoUnload)
		{
			std::cerr << "\nUnloaded [Dumper-7]\n";

			fclose(stderr);
			FreeConsole();

			FreeLibraryAndExitThread(Module, Result);
		}

		Sleep(50);
	}

	return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved)
{
	switch (reason)
	{
	case DLL_PROCESS_ATTACH:
		CreateThread(0, 0, (LPTHREAD_START_ROUTINE)MainThread, hModule, 0, 0);
		break;
	}
	
	return TRUE;
}
