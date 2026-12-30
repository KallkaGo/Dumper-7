/*
* Minimal stand-in for a launcher-spawned game process, used to verify injectors without touching a
* protected title.
*
* It just stays alive and reports its pid. Optionally it loads a module after a delay, which is what
* exercises the injector's --wait-module path: the injector has to sit through the window where the
* process exists but the module does not.
*
* Usage: inject_target.exe [--load-after <ms> <dll-path>] [--lifetime <ms>]
*/

#include <Windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

int main(int argc, char** argv)
{
	const char* LoadModulePath = nullptr;
	int LoadAfterMs = 0;
	int LifetimeMs = 120000;

	for (int i = 1; i < argc; i++)
	{
		if (std::strcmp(argv[i], "--load-after") == 0 && i + 2 < argc)
		{
			LoadAfterMs = std::atoi(argv[i + 1]);
			LoadModulePath = argv[i + 2];
			i += 2;
		}
		else if (std::strcmp(argv[i], "--lifetime") == 0 && i + 1 < argc)
		{
			LifetimeMs = std::atoi(argv[++i]);
		}
	}

	std::printf("inject_target: pid %lu\n", GetCurrentProcessId());
	std::printf("inject_target: main module %p\n", static_cast<void*>(GetModuleHandleA(nullptr)));
	std::fflush(stdout);

	if (LoadModulePath != nullptr)
	{
		std::printf("inject_target: loading %s in %d ms\n", LoadModulePath, LoadAfterMs);
		std::fflush(stdout);

		Sleep(static_cast<DWORD>(LoadAfterMs));

		HMODULE Module = LoadLibraryA(LoadModulePath);

		std::printf("inject_target: delayed LoadLibrary %s (%lu)\n",
		            Module != nullptr ? "ok" : "failed", GetLastError());
		std::fflush(stdout);
	}

	std::printf("inject_target: alive, sleeping\n");
	std::fflush(stdout);

	Sleep(static_cast<DWORD>(LifetimeMs));

	std::printf("inject_target: done\n");
	return 0;
}
