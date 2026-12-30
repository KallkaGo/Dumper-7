/*
* Smallest payload that proves an injection actually landed.
*
* On attach it writes a marker file named after the host pid, so the injector's own report can be
* checked against something the target process did on its own. Nothing else happens: this is for
* verifying the delivery path, not for dumping anything.
*
* Marker: %TEMP%\inject_marker_<pid>.txt
*/

#include <Windows.h>
#include <cstdio>

namespace
{
	DWORD WINAPI WriteMarker(LPVOID)
	{
		char TempPath[MAX_PATH] = {};

		if (GetTempPathA(sizeof(TempPath), TempPath) == 0)
			return 0;

		char MarkerPath[MAX_PATH * 2] = {};
		std::snprintf(MarkerPath, sizeof(MarkerPath), "%sinject_marker_%lu.txt", TempPath, GetCurrentProcessId());

		HANDLE File = CreateFileA(MarkerPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

		if (File == INVALID_HANDLE_VALUE)
			return 0;

		char Payload[128] = {};
		const int Length = std::snprintf(Payload, sizeof(Payload),
		                                 "injected into pid %lu, module base %p\n",
		                                 GetCurrentProcessId(), static_cast<void*>(GetModuleHandleA(nullptr)));

		DWORD Written = 0;
		WriteFile(File, Payload, static_cast<DWORD>(Length), &Written, nullptr);
		CloseHandle(File);

		return 0;
	}
}

BOOL APIENTRY DllMain(HMODULE Module, DWORD Reason, LPVOID)
{
	if (Reason == DLL_PROCESS_ATTACH)
	{
		DisableThreadLibraryCalls(Module);
		CreateThread(nullptr, 0, WriteMarker, nullptr, 0, nullptr);
	}

	return TRUE;
}
