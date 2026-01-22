#include "logging.h"
#include "functions.h"


#include <iostream>
#include <string>

using namespace std;

FILE* Logging::mainLog;

std::string getCurDateAndTime() {

	W::FILETIME fileTime;
	W::SYSTEMTIME systemTime;
	char buffer[256];

	// _KUSER_SHARED_DATA Structure -> 0x7FFE0000
	fileTime.dwLowDateTime = *(W::ULONG*)(0x7FFE0000 + 0x14); // Read LowPart as unsigned long
	fileTime.dwHighDateTime = *(W::LONG*)(0x7FFE0000 + 0x1c); // Read High1Part as long
	W::FileTimeToSystemTime(&fileTime, &systemTime);

	sprintf(buffer, "%04d%02d%02d%02d%02d%02d%03d",
		systemTime.wYear, systemTime.wMonth, systemTime.wDay,
		systemTime.wHour, systemTime.wMinute, systemTime.wSecond, systemTime.wMilliseconds);

	return string(buffer);

}

VOID Logging::LOGGING_Init() {

	string path = string(LOGPATH);
	W::DWORD current_pid = W::GetCurrentProcessId();

	char log_name[256];
	sprintf(log_name, "%s_%d.log", getCurDateAndTime().c_str(), current_pid);

	mainLog = fopen(path.append(log_name).c_str(), "a"); // LOGNAME

	W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, current_pid);
	if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d\n", current_pid, W::GetLastError());
	else {
		W::CHAR buffer[MAX_PATH] = { 0 };
		W::DWORD bufSize = MAX_PATH;
		if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize)) {

			W::FILETIME createTime, exitTime;
			W::FILETIME kernelTime, userTime;
			W::SYSTEMTIME systemTime = { 0 };

			if (!W::GetProcessTimes(hCurrentProcess, &createTime, &exitTime, &kernelTime, &userTime)) {
				LOG_AR("GetProcessTimes on pid: %d failed with error code: %d", current_pid, W::GetLastError());
			}
			if (!W::FileTimeToSystemTime(&createTime, &systemTime)) {
				LOG_AR("FileTimeToSystemTime on pid: %d failed with error code: %d", current_pid, W::GetLastError());
			}

			LOG_AR("Process info pid: %d name: %s createTime: %04d%02d%02d%02d%02d%02d%03d",
				current_pid, buffer, systemTime.wYear, systemTime.wMonth, systemTime.wDay,
				systemTime.wHour, systemTime.wMinute, systemTime.wSecond, systemTime.wMilliseconds);
		}
		else LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d\n", current_pid, W::GetLastError());
	}

	LOG_AR("Starting analysis...");

	W::HMODULE kernel32_lib = W::LoadLibrary(TEXT("Kernel32.dll"));
	W::HMODULE ntdll_lib = W::LoadLibrary(TEXT("Ntdll.dll"));
	LOG_AR("LoadLibrary_addr: %x %x %x %x %x",
		W::GetProcAddress(kernel32_lib, "LoadLibraryA"), W::GetProcAddress(kernel32_lib, "LoadLibraryW"),
		W::GetProcAddress(kernel32_lib, "LoadLibraryExA"), W::GetProcAddress(kernel32_lib, "LoadLibraryExW"),
		W::GetProcAddress(ntdll_lib, "LdrLoadDll"));
	LOG_AR("GlobalGetAtomName_addr: %x %x",
		W::GetProcAddress(kernel32_lib, "GlobalGetAtomNameA"), W::GetProcAddress(kernel32_lib, "GlobalGetAtomNameW"));

}

VOID Logging::LOGGING_Shutdown() {
	fclose(Logging::mainLog);
}

VOID Logging::logMain(const char* fmt, ...) {

	if (!Logging::mainLog) return; // TODO shall we quit Pin instead?
	va_list args;
	va_start(args, fmt);
	vfprintf(Logging::mainLog, fmt, args);
	va_end(args);

	fflush(Logging::mainLog);

}
