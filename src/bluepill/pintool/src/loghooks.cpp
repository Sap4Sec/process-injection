#pragma once
#include "functions.h"
#include "types.h"
#include "process.h"
#include "helper.h"
#include "HiddenElements.h"
#include "logging.h"
#include "state.h"
#include <string>
#include <iostream>

VOID LogFunctionIfNotSelfByName(ADDRINT esp, W::HANDLE hProcess, const char* name);
VOID LogFunctionByName(ADDRINT esp, const char* name);

/* ============================================================================= */
/* Define macro to check the return address in ESP and check if is program code  */
/* ============================================================================= */
#define CHECK_ESP_RETURN_ADDRESS(esp_pointer) do { \
ADDRINT espValue = *((ADDRINT*) esp_pointer); \
State::globalState* gs = State::getGlobalState(); \
itreenode_t* node = itree_search(gs->dllRangeITree, espValue); \
if(node != NULL) return; \
} while (0)


namespace Functions {
	// TODO make this visible outside
	std::map<const char*, int> apiCallCounts;

	static std::map<std::string, int> fLoggingMap; // other hooks - see loghooks.cpp

	// post-evasive activity
	// main source: malapi.io + custom filtering
	static const char* apiname_only[] = {

		// injection
		"CreateProcessA","CreateProcessW","NtCreateProcess","NtCreateProcessEx","NtCreateUserProcess","CreateProcessWithTokenW",
		"WinExec","ShellExecuteA","ShellExecuteW","ShellExecuteExA","ShellExecuteExW",
		"NtSuspendProcess","NtResumeProcess","QueueUserAPC",
		"CreateThread","NtCreateThread","NtCreateThreadEx",
		"CreateRemoteThread","CreateRemoteThreadEx",
		"NtQueueApcThread","NtQueueApcThreadEx",
		"SetThreadContext","NtSetContextThread",
		"SuspendThread","ResumeThread","NtResumeThread",
		"system","_wsystem",
		"CreateFileMappingA","CreateFileMappingW",
		"LoadLibraryA","LoadLibraryW","LoadLibraryExA","LoadLibraryExW","LdrLoadDll",
		"MapViewOfFile","MapViewOfFileEx",
		//"NtMapViewOfSection","NtUnmapViewOfSection",
		"Toolhelp32ReadProcessMemory", //"ReadProcessMemory","NtReadVirtualMemory",
		//"VirtualAllocEx","VirtualAllocExNuma","NtAllocateVirtualMemory",
		//"WriteProcessMemory","NtWriteVirtualMemory",
		//"VirtualProtectEx","NtProtectVirtualMemory",

		// service
		"ControlService","ControlServiceExA","ControlServiceExW",
		"CreateServiceA","CreateServiceW","DeleteService",
		"OpenSCManagerA","OpenSCManagerW","OpenServiceA","OpenServiceW",
		"StartServiceA","StartServiceW","StartServiceCtrlDispatcherA","StartServiceCtrlDispatcherW",

		// internet
		"accept","bind","WSAStartup","getaddrinfo","socket","connect",
		"FtpPutFileA","FtpPutFileW",
		"gethostbyname","gethostname","inet_addr","send","recv",
		"InternetOpenA","InternetOpenW","InternetConnectA","InternetConnectW","InternetOpenUrlA","InternetOpenUrlW",
		"InternetReadFile","InternetReadFileExA","InternetReadFileExW","InternetWriteFile",
		"HttpOpenRequestA","HttpOpenRequestW","HttpSendRequestA","HttpSendRequestW",
		"URLDownloadToFile","URLDownloadToCacheFile",
		"DnsQuery_A","DnsQuery_W","DnsQuery_Ex",
		"NetShareAdd","WNetAddConnection2A","WNetAddConnection2W",

		// persistency
		"RtlCreateRegistryKey","RtlWriteRegistryValue",
		"RegCreateKeyA","RegCreateKeyW","RegCreateKeyExA","RegCreateKeyExW","NtCreateKey",
		"RegSetKeyValueA","RegSetKeyValueW","RegSetValueExA","RegSetValueExW","NtSetValueKey",
		"MoveFileA","MoveFileW","MoveFileExA","MoveFileExW",
		"CopyFileA","CopyFileW","CopyFileExA","CopyFileExW","CopyFile2",
		"CreateFileA","CreateFileW",
		"CreatePipe","PeekNamedPipe","ConnectNamedPipe",
		"WriteFile","NtWriteFile","SetFileTime",

		// crypto
		"CryptAcquireContextA","CryptAcquireContextW","EncryptFileA","EncryptFileW",
		"CryptEncrypt","CryptDecrypt","CryptCreateHash","CryptHashData","CryptDeriveKey",
		"CryptGetHashParam","CryptSetKeyParam","CryptDestroyKey","CryptGenRandom",
		"DecryptFileA","DecryptFileW","FlushEfsCache",
		"CryptStringToBinary","CryptBinaryToString","CryptReleaseContext","CryptDestroyHash",
		
		// spying
		"CertOpenSystemStoreA","CertOpenSystemStoreW",
		"AttachThreadInput","GetAsyncKeyState","GetClipboardData",
		"GetKeyboardState","GetKeyState","GetRawInputData",
		"MapVirtualKeyA","MapVirtualKeyW","MapVirtualKeyExA","MapVirtualKeyExW",
		"SamIConnect","SamIGetPrivateData","SamQueryInformationUse",
		"SetWindowsHookExA","SetWindowsHookExW","SetWinEventHook",
		"LsaEnumerateLogonSessions","GetKeynameTextA","GetKeynameTextW","WlxLoggedOnSAS",

		// helper
		"EnableExecuteProtectionSupport",
		"FindResourceA","FindResourceW","FindResourceExA","FindResourceExW",
		"IsNTAdmin","LoadResource",
		"SfcTerminateWatcherThread","NetScheduleJobAdd",

		// com
		"CoCreateInstance",
		"DllCanUnloadNow","DllGetClassObject","DllInstall","DllRegisterServer","DllUnregisterServer",
		"OleInitialize"
	};


	typedef struct {
		const char* name;
		uint8_t handle_arg_idx;
	} api_filter_self_t;

	static const api_filter_self_t apinames_if_not_self[] = {
		{ "VirtualAllocEx", 0 },
		{ "VirtualAllocExNuma", 0 },
		{ "NtAllocateVirtualMemory", 0 },
		{ "WriteProcessMemory", 0 },
		{ "NtWriteVirtualMemory", 0 },
		{ "NtMapViewOfSection", 1},
		{ "NtUnmapViewOfSection", 0 },
		{ "ReadProcessMemory", 0 },
		{ "NtReadVirtualMemory", 0 }, 
		{ "VirtualProtectEx", 0 },
		{ "NtProtectVirtualMemory", 0},
	};

	void InitLoggingHooks() {
		// hooks for logging
		for (size_t i = 0; i < sizeof(apiname_only) / sizeof(apiname_only[0]); ++i) {
            fLoggingMap.insert(std::pair<std::string, int>(apiname_only[i], LOG_IOC_APINAME_ONLY));
		}
		for (size_t i = 0; i < sizeof(apinames_if_not_self) / sizeof(apinames_if_not_self[0]); ++i) {
            fLoggingMap.insert(std::pair<std::string, int>(apinames_if_not_self[i].name, LOG_IOC_APINAME_IF_NOT_SELF));
		}
	}

	int lookupArgForAPINotSelf(const char* name) { // static
		for (size_t i = 0; i < sizeof(apinames_if_not_self) / sizeof(apinames_if_not_self[0]); ++i) {
			const api_filter_self_t* item = &apinames_if_not_self[i];			
            if (!strcmp(name, item->name)) return item->handle_arg_idx;
		}
		
		return -1;
	}

	void AddLoggingHooks(IMG img) {
        std::map<std::string, int>::iterator end = fLoggingMap.end();
		for (SEC sec = IMG_SecHead(img); SEC_Valid(sec); sec = SEC_Next(sec)) {
			for (RTN rtn = SEC_RtnHead(sec); RTN_Valid(rtn); rtn = RTN_Next(rtn)) {
				const std::string& rtnName = RTN_Name(rtn);
				std::map<std::string, int>::iterator it = fLoggingMap.find(rtnName);
				if (it == end) continue;
				const char* func_name = it->first.c_str();
				RTN_Open(rtn);
				int handle_idx = -1;
				switch (it->second) {
				case(LOG_IOC_APINAME_ONLY):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)LogFunctionByName,
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;
				case(LOG_IOC_APINAME_IF_NOT_SELF):
					handle_idx = lookupArgForAPINotSelf(func_name);
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)LogFunctionIfNotSelfByName,
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_FUNCARG_ENTRYPOINT_VALUE, handle_idx,
						IARG_PTR, func_name, // todo check api_filter_self_t
						IARG_END);
					break;
				default: break;
				}
				RTN_Close(rtn);

			}
		}
	}
}

/* Special-purpose logging hooks */

VOID LogFunctionIfNotSelfByName(ADDRINT esp, W::HANDLE hProcess, const char* name) {
	if (hProcess == (W::HANDLE)-1) return;
	CHECK_ESP_RETURN_ADDRESS(esp);
	LOG_AR("Post-evasive-api: %s - retaddr: %x pid: %d", name, *(ADDRINT*)esp, PIN_GetPid());
	//if (!Functions::apiCallCounts[name]++) { // only on first invocation
	//}
}

VOID LogFunctionByName(ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);
	LOG_AR("Post-evasive-api: %s - retaddr: %x pid: %d", name, *(ADDRINT*)esp, PIN_GetPid());
	//if (!Functions::apiCallCounts[name]++) { // only on first invocation
	//}
}


#define WBUFSIZE	(2*MAX_PATH*sizeof(wchar_t)+64) // 64 for API name and other stuff
#define SBUFSIZE	(2*MAX_PATH+64)


static VOID LogInvalidArgs(const char* apiname) {
	char buf[64];
	sprintf(buf, "%s with invalid args", apiname);
	LOG_AR("Invalid args: %s", buf);
}