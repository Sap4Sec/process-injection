#include "functions.h"
#include "Helper.h"
#include "HiddenElements.h"
#include "types.h"
#include "state.h"
#include "process.h"

#include <string>
#include <iostream>

using namespace std; // KTM FP

#define MAX_MAC_ADDRESS_SIZE		50
#define MAX_GETPROCADDR_ORDINAL		0x200

/* for when we fill existing fields with random stuff */
#define CHAR_SDI	's'
#define STR_GUI_1A	"W" // TODO duplicate with strdup?
#define STR_GUI_1B	"a"
#define STR_GUI_2	"WantSuppli"

static W::DWORD(WINAPI *pGetWindowThreadProcessId)(W::HWND hWnd, W::LPDWORD lpdwProcessId);

const char netVendor[] = BP_NETVENDOR;
const char fakeProcess[] = BP_FAKEPROCESS;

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
	// Logging for IoC APIs
	void InitLoggingHooks();
	//int lookupArgForAPINotSelf(const char* name);
	void AddLoggingHooks(IMG img);

	// for internal use only
	static std::map<std::string, int> fMap;

	// for apinames_if_not_self hooks
	static std::map<std::string, int> fLoggingMap;

	// this function populates a hook/API map that we inspect during AOT instrumentation
	void Init() {

		fMap.insert(std::pair<std::string, int>("NtDelayExecution", NTDELAYEXEC_INDEX));
		fMap.insert(std::pair<std::string, int>("NtQueryPerformanceCounter", NTQUERYPERF_INDEX));

		fMap.insert(std::pair<std::string, int>("FindFirstFile", GETFIRSTFILE_INDEX));
		fMap.insert(std::pair<std::string, int>("FindFirstFileA", GETFIRSTFILE_INDEX));
		fMap.insert(std::pair<std::string, int>("FindFirstFileW", GETFIRSTFILE_INDEX));

		fMap.insert(std::pair<std::string, int>("FindNextFile", GETFIRSTFILE_INDEX));
		fMap.insert(std::pair<std::string, int>("FindNextFileA", GETFIRSTFILE_INDEX));
		fMap.insert(std::pair<std::string, int>("FindNextFileW", GETFIRSTFILE_INDEX));

		fMap.insert(std::pair<std::string, int>("GetAdaptersInfo", GETADAPTER_INDEX));

		fMap.insert(std::pair<std::string, int>("GetSystemInfo", SYSINFO_INDEX));

		fMap.insert(std::pair<std::string, int>("GetCursorPos", GETCUR_INDEX));

		fMap.insert(std::pair<std::string, int>("getenv", GETENV_INDEX));

		fMap.insert(std::pair<std::string, int>("FindWindow", FINDWINDOW_INDEX));
		fMap.insert(std::pair<std::string, int>("FindWindowW", FINDWINDOW_INDEX));
		fMap.insert(std::pair<std::string, int>("FindWindowA", FINDWINDOW_INDEX));

		fMap.insert(std::pair<std::string, int>("WNetGetProviderName", WGETNET_INDEX));
		fMap.insert(std::pair<std::string, int>("WNetGetProviderNameW", WGETNET_INDEX));
		fMap.insert(std::pair<std::string, int>("WNetGetProviderNameA", WGETNET_INDEX));

		fMap.insert(std::pair<std::string, int>("NtClose", CLOSEH_INDEX)); // syscall was tricky, we hook it from here for now

		fMap.insert(std::pair<std::string, int>("GetKeyboardLayout", KEYB_INDEX));

		fMap.insert(std::pair<std::string, int>("GetPwrCapabilities", POWCAP_INDEX));


		fMap.insert(std::pair<std::string, int>("ChangeServiceConfigW", CHANGSERV_INDEX));

		fMap.insert(std::pair<std::string, int>("InitiateSystemShutdownExW", SHUTD_INDEX));


		fMap.insert(std::pair<std::string, int>("SetupDiGetDeviceRegistryProperty", SETUPDEV_INDEX));
		fMap.insert(std::pair<std::string, int>("SetupDiGetDeviceRegistryPropertyW", SETUPDEV_INDEX));
		fMap.insert(std::pair<std::string, int>("SetupDiGetDeviceRegistryPropertyA", SETUPDEV_INDEX));

		// TODO do we need something for Ex?
		fMap.insert(std::pair<std::string, int>("GetModuleFileName", GETMODULE_INDEX));
		fMap.insert(std::pair<std::string, int>("GetModuleFileNameA", GETMODULE_INDEX));
		fMap.insert(std::pair<std::string, int>("GetModuleFileNameW", GETMODULE_INDEX));


		fMap.insert(std::pair<std::string, int>("K32GetDeviceDriverBaseName", DEVICEBASE_INDEX));
		fMap.insert(std::pair<std::string, int>("K32GetDeviceDriverBaseNameA", DEVICEBASE_INDEX));
		fMap.insert(std::pair<std::string, int>("K32GetDeviceDriverBaseNameW", DEVICEBASE_INDEX));

		fMap.insert(std::pair<std::string, int>("GetWindowText", WINNAME_INDEX));
		fMap.insert(std::pair<std::string, int>("GetWindowTextA", WINNAME_INDEX));
		fMap.insert(std::pair<std::string, int>("GetWindowTextW", WINNAME_INDEX));

		//fMap.insert(std::pair<std::string, int>("LoadLibrary", LOADLIB_INDEX));
		//fMap.insert(std::pair<std::string, int>("LoadLibraryEx", LOADLIB_INDEX));

		fMap.insert(std::pair<std::string, int>("_popen", POPEN_INDEX));
		fMap.insert(std::pair<std::string, int>("_wpopen", POPEN_INDEX));
		fMap.insert(std::pair<std::string, int>("_tpopen", POPEN_INDEX));

		fMap.insert(std::pair<std::string, int>("GetDiskFreeSpaceEx", GETDISKSPACE_INDEX));
		fMap.insert(std::pair<std::string, int>("GetDiskFreeSpaceExW", GETDISKSPACE_INDEX));
		fMap.insert(std::pair<std::string, int>("GetDiskFreeSpaceExA", GETDISKSPACE_INDEX));

		fMap.insert(std::pair<std::string, int>(
			"?Get@CWbemObject@@UAGJPBGJPAUtagVARIANT@@PAJ2@Z",
			WMI_INDEX)
		);

		// timing (TODO most of these are only for logging - PUUUUH)
		fMap.insert(std::pair<std::string, int>("GetTickCount", GETTICKCOUNT_INDEX));
		fMap.insert(std::pair<std::string, int>("SetTimer", SETTIMER_INDEX));
		fMap.insert(std::pair<std::string, int>("WaitForSingleObject", WAITOBJ_INDEX));
		fMap.insert(std::pair<std::string, int>("GetSystemTimeAsFileTime", TIMEASFILE_INDEX));
		fMap.insert(std::pair<std::string, int>("IcmpCreateFile", ICMPFILE_INDEX));
		fMap.insert(std::pair<std::string, int>("IcmpSendEcho", ICMPECHO_INDEX));

		/* DEBUG HOOKS */
#if 0
		fMap.insert(std::pair<std::string, int>("RtlCompareUnicodeString", RTLSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("RtlEqualUnicodeString", RTLSTR_INDEX));

		fMap.insert(std::pair<std::string, int>("wcsstr", WCSSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("wcscmp", WCSCMP_INDEX));
		fMap.insert(std::pair<std::string, int>("wcsncmp", WCSCMP_INDEX));
		fMap.insert(std::pair<std::string, int>("_wcsnicmp", WCSCMP_INDEX));

		fMap.insert(std::pair<std::string, int>("strstr", STRSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("strcmp", STRCMP_INDEX));
		fMap.insert(std::pair<std::string, int>("_strcmpi", STRCMP_INDEX));

		fMap.insert(std::pair<std::string, int>("CompareString", CMPSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("CompareStringA", CMPSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("CompareStringW", CMPSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("CompareStringEx", CMPSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("CompareStringExA", CMPSTR_INDEX));
		fMap.insert(std::pair<std::string, int>("CompareStringExW", CMPSTR_INDEX));
#endif
		/* END OF DEBUG HOOKS */

		/* INJECTION HOOKS */

		fMap.insert(std::pair<std::string, int>("CreateProcessA", CREATEPROCA_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateProcessW", CREATEPROCW_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateProcessAsUserA", CREATEPROCASUSERA_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateProcessAsUserW", CREATEPROCASUSERW_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateProcessWithTokenW", CREATEPROCTOKEN_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateProcessInternalA", CREATEPROCINTERNALA_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateProcessInternalW", CREATEPROCINTERNALW_INDEX));
		fMap.insert(std::pair<std::string, int>("NtCreateProcess", NTCREATEPROC_INDEX));
		fMap.insert(std::pair<std::string, int>("NtCreateProcessEx", NTCREATEPROCEX_INDEX));
		fMap.insert(std::pair<std::string, int>("NtCreateUserProcess", NTCREATEUSERPROC_INDEX));
		fMap.insert(std::pair<std::string, int>("RtlCreateUserProcess", RTLCREATEUSERPROC_INDEX));
		// RtlCreateUserProcessEx [WINDOWS10]
		fMap.insert(std::pair<std::string, int>("WinExec", WINEXEC_INDEX));
		fMap.insert(std::pair<std::string, int>("ShellExecuteA", SHELLEXECUTEA_INDEX));
		fMap.insert(std::pair<std::string, int>("ShellExecuteW", SHELLEXECUTEW_INDEX));
		fMap.insert(std::pair<std::string, int>("ShellExecuteExA", SHELLEXECUTEEXA_INDEX));
		fMap.insert(std::pair<std::string, int>("ShellExecuteExW", SHELLEXECUTEEXW_INDEX));
		fMap.insert(std::pair<std::string, int>("OpenProcess", OPENPROC_INDEX));
		fMap.insert(std::pair<std::string, int>("NtOpenProcess", NTOPENPROC_INDEX));
		fMap.insert(std::pair<std::string, int>("OpenThread", OPENTHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("NtOpenThread", NTOPENTHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("VirtualAllocEx", VIRTUALALLOCEX_INDEX));
		fMap.insert(std::pair<std::string, int>("VirtualAllocExNuma", VIRTUALALLOCEX_INDEX));
		fMap.insert(std::pair<std::string, int>("NtAllocateVirtualMemory", NTALLOCVIRTUALMEM_INDEX));
		// NtAllocateVirtualMemoryEx [NO WINDOWS7]
		// VirtualAlloc2 [WINDOWS10]
		// VirtualAlloc2FromApp [WINDOWS10]
		fMap.insert(std::pair<std::string, int>("VirtualProtectEx", VIRTUALPROTECTEX_INDEX));
		fMap.insert(std::pair<std::string, int>("NtProtectVirtualMemory", NTPROTECTVIRTUALMEM_INDEX));
		fMap.insert(std::pair<std::string, int>("ReadProcessMemory", READPROCMEM_INDEX));
		fMap.insert(std::pair<std::string, int>("Toolhelp32ReadProcessMemory", TOOLREADPROCMEM_INDEX));
		fMap.insert(std::pair<std::string, int>("NtReadVirtualMemory", NTREADPROCMEM_INDEX));
		// NtReadVirtualMemoryEx [WINDOWS10]
		fMap.insert(std::pair<std::string, int>("WriteProcessMemory", WRITEPROCMEM_INDEX));
		fMap.insert(std::pair<std::string, int>("NtWriteVirtualMemory", NTWRITEVIRTUALMEM_INDEX));
		fMap.insert(std::pair<std::string, int>("NtCreateSection", NTCREATESEC_INDEX));
		fMap.insert(std::pair<std::string, int>("NtMapViewOfSection", NTMAPVIEWSEC_INDEX));
		// NtMapViewOfSectionEx [WINDOWS7]
		fMap.insert(std::pair<std::string, int>("NtUnmapViewOfSection", NTUNMAPVIEWSEC_INDEX));
		// NtUnmapViewOfSectionEx [WINDOWS7]
		fMap.insert(std::pair<std::string, int>("CreateFileMappingA", CREATEFILEMAPPING_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateFileMappingW", CREATEFILEMAPPING_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateFileMappingNumaA", CREATEFILEMAPPING_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateFileMappingNumaW", CREATEFILEMAPPING_INDEX));
		// CreateFileMappingFromApp [WINDOWS8]
		// CreateFileMapping2 [WINDOWS10]
		fMap.insert(std::pair<std::string, int>("OpenFileMappingA", CREATEFILEMAPPING_INDEX));
		fMap.insert(std::pair<std::string, int>("OpenFileMappingW", CREATEFILEMAPPING_INDEX));
		fMap.insert(std::pair<std::string, int>("MapViewOfFile", MAPVIEWFILE_INDEX));
		// MapViewOfFileFromApp [WINDOWS8]
		// MapViewOfFile2 [WINDOWS10]
		// MapViewOfFile3 [WINDOWS10]
		// MapViewOfFile3FromApp [WINDOWS10]
		fMap.insert(std::pair<std::string, int>("MapViewOfFileEx", MAPVIEWFILE_INDEX));
		fMap.insert(std::pair<std::string, int>("MapViewOfFileExNuma", MAPVIEWFILE_INDEX));
		// MapViewOfFileNuma2 [WINDOWS10]
		fMap.insert(std::pair<std::string, int>("CreateRemoteThread", CREATEREMOTETHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("CreateRemoteThreadEx", CREATEREMOTETHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("NtCreateThreadEx", NTCREATETHREADEX_INDEX));
		fMap.insert(std::pair<std::string, int>("RtlCreateUserThread", RTLCREATEUSERTHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("QueueUserAPC", QUEUEAPC_INDEX));
		// QueueUserAPC2 [WINDOWS11]
		fMap.insert(std::pair<std::string, int>("NtQueueApcThread", NTQUEUEAPC_INDEX));
		fMap.insert(std::pair<std::string, int>("NtQueueApcThreadEx", NTQUEUEAPCEX_INDEX));
		// NtQueueApcThreadEx2 [WINDOWS10]
		fMap.insert(std::pair<std::string, int>("GetThreadContext", CONTEXT_INDEX));
		fMap.insert(std::pair<std::string, int>("SetThreadContext", CONTEXT_INDEX));
		fMap.insert(std::pair<std::string, int>("NtGetContextThread", NTCONTEXT_INDEX));
		fMap.insert(std::pair<std::string, int>("NtSetContextThread", NTCONTEXT_INDEX));
		fMap.insert(std::pair<std::string, int>("SuspendThread", SUSPENDTHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("NtSuspendThread", NTSUSPENDTHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("ResumeThread", RESUMETHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("NtResumeThread", NTRESUMETHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("NtAlertResumeThread", NTRESUMETHREAD_INDEX));
		fMap.insert(std::pair<std::string, int>("LoadLibraryA", LOADLIBA_INDEX));
		fMap.insert(std::pair<std::string, int>("LoadLibraryExA", LOADLIBA_INDEX));
		fMap.insert(std::pair<std::string, int>("LoadLibraryW", LOADLIBW_INDEX));
		fMap.insert(std::pair<std::string, int>("LoadLibraryExW", LOADLIBW_INDEX));
		fMap.insert(std::pair<std::string, int>("LdrLoadDll", LDRLOADDLL_INDEX));
		fMap.insert(std::pair<std::string, int>("SetWindowsHookExA", SETWINDOWSHOOK_INDEX));
		fMap.insert(std::pair<std::string, int>("SetWindowsHookExW", SETWINDOWSHOOK_INDEX));
		fMap.insert(std::pair<std::string, int>("GlobalAddAtomA", ADDATOMA_INDEX));
		fMap.insert(std::pair<std::string, int>("GlobalAddAtomW", ADDATOMW_INDEX));
		// GlobalAddAtomExA [NO WINDOWS7]
		// GlobalAddAtomExW [NO WINDOWS7]
		fMap.insert(std::pair<std::string, int>("NtAddAtom", NTADDATOM_INDEX));
		// NtAddAtomEx [NO WINDOWS7]
		fMap.insert(std::pair<std::string, int>("FindWindowA", FINDWINDOWA_IDX));
		fMap.insert(std::pair<std::string, int>("FindWindowW", FINDWINDOWW_IDX));
		fMap.insert(std::pair<std::string, int>("FindWindowExA", FINDWINDOWEXA_IDX));
		fMap.insert(std::pair<std::string, int>("FindWindowExW", FINDWINDOWEXW_IDX));
		fMap.insert(std::pair<std::string, int>("SetWindowLongA", SETWINDOWLONG_IDX));
		fMap.insert(std::pair<std::string, int>("SetWindowLongW", SETWINDOWLONG_IDX));
		fMap.insert(std::pair<std::string, int>("SetWindowLongPtrA", SETWINDOWLONGPTR_IDX));
		fMap.insert(std::pair<std::string, int>("SetWindowLongPtrW", SETWINDOWLONGPTR_IDX));
		fMap.insert(std::pair<std::string, int>("SendNotifyMessageA", SENDNOTIFYMESSAGE_IDX));
		fMap.insert(std::pair<std::string, int>("SendNotifyMessageW", SENDNOTIFYMESSAGE_IDX));
		fMap.insert(std::pair<std::string, int>("RegCreateKeyA", REGOPENKEYA_IDX));
		fMap.insert(std::pair<std::string, int>("RegOpenKeyA", REGOPENKEYA_IDX));
		fMap.insert(std::pair<std::string, int>("RegCreateKeyExA", REGCREATEKEYEXA_IDX));
		fMap.insert(std::pair<std::string, int>("RegOpenKeyExA", REGOPENKEYEXA_IDX));
		fMap.insert(std::pair<std::string, int>("RegCreateKeyW", REGOPENKEYW_IDX));
		fMap.insert(std::pair<std::string, int>("RegOpenKeyW", REGOPENKEYW_IDX));
		fMap.insert(std::pair<std::string, int>("RegCreateKeyExW", REGCREATEKEYEXW_IDX));
		fMap.insert(std::pair<std::string, int>("RegOpenKeyExW", REGOPENKEYEXW_IDX));
		fMap.insert(std::pair<std::string, int>("NtCreateKey", NTCREATEKEY_IDX));
		fMap.insert(std::pair<std::string, int>("NtOpenKey", NTCREATEKEY_IDX));
		fMap.insert(std::pair<std::string, int>("NtOpenKeyEx", NTCREATEKEY_IDX));
		fMap.insert(std::pair<std::string, int>("RegSetKeyValueA", REGSETKEYVALUEA_IDX));
		fMap.insert(std::pair<std::string, int>("RegSetValueExA", REGSETKEYVALUEEXA_IDX));
		fMap.insert(std::pair<std::string, int>("RegSetKeyValueW", REGSETKEYVALUEW_IDX));
		fMap.insert(std::pair<std::string, int>("RegSetValueExW", REGSETKEYVALUEEXW_IDX));
		fMap.insert(std::pair<std::string, int>("NtSetValueKey", NTSETVALUEKEY_IDX));
		fMap.insert(std::pair<std::string, int>("NtSetInformationKey", NTSETINFORMATIONKEY_IDX));
		fMap.insert(std::pair<std::string, int>("WriteFile", WRITEFILE_IDX));
		fMap.insert(std::pair<std::string, int>("WriteFileEx", WRITEFILE_IDX));
		fMap.insert(std::pair<std::string, int>("NtWriteFile", NTWRITEFILE_IDX));
		fMap.insert(std::pair<std::string, int>("CreateTransaction", EXOTICINJECTION_IDX));
		fMap.insert(std::pair<std::string, int>("NtCreateTransaction", EXOTICINJECTION_IDX));
		fMap.insert(std::pair<std::string, int>("CreateFileTransactedA", EXOTICINJECTION_IDX));
		fMap.insert(std::pair<std::string, int>("CreateFileTransactedW", EXOTICINJECTION_IDX));
		fMap.insert(std::pair<std::string, int>("RollbackTransaction", EXOTICINJECTION_IDX));
		fMap.insert(std::pair<std::string, int>("NtRollbackTransaction", EXOTICINJECTION_IDX));

		/* END OF INJECTION HOOKS */

	}

	//scan the image and try to hook any found function specified in the map
	void AddHooks(IMG img) {

		// iterate over functions that we want to hook/replace
		for (std::map<string, int>::iterator it = fMap.begin(),
			end = fMap.end(); it != end; ++it) {
			const char* func_name = it->first.c_str();
			RTN rtn = RTN_FindByName(img, func_name); // get pointer to the function
			if (rtn != RTN_Invalid()) {
				int index = it->second;
				RTN_Open(rtn); 	// TODO add PIN_LockClient?

				int handle_idx = -1;
				switch (index) {

				case(GETADAPTER_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetAdaptersInfoHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetAdaptersInfoHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE,
						IARG_END);
					break;

				case(FINDWINDOW_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)FindWindowHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					break;

				case(WGETNET_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)WNetGetProviderNameHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)WNetGetProviderNameHookExit,
						IARG_END);
					break;

				case(GETTICKCOUNT_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)timeLogHook,
						IARG_RETURN_IP,
						IARG_PTR, "GetTickCnt",
						IARG_END); // log GetTickCount
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetTickCountHook, IARG_FUNCRET_EXITPOINT_REFERENCE,
						IARG_END);
					break;

				case(SETTIMER_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)timeLogHook,
						IARG_RETURN_IP,
						IARG_PTR, "SetTimer",
						IARG_END); // log SetTimer
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SetTimerHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 2,
						IARG_END);
					break;

				case(WAITOBJ_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)timeLogHook,
						IARG_RETURN_IP,
						IARG_PTR, "WFSO",
						IARG_END); // log WaitForSingleObject
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)WaitForSingleObjectHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					break;

				case(ICMPFILE_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)timeLogHook,
						IARG_RETURN_IP,
						IARG_PTR, "IcmpCrtF",
						IARG_END); // log IcmpCreateFile
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)IcmpCreateFileEntryHook,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)IcmpCreateFileExitHook,
						IARG_END);
					break;

				case(ICMPECHO_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)timeLogHook,
						IARG_RETURN_IP,
						IARG_PTR, "IcmpSndE",
						IARG_END); // log IcmpSendEcho
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)IcmpSendEchoHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 7,
						IARG_END);
					break;

				case(GETDISKSPACE_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetDiskFreeSpaceHookEntry,
						IARG_RETURN_IP,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 2,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 3,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetDiskFreeSpaceHookExit,
						IARG_END);
					break;

				case(GETFIRSTFILE_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)FindFirstFileHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_END);
					break;

				case(TIMEASFILE_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)logGetSystemTimeAsFileTime,
						IARG_RETURN_IP,
						IARG_END);
					break;

				case(POPEN_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)_popenHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_END);
					break;

				case(GETENV_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetEnvHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_END);
					break;

				case(DEVICEBASE_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetDeviceDriverBaseNameHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetDeviceDriverBaseNameHookExit,
						IARG_END);
					break;

				case(WINNAME_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetWindowTextHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetWindowTextHookExit,
						IARG_END);
					break;

				case(GETMODULE_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetModuleFileNameHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetModuleFileNameHookExit,
						IARG_END);
					break;

				case(SETUPDEV_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SetupDiGetDeviceRegistryPropertyHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 4,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)SetupDiGetDeviceRegistryPropertyHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE,
						IARG_END);
					break;

				case(CLOSEH_INDEX):
					if (_debugger) {
						RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CloseHandleHookEntry,
							IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
							IARG_END);
						RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CloseHandleHookExit,
							IARG_FUNCRET_EXITPOINT_REFERENCE,
							IARG_END);
					}
					break;

				case(GETCUR_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetCursorPosHookEntry,
						IARG_RETURN_IP,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetCursorPosHookExit,
						IARG_END);
					break;

				case(KEYB_INDEX):
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetKeyboardLayoutHookExit,
						IARG_FUNCRET_EXITPOINT_REFERENCE,
						IARG_END);
					break;

				case(SYSINFO_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetSystemInfoHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetSystemInfoHookExit,
						IARG_END);
					break;

				case(POWCAP_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GetPwrCapabilitiesHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GetPwrCapabilitiesHookExit,
						IARG_END);
					break;

				case(WMI_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)WMIQueryHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 3,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)WMIQueryHookExit,
						IARG_END);
					break;

				case(CHANGSERV_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ChangeServiceConfigWHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_END);
					break;

				case(SHUTD_INDEX):
					RTN_Replace(rtn, (AFUNPTR)InitiateSystemShutdownExWHook);
					break;


				/****************** DEBUG HOOK **************/

				case(CMPSTR_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CompareStringHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 2,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 4,
						IARG_END);
					break;

				case(RTLSTR_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RtlCompareUnicodeStringHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					break;

				case(WCSSTR_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)wcsstrHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					break;

				case(WCSCMP_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)wcscmpHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					break;

				case(STRSTR_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)strstrHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					break;

				case(STRCMP_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)strcmpHook,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 1,
						IARG_END);
					break;

				// log syscalls for timing artifacts
				case(NTDELAYEXEC_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)timeLogHook,
						IARG_RETURN_IP,
						IARG_PTR, "NtDelayEx",
						IARG_END); //NtDelayExecuton
					break;

				case(NTQUERYPERF_INDEX):
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)timeLogHook,
						IARG_RETURN_IP,
						IARG_PTR, "NtQPerfC",
						IARG_END); // NtQueryPerformanceCounter
					break;

				/****************** INJECTION HOOKS **************/

				case(CREATEPROCA_INDEX): // CreateProcessA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateProcessAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //lpApplicationName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 5, //dwCreationFlags
						IARG_FUNCARG_ENTRYPOINT_VALUE, 9, //lpProcessInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateProcessAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEPROCW_INDEX): // CreateProcessW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateProcessWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //lpApplicationName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 5, //dwCreationFlags
						IARG_FUNCARG_ENTRYPOINT_VALUE, 9, //lpProcessInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateProcessWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEPROCASUSERA_INDEX): // CreateProcessAsUserA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateProcessAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpApplicationName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 6, //dwCreationFlags
						IARG_FUNCARG_ENTRYPOINT_VALUE, 10, //lpProcessInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateProcessAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEPROCASUSERW_INDEX): // CreateProcessAsUserW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateProcessWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpApplicationName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 6, //dwCreationFlags
						IARG_FUNCARG_ENTRYPOINT_VALUE, 10, //lpProcessInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateProcessWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEPROCTOKEN_INDEX): // CreateProcessWithTokenW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateProcessWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //lpApplicationName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //dwCreationFlags
						IARG_FUNCARG_ENTRYPOINT_VALUE, 8, //lpProcessInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateProcessWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEPROCINTERNALA_INDEX): // CreateProcessInternalA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateProcessAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpApplicationName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 6, //dwCreationFlags
						IARG_FUNCARG_ENTRYPOINT_VALUE, 10, //lpProcessInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateProcessAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEPROCINTERNALW_INDEX): // CreateProcessInternalW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateProcessWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpApplicationName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 6, //dwCreationFlags
						IARG_FUNCARG_ENTRYPOINT_VALUE, 10, //lpProcessInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateProcessWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTCREATEPROC_INDEX): // NtCreateProcess
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtCreateProcessHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtCreateProcessHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTCREATEPROCEX_INDEX): // NtCreateProcessEx
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtCreateProcessExHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //Flags
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtCreateProcessExHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTCREATEUSERPROC_INDEX): // NtCreateUserProcess
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtCreateProcessExHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 6, //Flags
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtCreateProcessExHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(RTLCREATEUSERPROC_INDEX): // RtlCreateUserProcess
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RtlCreateUserProcessHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 9, //ProcessInformation 
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RtlCreateUserProcessHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(WINEXEC_INDEX): // WinExec
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)WinExecHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //lpCmdLine
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)WinExecHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SHELLEXECUTEA_INDEX): // ShellExecuteA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ShellExecuteAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpOperation
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //lpFile
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //lpParameters
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //lpDirectory
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)ShellExecuteAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SHELLEXECUTEW_INDEX): // ShellExecuteW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ShellExecuteWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpOperation
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //lpFile
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //lpParameters
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //lpDirectory
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)ShellExecuteWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SHELLEXECUTEEXA_INDEX): // ShellExecuteExA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ShellExecuteExAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //pExecInfo
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)ShellExecuteExAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SHELLEXECUTEEXW_INDEX): // ShellExecuteExW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ShellExecuteExWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //pExecInfo
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)ShellExecuteExWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(OPENPROC_INDEX): // OpenProcess
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)OpenProcHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //dwDesiredAccess
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)OpenProcHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv = ProcessHandle
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTOPENPROC_INDEX): // NtOpenProcess
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtOpenProcHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //DesiredAccess
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtOpenProcHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(OPENTHREAD_INDEX): // OpenThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)OpenThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //dwDesiredAccess
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //dwThreadId
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)OpenThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv = ThreadHandle
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTOPENTHREAD_INDEX): // NtOpenThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtOpenThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ThreadHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //DesiredAccess
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtOpenThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(VIRTUALALLOCEX_INDEX): // VirtualAllocEx/ExNuma
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)VirtualAllocExHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hProcess
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //dwSize
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)VirtualAllocExHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv = BaseAddress
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTALLOCVIRTUALMEM_INDEX): // NtAllocateVirtualMemory
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtAllocVirtualMemHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //BaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //RegionSize
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtAllocVirtualMemHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(VIRTUALPROTECTEX_INDEX): // VirtualProtectEx
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)VirtualProtectExHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hProcess
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //dwSize
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //flNewProtect
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)VirtualProtectExHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTPROTECTVIRTUALMEM_INDEX): // NtProtectVirtualMemory
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtProtectVirtualMemoryEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //BaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //NumberOfBytesToProtect
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //NewAccessProtection
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtProtectVirtualMemoryExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(READPROCMEM_INDEX): // ReadProcessMemory
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ReadProcessMemoryHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hProcess
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpBaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //nSize
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //lpNumberOfBytesRead
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)ReadProcessMemoryHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(TOOLREADPROCMEM_INDEX): // Toolhelp32ReadProcessMemory
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)Toolhelp32ReadProcessMemoryHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //th32ProcessID
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpBaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //cbRead
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //lpNumberOfBytesRead
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)Toolhelp32ReadProcessMemoryHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTREADPROCMEM_INDEX): // NtReadVirtualMemory
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtReadVirtualMemoryHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //BaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //NumberOfBytesToRead
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //NumberOfBytesReaded
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtReadVirtualMemoryHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(WRITEPROCMEM_INDEX): // WriteProcessMemory
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)WriteProcessMemoryHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hProcess
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpBaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //nSize
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //lpNumberOfBytesWritten
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)WriteProcessMemoryHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTWRITEVIRTUALMEM_INDEX): // NtWriteVirtualMemory
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtWriteVirtualMemoryHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //BaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //NumberOfBytesToWrite
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //NumberOfBytesWritten
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtWriteVirtualMemoryHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTCREATESEC_INDEX): // NtCreateSection
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtCreateSectionHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //SectionHandle
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtCreateSectionHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTMAPVIEWSEC_INDEX): // NtMapViewOfSection
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtMapViewOfSectionHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //SectionHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //BaseAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 6, //ViewSize
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtMapViewOfSectionHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTUNMAPVIEWSEC_INDEX): // NtUnmapViewOfSection
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtUnmapViewOfSectionHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //BaseAddress
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtUnmapViewOfSectionHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEFILEMAPPING_INDEX): // CreateFileMappingA/W/NumaA/NumaW, OpenFileMappingA/W
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateFileMappingHook,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(MAPVIEWFILE_INDEX): // MapViewOfFile/Ex/ExNuma
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)MapViewOfFileHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hFileMappingObject
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)MapViewOfFileHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CREATEREMOTETHREAD_INDEX): //CreateRemotethread/Ex
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateRemoteThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hProcess
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //lpStartAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //lpParameter
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)CreateRemoteThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTCREATETHREADEX_INDEX): //NtCreateThreadEx
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)CreateRemoteThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //lpStartAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 5, //lpParameter
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtCreateRemoteThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(RTLCREATEUSERTHREAD_INDEX): //RtlCreateUserThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RtlCreateUserThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ProcessHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 6, //StartAddress
						IARG_FUNCARG_ENTRYPOINT_VALUE, 7, //StartParameter
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RtlCreateUserThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(QUEUEAPC_INDEX): // QueueUserAPC
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)QueueUserAPCHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //pfnAPC
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //hThread
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //dwData
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)QueueUserAPCHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTQUEUEAPC_INDEX): // NtQueueApcThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtQueueAPCHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ThreadHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //ApcRoutine
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //ApcRoutineContext 
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtQueueAPCHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTQUEUEAPCEX_INDEX): // NtQueueApcThreadEx
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtQueueAPCHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ThreadHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //ApcRoutine 
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //NormalContext 
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtQueueAPCHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(CONTEXT_INDEX): // GetThreadContext, SetThreadContext
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ContextHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hThread
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpContext
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)ContextHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTCONTEXT_INDEX): // NtGetContextThread, NtSetContextThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ContextHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ThreadHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //Context
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtContextHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SUSPENDTHREAD_INDEX): // SuspendThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SuspendThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hThread
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)SuspendThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTSUSPENDTHREAD_INDEX): // NtSuspendThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SuspendThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ThreadHandle
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtSuspendThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(RESUMETHREAD_INDEX): // ResumeThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ResumeThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hThread
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)ResumeThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTRESUMETHREAD_INDEX): // NtResumeThread, NtAlertResumeThread
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ResumeThreadHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //ThreadHandle
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtResumeThreadHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(LOADLIBA_INDEX): // LoadLibraryA/ExA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)LoadLibraryAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0, //lpLibFileName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)LoadLibraryAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(LOADLIBW_INDEX): // LoadLibraryW/ExW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)LoadLibraryWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0, //lpLibFileName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)LoadLibraryWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(LDRLOADDLL_INDEX): // LdrLoadDll
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)LdrLoadDllHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 2, //ModuleFileName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 3, //ModuleHandle
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)LdrLoadDllHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SETWINDOWSHOOK_INDEX): // SetWindowsHookExA/ExW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SetWindowsHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //idHook
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpfn
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //hmod
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)SetWindowsHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(ADDATOMA_INDEX): // GlobalAddAtomA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GlobalAddAtomAEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //lpString
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GlobalAddAtomAExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv = atom
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(ADDATOMW_INDEX): // GlobalAddAtomW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)GlobalAddAtomWEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //lpString
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)GlobalAddAtomWExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv = atom
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTADDATOM_INDEX): // NtAddAtom
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtAddAtomHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //AtomName
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //Atom
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtAddAtomHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(FINDWINDOWA_IDX): // FindWindowA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)FindWindowAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0, //lpClassName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)FindWindowAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(FINDWINDOWW_IDX): // FindWindowW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)FindWindowWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 0, //lpClassName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)FindWindowWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(FINDWINDOWEXA_IDX): // FindWindowExA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)FindWindowAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 2, //lpszClass
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)FindWindowAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(FINDWINDOWEXW_IDX): // FindWindowExW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)FindWindowWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_REFERENCE, 2, //lpszClass
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)FindWindowWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SETWINDOWLONG_IDX): // SetWindowLongA/W
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SetWindowLongHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hWnd
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //dwNewLong
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)SetWindowLongHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(SETWINDOWLONGPTR_IDX): // SetWindowLongPtrA/W
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SetWindowLongPtrHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hWnd
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //dwNewLong
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)SetWindowLongPtrHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;
				
				case(SENDNOTIFYMESSAGE_IDX): // SendNotifyMessageA/W
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)SendNotifyMessageHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hWnd
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)SendNotifyMessageHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGOPENKEYA_IDX): // RegCreateKeyA, RegOpenKeyA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegOpenKeyAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpSubKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //phkResult
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegOpenKeyAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGCREATEKEYEXA_IDX): // RegCreateKeyExA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegOpenKeyAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpSubKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 7, //phkResult
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegOpenKeyAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGOPENKEYEXA_IDX): // RegOpenKeyExA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegOpenKeyAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpSubKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //phkResult
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegOpenKeyAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGOPENKEYW_IDX): // RegCreateKeyW, RegOpenKeyW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegOpenKeyWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpSubKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //phkResult
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegOpenKeyWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGCREATEKEYEXW_IDX): // RegCreateKeyExW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegOpenKeyWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpSubKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 7, //phkResult
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegOpenKeyWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGOPENKEYEXW_IDX): // RegOpenKeyExW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegOpenKeyWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpSubKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 4, //phkResult
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegOpenKeyWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTCREATEKEY_IDX): // NtOpenKey, NtOpenKeyEx, NtCreateKey
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtOpenKeyHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //KeyHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //ObjectAttributes
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtOpenKeyHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGSETKEYVALUEA_IDX): // RegSetKeyValueA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegSetValueAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //lpValueName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegSetValueAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGSETKEYVALUEEXA_IDX): // RegSetValueExA
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegSetValueAHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpValueName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegSetValueAHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGSETKEYVALUEW_IDX): // RegSetKeyValueW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegSetValueWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //lpValueName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegSetValueWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(REGSETKEYVALUEEXW_IDX): // RegSetValueExW
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RegSetValueWHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hKey
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //lpValueName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RegSetValueWHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTSETVALUEKEY_IDX): // NtSetValueKey
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtSetValueKeyHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //KeyHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 1, //ValueName
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtSetValueKeyHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTSETINFORMATIONKEY_IDX): // NtSetInformationKey
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)NtSetInformationKeyHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //KeyHandle
						IARG_FUNCARG_ENTRYPOINT_VALUE, 2, //KeySetInformation
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtSetInformationKeyHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(WRITEFILE_IDX): // WriteFile/Ex
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)WriteFileHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hFile
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)WriteFileHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(NTWRITEFILE_IDX): // NtWriteFile
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)WriteFileHookEntry,
						IARG_FUNCARG_ENTRYPOINT_VALUE, 0, //hFile
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)NtWriteFileHookExit,
						IARG_FUNCRET_EXITPOINT_VALUE, //rv
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;

				case(EXOTICINJECTION_IDX): // CreateTransaction, NtCreateTransaction, CreateFileTransactedA/W,
										   // RollbackTransaction, NtRollbackTransaction
					RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)ExoticInjectionHook,
						IARG_REG_VALUE, REG_STACK_PTR,
						IARG_PTR, func_name,
						IARG_END);
					break;
				}
				RTN_Close(rtn);
			}
		}
	}

} /*** END OF Functions NAMESPACE ***/


/*** HOOKS begin here ***/

VOID GetAdaptersInfoHookEntry(PIP_ADAPTER_INFO *adapInfo, W::PULONG *size) {

	ACTIVE_HOOK(EN_GetAdaptersInfo);

	LOG_AR("[GetAdaptersInfo] - MAC address check");
	
	FetchHookTLS;
	State::hookEntryArgsTLS::getAdaptersInfo *pc = &in->_getAdaptersInfo;
	pc->macStruct = *adapInfo;
	pc->macSizeStruct = *size;
	pc->macSizeStructInitial = **size;	

}

VOID GetAdaptersInfoHookExit(ADDRINT ret) {

	ACTIVE_HOOK(EN_GetAdaptersInfo);

	FetchHookTLS;
	State::hookEntryArgsTLS::getAdaptersInfo *pc = &in->_getAdaptersInfo;
	PIP_ADAPTER_INFO adapInfo = pc->macStruct;
	W::PULONG size = pc->macSizeStruct;
	W::ULONG preSize = pc->macSizeStructInitial;

	if (ret != 0 || preSize == 0 || preSize < *size || adapInfo->AddressLength == 0)
		return;
	
	while (adapInfo != nullptr) {

		if (adapInfo->AddressLength > MAX_MAC_ADDRESS_SIZE) return; //FP: avoid vmprotect 3.2 memory corrupt
		if (adapInfo->AddressLength == 6 && (!memcmp("\x08\x00\x27", adapInfo->Address, 3) ||
			!memcmp("\x00\x05\x69", adapInfo->Address, 3) || !memcmp("\x00\x0c\x29", adapInfo->Address, 3) ||
			!memcmp("\x00\x1c\x14", adapInfo->Address, 3) || !memcmp("\x00\x50\x56", adapInfo->Address, 3))) {
			memcpy(adapInfo->Address, BP_MAC_VENDOR, 3); // patch with dummy MAC
			break;
		}
		adapInfo = adapInfo->Next;
	}
	
}

VOID FindWindowHook(W::LPCTSTR* path1, W::LPCTSTR* path2) {

	ACTIVE_HOOK(EN_FindWindow);

	char value[PATH_BUFSIZE] = { 0 };
	if (path1 != NULL && *path1 != NULL && (char*)*path1 != "") {	
		GET_STR_TO_UPPER((char*)*path1, value, PATH_BUFSIZE);

		if (HiddenElements::shouldHideWindowStr(value)) {
			//LOG_EVASION("[FindWindow] - %s", value);
			*path1 = STR_GUI_1A;
			return;
		}

		memset(value, 0, sizeof(value));
		GET_WSTR_TO_UPPER(*path1, value, PATH_BUFSIZE);

		if (HiddenElements::shouldHideWindowStr(value)) {
			//LOG_EVASION("[FindWindow] - %s", value);
			//W::LPCTSTR a = "a";
			//*path1 = a;
			*path1 = STR_GUI_1B;
			return;
		}
	}

	// test on path2
	if (!(path2 != NULL && *path2 != NULL && (char*)*path2 != "")) return;
	
	memset(value, 0, sizeof(value));
	GET_STR_TO_UPPER((char*)*path2, value, PATH_BUFSIZE);

	if (HiddenElements::shouldHideWindowStr(value)) goto FIX2;

	memset(value, 0, sizeof(value));
	GET_WSTR_TO_UPPER(*path2, value, PATH_BUFSIZE);

	if (HiddenElements::shouldHideWindowStr(value)) goto FIX2;

	return;

FIX2:
	//LOG_EVASION("[FindWindow] - %s", value);
	*path2 = STR_GUI_2;

}

VOID WNetGetProviderNameHookEntry(W::LPTSTR* buffer) {

	ACTIVE_HOOK(EN_WNetGetProviderName);

	FetchHookTLS;
	in->buf = *buffer;

}

VOID WNetGetProviderNameHookExit() {

	ACTIVE_HOOK(EN_WNetGetProviderName);

	//ProcInfo *in = ProcInfo::getInstance();
	FetchHookTLS;
	W::LPTSTR buffer = in->buf;

	if (buffer == NULL) return;

	char value[PATH_BUFSIZE];

	GET_WSTR_TO_UPPER(buffer, value, PATH_BUFSIZE);

	if (strstr(value, "VIRTUALBOX") != NULL || strstr(value, "VBOX") != NULL || strstr(value, "ORACLE") != NULL) {
		LOG_AR("[WNetGPN] - %s", value);
		for (int i = 0; i < sizeof(netVendor); ++i) // sizeof is fine :-)
			in->buf[i*2] = netVendor[i]; // WCHAR
		return;
	}

	memset(value, 0, sizeof(value));

	GET_STR_TO_UPPER(buffer, value, PATH_BUFSIZE);

	if (strstr(value, "VIRTUALBOX") != NULL || strstr(value, "VBOX") != NULL || strstr(value, "ORACLE") != NULL) {
		for (int i = 0; i < sizeof(netVendor); ++i)
			in->buf[i*2] = netVendor[i]; // char
	}
	
}



VOID GetTickCountHook(W::DWORD* ret) {

	ACTIVE_HOOK(EN_GetTickCount);

	FetchTimeState;
	tinfo->tick += 30 + tinfo->sleepMsTick;
	tinfo->sleepMsTick = 0;
	*ret = tinfo->tick;

}

VOID SetTimerHook(W::UINT *time) {

	ACTIVE_HOOK(EN_SetTimer);

	if (*time == INFINITE) return; // we do not fast-forward this pattern
	////LOG_EVASION("[EVASION?] SetTimer called! -> %u", *time);


	FetchTimeState;
	tinfo->sleepMs += *time;
	tinfo->sleepMsTick += *time;

	// reset sleep value
	*time = BP_TIMER;

}

VOID WaitForSingleObjectHook(W::DWORD *time) {

	ACTIVE_HOOK(EN_WaitForSingleObject);

	if (*time == INFINITE) return; // we do not fast-forward this pattern
	////LOG_EVASION("[EVASION?] WaitForSingleObject called! -> %u", *time);

	FetchTimeState;
	tinfo->sleepMs += *time;
	tinfo->sleepMsTick += *time;

	*time = BP_TIMER;

}

VOID IcmpCreateFileEntryHook() {

	ACTIVE_HOOK(EN_IcmpCreateFile);

	FetchTimeState;
	// special treatment for this call to avoid instabilities
	// (perhaps we can drop this once we select by call sites)
	tinfo->sleepTime = BP_ICMP_CREATE;

}

VOID IcmpCreateFileExitHook() {

	ACTIVE_HOOK(EN_IcmpCreateFile);

	FetchTimeState;
	tinfo->sleepTime = 0;

}

VOID IcmpSendEchoHook(W::DWORD *time) {

	ACTIVE_HOOK(EN_IcmpSendEcho);

	//LOG_EVASION("[IcmpSendEcho] - %u", *time);
	FetchTimeState;
	tinfo->sleepMs += *time;
	tinfo->sleepMsTick += *time;

	//reset timer
	*time = BP_ICMP_ECHO;

}


VOID GetDiskFreeSpaceHookEntry(ADDRINT retAddr, W::PULARGE_INTEGER *lpFreeBytesAvailable, W::PULARGE_INTEGER *lpTotalNumberOfBytes,
	W::PULARGE_INTEGER *lpTotalNumberOfFreeBytes) {

	ACTIVE_HOOK(EN_GetDiskFreeSpaceEx);

	//ProcInfo *pc = ProcInfo::getInstance();
	FetchHookTLS;
	in->getDiskFreeSpaceRetAddr = retAddr; // for logging purposes
	State::hookEntryArgsTLS::getDiskFreeSpace *pc = &in->_getDiskFreeSpace;
	pc->lpFreeBytesAvailable = *lpFreeBytesAvailable;
	pc->lpTotalNumberOfBytes = *lpTotalNumberOfBytes;
	pc->lpTotalNumberOfFreeBytes = *lpTotalNumberOfFreeBytes;

}

VOID GetDiskFreeSpaceHookExit() {

	ACTIVE_HOOK(EN_GetDiskFreeSpaceEx);

	FetchHookTLS;
	State::hookEntryArgsTLS::getDiskFreeSpace *pc = &in->_getDiskFreeSpace;
	if (pc->lpFreeBytesAvailable != NULL)
		pc->lpFreeBytesAvailable->QuadPart = 1073741824000;
	if (pc->lpTotalNumberOfBytes != NULL)
		pc->lpTotalNumberOfBytes->QuadPart = 1073741824000;
	if (pc->lpTotalNumberOfFreeBytes != NULL)
		pc->lpTotalNumberOfFreeBytes->QuadPart = 1073741824000;

	// TODO add check IsAddrFromWindowsDLL() on in->getDiskFreeSpaceRetAddr for log
}

// TODO use generic pointer and then distinguish string type (char or wchar_t)
// This unfortunately applies to all the other functions in this file taking
// string parameters. At some point we will get it right like here :)
VOID FindFirstFileHook(W::LPCTSTR *path) {

	ACTIVE_HOOK(EN_FindFirstFile);

	if (path == NULL || *path == NULL || (void*)*path == (void*)0xffffffff) {
		return;
	}

	char value[PATH_BUFSIZE];

	GET_STR_TO_UPPER(*path, value, PATH_BUFSIZE);
	if (HiddenElements::shouldHideGenericFileNameStr(value)) {
		LOG_AR("[FindFirstFile] - %s", value);
		const char** _path = (const char**)path;
		*_path = BP_FAKEFILE;
		return;
	}

	memset(value, 0, sizeof(value));
	GET_WSTR_TO_UPPER(*path, value, PATH_BUFSIZE);
	if (HiddenElements::shouldHideGenericFileNameStr(value)) {
		LOG_AR("[FindFirstFile] - %s", value);
		const wchar_t** _path = (const wchar_t**)path;
		*_path = BP_FAKEFILE_W;
		return;
	}

}


VOID _popenHook(const char **command) {

	ACTIVE_HOOK(EN__popen);

	if (*command != NULL) {
		if (strstr(*command, "size") == NULL) {
			LOG_AR("[Popen] - %s", *command);
			*command = BP_POPEN;
		}
	}

}

VOID GetDeviceDriverBaseNameHookEntry(W::LPTSTR *lpBaseName) { // TODO

	ACTIVE_HOOK(EN_K32GetDeviceDriverBaseName);

	FetchHookTLS;
	in->driverBaseName = *lpBaseName;

}

VOID GetDeviceDriverBaseNameHookExit() {

	ACTIVE_HOOK(EN_K32GetDeviceDriverBaseName);

	FetchHookTLS;

	if (in->driverBaseName == NULL || *in->driverBaseName == NULL) return;


	char value[PATH_BUFSIZE];
	
	GET_STR_TO_UPPER(in->driverBaseName, value, PATH_BUFSIZE);
	if (strstr(value, "VBOX") != NULL) {
		LOG_AR("[GetDeviceDBN] - %s", value);
		memcpy(in->driverBaseName, BP_FAKEDRV, sizeof(BP_FAKEDRV));
		return;
	}

	memset(value, 0, sizeof(value));
	GET_WSTR_TO_UPPER(in->driverBaseName, value, PATH_BUFSIZE);
	if (strstr(value, "VBOX") != NULL) {
		LOG_AR("[GetDeviceDBN] - %s", value);
		memcpy(in->driverBaseName, BP_FAKEDRV_W, sizeof(BP_FAKEDRV_W));
		return;
	}

}

VOID GetWindowTextHookEntry(W::LPTSTR *lpString) {

	ACTIVE_HOOK(EN_GetWindowText);

	FetchHookTLS;
	in->windowName = *lpString;

}

VOID GetWindowTextHookExit() {

	ACTIVE_HOOK(EN_GetWindowText);

	FetchHookTLS;
	if (in->windowName == NULL || *in->windowName == NULL) return;

	char value[PATH_BUFSIZE];
	
	GET_WSTR_TO_UPPER(in->windowName, value, PATH_BUFSIZE);
	if (strstr(value, "VBOX") != NULL) {
		memset(in->windowName, 0, W::lstrlenW((W::LPCWSTR)in->windowName));
		memcpy(in->windowName, L"ex", sizeof(L"ex"));
		return;
	}

	memset(value, 0, sizeof(value));
	GET_STR_TO_UPPER(in->windowName, value, PATH_BUFSIZE);
	if (strstr(value, "VBOX") != NULL) {
		memset(in->windowName, 0, W::lstrlenA((const char*)in->windowName));
		memcpy(in->windowName, "ex", sizeof("ex")); // todo ANSI :-/
		return;
	}

}


VOID GetModuleFileNameHookEntry(W::LPTSTR *name) {

	ACTIVE_HOOK(EN_GetModuleFileName);

	FetchHookTLS;
	in->modName = *name;

}

VOID GetModuleFileNameHookExit() { // TODO we don't do anything about it? FIX THIS ASAP

	ACTIVE_HOOK(EN_GetModuleFileName);

	FetchHookTLS;
	if (in->modName == NULL) return;

	char value[PATH_BUFSIZE];

	GET_WSTR_TO_UPPER(in->modName, value, PATH_BUFSIZE);

	if (strstr(value, "VBOX") != NULL || strstr(value, "PIN") != NULL) goto FIX; 

	memset(value, 0, sizeof(value));
	GET_STR_TO_UPPER(in->modName, value, PATH_BUFSIZE);
	if (strstr(value, "VBOX") != NULL || strstr(value, "PIN") != NULL) goto FIX;

	return;

FIX:
	return;
	// DCD TODO???
	LOG_AR("[GetModuleFileName] - %s", value);
}

VOID SetupDiGetDeviceRegistryPropertyHookEntry(W::PBYTE *buffer) {

	ACTIVE_HOOK(EN_SetupDiGetDeviceRegistryProperty);

	FetchHookTLS;
	in->devBuff = *buffer;

}

VOID SetupDiGetDeviceRegistryPropertyHookExit(ADDRINT ret) {

	ACTIVE_HOOK(EN_SetupDiGetDeviceRegistryProperty);

	if ((W::BOOL)ret != TRUE) return;

	FetchHookTLS;
	if (in->devBuff == NULL || *in->devBuff == NULL) return; // LPTSTR stype
	
	char value[PATH_BUFSIZE];
	GET_WSTR_TO_UPPER(in->devBuff, value, PATH_BUFSIZE);

	if (strstr(value, "VBOX") != NULL || strstr(value, "VMWARE") != NULL) {
		LOG_AR("[SDGDRP] - %s", value);
		char* tmp = (char*)in->devBuff;
		size_t len = strlen(value);
		memset(tmp, 0, 2*(len+1)); // +1 unnecessary?
		for (size_t i = 0; i < len; i++) {
			tmp[2*i] = CHAR_SDI;
		}
	}

	memset(value, 0, sizeof(value));
	GET_STR_TO_UPPER(in->devBuff, value, PATH_BUFSIZE);
	if (strstr(value, "VBOX") != NULL || strstr(value, "VMWARE") != NULL) {
		LOG_AR("[SDGDRP] - %s", value);
		char* tmp = (char*)in->devBuff;
		size_t len = strlen(value);
		memset(tmp, 0, len); // last byte is already 0
		for (size_t i = 0; i < len; i++) {
			tmp[i] = CHAR_SDI;
		}
	}
}

VOID CloseHandleHookEntry(W::HANDLE *handle) {

	ACTIVE_HOOK(EN_NtClose);
	OBJECT_HANDLE_FLAG_INFORMATION flags;
	flags.ProtectFromClose = 0;
	flags.Inherit = 0;
	
	if (W::NtQueryObject(*handle, (W::OBJECT_INFORMATION_CLASS)4, &flags, sizeof(OBJECT_HANDLE_FLAG_INFORMATION), 0) >= 0) {
		if (flags.ProtectFromClose) {
			//STATUS_HANDLE_NOT_CLOSABLE;
			LOG_AR("[CloseHandle-HNC] - STATUS_HANDLE_NOT_CLOSABLE");
			FetchHookTLS;
			in->NtCloseFlag = 1;
			W::HANDLE ret = W::CreateMutex(NULL, FALSE, BP_MUTEX);
			*handle = ret;
		}
	}
	else {
		//STATUS_INVALID_HANDLE;
		LOG_AR("[CloseHandle-I] - STATUS_INVALID_HANDLE");
		//ProcInfo *in = ProcInfo::getInstance();
		FetchHookTLS;
		in->NtCloseFlag = 2;
		W::HANDLE ret = W::CreateMutex(NULL, FALSE, BP_MUTEX);
		*handle = ret;
	}

}

VOID CloseHandleHookExit(W::BOOL *ret) {

	ACTIVE_HOOK(EN_NtClose);

	//ProcInfo *in = ProcInfo::getInstance();
	FetchHookTLS;
	//STATUS_HANDLE_NOT_CLOSABLE;
	if (in->NtCloseFlag == 1)
		*ret = 0;
	//STATUS_INVALID_HANDLE;
	else if (in->NtCloseFlag == 2) {
		W::SetLastError(ERROR_INVALID_HANDLE);
		*ret = CODEFORINVALIDHANDLE;
	}

}

VOID GetCursorPosHookEntry(ADDRINT retAddr, W::LPPOINT *point) {

	ACTIVE_HOOK(EN_GetCursorPos);

	// TODO check on libraries?
	FetchHookTLS;
	in->cursorPoint = *point;

}

VOID GetCursorPosHookExit() {

	ACTIVE_HOOK(EN_GetCursorPos);

	FetchHookTLS;
	if (in->cursorPoint == NULL) return;
	W::LPPOINT point = in->cursorPoint;
	point->x = rand() % 500;
	point->y = rand() % 500;

}

VOID GetKeyboardLayoutHookExit(W::HKL* ret) {

	ACTIVE_HOOK(EN_GetKeyboardLayout);

	LOG_AR("[GetKeyboardLayout-lib] - from library");

	W::HKL fix = (W::HKL)BP_HKL_LAYOUT;
	*ret = fix;
	
}

VOID GetSystemInfoHookEntry(W::LPSYSTEM_INFO *lpSystemInfo) {

	ACTIVE_HOOK(EN_GetSystemInformation);

	FetchHookTLS;
	in->sysInfo = *lpSystemInfo;

}

VOID GetSystemInfoHookExit() {

	FetchHookTLS;
	W::LPSYSTEM_INFO info = in->sysInfo;

	info->dwNumberOfProcessors = BP_NUMCORES;

}

VOID GetPwrCapabilitiesHookEntry(W::PSYSTEM_POWER_CAPABILITIES *lpspc) {

	ACTIVE_HOOK(EN_GetPwrCapabilities);
	
	FetchHookTLS;
	in->powerCap = *lpspc;

}

VOID GetPwrCapabilitiesHookExit() {
	
	FetchHookTLS;
	W::PSYSTEM_POWER_CAPABILITIES lpspc = in->powerCap;

	if (lpspc == nullptr) return;

	LOG_AR("[GetPwrCapabilities]");

	lpspc->SystemS1 = TRUE;
	lpspc->SystemS2 = TRUE;
	lpspc->SystemS3 = TRUE;
	lpspc->SystemS4 = TRUE;
	lpspc->ThermalControl = TRUE;
	
}

VOID WMIQueryHookEntry(W::LPCWSTR *query, W::VARIANT **var) {

	FetchHookTLS;
	State::hookEntryArgsTLS::wmiQuery *pc = &in->_wmiQuery;
	pc->varpt = *var;
	pc->queryWMI = *query;

}

VOID WMIQueryHookExit() {

	FetchHookTLS;
	State::hookEntryArgsTLS::wmiQuery *pc = &in->_wmiQuery;
	WMI_Patch(pc->queryWMI, pc->varpt);

}

VOID ChangeServiceConfigWHook(W::SC_HANDLE *hService) {

	*hService = NULL;

}

VOID GetEnvHookEntry(CHAR** var) {

	if (var == NULL || *var == NULL) return;

	char value[PATH_BUFSIZE];
	GET_STR_TO_UPPER(*var, value, PATH_BUFSIZE);

	W::DWORD oldp;
	W::VirtualProtect(*var, strlen(*var), PAGE_READWRITE, &oldp);
	memset(*var, 0, strlen(*var));
	W::VirtualProtect(*var, strlen(*var), oldp, &oldp);
	
}

/** REPLACEMENT FUNCTIONS **/

// this one was used by Olympic Destroyer
BOOL InitiateSystemShutdownExWHook(W::LPSTR lpMachineName, 
	W::LPSTR lpMessage, W::DWORD dwTimeout, W::BOOL bForceAppsClosed,
	W::BOOL bRebootAfterShutdown, W::DWORD dwReason) {
	return TRUE;
}


/*LOG SANDBOX*/

VOID GetProcAddrHookEntry(W::LPCSTR *procName) {

	ACTIVE_HOOK(EN_GetProcAddr);

	if (procName == nullptr || *procName == nullptr) return;

	if ((void*)*procName < (void*)MAX_GETPROCADDR_ORDINAL) return; //only for ordinals, max ordinals supported??

	char value[PATH_BUFSIZE];
	GET_STR_TO_UPPER(*procName, value, PATH_BUFSIZE);

	//LOG_SUSPICIOUS("[GetProcAddr] - [%s]", value);

}

VOID GetModuleHandleAHookEntry(W::LPCSTR *modName) {
	
	ACTIVE_HOOK(EN_GetModHand);

	if (modName == nullptr || *modName == nullptr) return;

	char value[PATH_BUFSIZE];
	GET_STR_TO_UPPER(*modName, value, PATH_BUFSIZE);

	//LOG_SUSPICIOUS("[GetModuleHandle] - [%s]", value);

}

VOID GetModuleHandleWHookEntry(W::LPCSTR *modName) {

	ACTIVE_HOOK(EN_GetModHand);

	if (modName == nullptr || *modName == nullptr) return;

	char value[PATH_BUFSIZE];
	GET_WSTR_TO_UPPER(*modName, value, PATH_BUFSIZE);

	//LOG_SUSPICIOUS("[GetModuleHandle] - [%s]", value);

}


VOID WMIExecQueryHook(W::TCHAR **Query) {

	char value[PATH_BUFSIZE] = { 0 };

	GET_WSTR_TO_UPPER((char*)*Query, value, PATH_BUFSIZE);
	LOG_AR("[WMI-Query] - %s", value);

}

/*********************	DEBUG	 **************************/

VOID CompareStringHook(W::LPCTSTR *s1, W::LPCTSTR *s2) {

	ACTIVE_HOOK(EN_CompareString);

	if (s1 == NULL || s2 == NULL || *s1 == NULL || *s2 == NULL)
		return;
	if (W::lstrlen(*s1) != 1 && W::lstrlen(*s2) != 1) {
		cout << "CMP1 -> " << *s1 << "   " << *s2 << endl;
	}

}

VOID RtlCompareUnicodeStringHook(W::PCUNICODE_STRING *s1, W::PCUNICODE_STRING *s2) {

	ACTIVE_HOOK(EN_RtlCompareUnicodeString);

	if (s1 == NULL || s2 == NULL || *s1 == NULL || *s2 == NULL)
		return;
	char value[PATH_BUFSIZE];
	char value1[PATH_BUFSIZE];

	GET_STR_TO_UPPER((**s1).Buffer, value, PATH_BUFSIZE);
	GET_STR_TO_UPPER((**s2).Buffer, value1, PATH_BUFSIZE);
	cout << "RTL: " << value << "   " << value1 << endl;
	//wcout << "RTL: " << (**s1).Buffer << "   " << (**s2).Buffer << endl;

}

VOID wcsstrHook(wchar_t** wcs1, const wchar_t** wcs2) {

	ACTIVE_HOOK(EN_wcsstr);

	char value[PATH_BUFSIZE];
	char value1[PATH_BUFSIZE];

	GET_STR_TO_UPPER(*wcs1, value, PATH_BUFSIZE);
	GET_STR_TO_UPPER(*wcs2, value1, PATH_BUFSIZE);
	cout << "wcs: " << value << "   " << value1 << endl;
	//cout << ": " << *wcs1 << "    " << *wcs2 << endl;

}

VOID wcscmpHook(wchar_t** wcs1, const wchar_t** wcs2) {

	ACTIVE_HOOK(EN_wcscmp);

	char value[PATH_BUFSIZE];
	char value1[PATH_BUFSIZE];

	GET_STR_TO_UPPER(*wcs1, value, PATH_BUFSIZE);
	GET_STR_TO_UPPER(*wcs2, value1, PATH_BUFSIZE);
	cout << "wcscmp: " << value << "   " << value1 << endl;
	//cout << "wcscmp: " << *wcs1 << "    " << *wcs2 << endl;

}

VOID strstrHook(char** wcs1, const char** wcs2) {

	ACTIVE_HOOK(EN_strstr);

	cout << "strstr: " << *wcs1 << "    " << *wcs2 << endl;

}

VOID strcmpHook(char** wcs1, const char** wcs2) {

	ACTIVE_HOOK(EN_strcmp);

	cout << "strcmp: " << *wcs1 << "    " << *wcs2 << endl;

}

VOID timeLogHook(ADDRINT retAddr, const char* funName) {
	/*
	if (ProcInfo::getInstance()->isInsideMainIMG(retAddr)) {
		//LOG_EVASION("[%s] - *", funName);
	}
	*/
}

VOID logGetSystemTimeAsFileTime(ADDRINT retAddr) {
	static int logCounter = 0;
#define logGetSystemTimeAsFileTime_COUNT	20
	/*
	if (ProcInfo::getInstance()->isInsideMainIMG(retAddr)) {
		if (logCounter % logGetSystemTimeAsFileTime_COUNT == 0) {
			//LOG_EVASION("[GetSTAsFT] - *");
		}
		logCounter = (logCounter + 1) % logGetSystemTimeAsFileTime_COUNT;
	}
	*/
#undef logGetSystemTimeAsFileTime_COUNT
}


/*********************	INJECTION	**************************/


VOID CreateProcessAHookEntry(W::LPCSTR lpApplicationName, W::DWORD dwCreationFlags, W::LPPROCESS_INFORMATION lpProcessInformation, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_CreateProcA);

	FetchHookTLS;

	in->_createproca.appName_in = lpApplicationName;
	in->_createproca.flags_in = dwCreationFlags;
	in->procInfo_out = lpProcessInformation;

}

VOID CreateProcessAHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_CreateProcA);

	FetchHookTLS;
	if (in->procInfo_out == NULL) return;
	W::LPPROCESS_INFORMATION myInfo = in->procInfo_out;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	if (W::QueryFullProcessImageName(myInfo->hProcess, 0, buffer, &bufSize) == 0) {
		LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", myInfo->dwProcessId, W::GetLastError());
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d lpApplicationName: %s name: %s flags: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), myInfo->dwProcessId, in->_createproca.appName_in, buffer, in->_createproca.flags_in, rv);

}

VOID CreateProcessWHookEntry(W::LPCWSTR lpApplicationName, W::DWORD dwCreationFlags, W::LPPROCESS_INFORMATION lpProcessInformation, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_CreateProcW);

	FetchHookTLS;

	in->_createprocw.appName_in = lpApplicationName;
	in->_createprocw.flags_in = dwCreationFlags;
	in->procInfo_out = lpProcessInformation;

}

VOID CreateProcessWHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_CreateProcW);

	FetchHookTLS;
	if (in->procInfo_out == NULL) return;
	W::LPPROCESS_INFORMATION myInfo = in->procInfo_out;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	if (W::QueryFullProcessImageName(myInfo->hProcess, 0, buffer, &bufSize) == 0) {
		LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", myInfo->dwProcessId, W::GetLastError());
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d lpApplicationName: %ls name: %s flags: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), myInfo->dwProcessId, in->_createprocw.appName_in, buffer, in->_createprocw.flags_in, rv);

}

VOID NtCreateProcessHookEntry(W::PHANDLE ProcessHandle, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateProc);

	FetchHookTLS;
	in->nthProc_out = ProcessHandle;

}

VOID NtCreateProcessHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateProc);

	FetchHookTLS;
	if (in->nthProc_out == NULL) return;
	W::PHANDLE myhProc = in->nthProc_out;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	if (W::QueryFullProcessImageName(*myhProc, 0, buffer, &bufSize) == 0) {
		LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", W::GetProcessId(*myhProc), W::GetLastError());
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), W::GetProcessId(*myhProc), buffer, rv);

}

VOID NtCreateProcessExHookEntry(W::PHANDLE ProcessHandle, W::ULONG Flags, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateProcEx);

	FetchHookTLS;
	in->ntFlags_in = Flags;
	in->nthProcEx_out = ProcessHandle;

}

VOID NtCreateProcessExHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateProcEx);

	FetchHookTLS;
	if (in->nthProcEx_out == NULL) return;
	W::PHANDLE myhProc = in->nthProcEx_out;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	if (W::QueryFullProcessImageName(*myhProc, 0, buffer, &bufSize) == 0) {
		LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", W::GetProcessId(*myhProc), W::GetLastError());
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s flags: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), W::GetProcessId(*myhProc), buffer, in->ntFlags_in, rv);

}

VOID RtlCreateUserProcessHookEntry(W::LPPROCESS_INFORMATION ProcessInformation, ADDRINT esp, const char* name) { // PRTL_USER_PROCESS_INFORMATION ?
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RtlCreateProc); 

	FetchHookTLS;
	in->rtlprocInfo_out = ProcessInformation;

}

VOID RtlCreateUserProcessHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RtlCreateProc);

	FetchHookTLS;
	if (in->rtlprocInfo_out == NULL) return;
	W::LPPROCESS_INFORMATION myInfo = in->rtlprocInfo_out;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	if (W::QueryFullProcessImageName(myInfo->hProcess, 0, buffer, &bufSize) == 0) {
		LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", myInfo->dwProcessId, W::GetLastError());
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), myInfo->dwProcessId, buffer, rv);

}

VOID WinExecHookEntry(W::LPCSTR lpCmdLine, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_WinExec);

	FetchHookTLS;
	in->cmdLine_in = lpCmdLine;

}

VOID WinExecHookExit(W::HANDLE rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_WinExec);

	LOG_AR("# %s - retaddr: %x pid: %d cmd: %s rv: %x", name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->cmdLine_in, rv);

}

VOID ShellExecuteAHookEntry(W::LPCSTR lpOperation, W::LPCSTR lpFile, W::LPCSTR lpParameters, W::LPCSTR lpDirectory, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteA);

	FetchHookTLS;
	in->_shellexeca.operation_in = lpOperation;
	in->_shellexeca.file_in = lpFile;
	in->_shellexeca.params_in = lpParameters;
	in->_shellexeca.directory_in = lpDirectory;

}

VOID ShellExecuteAHookExit(W::HINSTANCE rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteA);

	LOG_AR("# %s - retaddr: %x pid: %d op: %s file: %s params: %s dir: %s rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(),
		in->_shellexeca.operation_in, in->_shellexeca.file_in,
		in->_shellexeca.params_in, in->_shellexeca.directory_in, rv);

}

VOID ShellExecuteWHookEntry(W::LPCWSTR lpOperation, W::LPCWSTR lpFile, W::LPCWSTR lpParameters, W::LPCWSTR lpDirectory, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteW);

	FetchHookTLS;
	in->_shellexecw.operation_in = lpOperation;
	in->_shellexecw.file_in = lpFile;
	in->_shellexecw.params_in = lpParameters;
	in->_shellexecw.directory_in = lpDirectory;

}

VOID ShellExecuteWHookExit(W::HINSTANCE rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteW);

	LOG_AR("# %s - retaddr: %x pid: %d op: %ls file: %ls params: %ls dir: %ls rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(),
		in->_shellexecw.operation_in, in->_shellexecw.file_in,
		in->_shellexecw.params_in, in->_shellexecw.directory_in, rv);

}

VOID ShellExecuteExAHookEntry(W::SHELLEXECUTEINFOA* info, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteExA);

	FetchHookTLS;
	in->shellInfoA_out = info;

}

VOID ShellExecuteExAHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteExA);

	if (in->shellInfoA_out == NULL) return;
	W::SHELLEXECUTEINFOA* myInfo = in->shellInfoA_out;

	LOG_AR("# %s - retaddr: %x pid: %d op: %s file: %s params: %s dir: %s rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(),
		myInfo->lpVerb, myInfo->lpFile, myInfo->lpParameters, myInfo->lpDirectory, rv);

}

VOID ShellExecuteExWHookEntry(W::SHELLEXECUTEINFOW* info, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteExW);

	FetchHookTLS;
	in->shellInfoW_out = info;

}

VOID ShellExecuteExWHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ShellExecuteExW);

	if (in->shellInfoW_out == NULL) return;
	W::SHELLEXECUTEINFOW* myInfo = in->shellInfoW_out;

	LOG_AR("# %s - retaddr: %x pid: %d op: %ls file: %ls params: %ls dir: %ls rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(),
		myInfo->lpVerb, myInfo->lpFile, myInfo->lpParameters, myInfo->lpDirectory, rv);

}

VOID OpenProcHookEntry(W::DWORD dwDesiredAccess, ADDRINT esp, const char* name) {
	FetchHookTLS;
	
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_OpenProcess);

	in->desiredAccess_in = dwDesiredAccess;

}

VOID OpenProcHookExit(W::HANDLE rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_OpenProcess);

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d access: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), W::GetProcessId(rv), in->desiredAccess_in, rv);

}

VOID NtOpenProcHookEntry(W::PHANDLE ProcessHandle, W::ACCESS_MASK DesiredAccess, ADDRINT esp, const char* name) {
	FetchHookTLS;
	
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtOpenProcess);

	in->hOpenProc_out = ProcessHandle;
	in->ntdesiredAccess_in = DesiredAccess;

}

VOID NtOpenProcHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
		
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtOpenProcess);

	if (in->hOpenProc_out == NULL) return;
	W::PHANDLE myHandle = in->hOpenProc_out;

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d hProc: %x access: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), W::GetProcessId(*myHandle), *myHandle, in->ntdesiredAccess_in, rv);

}

VOID OpenThreadHookEntry(W::DWORD dwDesiredAccess, W::DWORD dwThreadId, ADDRINT esp, const char* name) {

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_OpenThread);

	FetchHookTLS;
	in->desiredAccess_in = dwDesiredAccess;
	in->threadId_in = dwThreadId;

}

VOID OpenThreadHookExit(W::HANDLE rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_OpenThread);

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d threadId: %d access: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), W::GetProcessIdOfThread(rv),
		in->threadId_in, in->desiredAccess_in, rv);

}

VOID NtOpenThreadHookEntry(W::PHANDLE ThreadHandle, W::ACCESS_MASK DesiredAccess, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtOpenThread);

	FetchHookTLS;
	in->hOpenThread_out = ThreadHandle;
	in->ntdesiredAccess_in = DesiredAccess;

}

VOID NtOpenThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtOpenThread);

	if (in->hOpenThread_out == NULL) return;
	W::PHANDLE myHandle = in->hOpenThread_out;

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d threadId: %d hThread: %x access: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), W::GetProcessIdOfThread(*myHandle),
		W::GetThreadId(*myHandle), *myHandle, in->ntdesiredAccess_in, rv);

}

VOID VirtualAllocExHookEntry(W::HANDLE hProcess, W::SIZE_T dwSize, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(hProcess);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_VirtualAllocEx);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->size_in = dwSize;
	}

}

VOID VirtualAllocExHookExit(W::LPVOID rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_VirtualAllocEx);

		W::CHAR buffer[MAX_PATH] = { '\0' };
		W::DWORD bufSize = MAX_PATH;
		W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
		if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		else {
			if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
				LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
			}
		}

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s size: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->size_in, rv);
	}

}

VOID NtAllocVirtualMemHookEntry(W::HANDLE ProcessHandle, W::PVOID* BaseAddress, W::PSIZE_T RegionSize, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(ProcessHandle);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtAllocVirtualMem);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_ntalloc.baseAddr_out = BaseAddress;
		in->_ntalloc.size_out = RegionSize;
	}

}

VOID NtAllocVirtualMemHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtAllocVirtualMem);

		W::CHAR buffer[MAX_PATH] = { '\0' };
		W::DWORD bufSize = MAX_PATH;
		W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
		if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		else {
			if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
				LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
			}
		}

		if (in->_ntalloc.baseAddr_out == NULL || in->_ntalloc.size_out == NULL) return;
		W::PVOID* myAddr = in->_ntalloc.baseAddr_out;
		W::PSIZE_T mySize = in->_ntalloc.size_out;

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s baseaddr: %x size: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected, buffer, *myAddr, *mySize, rv);

	}

}

VOID VirtualProtectExHookEntry(W::HANDLE hProcess, W::LPVOID lpAddress, W::SIZE_T dwSize, W::DWORD flNewProtect, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(hProcess);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_VirtualProtectEx);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_protect.baseAddr_in = lpAddress;
		in->_protect.size_in = dwSize;
		in->_protect.newProtect_in = flNewProtect;
	}

}

VOID VirtualProtectExHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_VirtualProtectEx);

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x newProtect: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected,
			in->_protect.baseAddr_in, in->_protect.size_in, in->_protect.newProtect_in, rv);
	}

}

VOID NtProtectVirtualMemoryEntry(W::HANDLE ProcessHandle, W::PVOID* BaseAddress, W::PULONG NumberOfBytesToProtect, W::ULONG NewAccessProtection, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(ProcessHandle);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtProtectVirtualMemory);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_ntprotect.baseAddr_out = BaseAddress;
		in->_ntprotect.size_out = NumberOfBytesToProtect;
		in->_ntprotect.newProtect_in = NewAccessProtection;
	}

}

VOID NtProtectVirtualMemoryExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtProtectVirtualMemory);

		if (in->_ntprotect.baseAddr_out == NULL || in->_ntprotect.size_out == NULL) return;
		W::PVOID* myAddr = in->_ntprotect.baseAddr_out;
		W::PULONG mySize = in->_ntprotect.size_out;

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x newProtect: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected, *myAddr, *mySize, in->_ntprotect.newProtect_in, rv);
	}

}

VOID ReadProcessMemoryHookEntry(W::HANDLE hProcess, W::LPCVOID lpBaseAddress, W::SIZE_T nSize, W::SIZE_T* lpNumberOfBytesRead, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(hProcess);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_ReadProcessMemory);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_read.baseAddr_in = lpBaseAddress;
		in->_read.sizeToRead_in = nSize;
		in->_read.sizeRead_out = lpNumberOfBytesRead;
	}

}

VOID ReadProcessMemoryHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_ReadProcessMemory);

		if (in->_read.sizeRead_out != NULL) {
			W::SIZE_T* mySize = in->_read.sizeRead_out;
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, in->_read.baseAddr_in, *mySize, rv);
		}
		else {
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, in->_read.baseAddr_in, in->_read.sizeToRead_in, rv);
		}
	}

}

VOID Toolhelp32ReadProcessMemoryHookEntry(W::DWORD th32ProcessID, W::LPCVOID lpBaseAddress, W::SIZE_T cbRead, W::SIZE_T* lpNumberOfBytesRead, ADDRINT esp, const char* name) {
	W::DWORD injected = th32ProcessID;
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_Toolhelp32ReadProcessMemory);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_read.baseAddr_in = lpBaseAddress;
		in->_read.sizeToRead_in = cbRead;
		in->_read.sizeRead_out = lpNumberOfBytesRead;
	}

}

VOID Toolhelp32ReadProcessMemoryHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_Toolhelp32ReadProcessMemory);

		if (in->_read.sizeRead_out != NULL) {
			W::SIZE_T* mySize = in->_read.sizeRead_out;
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, in->_read.baseAddr_in, *mySize, rv);
		}
		else {
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, in->_read.baseAddr_in, in->_read.sizeToRead_in, rv);
		}
	}

}

VOID NtReadVirtualMemoryHookEntry(W::HANDLE ProcessHandle, W::PVOID BaseAddress, W::ULONG NumberOfBytesToRead, W::PULONG NumberOfBytesReaded, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(ProcessHandle);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtReadVirtualMemory);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_ntread.baseAddr_in = BaseAddress;
		in->_ntread.sizeToRead_in = NumberOfBytesToRead;
		in->_ntread.sizeRead_out = NumberOfBytesReaded;
	}

}

VOID NtReadVirtualMemoryHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtReadVirtualMemory);

		if (in->_ntread.sizeRead_out != NULL) {
			W::PULONG mySize = in->_ntread.sizeRead_out;
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, in->_ntread.baseAddr_in, mySize, rv);
		}
		else {
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, in->_ntread.baseAddr_in, in->_ntread.sizeToRead_in, rv);
		}
	}

}

VOID WriteProcessMemoryHookEntry(W::HANDLE hProcess, W::LPVOID lpBaseAddress, W::SIZE_T nSize, W::SIZE_T* lpNumberOfBytesWritten, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(hProcess);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_WriteProcessMemory);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_write.baseAddr_in = lpBaseAddress;
		in->_write.sizeToWrite_in = nSize;
		in->_write.sizeWritten_out = lpNumberOfBytesWritten;
	}

}

VOID WriteProcessMemoryHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_WriteProcessMemory);

		W::CHAR buffer[MAX_PATH] = { '\0' };
		W::DWORD bufSize = MAX_PATH;
		W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
		if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		else {
			if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
				LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
			}
		}

		if (in->_write.sizeWritten_out != NULL) {
			W::SIZE_T* mySize = in->_write.sizeWritten_out;
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_write.baseAddr_in, *mySize, rv);
		}
		else {
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_write.baseAddr_in, in->_write.sizeToWrite_in, rv);
		}
	}

}

VOID NtWriteVirtualMemoryHookEntry(W::HANDLE ProcessHandle, W::PVOID BaseAddress, W::ULONG NumberOfBytesToWrite, W::PULONG NumberOfBytesWritten, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(ProcessHandle);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtWriteVirtualMemory);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_ntwrite.baseAddr_in = BaseAddress;
		in->_ntwrite.sizeToWrite_in = NumberOfBytesToWrite;
		in->_ntwrite.sizeWritten_out = NumberOfBytesWritten;
	}

}

VOID NtWriteVirtualMemoryHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtWriteVirtualMemory);

		W::CHAR buffer[MAX_PATH] = { '\0' };
		W::DWORD bufSize = MAX_PATH;
		W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
		if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		else {
			if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
				LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
			}
		}

		if (in->_ntwrite.sizeWritten_out != NULL) { // in->size OPTIONAL
			W::PULONG mySize = in->_ntwrite.sizeWritten_out;
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_ntwrite.baseAddr_in, mySize, rv);
		}
		else {
			LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s baseaddr: %x size: %x rv: %x",
				name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_ntwrite.baseAddr_in, in->_ntwrite.sizeToWrite_in, rv);
		}
	}

}

VOID NtCreateSectionHookEntry(W::PHANDLE SectionHandle, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateSection);

	FetchHookTLS;
	in->injector = W::GetCurrentProcessId();
	in->hSection_out = SectionHandle;

}

VOID NtCreateSectionHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateSection);

	if (in->hSection_out == NULL) return;
	W::PHANDLE myhSec = in->hSection_out;

	LOG_AR("# %s - retaddr: %x pid: %d hsec: %x rv: %x", name, *(ADDRINT*)esp, in->injector, *myhSec, rv);

}

VOID NtMapViewOfSectionHookEntry(W::HANDLE SectionHandle, W::HANDLE ProcessHandle, W::PVOID* BaseAddress, W::PULONG ViewSize, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(ProcessHandle);
	W::DWORD injector = W::GetCurrentProcessId();

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtMapViewOfSection);

	FetchHookTLS;
	in->injected = injected;
	in->injector = injector;
	in->_map.hSection_in = SectionHandle;
	in->_map.viewBaseAddr_out = BaseAddress;
	in->_map.viewSize_out = ViewSize;

}

VOID NtMapViewOfSectionHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtMapViewOfSection);

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
	if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
	else {
		if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
			LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		}
	}

	if (in->_map.viewBaseAddr_out == NULL || in->_map.viewSize_out == NULL) return;
	W::PVOID* myBaseAddr = in->_map.viewBaseAddr_out;
	W::PULONG mySize = in->_map.viewSize_out;

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s hsec: %x baseaddr: %x size: %x rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_map.hSection_in, *myBaseAddr, *mySize, rv);

}

VOID NtUnmapViewOfSectionHookEntry(W::HANDLE ProcessHandle, W::PVOID BaseAddress, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(ProcessHandle);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtUnmapViewOfSection);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->viewBaseAddr_in = BaseAddress;
	}

}

VOID NtUnmapViewOfSectionHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_NtUnmapViewOfSection);

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d baseaddr: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected, in->viewBaseAddr_in, rv);
	}

}

VOID CreateFileMappingHook(W::HANDLE rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_CreateFileMapping);

	LOG_AR("# %s - retaddr: %x pid: %d rv: %x", name, *(ADDRINT*)esp, W::GetCurrentProcessId(), rv);

}

VOID MapViewOfFileHookEntry(W::HANDLE hFileMappingObject, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_MapViewOfFile);

	FetchHookTLS;
	in->hFile_in = hFileMappingObject;

}

VOID MapViewOfFileHookExit(W::LPVOID rv, ADDRINT esp, const char* name) {
	FetchHookTLS;

	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_MapViewOfFile);

	LOG_AR("# %s - retaddr: %x pid: %d hFile: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->hFile_in, rv);

}

VOID CreateRemoteThreadHookEntry(W::HANDLE hProcess, W::LPTHREAD_START_ROUTINE lpStartAddress, W::LPVOID lpParameter, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(hProcess);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_CreateRemoteThread);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_createthread.startRoutine_in = lpStartAddress;
		in->_createthread.param_in = lpParameter;
	}

}

VOID CreateRemoteThreadHookExit(W::HANDLE rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_CreateRemoteThread);

		W::CHAR buffer[MAX_PATH] = { '\0' };
		W::DWORD bufSize = MAX_PATH;
		W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
		if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		else {
			if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
				LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
			}
		}

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s startaddr: %x param: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_createthread.startRoutine_in, in->_createthread.param_in, rv);
	}

}

VOID NtCreateRemoteThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_CreateRemoteThread);

		W::CHAR buffer[MAX_PATH] = { '\0' };
		W::DWORD bufSize = MAX_PATH;
		W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
		if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		else {
			if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
				LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
			}
		}

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s startaddr: %x param: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_createthread.startRoutine_in, in->_createthread.param_in, rv);
	}

}

VOID RtlCreateUserThreadHookEntry(W::HANDLE ProcessHandle, W::PVOID StartAddress, W::PVOID StartParameter, ADDRINT esp, const char* name) {
	W::DWORD injected = W::GetProcessId(ProcessHandle);
	W::DWORD injector = W::GetCurrentProcessId();
	if (injected != injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_RtlCreateUserThread);

		FetchHookTLS;
		in->injected = injected;
		in->injector = injector;
		in->_rtlcreatethread.startRoutine_in = StartAddress;
		in->_rtlcreatethread.param_in = StartParameter;
	}

}

VOID RtlCreateUserThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	FetchHookTLS;
	if (in->injected != in->injector) {
		CHECK_ESP_RETURN_ADDRESS(esp);

		ACTIVE_HOOK(EN_RtlCreateUserThread);

		W::CHAR buffer[MAX_PATH] = { '\0' };
		W::DWORD bufSize = MAX_PATH;
		W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
		if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		else {
			if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
				LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
			}
		}

		LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s startaddr: %x param: %x rv: %x",
			name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_rtlcreatethread.startRoutine_in, in->_rtlcreatethread.param_in, rv);
	}

}

VOID QueueUserAPCHookEntry(W::PAPCFUNC pfnAPC, W::HANDLE hThread, W::ULONG_PTR dwData, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_QueueAPC);

	FetchHookTLS;
	in->injected = W::GetProcessIdOfThread(hThread);
	in->injector = W::GetCurrentProcessId();
	in->_queueapc.func_in = pfnAPC;
	in->_queueapc.param_in = dwData;
}

VOID QueueUserAPCHookExit(W::DWORD rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_QueueAPC);

	FetchHookTLS;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
	if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
	else {
		if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
			LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		}
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s startaddr: %x param: %x rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_queueapc.func_in, in->_queueapc.param_in, rv);

}

VOID NtQueueAPCHookEntry(W::HANDLE ThreadHandle, W::PIO_APC_ROUTINE ApcRoutine, W::PVOID ApcRoutineContext, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtQueueAPC);

	FetchHookTLS;
	in->injected = W::GetProcessIdOfThread(ThreadHandle);
	in->injector = W::GetCurrentProcessId();
	in->_ntqueueapc.func_in = ApcRoutine;
	in->_ntqueueapc.param_in = ApcRoutineContext;
}

VOID NtQueueAPCHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtQueueAPC);

	FetchHookTLS;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
	if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
	else {
		if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
			LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		}
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s startaddr: %x param: %x rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->_ntqueueapc.func_in, in->_ntqueueapc.param_in, rv);

}

VOID ContextHookEntry(W::HANDLE hThread, W::PCONTEXT lpContext, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_Context);

	FetchHookTLS;
	in->injected = W::GetProcessIdOfThread(hThread);
	in->injector = W::GetCurrentProcessId();
	in->_context.threadId_in = W::GetThreadId(hThread);
	in->_context.context_out = lpContext;

}

VOID ContextHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_Context);

	FetchHookTLS;
	if (in->_context.context_out == NULL) return;
	W::PCONTEXT myContext = in->_context.context_out;

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d threadid: %d context: %x eax: %x eip: %x rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, in->_context.threadId_in,
		myContext, myContext->Eax, myContext->Eip, rv);

}

VOID NtContextHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtContext);

	FetchHookTLS;
	if (in->_context.context_out == NULL) return;
	W::PCONTEXT myContext = in->_context.context_out;

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d threadid: %d context: %x eax: %x eip: %x rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, in->_context.threadId_in,
		myContext, myContext->Eax, myContext->Eip, rv);

}

VOID SuspendThreadHookEntry(W::HANDLE hThread, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SuspendThread);

	FetchHookTLS;
	in->injected = W::GetProcessIdOfThread(hThread);
	in->injector = W::GetCurrentProcessId();
	in->suspendThreadId_in = W::GetThreadId(hThread);

}

VOID SuspendThreadHookExit(W::DWORD rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SuspendThread);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d threadid: %d rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, in->suspendThreadId_in, rv);

}

VOID NtSuspendThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SuspendThread);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d threadid: %d rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, in->suspendThreadId_in, rv);
}

VOID ResumeThreadHookEntry(W::HANDLE hThread, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ResumeThread);

	FetchHookTLS;
	in->injected = W::GetProcessIdOfThread(hThread);
	in->injector = W::GetCurrentProcessId();
	in->resumeThreadId_in = W::GetThreadId(hThread);

}

VOID ResumeThreadHookExit(W::DWORD rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ResumeThread);

	FetchHookTLS;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
	if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
	else {
		if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
			LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		}
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s threadid: %d rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->resumeThreadId_in, rv);

}

VOID NtResumeThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ResumeThread);

	FetchHookTLS;

	W::CHAR buffer[MAX_PATH] = { '\0' };
	W::DWORD bufSize = MAX_PATH;
	W::HANDLE hCurrentProcess = W::OpenProcess(PROCESS_QUERY_INFORMATION, NULL, in->injected);
	if (!hCurrentProcess) LOG_AR("OpenProcess on pid: %d failed with error code: %d", in->injected, W::GetLastError());
	else {
		if (W::QueryFullProcessImageName(hCurrentProcess, 0, buffer, &bufSize) == 0) {
			LOG_AR("QueryFullProcessImageName on pid: %d failed with error code: %d", in->injected, W::GetLastError());
		}
	}

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d name: %s threadid: %d rv: %x",
		name, *(ADDRINT*)esp, in->injector, in->injected, buffer, in->resumeThreadId_in, rv);
}

VOID LoadLibraryAHookEntry(const char **lib, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_LoadLibraryA);

	FetchHookTLS;
	in->libA_in = *lib;

	if (lib == NULL || *lib == NULL) return;

	char value[PATH_BUFSIZE];
	GET_STR_TO_UPPER(*lib, value, PATH_BUFSIZE);

	if (strstr(value, "VIRTUALBOX") != NULL || strstr(value, "VBOX") != NULL || strstr(value, "HOOK") != NULL) {
		*lib = BP_FAKEDLL;
		return;
	}

}

VOID LoadLibraryAHookExit(W::HMODULE rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_LoadLibraryA);

	FetchHookTLS;

	W::MODULEINFO moduleInfo = { 0 };
	if (!W::GetModuleInformation(W::GetCurrentProcess(), rv, &moduleInfo, sizeof(moduleInfo))) {
		LOG_AR("GetModuleInformation failed with error code: %d", W::GetLastError());
	}
	
	LOG_AR("# %s - retaddr: %x pid: %d name: %s start: %x end: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->libA_in, moduleInfo.lpBaseOfDll,
		(W::DWORD)moduleInfo.lpBaseOfDll + moduleInfo.SizeOfImage, rv);

}

VOID LoadLibraryWHookEntry(const wchar_t **lib, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_LoadLibraryW);

	FetchHookTLS;
	in->libW_in = *lib;

	if (lib == NULL || *lib == NULL) return;

	char value[PATH_BUFSIZE];
	GET_STR_TO_UPPER(*lib, value, PATH_BUFSIZE);

	if (strstr(value, "VIRTUALBOX") != NULL || strstr(value, "VBOX") != NULL || strstr(value, "HOOK") != NULL) {
		*lib = BP_FAKEDLL_W;
		return;
	}

}

VOID LoadLibraryWHookExit(W::HMODULE rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_LoadLibraryW);

	FetchHookTLS;

	W::MODULEINFO moduleInfo = { 0 };
	if (!W::GetModuleInformation(W::GetCurrentProcess(), rv, &moduleInfo, sizeof(moduleInfo))) {
		LOG_AR("GetModuleInformation failed with error code: %d", W::GetLastError());
	}

	LOG_AR("# %s - retaddr: %x pid: %d name: %ls start: %x end: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->libW_in, moduleInfo.lpBaseOfDll,
		(W::DWORD)moduleInfo.lpBaseOfDll + moduleInfo.SizeOfImage, rv);

}

VOID LdrLoadDllHookEntry(W::PUNICODE_STRING lib, W::HMODULE* hModule, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_LdrLoadDll);

	FetchHookTLS;
	in->_ldrloaddll.library_in = lib->Buffer; // NULL
	in->_ldrloaddll.hModule_out = hModule;

	if (lib == NULL) return;

	char value[PATH_BUFSIZE];
	GET_STR_TO_UPPER(lib->Buffer, value, PATH_BUFSIZE);

	if (strstr(value, "VIRTUALBOX") != NULL || strstr(value, "VBOX") != NULL || strstr(value, "HOOK") != NULL) {
		lib->Buffer = BP_FAKEDLL_W;
		return;
	}
	
}

VOID LdrLoadDllHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_LdrLoadDll);

	FetchHookTLS;
	if (in->_ldrloaddll.hModule_out == NULL) return;
	W::HMODULE* myhModule = in->_ldrloaddll.hModule_out;


	W::MODULEINFO moduleInfo = { 0 };
	if (!W::GetModuleInformation(W::GetCurrentProcess(), *myhModule, &moduleInfo, sizeof(moduleInfo))) {
		LOG_AR("GetModuleInformation failed with error code: %d", W::GetLastError());
	}

	LOG_AR("# %s - retaddr: %x pid: %d hmod: %x name: %ls start: %x end: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), *myhModule, in->_ldrloaddll.library_in, moduleInfo.lpBaseOfDll,
		(W::DWORD)moduleInfo.lpBaseOfDll + moduleInfo.SizeOfImage, rv);

}

VOID SetWindowsHookEntry(int idHook, W::HOOKPROC lpfn, W::HINSTANCE hmod, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SetWindowsHook);

	FetchHookTLS;
	in->_setwinhook.idhook_in = idHook;
	in->_setwinhook.func_in = lpfn;
	in->_setwinhook.hMod_in = hmod;
}

VOID SetWindowsHookExit(W::HHOOK rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SetWindowsHook);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d idhook: %d proc: %x hmod: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_setwinhook.idhook_in, in->_setwinhook.func_in, in->_setwinhook.hMod_in, rv);

}

VOID GlobalAddAtomAEntry(W::LPCSTR lpString, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_GlobalAddAtomA);

	FetchHookTLS;
	in->stringA_in = lpString;
}

VOID GlobalAddAtomAExit(W::ATOM rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_GlobalAddAtomA);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d string: %s rv: %x", name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->stringA_in, rv);

}

VOID GlobalAddAtomWEntry(W::LPCWSTR lpString, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_GlobalAddAtomW);

	FetchHookTLS;
	in->stringW_in = lpString;
}

VOID GlobalAddAtomWExit(W::ATOM rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_GlobalAddAtomW);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d string: %ls rv: %x", name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->stringW_in, rv);

}

VOID NtAddAtomHookEntry(W::PWCHAR AtomName, W::ATOM* Atom, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtAddAtom);

	FetchHookTLS;
	in->_ntaddatom.string_in = AtomName;
	in->_ntaddatom.atom_out = Atom;
}

VOID NtAddAtomHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtAddAtom);

	FetchHookTLS;
	if (in->_ntaddatom.atom_out == NULL) return;
	W::ATOM* myAtom = in->_ntaddatom.atom_out;

	LOG_AR("# %s - retaddr: %x pid: %d string: %ls atom: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_ntaddatom.string_in, *myAtom, rv);

}

VOID FindWindowAHookEntry(W::LPCSTR lpClassName, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_FindWindowA);

	FetchHookTLS;
	in->classNameA_in = lpClassName;

}

VOID FindWindowAHookExit(W::HWND rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_FindWindowA);

	FetchHookTLS;

	W::HMODULE hmod = W::LoadLibraryA("User32.dll");
	*(W::FARPROC*)&pGetWindowThreadProcessId = W::GetProcAddress(hmod, "GetWindowThreadProcessId");
	W::DWORD window_pid = 0;
	W::DWORD hr = pGetWindowThreadProcessId(rv, &window_pid);

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d class: %s rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), window_pid, in->classNameA_in, rv);

}

VOID FindWindowWHookEntry(W::LPCWSTR lpClassName, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_FindWindowW);

	FetchHookTLS;
	in->classNameW_in = lpClassName;

}

VOID FindWindowWHookExit(W::HWND rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_FindWindowW);

	FetchHookTLS;

	W::HMODULE hmod = W::LoadLibraryA("User32.dll");
	*(W::FARPROC*)&pGetWindowThreadProcessId = W::GetProcAddress(hmod, "GetWindowThreadProcessId");
	W::DWORD window_pid = 0;
	W::DWORD hr = pGetWindowThreadProcessId(rv, &window_pid);

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d class: %ls rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), window_pid, in->classNameW_in, rv);

}

VOID SetWindowLongHookEntry(W::HWND hWnd, W::LONG dwNewLong, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SetWindowLong);

	FetchHookTLS;
	in->_setwindowlong.hWnd_in = hWnd;
	in->_setwindowlong.valueWnd_in = dwNewLong;

}

VOID SetWindowLongHookExit(W::LONG rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SetWindowLong);

	FetchHookTLS;

	W::HMODULE hmod = W::LoadLibraryA("User32.dll");
	*(W::FARPROC *)&pGetWindowThreadProcessId = W::GetProcAddress(hmod, "GetWindowThreadProcessId");
	W::DWORD window_pid = 0;
	W::DWORD hr = pGetWindowThreadProcessId(in->hWnd_in, &window_pid);

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d hWindow: %x value: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), window_pid, in->_setwindowlong.hWnd_in, in->_setwindowlong.valueWnd_in, rv);

}

VOID SetWindowLongPtrHookEntry(W::HWND hWnd, W::LONG_PTR dwNewLong, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SetWindowLongPtr);

	FetchHookTLS;
	in->_setwindowlongptr.hWnd_in = hWnd;
	in->_setwindowlongptr.valueWnd_in = dwNewLong;

}

VOID SetWindowLongPtrHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SetWindowLongPtr);

	FetchHookTLS;

	W::HMODULE hmod = W::LoadLibraryA("User32.dll");
	*(W::FARPROC *)&pGetWindowThreadProcessId = W::GetProcAddress(hmod, "GetWindowThreadProcessId");
	W::DWORD window_pid = 0;
	W::DWORD hr = pGetWindowThreadProcessId(in->hWnd_in, &window_pid);

	LOG_AR("# %s - retaddr: %x pid: %d victim: %d hWindow: %x value: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), window_pid, in->_setwindowlongptr.hWnd_in, in->_setwindowlongptr.valueWnd_in, rv);

}

VOID SendNotifyMessageHookEntry(W::HWND hWnd, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SendNotifyMessage);

	FetchHookTLS;
	in->hWnd_in = hWnd;
}

VOID SendNotifyMessageHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_SendNotifyMessage);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d hWindow: %x rv: %x", name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->hWnd_in, rv);

}

VOID RegOpenKeyAHookEntry(W::HKEY hKey, W::LPCSTR lpSubKey, W::PHKEY phkResult, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegOpenKeyA);

	FetchHookTLS;
	in->_regopenkeya.hKey_in = hKey;
	in->_regopenkeya.key_in = lpSubKey;
	in->_regopenkeya.hKRes_out = phkResult;

}

VOID RegOpenKeyAHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegOpenKeyA);

	FetchHookTLS;
	if (in->_regopenkeya.hKRes_out == NULL) return;
	W::PHKEY myhKRes = in->_regopenkeya.hKRes_out;

	LOG_AR("# %s - retaddr: %x pid: %d hKey: %x key: %s hKRes: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_regopenkeya.hKey_in, in->_regopenkeya.key_in, *myhKRes, rv);

}

VOID RegOpenKeyWHookEntry(W::HKEY hKey, W::LPCWSTR lpSubKey, W::PHKEY phkResult, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegOpenKeyW);

	FetchHookTLS;
	in->_regopenkeyw.hKey_in = hKey;
	in->_regopenkeyw.key_in = lpSubKey;
	in->_regopenkeyw.hKRes_out = phkResult;

}

VOID RegOpenKeyWHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegOpenKeyW);

	FetchHookTLS;
	if (in->_regopenkeyw.hKRes_out == NULL) return;
	W::PHKEY myhKRes = in->_regopenkeyw.hKRes_out;

	LOG_AR("# %s - retaddr: %x pid: %d hKey: %x key: %ls hKRes: %x rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_regopenkeyw.hKey_in, in->_regopenkeyw.key_in, *myhKRes, rv);

}

VOID NtOpenKeyHookEntry(W::PHANDLE KeyHandle, W::POBJECT_ATTRIBUTES ObjectAttributes, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateKey);

	FetchHookTLS;
	in->_ntopenkey.hKey_out = KeyHandle;
	in->_ntopenkey.obj_in = ObjectAttributes;

}

VOID NtOpenKeyHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtCreateKey);

	FetchHookTLS;
	if (in->_ntopenkey.hKey_out == NULL) return;
	W::PHANDLE myhKey = in->_ntopenkey.hKey_out;

	LOG_AR("# %s - retaddr: %x pid: %d hKey: %x key: %ls rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), *myhKey, in->_ntopenkey.obj_in->ObjectName->Buffer, rv);

}

VOID RegSetValueAHookEntry(W::HKEY hKey, W::LPCSTR lpValueName, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegSetKeyValueA);

	FetchHookTLS;
	in->_regsetkeya.hKey_in = hKey;
	in->_regsetkeya.value_in = lpValueName;

}

VOID RegSetValueAHookExit(W::LSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegSetKeyValueA);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d hKey: %x name: %s rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_regsetkeya.hKey_in, in->_regsetkeya.value_in, rv);

}

VOID RegSetValueWHookEntry(W::HKEY hKey, W::LPCWSTR lpValueName, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegSetKeyValueW);

	FetchHookTLS;
	in->_regsetkeyw.hKey_in = hKey;
	in->_regsetkeyw.value_in = lpValueName;

}

VOID RegSetValueWHookExit(W::LSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_RegSetKeyValueW);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d hKey: %x name: %ls rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_regsetkeyw.hKey_in, in->_regsetkeyw.value_in, rv);

}

VOID NtSetValueKeyHookEntry(W::HANDLE KeyHandle, W::PUNICODE_STRING ValueName, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtSetValueKey);

	FetchHookTLS;
	in->_ntsetvalkey.hKey_in = KeyHandle;
	in->_ntsetvalkey.value_in = ValueName;

}

VOID NtSetValueKeyHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtSetValueKey);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d hKey: %x name: %ls rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_ntsetvalkey.hKey_in, in->_ntsetvalkey.value_in, rv);

}

VOID NtSetInformationKeyHookEntry(W::HANDLE KeyHandle, W::PVOID KeySetInformation, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtSetInformationKey);

	FetchHookTLS;
	in->_ntsetinfokey.hKey_in = KeyHandle;
	in->_ntsetinfokey.info_in = KeySetInformation;

}

VOID NtSetInformationKeyHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_NtSetInformationKey);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d hKey: %x name: %ls rv: %x",
		name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->_ntsetinfokey.hKey_in, in->_ntsetinfokey.info_in, rv);

}

VOID WriteFileHookEntry(W::HANDLE hFile, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_WriteFile);

	FetchHookTLS;
	in->hFile_in = hFile;

}

VOID WriteFileHookExit(W::BOOL rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_WriteFile);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d hFile: %x rv: %x", name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->hFile_in, rv);

}

VOID NtWriteFileHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_WriteFile);

	FetchHookTLS;

	LOG_AR("# %s - retaddr: %x pid: %d hFile: %x rv: %x", name, *(ADDRINT*)esp, W::GetCurrentProcessId(), in->hFile_in, rv);

}

VOID ExoticInjectionHook(ADDRINT esp, const char* name) {
	CHECK_ESP_RETURN_ADDRESS(esp);

	ACTIVE_HOOK(EN_ExoticInjection);

	LOG_AR("# %s - retaddr: %x pid: %d", name, *(ADDRINT*)esp, W::GetCurrentProcessId());

}