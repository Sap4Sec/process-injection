#pragma once

#include "pin.H" // has to go before winheaders.h or everything will break... meh!
#include "winheaders.h"
#include "itree.h"

namespace State {

	void init();


	struct timeInfo {
		W::DWORD sleepMs; // WaitForSingleObjectHook, SYSHOOKS::NtDelayexecution_entry, INS_patchRtdsc_exit
		W::DWORD sleepMsTick; // GetTickCount, WaitForSingleObjectHook, SYSHOOKS::NtDelayexecution_entry, SYSHOOKS::NtQueryPerformanceCounter_exit
		W::SHORT sleepTime; // NtDelayexecution, IcmpCreateFileEntryHook
		W::DWORD lastMs; // SYSHOOKS::NtDelayexecution_entry
		W::DWORD numLastMs; // SYSHOOKS::NtDelayexecution_entry
		W::DWORD lastMs2; // SYSHOOKS::NtQueryPerformanceCounter
		W::DWORD numLastMs2; // SYSHOOKS::NtQueryPerformanceCounter
		W::DWORD tick; // GetTickCountHook - REQUIRES INITIALIZATION
		UINT64 _edx_eax; // INS_patchRtdsc_exit - REQUIRES INITIALIZATION
		UINT32 _eax; // INS_patchRtdsc_exit
		UINT32 _edx; // INS_patchRtdsc_exit
	};

	struct globalState {
		timeInfo _timeInfo;
		W::SHORT ntQueryCounter;
		W::SHORT flagStep;
		W::BOOL waitForDebugger;
		itreenode_t* dllRangeITree;
	};

	// union would have been great, but how can we rule out nested hooks?
	struct hookEntryArgsTLS {
		ADDRINT cpuid_eax; // INS_patchCpuid_entry
		W::LPBYTE dataQuery; // RegQueryValueEx
		W::LPTSTR buf; // WNetGetProviderNameHookEntry
		W::LPPROCESSENTRY32 lp; // Process32NextEntry
		struct getDiskFreeSpace { // GetDiskFreeSpaceHookEntry
			W::PULARGE_INTEGER lpFreeBytesAvailable;
			W::PULARGE_INTEGER lpTotalNumberOfBytes;
			W::PULARGE_INTEGER lpTotalNumberOfFreeBytes;
		} _getDiskFreeSpace;
		W::LPTSTR driverBaseName; // GetDeviceDriverBaseNameHookEntry
		W::LPTSTR windowName; // GetWindowTextHookEntry
		W::LPTSTR modName; // GetModuleFileNameHookEntry
		struct getAdaptersInfo {  // GetAdaptersInfoHookEntry
			PIP_ADAPTER_INFO macStruct;
			W::PULONG  macSizeStruct;
			W::ULONG  macSizeStructInitial;
		} _getAdaptersInfo;
		W::PBYTE devBuff; // SetupDiGetDeviceRegistryPropertyHookEntry
		W::INT NtCloseFlag; // CloseHandleHookEntry
		W::LPPOINT cursorPoint; // GetCursorPosHookEntry
		W::LPSYSTEM_INFO sysInfo; // GetSystemInfoHookEntry
		W::PSYSTEM_POWER_CAPABILITIES powerCap; // GetPwrCapabilitiesHookEntry
		struct wmiQuery {
			W::VARIANT *varpt; // WMIQueryHookEntry
			W::LPCWSTR queryWMI; // WMIQueryHookEntry
		} _wmiQuery;
		// misc stuff
		ADDRINT retAddr;
		bool retAddrInDLL;
		const char* retAddrInDll_data;
		ADDRINT getDiskFreeSpaceRetAddr;

		// injection
		// [in] & [out] args for Exit callback

		W::DWORD injected;
		W::DWORD injector;

		struct createproca { // CreateProcessA, CreateProcessAsUserA, CreateProcessInternalA
			W::LPCSTR appName_in;
			W::DWORD flags_in;
		} _createproca;
		struct createprocw { // CreateProcessW, CreateProcessAsUserW, CreateProcessWithTokenW, CreateProcessInternalW
			W::LPCWSTR appName_in;
			W::DWORD flags_in;
		} _createprocw;
		W::LPPROCESS_INFORMATION procInfo_out; // CreateProcessA/W
		W::PHANDLE nthProc_out; // NtCreateProcess
		W::ULONG ntFlags_in; // NtCreateProcessEx, NtCreateUserProcess
		W::PHANDLE nthProcEx_out; // NtCreateProcessEx, NtCreateUserProcess
		W::LPPROCESS_INFORMATION rtlprocInfo_out; // RtlCreateUserProcess
		W::LPCSTR cmdLine_in; // WinExec
		struct shellexeca { // ShellExecuteA
			W::LPCSTR operation_in;
			W::LPCSTR file_in;
			W::LPCSTR params_in;
			W::LPCSTR directory_in;
		} _shellexeca;
		struct shellexecw { // ShellExecuteW
			W::LPCWSTR operation_in;
			W::LPCWSTR file_in;
			W::LPCWSTR params_in;
			W::LPCWSTR directory_in;
		} _shellexecw;
		W::SHELLEXECUTEINFOA* shellInfoA_out; // ShellExecuteExA
		W::SHELLEXECUTEINFOW* shellInfoW_out; // ShellExecuteExW
		W::DWORD desiredAccess_in; // OpenProcess, OpenThread
		W::PHANDLE hOpenProc_out; // NtOpenProcess
		W::ACCESS_MASK ntdesiredAccess_in; // NtOpenProcess, NtOpenThread
		W::DWORD threadId_in; // OpenThread
		W::PHANDLE hOpenThread_out; // NtOpenThread
		W::SIZE_T size_in; // VirtualAllocEx, VirtualAllocExNuma
		struct ntalloc { // NtAllocateVirtualMemory
			W::PVOID* baseAddr_out;
			W::PSIZE_T size_out;
		} _ntalloc;
		struct protect { // VirtualProtectEx
			W::LPVOID baseAddr_in;
			W::SIZE_T size_in;
			W::DWORD newProtect_in;
		} _protect;
		struct ntprotect { // NtProtectVirtualMemory
			W::PVOID* baseAddr_out;
			W::PULONG size_out;
			W::ULONG newProtect_in;
		} _ntprotect;
		struct read { // ReadProcessMemory, Toolhelp32ReadProcessMemory
			W::LPCVOID baseAddr_in; 
			W::SIZE_T sizeToRead_in;
			W::SIZE_T* sizeRead_out;
		} _read;
		struct ntread { // NtReadVirtualMemory
			W::PVOID baseAddr_in;
			W::ULONG sizeToRead_in;
			W::PULONG sizeRead_out;
		} _ntread;
		struct write { // WriteProcessMemory
			W::LPVOID baseAddr_in;
			W::SIZE_T sizeToWrite_in;
			W::SIZE_T* sizeWritten_out;
		} _write;
		struct ntwrite { // NtWriteVirtualMemory
			W::LPVOID baseAddr_in;
			W::SIZE_T sizeToWrite_in;
			W::PULONG sizeWritten_out;
		} _ntwrite;
		W::PHANDLE hSection_out; // NtCreateSection
		struct map { // NtMapViewOfSection
			W::HANDLE hSection_in;
			W::PVOID* viewBaseAddr_out;
			W::PULONG viewSize_out;
		} _map;
		W::PVOID viewBaseAddr_in; // NtUnmapViewOfSection
		W::HANDLE hFile_in; // MapViewOfFile, MapViewOfFileEx, MapViewOfFileExNuma, WriteFile/Ex
		struct createthread { // CreateRemoteThread, CreateRemoteThreadEx, NtCreateRemoteThread
			W::LPTHREAD_START_ROUTINE startRoutine_in;
			W::LPVOID param_in;
		} _createthread;
		struct _rtlcreatethread { // RtlCreateUserThread
			W::PVOID startRoutine_in;
			W::PVOID param_in;
		} _rtlcreatethread;
		struct queueapc { // QueueUserAPC
			W::PAPCFUNC func_in;
			W::ULONG_PTR param_in;
		} _queueapc;
		struct ntqueueapc { // NtQueueAPCHookEntry, NtQueueApcThreadEx
			W::PIO_APC_ROUTINE func_in;
			W::PVOID param_in;
		} _ntqueueapc;
		struct context { // GetThreadContext, SetThreadContext, NtGetContextThread, NtSetContextThread
			W::DWORD threadId_in;
			W::PCONTEXT context_out;
		} _context;
		W::DWORD suspendThreadId_in; // SuspendThread, NtSuspendThread
		W::DWORD resumeThreadId_in; // ResumeThread, NtResumeThread, NtAlertResumeThread
		W::PCONTEXT ntContextProc_out; // NtContinue
		const char *libA_in; //LoadLibraryA, LoadLibraryExA
		const wchar_t *libW_in; //LoadLibraryW, LoadLibraryExW
		struct ldrloaddll { //LdrLoadDll
			W::PWSTR library_in;
			W::HMODULE* hModule_out;
		} _ldrloaddll;
		struct setwinhook { // SetWindowsHookEx
			int idhook_in;
			W::HOOKPROC func_in;
			W::HINSTANCE hMod_in;
		} _setwinhook;
		W::LPCSTR stringA_in; // GlobalAddAtomA
		W::LPCWSTR stringW_in; // GlobalAddAtomW
		struct ntaddatom { // NtAddAtom
			W::PWCHAR string_in;
			W::ATOM* atom_out;
		} _ntaddatom;
		W::LPCSTR classNameA_in; // FindWindowA/ExA
		W::LPCWSTR classNameW_in; // FindWindowW/ExW
		struct setwindowlong { // SetWindowLongA/W
			W::HWND hWnd_in;
			W::LONG valueWnd_in;
		} _setwindowlong;
		struct setwindowlongptr { // SetWindowLongA/W
			W::HWND hWnd_in;
			W::LONG_PTR valueWnd_in;
		} _setwindowlongptr;
		W::HWND hWnd_in; // SendNotifyMessageA/W
		struct regopenkeya { // RegCreateKeyA, RegCreateKeyExA, RegOpenKeyA, RegOpenKeyExA
			W::HKEY hKey_in;
			W::LPCSTR key_in;
			W::PHKEY hKRes_out;
		} _regopenkeya;
		struct regopenkeyw { // RegCreateKeyW, RegCreateKeyExW, RegOpenKeyW, RegOpenKeyExW
			W::HKEY hKey_in;
			W::LPCWSTR key_in;
			W::PHKEY hKRes_out;
		} _regopenkeyw;
		struct ntopenkey { // NtOpenKey, NtOpenKeyEx, NtCreateKey
			W::POBJECT_ATTRIBUTES obj_in;
			W::PHANDLE hKey_out;
		} _ntopenkey;
		struct regsetkeya { // RegSetValueA, RegSetValueExA
			W::HKEY hKey_in;
			W::LPCSTR value_in;
		} _regsetkeya;
		struct regsetkeyw { // RegSetValueW, RegSetValueExW
			W::HKEY hKey_in;
			W::LPCWSTR value_in;
		} _regsetkeyw;
		struct ntsetvalkey_in { // NtSetValueKey
			W::HANDLE hKey_in;
			W::PUNICODE_STRING value_in;
		} _ntsetvalkey;
		struct ntsetinfokey { // NtSetInformationKey
			W::HANDLE hKey_in;
			W::PVOID info_in;
		} _ntsetinfokey;

	};

	// timing info
	//W::DWORD tick;

	// access methods
	globalState* getGlobalState();
	hookEntryArgsTLS* getHookEntryTLSArgs();
};


extern State::hookEntryArgsTLS _hookEntryTLSArgs;
//extern State::timeInfo _timeInfo;
extern State::globalState _globalState;

#define FetchHookTLS		State::hookEntryArgsTLS* in = &_hookEntryTLSArgs;
#define FetchTimeState		State::timeInfo* tinfo = &_globalState._timeInfo;
#define FetchGlobalState	State::globalState* gs = &_globalState;
