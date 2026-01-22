#pragma once
#include <map>
#include "pin.H"
#include "state.h"
#include "config.h"
#include "logging.h"
#include "wmi.h"

namespace W {
	#define WIN32_LEAN_AND_MEAN
	#include <Windows.h>
	#include <WinUser.h>
	#include <Ws2tcpip.h>
	#include <psapi.h>
	#include <processthreadsapi.h>
}

namespace Functions {
	void Init();
	void AddHooks(IMG img);
	void InitLoggingHooks();
	void AddLoggingHooks(IMG img);
};

//typedef W::WCHAR PIN_OLECHAR; // for SysAllocString (no longer used)

/**********************
HOOKS FOR API FUNCTIONS
**********************/

// commented-out functions were replaced by lower-level hooks
//VOID GetFileAttributesHook(W::LPCSTR * path);
VOID GetAdaptersInfoHookEntry(PIP_ADAPTER_INFO *adapInfo, W::PULONG *size);
VOID GetAdaptersInfoHookExit(ADDRINT ret);
//VOID CreateFileHook();
VOID FindWindowHook(W::LPCTSTR* path1, W::LPCTSTR* path2);
VOID WNetGetProviderNameHookEntry(W::LPTSTR* buffer);
VOID WNetGetProviderNameHookExit();
VOID GetTickCountHook(W::DWORD* ret);
VOID SetTimerHook(W::UINT *time);
VOID WaitForSingleObjectHook(W::DWORD *time);
VOID IcmpCreateFileEntryHook();
VOID IcmpCreateFileExitHook();
VOID IcmpSendEchoHook(W::DWORD *time);
//VOID SysAllocStringHook(const PIN_OLECHAR **path, ADDRINT ip);
VOID GetDiskFreeSpaceHookExit();
VOID FindFirstFileHook(W::LPCTSTR *path);
//VOID GetSystemTimeAsFileTimeHook(W::LPFILETIME *lpSystemTimeAsFileTime);
VOID _popenHook(const char **command);
VOID GetDeviceDriverBaseNameHookEntry(W::LPTSTR *lpBaseName);
VOID GetDeviceDriverBaseNameHookExit();
VOID GetWindowTextHookEntry(W::LPTSTR *lpString);
VOID GetWindowTextHookExit();
VOID GetModuleFileNameHookEntry(W::LPTSTR *name);
VOID GetModuleFileNameHookExit();
//VOID LdrGetDllHandleHook(W::PUNICODE_STRING *p);
VOID SetupDiGetDeviceRegistryPropertyHookExit(ADDRINT ret);
VOID SetupDiGetDeviceRegistryPropertyHookEntry(W::PBYTE *buffer);
VOID CloseHandleHookEntry(W::HANDLE *handle);
VOID CloseHandleHookExit(W::BOOL *ret);
VOID GetCursorPosHookEntry(ADDRINT retAddr, W::LPPOINT *point);
VOID GetCursorPosHookExit();
VOID GetKeyboardLayoutHookExit(W::HKL* ret);
VOID GetSystemInfoHookEntry(W::LPSYSTEM_INFO *lpSystemInfo);
VOID GetSystemInfoHookExit();
VOID GetPwrCapabilitiesHookEntry(W::PSYSTEM_POWER_CAPABILITIES *lpspc);
VOID GetPwrCapabilitiesHookExit();
VOID WMIQueryHookEntry(W::LPCWSTR *query, W::VARIANT **var);
VOID WMIQueryHookExit();
VOID WMIExecQueryHook(W::TCHAR **Query);
VOID ChangeServiceConfigWHook(W::SC_HANDLE *hService);
VOID GetEnvHookEntry(CHAR** var);
BOOL InitiateSystemShutdownExWHook(
	W::LPSTR lpMachineName,
	W::LPSTR lpMessage,
	W::DWORD dwTimeout,
	W::BOOL  bForceAppsClosed,
	W::BOOL  bRebootAfterShutdown,
	W::DWORD dwReason);
//VOID SCardDisconnectHookEntry(W::DWORD *par); // Ramillo out
VOID GetDiskFreeSpaceHookEntry(ADDRINT retAddr,
		W::PULARGE_INTEGER *lpFreeBytesAvailable,
		W::PULARGE_INTEGER *lpTotalNumberOfBytes,
		W::PULARGE_INTEGER *lpTotalNumberOfFreeBytes);

/*DEBUG HOOK*/
VOID CompareStringHook(W::LPCTSTR *s1, W::LPCTSTR *s2);
VOID RtlCompareUnicodeStringHook(W::PCUNICODE_STRING *s1, W::PCUNICODE_STRING *s2);
VOID wcsstrHook(wchar_t** wcs1, const wchar_t** wcs2);
VOID wcscmpHook(wchar_t** wcs1, const wchar_t** wcs2);
VOID strcmpHook(char** wcs1, const char** wcs2);
VOID strstrHook(char** wcs1, const char** wcs2);

/*Logging hooks*/
VOID timeLogHook(ADDRINT retAddr, const char* funName);
VOID logGetSystemTimeAsFileTime(ADDRINT retAddr);

/*INJECTION HOOK*/
VOID CreateProcessAHookEntry(W::LPCSTR lpApplicationName, W::DWORD dwCreationFlags, W::LPPROCESS_INFORMATION lpProcessInformation, ADDRINT esp, const char* name);
VOID CreateProcessAHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID CreateProcessWHookEntry(W::LPCWSTR lpApplicationName, W::DWORD dwCreationFlags, W::LPPROCESS_INFORMATION lpProcessInformation, ADDRINT esp, const char* name);
VOID CreateProcessWHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID NtCreateProcessHookEntry(W::PHANDLE ProcessHandle, ADDRINT esp, const char* name);
VOID NtCreateProcessHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID NtCreateProcessExHookEntry(W::PHANDLE ProcessHandle, W::ULONG Flags, ADDRINT esp, const char* name);
VOID NtCreateProcessExHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID RtlCreateUserProcessHookEntry(W::LPPROCESS_INFORMATION ProcessInformation, ADDRINT esp, const char* name); // PRTL_USER_PROCESS_INFORMATION ?
VOID RtlCreateUserProcessHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID WinExecHookEntry(W::LPCSTR lpCmdLine, ADDRINT esp, const char* name);
VOID WinExecHookExit(W::HANDLE rv, ADDRINT esp, const char* name);
VOID ShellExecuteAHookEntry(W::LPCSTR lpOperation, W::LPCSTR lpFile, W::LPCSTR lpParameters, W::LPCSTR lpDirectory, ADDRINT esp, const char* name);
VOID ShellExecuteAHookExit(W::HINSTANCE rv, ADDRINT esp, const char* name);
VOID ShellExecuteWHookEntry(W::LPCWSTR lpOperation, W::LPCWSTR lpFile, W::LPCWSTR lpParameters, W::LPCWSTR lpDirectory, ADDRINT esp, const char* name);
VOID ShellExecuteWHookExit(W::HINSTANCE rv, ADDRINT esp, const char* name);
VOID ShellExecuteExAHookEntry(W::SHELLEXECUTEINFOA* info, ADDRINT esp, const char* name);
VOID ShellExecuteExAHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID ShellExecuteExWHookEntry(W::SHELLEXECUTEINFOW* info, ADDRINT esp, const char* name);
VOID ShellExecuteExWHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID OpenProcHookEntry(W::DWORD, ADDRINT esp, const char* name);
VOID OpenProcHookExit(W::HANDLE rv, ADDRINT esp, const char* name);
VOID NtOpenProcHookEntry(W::PHANDLE ProcessHandle, W::ACCESS_MASK DesiredAccess, ADDRINT esp, const char* name);
VOID NtOpenProcHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID OpenThreadHookEntry(W::DWORD dwDesiredAccess, W::DWORD dwThreadId, ADDRINT esp, const char* name);
VOID OpenThreadHookExit(W::HANDLE rv, ADDRINT esp, const char* name);
VOID NtOpenThreadHookEntry(W::PHANDLE ThreadHandle, W::ACCESS_MASK DesiredAccess, ADDRINT esp, const char* name);
VOID NtOpenThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID VirtualAllocExHookEntry(W::HANDLE hProcess, W::SIZE_T dwSize, ADDRINT esp, const char* name);
VOID VirtualAllocExHookExit(W::LPVOID rv, ADDRINT esp, const char* name);
VOID NtAllocVirtualMemHookEntry(W::HANDLE ProcessHandle, W::PVOID* BaseAddress, W::PSIZE_T RegionSize, ADDRINT esp, const char* name);
VOID NtAllocVirtualMemHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID VirtualProtectExHookEntry(W::HANDLE hProcess, W::LPVOID lpAddress, W::SIZE_T dwSize, W::DWORD flNewProtect, ADDRINT esp, const char* name);
VOID VirtualProtectExHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID NtProtectVirtualMemoryEntry(W::HANDLE ProcessHandle, W::PVOID* BaseAddress, W::PULONG NumberOfBytesToProtect, W::ULONG NewAccessProtection, ADDRINT esp, const char* name);
VOID NtProtectVirtualMemoryExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID ReadProcessMemoryHookEntry(W::HANDLE hProcess, W::LPCVOID lpBaseAddress, W::SIZE_T nSize, W::SIZE_T* lpNumberOfBytesRead, ADDRINT esp, const char* name);
VOID ReadProcessMemoryHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID Toolhelp32ReadProcessMemoryHookEntry(W::DWORD th32ProcessID, W::LPCVOID lpBaseAddress, W::SIZE_T cbRead, W::SIZE_T* lpNumberOfBytesRead, ADDRINT esp, const char* name);
VOID Toolhelp32ReadProcessMemoryHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID NtReadVirtualMemoryHookEntry(W::HANDLE ProcessHandle, W::PVOID BaseAddress, W::ULONG NumberOfBytesToRead, W::PULONG NumberOfBytesReaded, ADDRINT esp, const char* name);
VOID NtReadVirtualMemoryHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID WriteProcessMemoryHookEntry(W::HANDLE hProcess, W::LPVOID lpBaseAddress, W::SIZE_T nSize, W::SIZE_T* lpNumberOfBytesWritten, ADDRINT esp, const char* name);
VOID WriteProcessMemoryHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID NtWriteVirtualMemoryHookEntry(W::HANDLE ProcessHandle, W::PVOID BaseAddress, W::ULONG NumberOfBytesToWrite, W::PULONG NumberOfBytesWritten, ADDRINT esp, const char* name);
VOID NtWriteVirtualMemoryHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID NtCreateSectionHookEntry(W::PHANDLE SectionHandle, ADDRINT esp, const char* name);
VOID NtCreateSectionHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID NtMapViewOfSectionHookEntry(W::HANDLE SectionHandle, W::HANDLE ProcessHandle, W::PVOID* BaseAddress, W::PULONG ViewSize, ADDRINT esp, const char* name);
VOID NtMapViewOfSectionHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID NtUnmapViewOfSectionHookEntry(W::HANDLE ProcessHandle, W::PVOID BaseAddress, ADDRINT esp, const char* name);
VOID NtUnmapViewOfSectionHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID CreateFileMappingHook(W::HANDLE rv, ADDRINT esp, const char* name);
VOID MapViewOfFileHookEntry(W::HANDLE hFileMappingObject, ADDRINT esp, const char* name);
VOID MapViewOfFileHookExit(W::LPVOID rv, ADDRINT esp, const char* name);
VOID CreateRemoteThreadHookEntry(W::HANDLE hProcess, W::LPTHREAD_START_ROUTINE lpStartAddress, W::LPVOID lpParameter, ADDRINT esp, const char* name);
VOID CreateRemoteThreadHookExit(W::HANDLE rv, ADDRINT esp, const char* name);
VOID NtCreateRemoteThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID RtlCreateUserThreadHookEntry(W::HANDLE ProcessHandle, W::PVOID StartAddress, W::PVOID StartParameter, ADDRINT esp, const char* name);
VOID RtlCreateUserThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID QueueUserAPCHookEntry(W::PAPCFUNC pfnAPC, W::HANDLE hThread, W::ULONG_PTR dwData, ADDRINT esp, const char* name);
VOID QueueUserAPCHookExit(W::DWORD rv, ADDRINT esp, const char* name);
VOID NtQueueAPCHookEntry(W::HANDLE ThreadHandle, W::PIO_APC_ROUTINE ApcRoutine, W::PVOID ApcRoutineContext, ADDRINT esp, const char* name);
VOID NtQueueAPCHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID ContextHookEntry(W::HANDLE hThread, W::PCONTEXT lpContext, ADDRINT esp, const char* name);
VOID ContextHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID NtContextHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID SuspendThreadHookEntry(W::HANDLE hThread, ADDRINT esp, const char* name);
VOID SuspendThreadHookExit(W::DWORD rv, ADDRINT esp, const char* name);
VOID NtSuspendThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID ResumeThreadHookEntry(W::HANDLE hThread, ADDRINT esp, const char* name);
VOID ResumeThreadHookExit(W::DWORD rv, ADDRINT esp, const char* name);
VOID NtResumeThreadHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID LoadLibraryAHookEntry(const char **lib, ADDRINT esp, const char* name);
VOID LoadLibraryAHookExit(W::HMODULE rv, ADDRINT esp, const char* name);
VOID LoadLibraryWHookEntry(const wchar_t **lib, ADDRINT esp, const char* name);
VOID LoadLibraryWHookExit(W::HMODULE rv, ADDRINT esp, const char* name);
VOID LdrLoadDllHookEntry(W::PUNICODE_STRING lib, W::HMODULE* hModule, ADDRINT esp, const char* name);
VOID LdrLoadDllHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID SetWindowsHookEntry(int idHook, W::HOOKPROC lpfn, W::HINSTANCE hmod, ADDRINT esp, const char* name);
VOID SetWindowsHookExit(W::HHOOK rv, ADDRINT esp, const char* name);
VOID GlobalAddAtomAEntry(W::LPCSTR lpString, ADDRINT esp, const char* name);
VOID GlobalAddAtomAExit(W::ATOM rv, ADDRINT esp, const char* name);
VOID GlobalAddAtomWEntry(W::LPCWSTR lpString, ADDRINT esp, const char* name);
VOID GlobalAddAtomWExit(W::ATOM rv, ADDRINT esp, const char* name);
VOID NtAddAtomHookEntry(W::PWCHAR AtomName, W::ATOM* Atom, ADDRINT esp, const char* name);
VOID NtAddAtomHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID FindWindowAHookEntry(W::LPCSTR lpClassName, ADDRINT esp, const char* name);
VOID FindWindowAHookExit(W::HWND rv, ADDRINT esp, const char* name);
VOID FindWindowWHookEntry(W::LPCWSTR lpClassName, ADDRINT esp, const char* name);
VOID FindWindowWHookExit(W::HWND rv, ADDRINT esp, const char* name);
VOID SetWindowLongHookEntry(W::HWND hWnd, W::LONG dwNewLong, ADDRINT esp, const char* name);
VOID SetWindowLongHookExit(W::LONG rv, ADDRINT esp, const char* name);
VOID SetWindowLongPtrHookEntry(W::HWND hWnd, W::LONG_PTR dwNewLong, ADDRINT esp, const char* name);
VOID SetWindowLongPtrHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name);
VOID SendNotifyMessageHookEntry(W::HWND hWnd, ADDRINT esp, const char* name);
VOID SendNotifyMessageHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID RegOpenKeyAHookEntry(W::HKEY hKey, W::LPCSTR lpSubKey, W::PHKEY phkResult, ADDRINT esp, const char* name);
VOID RegOpenKeyAHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name);
VOID RegOpenKeyWHookEntry(W::HKEY hKey, W::LPCWSTR lpSubKey, W::PHKEY phkResult, ADDRINT esp, const char* name);
VOID RegOpenKeyWHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name);
VOID NtOpenKeyHookEntry(W::PHANDLE KeyHandle, W::POBJECT_ATTRIBUTES ObjectAttributes, ADDRINT esp, const char* name);
VOID NtOpenKeyHookExit(W::LONG_PTR rv, ADDRINT esp, const char* name);
VOID RegSetValueAHookEntry(W::HKEY hKey, W::LPCSTR lpValueName, ADDRINT esp, const char* name);
VOID RegSetValueAHookExit(W::LSTATUS rv, ADDRINT esp, const char* name);
VOID RegSetValueWHookEntry(W::HKEY hKey, W::LPCWSTR lpValueName, ADDRINT esp, const char* name);
VOID RegSetValueWHookExit(W::LSTATUS rv, ADDRINT esp, const char* name);
VOID NtSetValueKeyHookEntry(W::HANDLE hKey, W::PUNICODE_STRING valueName, ADDRINT esp, const char* name);
VOID NtSetValueKeyHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID NtSetInformationKeyHookEntry(W::HANDLE hKey, W::PVOID keyInfo, ADDRINT esp, const char* name);
VOID NtSetInformationKeyHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID WriteFileHookEntry(W::HANDLE hFile, ADDRINT esp, const char* name);
VOID WriteFileHookExit(W::BOOL rv, ADDRINT esp, const char* name);
VOID NtWriteFileHookExit(W::NTSTATUS rv, ADDRINT esp, const char* name);
VOID ExoticInjectionHook(ADDRINT esp, const char* name);

// some of the following values might be unused as we
// remove hooks that are no longer necessary
enum {
	SLEEP_INDEX = 0,
	REGQUERYVALUE_INDEX,
	GETFILEATTRIBUTES_INDEX,
	GETADAPTER_INDEX,
	CREATEFILE_INDEX,
	FINDWINDOW_INDEX,
	WGETNET_INDEX,
	//NEXTPROC_INDEX,
	EXECQUERY_INDEX,
	GETTICKCOUNT_INDEX,
	SETTIMER_INDEX,
	WAITOBJ_INDEX,
	ICMPFILE_INDEX,
	ICMPECHO_INDEX,
	ZWQUERY_INDEX,
	SYSALLOC_INDEX,
	WMI_INDEX,
	GETDISKSPACE_INDEX,
	EXECQ_INDEX,
	GETFIRSTFILE_INDEX,
	TIMEASFILE_INDEX,
	POPEN_INDEX,
	VPROTECT_INDEX,
	DEVICEBASE_INDEX,
	WINNAME_INDEX,
	GETMODULE_INDEX,
	GETMODULEX_INDEX,
	LDRHND_INDEX,
	SETUPDEV_INDEX,
	CLOSEH_INDEX,
	GETCUR_INDEX,
	GETENV_INDEX,
	KEYB_INDEX,
	SYSINFO_INDEX,
	POWCAP_INDEX,
	CHANGSERV_INDEX,
	SHUTD_INDEX,
	//SANDBOX LOG
	GETPROC_INDEX,
	GETMODA_INDEX,
	GETMODW_INDEX,
	CONNECT_INDEX,
	//SCARD_INDEX,
	/********* index for registry report ***********/
	REGOPEN_INDEX = 60,
	REGSET_INDEX,
	REGCLOSE_INDEX,
	REGCREATE_INDEX,
	/********* index for special logging hooks ***********/
	NTDELAYEXEC_INDEX = 70,
	NTQUERYPERF_INDEX,
	/*************  index for debug **************/
	CMPSTR_INDEX = 100,
	RTLSTR_INDEX,
	WCSSTR_INDEX,
	WCSCMP_INDEX,
	STRSTR_INDEX,
	STRCMP_INDEX,
	/*************  index for injection **************/
	CREATEPROCA_INDEX = 110,
	CREATEPROCW_INDEX,
	CREATEPROCASUSERA_INDEX,
	CREATEPROCASUSERW_INDEX,
	CREATEPROCTOKEN_INDEX,
	CREATEPROCINTERNALA_INDEX,
	CREATEPROCINTERNALW_INDEX,
	NTCREATEPROC_INDEX,
	NTCREATEPROCEX_INDEX,
	NTCREATEUSERPROC_INDEX,
	RTLCREATEUSERPROC_INDEX,
	WINEXEC_INDEX,
	SHELLEXECUTEA_INDEX,
	SHELLEXECUTEW_INDEX,
	SHELLEXECUTEEXA_INDEX,
	SHELLEXECUTEEXW_INDEX,
	OPENPROC_INDEX,
	NTOPENPROC_INDEX,
	OPENTHREAD_INDEX,
	NTOPENTHREAD_INDEX,
	VIRTUALALLOCEX_INDEX,
	NTALLOCVIRTUALMEM_INDEX,
	VIRTUALPROTECTEX_INDEX,
	NTPROTECTVIRTUALMEM_INDEX,
	READPROCMEM_INDEX,
	TOOLREADPROCMEM_INDEX,
	NTREADPROCMEM_INDEX,
	WRITEPROCMEM_INDEX,
	NTWRITEVIRTUALMEM_INDEX,
	NTCREATESEC_INDEX,
	NTMAPVIEWSEC_INDEX,
	NTUNMAPVIEWSEC_INDEX,
	CREATEFILEMAPPING_INDEX,
	MAPVIEWFILE_INDEX,
	CREATEREMOTETHREAD_INDEX,
	NTCREATETHREADEX_INDEX,
	RTLCREATEUSERTHREAD_INDEX,
	QUEUEAPC_INDEX,
	NTQUEUEAPC_INDEX,
	NTQUEUEAPCEX_INDEX,
	CONTEXT_INDEX,
	NTCONTEXT_INDEX,
	SUSPENDTHREAD_INDEX,
	NTSUSPENDTHREAD_INDEX,
	RESUMETHREAD_INDEX,
	NTRESUMETHREAD_INDEX,
	LOADLIBA_INDEX,
	LOADLIBW_INDEX,
	LDRLOADDLL_INDEX,
	SETWINDOWSHOOK_INDEX,
	ADDATOMA_INDEX,
	ADDATOMW_INDEX,
	NTADDATOM_INDEX,
	FINDWINDOWA_IDX,
	FINDWINDOWW_IDX,
	FINDWINDOWEXA_IDX,
	FINDWINDOWEXW_IDX,
	SETWINDOWLONG_IDX,
	SETWINDOWLONGPTR_IDX,
	SENDNOTIFYMESSAGE_IDX,
	REGOPENKEYA_IDX,
	REGCREATEKEYEXA_IDX,
	REGOPENKEYEXA_IDX,
	REGOPENKEYW_IDX,
	REGCREATEKEYEXW_IDX,
	REGOPENKEYEXW_IDX,
	NTCREATEKEY_IDX,
	REGSETKEYVALUEA_IDX,
	REGSETKEYVALUEEXA_IDX,
	REGSETKEYVALUEW_IDX,
	REGSETKEYVALUEEXW_IDX,
	NTSETVALUEKEY_IDX,
	NTSETINFORMATIONKEY_IDX,
	WRITEFILE_IDX,
	NTWRITEFILE_IDX,
	EXOTICINJECTION_IDX

};

#define MAX_HOOK_FUNCTIONS_INDEX	180 // TODO handle the enum above more nicely

enum {
	LOG_IOC_APINAME_ONLY,
	LOG_IOC_APINAME_IF_NOT_SELF,
	LOG_STRINGFUN_TWO_ARGS,
	LOG_RTLSTR,
	LOG_WCPAIR_ONETWO,
	LOG_CPAIR_ONETWO,
	LOG_KCMPSTR
};