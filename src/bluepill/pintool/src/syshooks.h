#pragma once
#include "syshooking.h"

namespace SYSHOOKS {
	// BluePill
	VOID NtDelayexecution_entry(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQueryDirectoryObject_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtOpenKey_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std); // process injection
	VOID NtOpenKeyEx_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std); // process injection
	VOID NtCreateFile_entry(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtEnumerateKey_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQueryValueKey_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQueryAttributesFile_entry(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQueryObject_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtUserEnumDisplayDevices_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtUserFindWindowEx_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQuerySystemInformation_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQueryInformationProcess_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQueryPerformanceCounter_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);

	// SoK DBI Anti-evasion
	VOID GenericScan_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID GenericHookDereference_exit(syscall_t *sc, CONTEXT *ctx, UINT32 argNum);
	VOID NtUnmapViewOfSection_entry(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtProtectVirtualMemory_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtUnmapViewOfSection_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtFreeVirtualMemory_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtFreeUserPhysicalPages_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtQueryVirtualMemory_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtAllocateVirtualMemory_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtAllocateUserPhysicalPages_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtMapViewOfSection_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);
	VOID NtGetMUIRegistryInfo_exit(syscall_t *sc, CONTEXT *ctx, SYSCALL_STANDARD std);

	// process injection
	VOID NtCreateProcess_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtCreateProcessEx_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtCreateUserProcess_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtOpenProcHook_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtOpenThreadHook_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtReadVirtualMemory_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtWriteVirtualMemory_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtCreateSection_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtCreateThreadEx_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtQueueApcThread_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtQueueApcThreadEx_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtGetContextThread_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtSetContextThread_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtSuspendThread_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtResumeThread_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtAlertResumeThread_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtContinue_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtSuspendProcess_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtResumeProcess_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtAddAtom_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtCreateKey_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtSetValueKey_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtSetInformationKey_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtWriteFile_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtCreateTransaction_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);
	VOID NtRollbackTransaction_exit(syscall_t * sc, CONTEXT * ctx, SYSCALL_STANDARD std);

}