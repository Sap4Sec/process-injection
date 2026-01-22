import argparse
import sys
import glob
import os
import re
import logging
from typing import Dict, List, Any, Optional, Set, Callable
from collections import defaultdict

from event_dicts import *
from injection_analyzer import InjectionAnalyzer

# Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

# Constants
NT_SUCCESS = int("0x3FFFFFFF", 16)

API_HOOKS = {
    # PID-keyed
    "create_proc": re.compile(
        r"CreateProcessA|CreateProcessW|CreateProcessAsUserA|CreateProcessAsUserW|"
        r"CreateProcessWithTokenW|CreateProcessInternalA|CreateProcessInternalW|"
        r"NtCreateProcess|NtCreateProcessEx|NtCreateUserProcess|RtlCreateUserProcess"
    ),
    "create_section": re.compile(r"NtCreateSection"),
    "load_lib": re.compile(r"LoadLibraryA|LoadLibraryW|LoadLibraryExA|LoadLibraryExW|LdrLoadDll"),
    "set_windows_hook": re.compile(r"SetWindowsHookExA|SetWindowsHookExW"),
    "add_atom": re.compile(r"GlobalAddAtomA|GlobalAddAtomW|NtAddAtom"),
    "find_window": re.compile(r"FindWindowA|FindWindowW|FindWindowExA|FindWindowExW"),
    "send_notify_message": re.compile(r"SendNotifyMessageA|SendNotifyMessageW"),
    "open_key": re.compile(
        r"RegCreateKeyA|RegCreateKeyW|RegCreateKeyExA|RegCreateKeyExW|"
        r"RegOpenKeyA|RegOpenKeyW|RegOpenKeyExA|RegOpenKeyExW|"
        r"NtCreateKey|NtOpenKey|NtOpenKeyEx"
    ),
    "set_key_value": re.compile(
        r"RegSetKeyValueA|RegSetKeyValueW|RegSetValueExA|RegSetValueExW|"
        r"NtSetValueKey|NtSetInformationKey"
    ),
    # Victim-keyed
    "alloc": re.compile(r"VirtualAllocEx|VirtualAllocExNuma|NtAllocateVirtualMemory"),
    "protect": re.compile(r"VirtualProtectEx|NtProtectVirtualMemory"),
    "write": re.compile(r"WriteProcessMemory|NtWriteVirtualMemory"),
    "map": re.compile(r"NtMapViewOfSection"),
    "unmap": re.compile(r"NtUnmapViewOfSection"),
    "new_exec": re.compile(
        r"CreateRemoteThread|CreateRemoteThreadEx|NtCreateThreadEx|RtlCreateUserThread"
    ),
    "async_exec": re.compile(r"QueueUserAPC|NtQueueApcThread|NtQueueApcThreadEx"),
    "suspend": re.compile(r"SuspendThread|NtSuspendThread"),
    "hijacked_exec": re.compile(r"ResumeThread|NtResumeThread|NtAlertResumeThread"),
    "get_context": re.compile(r"GetThreadContext|NtGetContextThread"),
    "set_context": re.compile(r"SetThreadContext|NtSetContextThread"),
    "set_window_long": re.compile(
        r"SetWindowLongA|SetWindowLongW|SetWindowLongPtrA|SetWindowLongPtrW"
    ),
    "create_transaction": re.compile(r"CreateTransaction|NtCreateTransaction"),
    "create_file_transacted": re.compile(r"CreateFileTransactedA|CreateFileTransactedW"),
}

# Small helpers
def _extract_field(data, key, default=0, base=10):
    try:
        return int(data[data.index(key) + 1], base) if key in data else default
    except (ValueError, IndexError):
        return default

def _parse_time(line: str) -> Optional[str]:
    """Extract 17-digit timestamp at start of line."""
    m = re.match(r"^(\d{17})", line)
    return m.group(1) if m else None

def _nt_rv_success(rv_str: str) -> bool:
    """Check NTSTATUS-style hex return value for success."""
    rv = int(rv_str, 16)
    return 0 <= rv <= NT_SUCCESS # STATUS_SUCCESS

# PID-keyed parsers
def _parse_create_process(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int
) -> None:
    victim = 0
    flags = 0

    if "CreateProcessA" in line or "CreateProcessW" in line or \
       "CreateProcessAsUserA" in line or "CreateProcessAsUserW" in line or \
       "CreateProcessWithTokenW" in line or \
       "CreateProcessInternalA" in line or "CreateProcessInternalW" in line:
        rv = int(data[-1])
        if rv != 0: # If the function fails, the return value is zero
            victim = _extract_field(data, "victim:")
            if not victim:
                return
            flags = _extract_field(data, "flags:", base=16)
            add_create_proc(dict_, line, time, pid, victim, flags)
    elif ("NtCreateProcess" in line and "NtCreateProcessEx" not in line) or ("RtlCreateUserProcess" in line):
        victim = _extract_field(data, "victim:")
        if not victim:
            return
        if "[syscall]" in line or _nt_rv_success(data[-1]):
                add_create_proc(dict_, line, time, pid, victim, 0)
    elif "NtCreateProcessEx" in line or "NtCreateUserProcess" in line:
        victim = _extract_field(data, "victim:")
        if not victim:
            return
        flags = _extract_field(data, "flags:", base=16)
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            add_create_proc(dict_, line, time, pid, victim, flags)

def _parse_create_section(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int
) -> None:
    hsec = _extract_field(data, "hsec:", base=16)
    if not hsec:
        return

    if "[syscall]" in line or _nt_rv_success(data[-1]):
        add_create_section(dict_, line, time, pid, hsec)

def _parse_load_library(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    addrs: set
) -> None:
    def extract_dll_name(s: str) -> Optional[str]:
        try:
            return s.split("name: ")[1].split(" start:")[0]
        except IndexError:
            return None

    dll_name = extract_dll_name(line)
    start = _extract_field(data, "start:", base=16)
    end = _extract_field(data, "end:", base=16)
    
    if "LoadLibraryA" in line or "LoadLibraryW" in line or \
       "LoadLibraryExA" in line or "LoadLibraryExW" in line:
        rv = int(data[-1], 16)
        if rv != 0: # If the function fails, the return value is NULL
            add_load_lib(dict_, line, time, pid, rv, dll_name, start, end)
    elif "LdrLoadDll" in line:
        if not _nt_rv_success(data[-1]):
            return
        hmod = _extract_field(data, "hmod:", base=16)
        add_load_lib(dict_, line, time, pid, hmod, dll_name, start, end)

def _parse_set_windows_hook(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int
) -> None:
    rv = int(data[-1], 16)
    if rv == 0: # If the function fails, the return value is NULL
        return
    
    idhook = _extract_field(data, "idhook:")
    proc = _extract_field(data, "proc:", base=16)
    hmod = _extract_field(data, "hmod:", base=16)
    if not (proc and hmod):
        return

    add_set_windows_hook(dict_, line, time, pid, idhook, proc, hmod)

def _parse_add_atom(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int
) -> None:
    def extract_string_field(s: str) -> str:
        try:
            if "GlobalAddAtom" in s:
                return s.split("string: ")[1].split(" rv:")[0]
            return s.split("string: ")[1].split(" atom:")[0]
        except IndexError:
            return ""

    success = False
    handle = 0
    if "GlobalAddAtomA" in line or "GlobalAddAtomW" in line:
        rv = int(data[-1], 16)
        success = rv != 0 # If the function fails, the return value is zero
        handle = rv
    elif "NtAddAtom" in line:
        if "[syscall]" in line:
            success = True
        else:
            success = _nt_rv_success(data[-1])
        handle = _extract_field(data, "atom:", base=16)
    
    if not success or not handle:
        return
    
    string = extract_string_field(line)
    if not string:
        return

def _parse_find_window(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    rv = int(data[-1], 16)
    if rv == 0:
        return
    
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    class_name = _extract_field(data, "class:")
    if not class_name:
        return
    
    add_find_window(dict_, line, time, pid, victim, rv, class_name)

def _parse_send_notify_message(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int
) -> None:
    hwindow = _extract_field(data, "hWindow:", base=16)
    if not hwindow:
        return
    add_send_notify_message(dict_, line, time, pid, hwindow)

def _parse_open_key(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int
) -> None:
    def extract_key_field(s: str) -> str:
        try:
            if "RegCreateKey" in s or "RegOpenKey" in s:
                return s.split("key: ")[1].split(" hKRes:")[0]
        except IndexError:
            pass

        try:
            if " rv:" in s:
                return s.split("key: ")[1].split(" rv:")[0]
            return s.split("key: ")[1]
        except IndexError:
            return ""

    success = False
    hkey = 0
    if "RegCreateKeyA" in line or "RegCreateKeyW" in line or \
       "RegCreateKeyExA" in line or "RegCreateKeyExW" in line or \
       "RegOpenKeyA" in line or "RegOpenKeyW" in line or \
       "RegOpenKeyExA" in line or "RegOpenKeyExW" in line:
        rv = int(data[-1], 16)
        success = rv == 0 # ERROR_SUCCESS
        hkey = _extract_field(data, "hKRes:", base=16)
    elif "NtCreateKey" in line or "NtOpenKey" in line or "NtOpenKeyEx" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True
        hkey = _extract_field(data, "hKey:", base=16)
    
    if not success or not hkey:
        return
    
    key = extract_key_field(line)
    if not key:
        return
    
    add_open_key(dict_, line, time, pid, hkey, key)

def _parse_set_key_value(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int
) -> None:
    def extract_name_field(s: str) -> str:
        try:
            if "RegSetKeyValue" in s or "RegSetValueEx" in s:
                return s.split("name: ")[1].split(" rv:")[0]
        except IndexError:
            return ""
        try:
            return s.split("name: ")[1].split()[0]
        except IndexError:
            return ""

    success = False
    if "RegSetKeyValueA" in line or "RegSetKeyValueW" in line or \
       "RegSetValueExA" in line or "RegSetValueExW" in line:
        rv = int(data[-1], 16)
        success = rv == 0 # ERROR_SUCCESS
    elif "NtSetValueKey" in line or "NtSetInformationKey" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True
    
    if not success:
        return
    
    hkey = _extract_field(data, "hKey:", base=16)
    name = extract_name_field(line)
    if not hkey or not name:
        return
    
    add_set_key_value(dict_, line, time, pid, hkey, name)

# Victim-keyed parsers
def _parse_alloc(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return

    success = False
    base_or_rv = 0
    if "VirtualAllocEx" in line or "VirtualAllocExNuma" in line:
        rv = int(data[-1], 16)
        success = rv != 0 # If the function fails, the return value is NULL
        base_or_rv = rv
    elif "NtAllocateVirtualMemory" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True
        base_or_rv = _extract_field(data, "baseaddr:", base=16)

    if not success:
        return
    
    size = _extract_field(data, "size:", base=16)
    if not size:
        return
    
    add_alloc(dict_, line, time, pid, victim, base_or_rv, size)

def _parse_protect(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    baseaddr = _extract_field(data, "baseaddr:", base=16)
    size = _extract_field(data, "size:", base=16)
    new_protect = _extract_field(data, "newProtect:", base=16)
    if not (baseaddr and size and new_protect):
        return
    
    success = False
    if "VirtualProtectEx" in line:
        rv = int(data[-1], 16)
        success = rv != 0 # If the function fails, the return value is zero
    elif "NtProtectVirtualMemory" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True

    if success:
        add_protect(dict_, line, time, pid, victim, baseaddr, size, new_protect)

def _parse_write(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    start = _extract_field(data, "baseaddr:", base=16)
    size = _extract_field(data, "size:", base=16)
    if not (start and size):
        return
    
    success = False
    if "WriteProcessMemory" in line:
        rv = int(data[-1])
        success = rv != 0 # If the function fails, the return value is zero
    elif "NtWriteVirtualMemory" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True

    if success:
        add_write(dict_, line, time, pid, victim, start, size)

def _parse_map(
    data: List[str],
    line: str,
    time: str,
    dict1_: Dict[int, List[Dict]],
    dict2_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    if not ("[syscall]" in line or _nt_rv_success(data[-1])):
        return
    
    victim = _extract_field(data, "victim:")
    if not victim:
        return
    
    start = _extract_field(data, "baseaddr:", base=16)
    size = _extract_field(data, "size:", base=16)
    hsec = _extract_field(data, "hsec:", base=16)
    if not (start and size and hsec):
        return
    
    add_write(dict1_, line, time, pid, victim, start, size)
    add_map(dict2_, line, time, pid, victim, start, size, hsec)

def _parse_unmap(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    if not ("[syscall]" in line or _nt_rv_success(data[-1])):
        return

    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    baseaddr = _extract_field(data, "baseaddr:", base=16)
    if not baseaddr:
        return
    
    add_unmap(dict_, line, time, pid, victim, baseaddr)

def _parse_new_exec(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    start = _extract_field(data, "startaddr:", base=16)
    param = _extract_field(data, "param:", base=16)
    if not start:
        return

    success = False
    if "CreateRemoteThread" in line or "CreateRemoteThreadEx" in line:
        rv = int(data[-1], 16)
        success = rv != 0 # If the function fails, the return value is NULL
    elif "NtCreateThreadEx" in line or "RtlCreateUserThread" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True

    if success:
        add_new_exec(dict_, line, time, pid, victim, start, param)

def _parse_async_exec(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return

    start = _extract_field(data, "startaddr:", base=16)
    param = _extract_field(data, "param:", base=16)
    if not start:
        return

    success = False
    if "QueueUserAPC" in line:
        rv = int(data[-1], 16)
        success = rv != 0 # If the function fails, the return value is zero
    elif "NtQueueApcThread" in line or "NtQueueApcThreadEx" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True
            
    if success:
        add_async_exec(dict_, line, time, pid, victim, start, param)

def _parse_hijacked_exec(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    success = False
    if (
        "ResumeThread" in line
        and "NtResumeThread" not in line
        and "NtAlertResumeThread" not in line
    ):
        rv = data[-1]
        success = rv != "ffffffff" # If the function fails, the return value is (DWORD) -1
    elif "NtResumeThread" in line or "NtAlertResumeThread" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True
            
    if not success:
        return

    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return

    tid = _extract_field(data, "threadid:")
    if not tid:
        return

    add_hijacked_exec(dict_, line, time, pid, victim, tid)

def _parse_suspend(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    success = False
    if "SuspendThread" in line and "NtSuspendThread" not in line:
        rv = data[-1]
        success = rv != "ffffffff" # If the function fails, the return value is (DWORD) -1
    elif "NtSuspendThread" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True

    if not success:
        return
    
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    tid = _extract_field(data, "threadid:")
    if not tid:
        return
    
    add_suspend(dict_, line, time, pid, victim, tid)

def _parse_get_context(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return

    tid = _extract_field(data, "threadid:")
    context = _extract_field(data, "context:", base=16)
    eax = _extract_field(data, "eax:", base=16)
    eip = _extract_field(data, "eip:", base=16)
    if not (tid and context and eax and eip):
        return

    success = False
    if "GetThreadContext" in line:
        rv = int(data[-1], 16)
        success = rv != 0 # If the function fails, the return value is zero
    elif "NtGetContextThread" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True
    
    if success:
        add_get_context(dict_, line, time, pid, victim, tid, context, eax, eip)

def _parse_set_context(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    tid = _extract_field(data, "threadid:")
    context = _extract_field(data, "context:", base=16)
    eax = _extract_field(data, "eax:", base=16)
    eip = _extract_field(data, "eip:", base=16)
    if not (tid and context and eax and eip):
        return
    
    success = False
    if "SetThreadContext" in line:
        rv = int(data[-1], 16)
        success = rv != 0 # If the function fails, the return value is zero
    elif "NtSetContextThread" in line:
        if "[syscall]" in line or _nt_rv_success(data[-1]):
            success = True
    
    if success:
        add_set_context(dict_, line, time, pid, victim, tid, context, eax, eip)

def _parse_set_window_long(
    data: List[str],
    line: str,
    time: str,
    dict_: Dict[int, List[Dict]],
    pid: int,
    victim: int
) -> None:
    rv = int(data[-1], 16)
    if rv == 0: # If the function fails, the return value is zero
        return
    
    victim = _extract_field(data, "victim:")
    if not victim or pid == victim:
        return
    
    hwindow = _extract_field(data, "hWindow:", base=16)
    value = _extract_field(data, "value:", base=16)
    if not (hwindow and value):
        return
    
    add_set_window_long(dict_, line, time, pid, victim, hwindow, value)

def _parse_exotic_clue(
    line: str,
    time: str,
    dict_: List[str],
) -> None:
    add_exotic_clue(dict_, line, time)


# -----------------------------------------------------------------------------
# Line dispatcher
# -----------------------------------------------------------------------------
def process_line(
    line: str,
    proc_dicts: Dict[str, Dict[int, List[Dict]]],
    victim_dicts: Dict[str, Dict[int, List[Dict]]],
    exotic_dicts: Dict[str, List[Dict]],   
    load_lib_addrs: Set[int],
    get_atom_addrs: Set[int],
    injector_pid: Optional[int] = None
) -> None:
    time = _parse_time(line)
    if not time:
        return

	# Special instrumentation markers
    if "LoadLibrary_addr:" in line:
        parts = line.split()
        for i in parts[2:7]:
            try:
                load_lib_addrs.add(int(i, 16))
            except ValueError:
                logger.warning(f"Invalid hex in LoadLibrary_addr: {i}")
        return

    if "GlobalGetAtomName_addr:" in line:
        parts = line.split()
        for i in (2, 3):
            if i < len(parts):
                try:
                    get_atom_addrs.add(int(parts[i], 16))
                except ValueError:
                    logger.warning(f"Invalid hex in GlobalGetAtomName_addr: {parts[i]}")
        return

    # Only process lines with API markers
    if " # " not in line:
        return

    data = re.split(r"\s+|,", line)[1:]
    pid =  _extract_field(data, "pid:")
    if pid <= 0:
        # logger.debug(f"Skipping invalid PID {pid} in line: {line}")
        return

    handler_map: Dict[str, Callable[[], None]] = {
        # PID-keyed
        "create_proc": lambda: _parse_create_process(
            data, line, time, proc_dicts["create_proc"], pid
        ),
        "create_section": lambda: _parse_create_section(
            data, line, time, proc_dicts["create_section"], pid
        ),
        "load_lib": lambda: _parse_load_library(
            data, line, time, proc_dicts["load_lib"], pid, load_lib_addrs
        ),
        "set_windows_hook": lambda: _parse_set_windows_hook(
            data, line, time, proc_dicts["set_windows_hook"], pid
        ),
        "add_atom": lambda: _parse_add_atom(
            data, line, time, proc_dicts["add_atom"], pid
        ),
        "find_window": lambda: _parse_find_window(
            data, line, time, proc_dicts["find_window"], pid, _extract_field(data, "victim:")
        ),
        "send_notify_message": lambda: _parse_send_notify_message(
            data, line, time, proc_dicts["send_notify_message"], pid
        ),
        "open_key": lambda: _parse_open_key(
            data, line, time, proc_dicts["open_key"], pid
        ),
        "set_key_value": lambda: _parse_set_key_value(
            data, line, time, proc_dicts["set_key_value"], pid
        ),
        # Victim-keyed
        "alloc": lambda: _parse_alloc(
            data, line, time, victim_dicts["alloc"], pid, _extract_field(data, "victim:")
        ),
        "protect": lambda: _parse_protect(
            data, line, time, victim_dicts["protect"], pid, _extract_field(data, "victim:")
        ),
        "write": lambda: _parse_write(
            data, line, time, victim_dicts["write"], pid, _extract_field(data, "victim:")
        ),
        "map": lambda: _parse_map(
            data, line, time, victim_dicts["write"], victim_dicts["map"], pid, _extract_field(data, "victim:")
        ),
        "unmap": lambda: _parse_unmap(
            data, line, time, victim_dicts["unmap"], pid, _extract_field(data, "victim:")
        ),
        "new_exec": lambda: _parse_new_exec(
            data, line, time, victim_dicts["new_exec"], pid, _extract_field(data, "victim:")
        ),
        "async_exec": lambda: _parse_async_exec(
            data, line, time, victim_dicts["async_exec"], pid, _extract_field(data, "victim:")
        ),
        "hijacked_exec": lambda: _parse_hijacked_exec(
            data, line, time, victim_dicts["hijacked_exec"], pid, _extract_field(data, "victim:")
        ),
        "suspend": lambda: _parse_suspend(
            data, line, time, victim_dicts["suspend"], pid, _extract_field(data, "victim:")
        ),
        "get_context": lambda: _parse_get_context(
            data, line, time, victim_dicts["get_context"], pid, _extract_field(data, "victim:")
        ),
        "set_context": lambda: _parse_set_context(
            data, line, time, victim_dicts["set_context"], pid, _extract_field(data, "victim:")
        ),
        "set_window_long": lambda: _parse_set_window_long(
            data, line, time, victim_dicts["set_window_long"], pid, _extract_field(data, "victim:")
        ),
        "create_transaction": lambda: _parse_exotic_clue(line, time, exotic_dicts["create_transaction"]
        ),
        "create_file_transacted": lambda: _parse_exotic_clue(line, time, exotic_dicts["create_file_transacted"]
        ),
    }

    for api_type, pattern in API_HOOKS.items():
        if pattern.search(line):
            handler = handler_map.get(api_type)
            if not handler:
                return
            try:
                handler() # Execute the lambda
            except (ValueError, IndexError, KeyError) as e:
                logger.warning(f"Skipping malformed {api_type}: {line[:100]}... ({e})")
            return


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Parses all *.log files in a sample directory for process injection analysis."
    )

    parser.add_argument(
        "-d", "--directory",
        required=True,
        help="Path to sample directory containing .log files"
    )

    return parser.parse_args()


# -----------------------------------------------------------------------------
# Main application logic
# -----------------------------------------------------------------------------

def main():
	args = parse_args()
	log_path = args.directory
	if not os.path.isdir(log_path):
		logger.error(f"Error: '{log_path}' is not a valid directory.")
		sys.exit(1)

	log_files = sorted(glob.glob(os.path.join(log_path, "*.log")))
	if not log_files:
		logger.error("Error: No .log files found in the specified directory.")
		sys.exit(1)
	# logger.debug(f"Processing {len(log_files)} log files")

	# Data structures
	proc_dicts: Dict[str, Dict[int, List[Dict]]] = defaultdict(dict)
	victim_dicts: Dict[str, Dict[int, List[Dict]]] = defaultdict(dict)
	exotic_dicts: Dict[str, List[Dict]] = defaultdict(list)
	load_lib_addrs: Set[int] = set()
	get_atom_addrs: Set[int] = set()

	for sample in log_files:
		# logger.debug(f"Parsing {sample}")
		try:
			with open(sample, "r", errors="ignore") as f:
				lines = f.readlines()

			for line in lines:
				line = line.strip()
				# logger.debug(f"{line}")
				if not line:
					continue
				process_line(line, proc_dicts, victim_dicts, exotic_dicts, load_lib_addrs, get_atom_addrs)

			# logger.debug(f"LoadLibrary addresses: {load_lib_addrs}")
			# logger.debug(f"GlobalGetAtomName addresses: {get_atom_addrs}")
		except OSError as exc:
			logger.warning("Failed to read %s: %s", sample, exc)
	
	# Run analysis
	logger.info("Running injection analysis...")
	inj_analyzer = InjectionAnalyzer(
		alloc_dict=victim_dicts["alloc"],
		write_dict=victim_dicts["write"],
		protect_dict=victim_dicts["protect"],
		unmap_dict=victim_dicts["unmap"],
		new_exec_dict=victim_dicts["new_exec"],
		async_exec_dict=victim_dicts["async_exec"],
		hijacked_exec_dict=victim_dicts["hijacked_exec"],
		set_context_dict=victim_dicts["set_context"],
		get_context_dict=victim_dicts["get_context"],
		suspend_dict=victim_dicts["suspend"],
		create_process_dict=proc_dicts["create_proc"],
		create_section_dict=proc_dicts["create_section"],
		map_section_dict=victim_dicts["map"],
		load_lib_dict=proc_dicts["load_lib"],
		set_windows_hook_dict=proc_dicts["set_windows_hook"],
		add_atom_dict=proc_dicts["add_atom"],
		find_window_dict=proc_dicts["find_window"],
		set_window_dict=victim_dicts["set_window_long"],
		send_notify_dict=proc_dicts["send_notify_message"],
		open_key_dict=proc_dicts["open_key"],
		set_key_dict=proc_dicts["set_key_value"],
		create_transaction=exotic_dicts["create_transaction"],
		create_file_transacted=exotic_dicts["create_file_transacted"],
		loadLib_addr=load_lib_addrs,
		getAtom_addr=get_atom_addrs,
        logger=logger,
	)

	try:
		inj_analyzer.analyze()
	except Exception as exc:
		logger.warning(f"Analysis failed: {exc}")
		sys.exit(1)

	logger.info("Analysis complete.")


# -----------------------------------------------------------------------------
# Entry point
# -----------------------------------------------------------------------------

if __name__ == "__main__":
    main()
