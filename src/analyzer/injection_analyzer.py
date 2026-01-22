import logging
from typing import Dict, Set, Tuple, List, Any
from ordered_set import OrderedSet

# Constants
PAYLOAD_ALIGNMENT = int("0x1000", 16) # Alignment granularity for PE sections (4 KB)
SHELLCODE_UPPERBOUND = int("0xC800", 16) # Approximate upper size threshold for shellcode payloads (~50 KB)

__all__ = ['InjectionAnalyzer']

class InjectionAnalyzer:
    """
    Detects process injection techniques by correlating memory allocation,
    write, and execution patterns, and refines them to classify known
    injection types.
    """
    
    def __init__(
        self,
        *,
        alloc_dict: Dict,
        write_dict: Dict,
        protect_dict: Dict,
        unmap_dict: Dict,
        new_exec_dict: Dict,
        async_exec_dict: Dict,
        hijacked_exec_dict: Dict,
        set_context_dict: Dict,
        get_context_dict: Dict,
        suspend_dict: Dict,
        create_process_dict: Dict,
        create_section_dict: Dict,
        map_section_dict: Dict,
        load_lib_dict: Dict,
        set_windows_hook_dict: Dict,
        add_atom_dict: Dict,
        find_window_dict: Dict,
        set_window_dict: Dict,
        send_notify_dict: Dict,
        open_key_dict: Dict,
        set_key_dict: Dict,
        create_transaction: List,
        create_file_transacted: List,
        loadLib_addr: Set[int],
        getAtom_addr: Set[int],
        logger: logging.Logger,
    ):
        self.alloc_dict = alloc_dict
        self.write_dict = write_dict
        self.protect_dict = protect_dict
        self.unmap_dict = unmap_dict
        self.new_exec_dict = new_exec_dict
        self.async_exec_dict = async_exec_dict
        self.hijacked_exec_dict = hijacked_exec_dict
        self.set_context_dict = set_context_dict
        self.get_context_dict = get_context_dict
        self.suspend_dict = suspend_dict
        self.create_process_dict = create_process_dict
        self.create_section_dict = create_section_dict
        self.map_section_dict = map_section_dict
        self.load_lib_dict = load_lib_dict
        self.set_windows_hook_dict = set_windows_hook_dict
        self.add_atom_dict = add_atom_dict
        self.find_window_dict = find_window_dict
        self.set_window_dict = set_window_dict
        self.send_notify_dict = send_notify_dict
        self.open_key_dict = open_key_dict
        self.set_key_dict = set_key_dict
        self.create_transaction = create_transaction
        self.create_file_transacted = create_file_transacted
        self.loadLib_addr = loadLib_addr
        self.getAtom_addr = getAtom_addr
        self._seen_logs: Set[str] = set()
        self.logger = logger or logging.getLogger(__name__)

    # ---------------------------------------------------------------------------
    # Main entry point
    # ---------------------------------------------------------------------------
    def analyze(self):
        """
        Run all injection-detection passes.
        """
        self.logger.info("Analyzing potential process injection...\n")
        self._scan_injection_patterns()
        self._scan_hook_injection()
        self._scan_atom_bombing()
        self._scan_extra_window_memory_injection()
        self._scan_registry_injection()
        self._scan_exotic_injection()
        self.logger.info("Injection analysis complete.")
    
    # ---------------------------------------------------------------------------
    # Detection entry point
    # ---------------------------------------------------------------------------
    def _scan_injection_patterns(self) -> None:
        """Scans allocation, write, and execution relationships for injection patterns."""
        has_alloc = bool(self.alloc_dict)
        has_write = bool(self.write_dict)
        has_exec = bool(
            self.new_exec_dict or self.async_exec_dict or self.hijacked_exec_dict
        )

        # Case 1: Alloc + Write (+ Exec)
        if has_alloc and has_write:
            self._analyze_ops_combo("alloc_write", self.alloc_dict)

        # Case 2: Alloc + Exec
        if has_alloc and has_exec:
            self._analyze_ops_combo("alloc_exec", self.alloc_dict)

        # Case 3: Write + Exec
        if has_write and has_exec:
            self._analyze_ops_combo("write_exec", self.write_dict)

    def _scan_hook_injection(self) -> None:
        """Scans for potential hook-based injections by correlating
        LoadLibrary-like calls and Windows hook setup."""
        for pid, hook_events in self.set_windows_hook_dict.items():
            local_events = set()
            for hook_evt in hook_events:
                if hook_evt["hmod"] != 0 and hook_evt["procedure"] != 0:
                    # Compare with load library events
                    for lib_evt in self.load_lib_dict.get(pid, []):
                        if (
                            lib_evt["hmod"] == hook_evt["hmod"]
                            and lib_evt["start"] <= hook_evt["procedure"] <= lib_evt["end"]
                            and lib_evt["time"] <= hook_evt["time"]
                        ):
                            local_events.add((lib_evt["log"], lib_evt["time"]))
                            local_events.add((hook_evt["log"], hook_evt["time"]))

            if local_events:
                self._report_injection(local_events, "Hook injection")

    def _scan_atom_bombing(self) -> None:
        """Scans for potential atom-based injections by correlating
        AddAtom-like calls and asynchronous execution."""
        for pid, atom_events in self.add_atom_dict.items():
            local_events = set()
            for atom_evt in atom_events:
                for exec_evt in self.async_exec_dict.get(pid, []):
                    if (
                        exec_evt["start"] in self.getAtom_addr
                        and exec_evt["param"] == atom_evt["atom"]
                        and atom_evt["time"] <= exec_evt["time"]
                    ):    
                        local_events.add((atom_evt["log"], atom_evt["time"]))
                        local_events.add((exec_evt["log"], exec_evt["time"]))

            if local_events:
                self._report_injection(local_events, "Atom Bombing")
                
    def _scan_extra_window_memory_injection(self) -> None:
        """Scans for potential window-based injections by correlating operations
        that redirect callback pointers into attacker-controlled memory."""
        for _, find_window_events in self.find_window_dict.items():
            local_events = set()
            for find_window_evt in find_window_events:
                cname = find_window_evt["className"].upper()
                if "SHELL_TRAYWND" in cname or "TRAYNOTIFYWND" in cname:
                    for set_window_evt in self.set_window_dict.get(find_window_evt["victim"], []):
                        if (
                            find_window_evt["hWindow"] == set_window_evt["hWindow"]
                            and find_window_evt["time"] <= set_window_evt["time"]
                        ):
                            local_events.add((find_window_evt["log"], find_window_evt["time"]))
                            local_events.add((set_window_evt["log"], set_window_evt["time"]))

                            self._correlate_memory_with_window(set_window_evt, local_events)
                            self._refine_send_msg(local_events, set_window_evt)

            if local_events:
                self._report_injection(local_events, "Extra Window Memory injection")
    
    def _scan_registry_injection(self) -> None:
        """Scans for potential registry-based persistence and injection mechanisms."""
        for _, open_events in self.open_key_dict.items():
            for open_evt in open_events:
                key = open_evt["key"].upper()

                # AppInit_DLLs
                if (
                    "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINDOWS" in key
                    or "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINDOWS" in key
                ):
                    self._detect_registry_pair(open_evt, "APPINIT_DLLS", "AppInit_DLLs")
                    
                # AppCertDLLs
                elif "CONTROL\\SESSION MANAGER\\APPCERTDLLS" in key:
                    self._log_registry_injection(open_evt, "AppCertDLLs")

                # Image File Execution Options (IFEO)
                elif (
                    "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS" in key
                    or "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS" in key
                ):
                    self._detect_registry_pair(open_evt, "DEBUGGER", "Image File Execution Options")

                # COM Hijacking
                elif "CLSID" in key and "INPROCSERVER32" in key:
                    self._detect_registry_pair(open_evt, "DEFAULT", "COM Hijacking", allow_empty=True)
                    
                # Shimming
                elif (
                    "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\APPCOMPATFLAGS\\" in key
                    and ("CUSTOM" in key or "INSTALLEDSDB" in key)
                ):
                    self._log_registry_injection(open_evt, "Shimming")

    def _scan_exotic_injection(self) -> None:
        """Scans for potential exotic injection techniques (e.g., Process Doppelgänging, Phantom DLL Hollowing)
        using transactional file ops followed by section mapping.
        Flags for manual review and deeper analysis."""
        if self.create_transaction and self.create_file_transacted:
            localevents = {(evt['log'], evt['time']) for evt in self.create_transaction + self.create_file_transacted}
            self._report_injection(localevents, "Possible exotic injection")

    # ------------------------------------------------------------------
    # Analysis routine
    # ------------------------------------------------------------------
    def _analyze_ops_combo(self, tag: str, memory_dict: Dict) -> None:
        """Generic correlation handler."""
        for victim_pid, mem_events in memory_dict.items():
            local_events = set()
            payload_ranges = OrderedSet()
            flags = self._init_flags(tag)
            found_exec = False
            current_tag = tag

            for mem_evt in mem_events:
                if tag == "alloc_write":
                    self._check_write_only(local_events, payload_ranges, victim_pid, mem_evt, flags, tag)
                    
                if self._check_exec_after_memory(local_events, payload_ranges, victim_pid, mem_evt, flags, tag):
                    found_exec = True

            # upgrade tag if any execution correlation was found after alloc_write
            if found_exec and tag == "alloc_write" and flags["alloc"] and flags["write"]:
                current_tag = "alloc_write_exec"
                self.logger.info(f"PID {victim_pid}: upgraded tag to {current_tag}")

            if self._has_injection_signature(flags):
                for evt in sorted(local_events, key=lambda e: e[1]):
                    self.logger.info(evt[0])
                self._classify_chain(current_tag, payload_ranges, victim_pid, flags)
            else:
                self.logger.info(f"{current_tag}: No injection indicators for PID {victim_pid}.\n")

    def _detect_registry_pair(self, open_evt: Dict, target_name: str, label: str, allow_empty: bool = False) -> None:
        """Detects registry modifications following an open event for injection keys."""
        for _, set_events in self.set_key_dict.items():
            for set_evt in set_events:
                name = set_evt["name"].upper()
                if (
                    set_evt["hKey"] == open_evt["hKey"]
                    and (target_name in name or (allow_empty and not name))
                    and open_evt["time"] <= set_evt["time"]
                ):
                    self._log_registry_injection(open_evt, label, extra_log=set_evt["log"])

    def _correlate_memory_with_window(self, set_window_evt: Dict, local_events: Set[Tuple[str, int]]) -> None:
        """Correlate SetWindowLong-based operations with memory allocation/write activity."""
        victim = set_window_evt["victim"]
        for alloc_evt in self.alloc_dict.get(victim, []):
            if (
                alloc_evt["start"] <= set_window_evt["value"] <= alloc_evt["end"]
                and alloc_evt["time"] <= set_window_evt["time"]
            ):
                local_events.add((alloc_evt["log"], alloc_evt["time"]))

                for write_evt in self.write_dict.get(victim, []):
                    if (
                        alloc_evt["start"] <= write_evt["start"] <= set_window_evt["value"] <= alloc_evt["end"]
                        and alloc_evt["time"] <= write_evt["time"] <= set_window_evt["time"]
                    ):
                        local_events.add((write_evt["log"], write_evt["time"]))

    # ---------------------------------------------------------------------------
    # Helpers
    # ---------------------------------------------------------------------------
    def _init_flags(self, tag: str) -> Dict[str, bool]:
        """Initializes technique detection flags."""
        return {
            k: False
            for k in (
                "alloc", "write", "new_exec", "async_exec", "hijacked_exec",
                "create_proc", "unmap_mem", "set_ctx", "set_eax", "set_eip",
                "suspend_thread", "load_library"
            )
        }
    
    def _has_injection_signature(self, flags: Dict[str, bool]) -> bool:
        """Returns True if the observed flags suggest known injection patterns."""
        return (
            (flags["alloc"] and flags["write"])
            or ((flags["alloc"] or flags["write"])
                and (flags["new_exec"] or flags["async_exec"] or flags["hijacked_exec"]))
        )
    
    def _report_injection(self, local_events: Set[Tuple[str, int]], label: str) -> None:
        """Logs and records detected injection sequences."""
        for evt in sorted(local_events, key=lambda e: e[1]):
            self.logger.info(evt[0])
        self.logger.info(f"{label} detected.\n")

    def _log_registry_injection(self, evt: Dict, label: str, extra_log: str = None) -> None:
        """Logs and records detected registry-based injection."""
        self.logger.info(evt["log"])
        if extra_log:
            self.logger.info(extra_log)
        self.logger.info(f"Passive injection ({label}) detected.\n")

    # ---------------------------------------------------------------------------
    # Alloc-to-write correlation
    # ---------------------------------------------------------------------------
    def _check_write_only(
        self,
        local_events: Set[Tuple[str, int]],
        payload_ranges: OrderedSet,
        victim_pid: int,
        alloc_evt: Dict[str, Any],
        flags: Dict[str, bool],
        tag: str,
    ) -> None:
        """For a given alloc event, checks if write occurs in the same region."""
        write_events = self.write_dict.get(victim_pid, [])
        for write_evt in write_events:
            if self._alloc_write_is_correlated(alloc_evt, write_evt):
                self._record_memory_combo(local_events, payload_ranges, alloc_evt, write_evt, flags)
                self._apply_refinements(False, local_events, victim_pid, alloc_evt, write_evt, flags)

    # ---------------------------------------------------------------------------
    # Memory-to-execution correlation
    # ---------------------------------------------------------------------------
    def _check_exec_after_memory(
        self,
        local_events: Set[Tuple[str, int]],
        payload_ranges: OrderedSet,
        victim_pid: int,
        memory_evt: Dict[str, Any],
        flags: Dict[str, bool],
        tag: str,
    ) -> bool:
        """For a given memory event, checks if execution occurs in the same region.
        Handles new thread, asynchronous, and hijacked execution paths.
        Returns True if at least one correlated execution event is found."""
        found_exec = False

        for exec_type, exec_dict in [
            ("new_exec", self.new_exec_dict),
            ("async_exec", self.async_exec_dict),
            ("hijacked_exec", self.hijacked_exec_dict),
        ]:
            exec_events = exec_dict.get(victim_pid, [])
            for exec_evt in exec_events:
                if self._mem_exec_is_correlated(memory_evt, exec_evt, exec_type):
                    found_exec = True
                    self._record_memory_event(tag, local_events, payload_ranges, memory_evt, exec_evt, flags)
                    self._record_execution(exec_type, local_events, memory_evt, exec_evt, flags)
                    self._apply_refinements(found_exec, local_events, victim_pid, memory_evt, exec_evt, flags)
        
        return found_exec
    
    # ---------------------------------------------------------------------------
    # Refinement orchestration
    # ---------------------------------------------------------------------------
    def _apply_refinements(self, found_exec: bool, local_events, victim_pid, memory_evt, exec_evt, flags):
        """Runs a chain of refinement heuristics to confirm and enrich injection context."""
        # Generic refinements
        self._refine_process_creation(local_events, victim_pid, memory_evt["time"], flags)
        self._refine_memory_protect(local_events, victim_pid, memory_evt["time"], memory_evt)
        self._refine_memory_unmap(local_events, victim_pid, memory_evt, flags)

        # Section-based refinements
        if "NtMapViewOfSection" in memory_evt["log"]:
            for _, map_section_events in self.map_section_dict.items():
                for map_evt in map_section_events:
                    if map_evt["log"] == memory_evt["log"]:
                        flags["map"] = True
                        self._refine_create_section(local_events, map_evt)
                        self._refine_local_map_section(local_events, map_evt)

        # Thread context refinements (specific to hijacked execution)
        if found_exec:
            if flags["hijacked_exec"]:
                self._refine_set_context(local_events, victim_pid, memory_evt, exec_evt, flags)

    # ---------------------------------------------------------------------------
    # Helper predicates and recorders
    # ---------------------------------------------------------------------------
    def _alloc_write_is_correlated(self, alloc_evt: Dict, write_evt: Dict) -> bool:
        """Returns True if write occurs within the allocated region."""
        return (
            alloc_evt["start"] <= write_evt["start"] <= alloc_evt["end"]
            and alloc_evt["time"] <= write_evt["time"]
        )
    
    def _mem_exec_is_correlated(self, memory_evt: Dict, exec_evt: Dict, exec_type: str) -> bool:
        """Returns True if exec occurs within the allocated/written region."""
        if exec_type == "hijacked_exec":
            return memory_evt["time"] <= exec_evt["time"]
        
        in_range = (
            memory_evt["start"] <= exec_evt["start"] <= memory_evt["end"]
            or (
                memory_evt["start"] <= exec_evt["param"] <= memory_evt["end"]
                and exec_evt["start"] in self.loadLib_addr
            )
        )
        return in_range and memory_evt["time"] <= exec_evt["time"]
    
    def _record_memory_combo(
        self, local_events, payload_ranges, alloc_evt, write_evt, flags
    ):
        """Records alloc-write evidence and payload ranges."""
        if not self._is_duplicate_event(alloc_evt):
            local_events.add((alloc_evt["log"], alloc_evt["time"]))
            payload_ranges.append((alloc_evt["pid"], write_evt["victim"], write_evt["start"], write_evt["end"]))
            flags["alloc"] = True

        if not self._is_duplicate_event(write_evt):
            local_events.add((write_evt["log"], write_evt["time"]))
            payload_ranges.append((write_evt["pid"], write_evt["victim"], write_evt["start"], write_evt["end"]))
            flags["write"] = True
        
    def _record_memory_event(
        self, tag: str, local_events, payload_ranges, memory_evt, exec_evt, flags
    ):
        """Records memory-related evidence and payload ranges."""
        # alloc_dict and write_dict could be populated (tag: "alloc_write")
        # BUT without matching data (flags["alloc"] == False and flags["write"] == False).
        # In this case the alloc_write match is invalid and flags shouldn't be set
        if tag == "alloc_write" and not flags["alloc"] and not flags["write"]:
            return

        if not self._is_duplicate_event(memory_evt) :
            local_events.add((memory_evt["log"], memory_evt["time"]))
            payload_ranges.append((memory_evt["pid"], memory_evt["victim"], memory_evt["start"], memory_evt["end"]))
            payload_ranges.append((exec_evt["pid"], memory_evt["victim"], memory_evt["start"], memory_evt["end"]))
            if "alloc" in tag:
                flags["alloc"] = True
            if "write" in tag:
                flags["write"] = True

    def _record_execution(self, exec_type: str, local_events, memory_evt, exec_evt, flags):
        """Records execution event and sets flags."""
        if not self._is_duplicate_event(exec_evt):
            local_events.add((exec_evt["log"], exec_evt["time"]))
            flags[exec_type] = True

            # Check LoadLibrary stub
            if exec_type in ("new_exec", "async_exec"):
                if (
                    memory_evt["start"] <= exec_evt["param"] <= memory_evt["end"]
                    and exec_evt["start"] in self.loadLib_addr
                ):
                    flags["load_library"] = True

    # ---------------------------------------------------------------------------
    # Refinement methods
    # ---------------------------------------------------------------------------
    def _refine_process_creation(
        self,
        local_events: Set[Tuple[str, int]],
        victim_pid: int,
        ref_time: int,
        flags: Dict[str, bool],
    ) -> None:
        """
        Check if the victim process was created before or around ref_time.
        Detects CREATE_SUSPENDED flag usage (common in process hollowing).
        """
        for _, create_process_events in self.create_process_dict.items():
            for evt in create_process_events:
                if evt["victim"] == victim_pid and evt["time"] <= ref_time:
                    if not self._is_duplicate_event(evt):
                        local_events.add((evt["log"], evt["time"]))
                        if evt["flags"] & 4: # CREATE_SUSPENDED flag (0x00000004)
                            flags["create_proc"] = True

    def _refine_memory_protect(
        self,
        local_events: Set[Tuple[str, int]],
        victim_pid: int,
        ref_time: int,
        memory_evt: Dict[str, Any],
    ) -> None:
        """
        Check if memory protection changes occurred in the same region
        after the memory event (useful for detecting RWX transitions).
        """
        protect_events = self.protect_dict.get(victim_pid, [])
        for evt in protect_events:
            if (
                memory_evt["start"] <= evt["start"] <= memory_evt["end"]
                and ref_time <= evt["time"]
            ):
                if not self._is_duplicate_event(evt):
                    local_events.add((evt["log"], evt["time"]))

    def _refine_memory_unmap(
        self,
        local_events: Set[Tuple[str, int]],
        victim_pid: int,
        memory_evt: Dict[str, Any],
        flags: Dict[str, bool],
    ) -> None:
        """
        Check if memory regions have been unmapped (common in process hollowing).
        """
        unmap_events = self.unmap_dict.get(victim_pid, [])
        for evt in unmap_events:
            # We don"t have the exact address of the entire view of the section
            # Heuristic: unmap happens before that region is reused/overwritten
            if (
                memory_evt["start"] <= evt["start"] <= memory_evt["end"]
                and evt["time"] <= memory_evt["time"]
            ):
                if not self._is_duplicate_event(evt):
                    local_events.add((evt["log"], evt["time"]))
                    flags["unmap_mem"] = True

    def _refine_create_section(
        self,
        local_events: Set[Tuple[str, int]],
        memory_evt: Dict[str, Any],
    ) -> None:
        """
        Check if a section was created before the memory event.
        """
        for _, create_section_events in self.create_section_dict.items():
            for evt in create_section_events:
                if evt["hsec"] == memory_evt["hsec"] and evt["time"] <= memory_evt["time"]:
                    if not self._is_duplicate_event(evt):
                        local_events.add((evt["log"], evt["time"]))

    def _refine_local_map_section(
        self,
        local_events: Set[Tuple[str, int]],
        memory_evt: Dict[str, Any],
    ) -> None:
        """
        Detects local mappings of shared sections within the same process.
        """
        for _, map_section_events in self.map_section_dict.items():
            for evt in map_section_events:
                if (
                    evt["log"] != memory_evt["log"]
                    and evt["pid"] == evt["victim"] == memory_evt["victim"]
                    and evt["hsec"] == memory_evt["hsec"]
                ): # and evt["time"] <= memory_evt["time"]
                    if not self._is_duplicate_event(evt):
                        local_events.add((evt["log"], evt["time"]))

    def _refine_set_context(
        self,
        local_events: Set[Tuple[str, int]],
        victim_pid: int,
        memory_evt: Dict[str, Any],
        exec_evt: Dict[str, Any],
        flags: Dict[str, bool],
    ) -> None:
        """
        Detects thread context manipulations redirecting execution (EAX/EIP).
        """
        set_ctx_events = self.set_context_dict.get(victim_pid, [])
        for evt in set_ctx_events:
            if (
                evt["tid"] == exec_evt.get("tid")
                and (
                    memory_evt["start"] <= evt["eax"] <= memory_evt["end"]
                    or memory_evt["start"] <= evt["eip"] <= memory_evt["end"]
                )
                and memory_evt["time"] <= evt["time"] <= exec_evt["time"]
            ):
                if not self._is_duplicate_event(evt):
                    local_events.add((evt["log"], evt["time"]))
                    flags["set_ctx"] = True

                    # LoadLibrary stub detection
                    if evt["eip"] in self.loadLib_addr:
                        flags["load_library"] = True
                    # For recognizing PE relocation vs shellcode
                    elif memory_evt["start"] <= evt["eip"] <= memory_evt["end"]:
                        flags["set_eip"] = True
                    elif memory_evt["start"] <= evt["eax"] <= memory_evt["end"]:
                        flags["set_eax"] = True

                    self._refine_get_context(local_events, victim_pid, evt, flags)
                    self._refine_suspend_thread(local_events, victim_pid, evt, flags)

    def _refine_get_context(
        self,
        local_events: Set[Tuple[str, int]],
        victim_pid: int,
        set_ctx_evt: Dict[str, Any],
        flags: Dict[str, bool],
    ) -> None:
        """
        Checks if GetThreadContext was called before SetThreadContext.
        Helps distinguish thread manipulation patterns.
        """
        get_ctx_events = self.get_context_dict.get(victim_pid, [])
        for evt in get_ctx_events:
            if (
                evt["tid"] == set_ctx_evt["tid"]
                and (
                    (flags["set_eax"] and evt["eax"] != set_ctx_evt["eax"]) or
                    (flags["set_eip"] and evt["eip"] != set_ctx_evt["eip"])
                )
                and evt["time"] <= set_ctx_evt["time"]
            ):
                if not self._is_duplicate_event(evt):
                    local_events.add((evt["log"], evt["time"]))

    def _refine_suspend_thread(
        self,
        local_events: Set[Tuple[str, int]],
        victim_pid: int,
        set_ctx_evt: Dict[str, Any],
        flags: Dict[str, bool],
    ) -> None:
        """
        Detects thread suspension prior to context change (used in hijacking).
        """
        susp_events = self.suspend_dict.get(victim_pid, [])
        for evt in susp_events:
            if evt["tid"] == set_ctx_evt["tid"] and evt["time"] <= set_ctx_evt["time"]:
                if not self._is_duplicate_event(evt):
                    local_events.add((evt["log"], evt["time"]))
                    flags["suspend_thread"] = True

    def _refine_send_msg(
        self,
        local_events: Set[Tuple[str, int]],
        set_window_evt: Dict[str, Any],
    ) -> None:
        """
        Detects SendNotifyMessage to trigger execution.
        """
        for msg_evt in self.send_notify_dict.get(set_window_evt["victim"], []):
            if (
                msg_evt["hWindow"] == set_window_evt["hWindow"]
                and set_window_evt["time"] <= msg_evt["time"]
            ):
                local_events.add((msg_evt["log"], msg_evt["time"]))

    def _is_duplicate_event(self, event: dict) -> bool:
        """True if this log event has already been processed."""
        log_id = event.get("log")
        if not log_id:
            self.logger.info("Event missing 'log' key — skipping deduplication check.")
            return False

        if log_id in self._seen_logs:
            return True

        self._seen_logs.add(log_id)
        return False
    
    # ---------------------------------------------------------------------------
    # Classification (turns flags into technique labels)
    # ---------------------------------------------------------------------------
    def _classify_chain(
        self,
        tag: str,           # alloc_write, alloc_execute, write_execute
        payload_ranges,
        victim_pid: int,
        flags: dict,
    ) -> None:
        """
        Translates flag combinations into known injection techniques.
        """
        # Helper
        def payload_label() -> str:
            return self._analyze_payload_structure(payload_ranges, victim_pid)

        if flags["create_proc"]:
            # Early Bird, Process Hollowing
            if flags["async_exec"] and flags["hijacked_exec"]:
                self.logger.info(f"{tag}: Early Bird injection detected.\n")
                return
        
            # Process Hollowing (requires SetThreadContext for exec-based tags)
            if "exec" in tag and not flags["set_ctx"]:
                self.logger.info(f"{tag}: create_proc observed but no SetThreadContext found — skipping hollowing classification.\n")
                # Fall back to execution-based classification
                if flags["new_exec"]:
                    if flags["load_library"]:
                        self.logger.info(f"{tag}: DLL injection (via new thread execution) detected.\n")
                    else:
                        self.logger.info(f"{tag}: {payload_label()} injection (via new thread execution) detected.\n")
                elif flags["async_exec"]:
                    if flags["load_library"]:
                        self.logger.info(f"{tag}: DLL injection (via asynchronous execution) detected.\n")
                    else:
                        self.logger.info(f"{tag}: APC injection detected.\n")
                else:
                    if "alloc" in tag and "write" in tag:
                        tag = "alloc_write"
                        variant = "classic" if flags["unmap_mem"] else "no-unmap"
                        self.logger.info(f"{tag}: Process Hollowing ({variant} variant) detected.\n")
                return

            variant = "classic" if flags["unmap_mem"] else "no-unmap"
            self.logger.info(f"{tag}: Process Hollowing ({variant} variant) detected.\n")
            return

        # Thread Execution Hijacking
        if flags["suspend_thread"]:
            self.logger.info(f"{tag}: Thread Execution Hijacking detected.\n")
            return
        
        # PE/Shellcode/DLL/APC injection
        # New remote thread execution
        if flags["new_exec"]:
            if flags["load_library"]:
                self.logger.info(f"{tag}: DLL injection (via new thread execution) detected.\n")
            else:
                self.logger.info(f"{tag}: {payload_label()} injection (via new thread execution) detected.\n")
            return
        
        # Asynchronous execution
        if flags["async_exec"]:
            if flags["load_library"]:
                self.logger.info(f"{tag}: DLL injection (via asynchronous execution) detected.\n")
            else:
                self.logger.info(f"{tag}: APC injection detected.\n")
            return
        
        # Hijacked execution (SetThreadContext manipulation)
        if flags["hijacked_exec"] and flags["set_ctx"]:
            if flags["load_library"]:
                self.logger.info(f"{tag}: DLL injection (via hijacked execution) detected.\n")
            else:
                self.logger.info(f"{tag}: {payload_label()} injection (via hijacked execution) detected.\n")
            return

        # Invalid execution
        if flags["hijacked_exec"] and not flags["set_ctx"]:
            self.logger.info(f"{tag}: no SetThreadContext found — invalid execution.\n")
            return
        
        # Default (no execution observed)
        self.logger.info(f"{tag}: {payload_label()} injection detected.\n")

    def _analyze_payload_structure(self, payload_ranges: OrderedSet, victim_pid: int) -> str:
        """Distinguishes PE-like vs shellcode-like payloads.
        Heuristics:
        - Multiple page-aligned distinct segments from the same injector to the same victim -> PE-like
        - Small total chunk(s) (<= 50KB) without PE-like alignment -> shellcode-like"""
        structured = False
        shellcode = False

        # Iterate pairs to find multiple segments by same (src_pid -> dst_pid)
        for i, (src1, dst1, start1, end1) in enumerate(payload_ranges):
            size1 = end1 - start1
            for (src2, dst2, start2, end2) in payload_ranges[i + 1:]:
                if src1 == src2 and dst1 == dst2 and start1 != start2:
                    # two distinct segments from same injector -> check alignment
                    if (start1 % PAYLOAD_ALIGNMENT == 0) and (start2 % PAYLOAD_ALIGNMENT == 0):
                        structured = True
                    elif size1 <= SHELLCODE_UPPERBOUND:
                        shellcode = True

            # Single small chunk (no structure seen yet) -> shellcode-ish
            if not structured and size1 <= SHELLCODE_UPPERBOUND:
                shellcode = True

        return "Shellcode" if shellcode and not structured else "PE"
