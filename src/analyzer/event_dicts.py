from typing import Dict, List, Any

__all__ = [
    "add_create_proc", "add_create_section", "add_load_lib", "add_set_windows_hook",
    "add_atom", "add_find_window", "add_send_notify_message", "add_open_key",
    "add_set_key_value", "add_alloc", "add_protect", "add_write", "add_map",
    "add_unmap", "add_new_exec", "add_async_exec", "add_hijacked_exec", "add_suspend",
	"add_get_context", "add_set_context", "add_set_window_long", "add_exotic_clue"
]

def _create_event_entry(
    line: str,
    time: str,
    common_fields: Dict[str, Any]
) -> Dict[str, Any]:
    """Generic helper to create a standardized event entry dictionary."""
    return {
        "log": line,
        "time": time,
        **common_fields
    }

# PID-keyed dicts
def add_create_proc(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	flags: str
) -> None:
    """Create process events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "flags": flags})
    event_dict.setdefault(pid, []).append(entry)

def add_create_section(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	hsec: int
) -> None:
    """Create section events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "hsec": hsec})
    event_dict.setdefault(pid, []).append(entry)

def add_load_lib(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	hmod: int,
	name: str,
	start: int,
	end: int
) -> None:
    """Load library events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "hmod": hmod, "name": name, "start": start, "end": end})
    event_dict.setdefault(pid, []).append(entry)

def add_set_windows_hook(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	idhook: int,
	procedure: int,
	hmod: int
) -> None:
    """Set windows hook events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "idhook": idhook, "procedure": procedure, "hmod": hmod})
    event_dict.setdefault(pid, []).append(entry)

def add_atom(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	string: str,
	atom: int
) -> None:
    """Global add atom events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "string": string, "atom": atom})
    event_dict.setdefault(pid, []).append(entry)

def add_find_window(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	hwindow: int,
	classname: str
) -> None:
    """Find window events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "hWindow": hwindow, "className": classname})
    event_dict.setdefault(pid, []).append(entry)

def add_send_notify_message(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	hwindow: int
) -> None:
    """Send notify message events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "hWindow": hwindow})
    event_dict.setdefault(pid, []).append(entry)

def add_open_key(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	hkey: int,
	key: str
) -> None:
    """Create/Open registry key events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "hKey": hkey, "key": key})
    event_dict.setdefault(pid, []).append(entry)

def add_set_key_value(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	hkey: int,
	name: str
) -> None:
    """Set registry key value events by PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "hKey": hkey, "name": name})
    event_dict.setdefault(pid, []).append(entry)

# Victim-keyed dicts
def _add_memory_event(
	event_dict: Dict[int, List[Dict[str, Any]]],
	line: str,
	time: str,
	pid: int,
	victim: int,
	start: int,
	size: int,
	extra: Dict[str, Any] = None
) -> None:
	"""Helper for alloc/protect/write/map/unmap (victim-keyed)."""
	end = start + size
	fields = {"pid": pid, "victim": victim, "start": start, "size": size, "end": end}
	if extra: fields.update(extra)
	entry = _create_event_entry(line, time, fields)
	event_dict.setdefault(victim, []).append(entry)

def add_alloc(
	event_dict: Dict[int, List[Dict[str, Any]]],
	line: str,
	time: str,
	pid: int,
	victim: int,
	start: int,
	size: int
) -> None:
    """Virtual alloc events by victim PID."""
    _add_memory_event(event_dict, line, time, pid, victim, start, size)
		
def add_protect(
	event_dict: Dict[int, List[Dict[str, Any]]],
	line: str,
	time: str,
	pid: int,
	victim: int,
	start: int,
	size: int,
	protect: str
) -> None:
    """Virtual protect events by victim PID."""
    _add_memory_event(event_dict, line, time, pid, victim, start, size, {"protect": protect})

def add_write(
	event_dict: Dict[int, List[Dict[str, Any]]],
	line: str,
	time: str,
	pid: int,
	victim: int,
	start: int,
	size: int
) -> None:
    """Write process memory events by victim PID."""
    _add_memory_event(event_dict, line, time, pid, victim, start, size)

def add_map(
	event_dict: Dict[int, List[Dict[str, Any]]],
	line: str,
	time: str,
	pid: int,
	victim: int,
	start: int,
	size: int,
	hsec: int
) -> None:
    """Map view of section events by victim PID."""
    _add_memory_event(event_dict, line, time, pid, victim, start, size, {"hsec": hsec})

def add_unmap(
	event_dict: Dict[int, List[Dict[str, Any]]],
	line: str,
	time: str,
	pid: int,
	victim: int,
	start: int
) -> None:
    """Unmap view of section events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "start": start, "size": 0})
    event_dict.setdefault(victim, []).append(entry)

def add_new_exec(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	start: int,
	param: int
) -> None:
    """Create remote thread events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "start": start, "param": param})
    event_dict.setdefault(victim, []).append(entry)

def add_async_exec(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	start: int,
	param: int
) -> None:
    """Queue user APC events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "start": start, "param": param})
    event_dict.setdefault(victim, []).append(entry)

def add_hijacked_exec(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	tid: int
) -> None:
    """Resume thread events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "tid": tid})
    event_dict.setdefault(victim, []).append(entry)

def add_suspend(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	tid: int
) -> None:
    """Suspend thread events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "tid": tid})
    event_dict.setdefault(victim, []).append(entry)

def add_get_context(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	tid: int,
	context: str,
	eax: int,
	eip: int
) -> None:
    """Get thread context events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "tid": tid, "context": context, "eax": eax, "eip": eip})
    event_dict.setdefault(victim, []).append(entry)

def add_set_context(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	tid: int,
	context: str,
	eax: int,
	eip: int
) -> None:
    """Set thread context events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "tid": tid, "context": context, "eax": eax, "eip": eip})
    event_dict.setdefault(victim, []).append(entry)

def add_set_window_long(
    event_dict: Dict[int, List[Dict[str, Any]]],
    line: str,
	time: str,
	pid: int,
	victim: int,
	hwindow: int,
	value: int
) -> None:
    """Set window long events by victim PID."""
    entry = _create_event_entry(line, time, {"pid": pid, "victim": victim, "hWindow": hwindow, "value": value})
    event_dict.setdefault(victim, []).append(entry)

# Exotic dicts
def add_exotic_clue(
    event_dict: List[str],
    line: str,
    time: str
) -> None:
    """Store raw line for exotic injection events."""
    entry = _create_event_entry(line, time, {})
    event_dict.append(entry)
