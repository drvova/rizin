// SPDX-FileCopyrightText: 2014-2017 LemonBoy
// SPDX-License-Identifier: LGPL-3.0-only

// Debugs the kernel of Windows through its KD protocol. The io plugin of the
// same name opens the connection.
package rz_debug

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// From subprojects/rzwinkd
	winkd_lock_enter :: proc(connection: ^Kd_Context) -> c.bool ---
	winkd_lock_leave :: proc(connection: ^Kd_Context) -> c.bool ---
	// Returns KD_OK and an owned packet, or a negative number.
	winkd_wait_packet :: proc(connection: ^Kd_Context, type: u32, packet: ^^Kd_Packet) -> c.int ---
	// Returns 0 if the handshake was done already, 1 after it and a negative
	// number on failure.
	winkd_sync :: proc(connection: ^Kd_Context) -> c.int ---
	winkd_read_ver :: proc(connection: ^Kd_Context) -> c.bool ---
	winkd_continue :: proc(connection: ^Kd_Context, handled: c.bool) -> c.int ---
	winkd_set_cpu :: proc(connection: ^Kd_Context, cpu: c.int) -> c.bool ---
	// Returns the size of all registers, which can be more than size.
	winkd_read_reg :: proc(connection: ^Kd_Context, data: [^]u8, size: c.int) -> c.int ---
	winkd_write_reg :: proc(connection: ^Kd_Context, flags: u32, data: [^]u8, size: c.int) -> c.bool ---
	winkd_bkpt :: proc(connection: ^Kd_Context, addr: u64, set, hardware: c.int, handle: ^c.int) -> c.int ---
	winkd_read_at :: proc(connection: ^Kd_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
}

@(private = "file")
State :: struct {
	// The file of the connection.
	fd:         c.int,
	// Belongs to the file, only use it through get_connection().
	connection: ^Kd_Context,
}

// Offsets in the headers of a module.
@(private = "file")
LFANEW_OFFSET :: 0x3c
@(private = "file")
TIMESTAMP_OFFSET :: 8
@(private = "file")
IMAGE_SIZE_OFFSET :: 0x50

@(private = "file")
file_data :: proc "contextless" (descriptor: ^io.Descriptor) -> ^Kd_Context {
	if descriptor == nil ||
	   descriptor.plugin == nil ||
	   descriptor.plugin.name == nil ||
	   util.strcmp(descriptor.plugin.name, "winkd") != 0 {
		return nil
	}
	return (^Kd_Context)(descriptor.data)
}

// Returns the connection to the attached target, or nil if there is none or if
// its file was closed.
@(private = "file")
get_connection :: proc "contextless" (debug: ^Debug) -> ^Kd_Context {
	state := (^State)(debug.plugin_data)
	if state == nil || state.connection == nil {
		return nil
	}
	if file_data(debug.iob.desc_get(debug.iob.io, state.fd)) != state.connection {
		state.connection = nil
		return nil
	}
	return state.connection if state.connection.is_synced != 0 else nil
}

@(private = "file")
init :: proc "c" (debug: ^Debug, user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(State))
	return user^ != nil
}

@(private = "file")
fini :: proc "c" (debug: ^Debug, user: rawptr) {
	util.free(user)
}

@(private = "file")
reg_read :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	connection := get_connection(debug)
	count := winkd_read_reg(connection, data, size) if connection != nil else 0
	return min(count, size) if count != 0 else -1
}

@(private = "file")
reg_write :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	connection := get_connection(debug)
	if debug.reg == nil || connection == nil {
		return 0
	}
	windows := &connection.windows
	flags_offset: uintptr
	if windows.is_arm {
		flags_offset = offset_of(Context_Arm64, flags) if windows.is_64bit else offset_of(Context_Arm, flags)
	} else {
		flags_offset = offset_of(Context_Amd64, flags) if windows.is_64bit else offset_of(Context_I386, flags)
	}
	if size < 0 || uintptr(size) < flags_offset + size_of(u32) {
		return 0
	}
	return c.int(winkd_write_reg(connection, read_le(u32, &data[flags_offset]), data, size))
}

@(private = "file")
cont :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int {
	connection := get_connection(debug)
	return c.int(connection != nil && winkd_continue(connection, signal == 0) != 0)
}

@(private = "file")
set_current_target :: proc "contextless" (debug: ^Debug, connection: ^Kd_Context, thread_addr: u64) {
	windows := &connection.windows
	process_offset := windows.profile.offsets[.Thread_Apc_Process]
	if process_offset == 0 {
		return
	}
	thread := winkd_get_thread_at(windows, thread_addr)
	if thread == nil {
		return
	}
	process_addr := read_windows_pointer(windows, thread.ethread + u64(process_offset))
	if process_addr != 0 && process_addr != windows.target.eprocess {
		if process := winkd_get_process_at(windows, process_addr); process != nil {
			windows.target = process^
			debug.pid = c.int(process.id)
			util.free(process)
		}
	}
	windows.target_thread = thread^
	debug.tid = c.int(thread.id)
	util.free(thread)
}

@(private = "file")
wait_for_state_change :: proc "contextless" (debug: ^Debug, connection: ^Kd_Context) -> ^Kd_Packet {
	bed: rawptr
	if debug.intr != nil && debug.intr.sleep_begin != nil {
		bed = debug.intr.sleep_begin(debug.intr.user)
	}
	defer if debug.intr != nil && debug.intr.sleep_end != nil {
		debug.intr.sleep_end(debug.intr.user, bed)
	}
	for {
		packet: ^Kd_Packet
		switch winkd_wait_packet(connection, KD_PACKET_STATE_CHANGE64, &packet) {
		case KD_OK:
			return packet
		case KD_BREAK, KD_MALFORMED:
			continue
		}
		return nil
	}
}

@(private = "file")
wait :: proc "c" (debug: ^Debug, pid: c.int) -> Reason_Type {
	connection := get_connection(debug)
	if connection == nil {
		return .Error
	}
	if !winkd_lock_enter(connection) {
		return .Unknown
	}
	defer winkd_lock_leave(connection)
	windows := &connection.windows
	reason := &debug.reason
	for {
		packet := wait_for_state_change(debug, connection)
		if packet == nil {
			return .Error
		}
		defer util.free(packet)
		change := (^Kd_State_Change)(([^]Kd_Packet)(packet)[1:])
		reason.addr = change.pc
		reason.tid = c.int(change.thread)
		reason.signum = c.int(change.state)
		if change.thread != 0 && change.thread != windows.target_thread.ethread {
			set_current_target(debug, connection, change.thread)
		}
		winkd_set_cpu(connection, c.int(change.cpu))
		switch change.state {
		case KD_STATE_EXCEPTION:
			exception := &change.exception
			windows_print_exception_event(
				windows.target.id,
				windows.target_thread.id,
				exception.code,
				exception.flags != 0,
			)
			reason.type = windows_exception_to_reason(exception.code)
			reason.addr = exception.addr
			reason.signum = c.int(exception.code)
			return reason.type
		case KD_STATE_LOAD_SYMBOLS:
			reason.type = .New_Lib
			return .New_Lib
		}
	}
}

@(private = "file")
read_image_header :: proc "contextless" (windows: ^Windows_Context, addr: u64) -> (timestamp, size: u32, ok: bool) {
	read_value :: proc "contextless" (windows: ^Windows_Context, addr: u64, $T: typeid) -> (value: T, ok: bool) {
		data: T
		ok = windows.read_kernel_virtual(windows.user, addr, ([^]u8)(&data), size_of(T)) == size_of(T)
		return data, ok
	}
	magic := read_value(windows, addr, [2]u8) or_return
	if magic != {'M', 'Z'} {
		return
	}
	offset := read_value(windows, addr + LFANEW_OFFSET, u16) or_return
	header := addr + u64(offset)
	magic = read_value(windows, header, [2]u8) or_return
	if magic != {'P', 'E'} {
		return
	}
	timestamp = read_value(windows, header + TIMESTAMP_OFFSET, u32) or_return
	size = read_value(windows, header + IMAGE_SIZE_OFFSET, u32) or_return
	return timestamp, size, true
}

// Gets the version, the debug information and the current thread of a target
// after the handshake.
@(private = "file")
init_target :: proc "contextless" (debug: ^Debug, connection: ^Kd_Context) -> bool {
	windows := &connection.windows
	// winkd_read_ver() replaces the profile of an earlier connection.
	util.free(windows.profile)
	windows.profile = nil
	if !winkd_read_ver(connection) {
		return false
	}

	module := &connection.kernel_module
	if module.timestamp == 0 || module.size == 0 {
		ok: bool
		timestamp, size: u32
		if timestamp, size, ok = read_image_header(windows, module.addr); !ok {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not get timestamp for kernel module\n")
			return false
		}
		module.timestamp, module.size = timestamp, size
	}
	if module.name == nil {
		module.name = util.rz_str_dup("\\ntoskrnl.exe")
	}
	core := &debug.corebind
	executable, pdb, ok := winkd_download_module_and_pdb(
		module,
		core.config_get_string(core.core, "pdb.server"),
		core.config_get_string(core.core, "pdb.symstore"),
	)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to download module and pdb\n")
		return false
	}
	util.free(rawptr(executable))
	core.cfgSetI(core.core, "bin.baddr", module.addr)
	if pdb != nil {
		core.cmdf(core.core, "idp \"%s\"", pdb)
		util.free(rawptr(pdb))
		if windows.profile == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Info,
				nil,
				"Trying to build profile dinamically by using the ntoskrnl.exe's PDB\n",
			)
			winkd_build_profile(windows, rz_analysis_get_type_db(debug.analysis))
		}
	}
	if windows.profile == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find a profile for the target\n")
		return false
	}
	debug.bits = winkd_get_bits(windows)
	// rz_debug_is_dead() depends on it.
	debug.pid = 0
	// The debugger data has the offset of the current process in a KTHREAD.
	offset: [2]u8
	if winkd_read_at(connection, windows.kd_debugger_data_block + KDBG_OFFSET_THREAD_APC_PROCESS, raw_data(&offset), 2) == 2 {
		windows.profile.offsets[.Thread_Apc_Process] = c.int(read_le(u16, &offset))
		set_current_target(debug, connection, windows.target_thread.ethread)
	}
	// The maps from the VAD are unreliable, so allow breakpoints everywhere.
	core.cfgSetI(core.core, "dbg.bpinmaps", 0)
	return true
}

@(private = "file")
attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	state := (^State)(debug.plugin_data)
	descriptor := debug.iob.io.descriptor
	connection := file_data(descriptor)
	if state == nil || connection == nil {
		return 0
	}
	if debug.arch != nil && util.strcmp(debug.arch, "x86") != 0 {
		return 0
	}
	state.fd = descriptor.fd
	state.connection = connection

	result := winkd_sync(connection)
	if result < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not connect to winkd\n")
		return 0
	}
	if result == 0 {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, "Already synced\n")
		return 1
	}
	if !init_target(debug, connection) {
		// Nothing works without the profile, so the next attempt has to start again.
		connection.is_synced = 0
		return 0
	}
	return 1
}

@(private = "file")
detach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	connection := get_connection(debug)
	if connection == nil {
		return 0
	}
	libc.fprintf(libc.stderr, "Detaching...\n")
	connection.is_synced = 0
	return 1
}

@(private = "file")
reg_profile :: proc "c" (debug: ^Debug) -> cstring {
	if debug == nil || debug.arch != nil && util.strcmp(debug.arch, "x86") != 0 {
		return nil
	}
	attach(debug, 0)
	switch debug.bits {
	case BITS_32:
		return util.rz_str_dup(WINDOWS_PROFILE_X86)
	case BITS_64:
		return util.rz_str_dup(WINDOWS_PROFILE_X64)
	}
	return nil
}

@(private = "file")
breakpoint :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item, set: c.bool) -> c.int {
	connection := get_connection((^Debug)(bp.user)) if bp.user != nil else nil
	if item == nil || connection == nil {
		return 0
	}
	// The data of the item is the handle of the breakpoint.
	if item.data == nil {
		item.data = cstring(util.calloc(1, size_of(c.int)))
		if item.data == nil {
			return 0
		}
	}
	return winkd_bkpt(connection, item.addr, c.int(set), item.hw, (^c.int)(rawptr(item.data)))
}

@(private = "file")
pids :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	connection := get_connection(debug)
	if connection == nil {
		return nil
	}
	if connection.processes == nil {
		connection.processes = winkd_list_process(&connection.windows)
		if connection.processes == nil {
			return nil
		}
	}
	return debug_processes_of(connection.processes, nil)
}

@(private = "file")
threads :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	connection := get_connection(debug)
	if connection == nil {
		return nil
	}
	if connection.threads == nil {
		connection.threads = winkd_list_threads(&connection.windows)
		if connection.threads == nil {
			return nil
		}
	}
	return debug_threads_of(connection.threads)
}

@(private = "file")
select :: proc "c" (debug: ^Debug, pid, tid: c.int) -> c.int {
	connection := get_connection(debug)
	if connection == nil {
		return 0
	}
	windows := &connection.windows
	old_pid := winkd_get_target(windows)
	if u32(pid) != old_pid || u32(tid) != winkd_get_target_thread(windows) {
		connection.context_cache_valid = false
		if u32(pid) != old_pid {
			util.rz_list_free(connection.threads)
			connection.threads = nil
		}
	}
	if !winkd_set_target(windows, u32(pid), u32(tid)) {
		return 0
	}
	base := winkd_get_target_base(windows)
	if base == 0 {
		winkd_set_target(windows, old_pid, u32(tid))
		return 0
	}
	libc.fprintf(libc.stderr, "Process base is 0x%llx\n", base)
	return 1
}

@(private = "file")
modules_get :: proc "c" (debug: ^Debug) -> ^util.List {
	connection := get_connection(debug)
	if connection == nil {
		return nil
	}
	modules := winkd_list_modules(&connection.windows)
	defer util.rz_list_free(modules)
	return debug_modules_of(modules, with_names = false)
}

@(private = "file")
map_get :: proc "c" (debug: ^Debug) -> ^util.List {
	connection := get_connection(debug)
	if connection == nil {
		return nil
	}
	maps := winkd_list_maps(&connection.windows)
	defer util.rz_list_free(maps)
	return debug_maps_of(maps)
}

@(private = "file")
frames :: proc "c" (debug: ^Debug, at: u64) -> ^util.List {
	connection := get_connection(debug)
	if connection == nil {
		return nil
	}
	if connection.windows.is_arm || !connection.windows.is_64bit {
		return backtrace_generic(debug)
	}
	list: ^util.List
	state: Unwind_Context
	backtrace_windows_x64(debug, &list, &state)
	return list
}

@(export)
rz_debug_plugin_winkd: Debug_Plugin = {
	name        = "winkd",
	license     = "LGPL3",
	arch        = "x86",
	bits        = BITS_32 | BITS_64,
	init        = init,
	fini        = fini,
	cont        = cont,
	attach      = attach,
	detach      = detach,
	pids        = pids,
	wait        = wait,
	select      = select,
	breakpoint  = breakpoint,
	reg_read    = reg_read,
	reg_write   = reg_write,
	reg_profile = reg_profile,
	threads     = threads,
	modules_get = modules_get,
	map_get     = map_get,
	frames      = frames,
}
