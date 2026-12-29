// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 defragger <rlaemmert@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Debugs through a server with the remote protocol of gdb. The io plugin of the
// same name opens the connection.
package rz_debug

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Mirrors libgdbr_t. test_debug_plugins_layout.c checks the C side.
@(private = "file")
Gdb :: struct {
	send_buffer:           [^]u8,
	send_length, send_max: c.ssize_t,
	read_buffer:           [^]u8,
	read_max, read_length: c.ssize_t,
	socket:                rawptr,
	connected:             c.int,
	acks:                  c.int,
	// The last reply, can be nil.
	data:                  [^]u8,
	data_length, data_max: c.ssize_t,
	registers:             rawptr,
	last_code:             c.int,
	pid:                   c.int,
	tid:                   c.int,
	page_size:             c.int,
	attached:              c.bool,
	stub_features:         Gdb_Stub_Features,
	remote_file_fd:        c.int,
	num_retries:           c.int,
	remote_type:           c.int,
	no_ack:                c.bool,
	is_server:             c.bool,
	server_debug:          c.bool,
	// Whether the next request for the maps is for the base address.
	get_base:              c.bool,
	stop_reason:           Gdb_Stop_Reason,
	lock:                  rawptr,
	lock_depth:            c.int,
	target:                struct {
		profile:    cstring,
		arch, bits: c.int,
		valid:      c.bool,
		described:  c.bool,
	},
	is_breaked:            c.bool,
	interrupt:             ^util.Interrupt,
}

// Mirrors libgdbr_stub_features_t.
@(private = "file")
Gdb_Stub_Features :: struct {
	packet_size:   u32,
	_:             [46]c.bool,
	multiprocess:  c.bool,
	_:             [9]c.bool,
	extended_mode: c.int,
	_:             [7]c.bool,
}

// Mirrors libgdbr_stop_reason_t.
@(private = "file")
Gdb_Stop_Reason :: struct {
	signal:              c.uint,
	core:                c.int,
	reason:              Reason_Type,
	_:                   [6]c.bool,
	is_valid:            c.bool,
	watchpoint:          struct {
		present: c.bool,
		addr:    u64,
	},
	exec:                struct {
		present: c.bool,
		path:    cstring,
	},
	thread, fork, vfork: struct {
		present:  c.bool,
		pid, tid: c.int,
	},
}

#assert(offset_of(Gdb_Stub_Features, multiprocess) == 50)
#assert(size_of(Gdb_Stub_Features) == 72)
#assert(offset_of(Gdb_Stop_Reason, is_valid) == 18)
when size_of(rawptr) == 8 {
	#assert(offset_of(Gdb_Stop_Reason, thread) == 56)
	#assert(size_of(Gdb_Stop_Reason) == 96)
	#assert(offset_of(Gdb, data) == 64)
	#assert(offset_of(Gdb, pid) == 100)
	#assert(offset_of(Gdb, tid) == 104)
	#assert(offset_of(Gdb, stub_features) == 116)
	#assert(offset_of(Gdb, get_base) == 203)
	#assert(offset_of(Gdb, stop_reason) == 208)
	#assert(offset_of(Gdb, target) == 320)
	#assert(size_of(Gdb) == 360)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	// From subprojects/rzgdb. Negative results are errors. The first group accepts
	// nil as the connection and fails.
	gdbr_threads_list :: proc(gdb: ^Gdb, pid: c.int) -> ^util.List ---
	gdbr_pids_list :: proc(gdb: ^Gdb, pid: c.int) -> ^util.List ---
	gdbr_exec_file_read :: proc(gdb: ^Gdb, pid: c.int) -> cstring ---
	gdbr_kill :: proc(gdb: ^Gdb) -> c.int ---

	// Keeps the registers which the target has described itself.
	gdbr_set_architecture :: proc(gdb: ^Gdb, arch, bits: c.int) -> c.bool ---
	// The caller frees the result.
	gdbr_get_reg_profile :: proc(arch, bits: c.int) -> cstring ---
	gdbr_set_reg_profile :: proc(gdb: ^Gdb, profile: cstring) -> c.int ---
	gdbr_stop_reason :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_detach :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_detach_pid :: proc(gdb: ^Gdb, pid: c.int) -> c.int ---
	gdbr_select :: proc(gdb: ^Gdb, pid, tid: c.int) -> c.int ---
	gdbr_continue :: proc(gdb: ^Gdb, pid, tid, signal: c.int) -> c.int ---
	gdbr_step :: proc(gdb: ^Gdb, tid: c.int) -> c.int ---
	// The registers are the data of the connection then.
	gdbr_read_registers :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_write_reg :: proc(gdb: ^Gdb, name: cstring, value: [^]u8, length: c.int) -> c.int ---
	gdbr_open_file :: proc(gdb: ^Gdb, path: cstring, flags, mode: c.int) -> c.int ---
	gdbr_pread_file :: proc(gdb: ^Gdb, data: [^]u8, length: u64, offset: u32) -> c.int ---
	gdbr_close_file :: proc(gdb: ^Gdb) -> c.int ---
	// Returns the maximum if it is not known.
	gdbr_get_baddr :: proc(gdb: ^Gdb) -> u64 ---
	gdbr_set_bp :: proc(gdb: ^Gdb, addr: u64, conditions: cstring, size: c.int) -> c.int ---
	gdbr_set_hwbp :: proc(gdb: ^Gdb, addr: u64, conditions: cstring, size: c.int) -> c.int ---
	gdbr_set_hww :: proc(gdb: ^Gdb, addr: u64, conditions: cstring, size: c.int) -> c.int ---
	gdbr_set_hwr :: proc(gdb: ^Gdb, addr: u64, conditions: cstring, size: c.int) -> c.int ---
	gdbr_set_hwa :: proc(gdb: ^Gdb, addr: u64, conditions: cstring, size: c.int) -> c.int ---
	gdbr_remove_bp :: proc(gdb: ^Gdb, addr: u64, size: c.int) -> c.int ---
	gdbr_remove_hwbp :: proc(gdb: ^Gdb, addr: u64, size: c.int) -> c.int ---
	gdbr_remove_hww :: proc(gdb: ^Gdb, addr: u64, size: c.int) -> c.int ---
	gdbr_remove_hwr :: proc(gdb: ^Gdb, addr: u64, size: c.int) -> c.int ---
	gdbr_remove_hwa :: proc(gdb: ^Gdb, addr: u64, size: c.int) -> c.int ---
}

@(private = "file")
State :: struct {
	// The file of the connection.
	fd:              c.int,
	// Belongs to the file, only use it through get_connection().
	connection:      ^Gdb,
	using registers: Remote_Registers,
}

@(private = "file")
init :: proc "c" (debug: ^Debug, user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(State))
	return user^ != nil
}

@(private = "file")
fini :: proc "c" (debug: ^Debug, user: rawptr) {
	state := (^State)(user)
	if state != nil {
		util.free(state.data)
		util.free(state)
	}
}

@(private = "file")
file_data :: proc "contextless" (descriptor: ^io.Descriptor) -> ^Gdb {
	if descriptor == nil ||
	   descriptor.plugin == nil ||
	   descriptor.plugin.name == nil ||
	   util.strcmp(descriptor.plugin.name, "gdb") != 0 {
		return nil
	}
	return (^Gdb)(descriptor.data)
}

// Returns the connection, or nil if there is none or if its file was closed.
@(private = "file")
get_connection :: proc "contextless" (debug: ^Debug) -> ^Gdb {
	state := (^State)(debug.plugin_data)
	if state.connection != nil &&
	   file_data(debug.iob.desc_get(debug.iob.io, state.fd)) != state.connection {
		state.connection = nil
	}
	return state.connection
}

// Like get_connection(), but attaches to the current file if there is none.
@(private = "file")
connect :: proc "contextless" (debug: ^Debug) -> ^Gdb {
	if get_connection(debug) == nil {
		attach(debug, -1)
	}
	return get_connection(debug)
}

@(private = "file")
free_map :: proc "c" (m: rawptr) {
	rz_debug_map_free((^Debug_Map)(m))
}

@(private = "file")
own_processes :: proc "contextless" (list: ^util.List) -> ^util.List {
	if list != nil {
		list.free = proc "c" (process: rawptr) {
			rz_debug_pid_free((^Debug_Process)(process))
		}
	}
	return list
}

@(private = "file")
step :: proc "c" (debug: ^Debug) -> c.bool {
	connection := connect(debug)
	if connection == nil {
		return false
	}
	gdbr_step(connection, debug.tid)
	return true
}

@(private = "file")
threads :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	return own_processes(gdbr_threads_list(get_connection(debug), pid))
}

@(private = "file")
pids :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	return own_processes(gdbr_pids_list(get_connection(debug), pid))
}

@(private = "file")
reg_read :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	connection := connect(debug)
	if connection == nil {
		return -1
	}
	if gdbr_read_registers(connection) < 0 || connection.data == nil {
		return -1
	}
	length := c.int(connection.data_length)
	if size < length {
		libc.fprintf(libc.stderr, "rz_debug_gdb_reg_read: small buffer %d vs %d\n", size, length)
	}
	state := (^State)(debug.plugin_data)
	return store_remote_registers(&state.registers, debug, type, connection.data, length, data, size)
}

@(private = "file")
reg_write :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	connection := connect(debug)
	if connection == nil {
		return 0
	}
	state := (^State)(debug.plugin_data)
	length, bits, ok := prepare_remote_registers(&state.registers, debug, type)
	if !ok {
		return 0
	}
	arena := debug.reg.sets[type].arena
	written := true
	item: ^reg.Item
	for {
		item = reg.rz_reg_next_diff(debug.reg, type, state.data, length, item, bits)
		if item == nil {
			return c.int(written)
		}
		if gdbr_write_reg(connection, item.name, arena.bytes[item.offset / 8:], item.size / 8) < 0 {
			written = false
		}
	}
}

@(private = "file")
FILE_BLOCK_SIZE :: 16384
@(private = "file")
FILE_MAX_SIZE :: 64 * 1024 * 1024

// Reads the open file of the server until its end, because the files in /proc
// have no size. The caller frees the text.
@(private = "file")
read_remote_file :: proc "contextless" (connection: ^Gdb) -> [^]u8 {
	text: [^]u8
	length: int
	for length < FILE_MAX_SIZE {
		grown := ([^]u8)(util.realloc(text, c.size_t(length + FILE_BLOCK_SIZE + 1)))
		if grown == nil {
			break
		}
		text = grown
		count := gdbr_pread_file(connection, text[length:], FILE_BLOCK_SIZE, u32(length))
		if count <= 0 {
			break
		}
		length += int(count)
		if count != FILE_BLOCK_SIZE {
			break
		}
	}
	if length == 0 {
		util.free(text)
		return nil
	}
	text[length] = 0
	return text
}

// Returns the next line that is not empty, or nil. It terminates the line and
// moves text behind it.
@(private = "file")
next_line :: proc "contextless" (text: ^[^]u8) -> cstring {
	for text^[0] == '\n' {
		text^ = text^[1:]
	}
	if text^[0] == 0 {
		return nil
	}
	line := cstring(text^)
	if end := libc.strchr(line, '\n'); end != nil {
		end[0] = 0
		text^ = end[1:]
	} else {
		text^ = text^[util.strlen(line):]
	}
	return line
}

// Parses /proc/<pid>/maps of Linux, whose lines are like
// "7ffff7dda000-7ffff7dfd000 r-xp 00000000 08:05 265428 /usr/lib/ld-2.25.so".
@(private = "file")
parse_maps :: proc "contextless" (text: [^]u8, path: cstring) -> ^util.List {
	RANGE_SIZE :: 98
	rest := text
	line := next_line(&rest)
	if line == nil {
		return nil
	}
	list := rz_debug_map_list_new()
	if list == nil {
		return nil
	}
	unknown_count: c.int
	for ; line != nil; line = next_line(&rest) {
		start := [2 + RANGE_SIZE + 1]u8{0 = '0', 1 = 'x'}
		end := [2 + RANGE_SIZE + 1]u8{0 = '0', 1 = 'x'}
		permissions: [5 + 1]u8
		name: [1024 + 1]u8
		offset: u64
		count := libc.sscanf(
			line,
			"%98s %5s %llx %*s %*s %1024[^\n]",
			raw_data(start[2:]),
			raw_data(&permissions),
			&offset,
			raw_data(&name),
		)
		if count != 3 && count != 4 {
			libc.fprintf(
				libc.stderr,
				"rz_debug_gdb_map_get: Unable to parse \"%s\"\nContent:\n%s\n",
				path,
				cstring(text),
			)
			util.rz_list_free(list)
			return nil
		}
		dash := libc.strchr(cstring(raw_data(start[2:])), '-')
		if dash == nil {
			continue
		}
		dash[0] = 0 // or it is the operator of a subtraction
		util.snprintf(raw_data(end[2:]), RANGE_SIZE + 1, "%s", cstring(dash[1:]))
		if name[0] == 0 {
			util.snprintf(raw_data(&name), size_of(name), "unk%d", unknown_count)
			unknown_count += 1
		}
		perm: c.int
		is_shared := false
		for flag in permissions {
			switch flag {
			case 'r':
				perm |= io.PERM_R
			case 'w':
				perm |= io.PERM_W
			case 'x':
				perm |= io.PERM_X
			case 'p':
				is_shared = false
			case 's':
				is_shared = true
			}
		}
		start_text, end_text := cstring(raw_data(&start)), cstring(raw_data(&end))
		start_addr := util.rz_num_get(nil, start_text)
		end_addr := util.rz_num_get(nil, end_text)
		if start_addr == end_addr || end_addr == 0 {
			libc.fprintf(
				libc.stderr,
				"rz_debug_gdb_map_get: ignoring invalid map size: %s - %s\n",
				start_text,
				end_text,
			)
			continue
		}
		m := rz_debug_map_new(cstring(raw_data(&name)), start_addr, end_addr, perm, 0)
		if m == nil {
			break
		}
		m.offset = offset
		m.shared = c.bool(is_shared)
		m.file = util.rz_str_dup(cstring(raw_data(&name)))
		util.rz_list_append(list, m)
	}
	return list
}

@(private = "file")
map_get :: proc "c" (debug: ^Debug) -> ^util.List {
	connection := connect(debug)
	if connection == nil || connection.pid <= 0 {
		return nil
	}
	if connection.get_base {
		connection.get_base = false
		if base := gdbr_get_baddr(connection); base != max(u64) {
			list := rz_debug_map_list_new()
			if list == nil {
				return nil
			}
			m := rz_debug_map_new("", base, base, io.PERM_RX, 0)
			if m == nil {
				util.rz_list_free(list)
				return nil
			}
			util.rz_list_append(list, m)
			return list
		}
	}

	path: [128]u8
	util.snprintf(raw_data(&path), size_of(path) - 1, "/proc/%d/maps", connection.pid)
	if gdbr_open_file(connection, cstring(raw_data(&path)), posix.O_RDONLY, 0o700) < 0 {
		return nil
	}
	text := read_remote_file(connection)
	list := parse_maps(text, cstring(raw_data(&path))) if text != nil else nil
	gdbr_close_file(connection)
	util.free(text)
	return list
}

// Returns the first map of each file, without those that have no path.
@(private = "file")
modules_get :: proc "c" (debug: ^Debug) -> ^util.List {
	maps := map_get(debug)
	if maps == nil {
		return nil
	}
	modules := util.rz_list_newf(free_map)
	if modules == nil {
		util.rz_list_free(maps)
		return nil
	}
	last_file: cstring
	node := first_node(maps)
	for node != nil {
		current := node
		m := next_value(&node, ^Debug_Map) or_break
		if m.file == nil {
			m.file = util.rz_str_dup(m.name)
		}
		if m.file == nil ||
		   ([^]u8)(m.file)[0] != '/' ||
		   last_file != nil && util.strcmp(last_file, m.file) == 0 {
			util.rz_list_delete(maps, current)
			continue
		}
		util.rz_list_append(modules, m)
		last_file = m.file
	}
	// The other maps belong to the result now.
	maps.free = nil
	util.rz_list_free(maps)
	return modules
}

@(private = "file")
cont :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int {
	connection := connect(debug)
	if connection == nil {
		return 0
	}
	ALL_THREADS :: -1
	gdbr_continue(connection, pid, ALL_THREADS, signal)
	reason := &connection.stop_reason
	if reason.is_valid && reason.thread.present {
		connection.tid = reason.thread.tid
	}
	return connection.tid
}

@(private = "file")
wait :: proc "c" (debug: ^Debug, pid: c.int) -> Reason_Type {
	connection := connect(debug)
	if connection == nil {
		return .Unknown
	}
	reason := &connection.stop_reason
	if !reason.is_valid && gdbr_stop_reason(connection) < 0 {
		debug.reason.type = .Unknown
		return .Unknown
	}
	if reason.thread.present {
		debug.reason.tid = reason.thread.tid
		debug.pid = reason.thread.pid
		debug.tid = reason.thread.tid
		if debug.pid != connection.pid || debug.tid != connection.tid {
			gdbr_select(connection, debug.pid, debug.tid)
		}
	}
	debug.reason.signum = c.int(reason.signal)
	debug.reason.type = reason.reason
	return reason.reason
}

// Uses the connection of the current file, which has selected the process already.
// Returns the current thread of the server, or -1 if the file is not a connection.
@(private = "file")
attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	state := (^State)(debug.plugin_data)
	descriptor := debug.iob.io.descriptor
	debug.swstep = false
	if descriptor == nil ||
	   descriptor.plugin == nil ||
	   descriptor.plugin.name == nil ||
	   descriptor.data == nil {
		return -1
	}
	connection := file_data(descriptor)
	if connection == nil {
		libc.fprintf(libc.stderr, "ERROR: Underlying IO descriptor is not a GDB one..\n")
		return -1
	}
	state.fd = descriptor.fd
	state.connection = connection
	gdbr_set_architecture(connection, util.rz_sys_arch_id(debug.arch), rz_analysis_get_bits(debug.analysis))
	return connection.tid
}

@(private = "file")
detach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	connection := get_connection(debug)
	if connection == nil {
		return -1
	}
	result: c.int
	if pid <= 0 || !connection.stub_features.multiprocess {
		result = gdbr_detach(connection)
	} else {
		result = gdbr_detach_pid(connection, pid)
	}
	if debug.pid == pid {
		(^State)(debug.plugin_data).connection = nil
	}
	return result
}

@(private = "file")
reg_profile :: proc "c" (debug: ^Debug) -> cstring {
	connection := connect(debug)
	arch := util.rz_sys_arch_id(debug.arch)
	bits := rz_analysis_get_bits(debug.analysis)
	if connection == nil {
		// The plugin can be selected before the file is opened.
		return gdbr_get_reg_profile(arch, bits)
	}
	gdbr_set_architecture(connection, arch, bits)
	return util.rz_str_dup(connection.target.profile)
}

@(private = "file")
set_reg_profile :: proc "c" (debug: ^Debug, profile: cstring) -> c.int {
	connection := get_connection(debug)
	return c.int(connection != nil && profile != nil && gdbr_set_reg_profile(connection, profile) >= 0)
}

@(private = "file")
breakpoint :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item, set: c.bool) -> c.int {
	connection := get_connection((^Debug)(bp.user))
	if item == nil || connection == nil {
		return 0
	}
	addr, size := item.addr, item.size
	result: c.int
	// Watchpoints are for one byte.
	switch item.perm {
	case io.PERM_X:
		if item.hw != 0 {
			result = gdbr_set_hwbp(connection, addr, "", size) if set else gdbr_remove_hwbp(connection, addr, size)
		} else {
			result = gdbr_set_bp(connection, addr, "", size) if set else gdbr_remove_bp(connection, addr, size)
		}
	case io.PERM_W:
		result = gdbr_set_hww(connection, addr, "", 1) if set else gdbr_remove_hww(connection, addr, 1)
	case io.PERM_R:
		result = gdbr_set_hwr(connection, addr, "", 1) if set else gdbr_remove_hwr(connection, addr, 1)
	case io.PERM_ACCESS:
		result = gdbr_set_hwa(connection, addr, "", 1) if set else gdbr_remove_hwa(connection, addr, 1)
	}
	return c.int(result == 0)
}

@(private = "file")
kill :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.bool {
	return signal == 0 || gdbr_kill(get_connection(debug)) >= 0
}

@(private = "file")
select :: proc "c" (debug: ^Debug, pid, tid: c.int) -> c.int {
	connection := get_connection(debug)
	return c.int(connection != nil && gdbr_select(connection, pid, tid) >= 0)
}

@(private = "file")
info :: proc "c" (debug: ^Debug, argument: cstring) -> ^Debug_Info {
	connection := get_connection(debug)
	result := (^Debug_Info)(util.calloc(1, size_of(Debug_Info)))
	if result == nil {
		return nil
	}
	list := debug.threads
	if list == nil {
		list = threads(debug, debug.pid)
	}
	defer if debug.threads == nil {
		util.rz_list_free(list)
	}
	result.pid = debug.pid
	result.tid = debug.tid
	result.exe = gdbr_exec_file_read(connection, debug.pid)
	result.status = PROCESS_STOP
	result.uid = -1
	result.gid = -1
	node := first_node(list)
	for thread in next_value(&node, ^Debug_Process) {
		if thread.pid == debug.pid {
			result.status = c.int(thread.status)
			result.uid = thread.uid
			result.gid = thread.gid
			break
		}
	}
	if connection != nil && gdbr_stop_reason(connection) >= 0 {
		signal := connection.stop_reason.signal
		libc.fprintf(libc.stderr, "signal: %d\n", signal)
		result.signum = c.int(signal)
	}
	return result
}

@(export)
rz_debug_plugin_gdb: Debug_Plugin = {
	name            = "gdb",
	license         = "LGPL3",
	arch            = "x86,arm,sh,mips,avr,lm32,v850,ba2,tricore",
	bits            = BITS_16 | BITS_32 | BITS_64,
	init            = init,
	fini            = fini,
	step            = step,
	cont            = cont,
	attach          = attach,
	detach          = detach,
	threads         = threads,
	pids            = pids,
	canstep         = 1,
	wait            = wait,
	map_get         = map_get,
	modules_get     = modules_get,
	breakpoint      = breakpoint,
	reg_read        = reg_read,
	reg_write       = reg_write,
	reg_profile     = reg_profile,
	set_reg_profile = set_reg_profile,
	kill            = kill,
	info            = info,
	select          = select,
	frames          = native_frames,
}
