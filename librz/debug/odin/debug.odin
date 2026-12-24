// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 jduck <github.jdrake@qoop.org>
// SPDX-FileCopyrightText: 2009-2018 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 saucec0de
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import egg "rz:egg/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bp_new :: proc(ctx: ^Breakpoint_Context) -> ^Breakpoint ---
	rz_bp_free :: proc(bp: ^Breakpoint) ---
	rz_debug_trace_new :: proc() -> ^Debug_Trace ---
	rz_debug_trace_free :: proc(trace: ^Debug_Trace) ---
	rz_debug_session_free :: proc(session: ^Debug_Session) ---
}

@(export)
rz_debug_info :: proc "c" (debug: ^Debug, argument: cstring) -> ^Debug_Info {
	if debug == nil || debug.cur == nil || debug.cur.info == nil || debug.pid < 0 {
		return nil
	}
	return debug.cur.info(debug, argument)
}

@(export)
rz_debug_info_free :: proc "c" (info: ^Debug_Info) {
	if info == nil {
		return
	}
	util.free(rawptr(info.cwd))
	util.free(rawptr(info.exe))
	util.free(rawptr(info.cmdline))
	util.free(rawptr(info.libname))
	util.free(rawptr(info.usr))
	util.free(rawptr(info.kernel_stack))
	util.free(info)
}

@(private = "file")
name_of_value :: proc "c" (user: rawptr, value: u64, ok: ^c.int) -> cstring {
	libc.fprintf(libc.stderr, "rz_debug_str_callback has been called. this should not happen\n")
	return nil
}

@(private = "file")
new_trace_nodes :: proc "contextless" () -> ^util.HtUP {
	return util.ht_up_new(nil, util.rz_mem_free)
}

// The context is copied, but its user data is borrowed.
@(export)
rz_debug_new :: proc "c" (ctx: ^Breakpoint_Context) -> ^Debug {
	if !util.precondition(ctx != nil) {
		return nil
	}
	debug := (^Debug)(util.calloc(1, size_of(Debug)))
	if debug == nil {
		return nil
	}
	debug.arch = util.rz_str_dup(SYSTEM_ARCH)
	debug.bits = SYSTEM_BITS
	debug.trace_forks = 1
	debug.forked_pid = -1
	debug.main_pid = -1
	debug.egg = egg.rz_egg_new()
	egg.rz_egg_setup(debug.egg, SYSTEM_ARCH, SYSTEM_BITS, SYSTEM_ENDIAN, syscall.SYSTEM_NAME)
	debug.trace_aftersyscall = 1
	debug.pid = -1
	debug.tid = -1
	debug.tree = util.rz_tree_new()
	debug.tracenodes = new_trace_nodes()
	debug.trace = rz_debug_trace_new()
	debug.cb_printf = util.rz_cb_default_printf
	debug.reg = reg.rz_reg_new()
	debug.num = util.rz_num_new(rz_debug_num_callback, name_of_value, debug)
	debug.hitinfo = 1
	debug.maps = rz_debug_map_list_new()
	debug.maps_user = rz_debug_map_list_new()
	// The version of Ubuntu 20
	debug.glibc_version = 231
	rz_debug_signal_init(debug)
	debug.bp = rz_bp_new(ctx)
	rz_debug_plugin_init(debug)
	debug.bp.iob.init = 0
	debug.bp.baddr = 0
	debug.nt_x86_xstate_supported = true
	debug.hash = hash.rz_hash_new()
	return debug
}

@(export)
rz_debug_tracenodes_reset :: proc "c" (debug: ^Debug) {
	util.ht_up_free(debug.tracenodes)
	debug.tracenodes = new_trace_nodes()
}

@(export)
rz_debug_free :: proc "c" (debug: ^Debug) {
	if debug == nil {
		return
	}
	hash.rz_hash_free(debug.hash)
	rz_bp_free(debug.bp)
	util.free(rawptr(debug.snap_path))
	util.rz_list_free(debug.maps)
	util.rz_list_free(debug.maps_user)
	util.rz_list_free(debug.threads)
	util.rz_num_free(debug.num)
	util.sdb_free(debug.sgnls)
	util.rz_tree_free(debug.tree)
	util.ht_up_free(debug.tracenodes)
	util.ht_sp_free(debug.plugins)
	util.rz_list_free(debug.call_frames)
	util.free(rawptr(debug.btalgo))
	rz_debug_trace_free(debug.trace)
	rz_debug_session_free(debug.session)
	rz_analysis_op_free(debug.cur_op)
	rz_debug_use(debug, nil)
	debug.trace = nil
	egg.rz_egg_free(debug.egg)
	reg.rz_reg_free(debug.reg)
	util.free(rawptr(debug.arch))
	util.free(rawptr(debug.glob_libs))
	util.free(rawptr(debug.glob_unlibs))
	util.free(debug)
}

// Returns what the plugin returns, which is the thread to select, or -1 on failure.
@(export)
rz_debug_attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	if debug == nil || debug.cur == nil || debug.cur.attach == nil {
		return 0
	}
	result := debug.cur.attach(debug, pid)
	if result == -1 {
		return result
	}
	// The process is not dead after a successful attach.
	debug.reason.type = .None
	rz_debug_select(debug, pid, result)
	// Some plugins only know the profile after an attach.
	if !rz_debug_reg_profile_sync(debug) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Cannot retrieve reg profile from debug plugin (%s)\n",
			debug.cur.name,
		)
	}
	return result
}

// Stops the execution of the child process.
@(export)
rz_debug_stop :: proc "c" (debug: ^Debug) -> c.int {
	if debug != nil && debug.cur != nil && debug.cur.stop != nil {
		return debug.cur.stop(debug)
	}
	return 0
}

// Returns the BITS_* which the plugin supports for this number of bits.
@(private = "file")
supported_bits :: proc "contextless" (supported: c.int, bits: c.int, current: c.int) -> c.int {
	wanted := current
	switch bits {
	case 16:
		if supported & BITS_16 != 0 {
			wanted = BITS_16
		}
	case 27:
		if supported == 27 {
			wanted = 27
		}
	case 32:
		if supported & BITS_32 != 0 {
			wanted = BITS_32
		}
	case 64:
		wanted = BITS_64
	}
	if supported == 0 {
		return 0
	}
	if supported & wanted != 0 {
		return wanted
	}
	return BITS_64 if supported & BITS_64 != 0 else BITS_32
}

// bits is the number of bits, and not one of BITS_*.
@(export)
rz_debug_set_arch :: proc "c" (debug: ^Debug, arch: cstring, bits: c.int) -> c.bool {
	if arch == nil || debug == nil || debug.cur == nil {
		return false
	}
	debug.bits = supported_bits(c.int(debug.cur.bits), bits, debug.bits)
	util.free(rawptr(debug.arch))
	debug.arch = util.rz_str_dup(arch)
	return true
}

@(export)
rz_debug_detach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	if debug.cur == nil || debug.cur.detach == nil {
		return 0
	}
	result := debug.cur.detach(debug, pid)
	if debug.pid == pid {
		debug.pid = -1
		debug.tid = -1
	}
	return result
}

// Selects the thread, the main one if tid is negative, and reads its registers.
@(export)
rz_debug_select :: proc "c" (debug: ^Debug, pid, tid: c.int) -> c.bool {
	if pid < 0 {
		return false
	}
	tid := tid if tid >= 0 else pid
	previous_pid := debug.pid
	previous_tid := debug.tid
	if (pid != previous_pid || tid != previous_tid) && debug.verbose {
		libc.fprintf(libc.stderr, "= attach %d %d\n", pid, tid)
	}
	if debug.cur != nil && debug.cur.select != nil && debug.cur.select(debug, pid, tid) == 0 {
		return false
	}

	// The plugin may have changed them because of its own constraints.
	if debug.pid == previous_pid {
		debug.pid = pid
	}
	if debug.tid == previous_tid {
		debug.tid = tid
	}
	command: [32]u8
	libc.snprintf(raw_data(&command), len(command), "pid %d", debug.tid)
	util.free(rawptr(io.rz_io_system(debug.iob.io, cstring(raw_data(&command)))))

	if debug.corebind.core != nil {
		core := (^Core)(debug.corebind.core)
		reg.rz_reg_arena_swap(core.dbg.reg, 1)
		rz_debug_reg_sync(debug, REGISTERS_ANY, 0)
		core.offset = rz_debug_reg_get(debug, "PC")
	}
	return true
}

@(export)
rz_debug_reason_to_string :: proc "c" (type: c.int) -> cstring {
	switch Reason_Type(type) {
	case .Dead:
		return "dead"
	case .Abort:
		return "abort"
	case .Segfault:
		return "segfault"
	case .None:
		return "none"
	case .Signal:
		return "signal"
	case .Breakpoint:
		return "breakpoint"
	case .Tracepoint:
		return "tracepoint"
	case .Read_Error:
		return "read-error"
	case .Write_Error:
		return "write-error"
	case .Div_By_Zero:
		return "div-by-zero"
	case .Illegal:
		return "illegal"
	case .Unknown:
		return "unknown"
	case .Error:
		return "error"
	case .New_Pid:
		return "new-pid"
	case .New_Tid:
		return "new-tid"
	case .New_Lib:
		return "new-lib"
	case .Exit_Pid:
		return "exit-pid"
	case .Exit_Tid:
		return "exit-tid"
	case .Exit_Lib:
		return "exit-lib"
	case .Trap:
		return "trap"
	case .Swi:
		return "software-interrupt"
	case .Int:
		return "interrupt"
	case .Fpu:
		return "fpu"
	case .Step:
		return "step"
	case .User_Suspended:
		return "suspended-by-user"
	case .Cond:
	}
	return "unhandled"
}

@(export)
rz_debug_stop_reason :: proc "c" (debug: ^Debug) -> Reason_Type {
	return debug.reason.type
}

@(private = "file")
has_prefix :: proc "contextless" (text: cstring, prefix: string) -> bool {
	return libc.strncmp(text, cstring(raw_data(prefix)), len(prefix)) == 0
}

// Whether there is no process to debug. Without a plugin, or if it is "io",
// there never is one and this returns false.
@(export)
rz_debug_is_dead :: proc "c" (debug: ^Debug) -> c.bool {
	plugin := debug.cur
	if plugin == nil || libc.strcmp(plugin.name, "io") == 0 {
		return false
	}
	is_dead: bool
	if debug.pid > 0 && plugin.kill != nil {
		is_dead = !plugin.kill(debug, debug.pid, 0, 0)
	} else {
		// Remote debuggers do not need a process id.
		is_dead =
			debug.reason.type == .Dead ||
			debug.pid == -1 && !has_prefix(plugin.name, "gdb") && !has_prefix(plugin.name, "bochs")
	}
	if is_dead {
		debug.reason.type = .Dead
	}
	return c.bool(is_dead)
}

// Whether rz_debug_kill() has a chance to work.
@(export)
rz_debug_can_kill :: proc "c" (debug: ^Debug) -> c.bool {
	return !rz_debug_is_dead(debug) && debug.cur != nil && debug.cur.kill != nil
}

@(export)
rz_debug_kill :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int {
	if rz_debug_is_dead(debug) {
		return 0
	}
	if debug.cur == nil || debug.cur.kill == nil {
		libc.fprintf(libc.stderr, "Backend does not implement kill()\n")
		return 0
	}
	if pid <= 0 {
		return -1
	}
	return 1 if debug.cur.kill(debug, pid, tid, signal) else 0
}

// Returns an owned list of ^Debug_Frame, or nil.
@(export)
rz_debug_frames :: proc "c" (debug: ^Debug, at: u64) -> ^util.List {
	if debug != nil && debug.cur != nil && debug.cur.frames != nil {
		return debug.cur.frames(debug, at)
	}
	return nil
}

@(export)
rz_debug_child_fork :: proc "c" (debug: ^Debug) -> c.int {
	return 0
}

@(export)
rz_debug_child_clone :: proc "c" (debug: ^Debug) -> c.int {
	return 0
}

@(export)
rz_debug_drx_list :: proc "c" (debug: ^Debug) {
	if debug != nil && debug.cur != nil && debug.cur.drx != nil {
		debug.cur.drx(debug, 0, 0, 0, 0, 0, DRX_LIST)
	}
}

@(export)
rz_debug_drx_set :: proc "c" (debug: ^Debug, index: c.int, addr: u64, length, rwx, global: c.int) -> c.int {
	if debug != nil && debug.cur != nil && debug.cur.drx != nil {
		return debug.cur.drx(debug, index, addr, length, rwx, global, DRX_SET_BP)
	}
	return 0
}

@(export)
rz_debug_drx_unset :: proc "c" (debug: ^Debug, index: c.int) -> c.int {
	if debug != nil && debug.cur != nil && debug.cur.drx != nil {
		return debug.cur.drx(debug, index, 0, -1, 0, 0, DRX_REMOVE_BP)
	}
	return 0
}

@(private = "file")
PERMISSIONS_RX :: 5

@(private = "file")
find_base :: proc "contextless" (maps: ^util.List, path: cstring) -> u64 {
	if path != nil {
		node := first_node(maps)
		for area in next_value(&node, ^Debug_Map) {
			if libc.strcmp(path, area.name) == 0 {
				return area.addr
			}
		}
	}
	// Assume that the maps are sorted and that the program is the first one.
	node := first_node(maps)
	for area in next_value(&node, ^Debug_Map) {
		if area.perm == PERMISSIONS_RX {
			return area.addr
		}
	}
	return 0
}

// Attaches to the process of the current descriptor and returns the address
// where the program is loaded, or 0. file is only used if the path of the
// process is unknown.
@(export)
rz_debug_get_baddr :: proc "c" (debug: ^Debug, file: cstring) -> u64 {
	if debug == nil || debug.iob.io == nil || debug.iob.io.descriptor == nil {
		return 0
	}
	descriptor := debug.iob.io.descriptor
	if libc.strcmp(descriptor.plugin.name, "gdb") == 0 {
		// The next maps are only read to find the base address.
		util.free(rawptr(debug.iob.system(debug.iob.io, "baddr")))
	}
	pid := io.rz_io_desc_get_pid(descriptor)
	tid := io.rz_io_desc_get_tid(descriptor)
	if pid < 0 || tid < 0 || rz_debug_attach(debug, pid) == -1 {
		return 0
	}
	rz_debug_select(debug, pid, tid)
	rz_debug_map_sync(debug)
	path := util.rz_sys_pid_to_path(pid)
	if path == nil && file != nil {
		path = util.rz_file_abspath(file)
		if path == nil {
			// The working directory does not exist anymore.
			path = ([^]u8)(util.rz_str_dup(file))
		}
	}
	defer util.free(path)
	return find_base(debug.maps, cstring(path))
}
