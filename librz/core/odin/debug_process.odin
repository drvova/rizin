// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Processes of the debugger: attaching, detaching, breakpoints of the binary, register flags and
// backtraces.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import bin "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
SIGNAL_KILL :: 9

// Adds a breakpoint to every function symbol which does not return.
@(export)
rz_core_debug_bp_add_noreturn_func :: proc "c" (core: ^Core) {
	object := bin.rz_bin_cur_object(core.bin)
	symbols := bin.rz_bin_object_get_symbols(object) if object != nil else nil
	if symbols == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unable to find symbols in the binary\n")
		return
	}
	use_hardware := config.rz_config_get_b(core.config, "dbg.hwbp")
	for symbol in ([^]^bin.Bin_Symbol)(symbols.v.a)[:symbols.v.len] {
		if symbol.type == nil || symbol.type != "FUNC" {
			continue
		}
		if !arch.rz_analysis_noreturn_at(core.analysis, symbol.vaddr) {
			continue
		}
		item := debug.rz_debug_bp_add(core.dbg, symbol.vaddr, 0, use_hardware, false, 0, nil, 0)
		if item == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Unable to add a breakpoint into a noreturn function %s at addr 0x%llx\n",
				symbol.name,
				symbol.vaddr,
			)
			return
		}
		name := util.rz_str_newf("sym.%s", symbol.name)
		if !debug.rz_bp_item_set_name(item, name) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to set name for breakpoint at 0x%llx\n",
				symbol.vaddr,
			)
		}
		util.free(rawptr(name))
	}
}

// Attaches to the process, or to the one of the current file for 0.
@(export)
rz_core_debug_attach :: proc "c" (core: ^Core, pid: c.int) {
	target := pid
	if pid == 0 {
		descriptor := io.rz_io_desc_get(core.io, core.file.fd) if core.file != nil else nil
		if descriptor == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: no pid provided and not attached to any file descriptor\n",
			)
			return
		}
		target = io.rz_io_desc_get_pid(descriptor)
		if target == 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: already attached to pid %d\n", pid)
			return
		}
	}
	rz_core_debug_process_detach(core)
	debug.rz_debug_use(core.dbg, nil)
	if target > 0 {
		uri: [64]u8
		util.snprintf(&uri[0], len(uri), "dbg://%d", target)
		file := rz_core_file_open(core, cstring(&uri[0]), io.PERM_RW, 0)
		if file == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Failed to open file for pid %d\n", target)
			return
		}
		// A map of the whole address space sends all reads and writes to the process
		descriptor := io.rz_io_desc_get(core.io, file.fd)
		io.rz_io_map_new(
			core.io,
			descriptor.fd,
			descriptor.perm,
			0,
			0,
			io.rz_io_desc_size(descriptor),
		)
	} else {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"core: No pid provided and not attached to any file descriptor, IO mapping will not be set up\n",
		)
	}
	rz_core_setup_debugger(core, config.rz_config_get(core.config, "dbg.backend"), true)
}

// Calls detach for the process and all of its children, and kill before if is_killed is set.
@(private = "file")
leave_processes :: proc "contextless" (dbg: ^debug.Debug, is_killed: bool) {
	// The recording belongs to the process
	if dbg.session != nil {
		debug.rz_debug_session_free(dbg.session)
		dbg.session = nil
	}
	if dbg.cur == nil || dbg.cur.pids == nil || dbg.pid == -1 {
		return
	}
	list := dbg.cur.pids(dbg, dbg.pid)
	if list == nil {
		if is_killed {
			debug.rz_debug_kill(dbg, dbg.pid, dbg.pid, SIGNAL_KILL)
		}
		debug.rz_debug_detach(dbg, dbg.pid)
		return
	}
	for node := list.head; node != nil; node = node.next {
		pid := (^debug.Debug_Process)(node.val).pid
		if is_killed {
			debug.rz_debug_kill(dbg, pid, pid, SIGNAL_KILL)
		}
		debug.rz_debug_detach(dbg, pid)
	}
	util.rz_list_free(list)
}

// Kills the debugged process with its children and opens the original file again.
@(export)
rz_core_debug_process_close :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core != nil && core.dbg != nil) {
		return false
	}
	leave_processes(core.dbg, true)
	rz_core_debug_clear_register_flags(core)
	rz_core_io_file_open(core, core.io.descriptor.fd)
	return true
}

// The process and its children go on without the debugger.
@(export)
rz_core_debug_process_detach :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core != nil && core.dbg != nil) {
		return false
	}
	leave_processes(core.dbg, false)
	rz_core_debug_clear_register_flags(core)
	return true
}

@(private = "file")
general_registers :: proc "contextless" (reg: ^regs.Reg) -> ^util.List_Node {
	list := regs.rz_reg_get_list(reg, c.int(regs.Register_Type.Gpr))
	return list.head if list != nil else nil
}

@(export)
rz_core_debug_set_register_flags :: proc "c" (core: ^Core) {
	reg := rz_core_reg_default(core)
	util.rz_spaces_push(&core.flags.spaces, FLAGS_SPACE_REGISTERS)
	for node := general_registers(reg); node != nil; node = node.next {
		item := (^regs.Item)(node.val)
		value := regs.rz_reg_get_value(reg, item)
		flag.rz_flag_set(core.flags, item.name, value, u32(item.size / 8))
	}
	util.rz_spaces_pop(&core.flags.spaces)
}

@(export)
rz_core_debug_clear_register_flags :: proc "c" (core: ^Core) {
	reg := rz_core_reg_default(core)
	for node := general_registers(reg); node != nil; node = node.next {
		flag.rz_flag_unset_name(core.flags, (^regs.Item)(node.val).name)
	}
}

@(export)
rz_backtrace_free :: proc "c" (backtrace: ^debug.Backtrace) {
	if backtrace == nil {
		return
	}
	util.free(backtrace.frame)
	util.free(rawptr(backtrace.desc))
	util.free(rawptr(backtrace.pcstr))
	util.free(rawptr(backtrace.spstr))
	util.free(rawptr(backtrace.flagdesc))
	util.free(rawptr(backtrace.flagdesc2))
	util.free(backtrace)
}

@(private = "file")
free_backtrace :: proc "c" (backtrace: rawptr) {
	rz_backtrace_free((^debug.Backtrace)(backtrace))
}

// Returns the name of the flag and the distance from it, like main+12.
@(private = "file")
describe_flag :: proc "contextless" (item: ^flag.Flag_Item, addr: u64) -> cstring {
	delta := i64(addr - item.offset)
	if delta == 0 {
		return util.rz_str_dup(item.name)
	}
	return util.rz_str_newf("%s%+lld", item.name, delta)
}

@(private = "file")
describe_frame :: proc "contextless" (core: ^Core, backtrace: ^debug.Backtrace) {
	frame := backtrace.frame
	item := flag.rz_flag_get_at_by_spaces(
		core.flags,
		true,
		frame.addr,
		cstring("classes"),
		cstring("functions"),
		cstring("imports"),
		cstring("relocs"),
		cstring("resources"),
		cstring("sections"),
		cstring("segments"),
		cstring("symbols"),
		cstring("symbols.sections"),
		cstring(FLAGS_SPACE_DEBUG_MAPS),
		cstring("pointers"),
		cstring(nil),
	)
	if item != nil {
		backtrace.flagdesc = describe_flag(item, frame.addr)
		// Names without a prefix come from the user, the other flag can tell more
		if libc.strchr(item.name, '.') == nil {
			second := flag.rz_flag_get_at(core.flags, frame.addr - 1, true)
			if second != nil && second != item {
				backtrace.flagdesc2 = describe_flag(second, frame.addr)
				if backtrace.flagdesc2 == backtrace.flagdesc {
					util.free(rawptr(backtrace.flagdesc2))
					backtrace.flagdesc2 = nil
				}
			}
		}
	}
	format: cstring = "0x%llx"
	if core.dbg.bits & debug.BITS_64 != 0 {
		format = "0x%-16llx"
	} else if core.dbg.bits & debug.BITS_32 != 0 {
		format = "0x%-8llx"
	}
	backtrace.pcstr = util.rz_str_newf(format, frame.addr)
	backtrace.spstr = util.rz_str_newf(format, frame.sp)
	backtrace.desc = util.rz_str_newf(
		"%s%s%s",
		text_or_empty(backtrace.flagdesc),
		cstring(" ") if backtrace.flagdesc2 != nil else cstring(""),
		text_or_empty(backtrace.flagdesc2),
	)
}

// Returns an owned list of ^Backtrace. The configurations dbg.btdepth and dbg.btalgo are used.
@(export)
rz_core_debug_backtraces :: proc "c" (core: ^Core) -> ^util.List {
	frames := debug.rz_debug_frames(core.dbg, max(u64))
	if frames == nil {
		return nil
	}
	backtraces := util.rz_list_newf(free_backtrace)
	for node := frames.head; node != nil; node = node.next {
		frame := (^debug.Debug_Frame)(node.val)
		backtrace := (^debug.Backtrace)(util.calloc(1, size_of(debug.Backtrace)))
		backtrace.frame = (^debug.Debug_Frame)(util.malloc(size_of(debug.Debug_Frame)))
		backtrace.frame^ = frame^
		backtrace.fcn = (^debug.Analysis_Function)(
			arch.rz_analysis_get_fcn_in(core.analysis, frame.addr, 0),
		)
		describe_frame(core, backtrace)
		util.rz_list_append(backtraces, backtrace)
	}
	util.rz_list_free(frames)
	return backtraces
}
