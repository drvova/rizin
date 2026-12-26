// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Printing of the state of the debugger.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cmd/cmd_api.c
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
	// disasm.c
	rz_core_print_disasm_instructions :: proc(core: ^Core, byte_count, op_count: c.int) -> c.int ---
}

// Mirrors RZ_REG_NAME_PC.
@(private = "file")
ROLE_PC :: 0

@(private = "file")
Bits_Name :: struct {
	bits: u32,
	name: cstring,
}

@(rodata, private = "file")
BITS_NAMES := [?]Bits_Name {
	{debug.BITS_8, "8 "},
	{debug.BITS_16, "16 "},
	{debug.BITS_32, "32 "},
	{debug.BITS_64, "64"},
}

// The width of the names in the standard output.
@(private = "file")
NAME_WIDTH :: 8

@(private = "file")
print_plugin :: proc "contextless" (
	dbg: ^debug.Debug,
	plugin: ^debug.Debug_Plugin,
	state: ^Command_Output,
	index: u64,
) -> Command_Status {
	name := text_or_empty(plugin.name)
	license := text_or_empty(plugin.license)
	is_selected := plugin == dbg.cur
	bits: [32]u8
	length: c.int
	for item in BITS_NAMES {
		if plugin.bits & item.bits != 0 {
			length += util.snprintf(&bits[length], len(bits) - c.size_t(length), "%s", item.name)
		}
	}
	#partial switch state.mode {
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"nsssss",
			index,
			cstring("yes") if is_selected else cstring(""),
			name,
			license,
			cstring(&bits[0]),
			text_or_empty(plugin.arch),
		)
	case .Quiet:
		cons.rz_cons_printf(dbg.cons, "%s\n", name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "arch", text_or_empty(plugin.arch))
		util.pj_ks(pj, "name", name)
		util.pj_ks(pj, "bits", cstring(&bits[0]))
		util.pj_ks(pj, "license", license)
		util.pj_ks(pj, "version", text_or_empty(plugin.version))
		if is_selected {
			util.pj_kb(pj, "selected", true)
		}
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(
			dbg.cons,
			"%llu  %s  %-*s %s\n",
			index,
			cstring("dbg") if is_selected else cstring("---"),
			c.int(NAME_WIDTH),
			name,
			license,
		)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

@(private = "file")
compare_plugins :: proc "c" (a, b, user: rawptr) -> c.int {
	return util.rz_str_cmp((^debug.Debug_Plugin)(a).name, (^debug.Debug_Plugin)(b).name, -1)
}

@(export)
rz_core_debug_plugins_print :: proc "c" (core: ^Core, state: ^Command_Output) -> Command_Status {
	if !util.precondition(core != nil && state != nil) || core.dbg == nil {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"nsssss",
		cstring("idx"),
		cstring("selected"),
		cstring("name"),
		cstring("license"),
		cstring("bits"),
		cstring("arch"),
	)
	iterator: util.Iterator
	plugins: ^util.List
	if util.ht_sp_as_iter(core.dbg.plugins, &iterator) {
		plugins = util.rz_list_new_from_iterator(&iterator)
	}
	status := Command_Status.Error
	if plugins != nil {
		status = .Ok
		index: u64
		util.rz_list_sort(plugins, compare_plugins, nil)
		for node := plugins.head; node != nil && status == .Ok; node = node.next {
			status = print_plugin(core.dbg, (^debug.Debug_Plugin)(node.val), state, index)
			index += 1
		}
	}
	util.rz_list_free(plugins)
	util.rz_iterator_fini(&iterator)
	rz_cmd_state_output_array_end(state)
	return status
}

// Prints the changed registers and the next instruction.
@(export)
rz_core_debug_print_status :: proc "c" (core: ^Core) {
	reg := rz_core_reg_default(core)
	items := regs.rz_reg_filter_items_covered(reg.all)
	if items != nil {
		rz_core_reg_print_diff(reg, items, core.cons)
		util.rz_list_free(items)
	}
	offset := core.offset
	rz_core_seek(core, regs.rz_reg_get_value_by_role(reg, ROLE_PC), true)
	rz_core_print_disasm_instructions(core, 0, 1)
	rz_core_seek(core, offset, true)
	cons.rz_cons_flush(core.cons)
}

@(export)
rz_core_debug_pid_print :: proc "c" (dbg: ^debug.Debug, pid: c.int, state: ^Command_Output) -> c.bool {
	if dbg == nil || dbg.cur == nil || dbg.cur.pids == nil {
		return false
	}
	list := dbg.cur.pids(dbg, max(0, pid))
	if list == nil {
		return false
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"sdddss",
		cstring("current"),
		cstring("ppid"),
		cstring("pid"),
		cstring("uid"),
		cstring("status"),
		cstring("path"),
	)
	for node := list.head; node != nil; node = node.next {
		process := (^debug.Debug_Process)(node.val)
		is_current := dbg.pid == process.pid
		status := [2]u8{u8(process.status), 0}
		#partial switch state.mode {
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kb(pj, "current", c.bool(is_current))
			util.pj_ki(pj, "ppid", process.ppid)
			util.pj_ki(pj, "pid", process.pid)
			util.pj_ki(pj, "uid", process.uid)
			util.pj_ks(pj, "status", cstring(&status[0]))
			util.pj_ks(pj, "path", process.path)
			util.pj_end(pj)
		case .Table:
			util.rz_table_add_rowf(
				state.d.t,
				"sdddss",
				cstring("true") if is_current else cstring(""),
				process.ppid,
				process.pid,
				process.uid,
				cstring(&status[0]),
				process.path,
			)
		case .Standard:
			cons.rz_cons_printf(
				dbg.cons,
				" %c %d ppid:%d uid:%d %s %s\n",
				c.int('*') if is_current else c.int('-'),
				process.pid,
				process.ppid,
				process.uid,
				cstring(&status[0]),
				process.path,
			)
		case:
			util.warn_if_reached()
		}
	}
	util.rz_list_free(list)
	rz_cmd_state_output_array_end(state)
	return true
}

// Appends the path of the thread and where it is executed.
@(private = "file")
append_thread_position :: proc "contextless" (
	buffer: ^util.String_Buffer,
	dbg: ^debug.Debug,
	thread: ^debug.Debug_Process,
) {
	util.rz_strbuf_append(buffer, text_or_empty(thread.path))
	if thread.pc == 0 {
		return
	}
	area := debug.rz_debug_map_get(dbg, thread.pc)
	if area != nil && !util.str_is_empty(area.name) {
		util.rz_strbuf_appendf(buffer, " %s", area.name)
	}
	util.rz_strbuf_appendf(buffer, " (0x%llx)", thread.pc)
	name := dbg.corebind.getNameDelta(dbg.corebind.core, thread.pc)
	if name != nil {
		has_delta := libc.strchr(name, '+') != nil || libc.strchr(name, '-') != nil
		util.rz_strbuf_appendf(buffer, " %s %s", cstring("in") if has_delta else cstring("at"), name)
		util.free(rawptr(name))
	}
}

@(export)
rz_core_debug_thread_print :: proc "c" (
	dbg: ^debug.Debug,
	pid: c.int,
	state: ^Command_Output,
) -> c.bool {
	if pid == -1 || dbg == nil || dbg.cur == nil || dbg.cur.threads == nil {
		return false
	}
	list := dbg.cur.threads(dbg, pid)
	if list == nil {
		return false
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"bdss",
		cstring("current"),
		cstring("pid"),
		cstring("status"),
		cstring("path"),
	)
	for node := list.head; node != nil; node = node.next {
		thread := (^debug.Debug_Process)(node.val)
		is_current := dbg.tid == thread.pid
		status := [2]u8{u8(thread.status), 0}
		buffer: util.String_Buffer
		util.rz_strbuf_init(&buffer)
		append_thread_position(&buffer, dbg, thread)
		path := cstring(util.rz_strbuf_get(&buffer))
		#partial switch state.mode {
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kb(pj, "current", c.bool(is_current))
			util.pj_ki(pj, "pid", thread.pid)
			util.pj_ks(pj, "status", cstring(&status[0]))
			util.pj_ks(pj, "path", path)
			util.pj_end(pj)
		case .Table:
			util.rz_table_add_rowf(
				state.d.t,
				"bdss",
				c.int(is_current),
				thread.pid,
				cstring(&status[0]),
				path,
			)
		case .Standard:
			cons.rz_cons_printf(
				dbg.cons,
				" %c %d %s %s\n",
				c.int('*') if is_current else c.int('-'),
				thread.pid,
				cstring(&status[0]),
				path,
			)
		case:
			util.warn_if_reached()
		}
		util.rz_strbuf_fini(&buffer)
	}
	rz_cmd_state_output_array_end(state)
	util.rz_list_free(list)
	return true
}

// Prints the open files of the process.
@(export)
rz_core_debug_desc_print :: proc "c" (dbg: ^debug.Debug, state: ^Command_Output) -> c.bool {
	if dbg == nil || dbg.cur == nil || dbg.cur.desc.list == nil {
		return false
	}
	list := dbg.cur.desc.list(dbg.pid)
	if list == nil {
		return false
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"dnsss",
		cstring("fd"),
		cstring("offset"),
		cstring("perms"),
		cstring("type"),
		cstring("path"),
	)
	for node := list.head; node != nil; node = node.next {
		descriptor := (^debug.Debug_Descriptor)(node.val)
		permissions := util.rz_str_rwx_i(descriptor.perm)
		type := [2]u8{u8(descriptor.type), 0}
		#partial switch state.mode {
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_ki(pj, "fd", descriptor.fd)
			util.pj_kn(pj, "offset", descriptor.offset)
			util.pj_ks(pj, "perms", permissions)
			util.pj_ks(pj, "type", cstring(&type[0]))
			util.pj_ks(pj, "path", descriptor.path)
			util.pj_end(pj)
		case .Table:
			util.rz_table_add_rowf(
				state.d.t,
				"dnsss",
				descriptor.fd,
				descriptor.offset,
				permissions,
				cstring(&type[0]),
				descriptor.path,
			)
		case .Standard:
			cons.rz_cons_printf(
				dbg.cons,
				"%i 0x%llx %s %s %s\n",
				descriptor.fd,
				descriptor.offset,
				permissions,
				cstring(&type[0]),
				descriptor.path,
			)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
	util.rz_list_free(list)
	return true
}

// The user of print_signal().
@(private = "file")
Signal_Output :: struct {
	dbg:   ^debug.Debug,
	state: ^Command_Output,
}

// The keys of the database are signal numbers, their names, and the options with the prefix "cfg.".
@(private = "file")
print_signal :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	output := (^Signal_Output)(user)
	if libc.atoi(pair.key) <= 0 {
		return true
	}
	key: [32]u8
	util.snprintf(&key[0], len(key), "cfg.%.20s", pair.key)
	options := c.int(util.sdb_num_get(output.dbg.sgnls, cstring(&key[0])))
	option: cstring
	switch options {
	case debug.SIGNAL_CONT:
		option = "continue"
	case debug.SIGNAL_SKIP:
		option = "skip"
	}
	#partial switch output.state.mode {
	case .Json:
		pj := output.state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "signum", pair.key)
		util.pj_ks(pj, "name", pair.value)
		if option != nil {
			util.pj_ks(pj, "option", option)
		} else {
			util.pj_knull(pj, "option")
		}
		util.pj_end(pj)
	case .Table:
		util.rz_table_add_rowf(
			output.state.d.t,
			"sss",
			pair.key,
			pair.value,
			text_or_empty(option),
		)
	case:
		cons.rz_cons_printf(output.dbg.cons, "%s %s", pair.key, pair.value)
		if output.state.mode == .Standard && option != nil {
			cons.rz_cons_printf(output.dbg.cons, " %s", option)
		}
		cons.rz_cons_newline(output.dbg.cons)
	}
	return true
}

@(export)
rz_core_debug_signal_print :: proc "c" (dbg: ^debug.Debug, state: ^Command_Output) {
	output := Signal_Output{dbg, state}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"sss",
		cstring("signum"),
		cstring("name"),
		cstring("option"),
	)
	#partial switch state.mode {
	case .Json, .Table, .Standard, .Quiet:
		util.sdb_foreach(dbg.sgnls, print_signal, &output)
	case:
		util.warn_if_reached()
	}
	rz_cmd_state_output_array_end(state)
}

@(export)
rz_debug_trace_print :: proc "c" (dbg: ^debug.Debug, state: ^Command_Output, offset: u64) {
	if !util.precondition(dbg != nil) {
		return
	}
	tag := dbg.trace.tag
	rz_cmd_state_output_array_start(state)
	for node := dbg.trace.traces.head; node != nil; node = node.next {
		point := (^debug.Debug_Tracepoint)(node.val)
		if point.tag != 0 && tag & point.tag == 0 {
			continue
		}
		#partial switch state.mode {
		case .Quiet:
			cons.rz_cons_printf(dbg.cons, "0x%llx\n", point.addr)
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kn(pj, "addr", point.addr)
			util.pj_ki(pj, "size", point.size)
			util.pj_ki(pj, "count", point.count)
			util.pj_ki(pj, "times", point.times)
			util.pj_ki(pj, "tag", point.tag)
			util.pj_end(pj)
		case:
			cons.rz_cons_printf(
				dbg.cons,
				"0x%08llx size=%d count=%d times=%d tag=%d\n",
				point.addr,
				point.size,
				point.count,
				point.times,
				point.tag,
			)
		}
	}
	rz_cmd_state_output_array_end(state)
}
