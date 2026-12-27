// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands db for breakpoints and watchpoints.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
BREAKPOINT_COLUMNS :: "XXdsssssssss"

// Adds a breakpoint, named after its flag, or a watchpoint. The permissions are only used for a
// watchpoint, the size is optional.
@(export)
rz_core_debug_bp_add :: proc "c" (
	core: ^Core,
	addr: u64,
	permissions, size: cstring,
	use_hardware, watch: c.bool,
) {
	access: c.int
	if watch {
		access = util.rz_str_rwx(permissions) & io.PERM_RWX
		if access == 0 {
			message := cstring("Invalid permissions provided for setting watchpoint. Defaulting to \"rw\".\n")
			util.rz_log(#procedure, #file, #line, .Warn, nil, message)
			access = io.PERM_RW
		}
	}
	length := util.rz_num_math_ut64(core.num, size) if size != nil else 0
	item := debug.rz_debug_bp_add(core.dbg, addr, length, use_hardware, watch, access, nil, 0)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot set breakpoint at 0x%llx\n", addr)
		return
	}
	named := rz_core_flag_get_by_spaces(core.flags, addr)
	if named != nil && addr <= named.offset {
		debug.rz_bp_item_set_name(item, named.name)
		return
	}
	name: cstring
	if named != nil {
		name = util.rz_str_newf("%s+0x%llx", named.name, addr - named.offset)
	} else {
		name = util.rz_str_newf("0x%08llx", addr)
	}
	defer util.free(rawptr(name))
	debug.rz_bp_item_set_name(item, name)
}

@(private = "file")
use_hardware_breakpoints :: proc "contextless" (core: ^Core) -> c.bool {
	return config.rz_config_get_b(core.config, "dbg.hwbp")
}

// Logs an error if there is no breakpoint at the current address.
@(private = "file")
current_breakpoint :: proc "contextless" (core: ^Core) -> ^debug.Breakpoint_Item {
	item := debug.rz_bp_get_at(core.dbg.bp, core.offset)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No breakpoint defined at 0x%08llx\n", core.offset)
	}
	return item
}

// Logs an error if there is no breakpoint with this index.
@(private = "file")
indexed_breakpoint :: proc "contextless" (core: ^Core, argument: cstring) -> ^debug.Breakpoint_Item {
	index := int_argument(core, argument)
	item := debug.rz_bp_get_index(core.dbg.bp, index)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unable to find breakpoint with index %d\n", index)
	}
	return item
}

// db
@(export)
rz_cmd_debug_add_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_debug_bp_add(core, core.offset, nil, nil, use_hardware_breakpoints(core), false)
	return .Ok
}

// dbH
@(export)
rz_cmd_debug_add_hw_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_debug_bp_add(core, core.offset, nil, nil, true, false)
	return .Ok
}

// dbw
@(export)
rz_cmd_debug_add_watchpoint_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size := argv[2] if argc > 2 else nil
	rz_core_debug_bp_add(core, core.offset, argv[1], size, use_hardware_breakpoints(core), true)
	return .Ok
}

// dbm
@(export)
rz_cmd_debug_add_bp_module_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	delta := i64(util.rz_num_math_ut64(core.num, argv[2]))
	use_hardware := use_hardware_breakpoints(core)
	if debug.rz_debug_bp_add(core.dbg, 0, 0, use_hardware, false, 0, argv[1], delta) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot set breakpoint.\n")
	}
	return .Ok
}

// dbf
@(export)
rz_cmd_debug_add_bp_noreturn_func_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_debug_bp_add_noreturn_func(core)
	return .Ok
}

// How dbl shows a breakpoint.
@(private = "file")
Breakpoint_Texts :: struct {
	permissions, kind, action, state, validity: cstring,
}

@(private = "file")
describe_breakpoint :: proc "contextless" (core: ^Core, item: ^debug.Breakpoint_Item) -> Breakpoint_Texts {
	return {
		permissions = util.rz_str_rwx_i(item.perm),
		kind = "hw" if item.hw != 0 else "sw",
		action = "trace" if item.trace != 0 else "break",
		state = "enabled" if item.enabled != 0 else "disabled",
		validity = "valid" if debug.rz_bp_is_valid(core.dbg.bp, item) else "invalid",
	}
}

@(private = "file")
print_breakpoint :: proc "contextless" (core: ^Core, state: ^Command_Output, item: ^debug.Breakpoint_Item) {
	texts := describe_breakpoint(core, item)
	#partial switch state.mode {
	case .Standard:
		cons.rz_cons_printf(
			core.cons,
			"0x%08llx - 0x%08llx %d %s %s %s %s %s cmd=\"%s\" cond=\"%s\" name=\"%s\" module=\"%s\"\n",
			item.addr,
			item.addr + u64(item.size),
			item.size,
			texts.permissions,
			texts.kind,
			texts.action,
			texts.state,
			texts.validity,
			text_or_empty(item.data),
			text_or_empty(item.cond),
			text_or_empty(item.name),
			text_or_empty(item.module_name),
		)
	case .Quiet:
		cons.rz_cons_printf(core.cons, "0x%08llx\n", item.addr)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			BREAKPOINT_COLUMNS,
			item.addr,
			item.addr + u64(item.size),
			item.size,
			texts.permissions,
			texts.kind,
			texts.action,
			texts.state,
			texts.validity,
			text_or_empty(item.data),
			text_or_empty(item.cond),
			text_or_empty(item.name),
			text_or_empty(item.module_name),
		)
	case .Json:
		json := state.d.pj
		util.pj_o(json)
		util.pj_kN(json, "addr", i64(item.addr))
		util.pj_ki(json, "size", item.size)
		util.pj_ks(json, "perm", texts.permissions)
		util.pj_kb(json, "hw", item.hw != 0)
		util.pj_kb(json, "trace", item.trace != 0)
		util.pj_kb(json, "enabled", item.enabled != 0)
		util.pj_kb(json, "valid", debug.rz_bp_is_valid(core.dbg.bp, item))
		util.pj_ks(json, "data", text_or_empty(item.data))
		util.pj_ks(json, "cond", text_or_empty(item.cond))
		util.pj_end(json)
	}
}

// dbl
@(export)
rz_cmd_debug_list_bp_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(state != nil && core.dbg != nil && core.dbg.bp != nil) {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		BREAKPOINT_COLUMNS,
		cstring("start"),
		cstring("end"),
		cstring("size"),
		cstring("perm"),
		cstring("hwsw"),
		cstring("type"),
		cstring("state"),
		cstring("valid"),
		cstring("cmd"),
		cstring("cond"),
		cstring("name"),
		cstring("module"),
	)
	for node := core.dbg.bp.bps.head; node != nil; node = node.next {
		print_breakpoint(core, state, (^debug.Breakpoint_Item)(node.val))
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// db-
@(export)
rz_cmd_debug_remove_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !debug.rz_bp_del(core.dbg.bp, core.offset) {
		message := cstring("Failed to delete breakpoint at 0x%llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
	}
	return .Ok
}

// db-*
@(export)
rz_cmd_debug_remove_all_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !debug.rz_bp_del_all(core.dbg.bp) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to delete all breakpoints\n")
		return .Error
	}
	return .Ok
}

// db.
@(export)
rz_cmd_debug_show_cur_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := debug.rz_bp_get_at(core.dbg.bp, core.offset)
	if item == nil {
		cons.rz_cons_printf(core.cons, "No breakpoint found at current offset (0x%llx)\n", core.offset)
		return .Error
	}
	texts := describe_breakpoint(core, item)
	cons.rz_cons_printf(
		core.cons,
		"breakpoint %s %s %s\n",
		texts.permissions,
		texts.state,
		text_or_empty(item.name),
	)
	return .Ok
}

// dbc
@(export)
rz_cmd_debug_command_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := current_breakpoint(core)
	if item == nil {
		return .Error
	}
	if !debug.rz_bp_item_set_data(item, argv[1]) {
		message := cstring("Failed to set data for breakpoint at 0x%08llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
		return .Error
	}
	return .Ok
}

// dbC
@(export)
rz_cmd_debug_add_cond_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := current_breakpoint(core)
	if item == nil {
		return .Error
	}
	if !debug.rz_bp_item_set_cond(item, argv[1]) {
		message := cstring("Failed to set condition for breakpoint at 0x%08llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
		return .Error
	}
	return .Ok
}

// dbd
@(export)
rz_cmd_debug_disable_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if debug.rz_bp_enable(core.dbg.bp, core.offset, 0, 1) == nil {
		message := cstring("Failed to disable breakpoint at 0x%llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
	}
	return .Ok
}

// dbe
@(export)
rz_cmd_debug_enable_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if debug.rz_bp_enable(core.dbg.bp, core.offset, 1, 1) == nil {
		message := cstring("Failed to enable breakpoint at 0x%llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
	}
	return .Ok
}

// dbs
@(export)
rz_cmd_debug_toggle_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_debug_breakpoint_toggle(core, core.offset)
	return .Ok
}

// dbn
@(export)
rz_cmd_debug_name_bp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := debug.rz_bp_get_at(core.dbg.bp, core.offset)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No breakpoint found at 0x%08llx\n", core.offset)
		return .Error
	}
	if argc == 2 {
		debug.rz_bp_item_set_name(item, argv[1])
	} else if item.name != nil {
		cons.rz_cons_println(core.cons, item.name)
	}
	return .Ok
}

// dbx
@(export)
rz_cmd_debug_bp_set_expr_cur_offset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc == 1 {
		for node := core.dbg.bp.bps.head; node != nil; node = node.next {
			item := (^debug.Breakpoint_Item)(node.val)
			cons.rz_cons_printf(core.cons, "0x%08llx %s\n", item.addr, text_or_empty(item.expr))
		}
		return .Ok
	}
	item := debug.rz_bp_get_at(core.dbg.bp, core.offset)
	if item == nil {
		message := cstring("No breakpoint found at current offset: 0x%llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
		return .Error
	}
	if !debug.rz_bp_item_set_expr(item, argv[1]) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to set expression\n")
		return .Error
	}
	return .Ok
}

// dbh
@(export)
rz_cmd_debug_bp_plugin_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	plugins := sorted_plugins(core.rasm)
	if plugins == nil {
		return .Error
	}
	defer util.rz_list_free(plugins)
	for node := plugins.head; node != nil; node = node.next {
		plugin := (^arch.Asm_Plugin)(node.val)
		if plugin.sw_breakpoint != nil {
			cons.rz_cons_printf(core.cons, "%s\n", plugin.name)
		}
	}
	return .Ok
}

// dbte
@(export)
rz_cmd_debug_bt_enable_bp_trace_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if debug.rz_bp_set_trace(core.dbg.bp, core.offset, 1) == 0 {
		message := cstring("Failed to enable trace for breakpoint at 0x%llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
	}
	return .Ok
}

// dbtd
@(export)
rz_cmd_debug_bt_disable_bp_trace_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if debug.rz_bp_set_trace(core.dbg.bp, core.offset, 0) == 0 {
		message := cstring("Failed to disable trace for breakpoint at 0x%llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
	}
	return .Ok
}

// dbts
@(export)
rz_cmd_debug_bt_toggle_bp_trace_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := debug.rz_bp_get_in(core.dbg.bp, core.offset, 0)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No breakpoint found at 0x%llx\n", core.offset)
	} else {
		item.trace = c.int(item.trace == 0)
	}
	return .Ok
}

// dbi
@(export)
rz_cmd_debug_show_bp_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	index := debug.rz_bp_get_index_at(core.dbg.bp, core.offset)
	if index == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No breakpoint found at %llx\n", core.offset)
	} else {
		cons.rz_cons_printf(core.cons, "%d\n", index)
	}
	return .Ok
}

// dbil
@(export)
rz_cmd_debug_list_bp_indexes_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	index: c.int
	for node := core.dbg.bp.bps.head; node != nil; node = node.next {
		item := (^debug.Breakpoint_Item)(node.val)
		cons.rz_cons_printf(core.cons, "%d 0x%08llx E:%d T:%d\n", index, item.addr, item.enabled, item.trace)
		index += 1
	}
	return .Ok
}

// dbi-
@(export)
rz_cmd_debug_remove_bp_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	for argument in argv[1:argc] {
		index := util.rz_num_math_ut64(core.num, argument)
		if debug.rz_bp_del_index(core.dbg.bp, c.int(index)) == 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "No breakpoint found at %llx\n", index)
		}
	}
	return .Ok
}

// dbix
@(export)
rz_cmd_debug_set_expr_bp_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	return debug_status(item != nil && bool(debug.rz_bp_item_set_expr(item, argv[2])))
}

// dbic
@(export)
rz_cmd_debug_run_command_bp_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	return debug_status(item != nil && bool(debug.rz_bp_item_set_data(item, argv[2])))
}

// dbie
@(export)
rz_cmd_debug_enable_bp_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	if item == nil {
		return .Error
	}
	item.enabled = 1
	return .Ok
}

// dbid
@(export)
rz_cmd_debug_disable_bp_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	if item == nil {
		return .Error
	}
	item.enabled = 0
	return .Ok
}

// dbis
@(export)
rz_cmd_debug_toggle_bp_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	if item == nil {
		return .Error
	}
	item.enabled = c.int(item.enabled == 0)
	return .Ok
}

// dbite
@(export)
rz_cmd_debug_enable_bp_trace_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	if item == nil {
		return .Error
	}
	item.trace = 1
	return .Ok
}

// dbitd
@(export)
rz_cmd_debug_disable_bp_trace_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	if item == nil {
		return .Error
	}
	item.trace = 0
	return .Ok
}

// dbits
@(export)
rz_cmd_debug_toggle_bp_trace_index_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := indexed_breakpoint(core, argv[1])
	if item == nil {
		return .Error
	}
	item.trace = c.int(item.trace == 0)
	return .Ok
}
