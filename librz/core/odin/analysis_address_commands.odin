// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ai and aii: what an address is used for, and the imports.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Address_Use :: struct {
	type: u64,
	name: cstring,
}

@(export)
rz_analysis_info_show_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	uses := [?]Address_Use {
		{arch.ADDR_TYPE_PROGRAM, "program"},
		{arch.ADDR_TYPE_LIBRARY, "library"},
		{arch.ADDR_TYPE_EXEC, "exec"},
		{arch.ADDR_TYPE_READ, "read"},
		{arch.ADDR_TYPE_WRITE, "write"},
		{arch.ADDR_TYPE_FLAG, "flag"},
		{arch.ADDR_TYPE_FUNC, "func"},
		{arch.ADDR_TYPE_STACK, "stack"},
		{arch.ADDR_TYPE_HEAP, "heap"},
		{arch.ADDR_TYPE_REG, "reg"},
		{arch.ADDR_TYPE_ASCII, "ascii"},
		{arch.ADDR_TYPE_SEQUENCE, "sequence"},
	}
	types := rz_core_analysis_address(core, core.offset)
	#partial switch state.mode {
	case .Json:
		util.pj_o(state.d.pj)
		for use in uses {
			if types & use.type != 0 {
				util.pj_ks(state.d.pj, use.name, "true")
			}
		}
		util.pj_end(state.d.pj)
	case .Standard:
		for use in uses {
			if types & use.type != 0 {
				cons.rz_cons_println(core.cons, use.name)
			}
		}
	case:
		util.warn_if_reached()
	}
	return .Ok
}

// Prints the imports or, with an argument, adds one.
@(export)
rz_global_imports_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !util.str_is_empty(argv[1]) {
		arch.rz_analysis_add_import(core.analysis, argv[1])
		return .Ok
	}
	imports := arch.rz_analysis_get_imports(core.analysis)
	rz_cmd_state_output_array_start(state)
	for node := first_node(imports); node != nil; node = node.next {
		#partial switch state.mode {
		case .Standard:
			cons.rz_cons_println(core.cons, cstring(node.val))
		case .Json:
			util.pj_s(state.d.pj, cstring(node.val))
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_delete_global_imports_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	arch.rz_analysis_purge_imports(core.analysis)
	return .Ok
}
