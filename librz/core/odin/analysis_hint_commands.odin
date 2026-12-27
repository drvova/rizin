// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ah: hints which change the analysis of the current address.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(export)
rz_analysis_hint_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_analysis_hint_list_print(core.analysis, state, core.cons)
	return .Ok
}

@(export)
rz_analysis_hint_list_at_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_analysis_hint_print(core.analysis, core.offset, state, core.cons)
	return .Ok
}

@(export)
rz_analysis_hint_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	size := evaluate_argument(core, argc, argv, 1, 1)
	arch.rz_analysis_hint_del(core.analysis, core.offset, size)
	return .Ok
}

@(export)
rz_analysis_hint_del_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	arch.rz_analysis_hint_clear(core.analysis)
	return .Ok
}

@(private = "file")
set_number :: proc "contextless" (
	core: ^Core,
	text: cstring,
	set: proc "c" (analysis: ^arch.Analysis, addr, value: u64),
) -> Command_Status {
	set(core.analysis, core.offset, evaluate(core, text))
	return .Ok
}

@(private = "file")
set_text :: proc "contextless" (
	core: ^Core,
	text: cstring,
	set: proc "c" (analysis: ^arch.Analysis, addr: u64, text: cstring),
) -> Command_Status {
	set(core.analysis, core.offset, text)
	return .Ok
}

@(private = "file")
unset :: proc "contextless" (
	core: ^Core,
	unset_hint: proc "c" (analysis: ^arch.Analysis, addr: u64),
) -> Command_Status {
	unset_hint(core.analysis, core.offset)
	return .Ok
}

// The name 0 is the default architecture.
@(export)
rz_analysis_hint_set_arch_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_text(core, nil if argv[1] == "0" else argv[1], arch.rz_analysis_hint_set_arch)
}

@(export)
rz_analysis_hint_del_arch_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_arch)
}

@(export)
rz_analysis_hint_set_bits_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	bits := c.int(u32(evaluate(core, argv[1])))
	arch.rz_analysis_hint_set_bits(core.analysis, core.offset, bits)
	return .Ok
}

@(export)
rz_analysis_hint_del_bits_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_bits)
}

@(export)
rz_analysis_hint_set_high_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	arch.rz_analysis_hint_set_high(core.analysis, core.offset)
	return .Ok
}

@(export)
rz_analysis_hint_del_high_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_high)
}

@(export)
rz_analysis_hint_set_jump_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_number(core, argv[1], arch.rz_analysis_hint_set_jump)
}

@(export)
rz_analysis_hint_del_jump_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_jump)
}

@(export)
rz_analysis_hint_set_esil_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_text(core, argv[1], arch.rz_analysis_hint_set_esil)
}

@(export)
rz_analysis_hint_del_esil_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_esil)
}

@(export)
rz_analysis_hint_set_opcode_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_text(core, argv[1], arch.rz_analysis_hint_set_opcode)
}

@(export)
rz_analysis_hint_del_opcode_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_opcode)
}

@(export)
rz_analysis_hint_set_size_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_number(core, argv[1], arch.rz_analysis_hint_set_size)
}

@(export)
rz_analysis_hint_del_size_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_size)
}

@(export)
rz_analysis_hint_set_fail_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_number(core, argv[1], arch.rz_analysis_hint_set_fail)
}

@(export)
rz_analysis_hint_del_fail_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_fail)
}

@(export)
rz_analysis_hint_set_stackframe_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_number(core, argv[1], arch.rz_analysis_hint_set_stackframe)
}

@(export)
rz_analysis_hint_del_stackframe_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_stackframe)
}

@(export)
rz_analysis_hint_set_syntax_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_text(core, argv[1], arch.rz_analysis_hint_set_syntax)
}

@(export)
rz_analysis_hint_del_syntax_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_syntax)
}

@(export)
rz_analysis_hint_set_ptr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_number(core, argv[1], arch.rz_analysis_hint_set_pointer)
}

@(export)
rz_analysis_hint_del_ptr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_pointer)
}

@(export)
rz_analysis_hint_set_ret_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_number(core, argv[1], arch.rz_analysis_hint_set_ret)
}

@(export)
rz_analysis_hint_del_ret_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_ret)
}

@(export)
rz_analysis_hint_set_val_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_number(core, argv[1], arch.rz_analysis_hint_set_val)
}

@(export)
rz_analysis_hint_del_val_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_val)
}

@(export)
rz_analysis_hint_set_optype_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	type := arch.rz_analysis_optype_from_string(argv[1])
	if type < 0 {
		return .Wrong_Args
	}
	arch.rz_analysis_hint_set_type(core.analysis, core.offset, type)
	return .Ok
}

@(export)
rz_analysis_hint_del_optype_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_type)
}

// Limits a hint to one immediate value of the instruction, if the argument exists.
@(private = "file")
set_operand :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) {
	if argc == 3 {
		number := c.int(u32(evaluate(core, argv[2])))
		arch.rz_analysis_hint_set_nword(core.analysis, core.offset, number)
	}
}

@(export)
rz_analysis_hint_set_immbase_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	base := c.int(util.rz_num_base_of_string(core.num, argv[1]))
	set_operand(core, argc, argv)
	arch.rz_analysis_hint_set_immbase(core.analysis, core.offset, base)
	return .Ok
}

@(export)
rz_analysis_hint_del_immbase_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_immbase)
}

@(export)
rz_analysis_hint_set_enum_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	set_operand(core, argc, argv)
	return set_text(core, argv[1], arch.rz_analysis_hint_set_enum)
}

@(export)
rz_analysis_hint_del_enum_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_enum)
}

@(export)
rz_analysis_hint_set_offset_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_analysis_hint_set_offset(core, argv[1]))
}

@(export)
rz_analysis_hint_del_offset_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return unset(core, arch.rz_analysis_hint_unset_offset)
}

// Prints the members of structures which have the offset.
@(export)
rz_analysis_list_struct_offsets_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	offset := evaluate(core, argv[1])
	if offset == 0 {
		return .Wrong_Args
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	paths := types.rz_type_db_get_by_offset(typedb, offset)
	rz_cmd_state_output_array_start(state)
	for node := paths.head if paths != nil else nil; node != nil; node = node.next {
		path := (^types.Type_Path)(node.val)
		if state.mode != .Json {
			cons.rz_cons_println(core.cons, path.path)
			continue
		}
		type := types.rz_type_as_string(typedb, path.typ)
		util.pj_o(state.d.pj)
		util.pj_ks(state.d.pj, "path", path.path)
		util.pj_ks(state.d.pj, "type", text_or_empty(type))
		util.pj_end(state.d.pj)
		util.free(rawptr(type))
	}
	rz_cmd_state_output_array_end(state)
	util.rz_list_free(paths)
	return .Ok
}
