// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ax: references between addresses.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// How much code axtl shows for each reference.
@(private = "file")
CONTEXT_BYTES :: 64
@(private = "file")
CONTEXT_BYTES_BEFORE :: 6

@(private = "file")
PEEK_SIZE :: 16

@(private = "file")
OPERANDS_SIZE :: 512

@(private = "file")
set_xref :: proc "contextless" (core: ^Core, to: cstring, type: arch.Xref_Type) -> Command_Status {
	return status_of(arch.rz_analysis_xrefs_set(core.analysis, core.offset, evaluate(core, to), type))
}

@(export)
rz_analysis_xrefs_set_0_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return set_xref(core, argv[1], .Null)
}

@(export)
rz_analysis_xrefs_set_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return set_xref(core, argv[1], .Code)
}

@(export)
rz_analysis_xrefs_set_C_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return set_xref(core, argv[1], .Call)
}

@(export)
rz_analysis_xrefs_set_d_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return set_xref(core, argv[1], .Data)
}

@(export)
rz_analysis_xrefs_set_s_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return set_xref(core, argv[1], .String)
}

// The letter of the type
@(private)
xref_letter :: proc "contextless" (type: arch.Xref_Type) -> c.int {
	return ' ' if type == .Null else c.int(type)
}

@(private)
put_xref :: proc "contextless" (pj: ^util.Pj, xref: ^arch.Xref) {
	util.pj_o(pj)
	util.pj_kn(pj, "from", xref.from)
	util.pj_kn(pj, "to", xref.to)
	util.pj_ks(pj, "type", arch.rz_analysis_xrefs_type_tostring(xref.type))
	util.pj_end(pj)
}

@(private = "file")
put_xrefs :: proc "contextless" (pj: ^util.Pj, list: ^util.List) {
	util.pj_a(pj)
	for node := first_node(list); node != nil; node = node.next {
		put_xref(pj, xref_of(node))
	}
	util.pj_end(pj)
}

// The name of the flag at or before the address up to the first space. The caller owns it.
@(private = "file")
flag_name :: proc "contextless" (core: ^Core, addr: u64) -> cstring {
	name := rz_core_addr_get_flag_offset(core.flags, addr)
	if name != nil {
		util.rz_str_replace_ch(([^]u8)(name), ' ', 0, true)
	}
	return name
}

@(private = "file")
print_xref :: proc "contextless" (core: ^Core, xref: ^arch.Xref) {
	from, to := flag_name(core, xref.from), flag_name(core, xref.to)
	cons.rz_cons_printf(
		core.cons,
		"%40s 0x%llx -> %9s -> 0x%llx",
		from if from != nil else "?",
		xref.from,
		arch.rz_analysis_xrefs_type_tostring(xref.type),
		xref.to,
	)
	if to != nil {
		cons.rz_cons_printf(core.cons, " %s\n", to)
	} else {
		cons.rz_cons_newline(core.cons)
	}
	util.free(rawptr(from))
	util.free(rawptr(to))
}

@(export)
rz_analysis_xrefs_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := arch.rz_analysis_xrefs_list(core.analysis)
	defer util.rz_list_free(list)
	#partial switch state.mode {
	case .Standard:
		for node := first_node(list); node != nil; node = node.next {
			print_xref(core, xref_of(node))
		}
	case .Quiet:
		for node := first_node(list); node != nil; node = node.next {
			xref := xref_of(node)
			type := arch.rz_analysis_xrefs_type_tostring(xref.type)
			cons.rz_cons_printf(core.cons, "0x%08llx -> 0x%08llx  %s\n", xref.from, xref.to, type)
		}
	case .Json:
		put_xrefs(state.d.pj, list)
	case:
		util.warn_if_reached()
	}
	return .Ok
}

// Prints the function, the first line of the comment and the instruction of the source.
@(private = "file")
print_source :: proc "contextless" (core: ^Core, xref: ^arch.Xref) {
	function := arch.rz_analysis_get_fcn_in(core.analysis, xref.from, 0)
	cons.rz_cons_strcat(core.cons, function.name if function != nil else "(nofunc)")
	if comment := arch.rz_meta_get_string(core.analysis, .Comment, xref.from); comment != nil {
		length := c.int(0)
		for text := ([^]u8)(comment); text[length] != 0 && text[length] != '\n'; {
			length += 1
		}
		cons.rz_cons_printf(core.cons, "; %.*s", length, comment)
	}
	instruction := rz_core_disasm_instruction(core, xref.from, core.offset, function, true)
	cons.rz_cons_printf(
		core.cons,
		" 0x%llx [%s] %s\n",
		xref.from,
		arch.rz_analysis_xrefs_type_tostring(xref.type),
		instruction,
	)
	util.free(rawptr(instruction))
}

@(private = "file")
print_sources :: proc "contextless" (core: ^Core, list: ^util.List, state: ^Command_Output) {
	#partial switch state.mode {
	case .Standard:
		for node := first_node(list); node != nil; node = node.next {
			print_source(core, xref_of(node))
		}
	case .Quiet:
		for node := first_node(list); node != nil; node = node.next {
			cons.rz_cons_printf(core.cons, "0x%08llx\n", xref_of(node).from)
		}
	case .Json:
		put_xrefs(state.d.pj, list)
	case:
		util.warn_if_reached()
	}
}

// Prints the function and the code around the source.
@(private = "file")
print_source_context :: proc "contextless" (
	core: ^Core,
	xref: ^arch.Xref,
	state: ^Command_Output,
) -> bool {
	line: cstring =
		";––––––––––––––––––––––––––––––––––––––––––\n" if config.rz_config_get_b(core.config, "scr.utf8") else ";------------------------------------------\n"
	cons.rz_cons_strcat(core.cons, line)
	function := arch.rz_analysis_get_fcn_in(core.analysis, xref.from, 0)
	signature := arch.rz_analysis_function_get_signature(function) if function != nil else nil
	defer util.free(rawptr(signature))
	cons.rz_cons_println(core.cons, signature if signature != nil else "(UNKNOWN)")
	cons.rz_cons_printf(
		core.cons,
		"; Xref from: %s @ 0x%08llx\n",
		function.name if function != nil else "(unknown)",
		xref.from,
	)
	byte_count, op_count := c.int(CONTEXT_BYTES), c.int(-CONTEXT_BYTES_BEFORE)
	addr := rz_core_backward_offset(core, xref.from, &byte_count, &op_count)
	data: [CONTEXT_BYTES + 1]u8
	if !io.rz_io_read_at_mapped(core.io, addr, &data[0], len(data)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to read chunk of size 0x%llx at 0x%llx for disassembly.\n",
			u64(len(data)),
			addr,
		)
		return false
	}
	options: Disassembly_Options
	rz_core_print_disasm(core, addr, &data[0], byte_count, op_count, state, &options)
	return true
}

@(export)
rz_analysis_xrefs_to_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := arch.rz_analysis_xrefs_get_to(core.analysis, core.offset)
	defer util.rz_list_free(list)
	if state.mode != .Long {
		print_sources(core, list, state)
		return .Ok
	}
	for node := first_node(list); node != nil; node = node.next {
		if !print_source_context(core, xref_of(node), state) {
			return .Error
		}
	}
	return .Ok
}

@(export)
rz_analysis_global_variable_xrefs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	global := global_variable(core, argv[1])
	if global == nil {
		return .Error
	}
	list := arch.rz_analysis_var_global_xrefs(core.analysis, global)
	print_sources(core, list, state)
	util.rz_list_free(list)
	return .Ok
}

// Disassembles the bytes with the names of flags for addresses.
@(private = "file")
disassemble_filtered :: proc "contextless" (
	core: ^Core,
	xref: ^arch.Xref,
	data: []u8,
	text: []u8,
) {
	arch.rz_asm_set_pc(core.rasm, xref.to)
	op: arch.Asm_Op
	arch.rz_asm_disassemble(core.rasm, &op, raw_data(data), c.int(len(data)))
	hint := arch.rz_analysis_hint_get(core.analysis, xref.to)
	arch.rz_parse_filter(
		core.parser,
		xref.from,
		core.flags,
		hint,
		cstring(arch.rz_asm_op_get_asm(&op)),
		cstring(raw_data(text)),
		c.int(len(text)),
		core.print.big_endian != 0,
	)
	arch.rz_asm_op_fini(&op)
	arch.rz_analysis_hint_free(hint)
}

@(private = "file")
is_unknown_call :: proc "contextless" (core: ^Core, addr: u64, data: []u8) -> bool {
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	arch.rz_analysis_op(core.analysis, &op, addr, raw_data(data), u64(len(data)), arch.OP_MASK_BASIC)
	defer arch.rz_analysis_op_fini(&op)
	return op.type == arch.OP_TYPE_UCALL
}

// Prints the flag or the instruction at the destination. The buffer keeps its text if the
// instruction has none.
@(private = "file")
print_destination :: proc "contextless" (core: ^Core, xref: ^arch.Xref, text: []u8) {
	data: [PEEK_SIZE]u8
	io.rz_io_read_at_mapped(core.io, xref.to, &data[0], len(data))
	description := cstring(raw_data(text))
	if item := flag.rz_flag_get_at(core.flags, xref.to, false); item != nil {
		description = item.name
	} else {
		disassemble_filtered(core, xref, data[:], text)
	}
	cons.rz_cons_printf(core.cons, "%c 0x%llx %s", xref_letter(xref.type), xref.to, description)
	if xref.type == .Call && is_unknown_call(core, xref.to, data[:]) {
		if function := arch.rz_analysis_get_function_at(core.analysis, xref.to); function != nil {
			cons.rz_cons_printf(core.cons, " ; %s", function.name)
		} else {
			cons.rz_cons_printf(core.cons, " ; 0x%llx", xref.to)
		}
	}
	cons.rz_cons_newline(core.cons)
}

@(export)
rz_analysis_xrefs_from_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := arch.rz_analysis_xrefs_get_from(core.analysis, core.offset)
	defer util.rz_list_free(list)
	#partial switch state.mode {
	case .Standard:
		text: [OPERANDS_SIZE]u8
		for node := first_node(list); node != nil; node = node.next {
			print_destination(core, xref_of(node), text[:])
		}
	case .Quiet:
		for node := first_node(list); node != nil; node = node.next {
			cons.rz_cons_printf(core.cons, "0x%08llx\n", xref_of(node).to)
		}
	case .Json:
		put_xrefs(state.d.pj, list)
	case:
		util.warn_if_reached()
		return .Wrong_Args
	}
	return .Ok
}

// Prints commands which draw the sources with ag.
@(export)
rz_analysis_xrefs_to_graph_cmd_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	addr := core.offset
	list := arch.rz_analysis_xrefs_get_to(core.analysis, addr)
	defer util.rz_list_free(list)
	for node := first_node(list); node != nil; node = node.next {
		from := xref_of(node).from
		text := rz_core_flag_describe_str(core, from, false)
		cons.rz_cons_printf(core.cons, "agn 0x%llx \"%s\"\n", from, text_or_empty(text))
		util.free(rawptr(text))
	}
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, 0)
	name := function.name if function != nil else "$$"
	cons.rz_cons_printf(core.cons, "agn 0x%llx \"%s\"\n", addr, name)
	for node := first_node(list); node != nil; node = node.next {
		cons.rz_cons_printf(core.cons, "age 0x%llx 0x%llx\n", xref_of(node).from, addr)
	}
	return .Ok
}

// Arguments: the destination and optionally the source.
@(export)
rz_analysis_xrefs_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	to := evaluate(core, argv[1])
	from := evaluate_argument(core, argc, argv, 2, 0)
	list := arch.rz_analysis_xrefs_get_to(core.analysis, to)
	for node := first_node(list); node != nil; node = node.next {
		if xref := xref_of(node); argc < 3 || xref.from == from {
			arch.rz_analysis_xref_del(core.analysis, xref.from, xref.to)
		}
	}
	util.rz_list_free(list)
	return .Ok
}

@(export)
rz_analysis_xrefs_del_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(arch.rz_analysis_xrefs_init(core.analysis))
}

// Lets all which refers to the address of the argument refer to the current address, too.
@(export)
rz_analysis_xrefs_copy_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	list := arch.rz_analysis_xrefs_get_to(core.analysis, evaluate(core, argv[1]))
	for node := first_node(list); node != nil; node = node.next {
		xref := xref_of(node)
		type := arch.rz_analysis_xrefs_type_tostring(xref.type)
		cons.rz_cons_printf(core.cons, "0x%08llx %s\n", xref.from, type)
		arch.rz_analysis_xrefs_set(core.analysis, xref.from, core.offset, xref.type)
	}
	util.rz_list_free(list)
	return .Ok
}
