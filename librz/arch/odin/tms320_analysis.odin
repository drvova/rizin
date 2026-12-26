// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis plugin of the TMS320 DSPs
package rz_arch

import "core:c"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
Context :: struct {
	parallel:   Tms320_Parallel_State,
	// Made for the first instruction of the C28x
	c28x_index: rawptr,
}

@(private = "file")
analyse_c28x :: proc "contextless" (
	state: ^Context,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if state.c28x_index == nil {
		state.c28x_index = c28x_index_new()
	}
	instruction: C28x_Instruction
	if state.c28x_index == nil || !c28x_decode(state.c28x_index, data, length, address, &instruction) {
		return -1
	}
	c28x_fill_analysis(&instruction, address, op)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = c28x_opex(&instruction)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = c28x_lift(&instruction, address)
	}
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = c28x_format(&instruction, address)
	}
	return op.size
}

@(private = "file")
analyse :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	state := (^Context)(analysis.plugin_data)
	code := data[:max(length, 0)]
	name := rz_analysis_get_cpu(analysis)
	switch tms320_cpu(name) {
	case .C6x:
		return tms320_analyse_c6x(analysis, &state.parallel, c6x_desc_from_cpu(name), op, address, data, length, mask)
	case .C28x:
		return analyse_c28x(state, op, address, data, length, mask)
	case .C2x:
		return c2x_analyse(analysis, &C2X_FAMILY, op, address, code, mask)
	case .C5x:
		return c2x_analyse(analysis, &C5X_FAMILY, op, address, code, mask)
	case .C54x:
		return c54x_analyse(op, address, code, mask)
	case .C55xplus:
		return tms320_c55x_plus_op(analysis, op, address, data, length, mask)
	case .C55x, .Unknown:
	}
	return tms320_c55x_op_byte(analysis, op, address, data, length, mask)
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	state := util.calloc(1, size_of(Context))
	if state == nil {
		return false
	}
	user^ = state
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	if !util.precondition(user != nil) {
		return false
	}
	c28x_index_free((^Context)(user).c28x_index)
	util.free(user)
	return true
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return tms320_register_profile(analysis)
}

@(private = "file")
add_prelude :: proc "contextless" (list: ^util.List, bytes, mask: string) {
	keyword := search.rz_search_keyword_new(raw_data(bytes), c.int(len(bytes)), raw_data(mask), c.int(len(mask)), nil)
	util.rz_list_append(list, keyword)
}

@(private = "file")
free_prelude :: proc "c" (keyword: rawptr) {
	search.rz_search_keyword_free((^search.Keyword)(keyword))
}

// The start of a function. The compiler does not begin all of them alike, so that these
// only find the ones to which no call leads.
@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	list := util.rz_list_newf(free_prelude)
	if list == nil {
		return nil
	}
	switch tms320_cpu(rz_analysis_get_cpu(analysis)) {
	case .C55xplus:
		// Three or two times "psh reg"
		add_prelude(list, "\x0e\x00\x0e\x00\x0e\x00", "\xff\x00\xff\x00\xff\x00")
		add_prelude(list, "\x0e\x00\x0e\x00", "\xff\x00\xff\x00")
	case .C28x:
		// "addb sp, #k", which allocates the frame
		add_prelude(list, "\x00\xfe", "\x80\xff")
	case .C55x, .Unknown:
		// Two times "psh reg"
		add_prelude(list, "\x38\x38", "\xff\xff")
	case .C2x, .C5x, .C54x, .C6x:
	// Nothing typical is known.
	}
	return list
}

@(private = "file")
get_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	switch tms320_cpu(rz_analysis_get_cpu(analysis)) {
	case .C6x:
		return tms320_c6x_il_config(analysis)
	case .C55x, .C55xplus:
		return tms320_c55x_plus_il_config(analysis)
	case .C54x:
		return tms320_c54x_il_config()
	case .C2x:
		return tms320_c2x_il_config()
	case .C5x:
		return tms320_c5x_il_config()
	case .C28x:
		return c28x_il_config()
	case .Unknown:
	}
	return nil
}

// Only the C6000 answers. Its largest size is that of a fetch packet, because a caller
// reads that much for one instruction, and the header at the end of the packet tells
// what a compact instruction is.
@(private = "file")
get_arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	if tms320_cpu(analysis.cpu) == .C6x {
		#partial switch query {
		case .Min_Op_Size, .Text_Align, .Data_Align:
			return C6X_COMPACT_SIZE
		case .Max_Op_Size:
			return C6X_FETCH_PACKET_SIZE
		}
	}
	return -1
}

@(export)
rz_analysis_plugin_tms320: Analysis_Plugin = {
	name            = "tms320",
	arch            = "tms320",
	bits            = 16 | 32,
	desc            = "TMS320 DSP family code analysis plugin",
	license         = "LGPLv3",
	init            = init,
	fini            = fini,
	archinfo        = get_arch_info,
	op              = analyse,
	preludes        = get_preludes,
	il_config       = get_il_config,
	get_reg_profile = get_register_profile,
}
