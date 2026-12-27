// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands afs: the type of a function, and its bytes as a pattern.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Reads the bytes of all blocks of the function one after the other. The caller owns the result.
@(private = "file")
read_function :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
) -> (
	data: []u8,
	ok: bool,
) {
	size := u64(0)
	for item in vector_pointers(function.bbs) {
		size += (^arch.Analysis_Block)(item).size
	}
	buffer := ([^]u8)(util.malloc(c.size_t(size))) if size > 0 else nil
	if buffer == nil {
		log_failure("core: failed to allocate pattern bytes for function '%s'\n", function.name)
		return nil, false
	}
	offset := u64(0)
	for item in vector_pointers(function.bbs) {
		block := (^arch.Analysis_Block)(item)
		if block.size > 0 &&
		   !io.rz_io_read_at_mapped(core.io, block.addr, buffer[offset:], c.size_t(block.size)) {
			log_failure("core: failed to read at %llx\n", block.addr)
			util.free(buffer)
			return nil, false
		}
		offset += block.size
	}
	return buffer[:size], true
}

// Prints the bytes of the function, a mask of those which do not change and the search pattern
// with both.
@(export)
rz_analysis_function_signature_bytes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	data, ok := read_function(core, function)
	if !ok {
		return .Error
	}
	defer util.free(raw_data(data))
	mask := arch.rz_analysis_mask(core.analysis, u32(len(data)), raw_data(data), function.addr)
	defer util.free(mask)
	if mask == nil {
		log_failure("core: failed to create mask of function '%s'\n", function.name)
		return .Error
	}
	pattern_text := util.rz_hex_bin2strdup(raw_data(data), c.int(len(data)))
	defer util.free(pattern_text)
	mask_text := util.rz_hex_bin2strdup(mask, c.int(len(data)))
	defer util.free(mask_text)
	search_text := ([^]u8)(util.rz_str_dup(cstring(pattern_text)))
	defer util.free(search_text)
	if pattern_text == nil || mask_text == nil || search_text == nil {
		log_failure("core: failed to convert pattern & mask to string\n")
		return .Error
	}
	for value, index in mask[:len(data)] {
		if value != 0xff {
			search_text[2 * index] = '.'
			search_text[2 * index + 1] = '.'
		}
	}
	#partial switch state.mode {
	case .Standard:
		cons.rz_cons_printf(core.cons, "pattern %s\n", pattern_text)
		cons.rz_cons_printf(core.cons, "mask %s\n", mask_text)
		cons.rz_cons_printf(core.cons, "search %s\n", search_text)
	case .Json:
		util.pj_o(state.d.pj)
		util.pj_ks(state.d.pj, "pattern", cstring(pattern_text))
		util.pj_ks(state.d.pj, "mask", cstring(mask_text))
		util.pj_ks(state.d.pj, "search", cstring(search_text))
		util.pj_end(state.d.pj)
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

// Prints or, with an argument, sets the signature.
@(export)
rz_analysis_function_signature_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if argc > 1 {
		return status_of(rz_core_analysis_function_set_signature(core, function, argv[1]))
	}
	text: cstring
	#partial switch mode {
	case .Standard:
		text = arch.rz_analysis_function_get_signature_with_location(function)
	case .Json:
		text = arch.rz_analysis_function_get_json_with_location(function)
	case:
		util.warn_if_reached()
		return .Error
	}
	cons.rz_cons_println(core.cons, text)
	util.free(rawptr(text))
	return .Ok
}

@(export)
rz_analysis_function_type_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	text: cstring
	if mode == .Json {
		text = arch.rz_analysis_function_get_json(function)
	} else {
		text = arch.rz_analysis_function_get_signature(function)
	}
	if text == nil {
		return .Error
	}
	cons.rz_cons_println(core.cons, text)
	util.free(rawptr(text))
	return .Ok
}

@(export)
rz_analysis_function_signature_editor_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_function_signature_editor(core, core.offset)
	return .Ok
}

@(export)
rz_analysis_function_signature_type_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	type := parse_type_argument(core, argv[1], "core: Cannot parse type \"%s\":\n%s\n")
	if type == nil {
		return .Error
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	if !types.rz_type_func_ret_set(typedb, function.name, type) {
		log_failure("core: Cannot find type %s\n", argv[1])
		types.rz_type_free(type)
		return .Error
	}
	types.rz_type_free(function.ret_type)
	function.ret_type = type
	return .Ok
}
