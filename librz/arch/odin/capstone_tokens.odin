// SPDX-FileCopyrightText: 2023-2025 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// What the plugins share that split the text of Capstone into tokens with patterns
// of their own.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

Capstone_Token_Pattern :: struct {
	type:    util.Asm_Token_Type,
	pattern: cstring,
}

Capstone_Tokenizer :: struct {
	using capstone: Capstone,
	// Of ^Asm_Token_Pattern
	patterns:       ^util.Pointer_Vector,
}

// Opens the disassembler like capstone_open(), and reports a failure.
capstone_open_or_log :: proc "contextless" (
	state: ^Capstone,
	arch: cs.cs_arch,
	mode: cs.cs_mode,
	detail: bool,
) -> bool {
	if capstone_open(state, arch, mode, detail) {
		return true
	}
	// capstone_open() does not keep the reason.
	handle: cs.csh
	error := cs.cs_open(arch, mode, &handle)
	cs.cs_close(&handle)
	util.rz_log(#procedure, #file, #line, .Error, nil, "Failed on cs_open() with error returned: %u\n", error)
	return false
}

// To call from the `init` of a plugin. The first pattern that matches decides the
// type of a part of the text.
capstone_tokenizer_init :: proc "contextless" (user: ^rawptr, patterns: []Capstone_Token_Pattern) -> bool {
	state := (^Capstone_Tokenizer)(util.calloc(1, size_of(Capstone_Tokenizer)))
	if state == nil {
		return false
	}
	state.patterns = util.rz_pvector_new(rz_asm_token_pattern_free)
	for source in patterns {
		pattern := (^Asm_Token_Pattern)(util.calloc(1, size_of(Asm_Token_Pattern)))
		if state.patterns == nil || pattern == nil {
			util.free(pattern)
			capstone_tokenizer_fini(state)
			return false
		}
		pattern.type = source.type
		pattern.pattern = util.rz_str_dup(source.pattern)
		util.rz_vector_push(&state.patterns.v, &pattern)
	}
	rz_asm_compile_token_patterns(state.patterns)
	user^ = state
	return true
}

// The `fini` of these plugins
capstone_tokenizer_fini :: proc "c" (user: rawptr) -> c.bool {
	state := (^Capstone_Tokenizer)(user)
	if state != nil {
		util.rz_pvector_free(state.patterns)
	}
	return capstone_fini(state)
}

// The `disassemble` of these plugins, for instructions of 4 bytes. Data between the
// functions is no error.
capstone_tokenizer_disassemble :: proc "contextless" (
	a: ^Asm,
	op: ^Asm_Op,
	data: [^]u8,
	length: c.int,
	arch: cs.cs_arch,
	mode: cs.cs_mode,
) -> c.int {
	state := (^Capstone_Tokenizer)(a.plugin_data)
	if data == nil || op == nil || state == nil || !capstone_open_or_log(state, arch, mode, false) {
		return -1
	}
	op.size = 4
	instruction := capstone_disassemble_one(state, data, length, a.pc)
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	capstone_print(&op.buf_asm, instruction)
	op.asm_toks = rz_asm_tokenize_asm_regex(&op.buf_asm, state.patterns)
	return op.size
}
