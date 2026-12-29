// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 x0urc3
// SPDX-FileCopyrightText: 2016-2020 FXTi <zjxiang1998@gmail.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the bytecode of Python.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import util "rz:util/odin"

Pyc_Instruction :: struct {
	operation:   Pyc_Operation,
	argument:    Pyc_Argument,
	jump:        Pyc_Jump,
	conditional: bool,
	caches:      u8,
}

// Belongs to an instance of the disassembler or of the analysis.
Pyc_State :: struct {
	// The CPU of the last instruction, nil before the first one.
	version:      cstring,
	release:      Pyc_Release,
	instructions: [256]Pyc_Instruction,
}

// Prepares the instructions of a version. Returns false if it is unknown.
pyc_select_version :: proc "contextless" (state: ^Pyc_State, version: cstring) -> bool {
	if version == nil {
		return false
	}
	if state.version != nil && state.version == version {
		return true
	}
	for known in pyc_versions {
		if known.name != version {
			continue
		}
		state.version = known.name
		state.release = known.release
		state.instructions = {}
		for row in pyc_instructions {
			if row.first <= known.release && known.release <= row.last {
				state.instructions[row.code] = {operation = row.operation, argument = row.argument}
			}
		}
		for row in pyc_jumps {
			if row.first <= known.release && known.release <= row.last {
				state.instructions[row.code] = {row.operation, .Number, row.jump, row.conditional, row.caches}
			}
		}
		return true
	}
	return false
}

// All instructions have an argument since 3.13, but not all of them use it.
pyc_has_argument :: #force_inline proc "contextless" (state: ^Pyc_State, code: u8) -> bool {
	return code >= 90 || state.release >= .V3_13
}

// Returns the code object around an address, or nil.
pyc_find_code :: proc "contextless" (bin: ^binary.Bin, address: u64) -> ^binary.Pyc_Code_Object {
	if bin == nil || bin.cur == nil || bin.cur.o == nil {
		return nil
	}
	object := bin.cur.o
	if object.plugin == nil || object.plugin.name != "pyc" {
		return nil
	}
	shared := (^binary.Pyc_Context)(object.bin_obj).shared
	if shared == nil || shared.head == nil || shared.head.val == nil {
		return nil
	}
	for node := (^util.List)(shared.head.val).head; node != nil; node = node.next {
		code := (^binary.Pyc_Code_Object)(node.val)
		if u64(code.start_offset) <= address && address < u64(code.end_offset) {
			return code
		}
	}
	return nil
}

// Finds an instruction at or before the address, to decode the code from there on.
// Instructions of 1 or 3 bytes can only be found from the start of the code, or behind
// two bytes which are both no instruction with an argument, because no argument can
// reach over them. Such bytes are usually near, so that only the last ones before the
// address are searched.
@(private = "file")
find_instruction_start :: proc "contextless" (state: ^Pyc_State, bin: ^binary.Bin, code: ^binary.Pyc_Code_Object, address: u64) -> u64 {
	data: [128]u8
	code_start := u64(code.start_offset)
	size := int(min(address - code_start, len(data)))
	if size == 0 || !bin.iob.read_at(bin.iob.io, address - u64(size), raw_data(&data), c.size_t(size)) {
		return code_start
	}
	for i := size; i > 1; i -= 1 {
		if !pyc_has_argument(state, data[i - 1]) && !pyc_has_argument(state, data[i - 2]) {
			return address - u64(size) + u64(i)
		}
	}
	return code_start
}

// Tells if the EXTENDED_ARG at the address is an instruction and not in the argument
// of another one.
@(private = "file")
is_instruction_start :: proc "contextless" (state: ^Pyc_State, bin: ^binary.Bin, code: ^binary.Pyc_Code_Object, address: u64) -> bool {
	data: [512]u8
	position := find_instruction_start(state, bin, code, address)
	for position < address {
		size := int(min(address - position, len(data)))
		if !bin.iob.read_at(bin.iob.io, position, raw_data(&data), c.size_t(size)) {
			return false
		}
		i := 0
		for i < size {
			i += 3 if pyc_has_argument(state, data[i]) else 1
		}
		position += u64(i)
	}
	return position == address
}

// Returns the upper bits of the argument of the instruction at the address, which are
// in the EXTENDED_ARG before it.
pyc_extended_argument :: proc "contextless" (
	state: ^Pyc_State,
	bin: ^binary.Bin,
	code: ^binary.Pyc_Code_Object,
	address: u64,
	bits: c.int,
) -> u32 {
	if bin == nil || bin.iob.read_at == nil || address < u64(code.start_offset) {
		return 0
	}
	offset := address - u64(code.start_offset)
	if bits == 16 {
		prefix: [3]u8
		if offset < len(prefix) || !bin.iob.read_at(bin.iob.io, address - len(prefix), raw_data(&prefix), len(prefix)) {
			return 0
		}
		if state.instructions[prefix[0]].operation != .Extended_Arg ||
		   !is_instruction_start(state, bin, code, address - len(prefix)) {
			return 0
		}
		return u32(prefix[1]) << 16 | u32(prefix[2]) << 24
	}
	if offset % 2 != 0 {
		return 0
	}
	prefixes: [6]u8 // an argument has up to 32 bits
	size := int(min(offset, len(prefixes)))
	if size == 0 || !bin.iob.read_at(bin.iob.io, address - u64(size), raw_data(&prefixes), c.size_t(size)) {
		return 0
	}
	first := size
	for first > 0 && state.instructions[prefixes[first - 2]].operation == .Extended_Arg {
		first -= 2
	}
	argument: u32
	for i := first; i < size; i += 2 {
		argument = (argument | u32(prefixes[i + 1])) << 8
	}
	return argument
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Pyc_State))
	return user^ != nil
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	util.free(user)
	return true
}

@(export)
rz_asm_plugin_pyc: Asm_Plugin = {
	name        = "pyc",
	arch        = "pyc",
	license     = "LGPL3",
	bits        = 16 | 8,
	desc        = "Python bytecode (PYC) disassembler",
	disassemble = pyc_disassemble,
	init        = init,
	fini        = fini,
}

@(export)
rz_analysis_plugin_pyc: Analysis_Plugin = {
	name            = "pyc",
	desc            = "Python bytecode analysis plugin",
	license         = "LGPL3",
	arch            = "pyc",
	bits            = 16 | 8,
	archinfo        = pyc_archinfo,
	get_reg_profile = pyc_reg_profile,
	op              = pyc_analyze,
	init            = init,
	fini            = fini,
}
