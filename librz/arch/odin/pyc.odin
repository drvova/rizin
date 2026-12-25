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
