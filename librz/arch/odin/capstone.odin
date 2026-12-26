// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What the plugins that use Capstone share. Ported from p/asm/cs_helper.h.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// The state of a plugin: an open disassembler and the mode it was opened with.
Capstone :: struct {
	mode:   cs.cs_mode,
	// 0 if it is closed
	handle: cs.csh,
	// Why the last capstone_open() failed
	error:  cs.cs_err,
}

// Makes sure that the disassembler is open with the mode. The handle is kept
// until another mode is needed.
capstone_open :: proc "contextless" (state: ^Capstone, arch: cs.cs_arch, mode: cs.cs_mode, detail: bool) -> bool {
	if state.handle != 0 && state.mode != mode {
		cs.cs_close(&state.handle)
		state.handle = 0
	}
	if state.handle != 0 {
		return true
	}
	state.error = cs.cs_open(arch, mode, &state.handle)
	if state.error != cs.CS_ERR_OK {
		state.handle = 0
		return false
	}
	state.mode = mode
	cs.cs_option(state.handle, cs.CS_OPT_DETAIL, cs.CS_OPT_ON if detail else cs.CS_OPT_OFF)
	return true
}

// Opens the disassembler like capstone_open(), and reports a failure.
capstone_open_or_log :: proc "contextless" (state: ^Capstone, arch: cs.cs_arch, mode: cs.cs_mode, detail: bool) -> bool {
	if capstone_open(state, arch, mode, detail) {
		return true
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "Failed on cs_open() with error returned: %u\n", state.error)
	return false
}

// Disassembles one instruction. The caller frees it with cs_free(instruction, 1).
capstone_disassemble_one :: proc "contextless" (state: ^Capstone, data: [^]u8, length: c.int, address: u64) -> ^cs.cs_insn {
	instruction: ^cs.cs_insn
	if length < 1 || cs.cs_disasm(state.handle, data, uint(length), address, 1, &instruction) < 1 {
		return nil
	}
	return instruction
}

// Sets text to the mnemonic and the operands of an instruction.
capstone_print :: proc "contextless" (text: ^util.String_Buffer, instruction: ^cs.cs_insn) {
	util.rz_strbuf_set(text, cstring(&instruction.mnemonic[0]))
	if instruction.op_str[0] != 0 {
		util.rz_strbuf_append(text, " ")
		util.rz_strbuf_append(text, cstring(&instruction.op_str[0]))
	}
}

// Returns a new string with the mnemonic and the operands of an instruction.
capstone_new_text :: proc "contextless" (instruction: ^cs.cs_insn) -> cstring {
	separator: cstring = " " if instruction.op_str[0] != 0 else ""
	return util.rz_str_newf("%s%s%s", &instruction.mnemonic[0], separator, &instruction.op_str[0])
}

// The `init` of plugins whose only state is a Capstone.
capstone_init :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Capstone))
	return user^ != nil
}

// The `fini` of plugins whose only state is a Capstone.
capstone_fini :: proc "c" (user: rawptr) -> c.bool {
	state := cast(^Capstone)user
	if state != nil && state.handle != 0 {
		cs.cs_close(&state.handle)
	}
	util.free(state)
	return true
}

// The `mnemonics` of plugins whose only state is a Capstone.
capstone_mnemonics :: proc "c" (a: ^Asm, id: c.int, json: c.bool) -> cstring {
	state := cast(^Capstone)a.plugin_data
	if state == nil {
		return nil
	}
	// The mode depends on the settings of a, so the plugin opens its handle when
	// it disassembles.
	zeros: [8]u8
	op: Asm_Op
	rz_asm_op_init(&op)
	a.cur.disassemble(a, &op, raw_data(zeros[:]), len(zeros))
	rz_asm_op_fini(&op)
	return capstone_list_mnemonics(state, id, json) if state.handle != 0 else nil
}

// Returns a new string with the name of an instruction, or with all of them if id
// is -1. The disassembler must be open.
capstone_list_mnemonics :: proc "contextless" (state: ^Capstone, id: c.int, json: bool) -> cstring {
	if id != -1 {
		name := cs.cs_insn_name(state.handle, u32(id))
		if json {
			return util.rz_str_newf("[\"%s\"]\n", name) if name != nil else nil
		}
		return util.rz_str_dup(name)
	}
	text := util.rz_strbuf_new("[" if json else "")
	for i: u32 = 1;; i += 1 {
		name := cs.cs_insn_name(state.handle, i)
		if name == nil {
			break
		}
		if !json {
			util.rz_strbuf_appendf(text, "%s\n", name)
			continue
		}
		is_last := cs.cs_insn_name(state.handle, i + 1) == nil
		util.rz_strbuf_appendf(text, "\"%s\"%s", name, cstring("]\n") if is_last else cstring(","))
	}
	return cstring(util.rz_strbuf_drain(text))
}
