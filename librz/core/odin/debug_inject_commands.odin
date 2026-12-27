// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dx, which execute code in the debugged process.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import egg "rz:egg/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
MAX_INJECTED_DIGITS :: 4096

@(private = "file")
execute_hex :: proc "contextless" (core: ^Core, digits: cstring) -> bool {
	if util.strlen(digits) >= MAX_INJECTED_DIGITS {
		message := cstring("core: the opcodes to inject are too long (> 2048 bytes)\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return false
	}
	code: [MAX_INJECTED_DIGITS]u8
	length := util.rz_hex_str2bin(([^]u8)(digits), &code[0])
	if length <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid hexpairs\n")
		return false
	}
	debug.rz_debug_execute(core.dbg, &code[0], length, 0)
	return true
}

// dx
@(export)
rz_cmd_debug_inject_opcode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return debug_status(execute_hex(core, argv[1]))
}

// dxr
@(export)
rz_cmd_debug_inject_opcode_restore_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	regs.rz_reg_arena_push(core.dbg.reg)
	defer regs.rz_reg_arena_pop(core.dbg.reg)
	return debug_status(execute_hex(core, argv[1]))
}

// dxa
@(export)
rz_cmd_debug_inject_assembly_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_asm_set_pc(core.rasm, core.offset)
	code := arch.rz_asm_massemble(core.rasm, argv[1])
	if code == nil {
		return .Ok
	}
	defer arch.rz_asm_code_free(code)
	regs.rz_reg_arena_push(core.dbg.reg)
	defer regs.rz_reg_arena_pop(core.dbg.reg)
	debug.rz_debug_execute(core.dbg, code.bytes, code.len, 0)
	return .Ok
}

// dxe
@(export)
rz_cmd_debug_inject_egg_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	architecture := config.rz_config_get(core.config, "asm.arch")
	bits := c.int(config.rz_config_get_i(core.config, "asm.bits"))
	egg.rz_egg_setup(core.egg, architecture, bits, 0, config.rz_config_get(core.config, "asm.os"))
	egg.rz_egg_reset(core.egg)
	egg.rz_egg_load(core.egg, argv[1], 0)
	if egg.rz_egg_compile(core.egg) == 0 || !egg.rz_egg_assemble(core.egg) {
		message := cstring("core: cannot compile or assemble the expression\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return .Error
	}
	size: u64
	program := egg.rz_egg_get_bin(core.egg)
	code := util.rz_buf_data(program, &size) if program != nil else nil
	if code == nil || size == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: the expression has no code\n")
		return .Error
	}
	arch.rz_asm_set_pc(core.rasm, core.offset)
	regs.rz_reg_arena_push(core.dbg.reg)
	defer regs.rz_reg_arena_pop(core.dbg.reg)
	debug.rz_debug_execute(core.dbg, code, c.int(size), 0)
	return .Ok
}

// dxs
@(export)
rz_cmd_debug_inject_syscall_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	command := util.rz_str_newf("gs %s", argv[1])
	defer util.free(rawptr(command))
	digits := rz_core_cmd_str(core, command)
	defer util.free(rawptr(digits))
	return debug_status(digits != nil && execute_hex(core, digits))
}
