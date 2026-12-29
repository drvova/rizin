// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ds, which step the debugged program.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Enough bytes for an instruction.
@(private = "file")
CODE_SIZE :: 32

@(private = "file")
GENERAL_REGISTERS :: c.int(regs.Register_Type.Gpr)

// Stops the commands which repeat others if the user or the end of the program ends a loop of
// steps.
@(private = "file")
is_interrupted :: proc "contextless" (core: ^Core) -> bool {
	if !has_stepping_ended(core) {
		return false
	}
	core.break_loop = true
	return true
}

@(private = "file")
step_until_address :: proc "contextless" (core: ^Core, addr: u64) {
	if debug.rz_debug_reg_get(core.dbg, "PC") == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot 'drn PC'\n")
		return
	}
	if addr == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot continue until address 0\n")
		return
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for !is_interrupted(core) {
		if !debug.rz_debug_step_advance(core.dbg, false) {
			core.break_loop = true
			break
		}
		if debug.rz_debug_reg_get(core.dbg, "PC") == addr {
			break
		}
	}
	rz_core_reg_update_flags(core)
}

// Evaluates an expression with the registers of the debugged program. Returns like
// rz_analysis_esil_condition(). The registers of the emulation have the same values afterwards
// as before.
@(private = "file")
debug_esil_condition :: proc "contextless" (core: ^Core, esil: ^arch.Esil, expression: cstring) -> c.int {
	emulated := arch.rz_analysis_get_reg(core.analysis)
	regs.rz_reg_arena_push(emulated)
	defer regs.rz_reg_arena_pop(emulated)
	for type in ([?]regs.Register_Type{.Gpr, .Flg}) {
		items := regs.rz_reg_get_list(emulated, c.int(type))
		for node := items.head if items != nil else nil; node != nil; node = node.next {
			item := (^regs.Item)(node.val)
			debugged := regs.rz_reg_get(core.dbg.reg, item.name, c.int(REGISTER_TYPE_ANY))
			if debugged != nil {
				regs.rz_reg_set_value(emulated, item, regs.rz_reg_get_value(core.dbg.reg, debugged))
			}
		}
	}
	return arch.rz_analysis_esil_condition(esil, expression)
}

// Returns false if the expression cannot be evaluated.
@(private = "file")
step_until_esil :: proc "contextless" (core: ^Core, expression: cstring) -> bool {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil || core.dbg.analysis == nil {
		message := cstring("core: Not initialized %p. Run 'aei' first.\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, esil)
		return false
	}
	condition: c.int
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for !is_interrupted(core) {
		if !debug.rz_debug_step_advance(core.dbg, false) {
			core.break_loop = true
			break
		}
		debug.rz_debug_reg_sync(core.dbg, REGISTER_TYPE_ANY, 0)
		condition = debug_esil_condition(core, esil, expression)
		if condition < 0 {
			log_no_value(expression)
			break
		}
		if condition != 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "core: esil condition breakpoint!\n")
			break
		}
	}
	rz_core_reg_update_flags(core)
	return condition >= 0
}

@(private = "file")
is_repeated_instruction :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	op := rz_core_op_analysis(core, addr, arch.OP_MASK_ALL)
	defer arch.rz_analysis_op_free(op)
	return op != nil && op.prefix & (arch.OP_PREFIX_REP | arch.OP_PREFIX_REPNE) != 0
}

// Prints the instruction and compares its text with a part of it or with a regular expression.
@(private = "file")
print_and_match :: proc "contextless" (core: ^Core, addr: u64, pattern: cstring, is_regex: bool) -> bool {
	code: [CODE_SIZE]u8
	op: arch.Asm_Op
	arch.rz_asm_set_pc(core.rasm, addr)
	io.rz_io_read_at_mapped(core.io, addr, &code[0], len(code))
	size := arch.rz_asm_disassemble(core.rasm, &op, &code[0], len(code))
	defer arch.rz_asm_op_fini(&op)
	text := arch.rz_asm_op_get_asm(&op)
	cons.rz_cons_printf(core.cons, "0x%08llx %d %s\n", addr, size, text)
	if size <= 0 {
		return false
	}
	if !is_regex {
		return libc.strstr(text, pattern) != nil
	}
	length, options := util.REGEX_ZERO_TERMINATED, u32(util.REGEX_EXTENDED)
	return bool(util.rz_regex_contains(pattern, text, length, options, 0))
}

@(private = "file")
step_until_instruction :: proc "contextless" (core: ^Core, argument: cstring, is_regex: bool) {
	pattern := util.rz_str_trim_head_ro(argument)
	is_x86 := has_prefix(config.rz_config_get(core.config, "asm.arch"), "x86")
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for !has_stepping_ended(core) {
		is_repeated := is_x86 && is_repeated_instruction(core, debug.rz_debug_reg_get(core.dbg, "PC"))
		if !debug.rz_debug_step_advance(core.dbg, c.bool(is_repeated)) {
			break
		}
		pc := debug.rz_debug_reg_get(core.dbg, "PC")
		debug.rz_debug_reg_sync(core.dbg, REGISTER_TYPE_ANY, 0)
		if print_and_match(core, pc, pattern, is_regex) {
			break
		}
	}
	rz_core_reg_update_flags(core)
}

// Reads the code at the program counter of the debugged program, or of the emulation after a
// step without one.
@(private = "file")
read_next :: proc "contextless" (core: ^Core, is_debugged: bool, code: []u8) -> (pc: u64, ok: bool) {
	if is_debugged {
		pc = debug.rz_debug_reg_get_by_role(core.dbg, debug.ROLE_PC)
		memory := &core.dbg.iob
		if memory.read_at == nil || !memory.read_at(memory.io, pc, raw_data(code), c.size_t(len(code))) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "ERROR\n")
			return
		}
	} else {
		rz_core_esil_step(core, max(u64), nil, nil, false)
		pc = regs.rz_reg_getv(arch.rz_analysis_get_reg(core.analysis), "PC")
	}
	io.rz_io_read_at_mapped(core.io, pc, raw_data(code), c.size_t(len(code)))
	return pc, true
}

// Name of the type of the instruction, nil if it cannot be decoded.
@(private = "file")
instruction_type_name :: proc "contextless" (core: ^Core, addr: u64, code: []u8) -> cstring {
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	analysis := (^arch.Analysis)(core.dbg.analysis)
	if arch.rz_analysis_op(analysis, &op, addr, raw_data(code), u64(len(code)), arch.OP_MASK_BASIC) < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_analysis_op failed\n")
		return nil
	}
	return arch.rz_analysis_optype_to_string(c.int(op.type))
}

@(private = "file")
list_has_text :: proc "contextless" (list: ^util.List, text: cstring) -> bool {
	for node := list.head; node != nil; node = node.next {
		if cstring(node.val) == text {
			return true
		}
	}
	return false
}

// Steps until an instruction has one of the types, a list of cstring.
rz_core_debug_step_until_optype :: proc "c" (core: ^Core, types: ^util.List) -> c.bool {
	if core == nil || core.dbg == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "wrong state\n")
		return false
	}
	if types == nil {
		message := cstring("missing optypes. Usage example: 'dsuo ucall ujmp'\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return false
	}
	is_debugged := bool(config.rz_config_get_b(core.config, "cfg.debug"))
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	defer rz_core_reg_update_flags(core)
	for {
		if util.rz_interrupt_is_breaked(core.intr) || (is_debugged && debug.rz_debug_is_dead(core.dbg)) {
			core.break_loop = true
			return true
		}
		code: [CODE_SIZE]u8
		if is_debugged && !debug.rz_debug_step_advance(core.dbg, false) {
			core.break_loop = true
			return true
		}
		pc := read_next(core, is_debugged, code[:]) or_return
		type := instruction_type_name(core, pc, code[:])
		if type == nil {
			return false
		}
		if list_has_text(types, type) {
			return true
		}
	}
}

// Finds a flag at the address whose real name contains the text.
@(private = "file")
find_flag :: proc "contextless" (core: ^Core, addr: u64, text: cstring) -> ^flag.Flag_Item {
	flags := flag.rz_flag_get_list(core.flags, addr)
	if flags == nil {
		return nil
	}
	for node := flags.head; node != nil; node = node.next {
		item := (^flag.Flag_Item)(node.val)
		if item.realname != nil && libc.strstr(item.realname, text) != nil {
			return item
		}
	}
	return nil
}

@(private = "file")
step_until_flag :: proc "contextless" (core: ^Core, text: cstring) {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for !has_stepping_ended(core) {
		if !debug.rz_debug_step_advance(core.dbg, false) {
			break
		}
		debug.rz_debug_reg_sync(core.dbg, REGISTER_TYPE_ANY, 0)
		if item := find_flag(core, debug.rz_debug_reg_get(core.dbg, "PC"), text); item != nil {
			cons.rz_cons_printf(core.cons, "[ 0x%08llx ] %s\n", item.offset, item.realname)
			break
		}
	}
	rz_core_reg_update_flags(core)
}

// A line of the source code.
@(private = "file")
Source_Line :: struct {
	path: [512]u8,
	line: c.int,
}

@(private = "file")
find_source_line :: proc "contextless" (
	lines: ^binary.Bin_Source_Line_Info,
	addr: u64,
	found: ^Source_Line,
) -> bool {
	return bool(
		binary.rz_bin_source_line_addr2line(lines, addr, &found.path[0], size_of(found.path), &found.line),
	)
}

@(private = "file")
log_source_line :: proc "contextless" (addr: u64, source: ^Source_Line) {
	path := cstring(&source.path[0])
	text := util.rz_file_slurp_line(path, source.line, 0)
	defer util.free(text)
	util.rz_log(#procedure, #file, #line, .Info, nil, "--> 0x%08llx %s : %d\n", addr, path, source.line)
	util.rz_log(#procedure, #file, #line, .Info, nil, "--> %s\n", text_or_empty(cstring(text)))
}

// Steps to the start of the next source line. Only the first instruction of a line has line
// information, so addresses without any are skipped.
@(private = "file")
step_line :: proc "contextless" (core: ^Core) -> bool {
	addr := debug.rz_debug_reg_get(core.dbg, "PC")
	if addr == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "cannot 'drn PC'\n")
		return false
	}
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil || object.lines == nil {
		message := cstring("core: the binary has no source line information\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return false
	}
	start, next: Source_Line
	start.line = -1
	if find_source_line(object.lines, addr, &start) {
		log_source_line(addr, &start)
	} else {
		util.rz_log(#procedure, #file, #line, .Info, nil, "--> Stepping until dwarf line\n")
	}
	found := false
	for !found && !util.rz_interrupt_is_breaked(core.intr) {
		if !debug.rz_debug_step_advance(core.dbg, false) || debug.rz_debug_is_dead(core.dbg) {
			break
		}
		addr = debug.rz_debug_reg_get(core.dbg, "PC")
		found = find_source_line(object.lines, addr, &next) &&
			(start.line != next.line || cstring(&start.path[0]) != cstring(&next.path[0]))
	}
	rz_core_reg_update_flags(core)
	if !found {
		core.break_loop = true
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot step to the next source line\n")
		return false
	}
	log_source_line(addr, &next)
	return true
}

// ds: the only one which also steps the emulation
rz_cmd_debug_step_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	ok := bool(rz_core_debug_step_one(core, int_argument(core, argv[1])))
	rz_core_dbg_follow_seek_register(core)
	return status_of(ok)
}

// dsb
rz_cmd_debug_step_back_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	ok := bool(rz_core_debug_step_back(core, int_argument(core, argv[1])))
	rz_core_dbg_follow_seek_register(core)
	return status_of(ok)
}

// dsf
rz_cmd_debug_step_frame_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	ok := bool(rz_core_debug_step_until_frame(core))
	rz_core_dbg_follow_seek_register(core)
	return status_of(ok)
}

// dsi
rz_cmd_debug_step_cond_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	count: c.int
	for !util.rz_interrupt_is_breaked(core.intr) {
		if !debug.rz_debug_step_advance(core.dbg, false) || debug.rz_debug_is_dead(core.dbg) {
			core.break_loop = true
			break
		}
		rz_core_reg_update_flags(core)
		count += 1
		if util.rz_num_conditional(core.num, argv[1]) != 0 {
			break
		}
	}
	util.rz_interrupt_break_pop(core.intr)
	util.rz_log(#procedure, #file, #line, .Info, nil, "stopped after %d instructions\n", count)
	rz_core_dbg_follow_seek_register(core)
	return .Ok
}

// dsl
rz_cmd_debug_step_line_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	count := max(int_argument(core, argv[1]), 1)
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	push_debug_stop(core)
	ok := true
	for _ in 0 ..< count {
		if !ok || util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		ok = step_line(core)
	}
	util.rz_interrupt_break_pop(core.intr)
	rz_core_dbg_follow_seek_register(core)
	return status_of(ok)
}

// dso
rz_cmd_debug_step_over_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	ok := bool(rz_core_debug_step_over(core, int_argument(core, argv[1])))
	rz_core_dbg_follow_seek_register(core)
	return status_of(ok)
}

// Whether the instruction calls a function outside of the binary.
@(private = "file")
is_library_call :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	code: [64]u8
	op: arch.Analysis_Op
	io.rz_io_read_at_mapped(core.io, addr, &code[0], len(code))
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	arch.rz_analysis_op(core.analysis, &op, addr, &code[0], len(code), arch.OP_MASK_BASIC)
	object := binary.rz_bin_cur_object(core.bin)
	return op.type == arch.OP_TYPE_CALL &&
		object != nil &&
		binary.rz_bin_get_section_at(object, op.jump, true) == nil
}

// dsp
rz_cmd_debug_step_prog_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	debug.rz_debug_reg_sync(core.dbg, GENERAL_REGISTERS, 0)
	if is_library_call(core, debug.rz_debug_reg_get(core.dbg, "PC")) {
		debug.rz_debug_step_over(core.dbg, 1)
	} else {
		debug.rz_debug_step(core.dbg, 1)
	}
	rz_core_reg_update_flags(core)
	rz_core_dbg_follow_seek_register(core)
	return .Ok
}

// dss
rz_cmd_debug_step_skip_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	ok := bool(rz_core_debug_step_skip(core, int_argument(core, argv[1])))
	rz_core_dbg_follow_seek_register(core)
	return status_of(ok)
}

// dsu
rz_cmd_debug_step_until_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	step_until_address(core, util.rz_num_math_ut64(core.num, argv[1]))
	rz_core_dbg_follow_seek_register(core)
	return .Ok
}

// dsui
rz_cmd_debug_step_until_instr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	step_until_instruction(core, argv[1], false)
	rz_core_dbg_follow_seek_register(core)
	return .Ok
}

// dsuir
rz_cmd_debug_step_until_instr_regex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	step_until_instruction(core, argv[1], true)
	rz_core_dbg_follow_seek_register(core)
	return .Ok
}

// dsuo
rz_cmd_debug_step_until_optype_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	types := util.rz_list_new_from_array(([^]rawptr)(argv[1:]), c.size_t(argc - 1))
	defer util.rz_list_free(types)
	rz_core_debug_step_until_optype(core, types)
	rz_core_dbg_follow_seek_register(core)
	return .Ok
}

// dsue
rz_cmd_debug_step_until_esil_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	ok := step_until_esil(core, argv[1])
	rz_core_dbg_follow_seek_register(core)
	return status_of(ok)
}

// dsuf
rz_cmd_debug_step_until_flag_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	step_until_flag(core, argv[1])
	rz_core_dbg_follow_seek_register(core)
	return .Ok
}
