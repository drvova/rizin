// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ae: emulation with ESIL.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Triples of the start of the entry, the argument and the explanation.
@(private = "file", rodata)
ESIL_HELP := [?]cstring {
	"Examples:", "ESIL", " examples and documentation",
	"=", "", "assign updating internal flags",
	":=", "", "assign without updating internal flags",
	"+=", "", "A+=B => B,A,+=",
	"+", "", "A=A+B => B,A,+,A,=",
	"++", "", "increment, 2,A,++ == 3 (see rsi,--=[1], ... )",
	"--", "", "decrement, 2,A,-- == 1",
	"*=", "", "A*=B => B,A,*=",
	"/=", "", "A/=B => B,A,/=",
	"%=", "", "A%=B => B,A,%=",
	"&=", "", "and ax, bx => bx,ax,&=",
	"|", "", "or r0, r1, r2 => r2,r1,|,r0,=",
	"!=", "", "negate all bits",
	"^=", "", "xor ax, bx => bx,ax,^=",
	"", "[]", "mov eax,[eax] => eax,[],eax,=",
	"=", "[]", "mov [eax+3], 1 => 1,3,eax,+,=[]",
	"=", "[1]", "mov byte[eax],1 => 1,eax,=[1]",
	"=", "[8]", "mov [rax],1 => 1,rax,=[8]",
	"[]", "", "peek from random position",
	"[N]", "", "peek word of N bytes from popped address",
	"[*]", "", "peek some from random position",
	"=", "[*]", "poke some at random position",
	"$", "", "int 0x80 => 0x80,$",
	"$$", "", "simulate a hardware trap",
	"==", "", "pops twice, compare and update esil flags",
	"<", "", "compare for smaller",
	"<=", "", "compare for smaller or equal",
	">", "", "compare for bigger",
	">=", "", "compare bigger for or equal",
	">>=", "", "shr ax, bx => bx,ax,>>=  # shift right",
	"<<=", "", "shl ax, bx => bx,ax,<<=  # shift left",
	">>>=", "", "ror ax, bx => bx,ax,>>>=  # rotate right",
	"<<<=", "", "rol ax, bx => bx,ax,<<<=  # rotate left",
	"?{", "", "if popped value != 0 run the block until }",
	"POP", "", "drops last element in the esil stack",
	"DUP", "", "duplicate last value in stack",
	"NUM", "", "evaluate last item in stack to number",
	"SWAP", "", "swap last two values in stack",
	"TRAP", "", "stop execution",
	"BITS", "", "16,BITS  # change bits, useful for arm/thumb",
	"TODO", "", "the instruction is not yet esilized",
	"STACK", "", "show contents of stack",
	"CLEAR", "", "clears the esil stack",
	"REPEAT", "", "repeat n times",
	"BREAK", "", "terminates the string parsing",
	"SETJT", "", "set jump target",
	"SETJTS", "", "set jump target set",
	"SETD", "", "set delay slot",
	"GOTO", "", "jump to the Nth word popped from the stack",
	"$", "", "esil interrupt",
	"$z", "", "internal flag: zero",
	"$c", "", "internal flag: carry",
	"$b", "", "internal flag: borrow",
	"$p", "", "internal flag: parity",
	"$s", "", "internal flag: sign",
	"$o", "", "internal flag: overflow",
	"$ds", "", "internal flag: delay-slot",
	"$jt", "", "internal flag: jump-target",
	"$js", "", "internal flag: jump-target-set",
	"$$", "", "internal flag: pc address",
}

// Stands for "no address" of the stack in rz_core_analysis_esil_init_mem().
@(private = "file")
DEFAULT_SIZE :: max(u32)

// Returns the emulator, which is created with the default stack if there is none.
@(private = "file")
esil_or_new :: proc "contextless" (core: ^Core) -> ^arch.Esil {
	if esil := arch.rz_analysis_get_esil(core.analysis); esil != nil {
		return esil
	}
	rz_core_analysis_esil_init_mem(core, nil, max(u64), DEFAULT_SIZE)
	return arch.rz_analysis_get_esil(core.analysis)
}

// Runs until the address or until the expression is true.
@(private = "file")
step_until :: proc "contextless" (core: ^Core, addr: u64, expression: cstring = nil) -> Command_Status {
	rz_core_esil_step(core, addr, expression, nil, false)
	rz_core_reg_update_flags(core)
	return .Ok
}

// aeC: calls the function at the current address with the arguments.
@(export)
rz_analysis_appcall_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	registers := arch.rz_analysis_get_reg(core.analysis)
	for index in 1 ..< argc {
		role: [32]u8
		util.snprintf(&role[0], len(role), "A%d", index - 1)
		regs.rz_reg_setv(registers, cstring(&role[0]), evaluate(core, argv[index]))
	}
	stack := regs.rz_reg_getv(registers, "SP")
	regs.rz_reg_setv(registers, "SP", 0)
	regs.rz_reg_setv(registers, "PC", core.offset)
	step_until(core, 0)
	regs.rz_reg_setv(registers, "SP", stack)
	return .Ok
}

@(export)
rz_analysis_continue_until_except_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return step_until(core, max(u64), "0")
}

@(export)
rz_analysis_continue_until_breakpoint_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !rz_core_esil_continue_back(core) {
		log_failure("cannot continue back\n")
		return .Error
	}
	rz_core_reg_update_flags(core)
	return .Ok
}

@(export)
rz_analysis_continue_until_syscall_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_analysis_continue_until_syscall(core))
}

@(export)
rz_analysis_continue_until_call_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_analysis_continue_until_call(core))
}

@(export)
rz_analysis_continue_until_addr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return step_until(core, evaluate(core, argv[1]))
}

@(export)
rz_analysis_continue_until_esil_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return step_until(core, max(u64), argv[1])
}

@(export)
rz_analysis_esil_init_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_reinit(core)
	return .Ok
}

@(export)
rz_analysis_esil_deinit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_deinit(core)
	return .Ok
}

@(export)
rz_analysis_esil_init_p_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_set_reg(core, "PC", core.offset)
	return .Ok
}

// The address, the size and the name of a stack, which are all optional.
@(private = "file")
stack_arguments :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> (
	name: cstring,
	addr: u64,
	size: u32,
) {
	addr = evaluate_argument(core, argc, argv, 1, max(u64))
	size = u32(evaluate_argument(core, argc, argv, 2, u64(DEFAULT_SIZE)))
	return argv[3] if argc > 3 else nil, addr, size
}

@(export)
rz_analysis_esil_init_mem_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_init_mem(core, stack_arguments(core, argc, argv))
	return .Ok
}

@(export)
rz_analysis_esil_init_mem_remove_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_esil_init_mem_del(core, stack_arguments(core, argc, argv))
	return .Ok
}

@(export)
rz_analysis_esil_init_mem_p_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_esil_init_mem_p(core)
	return .Ok
}

@(export)
rz_il_step_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc <= 1 {
		return step_until(core, max(u64))
	}
	rz_core_analysis_esil_emulate(core, max(u64), max(u64), c.int(evaluate(core, argv[1])))
	return .Ok
}

@(export)
rz_il_step_evaluate_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_emulate(core, core.offset, max(u64), c.int(evaluate(core, argv[1])))
	return .Ok
}

@(export)
rz_il_step_back_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if rz_core_esil_step_back(core) == 0 {
		log_failure("cannot step back\n")
		return .Error
	}
	rz_core_reg_update_flags(core)
	return .Ok
}

@(export)
rz_il_step_over_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_step_over(core)
	return .Ok
}

@(export)
rz_il_step_over_until_addr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_esil_step_over_until(core, evaluate(core, argv[1]))
	return .Ok
}

@(export)
rz_il_step_skip_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_step_over_until(core, max(u64))
	return .Ok
}

@(export)
rz_il_step_skip_until_addr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_esil_step_over_until(core, evaluate(core, argv[1]))
	return .Ok
}

@(export)
rz_il_step_skip_until_expr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_esil_step_over_untilexpr(core, argv[1])
	return .Ok
}

@(export)
rz_il_step_until_addr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return step_until(core, evaluate(core, argv[1]))
}

@(export)
rz_il_step_until_expr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_step_over_untilexpr(core, argv[1])
	rz_core_reg_update_flags(core)
	return .Ok
}

@(export)
rz_il_step_until_opt_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	op_types := util.rz_list_new_from_array(([^]rawptr)(argv[1:]), c.size_t(argc - 1))
	rz_core_debug_step_until_optype(core, op_types)
	util.rz_list_free(op_types)
	rz_core_reg_update_flags(core)
	return .Ok
}

@(export)
rz_il_trace_start_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_analysis_esil_trace_start(core))
}

@(export)
rz_il_trace_stop_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_analysis_esil_trace_stop(core))
}

// Prints the state of the emulator after the expression, which can be empty.
@(private = "file")
emulate_expression :: proc "contextless" (core: ^Core, expression: cstring) -> Command_Status {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		esil = arch.rz_analysis_esil_new(arch.rz_analysis_get_esil_config(core.analysis))
		if esil == nil {
			log_failure("Failed to init ESIL VM.\n")
			return .Error
		}
	}
	arch.rz_analysis_set_esil(core.analysis, esil)
	arch.rz_analysis_esil_setup(esil, core.analysis, core)
	arch.rz_analysis_esil_set_pc(esil, core.offset)
	run_expression(core, esil, expression)
	return .Ok
}

@(private = "file")
run_expression :: proc "contextless" (core: ^Core, esil: ^arch.Esil, expression: cstring) {
	if !util.str_is_empty(expression) {
		arch.rz_analysis_esil_parse(esil, expression)
	}
	rz_core_esil_dumpstack(esil, core.cons)
	arch.rz_analysis_esil_stack_free(esil)
}

@(export)
rz_analyze_esil_eval_expr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return emulate_expression(core, argv[1])
}

@(export)
rz_analyze_esil_set_pc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_set_reg(core, "PC", evaluate(core, argv[1]))
	return .Ok
}

@(export)
rz_analyze_esil_sdb_query_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil || esil.stats == nil {
		log_failure("core: esil.stats is empty. Run 'aei'\n")
		return .Error
	}
	if text := util.sdb_querys(esil.stats, nil, 0, argv[1]); text != nil {
		cons.rz_cons_println(core.cons, cstring(text))
		util.free(text)
	}
	return .Ok
}

@(export)
rz_analyze_esil_sdb_reset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if esil := arch.rz_analysis_get_esil(core.analysis); esil != nil {
		util.sdb_reset(esil.stats)
	}
	return .Ok
}

@(export)
rz_analyze_esil_emulate_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_esil_emulate_bb(core)
	return .Ok
}

// Decodes the argument in place.
@(export)
rz_analyze_esil_eval_opcode_expr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	code := ([^]u8)(argv[1])
	size := util.rz_hex_str2bin(code, code)
	if size < 1 {
		log_failure("Invalid hexadecimal bytes.\n")
		return .Error
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	if arch.rz_analysis_op(core.analysis, &op, core.offset, code, u64(size), arch.OP_MASK_ESIL) <= 0 {
		log_failure("Failed to decode bytes.\n")
		return .Error
	}
	return emulate_expression(core, buffer_text(&op.esil))
}

// The greatest size of the emulated blocks, and of their instructions.
@(private = "file")
MAX_BLOCK_SIZE :: 0xfffff
@(private = "file")
MAX_OP_SIZE :: 32

// Decodes the instructions of the block. Only calls and returns are emulated.
@(private = "file")
emulate_block :: proc "contextless" (core: ^Core, esil: ^arch.Esil, block: ^arch.Analysis_Block) -> bool {
	if block.size < 1 || block.size > MAX_BLOCK_SIZE || block.addr + block.size < block.addr {
		log_failure("core: Invalid block size\n")
		return true
	}
	buffer := ([^]u8)(util.calloc(1, c.size_t(block.size)))
	if buffer == nil {
		return false
	}
	defer util.free(buffer)
	io.rz_io_read_at_mapped(core.io, block.addr, buffer, c.size_t(block.size))
	for offset := u64(0); offset < block.size; {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		size := arch.rz_analysis_op(
			core.analysis,
			&op,
			block.addr + offset,
			buffer[offset:],
			min(block.size - offset, MAX_OP_SIZE),
			arch.OP_MASK_HINT | arch.OP_MASK_ESIL,
		)
		if size > 0 {
			if op.type == arch.OP_TYPE_CALL || op.type == arch.OP_TYPE_RET {
				registers := arch.rz_analysis_get_reg(core.analysis)
				regs.rz_reg_set_value_by_role(registers, debug.ROLE_PC, block.addr + offset)
				run_expression(core, esil, buffer_text(&op.esil))
			}
			offset += u64(max(op.size, 1))
		} else {
			offset += 4
		}
		arch.rz_analysis_op_fini(&op)
	}
	return true
}

@(export)
rz_analyze_esil_emu_fcn_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := evaluate_argument(core, argc, argv, 1, core.offset)
	esil := esil_or_new(core)
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_FCN | arch.FCN_TYPE_SYM)
	if function != nil {
		for item in vector_pointers(function.bbs) {
			if !emulate_block(core, esil, (^arch.Analysis_Block)(item)) {
				break
			}
		}
	} else {
		log_failure("core: Cannot find function at 0x%08llx\n", addr)
	}
	arch.rz_analysis_esil_free(esil)
	return .Ok
}

// Emulates from the current address or, if that is 0, from the start of the function.
@(private = "file")
emulate_to :: proc "contextless" (core: ^Core, to: u64) {
	from := core.offset
	if from == 0 || from == max(u64) {
		function := arch.rz_analysis_get_fcn_in(core.analysis, to, arch.FCN_TYPE_ANY)
		if function == nil {
			log_failure("core: Usage: aefa [from] # if no from address is given, uses fcn.addr\n")
			return
		}
		from = function.addr
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"core: Emulate from 0x%08llx to 0x%08llx\n",
		from,
		to,
	)
	log_failure("core: Resolve call args for 0x%08llx\n", to)

	rz_core_analysis_esil_init_mem(core, nil, max(u64), DEFAULT_SIZE)
	offset := core.offset
	for addr := from; addr < to; {
		rz_core_analysis_set_reg(core, "PC", addr)
		rz_core_analysis_esil_step_over(core)
		rz_core_seek(core, addr, true)
		size := c.int(util.rz_num_get(core.num, "$l"))
		if size < 1 {
			break
		}
		addr += u64(size)
	}
	rz_core_seek(core, offset, true)
	rz_core_cmd0(core, "arA")
}

@(export)
rz_analyze_esil_emu_fcn_find_args_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	emulate_to(core, evaluate_argument(core, argc, argv, 1, core.offset))
	return .Ok
}

@(export)
rz_analyze_esil_expr_help_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	// The list ends with nil, which a constant array of strings cannot contain.
	help: [len(ESIL_HELP) + 1]cstring
	for text, index in ESIL_HELP {
		help[index] = text
	}
	rz_core_cmd_help(core, &help[0])
	return .Ok
}

@(private = "file")
print_interrupt :: proc "c" (user: rawptr, number: u64, value: rawptr) -> c.bool {
	name := (^arch.Esil_Interrupt)(value).handler.name
	cons.rz_cons_printf((^cons.Cons)(user), "%3llx: %s\n", number, name if name != nil else "<no name>")
	return true
}

// Prints the interrupts, or loads some from a library.
@(export)
rz_analyze_esil_int_list_load_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		log_failure("ESIL VM is not initialized. Did you run 'aei'?\n")
		return .Error
	}
	if argc == 1 {
		if esil.interrupts != nil {
			util.ht_up_foreach(esil.interrupts, print_interrupt, core.cons)
		}
		return .Ok
	}
	if !arch.rz_analysis_esil_load_interrupts_from_lib(esil, argv[1]) {
		log_failure("Failed to load interrupts from '%s'.\n", argv[1])
	}
	return .Ok
}

@(export)
rz_analyze_esil_int_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil != nil && esil.interrupts != nil {
		util.ht_up_delete(esil.interrupts, evaluate(core, argv[1]))
	}
	return .Ok
}

// Removes the flags of the registers which an analysis creates, if there were none before it.
@(private = "file")
Register_Flags :: struct {
	core:      ^Core,
	are_wanted: bool,
}

@(private = "file")
watch_register_flags :: proc "contextless" (core: ^Core) -> Register_Flags {
	return {core, util.rz_spaces_count(&core.flags.spaces, FLAGS_SPACE_REGISTERS) != 0}
}

@(private = "file")
drop_register_flags :: proc "contextless" (flags: Register_Flags) {
	if !flags.are_wanted {
		flag.rz_flag_unset_all_in_space(flags.core.flags, FLAGS_SPACE_REGISTERS)
	}
}

@(export)
rz_analysis_all_esil_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	flags := watch_register_flags(core)
	if argc > 1 {
		rz_core_analysis_esil(core, core.offset, util.rz_num_get(core.num, argv[1]), nil)
	} else {
		rz_core_analysis_esil_default(core)
	}
	drop_register_flags(flags)
	return .Ok
}

@(export)
rz_analysis_all_esil_functions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	flags := watch_register_flags(core)
	rz_core_analysis_esil_references_all_functions(core)
	drop_register_flags(flags)
	return .Ok
}
