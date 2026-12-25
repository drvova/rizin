// SPDX-FileCopyrightText: 2023 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the DEC Alpha.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The layout is the one of dump_elf_thread() in linux/arch/alpha/kernel/process.c,
// which stores the pc in the place of the zero register.
@(private = "file")
REGISTER_PROFILE :: "=PC	r31\n" +
	"=SP	r30\n" +
	"=R0	r0\n" +
	"=A0	r16\n" +
	"=A1	r17\n" +
	"=A2	r18\n" +
	"=A3	r19\n" +
	"=A4	r20\n" +
	"=A5	r21\n" +
	"gpr	r0	.64	0	0\n" +
	"gpr	r1	.64	8	0\n" +
	"gpr	r2	.64	16	0\n" +
	"gpr	r3	.64	24	0\n" +
	"gpr	r4	.64	32	0\n" +
	"gpr	r5	.64	40	0\n" +
	"gpr	r6	.64	48	0\n" +
	"gpr	r7	.64	56	0\n" +
	"gpr	r8	.64	64	0\n" +
	"gpr	r9	.64	72	0\n" +
	"gpr	r10	.64	80	0\n" +
	"gpr	r11	.64	88	0\n" +
	"gpr	r12	.64	96	0\n" +
	"gpr	r13	.64	104	0\n" +
	"gpr	r14	.64	112	0\n" +
	"gpr	r15	.64	120	0\n" +
	"gpr	r16	.64	128	0\n" +
	"gpr	r17	.64	136	0\n" +
	"gpr	r18	.64	144	0\n" +
	"gpr	r19	.64	152	0\n" +
	"gpr	r20	.64	160	0\n" +
	"gpr	r21	.64	168	0\n" +
	"gpr	r22	.64	176	0\n" +
	"gpr	r23	.64	184	0\n" +
	"gpr	r24	.64	192	0\n" +
	"gpr	r25	.64	200	0\n" +
	"gpr	r26	.64	208	0\n" +
	"gpr	r27	.64	216	0\n" +
	"gpr	r28	.64	224	0\n" +
	"gpr	r29	.64	232	0\n" +
	"gpr	r30	.64	240	0\n" +
	"gpr	r31 .64	248	0\n" +
	"fpu	f0	.64	256	0\n" +
	"fpu	f1	.64	264	0\n" +
	"fpu	f2	.64	272	0\n" +
	"fpu	f3	.64	280	0\n" +
	"fpu	f4	.64	288	0\n" +
	"fpu	f5	.64	296	0\n" +
	"fpu	f6	.64	304	0\n" +
	"fpu	f7	.64	312	0\n" +
	"fpu	f8	.64	320	0\n" +
	"fpu	f9	.64	328	0\n" +
	"fpu	f10	.64	336	0\n" +
	"fpu	f11	.64	344	0\n" +
	"fpu	f12	.64	352	0\n" +
	"fpu	f13	.64	360	0\n" +
	"fpu	f14	.64	368	0\n" +
	"fpu	f15	.64	376	0\n" +
	"fpu	f16	.64	384	0\n" +
	"fpu	f17	.64	392	0\n" +
	"fpu	f18	.64	400	0\n" +
	"fpu	f19	.64	408	0\n" +
	"fpu	f20	.64	416	0\n" +
	"fpu	f21	.64	424	0\n" +
	"fpu	f22	.64	432	0\n" +
	"fpu	f23	.64	440	0\n" +
	"fpu	f24	.64	448	0\n" +
	"fpu	f25	.64	456	0\n" +
	"fpu	f26	.64	464	0\n" +
	"fpu	f27	.64	472	0\n" +
	"fpu	f28	.64	480	0\n" +
	"fpu	f29	.64	488	0\n" +
	"fpu	f30	.64	496	0\n" +
	"fpu	f31	.64	504	0\n" +
	"gpr	lr0	.64	512	0\n" +
	"gpr	lr1	.64	520	0\n" +
	"flg	fpcr .64	528	0\n"

@(rodata, private = "file")
TOKEN_PATTERNS := [?]Capstone_Token_Pattern {
	{.Meta, "(\\[|\\]|-)"},
	{.Meta, "(\\+[rc]?)"},
	{.Number, "(0x[[:digit:]abcdef]+)"},
	{.Register, "([rf$]{1,2}[[:digit:]]{1,2})|(sp|pc|fpcr|lr0|lr1)"},
	{.Mnemonic, "([[:alpha:]]+[[:alnum:]\\,]*([[:alpha:]]+|(<|>|=)+))"},
	{.Separator, "([[:blank:]]+)|([,;\\(\\)\\{\\}:])"},
	{.Number, "([[:digit:]]+)"},
}

@(private = "file")
initialize :: proc "c" (user: ^rawptr) -> c.bool {
	return user != nil && capstone_tokenizer_init(user, TOKEN_PATTERNS[:])
}

@(private = "file")
mode_of_endian :: proc "contextless" (is_big_endian: bool) -> cs.cs_mode {
	return cs.CS_MODE_BIG_ENDIAN if is_big_endian else cs.CS_MODE_LITTLE_ENDIAN
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	return capstone_tokenizer_disassemble(a, op, data, length, cs.CS_ARCH_ALPHA, mode_of_endian(a.big_endian != 0))
}

// call_pal bpt
@(private = "file")
set_breakpoint :: proc "c" (a: ^Asm, addr: u64, original, breakpoint: ^Asm_Op) -> c.bool {
	bytes := [4]u8{0, 0, 0, 0x80} if a.big_endian != 0 else {0x80, 0, 0, 0}
	rz_asm_op_set_buf(breakpoint, raw_data(bytes[:]), len(bytes))
	return true
}

// Instructions which are not listed have no type.
@(rodata, private = "file")
OPERATION_TYPES := [cs.ALPHA_INS_ENDING]u32 {
	cs.ALPHA_INS_INVALID = OP_TYPE_UNK,
	cs.ALPHA_INS_BEQ ..= cs.ALPHA_INS_BGT = OP_TYPE_CJMP,
	cs.ALPHA_INS_BLBC ..= cs.ALPHA_INS_BNE = OP_TYPE_CJMP,
	cs.ALPHA_INS_BR = OP_TYPE_JMP,
	cs.ALPHA_INS_BSR = OP_TYPE_CALL,
	cs.ALPHA_INS_CALL_PAL = OP_TYPE_UNK,
	cs.ALPHA_INS_FBEQ ..= cs.ALPHA_INS_FBNE = OP_TYPE_CJMP,
	cs.ALPHA_INS_JMP = OP_TYPE_RJMP,
	cs.ALPHA_INS_JSR ..= cs.ALPHA_INS_JSR_COROUTINE = OP_TYPE_RCALL,
	cs.ALPHA_INS_LDA ..= cs.ALPHA_INS_LDAH = OP_TYPE_LEA,
	cs.ALPHA_INS_LDBU ..= cs.ALPHA_INS_LDWU = OP_TYPE_LOAD,
	cs.ALPHA_INS_RET = OP_TYPE_RET,
	cs.ALPHA_INS_STB ..= cs.ALPHA_INS_STW = OP_TYPE_STORE,
	cs.ALPHA_INS_XOR = OP_TYPE_XOR,
}

@(private = "file")
instruction_word :: proc "contextless" (instruction: ^cs.cs_insn, is_big_endian: bool) -> u32 {
	bytes := (^[4]u8)(&instruction.bytes[0])^
	return u32(transmute(u32be)bytes) if is_big_endian else u32(transmute(u32le)bytes)
}

// The displacement has 21 bits and counts instructions from the next one.
@(private = "file")
branch_target :: proc "contextless" (instruction: ^cs.cs_insn, word: u32) -> u64 {
	displacement := i32(word << 11) >> 11
	return instruction.address + u64(instruction.size) + u64(i64(displacement) * 4)
}

// The values of BR and BSR come from the word, because Capstone does not report the
// link register of all of them.
@(private = "file")
set_branch_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, word: u32) {
	target := rz_analysis_value_new()
	if target != nil {
		target.type = .Imm
		target.imm = i64(op.jump)
		target.access = ACC_R
		op.src[0] = target
	}
	register := word >> 21 & 0x1f
	if register == 31 {
		// The zero register discards the link.
		return
	}
	link := rz_analysis_value_new()
	if link != nil {
		name: [8]u8
		util.snprintf(raw_data(name[:]), len(name), "r%u", register)
		link.type = .Reg
		link.reg = regs.rz_reg_get(analysis.reg, cstring(raw_data(name[:])), c.int(regs.Register_Type.Gpr))
		link.access = ACC_W
		op.dst = link
	}
}

@(private = "file")
new_value :: proc "contextless" (
	analysis: ^Analysis,
	handle: cs.csh,
	operand: ^cs.cs_alpha_op,
	access: c.uint,
) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	value.access = access
	switch operand.type {
	case cs.ALPHA_OP_IMM:
		value.type = .Imm
		value.imm = operand.imm
	case cs.ALPHA_OP_REG:
		value.type = .Reg
		value.reg = regs.rz_reg_get(analysis.reg, cs.cs_reg_name(handle, operand.reg), -1)
	}
	return value
}

@(private = "file")
set_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, handle: cs.csh, instruction: ^cs.cs_insn) {
	if instruction.detail == nil {
		return
	}
	source_count := 0
	details := &instruction.detail.alpha
	for &operand in details.operands[:details.op_count] {
		is_read := operand.access & cs.CS_AC_READ != 0 && source_count < len(op.src)
		is_written := operand.access & cs.CS_AC_WRITE != 0
		access := (ACC_R if is_read else 0) | (ACC_W if is_written else 0)
		if is_read {
			op.src[source_count] = new_value(analysis, handle, &operand, c.uint(access))
			source_count += 1
		}
		if is_written {
			// There is only one place for a value which is written.
			util.free(op.dst)
			op.dst = new_value(analysis, handle, &operand, c.uint(access))
		}
	}
}

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn) -> ^util.Structured_Data {
	if instruction.detail == nil {
		return nil
	}
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	details := &instruction.detail.alpha
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.ALPHA_OP_REG:
			util.rz_structured_data_map_add_string(operand, "type", "reg")
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.ALPHA_OP_IMM:
			util.rz_structured_data_map_add_string(operand, "type", "imm")
			util.rz_structured_data_map_add_signed(operand, "value", op.imm)
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	addr: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if analysis == nil || op == nil || data == nil || length <= 0 {
		return -1
	}
	state := (^Capstone)(analysis.plugin_data)
	is_big_endian := analysis.big_endian != 0
	if !capstone_open_or_log(state, cs.CS_ARCH_ALPHA, mode_of_endian(is_big_endian), true) {
		return -1
	}
	op.size = 4
	instruction := capstone_disassemble_one(state, data, length, addr)
	if instruction == nil {
		op.type = OP_TYPE_ILL
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(instruction)
	}
	op.size = c.int(instruction.size)
	op.id = c.int(instruction.id)
	op.addr = instruction.address
	op.type = OPERATION_TYPES[instruction.id] if instruction.id < len(OPERATION_TYPES) else OP_TYPE_UNK
	word := instruction_word(instruction, is_big_endian)
	switch op.type {
	case OP_TYPE_JMP, OP_TYPE_CJMP, OP_TYPE_CALL:
		op.jump = branch_target(instruction, word)
	}
	switch op.type {
	case OP_TYPE_CJMP, OP_TYPE_CALL, OP_TYPE_RCALL:
		op.fail = op.addr + u64(op.size)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, instruction)
	}
	if mask & OP_MASK_VAL != 0 {
		if instruction.id == cs.ALPHA_INS_BR || instruction.id == cs.ALPHA_INS_BSR {
			set_branch_values(analysis, op, word)
		} else {
			set_values(analysis, op, state.handle, instruction)
		}
	}
	return op.size
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size, .Text_Align:
		return 4
	case .Data_Align, .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(export)
rz_asm_plugin_alpha_cs: Asm_Plugin = {
	name          = "alpha",
	desc          = "DEC Alpha Capstone-based disassembler",
	license       = "LGPL3",
	arch          = "alpha",
	bits          = 32 | 64,
	endian        = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	init          = initialize,
	fini          = capstone_tokenizer_fini,
	disassemble   = disassemble,
	sw_breakpoint = set_breakpoint,
}

@(export)
rz_analysis_plugin_alpha_cs: Analysis_Plugin = {
	name            = "alpha",
	desc            = "DEC Alpha Capstone-based disassembler",
	license         = "LGPL3",
	arch            = "alpha",
	bits            = 32 | 64,
	op              = analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
}
