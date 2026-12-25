// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The targets of the direct calls are multiples of 4.
XTENSA_CALL_ALIGNMENT_MASK :: 3

@(private = "file")
Register :: struct {
	name:   cstring,
	bits:   c.int,
	offset: c.int,
}

@(private = "file")
PROFILE_HEAD :: "# a0		return address\n" +
	"# a1		stack pointer\n" +
	"# a2-a7	arguments\n" +
	"# a2-a5	return value (call0 ABI)\n" +
	"# a12-a15	callee-saved (call0 ABI)\n" +
	"=PC	pc\n" +
	"=BP	a14\n" +
	"=SP	a1\n" +
	"=A0	a2\n" +
	"=A1	a3\n" +
	"=A2	a4\n" +
	"=A3	a5\n" +
	"=A4	a6\n" +
	"=A5	a7\n" +
	"=R0	a2\n" +
	"=R1	a3\n" +
	"=R2	a4\n" +
	"=R3	a5\n"

@(rodata, private = "file")
REGISTERS := [?]Register {
	{"a0", 32, 0},
	{"a1", 32, 4},
	{"a2", 32, 8},
	{"a3", 32, 16},
	{"a4", 32, 20},
	{"a5", 32, 24},
	{"a6", 32, 28},
	{"a7", 32, 32},
	{"a8", 32, 36},
	{"a9", 32, 40},
	{"a10", 32, 44},
	{"a11", 32, 48},
	{"a12", 32, 52},
	{"a13", 32, 56},
	{"a14", 32, 60},
	{"a15", 32, 64},
	{"f0", 64, 76},
	{"f1", 64, 84},
	{"f2", 64, 92},
	{"f3", 64, 100},
	{"f4", 64, 108},
	{"f5", 64, 116},
	{"f6", 64, 124},
	{"f7", 64, 132},
	{"f8", 64, 140},
	{"f9", 64, 148},
	{"f10", 64, 156},
	{"f11", 64, 164},
	{"f12", 64, 172},
	{"f13", 64, 180},
	{"f14", 64, 188},
	{"f15", 64, 196},
	{"b0", 1, 210},
	{"b1", 1, 211},
	{"b2", 1, 212},
	{"b3", 1, 213},
	{"b4", 1, 214},
	{"b5", 1, 215},
	{"b6", 1, 216},
	{"b7", 1, 217},
	{"b8", 1, 218},
	{"b9", 1, 219},
	{"b10", 1, 220},
	{"b11", 1, 221},
	{"b12", 1, 222},
	{"b13", 1, 223},
	{"b14", 1, 224},
	{"b15", 1, 225},
	{"lbeg", 32, 226},
	{"lend", 32, 230},
	{"lcount", 32, 234},
	{"sar", 32, 238},
	{"br", 32, 242},
	{"litbase", 32, 246},
	{"scompare1", 32, 274},
	{"acclo", 32, 290},
	{"acchi", 32, 294},
	{"m0", 32, 354},
	{"m1", 32, 358},
	{"m2", 32, 362},
	{"m3", 32, 366},
	{"windowbase", 32, 514},
	{"windowstart", 32, 518},
	{"ptevaddr", 32, 546},
	{"rasid", 32, 570},
	{"itlbcfg", 32, 574},
	{"dtlbcfg", 32, 578},
	{"eracess", 32, 586},
	{"ibreakenable", 32, 590},
	{"memctl", 32, 594},
	{"atomctl", 32, 602},
	{"ddr", 32, 618},
	{"mepc", 32, 626},
	{"meps", 32, 630},
	{"mesave", 32, 634},
	{"mesr", 32, 638},
	{"mecr", 32, 642},
	{"mevaddr", 32, 646},
	{"ibreaka0", 32, 690},
	{"ibreaka1", 32, 694},
	{"dbreaka0", 32, 738},
	{"dbreaka1", 32, 742},
	{"dbreakc0", 32, 786},
	{"dbreakc1", 32, 790},
	{"configid0", 32, 930},
	{"epc1", 32, 934},
	{"epc2", 32, 938},
	{"epc3", 32, 942},
	{"epc4", 32, 946},
	{"epc5", 32, 950},
	{"epc6", 32, 954},
	{"epc7", 32, 958},
	{"depc", 32, 994},
	{"eps1", 32, 998},
	{"eps2", 32, 1002},
	{"eps3", 32, 1006},
	{"eps4", 32, 1010},
	{"eps5", 32, 1014},
	{"eps6", 32, 1018},
	{"eps7", 32, 1022},
	{"configid1", 32, 1058},
	{"excsave1", 32, 1062},
	{"excsave2", 32, 1066},
	{"excsave3", 32, 1070},
	{"excsave4", 32, 1074},
	{"excsave5", 32, 1078},
	{"excsave6", 32, 1082},
	{"excsave7", 32, 1086},
	{"cpenable", 32, 1122},
	{"interrupt", 32, 1126},
	{"intclear", 32, 1130},
	{"intenable", 32, 1134},
	{"ps", 32, 1138},
	{"vecbase", 32, 1142},
	{"exccause", 32, 1146},
	{"debugcause", 32, 1150},
	{"ccount", 32, 1154},
	{"prid", 32, 1158},
	{"icount", 32, 1162},
	{"icountlevel", 32, 1166},
	{"excvaddr", 32, 1170},
	{"ccompare0", 32, 1178},
	{"ccompare1", 32, 1182},
	{"ccompare2", 32, 1186},
	{"misc0", 32, 1190},
	{"misc1", 32, 1194},
	{"misc2", 32, 1198},
	{"misc3", 32, 1202},
	{"ndepc", 1, 2000},
	{"ResetVector", 32, 2004},
	{"UserExceptionVector", 32, 2008},
	{"KernelExceptionVector", 32, 2012},
	{"DoubleExceptionVector", 32, 2016},
	{"accx_0", 32, 3000},
	{"accx_1", 32, 3004},
	{"bithead", 32, 3008},
	{"bitptr", 32, 3012},
	{"bitsused", 32, 3016},
	{"cbegin0", 32, 3020},
	{"cend0", 32, 3024},
	{"cwrap", 32, 3028},
	{"cw_sd_no", 32, 3032},
	{"first_ts", 32, 3036},
	{"nextoffset", 32, 3040},
	{"overflow", 32, 3044},
	{"ovf_sar", 32, 3048},
	{"searchdone", 32, 3056},
	{"tablesize", 32, 3060},
	{"ts_fts_bu_bp", 32, 3064},
	{"fft_bit_width", 32, 3068},
	{"gpio_out", 32, 3072},
	{"qacc_h_0", 32, 3076},
	{"qacc_h_1", 32, 3080},
	{"qacc_h_2", 32, 3084},
	{"qacc_h_3", 32, 3088},
	{"qacc_h_4", 32, 3092},
	{"qacc_l_0", 32, 3096},
	{"qacc_l_1", 32, 3100},
	{"qacc_l_2", 32, 3104},
	{"qacc_l_3", 32, 3108},
	{"qacc_l_4", 32, 3112},
	{"sar_byte", 32, 3116},
	{"ua_state_0", 32, 3120},
	{"ua_state_1", 32, 3124},
	{"ua_state_2", 32, 3128},
	{"ua_state_3", 32, 3132},
	{"windowunderflow4", 32, 3136},
	{"windowunderflow8", 32, 3140},
	{"windowunderflow12", 32, 3144},
	{"windowoverflow4", 32, 3148},
	{"windowoverflow8", 32, 3152},
	{"windowoverflow12", 32, 3156},
	{"fcr", 32, 4000},
	{"fsr", 32, 4004},
	{"pc", 32, 68},
}

xtensa_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	profile := util.rz_strbuf_new(PROFILE_HEAD)
	for &register in REGISTERS {
		util.rz_strbuf_appendf(profile, "gpr	%s	.%d	%d	0\n", register.name, register.bits, register.offset)
	}
	return cstring(util.rz_strbuf_drain(profile))
}

xtensa_archinfo :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size:
		return 2
	case .Max_Op_Size:
		return 6
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
new_value :: proc "contextless" (analysis: ^Analysis, handle: cs.csh, operand: ^cs.cs_xtensa_op) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	if operand.access & cs.CS_AC_WRITE != 0 {
		value.access |= ACC_W
	}
	if operand.access & cs.CS_AC_READ != 0 {
		value.access |= ACC_R
	}
	register: cstring
	switch operand.type {
	case cs.XTENSA_OP_REG:
		register = cs.cs_reg_name(handle, u32(operand.reg))
		value.type = .Reg
	case cs.XTENSA_OP_IMM:
		value.imm = i64(operand.imm)
		value.type = .Imm
		return value
	case cs.XTENSA_OP_MEM:
		register = cs.cs_reg_name(handle, u32(operand.mem.base))
		value.delta = i64(operand.mem.disp)
		value.type = .Mem
	case cs.XTENSA_OP_L32R:
		register = "pc"
		value.delta = i64(operand.imm)
		value.type = .Mem
	case:
		value.type = .Unk
		return value
	}
	value.reg = regs.rz_reg_get(analysis.reg, register, c.int(regs.Register_Type.Any))
	return value
}

// dst becomes the last of the operands which are written.
@(private = "file")
fill_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^Xtensa_Instruction) {
	source_count := 0
	for &operand in instruction.details.operands[:instruction.details.op_count] {
		if operand.access & cs.CS_AC_WRITE != 0 {
			util.free(op.dst)
			op.dst = new_value(analysis, instruction.handle, &operand)
		}
		if operand.access & cs.CS_AC_READ != 0 {
			op.src[source_count] = new_value(analysis, instruction.handle, &operand)
			source_count += 1
		}
	}
}

// .Al for the branches which test bits: they have no fitting condition.
@(private = "file")
condition_of :: proc "contextless" (id: u32) -> types.Condition {
	switch id {
	case cs.XTENSA_INS_BEQ, cs.XTENSA_INS_BEQI, cs.XTENSA_INS_BEQZ:
		return .Eq
	case cs.XTENSA_INS_BNE, cs.XTENSA_INS_BNEI, cs.XTENSA_INS_BNEZ:
		return .Ne
	case cs.XTENSA_INS_BGE, cs.XTENSA_INS_BGEI, cs.XTENSA_INS_BGEZ:
		return .Ge
	case cs.XTENSA_INS_BLT, cs.XTENSA_INS_BLTI, cs.XTENSA_INS_BLTZ:
		return .Lt
	case cs.XTENSA_INS_BGEU, cs.XTENSA_INS_BGEUI:
		return .Hs
	case cs.XTENSA_INS_BLTU, cs.XTENSA_INS_BLTUI:
		return .Lo
	}
	return .Al
}

// The type of the instructions which need nothing else, OP_TYPE_NULL if there is
// no fitting one.
@(private = "file")
type_of :: proc "contextless" (id: u32) -> u32 {
	switch id {
	case cs.XTENSA_INS_ADD,
	     cs.XTENSA_INS_ADDX2,
	     cs.XTENSA_INS_ADDX4,
	     cs.XTENSA_INS_ADDX8,
	     cs.XTENSA_INS_ADD_N,
	     cs.XTENSA_INS_ADD_S,
	     cs.XTENSA_INS_ADDMI:
		return OP_TYPE_ADD
	case cs.XTENSA_INS_SUB,
	     cs.XTENSA_INS_SUBX2,
	     cs.XTENSA_INS_SUBX4,
	     cs.XTENSA_INS_SUBX8,
	     cs.XTENSA_INS_NEG:
		return OP_TYPE_SUB
	case cs.XTENSA_INS_MOVI, cs.XTENSA_INS_MOVI_N, cs.XTENSA_INS_MOV_S:
		return OP_TYPE_MOV
	case cs.XTENSA_INS_EXCW, cs.XTENSA_INS_NOP:
		return OP_TYPE_NOP
	case cs.XTENSA_INS_AND:
		return OP_TYPE_AND
	case cs.XTENSA_INS_OR:
		return OP_TYPE_OR
	case cs.XTENSA_INS_XOR:
		return OP_TYPE_XOR
	case cs.XTENSA_INS_EXTUI:
		return OP_TYPE_CAST
	case cs.XTENSA_INS_MOVEQZ, cs.XTENSA_INS_MOVNEZ, cs.XTENSA_INS_MOVLTZ, cs.XTENSA_INS_MOVGEZ:
		return OP_TYPE_CMOV
	case cs.XTENSA_INS_ABS, cs.XTENSA_INS_ABS_S:
		return OP_TYPE_ABS
	case cs.XTENSA_INS_SSR, cs.XTENSA_INS_SRLI, cs.XTENSA_INS_SRL:
		return OP_TYPE_SHR
	case cs.XTENSA_INS_SSL, cs.XTENSA_INS_SLLI, cs.XTENSA_INS_SLL:
		return OP_TYPE_SHL
	case cs.XTENSA_INS_SSAI:
		return OP_TYPE_SAR
	}
	return OP_TYPE_NULL
}

@(private = "file")
is_stack_access :: proc "contextless" (instruction: ^Xtensa_Instruction) -> bool {
	operand := &instruction.details.operands[1]
	return operand.type == cs.XTENSA_OP_MEM && operand.mem.base == cs.XTENSA_REG_SP
}

// Sets the type, the targets and the use of the stack.
@(private = "file")
classify :: proc "contextless" (op: ^Analysis_Op, instruction: ^Xtensa_Instruction) {
	target :: proc "contextless" (instruction: ^Xtensa_Instruction, index: u8) -> u64 {
		return instruction.address + u64(i64(xtensa_immediate(instruction, index)))
	}
	next := instruction.address + u64(instruction.size)
	switch instruction.id {
	case cs.XTENSA_INS_S32I,
	     cs.XTENSA_INS_S16I,
	     cs.XTENSA_INS_S8I,
	     cs.XTENSA_INS_S32I_N,
	     cs.XTENSA_INS_S32C1I:
		op.type = OP_TYPE_PUSH if is_stack_access(instruction) else OP_TYPE_STORE
		op.direction = OP_DIR_WRITE
	case cs.XTENSA_INS_L16UI,
	     cs.XTENSA_INS_L16SI,
	     cs.XTENSA_INS_L32I,
	     cs.XTENSA_INS_L8UI,
	     cs.XTENSA_INS_L32I_N,
	     cs.XTENSA_INS_L32R,
	     cs.XTENSA_INS_L32E:
		op.type = OP_TYPE_POP if is_stack_access(instruction) else OP_TYPE_LOAD
		op.direction = OP_DIR_READ
	case cs.XTENSA_INS_ADDI, cs.XTENSA_INS_ADDI_N:
		op.type = OP_TYPE_ADD
		if xtensa_register(instruction, 0) == cs.XTENSA_REG_SP && xtensa_register(instruction, 1) == cs.XTENSA_REG_SP {
			increment := i64(xtensa_immediate(instruction, 2))
			op.val = u64(increment)
			op.stackptr = -increment
			op.stackop = .Inc
		}
	case cs.XTENSA_INS_RET, cs.XTENSA_INS_RET_N, cs.XTENSA_INS_RETW, cs.XTENSA_INS_RETW_N:
		op.type = OP_TYPE_RET
		op.eob = true
	case cs.XTENSA_INS_BEQZ,
	     cs.XTENSA_INS_BNEZ,
	     cs.XTENSA_INS_BGEZ,
	     cs.XTENSA_INS_BLTZ,
	     cs.XTENSA_INS_BF,
	     cs.XTENSA_INS_BT:
		op.type = OP_TYPE_CJMP
		op.jump = target(instruction, 1)
		op.fail = next
		op.cond = condition_of(instruction.id)
	case cs.XTENSA_INS_BEQ,
	     cs.XTENSA_INS_BNE,
	     cs.XTENSA_INS_BGE,
	     cs.XTENSA_INS_BLT,
	     cs.XTENSA_INS_BGEU,
	     cs.XTENSA_INS_BLTU,
	     cs.XTENSA_INS_BEQI,
	     cs.XTENSA_INS_BNEI,
	     cs.XTENSA_INS_BGEI,
	     cs.XTENSA_INS_BLTI,
	     cs.XTENSA_INS_BGEUI,
	     cs.XTENSA_INS_BLTUI,
	     cs.XTENSA_INS_BANY,
	     cs.XTENSA_INS_BNONE,
	     cs.XTENSA_INS_BALL,
	     cs.XTENSA_INS_BNALL,
	     cs.XTENSA_INS_BBCI,
	     cs.XTENSA_INS_BBSI,
	     cs.XTENSA_INS_BBC,
	     cs.XTENSA_INS_BBS:
		op.type = OP_TYPE_CJMP
		op.jump = target(instruction, 2)
		op.fail = next
		op.cond = condition_of(instruction.id)
	case cs.XTENSA_INS_J:
		op.type = OP_TYPE_JMP
		op.jump = target(instruction, 0)
		op.fail = next
	case cs.XTENSA_INS_JX:
		op.type = OP_TYPE_RJMP
		op.reg = xtensa_register_name(instruction, 0)
		op.eob = true
	case cs.XTENSA_INS_CALL0, cs.XTENSA_INS_CALL4, cs.XTENSA_INS_CALL8, cs.XTENSA_INS_CALL12:
		op.type = OP_TYPE_CALL
		op.jump = target(instruction, 0) &~ XTENSA_CALL_ALIGNMENT_MASK
		op.fail = next
	case cs.XTENSA_INS_CALLX0, cs.XTENSA_INS_CALLX4, cs.XTENSA_INS_CALLX8, cs.XTENSA_INS_CALLX12:
		op.type = OP_TYPE_RCALL
		op.reg = xtensa_register_name(instruction, 0)
	case:
		if type := type_of(instruction.id); type != OP_TYPE_NULL {
			op.type = type
		}
	}
}

xtensa_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	state := cast(^Capstone)analysis.plugin_data
	if !xtensa_open(state, rz_analysis_get_cpu(analysis), bool(analysis.big_endian)) {
		return -1
	}
	decoded := capstone_disassemble_one(state, data, length, address)
	if decoded == nil {
		return -1
	}
	defer cs.cs_free(decoded, 1)
	op.size = c.int(decoded.size)
	op.id = c.int(decoded.id)
	op.addr = address
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(decoded)
	}
	if decoded.detail == nil {
		return op.size
	}
	instruction := Xtensa_Instruction {
		handle  = state.handle,
		id      = decoded.id,
		size    = decoded.size,
		address = decoded.address,
		bytes   = decoded.bytes[:decoded.size],
		details = &decoded.detail.xtensa,
	}
	fill_values(analysis, op, &instruction)
	classify(op, &instruction)
	if mask & OP_MASK_ESIL != 0 {
		xtensa_append_esil(&op.esil, &instruction)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = xtensa_lift(&instruction)
	}
	return op.size
}
