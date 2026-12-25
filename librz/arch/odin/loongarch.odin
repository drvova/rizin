// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Loongson LoongArch.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
REGISTER_ALIASES :: "=PC	pc\n" +
	"=SP	sp\n" +
	"=BP	fp\n" +
	"=SN	a0\n" +
	"=A0	a0\n" +
	"=A1	a1\n" +
	"=A2	a2\n" +
	"=A3	a3\n" +
	"=A4	a4\n" +
	"=A5	a5\n" +
	"=A6	a6\n" +
	"=A7	a7\n" +
	"=R0    a0\n" +
	"=R1    a1\n"

// The registers after `zero` in the order of the profile, see
// https://loongson.github.io/LoongArch-Documentation/LoongArch-ELF-ABI-EN.html
@(rodata, private = "file")
REGISTERS := [?]cstring {
	"ra",
	"tp",
	"sp",
	"a0",
	"a1",
	"a2",
	"a3",
	"a4",
	"a5",
	"a6",
	"a7",
	"t0",
	"t1",
	"t2",
	"t3",
	"t4",
	"t5",
	"t6",
	"t7",
	"t8",
	"u0",
	"fp",
	"s0",
	"s1",
	"s2",
	"s3",
	"s4",
	"s5",
	"s6",
	"s7",
	"s8",
	"orig_a0",
	"pc",
}

// addi.d sp, sp, -N
@(rodata, private = "file")
PRELUDE := [4]u8{0x63, 0x00, 0xe0, 0x02}
@(rodata, private = "file")
PRELUDE_MASK := [4]u8{0xff, 0x03, 0xe0, 0xff}

@(private = "file")
open :: proc "contextless" (state: ^Capstone, bits: c.int, big_endian: bool) -> bool {
	mode: cs.cs_mode = cs.CS_MODE_LOONGARCH64 if bits == 64 else cs.CS_MODE_LOONGARCH32
	if big_endian {
		mode |= cs.CS_MODE_BIG_ENDIAN
	}
	if state.handle != 0 && state.mode == mode {
		return true
	}
	if state.handle != 0 {
		cs.cs_close(&state.handle)
	}
	state.mode = mode
	// Capstone refuses the big endian mode.
	if err := cs.cs_open(cs.CS_ARCH_LOONGARCH, mode, &state.handle); err != cs.CS_ERR_OK {
		state.handle = 0
		text := cs.cs_strerror(err)
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed on cs_open() with error returned: %u: %s\n", err, text)
		return false
	}
	cs.cs_option(state.handle, cs.CS_OPT_DETAIL, cs.CS_OPT_ON)
	cs.cs_option(state.handle, cs.CS_OPT_SYNTAX, cs.CS_OPT_SYNTAX_NO_DOLLAR)
	return true
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	if data == nil || state == nil || !open(state, a.bits, a.big_endian != 0) {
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
	return op.size
}

@(private = "file")
fill_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, handle: cs.csh, details: ^cs.cs_loongarch) {
	source_count := 0
	for &operand in details.operands[:details.op_count] {
		is_read := operand.access & cs.CS_AC_READ != 0
		is_written := operand.access & cs.CS_AC_WRITE != 0
		// The atomic instructions write a register and the memory, dst is the register.
		is_destination := is_written && op.dst == nil
		if !is_read && !is_destination {
			continue
		}
		value := rz_analysis_value_new()
		switch operand.type {
		case cs.LOONGARCH_OP_IMM:
			value.type = .Imm
			value.imm = operand.imm
		case cs.LOONGARCH_OP_REG:
			value.type = .Reg
			value.reg = regs.rz_reg_get(analysis.reg, cs.cs_reg_name(handle, operand.reg), c.int(regs.Register_Type.Any))
		case:
			value.type = .Unk
		}
		if is_read {
			value.access |= ACC_R
			op.src[source_count] = value
			source_count += 1
		}
		if is_written {
			value.access |= ACC_W
		}
		if is_destination {
			op.dst = cast(^Analysis_Value)util.rz_mem_dup(value, size_of(Analysis_Value)) if is_read else value
		}
	}
}

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, details: ^cs.cs_loongarch) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.LOONGARCH_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "type", "mem")
			if op.mem.base != cs.LOONGARCH_REG_INVALID {
				util.rz_structured_data_map_add_string(operand, "base", cs.cs_reg_name(handle, op.mem.base))
			}
			util.rz_structured_data_map_add_signed(operand, "disp", op.mem.disp)
		case cs.LOONGARCH_OP_REG:
			util.rz_structured_data_map_add_string(operand, "type", "reg")
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.LOONGARCH_OP_IMM:
			util.rz_structured_data_map_add_string(operand, "type", "imm")
			util.rz_structured_data_map_add_signed(operand, "value", op.imm)
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}

// Sets the type, the targets and the value of the op, whose address and size are known.
@(private = "file")
classify :: proc "contextless" (op: ^Analysis_Op, id: u32, details: ^cs.cs_loongarch) {
	immediate :: proc "contextless" (details: ^cs.cs_loongarch, index: u8) -> u64 {
		if index >= details.op_count || details.operands[index].type != cs.LOONGARCH_OP_IMM {
			return 0
		}
		return u64(details.operands[index].imm)
	}
	next := op.addr + u64(op.size)
	op.type = OP_TYPE_UNK
	switch id {
	case cs.LOONGARCH_INS_B:
		op.type = OP_TYPE_JMP
		op.jump = immediate(details, 0)
	case cs.LOONGARCH_INS_BL:
		op.type = OP_TYPE_CALL
		op.jump = immediate(details, 0)
		op.fail = next
	case cs.LOONGARCH_INS_BGE,
	     cs.LOONGARCH_INS_BGEU,
	     cs.LOONGARCH_INS_BLT,
	     cs.LOONGARCH_INS_BLTU,
	     cs.LOONGARCH_INS_BEQ,
	     cs.LOONGARCH_INS_BNE:
		op.type = OP_TYPE_CJMP
		op.jump = immediate(details, 2)
		op.fail = next
	case cs.LOONGARCH_INS_BCEQZ,
	     cs.LOONGARCH_INS_BCNEZ,
	     cs.LOONGARCH_INS_BEQZ,
	     cs.LOONGARCH_INS_BNEZ:
		op.type = OP_TYPE_CJMP
		op.jump = immediate(details, 1)
		op.fail = next
	case cs.LOONGARCH_INS_CALL36, cs.LOONGARCH_INS_TAIL36:
		op.type = OP_TYPE_RCALL
		op.fail = next
	case cs.LOONGARCH_INS_JIRL:
		link := details.operands[0]
		if details.op_count < 1 {
			// ret
			op.type = OP_TYPE_RET
			op.stackop = .Get
			op.stackptr = i64(op.size)
			op.fail = next
		} else if details.op_count < 3 || (link.type == cs.LOONGARCH_OP_REG && link.reg == cs.LOONGARCH_REG_R0) {
			// jr, or jirl without a link register
			op.type = OP_TYPE_RJMP
		} else {
			op.type = OP_TYPE_RCALL
			op.fail = next
		}
	case cs.LOONGARCH_INS_JISCR0, cs.LOONGARCH_INS_JISCR1:
		// The target is relative to a scratch register.
		op.type = OP_TYPE_RJMP
		op.val = u64(u32(immediate(details, 0)))
	case cs.LOONGARCH_INS_LI_D,
	     cs.LOONGARCH_INS_LI_W:
		op.type = OP_TYPE_LEA
		op.val = immediate(details, 1)
	case cs.LOONGARCH_INS_PCADDI:
		op.type = OP_TYPE_LEA
		op.val = op.addr + immediate(details, 1) << 2
	case cs.LOONGARCH_INS_PCADDU12I:
		op.type = OP_TYPE_LEA
		op.val = op.addr + immediate(details, 1) << 12
	case cs.LOONGARCH_INS_PCADDU18I:
		op.type = OP_TYPE_LEA
		op.val = op.addr + immediate(details, 1) << 18
	case cs.LOONGARCH_INS_PCALAU12I:
		op.type = OP_TYPE_LEA
		op.val = (op.addr + immediate(details, 1) << 12) &~ 0xfff
	case cs.LOONGARCH_INS_ADDI_D,
	     cs.LOONGARCH_INS_ADDI_W,
	     cs.LOONGARCH_INS_ADDU12I_D,
	     cs.LOONGARCH_INS_ADDU12I_W,
	     cs.LOONGARCH_INS_ADDU16I_D,
	     cs.LOONGARCH_INS_LU52I_D:
		op.type = OP_TYPE_ADD
		op.val = immediate(details, 2)
	case cs.LOONGARCH_INS_ADC_B,
	     cs.LOONGARCH_INS_ADC_D,
	     cs.LOONGARCH_INS_ADC_H,
	     cs.LOONGARCH_INS_ADC_W,
	     cs.LOONGARCH_INS_ADD_D,
	     cs.LOONGARCH_INS_ADD_W:
		op.type = OP_TYPE_ADD
	case cs.LOONGARCH_INS_SUB_D,
	     cs.LOONGARCH_INS_SUB_W:
		op.type = OP_TYPE_SUB
	case cs.LOONGARCH_INS_MULH_D,
	     cs.LOONGARCH_INS_MULH_DU,
	     cs.LOONGARCH_INS_MULH_W,
	     cs.LOONGARCH_INS_MULH_WU,
	     cs.LOONGARCH_INS_MULW_D_W,
	     cs.LOONGARCH_INS_MULW_D_WU,
	     cs.LOONGARCH_INS_MUL_D,
	     cs.LOONGARCH_INS_MUL_W:
		op.type = OP_TYPE_MUL
	case cs.LOONGARCH_INS_DIV_D,
	     cs.LOONGARCH_INS_DIV_DU,
	     cs.LOONGARCH_INS_DIV_W,
	     cs.LOONGARCH_INS_DIV_WU:
		op.type = OP_TYPE_DIV
	case cs.LOONGARCH_INS_MOD_D,
	     cs.LOONGARCH_INS_MOD_DU,
	     cs.LOONGARCH_INS_MOD_W,
	     cs.LOONGARCH_INS_MOD_WU:
		op.type = OP_TYPE_MOD
	case cs.LOONGARCH_INS_AND,
	     cs.LOONGARCH_INS_ANDI,
	     cs.LOONGARCH_INS_ANDN:
		op.type = OP_TYPE_AND
	case cs.LOONGARCH_INS_OR,
	     cs.LOONGARCH_INS_ORI,
	     cs.LOONGARCH_INS_ORN:
		op.type = OP_TYPE_OR
	case cs.LOONGARCH_INS_NOR:
		op.type = OP_TYPE_NOR
	case cs.LOONGARCH_INS_XOR,
	     cs.LOONGARCH_INS_XORI:
		op.type = OP_TYPE_XOR
	case cs.LOONGARCH_INS_LU12I_W,
	     cs.LOONGARCH_INS_LU32I_D:
		op.type = OP_TYPE_MOV
		op.val = immediate(details, 1)
	case cs.LOONGARCH_INS_MOVCF2FR,
	     cs.LOONGARCH_INS_MOVCF2GR,
	     cs.LOONGARCH_INS_MOVFCSR2GR,
	     cs.LOONGARCH_INS_MOVFR2CF,
	     cs.LOONGARCH_INS_MOVFR2GR_D,
	     cs.LOONGARCH_INS_MOVFR2GR_S,
	     cs.LOONGARCH_INS_MOVFRH2GR_S,
	     cs.LOONGARCH_INS_MOVGR2CF,
	     cs.LOONGARCH_INS_MOVGR2FCSR,
	     cs.LOONGARCH_INS_MOVGR2FRH_W,
	     cs.LOONGARCH_INS_MOVGR2FR_D,
	     cs.LOONGARCH_INS_MOVGR2FR_W,
	     cs.LOONGARCH_INS_MOVGR2SCR,
	     cs.LOONGARCH_INS_MOVSCR2GR:
		op.type = OP_TYPE_MOV
	case cs.LOONGARCH_INS_LDDIR,
	     cs.LOONGARCH_INS_LDGT_B,
	     cs.LOONGARCH_INS_LDGT_D,
	     cs.LOONGARCH_INS_LDGT_H,
	     cs.LOONGARCH_INS_LDGT_W,
	     cs.LOONGARCH_INS_LDLE_B,
	     cs.LOONGARCH_INS_LDLE_D,
	     cs.LOONGARCH_INS_LDLE_H,
	     cs.LOONGARCH_INS_LDLE_W,
	     cs.LOONGARCH_INS_LDL_D,
	     cs.LOONGARCH_INS_LDL_W,
	     cs.LOONGARCH_INS_LDPTE,
	     cs.LOONGARCH_INS_LDPTR_D,
	     cs.LOONGARCH_INS_LDPTR_W,
	     cs.LOONGARCH_INS_LDR_D,
	     cs.LOONGARCH_INS_LDR_W,
	     cs.LOONGARCH_INS_LDX_B,
	     cs.LOONGARCH_INS_LDX_BU,
	     cs.LOONGARCH_INS_LDX_D,
	     cs.LOONGARCH_INS_LDX_H,
	     cs.LOONGARCH_INS_LDX_HU,
	     cs.LOONGARCH_INS_LDX_W,
	     cs.LOONGARCH_INS_LDX_WU,
	     cs.LOONGARCH_INS_LD_B,
	     cs.LOONGARCH_INS_LD_BU,
	     cs.LOONGARCH_INS_LD_D,
	     cs.LOONGARCH_INS_LD_H,
	     cs.LOONGARCH_INS_LD_HU,
	     cs.LOONGARCH_INS_LD_W,
	     cs.LOONGARCH_INS_LD_WU:
		op.type = OP_TYPE_LOAD
	case cs.LOONGARCH_INS_STGT_B,
	     cs.LOONGARCH_INS_STGT_D,
	     cs.LOONGARCH_INS_STGT_H,
	     cs.LOONGARCH_INS_STGT_W,
	     cs.LOONGARCH_INS_STLE_B,
	     cs.LOONGARCH_INS_STLE_D,
	     cs.LOONGARCH_INS_STLE_H,
	     cs.LOONGARCH_INS_STLE_W,
	     cs.LOONGARCH_INS_STL_D,
	     cs.LOONGARCH_INS_STL_W,
	     cs.LOONGARCH_INS_STPTR_D,
	     cs.LOONGARCH_INS_STPTR_W,
	     cs.LOONGARCH_INS_STR_D,
	     cs.LOONGARCH_INS_STR_W,
	     cs.LOONGARCH_INS_STX_B,
	     cs.LOONGARCH_INS_STX_D,
	     cs.LOONGARCH_INS_STX_H,
	     cs.LOONGARCH_INS_STX_W,
	     cs.LOONGARCH_INS_ST_B,
	     cs.LOONGARCH_INS_ST_D,
	     cs.LOONGARCH_INS_ST_H,
	     cs.LOONGARCH_INS_ST_W:
		op.type = OP_TYPE_STORE
	}
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if data == nil || length < 1 {
		return -1
	}
	state := cast(^Capstone)analysis.plugin_data
	if !open(state, analysis.bits, bool(analysis.big_endian)) {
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
	if instruction.detail == nil {
		op.type = OP_TYPE_UNK
		return op.size
	}
	details := &instruction.detail.loongarch
	classify(op, instruction.id, details)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, details)
	}
	if mask & OP_MASK_VAL != 0 {
		fill_values(analysis, op, state.handle, details)
	}
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	bits: c.int = 64 if analysis.bits == 64 else 32
	profile := util.rz_strbuf_new(REGISTER_ALIASES)
	util.rz_strbuf_appendf(profile, "gpr	zero	.%d	?	0\n", bits)
	for name, i in REGISTERS {
		util.rz_strbuf_appendf(profile, "gpr	%s	.%d	%d	0\n", name, bits, c.int(i + 1) * bits / 8)
	}
	return cstring(util.rz_strbuf_drain(profile))
}

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	list := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	keyword := search.rz_search_keyword_new(raw_data(PRELUDE[:]), len(PRELUDE), raw_data(PRELUDE_MASK[:]), len(PRELUDE_MASK), nil)
	util.rz_list_append(list, keyword)
	return list
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size:
		return 4
	}
	return -1
}

@(export)
rz_asm_plugin_loongarch_cs: Asm_Plugin = {
	name        = "loongarch",
	desc        = "Loongson LoongArch disassembler",
	license     = "LGPL3",
	arch        = "loongarch",
	bits        = 32 | 64,
	endian      = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
	init        = capstone_init,
	fini        = capstone_fini,
}

@(export)
rz_analysis_plugin_loongarch_cs: Analysis_Plugin = {
	name            = "loongarch",
	desc            = "Capstone LoongArch analysis plugin",
	license         = "LGPL3",
	arch            = "loongarch",
	bits            = 32 | 64,
	get_reg_profile = get_register_profile,
	preludes        = get_preludes,
	archinfo        = get_architecture_info,
	op              = analyze,
	init            = capstone_init,
	fini            = capstone_fini,
}
