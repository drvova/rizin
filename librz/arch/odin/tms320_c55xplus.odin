// SPDX-FileCopyrightText: 2013 th0rpe <josediazfer@yahoo.es>
// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-FileCopyrightText: 2014 montekki <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The description, sizes, names and types of the C55x+, its analysis and the IL of both families.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The highest four bits of the first byte are the size of the instruction.
@(rodata, private = "file")
SIZES := [16]u8{2, 2, 1, 1, 3, 3, 3, 3, 4, 4, 4, 5, 5, 5, 6, 7}

c55xplus_instruction_length :: proc "c" (code: [^]u8, length: c.int) -> u8 {
	return SIZES[code[0] >> 4] if length > 0 else 0
}

c55xplus_mnemonic :: proc "c" (id: u16) -> cstring {
	return c55x_instruction_name(id)
}

c55xplus_operation_type :: proc "c" (id: u16) -> u32 {
	#partial switch C55x_Id(id) {
	case .Nop, .Nop_16, .Idle:
		return OP_TYPE_NOP
	case .Retcc:
		return OP_TYPE_CRET
	case .Ret, .Reti:
		return OP_TYPE_RET
	case .Reset, .Trap, .Estop, .Ecopr, .Sim_Trig:
		return OP_TYPE_TRAP
	case .Mov, .Copy, .Round, .Sat, .Circ, .Exp, .Bcnt, .Mant, .Bfxtr, .Bfxpa, .Bclr, .Bset, .Delay:
		return OP_TYPE_MOV
	case .Amov, .Amar, .Asub:
		return OP_TYPE_LEA
	case .Aadd, .Add, .Subadd, .Addsubcc, .Addsub2cc:
		return OP_TYPE_ADD
	case .Mpyk, .Mack, .Mpym, .Macm, .Masm, .Mpy, .Mac, .Mas, .Mpymk, .Macmk, .Sqrm, .Sqam, .Sqsm, .Sqdst, .Lms, .Lmsf, .Firsadd, .Firssub:
		return OP_TYPE_MUL
	case .Xcc, .Xccpart, .Max, .Min, .Maxdiff, .Mindiff, .Dmaxdiff, .Dmindiff, .Cmp:
		return OP_TYPE_CMP
	case .Sub, .Neg, .Abdst, .Subc:
		return OP_TYPE_SUB
	case .And, .Btst, .Btstclr, .Btstnot, .Band, .Btstp, .Btstset:
		return OP_TYPE_AND
	case .Or:
		return OP_TYPE_OR
	case .Xor, .Bnot:
		return OP_TYPE_XOR
	case .Sftl, .Sfts, .Sftsc, .Sftcc:
		return OP_TYPE_SHL
	case .Rpt, .Rptadd, .Rptsub, .Rptb, .Rptblocal, .Rptcc:
		return OP_TYPE_REP
	case .Intr:
		return OP_TYPE_SWI
	case .Swap:
		return OP_TYPE_XCHG
	case .Rol:
		return OP_TYPE_ROL
	case .Ror:
		return OP_TYPE_ROR
	case .Not:
		return OP_TYPE_NOT
	case .Psh, .Pshboth:
		return OP_TYPE_PUSH
	case .Popboth, .Pop:
		return OP_TYPE_POP
	case .Call:
		return OP_TYPE_CALL
	case .Callcc:
		return OP_TYPE_CCALL
	case .B:
		return OP_TYPE_UJMP
	case .Bcc:
		return OP_TYPE_CJMP
	}
	return OP_TYPE_NULL
}

// c55_decode() finds the instructions, see c55_instructions().
@(export)
c55plus_arch_desc: C55_Family = {
	arch             = .C55xplus,
	cpu_name         = "c55x+",
	insn_len         = c55xplus_instruction_length,
	reg_info         = c55xplus_register_info,
	mnemonic         = c55xplus_mnemonic,
	op_type          = c55xplus_operation_type,
	mem              = {addr_unit_log2 = 1, ptr_width = 24},
	cond_exec_prefix = true,
	parallel_prefix  = true,
}

@(export)
tms320_c55x_plus_op :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, buffer: [^]u8, length: c.int, mask: c.uint) -> c.int {
	return c.int(c55_analyse(&c55plus_arch_desc, op, address, buffer[:max(length, 0)] if buffer != nil else nil, mask))
}

// The registers that the IL uses, and nil as the end of the list
@(rodata, private = "file")
C55X_REGISTERS := [58]cstring {
	0 = "ac0",
	1 = "ac1",
	2 = "ac2",
	3 = "ac3",
	4 = "ac4",
	5 = "ac5",
	6 = "ac6",
	7 = "ac7",
	8 = "ar0",
	9 = "ar1",
	10 = "ar2",
	11 = "ar3",
	12 = "ar4",
	13 = "ar5",
	14 = "ar6",
	15 = "ar7",
	16 = "xar0",
	17 = "xar1",
	18 = "xar2",
	19 = "xar3",
	20 = "xar4",
	21 = "xar5",
	22 = "xar6",
	23 = "xar7",
	24 = "t0",
	25 = "t1",
	26 = "t2",
	27 = "t3",
	28 = "sp",
	29 = "ssp",
	30 = "dp",
	31 = "dph",
	32 = "sph",
	33 = "pdp",
	34 = "pc",
	35 = "cdp",
	36 = "cdph",
	37 = "xcdp",
	38 = "csr",
	39 = "rptc",
	40 = "brc0",
	41 = "brc1",
	42 = "brs1",
	43 = "trn0",
	44 = "trn1",
	45 = "bk03",
	46 = "bk47",
	47 = "bkc",
	48 = "bsa01",
	49 = "bsa23",
	50 = "bsa45",
	51 = "bsa67",
	52 = "bsac",
	53 = "st0_55",
	54 = "st1_55",
	55 = "st2_55",
	56 = "st3_55",
}

// The C55x+ has more accumulators and auxiliary registers.
@(rodata, private = "file")
C55XPLUS_REGISTERS := [98]cstring {
	0 = "ac0",
	1 = "ac1",
	2 = "ac2",
	3 = "ac3",
	4 = "ac4",
	5 = "ac5",
	6 = "ac6",
	7 = "ac7",
	8 = "ac8",
	9 = "ac9",
	10 = "ac10",
	11 = "ac11",
	12 = "ac12",
	13 = "ac13",
	14 = "ac14",
	15 = "ac15",
	16 = "ac16",
	17 = "ac17",
	18 = "ac18",
	19 = "ac19",
	20 = "ac20",
	21 = "ac21",
	22 = "ac22",
	23 = "ac23",
	24 = "ac24",
	25 = "ac25",
	26 = "ac26",
	27 = "ac27",
	28 = "ac28",
	29 = "ac29",
	30 = "ac30",
	31 = "ac31",
	32 = "ar0",
	33 = "ar1",
	34 = "ar2",
	35 = "ar3",
	36 = "ar4",
	37 = "ar5",
	38 = "ar6",
	39 = "ar7",
	40 = "ar8",
	41 = "ar9",
	42 = "ar10",
	43 = "ar11",
	44 = "ar12",
	45 = "ar13",
	46 = "ar14",
	47 = "ar15",
	48 = "xar0",
	49 = "xar1",
	50 = "xar2",
	51 = "xar3",
	52 = "xar4",
	53 = "xar5",
	54 = "xar6",
	55 = "xar7",
	56 = "xar8",
	57 = "xar9",
	58 = "xar10",
	59 = "xar11",
	60 = "xar12",
	61 = "xar13",
	62 = "xar14",
	63 = "xar15",
	64 = "t0",
	65 = "t1",
	66 = "t2",
	67 = "t3",
	68 = "sp",
	69 = "ssp",
	70 = "dp",
	71 = "dph",
	72 = "sph",
	73 = "pdp",
	74 = "pc",
	75 = "cdp",
	76 = "cdph",
	77 = "xcdp",
	78 = "csr",
	79 = "rptc",
	80 = "brc0",
	81 = "brc1",
	82 = "brs1",
	83 = "trn0",
	84 = "trn1",
	85 = "bk03",
	86 = "bk47",
	87 = "bkc",
	88 = "bsa01",
	89 = "bsa23",
	90 = "bsa45",
	91 = "bsa67",
	92 = "bsac",
	93 = "st0_55",
	94 = "st1_55",
	95 = "st2_55",
	96 = "st3_55",
}

@(export)
tms320_c55x_plus_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(24, false, 24)
	if config == nil {
		return nil
	}
	cpu := rz_analysis_get_cpu(analysis)
	is_plus := cpu != nil && util.rz_str_casecmp(cpu, "c55x+") == 0
	config.reg_bindings = raw_data(C55XPLUS_REGISTERS[:]) if is_plus else raw_data(C55X_REGISTERS[:])
	return config
}
