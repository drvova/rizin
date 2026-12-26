// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL lifter of the TMS320C5x. The C2x has most of its instructions, see
// c2x_lift(). Without IL are: conditional calls and returns, block moves, the logic
// unit for memory, accesses to memory-mapped registers and the instructions which
// repeat others. Delayed branches are lifted like the others.
package rz_arch

import il "rz:il/odin"

// The instruction of the C2x with the same effect.
@(private = "file")
equivalent :: proc "contextless" (id: u16) -> u16 {
	if id < u16(min(C5x_Id)) {
		return id
	}
	#partial switch C5x_Id(id) {
	case .Lacc:
		return u16(C2x_Id.Lac)
	case .Bd:
		return u16(C2x_Id.B)
	case .Calld:
		return u16(C2x_Id.Call)
	case .Banzd:
		return u16(C2x_Id.Banz)
	case .Baccd:
		return u16(C2x_Id.Bacc)
	case .Calad:
		return u16(C2x_Id.Cala)
	case .Rete, .Reti, .Retd:
		return u16(C2x_Id.Ret)
	}
	return u16(C2x_Id.Invalid)
}

// The variable of a control bit, or nil if the bit is not modelled.
@(private = "file")
control_bit_variable :: proc "contextless" (name: cstring) -> cstring {
	switch name {
	case "ovm":
		return "ovm"
	case "sxm":
		return "sxm"
	case "tc":
		return "tc"
	case "carry":
		return "c"
	}
	return nil
}

c5x_lift :: proc "c" (instruction: ^C55_Instruction, address: u64) -> ^il.Effect {
	if id := equivalent(instruction.id); id != u16(C2x_Id.Invalid) {
		shared := instruction^
		shared.id = id
		return c2x_lift(&shared, address)
	}
	operand := &instruction.ops[0]
	#partial switch id := C5x_Id(instruction.id); id {
	case .Lacl:
		if operand.kind == .Imm {
			return il_setg("acc", il_un(32, operand.imm & 0xff))
		}
		return il_setg("acc", il_unsigned(32, c2x_read_memory(operand))) if operand.amode == .Direct else nil
	case .Splk:
		value := instruction.ops[instruction.n_ops - 1].imm & 0xffff
		return c2x_write_memory(operand, il_u16(value)) if operand.amode == .Direct else nil
	case .Lacb:
		return il_setg("acc", il_varg("accb"))
	case .Sacb:
		return il_setg("accb", il_varg("acc"))
	case .Exar:
		return il_seq(il_setl("t", il_varg("acc")), il_setg("acc", il_varg("accb")), il_setg("accb", il_varl("t")))
	case .Andb:
		return il_setg("acc", il_logand(il_varg("acc"), il_varg("accb")))
	case .Orb:
		return il_setg("acc", il_logor(il_varg("acc"), il_varg("accb")))
	case .Xorb:
		return il_setg("acc", il_logxor(il_varg("acc"), il_varg("accb")))
	case .Zap:
		return il_seq(il_setg("acc", il_un(32, 0)), il_setg("p", il_un(32, 0)))
	case .Zpr:
		return il_setg("p", il_un(32, 0))
	case .Setc, .Clrc:
		if variable := control_bit_variable(operand.raw); variable != nil {
			return il_setg(variable, il_true() if id == .Setc else il_false())
		}
	}
	return nil
}

// The last element is nil and ends the list.
@(rodata, private = "file")
REGISTERS := [42]cstring {
	0  = "acc",
	1  = "accb",
	2  = "t",
	3  = "treg1",
	4  = "treg2",
	5  = "p",
	6  = "ar0",
	7  = "ar1",
	8  = "ar2",
	9  = "ar3",
	10 = "ar4",
	11 = "ar5",
	12 = "ar6",
	13 = "ar7",
	14 = "arp",
	15 = "dp",
	16 = "st0",
	17 = "st1",
	18 = "pmst",
	19 = "indx",
	20 = "arcr",
	21 = "cbsr1",
	22 = "cber1",
	23 = "cbsr2",
	24 = "cber2",
	25 = "brcr",
	26 = "pasr",
	27 = "paer",
	28 = "bmar",
	29 = "dbmr",
	30 = "greg",
	31 = "pc",
	32 = "sp",
	33 = "c",
	34 = "ov",
	35 = "tc",
	36 = "ovm",
	37 = "sxm",
	38 = "pm",
	39 = "arb",
	40 = "rptc",
}

// The program counter has 16 bits, so that it only reaches the lower half of the code.
tms320_c5x_il_config :: proc "contextless" () -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(16, true, 24)
	if config != nil {
		config.reg_bindings = raw_data(REGISTERS[:])
	}
	return config
}
