// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the instructions of the TMS320C28x like dis2000 of TI, in lower case.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(rodata)
C28X_REGISTER_NAMES := [C28x_Register]cstring {
	.None = "",
	.Acc = "acc",
	.Ah = "ah",
	.Al = "al",
	.P = "p",
	.Ph = "ph",
	.Pl = "pl",
	.Xt = "xt",
	.T = "t",
	.Tl = "tl",
	.Xar0 = "xar0",
	.Xar1 = "xar1",
	.Xar2 = "xar2",
	.Xar3 = "xar3",
	.Xar4 = "xar4",
	.Xar5 = "xar5",
	.Xar6 = "xar6",
	.Xar7 = "xar7",
	.Ar0 = "ar0",
	.Ar1 = "ar1",
	.Ar2 = "ar2",
	.Ar3 = "ar3",
	.Ar4 = "ar4",
	.Ar5 = "ar5",
	.Ar6 = "ar6",
	.Ar7 = "ar7",
	.Sp = "sp",
	.Dp = "dp",
	.Pc = "pc",
	.Rpc = "rpc",
	.St0 = "st0",
	.St1 = "st1",
	.Ier = "ier",
	.Ifr = "ifr",
	.Dbgier = "dbgier",
	.Ovc = "ovc",
	.Vr0 = "vr0",
	.Vr1 = "vr1",
	.Vr2 = "vr2",
	.Vr3 = "vr3",
	.Vr4 = "vr4",
	.Vr5 = "vr5",
	.Vr6 = "vr6",
	.Vr7 = "vr7",
	.Vr8 = "vr8",
	.Vt0 = "vt0",
	.Vt1 = "vt1",
	.Pm = "pm",
	.Arp = "arp",
	.Acc_P = "acc:p",
	.Ar1_Ar0 = "ar1:ar0",
	.Ar3_Ar2 = "ar3:ar2",
	.Ar5_Ar4 = "ar5:ar4",
	.Ar1h_Ar0h = "ar1h:ar0h",
	.Dp_St1 = "dp:st1",
	.T_St0 = "t:st0",
	.Amode = "amode",
	.Objmode = "objmode",
	.M0m1map = "m0m1map",
	.Xf = "xf",
	.Nmi = "nmi",
	.Emuint = "emuint",
	.R0h = "r0h",
	.R1h = "r1h",
	.R2h = "r2h",
	.R3h = "r3h",
	.R4h = "r4h",
	.R5h = "r5h",
	.R6h = "r6h",
	.R7h = "r7h",
	.Stf = "stf",
	.Rb = "rb",
	.R0l = "r0l",
	.R1l = "r1l",
	.R2l = "r2l",
	.R3l = "r3l",
	.R4l = "r4l",
	.R5l = "r5l",
	.R6l = "r6l",
	.R7l = "r7l",
	.R0 = "r0",
	.R1 = "r1",
	.R2 = "r2",
	.R3 = "r3",
	.R4 = "r4",
	.R5 = "r5",
	.R6 = "r6",
	.R7 = "r7",
	.R1h_R0h = "r1h:r0h",
	.R2h_R4h = "r2h:r4h",
	.R3h_R5h = "r3h:r5h",
	.Vcrc = "vcrc",
	.Vstatus = "vstatus",
	.Vcrcpoly = "vcrcpoly",
	.Vcrcdsize = "vcrcdsize",
	.Vcrcpsize = "vcrcpsize",
	.Vcrcsize = "vcrcsize",
}

@(rodata)
C28X_CONDITION_NAMES := [16]cstring {
	"neq", "eq", "gt", "geq", "lt", "leq", "hi", "his",
	"lo", "los", "nov", "ov", "ntc", "tc", "nbio", "unc",
}

// The FPU tests STF instead of ST0. The codes 6 to 9 are reserved.
@(rodata)
C28X_FPU_CONDITION_NAMES := [16]cstring {
	"neq", "eq", "gt", "geq", "lt", "leq", "", "",
	"", "", "tf", "ntf", "lu", "lv", "unc", "uncf",
}

@(rodata, private = "file")
INTERRUPT_NAMES := [16]cstring {
	"int1", "int2", "int3", "int4", "int5", "int6", "int7", "int8",
	"int9", "int10", "int11", "int12", "int13", "int14", "dlogint", "rtosint",
}

// The bits of ST0 and ST1 which SETC and CLRC name, from the lowest one on.
@(rodata, private = "file")
MODE_BIT_NAMES := [8]cstring{"sxm", "ovm", "tc", "c", "intm", "dbgm", "page0", "vmap"}

// MOVST0 and SETFLG number the flags of STF in different orders.
@(rodata, private = "file")
MOVST0_NAMES := [8]cstring{"lvf", "luf", "nf", "ni", "zf", "zi", "ci", "tf"}

@(rodata, private = "file")
SETFLG_NAMES := [11]cstring{"lvf", "luf", "nf", "zf", "ni", "zi", "tf", "rndq16", "rndq32", "rndf32", "rndf64"}

@(private = "file")
append_location :: proc "contextless" (text: ^util.String_Buffer, operand: ^C28x_Operand) {
	n := c.int(operand.arn)
	offset := c.int(operand.off)
	switch operand.mode {
	case .None:
		util.rz_strbuf_append(text, "?")
	case .Dp:
		util.rz_strbuf_appendf(text, "@0x%02x", offset)
	case .Sp:
		util.rz_strbuf_appendf(text, "*-sp[%d]", offset)
	case .Sp_Postinc:
		util.rz_strbuf_append(text, "*sp++")
	case .Sp_Predec:
		util.rz_strbuf_append(text, "*--sp")
	case .Xar_None:
		util.rz_strbuf_appendf(text, "*xar%d", n)
	case .Xar_Postinc:
		util.rz_strbuf_appendf(text, "*xar%d++", n)
	case .Xar_Postdec:
		util.rz_strbuf_appendf(text, "*xar%d--", n)
	case .Xar_Mod_Inc:
		util.rz_strbuf_appendf(text, "xar%d++", n)
	case .Xar_Mod_Dec:
		util.rz_strbuf_appendf(text, "xar%d--", n)
	case .Xar_Predec:
		util.rz_strbuf_appendf(text, "*--xar%d", n)
	case .Xar_Ar0:
		util.rz_strbuf_appendf(text, "*+xar%d[ar0]", n)
	case .Xar_Ar1:
		util.rz_strbuf_appendf(text, "*+xar%d[ar1]", n)
	case .Xar_Imm:
		util.rz_strbuf_appendf(text, "*+xar%d[%d]", n, offset)
	case .Arp:
		util.rz_strbuf_append(text, "*")
	case .Arp_Postinc:
		util.rz_strbuf_append(text, "*++")
	case .Arp_Postdec:
		util.rz_strbuf_append(text, "*--")
	case .Arp_Idx_Inc:
		util.rz_strbuf_append(text, "*0++")
	case .Arp_Idx_Dec:
		util.rz_strbuf_append(text, "*0--")
	case .Arp_Br_Inc:
		util.rz_strbuf_append(text, "*br0++")
	case .Arp_Br_Dec:
		util.rz_strbuf_append(text, "*br0--")
	case .Arp_Set:
		util.rz_strbuf_appendf(text, "*arp%d", n)
	case .Circ:
		util.rz_strbuf_append(text, "*ar6%++")
	case .Reg:
		util.rz_strbuf_appendf(text, "@%s", C28X_REGISTER_NAMES[operand.reg])
	}
}

// The names of the set bits, or #0, which the assembler also accepts.
@(private = "file")
append_bits :: proc "contextless" (text: ^util.String_Buffer, set: u32, names: []cstring, separator: cstring) {
	if set == 0 {
		util.rz_strbuf_append(text, "#0")
		return
	}
	before: cstring = ""
	for name, bit in names {
		if set & (1 << uint(bit)) != 0 {
			util.rz_strbuf_appendf(text, "%s%s", before, name)
			before = separator
		}
	}
}

@(private = "file")
append_flag_values :: proc "contextless" (text: ^util.String_Buffer, operand: ^C28x_Operand) {
	before: cstring = ""
	for name, bit in SETFLG_NAMES {
		if operand.mask & (1 << uint(bit)) != 0 {
			util.rz_strbuf_appendf(text, "%s%s=%u", before, name, u32(operand.imm >> uint(bit)) & 1)
			before = ","
		}
	}
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, operand: ^C28x_Operand) {
	value := operand.imm
	register := C28X_REGISTER_NAMES[operand.reg]
	#partial switch operand.kind {
	case .Reg_Low:
		util.rz_strbuf_appendf(text, "%sl", register)
	case .Reg_High:
		util.rz_strbuf_appendf(text, "%sh", register)
	case .Reg:
		if operand.reg == .Arp {
			util.rz_strbuf_appendf(text, "arp%d", c.int(value))
			return
		}
		util.rz_strbuf_append(text, register)
		switch operand.byte_sel {
		case 1:
			util.rz_strbuf_append(text, ".lsb")
		case 2:
			util.rz_strbuf_append(text, ".msb")
		}
	case .Vsmpair:
		util.rz_strbuf_appendf(text, "vsm%u:vsm%u", u32(value) * 2 + 1, u32(value) * 2)
	case .Mem:
		append_location(text, operand)
	case .Imm:
		if operand.is_signed && value < 0 {
			util.rz_strbuf_appendf(text, "#-0x%llx", -value)
		} else {
			util.rz_strbuf_appendf(text, "#0x%llx", value)
		}
	case .Immdec:
		util.rz_strbuf_appendf(text, "#%u", u32(value))
	case .Shift:
		util.rz_strbuf_appendf(text, "<< #%d", c.int(value))
	case .Intr:
		util.rz_strbuf_append(text, INTERRUPT_NAMES[value & 0xf])
	case .Cond:
		util.rz_strbuf_append(text, C28X_CONDITION_NAMES[value & 0xf])
	case .Fcond:
		util.rz_strbuf_append(text, C28X_FPU_CONDITION_NAMES[value & 0xf])
	case .Fflags:
		append_bits(text, u32(value), MOVST0_NAMES[:], ",")
	case .Fsetflg:
		append_flag_values(text, operand)
	case .Fzero:
		util.rz_strbuf_append(text, "#0.0")
	case .Pcrel, .Pma:
		util.rz_strbuf_appendf(text, "0x%llx", value)
	// dis2000 also tells a program address which is read as data from the target of
	// a branch.
	case .Pma_Ind, .Port:
		util.rz_strbuf_appendf(text, "*(0x%llx)", value)
	case .Pma_Dp:
		util.rz_strbuf_appendf(text, "0:0x%llx", value)
	case .Dma:
		util.rz_strbuf_appendf(text, "*(0:0x%llx)", value)
	case .Mode:
		append_bits(text, u32(value), MODE_BIT_NAMES[:], "|")
	case:
		util.rz_strbuf_append(text, "?")
	}
}

// "ACC,loc16 << T" shifts by T, but MOV loc16,T only moves it. "ACC,P << PM"
// shifts P by the product shift mode.
@(private = "file")
is_shift_by_register :: proc "contextless" (instruction: ^C28x_Instruction, number: int) -> bool {
	target, source, count := instruction.ops[0], instruction.ops[1], instruction.ops[2]
	if number != 2 || count.kind != .Reg || target.kind != .Reg || target.reg != .Acc {
		return false
	}
	return count.reg == .T && source.kind == .Mem || count.reg == .Pm && source.kind == .Reg && source.reg == .P
}

// TI writes a NOP whose location changes no register without it.
@(private = "file")
is_bare_nop :: proc "contextless" (instruction: ^C28x_Instruction) -> bool {
	location := instruction.ops[0]
	return instruction.id == .Nop && instruction.nops == 1 && location.kind == .Mem && location.mode == .Dp && location.off == 0
}

// The targets of branches are absolute already, so the address is not needed.
@(export)
c28x_format :: proc "c" (instruction: ^C28x_Instruction, address: u64) -> cstring {
	if !util.precondition(instruction != nil) {
		return nil
	}
	text: util.String_Buffer
	util.rz_strbuf_append(&text, instruction.mnemonic)
	count := 0 if is_bare_nop(instruction) else int(instruction.nops)
	starts_half := false
	for i in 0 ..< count {
		operand := &instruction.ops[i]
		#partial switch operand.kind {
		case .None:
			// A reserved register number: dis2000 also drops the operand.
			continue
		case .Shift:
			// The first or second operand of a shift is its count. After that a shift
			// belongs to the operand before it, and a zero is not written.
			if i <= 1 {
				util.rz_strbuf_appendf(&text, ", %d", c.int(operand.imm))
			} else if operand.imm != 0 {
				util.rz_strbuf_append(&text, " ")
				append_operand(&text, operand)
			}
			continue
		case .Vshl:
			util.rz_strbuf_appendf(&text, " << #%u", u32(operand.imm))
			continue
		case .Vshr:
			util.rz_strbuf_appendf(&text, " >> #%u", u32(operand.imm))
			continue
		case .Immcolon:
			util.rz_strbuf_appendf(&text, ":#%u", u32(operand.imm))
			continue
		case .Par:
			util.rz_strbuf_appendf(&text, " || %s", C28X_MNEMONICS[C28x_Instruction_Id(operand.imm)])
			starts_half = true
			continue
		}
		if is_shift_by_register(instruction, i) {
			util.rz_strbuf_appendf(&text, " << %s", C28X_REGISTER_NAMES[operand.reg])
			continue
		}
		util.rz_strbuf_append(&text, " " if i == 0 || starts_half else ", ")
		starts_half = false
		append_operand(&text, operand)
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}
