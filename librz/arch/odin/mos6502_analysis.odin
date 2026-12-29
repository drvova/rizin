// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2019-2020 riq <ricardoquesada@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the MOS 6502. The decimal mode is the one of the NMOS version.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(rodata, private = "file")
TYPES := [Mos6502_Operation]u32 {
	.Adc  = OP_TYPE_ADD,
	.And  = OP_TYPE_AND,
	.Asl  = OP_TYPE_SHL,
	.Bcc  = OP_TYPE_CJMP,
	.Bcs  = OP_TYPE_CJMP,
	.Beq  = OP_TYPE_CJMP,
	.Bit  = OP_TYPE_MOV,
	.Bmi  = OP_TYPE_CJMP,
	.Bne  = OP_TYPE_CJMP,
	.Bpl  = OP_TYPE_CJMP,
	.Brk  = OP_TYPE_SWI,
	.Bvc  = OP_TYPE_CJMP,
	.Bvs  = OP_TYPE_CJMP,
	.Clc  = OP_TYPE_NOP,
	.Cld  = OP_TYPE_NOP,
	.Cli  = OP_TYPE_NOP,
	.Clv  = OP_TYPE_NOP,
	.Cmp  = OP_TYPE_CMP,
	.Cpx  = OP_TYPE_CMP,
	.Cpy  = OP_TYPE_CMP,
	.Dec  = OP_TYPE_STORE,
	.Dex  = OP_TYPE_STORE,
	.Dey  = OP_TYPE_STORE,
	.Eor  = OP_TYPE_XOR,
	.Inc  = OP_TYPE_STORE,
	.Inx  = OP_TYPE_STORE,
	.Iny  = OP_TYPE_STORE,
	.Jmp  = OP_TYPE_JMP,
	.Jsr  = OP_TYPE_CALL,
	.Lda  = OP_TYPE_LOAD,
	.Ldx  = OP_TYPE_LOAD,
	.Ldy  = OP_TYPE_LOAD,
	.Lsr  = OP_TYPE_SHR,
	.Ora  = OP_TYPE_OR,
	.Pha  = OP_TYPE_PUSH,
	.Php  = OP_TYPE_PUSH,
	.Pla  = OP_TYPE_POP,
	.Plp  = OP_TYPE_POP,
	.Rol  = OP_TYPE_ROL,
	.Ror  = OP_TYPE_ROR,
	.Rti  = OP_TYPE_RET,
	.Rts  = OP_TYPE_RET,
	.Sbc  = OP_TYPE_SUB,
	.Sec  = OP_TYPE_NOP,
	.Sed  = OP_TYPE_NOP,
	.Sei  = OP_TYPE_NOP,
	.Sta  = OP_TYPE_STORE,
	.Stx  = OP_TYPE_STORE,
	.Sty  = OP_TYPE_STORE,
	.Tax  = OP_TYPE_MOV,
	.Tay  = OP_TYPE_MOV,
	.Tsx  = OP_TYPE_MOV,
	.Txa  = OP_TYPE_MOV,
	.Txs  = OP_TYPE_MOV,
	.Tya  = OP_TYPE_MOV,
	.Usbc = OP_TYPE_SUB,
	.Nop  = OP_TYPE_NOP,
	.Anc  = OP_TYPE_AND,
	.Ane  = OP_TYPE_AND | OP_TYPE_OR,
	.Arr  = OP_TYPE_AND | OP_TYPE_ROR,
	.Asr  = OP_TYPE_AND | OP_TYPE_SHR,
	.Dcp  = OP_TYPE_CMP | OP_TYPE_STORE,
	.Hlt  = OP_TYPE_UNK,
	.Isb  = OP_TYPE_STORE | OP_TYPE_SUB,
	.Lae  = OP_TYPE_CMP | OP_TYPE_STORE,
	.Lax  = OP_TYPE_LOAD,
	.Lxa  = OP_TYPE_AND | OP_TYPE_OR,
	.Rla  = OP_TYPE_ROL | OP_TYPE_AND,
	.Rra  = OP_TYPE_ROR | OP_TYPE_AND,
	.Sax  = OP_TYPE_AND,
	.Sbx  = OP_TYPE_CMP | OP_TYPE_STORE,
	.Sha  = OP_TYPE_STORE,
	.Shs  = OP_TYPE_STORE,
	.Shx  = OP_TYPE_STORE,
	.Shy  = OP_TYPE_STORE,
	.Slo  = OP_TYPE_SHL | OP_TYPE_OR,
	.Sre  = OP_TYPE_SHR | OP_TYPE_OR,
}

// Z and N of the last result
@(private = "file")
ESIL_NZ :: ",$z,Z,:=,7,$s,N,:="

// Overflow is only possible if the signs of A and the operand are equal (adc) or
// different (sbc). V holds that and N the sign of A until ARITHMETIC_END, which
// sets V if the sign of A changed as well.
@(private = "file")
ADC_BEGIN :: "0x80,#,a,^,&,!,V,=,7,a,>>,N,=,#,"
@(private = "file")
SBC_BEGIN :: "0x80,#,a,^,&,!,!,V,=,7,a,>>,N,=,#,"
@(private = "file")
ARITHMETIC_END :: ",7,a,>>,N,^,V,&=,a,a,=" + ESIL_NZ

// The decimal adc, also for bytes which are not valid decimal numbers. The operand
// is on the stack, V and N have the values of ADC_BEGIN. Z is the one of the binary
// sum, N and V are set before the highest digit is corrected.
@(private = "file")
DECIMAL_ADC :: "DUP,C,+,a,+,0xff,&,!,Z,=," +
	"DUP,0x0f,&,C,+,0x0f,a,&,+,DUP,9,<,?{,6,+,0x0f,&,0x10,+,}," +
	"SWAP,0xf0,&,+,0xf0,a,&,+," +
	"DUP,7,SWAP,>>,1,&,DUP,N,^,V,&=,N,=," +
	"DUP,0x9f,<,C,=,C,?{,0x60,+,},0xff,&,a,="

// The result of the decimal sbc, whose flags are the ones of the binary one. The
// operand is on the stack, and the result is left below it.
@(private = "file")
DECIMAL_SBC :: "DUP,DUP,0x0f,&,C,!,+,0x0f,a,&,-,DUP,0x8000,&,?{,6,SWAP,-,0x0f,&,0x10,SWAP,-,}," +
	"SWAP,0xf0,&,SWAP,-,0xf0,a,&,+,DUP,0x8000,&,?{,0x60,SWAP,-,},0xff,&,SWAP"

// The rotation of A after its AND with the operand. C and V come from the bits 6 and 5
// of the result. The decimal mode corrects each digit which was at least 5 before the
// rotation, C is set if the highest one was corrected, and V if the rotation changed
// bit 6. The comparison is signed for a register, but not for a sum.
@(private = "file")
ARR :: "#,a,&=,C,N,=,7,N,<<,1,a,>>,|,DUP,!,Z,=," +
	"D,?{," +
	"DUP,a,^,0x40,&,!,!,V,=,0x4f,0,a,+,>,C,=," +
	"4,0x0f,a,&,>,?{,DUP,0xf0,&,SWAP,6,+,0x0f,&,|,}," +
	"C,?{,0x60,+,},0xff,&,a,=," +
	"}{," +
	"a,=,6,a,>>,1,&,C,=,5,a,>>,1,&,C,^,V,=," +
	"}"

// 9,$b instead of 8,$b, because the latter is wrong for 0 - 0xff - 1. C is the
// inverted borrow.
@(private = "file")
COMPARE_END :: ",9,$b,C,:=" + ESIL_NZ + ",C,!,C,="

@(private = "file")
BRANCH_END :: ",?{,@,pc,=,}"

// An @ is the address of the operand, or the target of a jump, and a # its value.
// The instructions without a text here have no ESIL.
//
// The stack is on page one.
@(rodata, private = "file")
ESIL := #partial [Mos6502_Operation]cstring {
	.Adc = ADC_BEGIN + "D,?{," + DECIMAL_ADC + ",}{,a,+=,7,$c,C,a,+=,7,$c,|,C,:=" + ARITHMETIC_END + ",}",
	.Anc = "#,a,&=" + ESIL_NZ + ",7,a,>>,C,=",
	.And = "#,a,&=" + ESIL_NZ,
	.Arr = ARR,
	.Asl = "1,#,<<,@,=[1],7,$c,C,:=" + ESIL_NZ,
	.Asr = "#,a,&=,1,a,&,C,=,1,a,>>=" + ESIL_NZ,
	.Bcc = "C,!" + BRANCH_END,
	.Bcs = "C" + BRANCH_END,
	.Beq = "Z" + BRANCH_END,
	.Bit = "#,0x80,&,!,!,N,=,#,0x40,&,!,!,V,=,a,#,&,0xff,&,!,Z,=",
	.Bmi = "N" + BRANCH_END,
	.Bne = "Z,!" + BRANCH_END,
	.Bpl = "N,!" + BRANCH_END,
	.Bvc = "V,!" + BRANCH_END,
	.Bvs = "V" + BRANCH_END,
	// The bits 4 and 5 are only set in the pushed flags. They are pushed last,
	// before I and D change.
	.Brk = "8,1,pc,+,>>,0x100,sp,+,=[1],sp,--=,1,pc,+,0x100,sp,+,=[1],sp,--=," +
	"0x30,flags,|,0x100,sp,+,=[1],sp,--=,1,I,=,0,D,=,0xfffe,[2],pc,=",
	.Clc = "0,C,=",
	.Cld = "0,D,=",
	.Cli = "0,I,=",
	.Clv = "0,V,=",
	.Cmp = "#,a,==" + COMPARE_END,
	.Cpx = "#,x,==" + COMPARE_END,
	.Cpy = "#,y,==" + COMPARE_END,
	.Dec = "@,--=[1]" + ESIL_NZ,
	.Dex = "x,--=" + ESIL_NZ,
	.Dey = "y,--=" + ESIL_NZ,
	.Eor = "#,a,^=" + ESIL_NZ,
	.Inc = "@,++=[1]" + ESIL_NZ,
	.Inx = "x,++=" + ESIL_NZ,
	.Iny = "y,++=" + ESIL_NZ,
	.Jmp = "@,pc,=",
	// Pushes the address of its last byte
	.Jsr = "8,1,pc,-,>>,0x100,sp,+,=[1],sp,--=,1,pc,-,0x100,sp,+,=[1],sp,--=,@,pc,=",
	.Lda = "#,a,=" + ESIL_NZ,
	.Ldx = "#,x,=" + ESIL_NZ,
	.Ldy = "#,y,=" + ESIL_NZ,
	.Lsr = "1,#,&,C,=,1,#,>>,@,=[1]" + ESIL_NZ,
	.Ora = "#,a,|=" + ESIL_NZ,
	.Pha = "a,sp,0x100,+,=[1],sp,--=",
	.Php = "0x30,flags,|,sp,0x100,+,=[1],sp,--=",
	.Pla = "sp,++=,sp,0x100,+,[1],a,=" + ESIL_NZ,
	.Plp = "sp,++=,sp,0x100,+,[1],flags,=",
	// N holds the new C until the end
	.Rol = "7,#,>>,N,=,1,#,<<,C,|,@,=[1],N,C,:=" + ESIL_NZ,
	// N holds the old C until the end
	.Ror = "C,N,=,1,#,&,C,=,1,#,>>,7,N,<<,|,@,=[1]" + ESIL_NZ,
	.Rti = "sp,++=,0x100,sp,+,[1],flags,=,sp,++=,0x100,sp,+,[1],sp,++=,8,0x100,sp,+,[1],<<,|,pc,=",
	.Rts = "sp,++=,0x100,sp,+,[1],sp,++=,8,0x100,sp,+,[1],<<,|,1,+,pc,=",
	.Sbc = SBC_BEGIN + "D,?{," + DECIMAL_SBC + ",},C,!,+,a,-=,9,$b,C,:=,C,!=" + ARITHMETIC_END + ",D,?{,a,=,}",
	.Sbx = "a,x,&=,#,0,x,+,>=,C,=,#,x,-=" + ESIL_NZ,
	.Sec = "1,C,=",
	.Sed = "1,D,=",
	.Sei = "1,I,=",
	.Sta = "a,@,=[1]",
	.Stx = "x,@,=[1]",
	.Sty = "y,@,=[1]",
	.Tax = "a,x,=" + ESIL_NZ,
	.Tay = "a,y,=" + ESIL_NZ,
	.Tsx = "sp,x,=" + ESIL_NZ,
	.Txa = "x,a,=" + ESIL_NZ,
	.Txs = "x,sp,=",
	.Tya = "y,a,=" + ESIL_NZ,
}

@(private = "file")
esil_text :: proc "contextless" (instruction: ^Mos6502_Instruction) -> cstring {
	if instruction.mode == .Accumulator {
		#partial switch instruction.operation {
		case .Asl:
			return "1,a,<<=,7,$c,C,:=,a,a,=" + ESIL_NZ
		case .Lsr:
			return "1,a,&,C,=,1,a,>>=" + ESIL_NZ
		case .Rol:
			return "7,a,>>,N,=,1,a,<<,C,|,a,=,N,C,:=" + ESIL_NZ
		case .Ror:
			return "C,N,=,1,a,&,C,=,1,a,>>,7,N,<<,|,a,=" + ESIL_NZ
		}
	}
	return ESIL[instruction.operation]
}

// Append the address of the operand, or the operand itself if it is immediate.
@(private = "file")
append_address :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Mos6502_Instruction) {
	operand := c.uint(instruction.operand & 0xffff)
	// An index does not leave the page zero, and a pointer in it wraps too.
	next := (operand + 1) & 0xff
	index: cstring = "y" if instruction.mode == .Zero_Page_Y || instruction.mode == .Absolute_Y else "x"
	switch instruction.mode {
	case .Implied, .Accumulator:
	case .Immediate, .Zero_Page:
		util.rz_strbuf_appendf(output, "0x%02x", operand)
	case .Absolute, .Relative:
		util.rz_strbuf_appendf(output, "0x%04x", operand)
	case .Zero_Page_X, .Zero_Page_Y:
		util.rz_strbuf_appendf(output, "%s,0x%02x,+,0xff,&", index, operand)
	case .Absolute_X, .Absolute_Y:
		util.rz_strbuf_appendf(output, "%s,0x%04x,+", index, operand)
		if operand > 0xff00 {
			util.rz_strbuf_append(output, ",0xffff,&")
		}
	case .Indirect:
		if operand & 0xff == 0xff {
			// Both bytes are read from the same page
			util.rz_strbuf_appendf(output, "8,0x%04x,[1],<<,0x%04x,[1],|", operand & 0xff00, operand)
		} else {
			util.rz_strbuf_appendf(output, "0x%04x,[2]", operand)
		}
	case .Indirect_X:
		util.rz_strbuf_appendf(output, "8,x,0x%02x,+,0xff,&,[1],<<,x,0x%02x,+,0xff,&,[1],|", next, operand)
	case .Indirect_Y:
		if next == 0 {
			util.rz_strbuf_append(output, "y,8,0x00,[1],<<,0xff,[1],|,+,0xffff,&")
		} else {
			util.rz_strbuf_appendf(output, "y,0x%02x,[2],+,0xffff,&", operand)
		}
	}
}

@(private = "file")
append_esil :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Mos6502_Instruction) {
	template := esil_text(instruction)
	if instruction.size == 1 {
		util.rz_strbuf_append(output, template)
		return
	}
	address, value: util.String_Buffer
	defer util.rz_strbuf_fini(&address)
	defer util.rz_strbuf_fini(&value)
	append_address(&address, instruction)
	append_address(&value, instruction)
	if instruction.mode != .Immediate {
		util.rz_strbuf_append(&value, ",[1]")
	}
	esil_append_template(output, template, cstring(util.rz_strbuf_get(&value)), cstring(util.rz_strbuf_get(&address)))
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if length < 1 {
		return -1
	}
	op.addr = address
	instruction, ok := mos6502_decode(data[:length], address)
	if !ok {
		op.type = OP_TYPE_ILL
		op.size = 0
		return 0
	}
	op.size = instruction.size
	op.type = TYPES[instruction.operation]
	op.id = c.int(data[0])
	op.cycles = c.int(instruction.cycles)
	op.failcycles = c.int(instruction.slow_cycles)
	op.mnemonic = nil
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = util.rz_str_dup(MOS6502_MNEMONICS[instruction.operation])
	}
	util.rz_strbuf_init(&op.esil)
	if esil_text(&instruction) != nil {
		append_esil(&op.esil, &instruction)
	}

	if instruction.mode == .Relative {
		op.jump = instruction.operand
		op.fail = address + u64(op.size)
	}
	#partial switch instruction.operation {
	case .Jmp:
		if instruction.mode == .Indirect {
			op.type = OP_TYPE_UJMP
		} else {
			op.jump = instruction.operand
		}
	case .Jsr:
		op.jump = instruction.operand
		op.stackop = .Inc
		op.stackptr = 2
	case .Pha, .Php:
		op.stackop = .Inc
		op.stackptr = 1
	case .Pla, .Plp:
		op.stackop = .Inc
		op.stackptr = -1
	case .Rts:
		op.eob = true
		op.stackop = .Inc
		op.stackptr = -2
	case .Rti:
		op.eob = true
		op.stackop = .Inc
		op.stackptr = -3
	case .Hlt:
		op.eob = true
	case .Txs:
		op.stackop = .Set
	case .Tsx:
		op.stackop = .Get
	}
	if mask & OP_MASK_IL != 0 {
		state := (^Mos6502_State)(analysis.plugin_data)
		op.il_op = mos6502_lift(&instruction, address, state.magic if state != nil else MOS6502_DEFAULT_MAGIC)
	}
	return op.size
}

// The bits 4 and 5 of the flags do not exist.
@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	pc\n" +
		"=SP	sp\n" +
		"=A0	y\n" +
		"=A1	y\n" +
		"gpr	a	.8	0	0\n" +
		"gpr	x	.8	1	0\n" +
		"gpr	y	.8	2	0\n" +
		"gpr	flags	.8	3	0\n" +
		"gpr	C	.1	.24	0\n" +
		"gpr	Z	.1	.25	0\n" +
		"gpr	I	.1	.26	0\n" +
		"gpr	D	.1	.27	0\n" +
		"gpr	V	.1	.30	0\n" +
		"gpr	N	.1	.31	0\n" +
		"gpr	sp	.8	4	0\n" +
		"gpr	pc	.16	5	0\n",
	)
}

@(private = "file")
esil_init :: proc "c" (user: rawptr) -> c.bool {
	analysis := (^Analysis)((^Esil)(user).panalysis)
	if analysis == nil || analysis.reg == nil {
		return true
	}
	reg := analysis.reg
	for name in ([?]cstring{"pc", "sp", "a", "x", "y", "flags"}) {
		item := regs.rz_reg_get(reg, name, c.int(regs.Register_Type.Any))
		regs.rz_reg_set_value(reg, item, 0xff if name == "sp" else 0)
	}
	return true
}

@(private = "file")
address_bits :: proc "c" (analysis: ^Analysis, bits: c.int) -> c.int {
	return 16
}

@(private = "file")
il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	// The configuration belongs to the plugin of rz_asm.
	if core := (^Core)(analysis.core); analysis.plugin_data == nil && core != nil && core.rasm != nil {
		analysis.plugin_data = core.rasm.plugin_data
	}
	return rz_analysis_il_config_new(16, false, 16)
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 4
	}
	return -1
}

@(export)
rz_analysis_plugin_6502: Analysis_Plugin = {
	name            = "6502",
	desc            = "6502/NES analysis plugin",
	license         = "LGPL3",
	arch            = "6502",
	bits            = 8,
	esil            = 1,
	op              = analyze,
	address_bits    = address_bits,
	get_reg_profile = reg_profile,
	esil_init       = esil_init,
	il_config       = il_config,
	archinfo        = arch_info,
}
