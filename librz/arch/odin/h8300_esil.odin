// SPDX-FileCopyrightText: 2012-2015 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2015 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2012-2015 Bhootravi <ravi2809@gmail.com>
// SPDX-FileCopyrightText: 2025 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the H8/300 family.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Flag_Update :: enum u8 {
	None,
	// N and Z of the result, V is cleared
	Logic,
	Add,
	Subtract,
	Increment,
	Decrement,
}

// In the text, @ is the first operand and # the last one. % is the number of a
// bit, for which only 3 bits of a register count.
@(private = "file")
Template :: struct {
	text:  cstring,
	flags: Flag_Update,
	// After the flags
	rest:  cstring,
}

// ADDX and SUBX: the operand and the carry are up to 0x100 together. $c, $b and
// $o would not see that carry, so H and V are calculated from the operands: bit
// 8 of the signed result is its real sign, which differs from N after an
// overflow. Z is only cleared.
//
// NEG.B: the flags must be read before the next operation.
@(rodata, private = "file")
TEMPLATES := #partial [H8300_Id]Template {
	.Nop     = {text = ","},
	.Brn     = {text = ","},
	.Add_B   = {text = "@,#,+=", flags = .Add},
	.Add_W   = {text = "@,#,+=", flags = .Add},
	.Add_L   = {text = "@,#,+=", flags = .Add},
	.Sub_B   = {text = "@,#,-=", flags = .Subtract},
	.Sub_W   = {text = "@,#,-=", flags = .Subtract},
	.Sub_L   = {text = "@,#,-=", flags = .Subtract},
	.Cmp_B   = {text = "@,#,==", flags = .Subtract},
	.Cmp_W   = {text = "@,#,==", flags = .Subtract},
	.Addx    = {
		text = "4,C,0xf,@,&,+,0xf,#,&,+,>>,1,&,H,:=" +
		",8,C,8,@,~,+,8,#,~,+,>>,1,&,V,:=" +
		",C,@,+,#,+=,8,$s,C,:=,7,$s,N,:=,$z,Z,&=,N,V,^=",
	},
	.Subx    = {
		text = "4,C,0xf,@,&,+,0xf,#,&,-,>>,1,&,H,:=" +
		",8,C,8,@,~,+,8,#,~,-,>>,1,&,V,:=" +
		",C,@,+,#,-=,8,$s,C,:=,7,$s,N,:=,$z,Z,&=,N,V,^=",
	},
	.Neg_B   = {text = "#,0,==", flags = .Subtract, rest = ",#,0,-,#,:="},
	.Adds    = {text = "@,#,+="},
	.Subs    = {text = "@,#,-="},
	.Inc_B   = {text = "1,#,+=", flags = .Increment},
	.Inc_W   = {text = "@,#,+=", flags = .Increment},
	.Inc_L   = {text = "@,#,+=", flags = .Increment},
	.Dec_B   = {text = "1,#,-=", flags = .Decrement},
	.Dec_W   = {text = "@,#,-=", flags = .Decrement},
	.Dec_L   = {text = "@,#,-=", flags = .Decrement},
	.Or_B    = {text = "@,#,|=", flags = .Logic},
	.Xor_B   = {text = "@,#,^=", flags = .Logic},
	.And_B   = {text = "@,#,&=", flags = .Logic},
	.Not_B   = {text = "0xff,#,^=", flags = .Logic},
	.Mov_B   = {text = "@,#,=", flags = .Logic},
	.Mov_W   = {text = "@,#,=", flags = .Logic},
	.Mulxu_B = {text = "0xff,#,&,@,*,#,="},
	.Stc_B   = {text = "ccr,#,="},
	.Ldc_B   = {text = "@,ccr,="},
	.Orc     = {text = "@,ccr,|="},
	.Xorc    = {text = "@,ccr,^="},
	.Andc    = {text = "@,ccr,&="},
	.Bset    = {text = "%,1,<<,#,|="},
	.Bnot    = {text = "%,1,<<,#,^="},
	.Bclr    = {text = "%,1,<<,0xff,^,#,&="},
	.Btst    = {text = "%,#,>>,1,&,!,Z,:="},
	.Bst     = {text = "@,C,<<,@,1,<<,0xff,^,#,&,|,#,="},
	.Bist    = {text = "@,1,C,^,<<,@,1,<<,0xff,^,#,&,|,#,="},
	.Bor     = {text = "@,#,>>,1,&,C,|="},
	.Bior    = {text = "@,#,>>,1,&,1,^,C,|="},
	.Bxor    = {text = "@,#,>>,1,&,C,^="},
	.Bixor   = {text = "@,#,>>,1,&,1,^,C,^="},
	.Band    = {text = "@,#,>>,1,&,C,&="},
	.Biand   = {text = "@,#,>>,1,&,1,^,C,&="},
	.Bld     = {text = "@,#,>>,1,&,C,:="},
	.Bild    = {text = "@,#,>>,1,&,1,^,C,:="},
}

@(rodata, private = "file")
CONDITIONS := #partial [H8300_Id]cstring {
	.Bhi = "C,Z,|,!",
	.Bls = "C,Z,|",
	.Bcc = "C,!",
	.Bcs = "C",
	.Bne = "Z,!",
	.Beq = "Z",
	.Bvc = "V,!",
	.Bvs = "V",
	.Bpl = "N,!",
	.Bmi = "N",
	.Bge = "N,V,^,!",
	.Blt = "N,V,^",
	.Bgt = "N,V,^,Z,|,!",
	.Ble = "N,V,^,Z,|",
}

@(private = "file")
append_operand :: proc "contextless" (esil: ^util.String_Buffer, operand: ^H8300_Operand) {
	if operand.kind == .Immediate {
		util.rz_strbuf_appendf(esil, "0x%x", operand.value)
	} else {
		util.rz_strbuf_append(esil, h8300_register_names[operand.register])
	}
}

@(private = "file")
expand :: proc "contextless" (esil: ^util.String_Buffer, template: cstring, instruction: ^H8300_Instruction) {
	text := string(template)
	first := &instruction.operands[0]
	last := &instruction.operands[max(instruction.operand_count, 1) - 1]
	start: uint
	for i in 0 ..< uint(len(text)) {
		symbol := text[i]
		if symbol != '@' && symbol != '#' && symbol != '%' {
			continue
		}
		util.rz_strbuf_append_n(esil, raw_data(text[start:]), i - start)
		start = i + 1
		if symbol == '%' && first.kind != .Immediate {
			util.rz_strbuf_append(esil, "7,")
			append_operand(esil, first)
			util.rz_strbuf_append(esil, ",&")
		} else {
			append_operand(esil, last if symbol == '#' else first)
		}
	}
	util.rz_strbuf_append_n(esil, raw_data(text[start:]), uint(len(text)) - start)
}

@(private = "file")
append_flags :: proc "contextless" (esil: ^util.String_Buffer, update: Flag_Update, bits: c.int) {
	switch update {
	case .None:
		return
	case .Logic:
	case .Add:
		util.rz_strbuf_appendf(esil, ",%d,$c,H,:=,%d,$o,V,:=,%d,$c,C,:=", bits - 5, bits - 1, bits - 1)
	case .Subtract:
		util.rz_strbuf_appendf(esil, ",%d,$b,H,:=,%d,$b,%d,$b,^,V,:=,%d,$b,C,:=", bits - 4, bits, bits - 1, bits)
	case .Increment:
		util.rz_strbuf_appendf(esil, ",%d,$o,V,:=", bits - 1)
	case .Decrement:
		util.rz_strbuf_appendf(esil, ",%d,$b,%d,$b,^,V,:=", bits, bits - 1)
	}
	util.rz_strbuf_appendf(esil, ",%d,$s,N,:=,$z,Z,:=", bits - 1)
	if update == .Logic {
		util.rz_strbuf_append(esil, ",0,V,:=")
	}
}

@(private = "file")
is_register :: proc "contextless" (operand: ^H8300_Operand) -> bool {
	return operand.kind == .Register_8 || operand.kind == .Register_16
}

// Append the ESIL of the instructions without a memory operand which are 2
// bytes long. Nothing is appended for the other ones, and for those which are
// not supported.
h8300_append_esil :: proc "contextless" (esil: ^util.String_Buffer, instruction: ^H8300_Instruction) {
	if instruction.size != 2 {
		return
	}
	operands := &instruction.operands
	#partial switch instruction.id {
	case .Mov_B, .Mov_W:
		if !is_register(&operands[0]) || !is_register(&operands[1]) {
			return
		}
	case .Bra:
		util.rz_strbuf_appendf(esil, "0x%x,pc,=", u32(h8300_relative_target(instruction, &operands[0])))
		return
	case .Bhi ..= .Ble:
		target := u32(h8300_relative_target(instruction, &operands[0]))
		util.rz_strbuf_appendf(esil, "%s,?{,0x%x,pc,=,}", CONDITIONS[instruction.id], target)
		return
	}
	template := &TEMPLATES[instruction.id]
	if template.text == nil {
		return
	}
	expand(esil, template.text, instruction)
	if template.flags != .None {
		bits: c.int = 16
		#partial switch operands[instruction.operand_count - 1].kind {
		case .Register_8:
			bits = 8
		case .Register_32:
			bits = 32
		}
		append_flags(esil, template.flags, bits)
	}
	if template.rest != nil {
		expand(esil, template.rest, instruction)
	}
}
