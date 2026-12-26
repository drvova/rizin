// SPDX-FileCopyrightText: 1994-2012 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2008-2012 Synopsys Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The disassembler for the 16-bit instructions of ARCompact.
package rz_arch_gnu

import util "rz:util/odin"

@(private = "file")
REGISTER_GP :: 26
@(private = "file")
REGISTER_SP :: 28
@(private = "file")
REGISTER_BLINK :: 31
@(private = "file")
REGISTER_PCL :: 63

// How the operands of a general instruction are written.
@(private = "file")
Form :: enum u8 {
	Three, // b, b, c
	Two, // b, c
	Multiply, // 0, b, c
	Trap, // the bits of b and c
	None,
}

@(private = "file")
Description :: struct {
	name: cstring,
	form: Form,
}

// Minor opcodes of the major opcode 0x0f, except 0.
@(private = "file", rodata)
general_instructions := [0x20]Description {
	0x00 ..= 0x01 = {"???", .Three},
	0x02 = {"sub_s", .Three},
	0x03 = {"???", .Three},
	0x04 = {"and_s", .Three},
	0x05 = {"or_s", .Three},
	0x06 = {"bic_s", .Three},
	0x07 = {"xor_s", .Three},
	0x08 ..= 0x0a = {"???", .Three},
	0x0b = {"tst_s", .Two},
	0x0c = {"mul64_s", .Multiply},
	0x0d = {"sexb_s", .Two},
	0x0e = {"sexw_s", .Two},
	0x0f = {"extb_s", .Two},
	0x10 = {"extw_s", .Two},
	0x11 = {"abs_s", .Two},
	0x12 = {"not_s", .Two},
	0x13 = {"neg_s", .Two},
	0x14 = {"add1_s", .Three},
	0x15 = {"add2_s", .Three},
	0x16 = {"add3_s", .Three},
	0x17 = {"???", .Three},
	0x18 = {"asl_s", .Three},
	0x19 = {"lsr_s", .Three},
	0x1a = {"asr_s", .Three},
	0x1b = {"asl_s", .Two},
	0x1c = {"asr_s", .Two},
	0x1d = {"lsr_s", .Two},
	0x1e = {"trap_s", .Trap},
	0x1f = {"brk_s", .None},
}

@(private = "file", rodata)
jump_names := [4]cstring{"j_s", "j_s.d", "jl_s", "jl_s.d"}

// The instructions without operands, selected by the bits of b. 2 and 3 are unused.
@(private = "file", rodata)
special_texts := [8]cstring {
	"nop_s ", "unimp_s ", "", "", "jeq_s [blink]", "jne_s [blink]", "j_s [blink]", "j_s.d [blink]",
}

@(private = "file", rodata)
indexed_names := [4]cstring{"ld_s", "ldb_s", "ldw_s", "add_s"}

@(private = "file", rodata)
immediate_3_names := [4]cstring{"add_s", "sub_s", "asl_s", "asr_s"}

@(private = "file", rodata)
immediate_5_names := [8]cstring{"asl_s", "lsr_s", "asr_s", "sub_s", "bset_s", "bclr_s", "bmsk_s", "btst_s"}

@(private = "file", rodata)
stack_names := [5]cstring{"ld_s", "ldb_s", "st_s", "stb_s", "add_s"}

@(private = "file")
Offset_Transfer :: struct {
	name:  cstring,
	scale: uint, // the offset is shifted by it
}

// The major opcodes 0x10 to 0x16.
@(private = "file", rodata)
offset_transfers := [7]Offset_Transfer {
	{"ld_s", 2}, {"ldb_s", 0}, {"ldw_s", 1}, {"ldw_s.x", 1}, {"st_s", 2}, {"stb_s", 0}, {"stw_s", 1},
}

@(private = "file", rodata)
branch_names := [3]cstring{"b_s", "beq_s", "bne_s"}

@(private = "file", rodata)
near_branch_names := [8]cstring{"bgt_s", "bge_s", "blt_s", "ble_s", "bhi_s", "bhs_s", "blo_s", "bls_s"}

// The register for three bits: r0 to r3 and r12 to r15.
@(private = "file")
register_of :: proc "contextless" (bits: u32) -> Arc_Operand {
	number := bits & 7
	return arc_register(number if number < 4 else number + 8)
}

@(private = "file")
high_register_number :: proc "contextless" (word: u32) -> u32 {
	return word & 7 << 3 | word >> 5 & 7
}

// Whether a long immediate follows the instruction.
arc_compact16_has_long :: proc "contextless" (word: u16) -> bool {
	// The destination of the last one is not an immediate.
	is_source := word >> 3 & 3 != 3
	return word >> 11 == 0x0e && is_source && high_register_number(u32(word)) == ARC_LONG_IMMEDIATE
}

@(private = "file")
write :: proc "contextless" (text: ^util.String_Buffer, name: cstring, operands: ..Arc_Operand) {
	arc_write_mnemonic(text, name)
	arc_compact_write_operands(text, ..operands)
}

@(private = "file")
write_transfer :: proc "contextless" (
	text: ^util.String_Buffer,
	name: cstring,
	transferred, base, offset: Arc_Operand,
) {
	write(text, name, transferred)
	util.rz_strbuf_append(text, ", [")
	arc_compact_write_operands(text, base, offset)
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_high_register :: proc "contextless" (text: ^util.String_Buffer, word, long: u32) {
	number := high_register_number(word)
	b := register_of(word >> 8)
	high := arc_number(long) if number == ARC_LONG_IMMEDIATE else arc_register(number)
	switch word >> 3 & 3 {
	case 0:
		write(text, "add_s", b, b, high)
	case 1:
		write(text, "mov_s", b, high)
	case 2:
		write(text, "cmp_s", b, high)
	case 3:
		// r61 to pcl can not be written.
		write(text, "mov_s", arc_register(number) if number <= 60 else arc_number(0), b)
	}
}

@(private = "file")
write_general :: proc "contextless" (text: ^util.String_Buffer, word: u32) {
	b := register_of(word >> 8)
	c := register_of(word >> 5)
	if word & 0x1f == 0 {
		special := word >> 5 & 7
		switch special {
		case 0 ..= 3:
			arc_write_mnemonic(text, jump_names[special])
			util.rz_strbuf_append(text, "[")
			arc_write_register(text, b.value)
			util.rz_strbuf_append(text, "]")
		case 6:
			arc_write_mnemonic(text, "sub_s.ne")
			for i in 0 ..< 3 {
				if i > 0 {
					util.rz_strbuf_append(text, ",")
				}
				arc_write_register(text, b.value)
			}
		case 7:
			minor := word >> 8 & 7
			if minor == 2 || minor == 3 {
				write(text, "???", b, b, c)
			} else {
				util.rz_strbuf_append(text, special_texts[minor])
			}
		case:
			write(text, "???", b, b, c)
		}
		return
	}
	name, form := expand_values(general_instructions[word & 0x1f])
	switch form {
	case .Three:
		write(text, name, b, b, c)
	case .Two:
		write(text, name, b, c)
	case .Multiply:
		// The result is in other registers.
		write(text, name, arc_number(0), b, c)
	case .Trap:
		write(text, name, arc_number(word >> 5 & 0x3f))
	case .None:
		write(text, name)
	}
}

@(private = "file")
write_stack :: proc "contextless" (text: ^util.String_Buffer, word: u32) {
	sp := arc_register(REGISTER_SP)
	b := register_of(word >> 8)
	offset := arc_number(word & 0x1f << 2)
	minor := word >> 5 & 7
	switch minor {
	case 0 ..= 3:
		write_transfer(text, stack_names[minor], b, sp, offset)
	case 4:
		write(text, stack_names[minor], b, sp, offset)
	case 5:
		write(text, "add_s" if word & 0x100 == 0 else "sub_s", sp, sp, offset)
	case:
		register := arc_register(0)
		switch word & 0x1f {
		case 0x01:
			register = b
		case 0x11:
			register = arc_register(REGISTER_BLINK)
		}
		write(text, "pop_s" if minor == 6 else "push_s", register)
	}
}

@(private = "file")
write_branch :: proc "contextless" (text: ^util.String_Buffer, name: cstring, target: u32) {
	arc_write_mnemonic(text, name)
	arc_write_address(text, target)
}

// The word has a major opcode of 0x0c or more, base is its address as a multiple of 4.
arc_compact16_write :: proc "contextless" (text: ^util.String_Buffer, instruction: u16, long, base: u32) {
	word := u32(instruction)
	b := register_of(word >> 8)
	c := register_of(word >> 5)
	unsigned_5 := word & 0x1f
	major := word >> 11
	switch major {
	case 0x0c:
		a := register_of(word)
		minor := word >> 3 & 3
		if minor == 3 {
			write(text, indexed_names[minor], a, b, c)
		} else {
			write_transfer(text, indexed_names[minor], a, b, c)
		}
	case 0x0d:
		write(text, immediate_3_names[word >> 3 & 3], c, b, arc_number(word & 7))
	case 0x0e:
		write_high_register(text, word, long)
	case 0x0f:
		write_general(text, word)
	case 0x10 ..= 0x16:
		transfer := offset_transfers[major - 0x10]
		write_transfer(text, transfer.name, c, b, arc_number(unsigned_5 << transfer.scale))
	case 0x17:
		minor := word >> 5 & 7
		if minor == 7 {
			write(text, immediate_5_names[minor], b, arc_number(unsigned_5))
		} else {
			write(text, immediate_5_names[minor], b, b, arc_number(unsigned_5))
		}
	case 0x18:
		write_stack(text, word)
	case 0x19:
		minor := word >> 9 & 3
		scale: uint = 2 if minor == 0 || minor == 3 else uint(minor) - 1
		r0 := arc_register(0)
		gp := arc_register(REGISTER_GP)
		offset := arc_number(arc_sign_extend(word & 0x1ff, 9) << scale)
		if minor == 3 {
			write(text, indexed_names[minor], r0, gp, offset)
		} else {
			write_transfer(text, indexed_names[minor], r0, gp, offset)
		}
	case 0x1a:
		write_transfer(text, "ld_s", b, arc_register(REGISTER_PCL), arc_number(word & 0xff << 2))
	case 0x1b:
		write(text, "mov_s", b, arc_number(word & 0xff))
	case 0x1c:
		unsigned_7 := arc_number(word & 0x7f)
		if word & 0x80 == 0 {
			write(text, "add_s", b, b, unsigned_7)
		} else {
			write(text, "cmp_s", b, unsigned_7)
		}
	case 0x1d:
		write(text, "breq_s" if word & 0x80 == 0 else "brne_s", b, arc_number(0))
		util.rz_strbuf_append(text, ",")
		arc_write_address(text, base + arc_sign_extend(word & 0x7f << 1, 8))
	case 0x1e:
		minor := word >> 9 & 3
		if minor == 3 {
			write_branch(text, near_branch_names[word >> 6 & 7], base + arc_sign_extend(word & 0x3f << 1, 7))
		} else {
			write_branch(text, branch_names[minor], base + arc_sign_extend(word & 0x1ff << 1, 10))
		}
	case 0x1f:
		write_branch(text, "bl_s", base + arc_sign_extend(word & 0x7ff << 2, 13))
	}
}
