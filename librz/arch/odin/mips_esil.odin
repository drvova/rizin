// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of MIPS. The instruction in a delay slot is executed after the branch.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
MAX_OPERANDS :: 8

@(private = "file")
Writer :: struct {
	using instruction: ^Mips_Instruction,
	output:            ^util.String_Buffer,
	operand_texts:     [MAX_OPERANDS]cstring,
	numbers:           [MAX_OPERANDS][48]u8,
	// The address of a load or a store, nil if Capstone does not give it.
	location:          cstring,
	location_text:     [64]u8,
}

@(private = "file")
write :: proc "contextless" (w: ^Writer, parts: ..cstring) {
	for part in parts {
		util.rz_strbuf_append(w.output, part)
	}
}

@(private = "file")
printable :: #force_inline proc "contextless" (name: cstring) -> cstring {
	return name if name != nil else "(null)"
}

@(private = "file")
register :: proc "contextless" (w: ^Writer, index: int) -> cstring {
	return printable(mips_register_name(w, index))
}

@(private = "file")
operand :: proc "contextless" (w: ^Writer, index: int) -> cstring {
	return w.operand_texts[index] if index >= 0 && index < min(len(w.operands), MAX_OPERANDS) else ""
}

@(private = "file")
format_operands :: proc "contextless" (w: ^Writer) {
	for index in 0 ..< min(len(w.operands), MAX_OPERANDS) {
		current := &w.operands[index]
		text := raw_data(w.numbers[index][:])
		SIZE :: size_of(w.numbers[0])
		w.operand_texts[index] = cstring(text)
		switch current.type {
		case cs.MIPS_OP_REG:
			w.operand_texts[index] = register(w, index)
		case cs.MIPS_OP_IMM:
			util.snprintf(text, SIZE, "%lld", current.imm)
		case cs.MIPS_OP_MEM:
			base := printable(cs.cs_reg_name(w.handle, current.mem.base))
			if i32(current.mem.disp) < 0 {
				util.snprintf(text, SIZE, "%lld,%s,-", -current.mem.disp, base)
			} else {
				util.snprintf(text, SIZE, "0x%llx,%s,+", current.mem.disp, base)
			}
		case:
			w.operand_texts[index] = ""
		}
	}
	switch {
	case mips_operand(w, 1).type == cs.MIPS_OP_MEM:
		w.location = operand(w, 1)
	case mips_is_register(w, 1) && mips_is_register(w, 2):
		// index and base
		w.location = cstring(raw_data(w.location_text[:]))
		util.snprintf(raw_data(w.location_text[:]), size_of(w.location_text), "%s,%s,+", register(w, 1), register(w, 2))
	}
}

// Sets the first operand to a value.
@(private = "file")
set :: proc "contextless" (w: ^Writer, value: ..cstring) {
	write(w, ..value)
	write(w, ",", operand(w, 0), ",=")
}

// The same for the result of an operation on words, whose sign is extended.
@(private = "file")
set_word :: proc "contextless" (w: ^Writer, value: ..cstring) {
	if w.gpr_size > 32 {
		write(w, "32,")
		write(w, ..value)
		write(w, ",~,", operand(w, 0), ",=")
	} else {
		set(w, ..value)
	}
}

// Extends the sign of the word in a register.
@(private = "file")
extend_sign :: proc "contextless" (w: ^Writer, name: cstring) {
	if w.gpr_size == 64 {
		write(w, ",32,", name, ",~,", name, ",=,")
	} else {
		write(w, ",")
	}
}

// Traps if the sign of the sum is not the one of both operands.
@(private = "file")
add_checked :: proc "contextless" (w: ^Writer, size: u32) {
	x, y, target := operand(w, 1), operand(w, 2), operand(w, 0)
	write(w, "0x80000000" if size == 32 else "0x8000000000000000", ",")
	write(w, x, ",", y, ",+,", x, ",^,", x, ",", y, ",+,", y, ",^,&,&,?{,$$,1,TRAP,}{,")
	if size < w.gpr_size {
		write(w, "32,", x, ",", y, ",+,~,", target, ",=,}")
	} else {
		write(w, x, ",", y, ",+,", target, ",=,}")
	}
}

@(private = "file")
add :: proc "contextless" (w: ^Writer, is_word: bool) {
	source := mips_first_source(w)
	assign := set_word if is_word else set
	right := operand(w, source + 1)
	if source == 0 && w.is_alias {
		// move and li
		assign(w, right)
		return
	}
	operator: cstring = "+"
	if bytes := ([^]u8)(right); bytes[0] == '-' {
		right = cstring(bytes[1:])
		operator = "-"
	}
	assign(w, right, ",", operand(w, source), ",", operator)
}

@(private = "file")
subtract :: proc "contextless" (w: ^Writer, is_word: bool) {
	assign := set_word if is_word else set
	if len(w.operands) < 3 {
		// neg and negu
		assign(w, operand(w, 1), ",0,-")
	} else {
		assign(w, operand(w, 2), ",", operand(w, 1), ",-")
	}
}

// Whether the first operand is the zero register, which is not written.
@(private = "file")
skips_zero :: proc "contextless" (w: ^Writer) -> bool {
	if !mips_is_zero_register(w, 0) {
		return false
	}
	write(w, ",")
	return true
}

@(private = "file")
load :: proc "contextless" (w: ^Writer, size: cstring) -> bool {
	if w.location == nil {
		return false
	}
	if !skips_zero(w) {
		write(w, w.location, ",[", size, "],", register(w, 0), ",=")
	}
	return true
}

@(private = "file")
load_signed :: proc "contextless" (w: ^Writer, size, bits: cstring) -> bool {
	if w.location == nil {
		return false
	}
	if !skips_zero(w) {
		write(w, bits, ",", w.location, ",[", size, "],~,", register(w, 0), ",=")
	}
	return true
}

@(private = "file")
store :: proc "contextless" (w: ^Writer, size: cstring) -> bool {
	if w.location == nil {
		return false
	}
	write(w, operand(w, 0), ",", w.location, ",=[", size, "]")
	return true
}

// The parts of unaligned loads and stores depend on the size of the aligned memory.
@(private = "file")
Unaligned :: struct {
	size, last_byte, last_bit, all_bits: cstring,
}

@(rodata, private = "file")
unaligned_word := Unaligned{"4", "3", "24", "0xffffffff"}

@(rodata, private = "file")
unaligned_double := Unaligned{"8", "7", "56", "0xffffffffffffffff"}

@(private = "file")
write_aligned_address :: proc "contextless" (w: ^Writer, part: ^Unaligned) {
	write(w, part.last_byte, ",", part.last_byte, ",", w.location, ",|,^")
}

// The number of bits between the end of the register and the end of the part of
// the aligned memory, which the left (upper) or right (lower) variant transfers.
@(private = "file")
write_unaligned_shift :: proc "contextless" (w: ^Writer, part: ^Unaligned, is_left: bool) {
	write(w, part.last_byte, ",", w.location, ",&,8,*")
	if is_left != w.big_endian {
		write(w, ",", part.last_bit, ",-")
	}
}

@(private = "file")
load_unaligned :: proc "contextless" (w: ^Writer, part: ^Unaligned, is_left: bool) -> bool {
	if w.location == nil {
		return false
	}
	if skips_zero(w) {
		return true
	}
	target := operand(w, 0)
	extends_sign := part == &unaligned_word && w.gpr_size > 32
	if extends_sign {
		write(w, "32,")
	}
	// The bits which the register keeps
	if is_left {
		write(w, "1,")
		write_unaligned_shift(w, part, is_left)
		write(w, ",1,<<,-,")
	} else {
		write_unaligned_shift(w, part, is_left)
		write(w, ",", part.all_bits, ",>>,", part.all_bits, ",^,")
	}
	write(w, target, ",&,")
	write_unaligned_shift(w, part, is_left)
	write(w, ",")
	write_aligned_address(w, part)
	write(w, ",[", part.size, "],", "<<" if is_left else ">>", ",|,", "~," if extends_sign else "", target, ",=")
	return true
}

@(private = "file")
store_unaligned :: proc "contextless" (w: ^Writer, part: ^Unaligned, is_left: bool) -> bool {
	if w.location == nil {
		return false
	}
	// The bits which the memory keeps
	if is_left {
		write_unaligned_shift(w, part, is_left)
		write(w, ",", part.all_bits, ",>>,", part.all_bits, ",^,")
	} else {
		write(w, "1,")
		write_unaligned_shift(w, part, is_left)
		write(w, ",1,<<,-,")
	}
	write_aligned_address(w, part)
	write(w, ",[", part.size, "],&,")
	write_unaligned_shift(w, part, is_left)
	write(w, ",", part.all_bits, ",", operand(w, 0), ",&,", ">>" if is_left else "<<", ",|,")
	write_aligned_address(w, part)
	write(w, ",=[", part.size, "]")
	return true
}

// Jumps and branches

@(private = "file")
LINK_AFTER_DELAY_SLOT :: "pc,4,+,ra,=,"
@(private = "file")
LINK :: "pc,ra,=,"

@(private = "file")
jump :: proc "contextless" (w: ^Writer, target: int) {
	write(w, operand(w, target), ",pc,=")
}

@(private = "file")
jump_register_and_link :: proc "contextless" (w: ^Writer, has_delay_slot: bool) {
	link: cstring = "pc,4,+," if has_delay_slot else "pc,"
	switch {
	case len(w.operands) < 2:
		write(w, link, "ra,=,")
		jump(w, 0)
	case mips_is_zero_register(w, 0):
		jump(w, 1)
	case:
		write(w, link, operand(w, 0), ",=,")
		jump(w, 1)
	}
}

// The condition leaves the flag on the stack.
@(private = "file")
branch :: proc "contextless" (w: ^Writer, target: int, condition: ..cstring) {
	write(w, ..condition)
	write(w, ",?{,")
	jump(w, target)
	write(w, ",}")
}

// Branches if the sign bit of the first operand is the expected one.
@(private = "file")
branch_on_sign :: proc "contextless" (w: ^Writer, expected: cstring) {
	branch(w, 1, expected, ",1,", operand(w, 0), ",<<<,1,&,==,$z")
}

@(private = "file")
branch_if_positive :: proc "contextless" (w: ^Writer) {
	write(w, "0,", operand(w, 0), ",==,$z,?{,BREAK,},")
	branch_on_sign(w, "0")
}

@(private = "file")
branch_if_equal :: proc "contextless" (w: ^Writer, flag: cstring) {
	if len(w.operands) < 3 {
		branch(w, 1, operand(w, 0), ",0,==,", flag)
	} else {
		branch(w, 2, operand(w, 0), ",", operand(w, 1), ",==,", flag)
	}
}

@(private = "file")
move_if :: proc "contextless" (w: ^Writer, expected: cstring) {
	write(w, expected, ",", operand(w, 2), ",==,$z,?{,", operand(w, 1), ",", register(w, 0), ",=,}")
}

@(private = "file")
load_upper :: proc "contextless" (w: ^Writer) {
	value := mips_immediate(w, 1)
	target := operand(w, 0)
	switch {
	case mips_has_group(w, cs.MIPS_FEATURE_HASNANOMIPS):
		// The operand is already shifted.
		util.rz_strbuf_appendf(w.output, "0x%x,%s,=", u32(value), target)
	case w.gpr_size > 32 && value & 0x8000 != 0:
		util.rz_strbuf_appendf(w.output, "0xffffffff%04x0000,%s,=", c.uint(u16(value)), target)
	case:
		util.rz_strbuf_appendf(w.output, "0x%llx0000,%s,=", value, target)
	}
}

@(private = "file")
set_if_less :: proc "contextless" (w: ^Writer) {
	index := mips_first_source(w) + 1
	right := operand(w, index)
	number: [16]u8
	if mips_is_immediate(w, index) && mips_immediate(w, index) < 0 && w.gpr_size < 64 {
		// The value must have the size of the register.
		util.snprintf(raw_data(number[:]), len(number), "0x%x", u32(mips_immediate(w, index)))
		right = cstring(raw_data(number[:]))
	}
	if len(w.operands) < 3 {
		write(w, right, ",", operand(w, 0), ",<,t,=")
	} else if !skips_zero(w) {
		set(w, right, ",", operand(w, 1), ",<")
	}
}

@(private = "file")
set_if_less_unsigned :: proc "contextless" (w: ^Writer) {
	if len(w.operands) < 3 {
		write(w, "0xffffffff,", operand(w, 1), ",&,0xffffffff,", operand(w, 0), ",&,<,t,=")
		return
	}
	if skips_zero(w) {
		return
	}
	x, y := operand(w, 1), operand(w, 2)
	if w.gpr_size > 32 {
		// Swaps the halves of the value range, because the comparison is signed.
		set(w, "0x8000000000000000,", y, ",^,0x8000000000000000,", x, ",^,<")
	} else {
		set(w, "0xffffffff,", y, ",&,0xffffffff,", x, ",&,<")
	}
}

@(private = "file")
multiply_hi_lo :: proc "contextless" (w: ^Writer, is_signed: bool) {
	// The first operand of the DSP module is the accumulator.
	x, y := operand(w, len(w.operands) - 2), operand(w, len(w.operands) - 1)
	write(w, "0xffffffff,", x, ",", y, ",*,&,lo,=")
	extend_sign(w, "lo")
	if is_signed {
		write(w, "0xffffffff,32,32,", x, ",~,32,", y, ",~,*,>>,&,hi,=")
	} else {
		write(w, "0xffffffff,32,0xffffffff,", x, ",&,0xffffffff,", y, ",&,*,>>,&,hi,=")
	}
	extend_sign(w, "hi")
}

@(private = "file")
shift_right_arithmetic :: proc "contextless" (w: ^Writer) {
	value, distance := operand(w, 1), operand(w, 2)
	set_word(
		w,
		"0xffffffff,",
		distance,
		",",
		value,
		",>>,&,31,",
		value,
		",>>,?{,",
		distance,
		",32,-,0xffffffff,<<,0xffffffff,&,}{,0,},|",
	)
}

// Returns false if an instruction has no ESIL.
@(private = "file")
write_instruction :: proc "contextless" (w: ^Writer, op: ^Analysis_Op) -> bool {
	switch w.id {
	case cs.MIPS_INS_NOP:
		write(w, ",")
	case cs.MIPS_INS_BREAK:
		code := mips_immediate(w, 0)
		util.rz_strbuf_appendf(w.output, "%lld,%lld,TRAP", code, code)

	// Loads and stores
	case cs.MIPS_INS_LB:
		op.sign = true
		return load_signed(w, "1", "8")
	case cs.MIPS_INS_LBU, cs.MIPS_INS_LBUX:
		return load(w, "1")
	case cs.MIPS_INS_LH, cs.MIPS_INS_LHX:
		return load_signed(w, "2", "16")
	case cs.MIPS_INS_LHU:
		return load(w, "2")
	case cs.MIPS_INS_LL, cs.MIPS_INS_LW, cs.MIPS_INS_LWX:
		return load_signed(w, "4", "32") if w.gpr_size > 32 else load(w, "4")
	case cs.MIPS_INS_LWC1, cs.MIPS_INS_LWC2, cs.MIPS_INS_LWU, cs.MIPS_INS_LWXC1:
		return load(w, "4")
	case cs.MIPS_INS_LD, cs.MIPS_INS_LDC1, cs.MIPS_INS_LDC2, cs.MIPS_INS_LDXC1, cs.MIPS_INS_LLD:
		return load(w, "8")
	case cs.MIPS_INS_LWL:
		return load_unaligned(w, &unaligned_word, true)
	case cs.MIPS_INS_LWR:
		return load_unaligned(w, &unaligned_word, false)
	case cs.MIPS_INS_LDL:
		return load_unaligned(w, &unaligned_double, true)
	case cs.MIPS_INS_LDR:
		return load_unaligned(w, &unaligned_double, false)
	case cs.MIPS_INS_SB:
		return store(w, "1")
	case cs.MIPS_INS_SH:
		return store(w, "2")
	case cs.MIPS_INS_SW, cs.MIPS_INS_SWC1:
		return store(w, "4")
	case cs.MIPS_INS_SD:
		return store(w, "8")
	case cs.MIPS_INS_SWL:
		return store_unaligned(w, &unaligned_word, true)
	case cs.MIPS_INS_SWR:
		return store_unaligned(w, &unaligned_word, false)

	// Jumps
	case cs.MIPS_INS_BAL, cs.MIPS_INS_JAL:
		write(w, LINK_AFTER_DELAY_SLOT)
		jump(w, 0)
	case cs.MIPS_INS_JALR, cs.MIPS_INS_JALRS:
		switch {
		case mips_is_compact_jalr(w):
			write(w, LINK)
			jump(w, 0)
		case w.is_alias && w.alias_id == cs.MIPS_INS_ALIAS_JR:
			jump(w, 0)
		case:
			jump_register_and_link(w, true)
		}
	case cs.MIPS_INS_JALRC:
		jump_register_and_link(w, false)
	case cs.MIPS_INS_JRADDIUSP:
		write(w, operand(w, 0), ",sp,+=,ra,pc,=")
	case cs.MIPS_INS_JR, cs.MIPS_INS_JRC, cs.MIPS_INS_J, cs.MIPS_INS_B:
		jump(w, 0)

	// Branches
	case cs.MIPS_INS_BEQ, cs.MIPS_INS_BEQL:
		if len(w.operands) < 2 {
			jump(w, 0)
		} else {
			branch_if_equal(w, "$z")
		}
	case cs.MIPS_INS_BNE, cs.MIPS_INS_BNEL:
		branch_if_equal(w, "$z,!")
	case cs.MIPS_INS_BZ_B,
	     cs.MIPS_INS_BZ_D,
	     cs.MIPS_INS_BZ_H,
	     cs.MIPS_INS_BZ_V,
	     cs.MIPS_INS_BZ_W,
	     cs.MIPS_INS_BEQZ,
	     cs.MIPS_INS_BEQZC:
		branch(w, 1, operand(w, 0), ",0,==,$z")
	case cs.MIPS_INS_BNEZ:
		branch(w, 1, operand(w, 0), ",0,==,$z,!")
	case cs.MIPS_INS_BEQZALC:
		write(w, LINK)
		branch(w, 1, operand(w, 0), ",0,==,$z")
	case cs.MIPS_INS_BLEZ, cs.MIPS_INS_BLEZC, cs.MIPS_INS_BLEZL:
		write(w, "0,", operand(w, 0), ",==,$z,?{,")
		jump(w, 1)
		write(w, ",BREAK,},")
		branch_on_sign(w, "1")
	case cs.MIPS_INS_BGEZ, cs.MIPS_INS_BGEZC, cs.MIPS_INS_BGEZL:
		branch_on_sign(w, "0")
	case cs.MIPS_INS_BLTZ, cs.MIPS_INS_BLTZC, cs.MIPS_INS_BLTZL:
		branch_on_sign(w, "1")
	case cs.MIPS_INS_BGTZ, cs.MIPS_INS_BGTZC, cs.MIPS_INS_BGTZL:
		branch_if_positive(w)
	case cs.MIPS_INS_BGEZAL:
		write(w, LINK_AFTER_DELAY_SLOT)
		if len(w.operands) < 2 {
			jump(w, 0)
		} else {
			branch_on_sign(w, "0")
		}
	case cs.MIPS_INS_BLTZAL:
		write(w, LINK_AFTER_DELAY_SLOT)
		branch_on_sign(w, "1")
	case cs.MIPS_INS_BGEZALC:
		write(w, LINK)
		branch_on_sign(w, "0")
	case cs.MIPS_INS_BGTZALC:
		write(w, LINK)
		branch_if_positive(w)
	case cs.MIPS_INS_BTEQZ:
		branch(w, 0, "0,t,==,$z")
	case cs.MIPS_INS_BTNEZ:
		branch(w, 0, "0,t,==,$z,!")

	// Moves
	case cs.MIPS_INS_MOV_D, cs.MIPS_INS_MOV_S, cs.MIPS_INS_MOVE:
		if !skips_zero(w) {
			write(w, operand(w, 1), ",", register(w, 0), ",=")
		}
	case cs.MIPS_INS_MOVZ, cs.MIPS_INS_MOVF:
		if !skips_zero(w) {
			move_if(w, "0")
		}
	case cs.MIPS_INS_MOVT:
		if !skips_zero(w) {
			move_if(w, "1")
		}
	case cs.MIPS_INS_LI, cs.MIPS_INS_LDI_B, cs.MIPS_INS_LDI_D, cs.MIPS_INS_LDI_H, cs.MIPS_INS_LDI_W:
		util.rz_strbuf_appendf(w.output, "0x%llx,%s,=", mips_immediate(w, 1), operand(w, 0))
	case cs.MIPS_INS_LUI:
		if !skips_zero(w) {
			load_upper(w)
		}
	case cs.MIPS_INS_MFLO, cs.MIPS_INS_MFHI:
		if !mips_uses_hi_lo(w) {
			return false
		}
		if !skips_zero(w) {
			write(w, "lo," if w.id == cs.MIPS_INS_MFLO else "hi,", register(w, 0), ",=")
		}
	case cs.MIPS_INS_MTLO, cs.MIPS_INS_MTHI:
		if !mips_uses_hi_lo(w) {
			return false
		}
		write(w, register(w, 0), ",lo,=," if w.id == cs.MIPS_INS_MTLO else ",hi,=,")

	// Arithmetic
	case cs.MIPS_INS_ADD, cs.MIPS_INS_ADDI:
		if !skips_zero(w) {
			add_checked(w, 32)
		}
	case cs.MIPS_INS_DADD, cs.MIPS_INS_DADDI:
		if !skips_zero(w) {
			add_checked(w, 64)
		}
	case cs.MIPS_INS_ADDU, cs.MIPS_INS_ADDIU:
		if !skips_zero(w) {
			add(w, true)
		}
	case cs.MIPS_INS_DADDU, cs.MIPS_INS_DADDIU:
		if !skips_zero(w) {
			add(w, false)
		}
	case cs.MIPS_INS_SUB, cs.MIPS_INS_SUBU:
		if !skips_zero(w) {
			subtract(w, true)
		}
	case cs.MIPS_INS_DSUB, cs.MIPS_INS_DSUBU:
		if !skips_zero(w) {
			subtract(w, false)
		}
	case cs.MIPS_INS_FSUB_D, cs.MIPS_INS_FSUB_W:
		if !skips_zero(w) {
			set(w, operand(w, 2), ",", operand(w, 1), ",-")
		}
	case cs.MIPS_INS_NEG_D, cs.MIPS_INS_NEG_S, cs.MIPS_INS_NEG:
		write(w, operand(w, 1), ",0,-,", operand(w, 0), ",=,")
	case cs.MIPS_INS_MUL:
		if !skips_zero(w) {
			set(w, "0xffffffff,", operand(w, 1), ",", operand(w, 2), ",*,&")
			extend_sign(w, operand(w, 0))
		}
	case cs.MIPS_INS_MULT, cs.MIPS_INS_MULTU:
		if !mips_uses_hi_lo(w) {
			return false
		}
		multiply_hi_lo(w, w.id == cs.MIPS_INS_MULT)

	// Logic
	case cs.MIPS_INS_AND, cs.MIPS_INS_ANDI:
		source := mips_first_source(w)
		x, y := operand(w, source), operand(w, source + 1)
		switch {
		case skips_zero(w):
		case operand(w, 0) == x:
			write(w, y, ",", x, ",&=")
		case:
			set(w, y, ",", x, ",&")
		}
	case cs.MIPS_INS_OR, cs.MIPS_INS_ORI:
		source := mips_first_source(w)
		switch {
		case skips_zero(w):
		case source == 0 && w.is_alias:
			// move
			set(w, operand(w, 1))
		case:
			set(w, operand(w, source + 1), ",", operand(w, source), ",|")
		}
	case cs.MIPS_INS_XOR, cs.MIPS_INS_XORI:
		source := mips_first_source(w)
		if !skips_zero(w) {
			set(w, operand(w, source + 1), ",", operand(w, source), ",^")
		}
	case cs.MIPS_INS_NOR:
		mask: cstring = "0xffffffffffffffff" if w.gpr_size > 32 else "0xffffffff"
		switch {
		case skips_zero(w):
		case len(w.operands) < 3:
			// not
			set(w, operand(w, 1), ",", mask, ",^")
		case:
			set(w, operand(w, 2), ",", operand(w, 1), ",|,", mask, ",^")
		}

	// Shifts
	case cs.MIPS_INS_SLL:
		if mips_register(w, 0) == cs.MIPS_REG_INVALID {
			// nop
			write(w, ",")
		} else if !skips_zero(w) {
			set_word(w, operand(w, 2), ",", operand(w, 1), ",<<")
		}
	case cs.MIPS_INS_SRL:
		switch {
		case skips_zero(w):
		case w.gpr_size > 32:
			set_word(w, operand(w, 2), ",0xffffffff,", operand(w, 1), ",&,>>")
		case:
			set(w, operand(w, 2), ",", operand(w, 1), ",>>")
		}
	case cs.MIPS_INS_SLLV:
		if len(w.operands) < 3 {
			return false
		}
		if !skips_zero(w) {
			set_word(w, "31,", operand(w, 2), ",&,", operand(w, 1), ",<<")
		}
	case cs.MIPS_INS_SRLV:
		if len(w.operands) < 3 {
			return false
		}
		if !skips_zero(w) {
			set_word(w, "31,", operand(w, 2), ",&,0xffffffff,", operand(w, 1), ",&,>>")
		}
	case cs.MIPS_INS_SRA,
	     cs.MIPS_INS_SHRA_PH,
	     cs.MIPS_INS_SHRA_QB,
	     cs.MIPS_INS_SHRA_R_PH,
	     cs.MIPS_INS_SHRA_R_QB,
	     cs.MIPS_INS_SHRA_R_W,
	     cs.MIPS_INS_SHRAV_PH,
	     cs.MIPS_INS_SHRAV_QB,
	     cs.MIPS_INS_SHRAV_R_PH,
	     cs.MIPS_INS_SHRAV_R_QB,
	     cs.MIPS_INS_SHRAV_R_W:
		if !skips_zero(w) {
			shift_right_arithmetic(w)
		}
	case cs.MIPS_INS_DSRA:
		if !skips_zero(w) {
			set(w, operand(w, 2), ",", operand(w, 1), ",>>>>")
		}
	case cs.MIPS_INS_SHRL_PH, cs.MIPS_INS_SHRL_QB, cs.MIPS_INS_SHRLV_PH, cs.MIPS_INS_SHRLV_QB:
		set(w, operand(w, 2), ",", operand(w, 1), ",>>")

	// Comparisons
	case cs.MIPS_INS_SLT, cs.MIPS_INS_SLTI:
		set_if_less(w)
	case cs.MIPS_INS_SLTU, cs.MIPS_INS_SLTIU:
		set_if_less_unsigned(w)
	case cs.MIPS_INS_CMPU_LE_QB, cs.MIPS_INS_CMPGU_LE_QB, cs.MIPS_INS_CMPGDU_LE_QB:
		write(w, operand(w, 1), ",", operand(w, 0), ",<=")
	case cs.MIPS_INS_CMPU_LT_QB, cs.MIPS_INS_CMPGU_LT_QB, cs.MIPS_INS_CMPGDU_LT_QB:
		write(w, operand(w, 1), ",", operand(w, 0), ",<")
	case cs.MIPS_INS_CMP,
	     cs.MIPS_INS_CMPU_EQ_QB,
	     cs.MIPS_INS_CMPGU_EQ_QB,
	     cs.MIPS_INS_CMPGDU_EQ_QB,
	     cs.MIPS_INS_CMPI:
		write(w, operand(w, 1), ",", operand(w, 0), ",==")
	case:
		return false
	}
	return true
}

mips_esil :: proc "contextless" (op: ^Analysis_Op, instruction: ^Mips_Instruction) {
	util.rz_strbuf_init(&op.esil)
	util.rz_strbuf_set(&op.esil, "")
	w: Writer = ---
	w.instruction = instruction
	w.output = &op.esil
	w.location = nil
	format_operands(&w)
	if !write_instruction(&w, op) {
		util.rz_strbuf_fini(&op.esil)
	}
}
