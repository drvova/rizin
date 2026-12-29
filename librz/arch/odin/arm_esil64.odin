// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of AArch64.
//
// ESIL reads a register when an operation uses it, not when its name is pushed. So
// a register is only written after everything that uses its old value.
package rz_arch

import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
Writer :: struct {
	using insn: ^Arm64_Instruction,
	output:     ^util.String_Buffer,
}

@(private = "file")
write :: proc "contextless" (w: ^Writer, parts: ..cstring) {
	for part in parts {
		util.rz_strbuf_append(w.output, part)
	}
}

@(private = "file")
write_unsigned :: proc "contextless" (w: ^Writer, number: u64) {
	util.rz_strbuf_appendf(w.output, "%llu", number)
}

@(private = "file")
write_signed :: proc "contextless" (w: ^Writer, number: i64) {
	util.rz_strbuf_appendf(w.output, "%lld", number)
}

@(private = "file")
name_of :: proc "contextless" (w: ^Writer, reg: cs.aarch64_reg) -> cstring {
	name := cs.cs_reg_name(w.handle, reg)
	return name if name != nil else "(null)"
}

@(private = "file")
register :: proc "contextless" (w: ^Writer, index: int) -> cstring {
	return name_of(w, arm64_register(w, index))
}

@(private = "file")
base_of :: proc "contextless" (w: ^Writer, index: int) -> cstring {
	base := arm64_operand(w, index).mem.base
	return name_of(w, base) if base != cs.AARCH64_REG_INVALID else "0"
}

@(private = "file")
is_word_register :: proc "contextless" (reg: cs.aarch64_reg) -> bool {
	switch reg {
	case cs.AARCH64_REG_W0 ..= cs.AARCH64_REG_W30, cs.AARCH64_REG_WSP, cs.AARCH64_REG_WZR:
		return true
	}
	return false
}

@(private = "file")
is_general_register :: proc "contextless" (reg: cs.aarch64_reg) -> bool {
	switch reg {
	case cs.AARCH64_REG_X0 ..= cs.AARCH64_REG_X28,
	     cs.AARCH64_REG_X29,
	     cs.AARCH64_REG_X30,
	     cs.AARCH64_REG_SP,
	     cs.AARCH64_REG_XZR:
		return true
	}
	return is_word_register(reg)
}

@(private = "file")
is_zero_register :: proc "contextless" (reg: cs.aarch64_reg) -> bool {
	return reg == cs.AARCH64_REG_XZR || reg == cs.AARCH64_REG_WZR
}

// The size of a register in bits, 0 if it is a vector without a scalar in it
@(private = "file")
size_of_register :: proc "contextless" (reg: cs.aarch64_reg) -> u32 {
	switch reg {
	case cs.AARCH64_REG_B0 ..= cs.AARCH64_REG_B31:
		return 8
	case cs.AARCH64_REG_H0 ..= cs.AARCH64_REG_H31:
		return 16
	case cs.AARCH64_REG_S0 ..= cs.AARCH64_REG_S31:
		return 32
	case cs.AARCH64_REG_D0 ..= cs.AARCH64_REG_D31:
		return 64
	case cs.AARCH64_REG_Q0 ..= cs.AARCH64_REG_Q31:
		return 128
	}
	if is_word_register(reg) {
		return 32
	}
	return 64 if is_general_register(reg) else 0
}

@(private = "file")
bits_of :: proc "contextless" (w: ^Writer, index: int) -> u32 {
	return size_of_register(arm64_register(w, index))
}

// The register of 64 bits which a write to reg changes, as the upper part becomes 0
@(private = "file")
written_register :: proc "contextless" (reg: cs.aarch64_reg) -> cs.aarch64_reg {
	switch reg {
	case cs.AARCH64_REG_W0 ..= cs.AARCH64_REG_W28:
		return cs.AARCH64_REG_X0 + (reg - cs.AARCH64_REG_W0)
	case cs.AARCH64_REG_W29:
		return cs.AARCH64_REG_X29
	case cs.AARCH64_REG_W30:
		return cs.AARCH64_REG_X30
	case cs.AARCH64_REG_WSP:
		return cs.AARCH64_REG_SP
	case cs.AARCH64_REG_WZR:
		return cs.AARCH64_REG_XZR
	case cs.AARCH64_REG_S0 ..= cs.AARCH64_REG_S31:
		return cs.AARCH64_REG_D0 + (reg - cs.AARCH64_REG_S0)
	case cs.AARCH64_REG_H0 ..= cs.AARCH64_REG_H31:
		return cs.AARCH64_REG_D0 + (reg - cs.AARCH64_REG_H0)
	case cs.AARCH64_REG_B0 ..= cs.AARCH64_REG_B31:
		return cs.AARCH64_REG_D0 + (reg - cs.AARCH64_REG_B0)
	}
	return reg
}

// Assigns the value on the stack to the first operand. It is cut to 32 bits if it
// can exceed a register of this size.
@(private = "file")
set :: proc "contextless" (w: ^Writer, can_exceed := false) {
	reg := arm64_register(w, 0)
	if can_exceed && size_of_register(reg) == 32 {
		write(w, ",0xffffffff,&")
	}
	write(w, ",", name_of(w, written_register(reg)), ",=")
}

// A register with the extension and the shift of an operand
@(private = "file")
write_shifted :: proc "contextless" (w: ^Writer, index: int, reg: cs.aarch64_reg) {
	operand := arm64_operand(w, index)
	name := name_of(w, reg)
	if operand.shift.value != 0 {
		write_unsigned(w, u64(operand.shift.value))
		write(w, ",")
	}
	switch operand.ext {
	case cs.AARCH64_EXT_UXTB:
		write(w, "0xff,", name, ",&")
	case cs.AARCH64_EXT_UXTH:
		write(w, "0xffff,", name, ",&")
	case cs.AARCH64_EXT_UXTW:
		if is_word_register(reg) {
			write(w, name)
		} else {
			write(w, "0xffffffff,", name, ",&")
		}
	case cs.AARCH64_EXT_SXTB:
		write(w, "8,", name, ",~")
	case cs.AARCH64_EXT_SXTH:
		write(w, "16,", name, ",~")
	case cs.AARCH64_EXT_SXTW:
		write(w, "32,", name, ",~")
	case:
		write(w, name)
	}
	if operand.shift.value == 0 {
		return
	}
	switch operand.shift.type {
	case cs.AARCH64_SFT_LSR:
		write(w, ",>>")
	case cs.AARCH64_SFT_ASR:
		write(w, ",>>>>")
	case cs.AARCH64_SFT_ROR:
		write(w, ",>>>")
	case:
		// Capstone may give only the value for the shift of an extended register.
		write(w, ",<<")
	}
}

// The value of the last operand of an arithmetic operation
@(private = "file")
write_value :: proc "contextless" (w: ^Writer, index: int) {
	if arm64_is_register(w, index) {
		write_shifted(w, index, arm64_register(w, index))
	} else {
		write_signed(w, arm64_immediate(w, index) << arm64_operand(w, index).shift.value)
	}
}

// An operation of the operands 1 and 2, of which the bits of the last one can be
// inverted
@(private = "file")
calculate :: proc "contextless" (w: ^Writer, operator: cstring, invert := false) {
	bits := bits_of(w, 0)
	is_scalar := arm64_is_register(w, 0) && arm64_operand(w, 0).vas == 0 && bits > 0 && bits <= 64
	if !is_scalar || !arm64_is_register(w, 1) {
		return
	}
	write_value(w, 2)
	if invert {
		write(w, ",-1,^")
	}
	write(w, ",", register(w, 1), ",", operator)
	// The operands have the size of the result, unless they are shifted.
	can_exceed := true
	switch operator {
	case "&":
		can_exceed = false
	case "|", "^":
		can_exceed = invert || arm64_operand(w, 2).shift.value != 0
	}
	set(w, can_exceed)
}

// Sets the flags to those of the operand at index minus the next one.
@(private = "file")
compare :: proc "contextless" (w: ^Writer, index: int) {
	bits := bits_of(w, index)
	left := register(w, index)
	write_value(w, index + 1)
	util.rz_strbuf_appendf(
		w.output,
		",%s,==,$z,zf,:=,%u,$s,nf,:=,%u,$b,!,cf,:=,%u,",
		left,
		bits - 1,
		bits,
		bits - 1,
	)
	if !arm64_is_register(w, index + 1) {
		write(w, "$o,vf,:=")
		return
	}
	// $o is wrong if the subtrahend is the smallest number.
	// The operands have different signs and the result does not have that of the first one.
	write_value(w, index + 1)
	write(w, ",", left, ",-,", left, ",^,")
	write_value(w, index + 1)
	write(w, ",", left, ",^,&,>>,1,&,vf,:=")
}

// Sets tmp to the sum of the operand at index and the next one, and the flags to
// those of the addition.
@(private = "file")
compare_negative :: proc "contextless" (w: ^Writer, index: int) {
	bits := bits_of(w, index)
	left := register(w, index)
	write_value(w, index + 1)
	write(w, ",", left, ",+", ",0xffffffff,&" if bits == 32 else "", ",tmp,=")
	util.rz_strbuf_appendf(w.output, ",$z,zf,:=,%u,$s,nf,:=", bits - 1)
	// carry: both operands have the uppermost bit, or one of them has it and the result does not
	util.rz_strbuf_appendf(w.output, ",%u,", bits - 1)
	write_value(w, index + 1)
	write(w, ",", left, ",&,tmp,-1,^,")
	write_value(w, index + 1)
	write(w, ",", left, ",|,&,|,>>,1,&,cf,:=")
	// overflow: the operands have the same sign, which the result does not have
	util.rz_strbuf_appendf(w.output, ",%u,tmp,", bits - 1)
	write_value(w, index + 1)
	write(w, ",^,tmp,", left, ",^,&,>>,1,&,vf,:=")
}

// Sets tmp to the bits that the operand at index and the next one have in common,
// and the flags to those of the operation.
@(private = "file")
test_bits :: proc "contextless" (w: ^Writer, index: int) {
	write_value(w, index + 1)
	util.rz_strbuf_appendf(
		w.output,
		",%s,&,tmp,=,$z,zf,:=,%u,$s,nf,:=,0,cf,:=,0,vf,:=",
		register(w, index),
		bits_of(w, index) - 1,
	)
}

@(private = "file")
compare_if :: proc "contextless" (w: ^Writer) {
	condition := arm_condition(w.cc).esil
	if condition != nil {
		write(w, condition, ",?{,")
	}
	if w.id == cs.AARCH64_INS_CCMP {
		compare(w, 0)
	} else {
		compare_negative(w, 0)
	}
	if condition != nil {
		nzcv := u32(arm64_immediate(w, 2))
		util.rz_strbuf_appendf(
			w.output,
			",}{,%u,nf,:=,%u,zf,:=,%u,cf,:=,%u,vf,:=,}",
			nzcv >> 3 & 1,
			nzcv >> 2 & 1,
			nzcv >> 1 & 1,
			nzcv & 1,
		)
	}
}

@(private = "file")
low_bits :: #force_inline proc "contextless" (count: u32) -> u64 {
	return u64(1) << count - 1
}

// SBFM and UBFM, of which most of the shifts and extensions are aliases
@(private = "file")
move_bitfield :: proc "contextless" (w: ^Writer, rotation, last: u32, is_signed: bool) {
	bits := bits_of(w, 0)
	source := register(w, 1)
	if last < rotation {
		// The lowest bits move up.
		shift := bits - rotation
		width := last + 1
		reaches_end := shift + width == bits
		switch {
		case is_signed:
			util.rz_strbuf_appendf(w.output, "%u,%u,%s,~,<<", shift, width, source)
		case reaches_end:
			util.rz_strbuf_appendf(w.output, "%u,%s,<<", shift, source)
		case:
			util.rz_strbuf_appendf(w.output, "%u,%s,%llu,&,<<", shift, source, low_bits(width))
		}
		set(w, is_signed || reaches_end)
		return
	}
	width := last - rotation + 1
	is_shift := last == bits - 1
	switch {
	case is_shift:
		util.rz_strbuf_appendf(w.output, "%u,%s,%s", rotation, source, cstring(">>>>") if is_signed else ">>")
	case is_signed:
		util.rz_strbuf_appendf(w.output, "%u,%u,%s,>>,~", width, rotation, source)
	case:
		util.rz_strbuf_appendf(w.output, "%llu,%u,%s,>>,&", low_bits(width), rotation, source)
	}
	set(w, is_signed)
}

// BFM: inserts a bitfield into the other bits of the destination.
@(private = "file")
insert_bitfield :: proc "contextless" (w: ^Writer, rotation, last: u32) {
	target, source := register(w, 0), register(w, 1)
	if last < rotation {
		shift := bits_of(w, 0) - rotation
		mask := low_bits(last + 1)
		util.rz_strbuf_appendf(
			w.output,
			"%llu,%s,&,%u,%llu,%s,&,<<,|",
			~(mask << shift),
			target,
			shift,
			mask,
			source,
		)
	} else {
		mask := low_bits(last - rotation + 1)
		util.rz_strbuf_appendf(w.output, "%llu,%s,&,%llu,%u,%s,>>,&,|", ~mask, target, mask, rotation, source)
	}
	set(w)
}

// A shift or rotation by a register or an immediate, which only counts modulo the size
@(private = "file")
shift :: proc "contextless" (w: ^Writer, operator: cstring) {
	bits := bits_of(w, 0)
	if !is_general_register(arm64_register(w, 0)) {
		return
	}
	if distance := arm64_distance_register(w); distance != cs.AARCH64_REG_INVALID {
		util.rz_strbuf_appendf(w.output, "%u,%s,%%", bits, cs.cs_reg_name(w.handle, distance))
	} else {
		write_unsigned(w, u64(arm64_immediate(w, 2)) % u64(bits))
	}
	write(w, ",", register(w, 1), ",", operator)
	set(w, operator != ">>")
}

@(private = "file")
divide :: proc "contextless" (w: ^Writer, is_signed: bool) {
	dividend, divisor := register(w, 1), register(w, 2)
	// The result of a division by 0 is 0.
	write(w, divisor, ",!,?{,0,}{,")
	switch {
	case !is_signed:
		write(w, divisor, ",", dividend, ",/")
	case bits_of(w, 0) == 64:
		// Dividing by -1 can overflow.
		write(w, divisor, ",-1,^,!,?{,", dividend, ",0,-,}{,", divisor, ",", dividend, ",~/,}")
	case:
		write(w, "32,", divisor, ",~,32,", dividend, ",~,~/")
	}
	write(w, ",}")
	set(w, is_signed)
}

@(rodata, private = "file")
swap_masks := [?]u64 {
	0x5555555555555555,
	0x3333333333333333,
	0x0f0f0f0f0f0f0f0f,
	0x00ff00ff00ff00ff,
	0x0000ffff0000ffff,
	0x00000000ffffffff,
}

// Swaps neighbouring parts of 1, 2, 4, ... bits.
@(private = "file")
reverse_bits :: proc "contextless" (w: ^Writer) {
	bits := bits_of(w, 0)
	if !is_general_register(arm64_register(w, 0)) {
		return
	}
	write(w, register(w, 1), ",tmp,=,")
	for full_mask, i in swap_masks {
		size := u32(1) << uint(i)
		if size >= bits {
			break
		}
		mask := full_mask & low_bits(bits)
		util.rz_strbuf_appendf(w.output, "%u,0x%llx,tmp,&,<<,0x%llx,%u,tmp,>>,&,|,tmp,=,", size, mask, mask, size)
	}
	write(w, "tmp")
	set(w)
}

// Moves the lowest bytes of all parts, which mask covers, to the other end of these
// parts, and so on.
@(private = "file")
reverse_parts :: proc "contextless" (w: ^Writer, bits: u32, mask: cstring) {
	source := register(w, 1)
	util.rz_strbuf_appendf(w.output, "%u,%s,%s,&,<<,tmp,=,", bits - 8, mask, source)
	for from := u32(8); from < bits; from += 8 {
		to := bits - 8 - from
		if to > 0 {
			util.rz_strbuf_appendf(w.output, "%u,", to)
		}
		util.rz_strbuf_appendf(w.output, "%s,%u,%s,>>,&,", mask, from, source)
		write(w, "<<," if to > 0 else "", "tmp,|=,")
	}
	write(w, "tmp")
	set(w)
}

@(private = "file")
reverse_bytes :: proc "contextless" (w: ^Writer) {
	if !is_general_register(arm64_register(w, 0)) {
		return
	}
	switch w.id {
	case cs.AARCH64_INS_REV16:
		source := register(w, 1)
		write(w, "8,0xff00ff00ff00ff00,", source, ",&,>>,tmp,=,")
		write(w, "8,0x00ff00ff00ff00ff,", source, ",&,<<,tmp,|=,tmp")
		set(w)
	case cs.AARCH64_INS_REV32:
		reverse_parts(w, 32, "0x000000ff000000ff")
	case:
		reverse_parts(w, 64 if bits_of(w, 1) == 64 else 32, "0xff")
	}
}

// A binary search for the highest bit
//
// The steps count only to the size - 1, so one is missing if there is no bit.
@(private = "file")
count_leading_zeros :: proc "contextless" (w: ^Writer) {
	bits := bits_of(w, 0)
	if !is_general_register(arm64_register(w, 0)) {
		return
	}
	source := register(w, 1)
	write(w, source, ",tmp,=,0")
	for step := bits / 2; step > 0; step /= 2 {
		mask := low_bits(step) << (bits - step)
		util.rz_strbuf_appendf(w.output, ",tmp,0x%llx,&,!,?{,%u,tmp,<<=,%u,+,}", mask, step, step)
	}
	write(w, ",", source, ",!,+")
	set(w)
}

// The number of bytes which the instruction accesses, for a register the register's size
@(private = "file")
access_size :: proc "contextless" (w: ^Writer, index: int) -> u32 {
	switch w.id {
	case cs.AARCH64_INS_LDRB,
	     cs.AARCH64_INS_LDARB,
	     cs.AARCH64_INS_LDAXRB,
	     cs.AARCH64_INS_LDXRB,
	     cs.AARCH64_INS_LDURB,
	     cs.AARCH64_INS_LDRSB,
	     cs.AARCH64_INS_LDURSB,
	     cs.AARCH64_INS_STRB,
	     cs.AARCH64_INS_STURB,
	     cs.AARCH64_INS_STXRB,
	     cs.AARCH64_INS_STLRB,
	     cs.AARCH64_INS_STLXRB,
	     cs.AARCH64_INS_LDAPRB,
	     cs.AARCH64_INS_LDAPURB,
	     cs.AARCH64_INS_LDAPURSB,
	     cs.AARCH64_INS_LDLARB,
	     cs.AARCH64_INS_STLURB,
	     cs.AARCH64_INS_STLLRB:
		return 1
	case cs.AARCH64_INS_LDRH,
	     cs.AARCH64_INS_LDARH,
	     cs.AARCH64_INS_LDXRH,
	     cs.AARCH64_INS_LDAXRH,
	     cs.AARCH64_INS_LDURH,
	     cs.AARCH64_INS_LDRSH,
	     cs.AARCH64_INS_LDURSH,
	     cs.AARCH64_INS_STRH,
	     cs.AARCH64_INS_STURH,
	     cs.AARCH64_INS_STXRH,
	     cs.AARCH64_INS_STLRH,
	     cs.AARCH64_INS_STLXRH,
	     cs.AARCH64_INS_LDAPRH,
	     cs.AARCH64_INS_LDAPURH,
	     cs.AARCH64_INS_LDAPURSH,
	     cs.AARCH64_INS_LDLARH,
	     cs.AARCH64_INS_STLURH,
	     cs.AARCH64_INS_STLLRH:
		return 2
	case cs.AARCH64_INS_LDRSW, cs.AARCH64_INS_LDURSW, cs.AARCH64_INS_LDPSW, cs.AARCH64_INS_LDAPURSW:
		return 4
	}
	return bits_of(w, index) / 8
}

// The address of the operand 1, whose base is changed first if it is pre-indexed. It
// is also in tmp if the base changes afterwards.
@(private = "file")
write_address :: proc "contextless" (w: ^Writer) {
	operand := arm64_operand(w, 1)
	if arm64_is_immediate(w, 1) {
		// a literal, whose address is computed by Capstone
		write_signed(w, operand.imm)
		return
	}
	base := base_of(w, 1)
	if operand.mem.index != cs.AARCH64_REG_INVALID {
		if operand.shift.value != 0 || operand.ext != cs.AARCH64_EXT_INVALID {
			write_shifted(w, 1, operand.mem.index)
			write(w, ",", base, ",+")
		} else {
			write(w, base, ",", name_of(w, operand.mem.index), ",+")
		}
		return
	}
	if arm64_is_post_indexed(w) {
		write(w, "0,", base, ",+,DUP,tmp,=")
		return
	}
	displacement := operand.mem.disp
	switch {
	case displacement < 0:
		write_signed(w, -displacement)
		write(w, ",", base, ",-")
	case operand.mem.base == cs.AARCH64_REG_INVALID:
		write_signed(w, displacement)
	case:
		write_signed(w, displacement)
		write(w, ",", base, ",+")
	}
	write(w, ",DUP,tmp,=")
	if arm64_is_pre_indexed(w) {
		write(w, ",tmp,", base, ",=")
	}
}

// The change of the base after the access
@(private = "file")
write_post_index :: proc "contextless" (w: ^Writer) {
	memory := &arm64_operand(w, 1).mem
	if arm64_is_memory(w, 1) && memory.index == cs.AARCH64_REG_INVALID && arm64_is_post_indexed(w) {
		util.rz_strbuf_appendf(w.output, ",tmp,%lld,+,%s,=", memory.disp, base_of(w, 1))
	}
}

@(private = "file")
load :: proc "contextless" (w: ^Writer, is_signed: bool) {
	size := access_size(w, 0)
	if size == 0 {
		return
	}
	if is_signed {
		util.rz_strbuf_appendf(w.output, "%u,", size * 8)
	}
	write_address(w)
	util.rz_strbuf_appendf(w.output, ",[%u]", size)
	if is_signed {
		write(w, ",~")
	}
	set(w, is_signed)
	write_post_index(w)
}

@(private = "file")
store :: proc "contextless" (w: ^Writer) {
	size := access_size(w, 0)
	if size == 0 {
		return
	}
	write(w, register(w, 0), ",")
	write_address(w)
	util.rz_strbuf_appendf(w.output, ",=[%u]", size)
	write_post_index(w)
}

// LDP, STP and similar instructions, whose operands are two registers and the memory
@(private = "file")
access_pair :: proc "contextless" (w: ^Writer, is_load: bool, is_signed := false) {
	size := access_size(w, 0)
	if size == 0 {
		return
	}
	base := base_of(w, 2)
	is_pre, is_post := arm64_is_pre_indexed(w), arm64_is_post_indexed(w)
	displacement := arm64_operand(w, 2).mem.disp
	operator: cstring = "-" if displacement < 0 else "+"
	change_base :: proc "contextless" (w: ^Writer, base: cstring, displacement: i64, operator: cstring) {
		util.rz_strbuf_appendf(w.output, "%llu,%s,%s=", abs(displacement), base, operator)
	}
	write_pair_address :: proc "contextless" (w: ^Writer, base: cstring, displacement: i64, operator: cstring) {
		if arm64_is_pre_indexed(w) || arm64_is_post_indexed(w) {
			write(w, base)
		} else {
			util.rz_strbuf_appendf(w.output, "%llu,%s,%s", abs(displacement), base, operator)
		}
	}
	if is_pre {
		change_base(w, base, displacement, operator)
		write(w, ",")
	}
	if is_load {
		// Both values are loaded before the first register changes, which can be the base.
		extend: cstring = ",~" if is_signed else ""
		if is_signed {
			util.rz_strbuf_appendf(w.output, "%u,", size * 8)
		}
		util.rz_strbuf_appendf(w.output, "%u,", size)
		write_pair_address(w, base, displacement, operator)
		util.rz_strbuf_appendf(w.output, ",+,[%u]%s,", size, extend)
		if is_signed {
			util.rz_strbuf_appendf(w.output, "%u,", size * 8)
		}
		write_pair_address(w, base, displacement, operator)
		util.rz_strbuf_appendf(w.output, ",[%u]%s", size, extend)
		for index in 0 ..< 2 {
			write(w, ",", name_of(w, written_register(arm64_register(w, index))), ",=")
		}
	} else {
		write(w, register(w, 0), ",")
		write_pair_address(w, base, displacement, operator)
		util.rz_strbuf_appendf(w.output, ",=[%u],%s,", size, register(w, 1))
		write_pair_address(w, base, displacement, operator)
		util.rz_strbuf_appendf(w.output, ",%u,+,=[%u]", size, size)
	}
	if is_post {
		write(w, ",")
		change_base(w, base, displacement, operator)
	}
}

// STXP and STLXP, which always succeed. The operands are the register of the result, the
// two stored registers and the memory without an offset.
@(private = "file")
store_exclusive_pair :: proc "contextless" (w: ^Writer) {
	size, base := access_size(w, 1), base_of(w, 3)
	util.rz_strbuf_appendf(
		w.output,
		"%s,%s,=[%u],%s,%u,%s,+,=[%u],0",
		register(w, 1),
		base,
		size,
		register(w, 2),
		size,
		base,
		size,
	)
	set(w)
}

// CSEL and CSINC, which increments the second value
@(private = "file")
select_value :: proc "contextless" (w: ^Writer) {
	Value :: struct {
		text:           cstring,
		is_incremented: bool,
	}
	condition := w.cc
	first, second := Value{register(w, 1), false}, Value{register(w, 2), false}
	can_exceed := false
	if w.id == cs.AARCH64_INS_CSINC {
		second.is_incremented = true
		can_exceed = true
		// The aliases have the opposite condition, which differs in the lowest bit.
		switch w.alias_id {
		case cs.AARCH64_INS_ALIAS_CSET:
			condition ~= 1
			first, second = {"1", false}, {"0", false}
			can_exceed = false
		case cs.AARCH64_INS_ALIAS_CINC:
			condition ~= 1
			first, second = {first.text, true}, first
		}
	}
	write_choice :: proc "contextless" (w: ^Writer, value: Value) {
		if value.is_incremented {
			write(w, "1,", value.text, ",+")
		} else {
			write(w, value.text)
		}
	}
	if text := arm_condition(condition).esil; text != nil {
		write(w, text, ",?{,")
		write_choice(w, first)
		write(w, ",}{,")
		write_choice(w, second)
		write(w, ",}")
	} else {
		write_choice(w, first)
	}
	set(w, can_exceed)
}

// Jumps to the address in an operand.
@(private = "file")
jump :: proc "contextless" (w: ^Writer, index: int) {
	write_signed(w, arm64_immediate(w, index))
	write(w, ",pc,=")
}

@(private = "file")
jump_if :: proc "contextless" (w: ^Writer, index: int) {
	write(w, ",?{,")
	jump(w, index)
	write(w, ",}")
}

// Writes nothing if there is no ESIL for the instruction.
@(private = "file")
write_instruction :: proc "contextless" (w: ^Writer) {
	is_general := is_general_register(arm64_register(w, 0))
	switch w.id {
	case cs.AARCH64_INS_REV, cs.AARCH64_INS_REV32, cs.AARCH64_INS_REV16:
		reverse_bytes(w)
	case cs.AARCH64_INS_RBIT:
		reverse_bits(w)
	case cs.AARCH64_INS_CLZ:
		count_leading_zeros(w)
	case cs.AARCH64_INS_ADR, cs.AARCH64_INS_ADRP:
		write_signed(w, arm64_immediate(w, 1))
		set(w)
	case cs.AARCH64_INS_SMADDL:
		write(w, "32,", register(w, 2), ",~,32,", register(w, 1), ",~,*,", register(w, 3), ",+")
		set(w)
	case cs.AARCH64_INS_UMADDL, cs.AARCH64_INS_MADD:
		write(w, register(w, 2), ",", register(w, 1), ",*,", register(w, 3), ",+")
		set(w, true)
	case cs.AARCH64_INS_MSUB:
		write(w, register(w, 2), ",", register(w, 1), ",*,", register(w, 3), ",-")
		set(w, true)
	case cs.AARCH64_INS_SMULL:
		if is_general {
			write(w, "32,", register(w, 2), ",~,32,", register(w, 1), ",~,*")
			set(w)
		}
	case cs.AARCH64_INS_UMULL:
		if is_general {
			write(w, register(w, 1), ",", register(w, 2), ",*")
			set(w)
		}
	case cs.AARCH64_INS_ADD:
		calculate(w, "+")
	case cs.AARCH64_INS_SUB:
		calculate(w, "-")
	case cs.AARCH64_INS_MUL:
		calculate(w, "*")
	case cs.AARCH64_INS_AND:
		calculate(w, "&")
	case cs.AARCH64_INS_ORR:
		calculate(w, "|")
	case cs.AARCH64_INS_EOR:
		calculate(w, "^")
	case cs.AARCH64_INS_ORN:
		calculate(w, "|", invert = true)
	case cs.AARCH64_INS_EON:
		calculate(w, "^", invert = true)
	case cs.AARCH64_INS_BIC:
		if w.op_count == 3 {
			calculate(w, "&", invert = true)
		}
	case cs.AARCH64_INS_ADC:
		write(w, "cf,", register(w, 2), ",+,", register(w, 1), ",+")
		set(w, true)
	case cs.AARCH64_INS_SBC:
		write(w, "cf,!,", register(w, 2), ",+,", register(w, 1), ",-")
		set(w, true)
	case cs.AARCH64_INS_LSL:
		shift(w, "<<")
	case cs.AARCH64_INS_LSR:
		shift(w, ">>")
	case cs.AARCH64_INS_ASR:
		shift(w, ">>>>")
	case cs.AARCH64_INS_ROR:
		shift(w, ">>>")
	case cs.AARCH64_INS_SDIV, cs.AARCH64_INS_UDIV:
		if arm64_is_register(w, 2) && is_general {
			divide(w, w.id == cs.AARCH64_INS_SDIV)
		}
	case cs.AARCH64_INS_EXTR:
		lowest := u64(arm64_immediate(w, 3))
		util.rz_strbuf_appendf(
			w.output,
			"%llu,%s,>>,%llu,%s,<<,|",
			lowest,
			register(w, 2),
			u64(bits_of(w, 0)) - lowest,
			register(w, 1),
		)
		set(w, true)
	case cs.AARCH64_INS_MOV:
		is_immediate := !arm64_is_register(w, 1)
		if is_general && (is_immediate || is_general_register(arm64_register(w, 1))) {
			write_value(w, 1)
			set(w, is_immediate)
		}
	case cs.AARCH64_INS_MOVN:
		write_value(w, 1)
		write(w, ",-1,^")
		set(w, true)
	case cs.AARCH64_INS_MOVZ:
		write_value(w, 1)
		set(w)
	case cs.AARCH64_INS_MOVK:
		position := arm64_operand(w, 1).shift.value
		util.rz_strbuf_appendf(
			w.output,
			"0x%llx,%s,&,%llu,|",
			~(u64(0xffff) << position),
			register(w, 0),
			u64(arm64_immediate(w, 1)) << position,
		)
		set(w)
	case cs.AARCH64_INS_LDR,
	     cs.AARCH64_INS_LDRB,
	     cs.AARCH64_INS_LDRH,
	     cs.AARCH64_INS_LDUR,
	     cs.AARCH64_INS_LDURB,
	     cs.AARCH64_INS_LDURH,
	     cs.AARCH64_INS_LDXR,
	     cs.AARCH64_INS_LDXRB,
	     cs.AARCH64_INS_LDXRH,
	     cs.AARCH64_INS_LDAXR,
	     cs.AARCH64_INS_LDAXRB,
	     cs.AARCH64_INS_LDAXRH,
	     cs.AARCH64_INS_LDAR,
	     cs.AARCH64_INS_LDARB,
	     cs.AARCH64_INS_LDARH,
	     cs.AARCH64_INS_LDAPR,
	     cs.AARCH64_INS_LDAPRB,
	     cs.AARCH64_INS_LDAPRH,
	     cs.AARCH64_INS_LDAPUR,
	     cs.AARCH64_INS_LDAPURB,
	     cs.AARCH64_INS_LDAPURH,
	     cs.AARCH64_INS_LDLAR,
	     cs.AARCH64_INS_LDLARB,
	     cs.AARCH64_INS_LDLARH:
		load(w, false)
	case cs.AARCH64_INS_LDRSB,
	     cs.AARCH64_INS_LDRSH,
	     cs.AARCH64_INS_LDRSW,
	     cs.AARCH64_INS_LDURSB,
	     cs.AARCH64_INS_LDURSH,
	     cs.AARCH64_INS_LDURSW,
	     cs.AARCH64_INS_LDAPURSB,
	     cs.AARCH64_INS_LDAPURSH,
	     cs.AARCH64_INS_LDAPURSW:
		load(w, true)
	case cs.AARCH64_INS_STR,
	     cs.AARCH64_INS_STRB,
	     cs.AARCH64_INS_STRH,
	     cs.AARCH64_INS_STUR,
	     cs.AARCH64_INS_STURB,
	     cs.AARCH64_INS_STURH,
	     cs.AARCH64_INS_STLR,
	     cs.AARCH64_INS_STLRB,
	     cs.AARCH64_INS_STLRH,
	     cs.AARCH64_INS_STLUR,
	     cs.AARCH64_INS_STLURB,
	     cs.AARCH64_INS_STLURH,
	     cs.AARCH64_INS_STLLR,
	     cs.AARCH64_INS_STLLRB,
	     cs.AARCH64_INS_STLLRH:
		store(w)
	case cs.AARCH64_INS_STXR,
	     cs.AARCH64_INS_STXRB,
	     cs.AARCH64_INS_STXRH,
	     cs.AARCH64_INS_STLXR,
	     cs.AARCH64_INS_STLXRB,
	     cs.AARCH64_INS_STLXRH:
		// The store always succeeds.
		util.rz_strbuf_appendf(
			w.output,
			"%s,%s,%lld,+,=[%u],0",
			register(w, 1),
			base_of(w, 2),
			arm64_operand(w, 2).mem.disp,
			access_size(w, 1),
		)
		set(w)
	case cs.AARCH64_INS_STXP, cs.AARCH64_INS_STLXP:
		store_exclusive_pair(w)
	case cs.AARCH64_INS_LDPSW:
		access_pair(w, true, true)
	case cs.AARCH64_INS_LDP,
	     cs.AARCH64_INS_LDNP,
	     cs.AARCH64_INS_LDIAPP,
	     cs.AARCH64_INS_LDXP,
	     cs.AARCH64_INS_LDAXP:
		access_pair(w, true)
	case cs.AARCH64_INS_STNP, cs.AARCH64_INS_STP, cs.AARCH64_INS_STILP:
		access_pair(w, false)
	case cs.AARCH64_INS_SUBS:
		compare(w, 1)
		if !is_zero_register(arm64_register(w, 0)) {
			write(w, ",")
			calculate(w, "-")
		}
	case cs.AARCH64_INS_ADDS, cs.AARCH64_INS_ANDS:
		if w.id == cs.AARCH64_INS_ADDS {
			compare_negative(w, 1)
		} else {
			test_bits(w, 1)
		}
		if !is_zero_register(arm64_register(w, 0)) {
			write(w, ",tmp")
			set(w)
		}
	case cs.AARCH64_INS_BFM:
		insert_bitfield(w, u32(arm64_immediate(w, 2)), u32(arm64_immediate(w, 3)))
	case cs.AARCH64_INS_UBFM, cs.AARCH64_INS_SBFM:
		is_signed := w.id == cs.AARCH64_INS_SBFM
		move_bitfield(w, u32(arm64_immediate(w, 2)), u32(arm64_immediate(w, 3)), is_signed)
	case cs.AARCH64_INS_CSINC, cs.AARCH64_INS_CSEL, cs.AARCH64_INS_FCSEL:
		select_value(w)
	case cs.AARCH64_INS_CCMP, cs.AARCH64_INS_CCMN:
		compare_if(w)
	case cs.AARCH64_INS_FCMP:
		if arm64_is_register(w, 1) {
			compare(w, 0)
		}
	case cs.AARCH64_INS_B:
		// Capstone computes the address of the target.
		if condition := arm_condition(w.cc).esil; condition != nil {
			write(w, condition)
			jump_if(w, 0)
		} else {
			jump(w, 0)
		}
	case cs.AARCH64_INS_BL:
		write(w, "pc,lr,=,")
		jump(w, 0)
	case cs.AARCH64_INS_BR:
		write(w, register(w, 0), ",pc,=")
	case cs.AARCH64_INS_BLR:
		if arm64_register(w, 0) == cs.AARCH64_REG_X30 {
			write(w, "lr,tmp,=,pc,lr,=,tmp,pc,=")
		} else {
			write(w, "pc,lr,=,", register(w, 0), ",pc,=")
		}
	case cs.AARCH64_INS_RET:
		is_link := w.op_count == 0 || arm64_register(w, 0) == cs.AARCH64_REG_X30
		write(w, "lr" if is_link else register(w, 0), ",pc,=")
	case cs.AARCH64_INS_ERET:
		write(w, "lr,pc,=")
	case cs.AARCH64_INS_CBZ:
		write(w, register(w, 0), ",!")
		jump_if(w, 1)
	case cs.AARCH64_INS_CBNZ:
		write(w, register(w, 0))
		jump_if(w, 1)
	case cs.AARCH64_INS_TBZ, cs.AARCH64_INS_TBNZ:
		write_signed(w, arm64_immediate(w, 1))
		write(w, ",1,<<,", register(w, 0), ",&", ",!" if w.id == cs.AARCH64_INS_TBZ else "")
		jump_if(w, 2)
	case cs.AARCH64_INS_SVC:
		write_unsigned(w, u64(arm64_immediate(w, 0)))
		write(w, ",$")
	}
}

arm64_esil :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction) {
	util.rz_strbuf_init(&op.esil)
	w := Writer{insn, &op.esil}
	write_instruction(&w)
	condition := arm_condition(insn.cc).esil
	if condition != nil && util.rz_strbuf_is_empty(&op.esil) {
		// only the condition, as nothing describes the operation
		write(&w, condition, ",?{,,}")
	}
}
