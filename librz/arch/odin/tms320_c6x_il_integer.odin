// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lift of the C6000 instructions on words and on longs of 40 bits: arithmetic,
// logic, compares, bit fields and shifts.
//
// A long is a register pair, of which the odd register holds the bits 39:32 (SPRUFE8B
// 2.1). It is computed with 64 bits.
package rz_arch

import il "rz:il/odin"

@(private = "file")
LONG_MASK :: 0xff_ffff_ffff
@(private = "file")
LONG_MAX :: 0x7f_ffff_ffff
@(private = "file")
LONG_MIN :: -0x80_0000_0000

@(private = "file")
Operation :: proc "c" (a, b: ^il.Pure) -> ^il.Pure

// The long in a pair, sign-extended, or nil if the operand is no pair.
@(private = "file")
read_long :: proc "contextless" (operand: ^C6x_Operand) -> ^il.Pure {
	pair := c6x_read_pair(operand)
	return pair != nil ? il_shiftra(il_shiftl0(pair, il_u32(24)), il_u32(24)) : nil
}

// An operand of long arithmetic, a pair or a word, widened by its signedness.
@(private = "file")
read_wide :: proc "contextless" (operand: ^C6x_Operand, is_signed: bool) -> ^il.Pure {
	if operand.kind == .Regpair {
		return is_signed ? read_long(operand) : il_logand(c6x_read_pair(operand), il_u64(LONG_MASK))
	}
	word := c6x_read_word_of(operand)
	return word != nil ? c6x_extend(64, word, is_signed) : nil
}

@(private = "file")
read_wide_operands :: proc "contextless" (
	insn: ^C6x_Instruction,
	is_signed: bool,
) -> (
	a, b: ^il.Pure,
	ok: bool,
) {
	a = read_wide(&insn.ops[0], is_signed)
	b = read_wide(&insn.ops[1], is_signed)
	if a == nil || b == nil {
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		return nil, nil, false
	}
	return a, b, true
}

@(private = "file")
write_long :: proc "contextless" (operand: ^C6x_Operand, value: ^il.Pure) -> ^il.Effect {
	return c6x_write_pair(operand, il_logand(value, il_u64(LONG_MASK)))
}

// Whether an operand is a pair, which makes an integer form a long one.
@(private = "file")
is_long_form :: proc "contextless" (insn: ^C6x_Instruction) -> bool {
	for &operand in insn.ops[:insn.nops] {
		if operand.kind == .Regpair {
			return true
		}
	}
	return false
}

@(private = "file")
lift_binary :: proc "contextless" (
	insn: ^C6x_Instruction,
	operation: Operation,
	is_signed := true,
) -> ^il.Effect {
	destination := &insn.ops[2]
	if is_long_form(insn) {
		a, b, ok := read_wide_operands(insn, is_signed)
		return ok ? write_long(destination, operation(a, b)) : nil
	}
	a, b, ok := c6x_read_words(insn)
	return ok ? c6x_write_word(destination, operation(a, b)) : nil
}

// A C66x form does the operation on both registers of a pair.
@(private = "file")
lift_logic :: proc "contextless" (insn: ^C6x_Instruction, operation: Operation) -> ^il.Effect {
	if insn.nops != 3 || insn.ops[2].kind != .Regpair {
		return lift_binary(insn, operation)
	}
	words: [2]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_lanes(insn, u8(i))
		if !ok {
			il.rz_il_op_pure_free(words[0])
			return nil
		}
		word = operation(a, b)
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

@(private = "file")
and_not :: proc "c" (a, b: ^il.Pure) -> ^il.Pure {
	return il_logand(a, il_lognot(b))
}

@(private = "file")
lift_compare :: proc "contextless" (
	insn: ^C6x_Instruction,
	compare: Operation,
	is_signed := true,
) -> ^il.Effect {
	a, b: ^il.Pure
	ok: bool
	if is_long_form(insn) {
		a, b, ok = read_wide_operands(insn, is_signed)
	} else {
		a, b, ok = c6x_read_words(insn)
	}
	return ok ? c6x_write_word(&insn.ops[2], il_bool_to_bv(compare(a, b), 32)) : nil
}

@(private = "file")
lift_zero :: proc "contextless" (operand: ^C6x_Operand) -> ^il.Effect {
	#partial switch operand.kind {
	case .Reg:
		return il_setg(c6x_register_name(operand.v.reg), il_u32(0))
	case .Regpair:
		return il_seq(
			il_setg(c6x_register_name(operand.v.reg), il_u32(0)),
			il_setg(c6x_register_name(operand.v.reg, 1), il_u32(0)),
		)
	}
	return nil
}

@(private = "file")
lift_negate :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	if long := read_long(&insn.ops[0]); long != nil {
		return write_long(&insn.ops[1], il_neg(long))
	}
	word := c6x_read_word_of(&insn.ops[0])
	return word != nil ? c6x_write_word(&insn.ops[1], il_neg(word)) : nil
}

// The absolute value, with the smallest number saturating to the greatest one.
@(private = "file")
absolute :: proc "contextless" (value: ^il.Pure, zero, lowest, highest: ^il.Pure) -> ^il.Pure {
	return il_let(
		"_a",
		value,
		il_ite(
			il_sge(il_varlp("_a"), zero),
			il_varlp("_a"),
			il_ite(il_eq(il_varlp("_a"), lowest), highest, il_neg(il_varlp("_a"))),
		),
	)
}

@(private = "file")
lift_absolute :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	if long := read_long(&insn.ops[0]); long != nil {
		return c6x_write_pair(&insn.ops[1], absolute(long, il_s64(0), il_s64(LONG_MIN), il_s64(LONG_MAX)))
	}
	word := c6x_read_word_of(&insn.ops[0])
	if word == nil {
		return nil
	}
	return c6x_write_word(&insn.ops[1], absolute(word, il_s32(0), il_u32(0x80000000), il_u32(0x7fffffff)))
}

// Count the leading zeros of a value of width bits into a local, which the caller
// reads afterwards; zero has width of them. Shifting left until the top bit is set
// takes one loop, at the cost of an effect. The local with the shifted copy is named
// by the width, since one lift may count both.
@(private = "file")
count_leading_zeros :: proc "contextless" (result: cstring, value: ^il.Pure, width: u32) -> ^il.Effect {
	copy: cstring = width == 64 ? "_clzv64" : "_clzv"
	return il_seq(
		il_setl(copy, value),
		il_setl(result, il_u32(0)),
		il_repeat(
			il_and(il_ult(il_varl(result), il_u32(u64(width))), il_inv(il_msb(il_varl(copy)))),
			il_seq(
				il_setl(copy, il_shiftl0(il_varl(copy), il_un(width, 1))),
				il_setl(result, il_add(il_varl(result), il_u32(1))),
			),
		),
	)
}

// LMBD: the leading bits before the first one, or before the first zero, as bit 0 of
// src1 says.
@(private = "file")
lift_leftmost_bit :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	wanted, value, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	searched := il_let(
		"_lm",
		value,
		il_ite(il_is_zero(il_logand(wanted, il_u32(1))), il_lognot(il_varlp("_lm")), il_varlp("_lm")),
	)
	return il_seq(count_leading_zeros("_n", searched, 32), c6x_write_word(&insn.ops[2], il_varl("_n")))
}

// NORM: the redundant sign bits. XOR with the sign turns the leading run of sign bits
// into zeros, of which the sign itself is not redundant.
@(private = "file")
lift_norm :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	name: cstring = "_nm"
	width, extra := u32(32), u64(1)
	value: ^il.Pure
	if long := read_long(&insn.ops[0]); long != nil {
		name, value = "_nl", long
		width, extra = 64, 64 - 40 + 1
	} else {
		value = c6x_read_word_of(&insn.ops[0])
		if value == nil {
			return nil
		}
	}
	folded := il_let(
		name,
		value,
		il_logxor(il_varlp(name), il_shiftra(il_varlp(name), il_u32(u64(width - 1)))),
	)
	return il_seq(
		count_leading_zeros("_n", folded, width),
		c6x_write_word(&insn.ops[1], il_sub(il_varl("_n"), il_u32(extra))),
	)
}

@(private = "file")
shift_right_logical :: proc "c" (value, distance: ^il.Pure) -> ^il.Pure {
	return il_shiftr0(value, distance)
}

// EXT and EXTU: a shift left and one back right, by constants or by the bits 9:5 and
// 4:0 of a register.
@(private = "file")
lift_extract :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	shift_right := insn.id == .Ext ? il_shiftra : shift_right_logical
	if insn.nops == 3 {
		value, field, ok := c6x_read_words(insn)
		if !ok {
			return nil
		}
		left := il_logand(il_shiftr0(il_varlp("_f"), il_u32(5)), il_u32(0x1f))
		right := il_logand(il_varlp("_f"), il_u32(0x1f))
		return c6x_write_word(&insn.ops[2], il_let("_f", field, shift_right(il_shiftl0(value, left), right)))
	}
	if insn.ops[1].kind != .Imm || insn.ops[2].kind != .Imm {
		return nil
	}
	value := c6x_read_word_of(&insn.ops[0])
	if value == nil {
		return nil
	}
	left := il_u32(u64(insn.ops[1].v.imm.value))
	right := il_u32(u64(insn.ops[2].v.imm.value))
	return c6x_write_word(&insn.ops[3], shift_right(il_shiftl0(value, left), right))
}

// SET and CLR: the bits from the first to the last set or cleared, given by constants
// or by the bits 9:5 and 4:0 of a register. If the last is below the first the value
// is copied.
@(private = "file")
lift_bit_field :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	is_set := insn.id == .Set
	if insn.nops == 3 {
		value, field, ok := c6x_read_words(insn)
		if !ok {
			return nil
		}
		length := il_sub(il_u32(31), il_sub(il_varlp("_cb"), il_varlp("_ca")))
		mask := il_shiftl0(il_shiftr0(il_u32(0xffffffff), length), il_varlp("_ca"))
		changed := is_set ? il_logor(il_varlp("_s"), mask) : il_logand(il_varlp("_s"), il_lognot(mask))
		result := il_ite(il_uge(il_varlp("_cb"), il_varlp("_ca")), changed, il_varlp("_s"))
		result = il_let("_cb", il_logand(il_varlp("_f"), il_u32(0x1f)), result)
		result = il_let("_ca", il_logand(il_shiftr0(il_varlp("_f"), il_u32(5)), il_u32(0x1f)), result)
		return c6x_write_word(&insn.ops[2], il_let("_s", value, il_let("_f", field, result)))
	}
	if insn.ops[1].kind != .Imm || insn.ops[2].kind != .Imm {
		return nil
	}
	value := c6x_read_word_of(&insn.ops[0])
	if value == nil {
		return nil
	}
	first := u32(insn.ops[1].v.imm.value) & 0x1f
	last := u32(insn.ops[2].v.imm.value) & 0x1f
	if last >= first {
		mask := max(u32) >> (31 - (last - first)) << first
		value = is_set ? il_logor(value, il_u32(u64(mask))) : il_logand(value, il_u32(u64(~mask)))
	}
	return c6x_write_word(&insn.ops[3], value)
}

// A shift of 32 bits: only the six LSBs of a register count, and what is past the
// width leaves zeros or the sign.
@(private = "file")
read_count :: proc "contextless" (operand: ^C6x_Operand) -> ^il.Pure {
	count := c6x_read_word_of(operand)
	return operand.kind == .Reg ? il_logand(count, il_u32(0x3f)) : count
}

@(private = "file")
lift_shift_left :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	source := &insn.ops[0]
	destination := &insn.ops[2]
	is_long := destination.kind == .Regpair
	value := is_long && source.kind == .Regpair ? read_long(source) : c6x_read_word_of(source)
	count := read_count(&insn.ops[1])
	if value == nil || count == nil {
		il.rz_il_op_pure_free(value)
		il.rz_il_op_pure_free(count)
		return nil
	}
	if !is_long {
		return c6x_write_word(destination, il_shiftl0(value, count))
	}
	if source.kind != .Regpair {
		value = il_unsigned(64, value)
	}
	return write_long(destination, il_shiftl0(value, count))
}

@(private = "file")
lift_shift_right :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	source := &insn.ops[0]
	is_arithmetic := insn.id == .Shr
	is_long := source.kind == .Regpair
	value := is_long ? read_wide(source, is_arithmetic) : c6x_read_word_of(source)
	count := read_count(&insn.ops[1])
	if value == nil || count == nil {
		il.rz_il_op_pure_free(value)
		il.rz_il_op_pure_free(count)
		return nil
	}
	result := is_arithmetic ? il_shiftra(value, count) : il_shiftr0(value, count)
	return is_long ? write_long(&insn.ops[2], result) : c6x_write_word(&insn.ops[2], result)
}

// SADD and SSUB, which saturate to 32 bits, or to 40 in their long forms.
@(private = "file")
lift_saturating :: proc "contextless" (insn: ^C6x_Instruction, operation: Operation) -> ^il.Effect {
	a, b, ok := read_wide_operands(insn, true)
	if !ok {
		return nil
	}
	exact := operation(a, b)
	if !is_long_form(insn) {
		return c6x_write_word(&insn.ops[2], c6x_saturate32(exact))
	}
	clamped := il_let(
		"_s",
		exact,
		il_ite(
			il_sgt(il_varlp("_s"), il_s64(LONG_MAX)),
			il_s64(LONG_MAX),
			il_ite(il_slt(il_varlp("_s"), il_s64(LONG_MIN)), il_s64(LONG_MIN), il_varlp("_s")),
		),
	)
	return write_long(&insn.ops[2], clamped)
}

// SSHVL and SSHVR: a shift by a signed count, clamped to 31 either way, where a
// negative one shifts in the other direction. The shift left saturates.
@(private = "file")
lift_variable_shift :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	value, count, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	shift :: proc "contextless" (is_left: bool, count: ^il.Pure) -> ^il.Pure {
		if is_left {
			return c6x_saturate32(il_shiftl0(il_signed(64, il_varlp("_v")), count))
		}
		return il_shiftra(il_varlp("_v"), count)
	}
	is_left := insn.id == .Sshvl
	forward := shift(is_left, il_varlp("_n"))
	backward := shift(!is_left, il_neg(il_varlp("_n")))
	clamped := il_ite(
		il_sgt(il_varlp("_sc"), il_s32(31)),
		il_s32(31),
		il_ite(il_slt(il_varlp("_sc"), il_s32(-31)), il_s32(-31), il_varlp("_sc")),
	)
	result := il_let("_n", clamped, il_ite(il_sge(il_varlp("_n"), il_s32(0)), forward, backward))
	return c6x_write_word(&insn.ops[2], il_let("_v", value, il_let("_sc", count, result)))
}

// SUBC, a step of a division: the difference shifted in with a one if src1 is not
// below src2, both unsigned, else src1 shifted.
@(private = "file")
lift_subtract_conditional :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	difference := il_shiftl0(il_sub(il_varlp("_s1"), il_varlp("_s2")), il_u32(1))
	result := il_ite(
		il_uge(il_varlp("_s1"), il_varlp("_s2")),
		il_logor(difference, il_u32(1)),
		il_shiftl0(il_varlp("_s1"), il_u32(1)),
	)
	return c6x_write_word(&insn.ops[2], il_let("_s1", a, il_let("_s2", b, result)))
}

@(private = "file")
lift_rotate :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	value, count, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	result := il_logor(
		il_shiftl0(il_varlp("_rv"), il_varlp("_rn")),
		il_shiftr0(il_varlp("_rv"), il_sub(il_u32(32), il_varlp("_rn"))),
	)
	result = il_let("_rn", il_logand(count, il_u32(0x1f)), result)
	return c6x_write_word(&insn.ops[2], il_let("_rv", value, result))
}

// SHLMB and SHRMB: src2 shifted by a byte, which the adjacent byte of src1 fills.
@(private = "file")
lift_shift_merge :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	result: ^il.Pure
	if insn.id == .Shlmb {
		filling := il_logand(il_shiftr0(a, il_u32(24)), il_u32(0xff))
		result = il_logor(il_shiftl0(b, il_u32(8)), filling)
	} else {
		filling := il_shiftl0(il_logand(a, il_u32(0xff)), il_u32(24))
		result = il_logor(il_shiftr0(b, il_u32(8)), filling)
	}
	return c6x_write_word(&insn.ops[2], result)
}

// ADDA* and SUBA*, with the index scaled by the size of the elements. The address,
// src2, is the first operand.
@(private = "file")
lift_address :: proc "contextless" (insn: ^C6x_Instruction, operation: Operation, scale: u64) -> ^il.Effect {
	base, index, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	if scale != 0 {
		index = il_shiftl0(index, il_u32(scale))
	}
	return c6x_write_word(&insn.ops[2], operation(base, index))
}

// The C66x logic of truth values.
@(private = "file")
lift_truth :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	combine := insn.id == .Lor ? il_or : il_and
	second := insn.id == .Landn ? il_is_zero(b) : il_non_zero(b)
	return c6x_write_word(&insn.ops[2], il_bool_to_bv(combine(il_non_zero(a), second), 32))
}

@(private = "file")
lift_unary :: proc "contextless" (
	insn: ^C6x_Instruction,
	operation: proc "c" (x: ^il.Pure) -> ^il.Pure,
) -> ^il.Effect {
	value := c6x_read_word_of(&insn.ops[0])
	return value != nil ? c6x_write_word(&insn.ops[1], operation(value)) : nil
}

c6x_lift_integer :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	case .Add:
		return lift_binary(insn, il_add)
	case .Addu:
		return lift_binary(insn, il_add, is_signed = false)
	case .Sub:
		return lift_binary(insn, il_sub)
	case .Subu:
		return lift_binary(insn, il_sub, is_signed = false)
	case .And:
		return lift_logic(insn, il_logand)
	case .Andn:
		// src1 & ~src2, as the example of SPRUFE8B has it
		return lift_logic(insn, and_not)
	case .Or:
		return lift_logic(insn, il_logor)
	case .Xor:
		return lift_logic(insn, il_logxor)
	case .Cmpeq:
		return lift_compare(insn, il_eq)
	case .Cmpgt:
		return lift_compare(insn, il_sgt)
	case .Cmpgtu:
		return lift_compare(insn, il_ugt, is_signed = false)
	case .Cmplt:
		return lift_compare(insn, il_slt)
	case .Cmpltu:
		return lift_compare(insn, il_ult, is_signed = false)
	case .Land, .Landn, .Lor:
		return lift_truth(insn)
	case .Zero:
		return lift_zero(&insn.ops[0])
	case .Neg:
		return lift_negate(insn)
	case .Not:
		return lift_unary(insn, il_lognot)
	case .Abs:
		return lift_absolute(insn)
	case .Sat:
		value := read_long(&insn.ops[0])
		return value != nil ? c6x_write_word(&insn.ops[1], c6x_saturate32(value)) : nil
	case .Ext, .Extu:
		return lift_extract(insn)
	case .Set, .Clr:
		return lift_bit_field(insn)
	case .Lmbd:
		return lift_leftmost_bit(insn)
	case .Norm:
		return lift_norm(insn)
	case .Deal:
		// the even bits into the lower half word, the odd ones into the upper
		return lift_unary(insn, il_deinterleave32)
	case .Shfl:
		return lift_unary(insn, il_interleave32)
	case .Bitr:
		return lift_unary(insn, il_bitrev32)
	case .Bitc4:
		return lift_unary(insn, il_popcount_bytes32)
	case .Subc:
		return lift_subtract_conditional(insn)
	case .Addk:
		// the destination is a source too
		destination := &insn.ops[1]
		value := il_varg(c6x_register_name(destination.v.reg))
		return c6x_write_word(destination, il_add(value, il_s32(insn.ops[0].v.imm.value)))
	case .Addab:
		return lift_address(insn, il_add, 0)
	case .Addah:
		return lift_address(insn, il_add, 1)
	case .Addaw:
		return lift_address(insn, il_add, 2)
	case .Addad:
		return lift_address(insn, il_add, 3)
	case .Subab:
		return lift_address(insn, il_sub, 0)
	case .Subah:
		return lift_address(insn, il_sub, 1)
	case .Subaw:
		return lift_address(insn, il_sub, 2)
	case .Sadd:
		return lift_saturating(insn, il_add)
	case .Ssub:
		return lift_saturating(insn, il_sub)
	}
	return nil
}

c6x_lift_shift :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	case .Shl:
		return lift_shift_left(insn)
	case .Shr, .Shru:
		return lift_shift_right(insn)
	case .Sshl:
		// shifted in 64 bits, so that what goes past bit 31 saturates
		value, count, ok := c6x_read_words(insn)
		if !ok {
			return nil
		}
		shifted := il_shiftl0(il_signed(64, value), il_logand(count, il_u32(0x1f)))
		return c6x_write_word(&insn.ops[2], c6x_saturate32(shifted))
	case .Sshvl, .Sshvr:
		return lift_variable_shift(insn)
	case .Rotl:
		return lift_rotate(insn)
	case .Shlmb, .Shrmb:
		return lift_shift_merge(insn)
	}
	return nil
}
