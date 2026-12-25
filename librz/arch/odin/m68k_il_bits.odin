// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of shifts, bit operations and bit fields
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
M68k_Bitfield_Target :: struct {
	op:         ^cs.cs_m68k_op,
	memory:     bool,
	// The local with the address of a field in memory
	addr_local: cstring,
	// After the access. May be nil. The writer of the target takes it.
	post:       ^il.Effect,
}

// A field of up to 32 bits which starts at any bit
@(private = "file")
M68K_BITFIELD_MAX_MEMORY_BYTES :: 5

m68k_lift_ext :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_REG {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	src_bits: u32 = 8 if ctx.insn.id == cs.M68K_INS_EXTB else 16 if bits == 32 else 8
	reg := ctx.detail.operands[0].reg
	src := il_unsigned(src_bits, m68k_read_reg_sized(ctx, reg, 32))
	res := il_signed(bits, src)
	return il_seq(
		il_setl("res", il_dup(res)),
		m68k_write_reg_sized(ctx, reg, bits, res),
		m68k_set_flags_nzvcx(il_varl("res"), bits, il_false(), il_false(), nil),
	)
}

m68k_lift_tas :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	seq: ^il.Effect
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", &ctx.detail.operands[0], 8, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, il_setl("res", il_logor(il_varl("dst"), il_u8(0x80))))
	write := m68k_write_rw_operand(ctx, &dst_rw, 8, il_varl("res"))
	if write == nil {
		m68k_rw_operand_fini(&dst_rw)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("dst"), 8, il_false(), il_false(), nil))
}

m68k_lift_shift :: proc "contextless" (ctx: ^M68k_Lifter, left, arithmetic: bool) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	seq: ^il.Effect
	dst: ^cs.cs_m68k_op
	if ctx.detail.op_count == 1 {
		dst = &ctx.detail.operands[0]
		seq = il_setl("count", il_u8(1))
	} else {
		dst = &ctx.detail.operands[1]
		if !m68k_operand_to_local(ctx, "count", &ctx.detail.operands[0], bits, &seq) {
			il.rz_il_op_effect_free(seq)
			return nil
		}
	}
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", dst, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	count := il_unsigned(8, il_varl("count"))
	seq = il_seq(seq, il_setl("count8", il_logand(count, il_u8(0x3f))))
	res: ^il.Pure
	if left {
		res = il_shiftl0(il_varl("dst"), il_varl("count8"))
	} else if arithmetic {
		res = il_shiftra(il_varl("dst"), il_varl("count8"))
	} else {
		res = il_shiftr0(il_varl("dst"), il_varl("count8"))
	}
	seq = il_seq(seq, il_setl("res", res))
	write := m68k_write_rw_operand(ctx, &dst_rw, bits, il_varl("res"))
	if write == nil {
		m68k_rw_operand_fini(&dst_rw)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)
	shifted_out: ^il.Pure
	if left {
		shifted_out = il_non_zero(
			il_logand(il_shiftr0(il_varl("dst"), il_sub(il_u8(u64(bits)), il_varl("count8"))), il_un(bits, 1)),
		)
	} else {
		right_shifted_out := il_non_zero(
			il_logand(il_shiftr0(il_varl("dst"), il_sub(il_varl("count8"), il_u8(1))), il_un(bits, 1)),
		)
		if arithmetic {
			past_width := il_uge(il_varl("count8"), il_u8(u64(bits)))
			within_width := il_ult(il_varl("count8"), il_u8(u64(bits)))
			shifted_out = il_or(
				il_and(past_width, il_msb(il_varl("dst"))),
				il_and(within_width, right_shifted_out),
			)
		} else {
			shifted_out = right_shifted_out
		}
	}
	carry := il_and(il_non_zero(il_varl("count8")), il_dup(shifted_out))
	extend := il_or(
		il_and(il_is_zero(il_varl("count8")), m68k_ccr_bit(M68K_CCR_X)),
		il_and(il_non_zero(il_varl("count8")), shifted_out),
	)
	overflow := il_false()
	// Unlike the 68K family, ColdFire always clears V (CFPRM, ASL).
	if left && arithmetic && !m68k_mode_is_coldfire(ctx.mode) {
		for i: u32 = 1; i <= bits; i += 1 {
			shift_reached := il_uge(il_varl("count8"), il_u8(u64(i)))
			new_sign: ^il.Pure
			if i < bits {
				new_sign = il_non_zero(
					il_logand(il_shiftr0(il_varl("dst"), il_u8(u64(bits - 1 - i))), il_un(bits, 1)),
				)
			} else {
				new_sign = il_false()
			}
			sign_changed := il_ne(il_bool_to_bv(il_msb(il_varl("dst")), 1), il_bool_to_bv(new_sign, 1))
			overflow = il_or(overflow, il_and(shift_reached, sign_changed))
		}
	}
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), bits, overflow, carry, extend))
}

@(private = "file")
m68k_rotate_expr :: proc "contextless" (value_local, count_local: cstring, bits: u32, left: bool) -> ^il.Pure {
	res: ^il.Pure
	if left {
		res = il_logor(
			il_shiftl0(il_varl(value_local), il_varl(count_local)),
			il_shiftr0(il_varl(value_local), il_sub(il_u8(u64(bits)), il_varl(count_local))),
		)
	} else {
		res = il_logor(
			il_shiftr0(il_varl(value_local), il_varl(count_local)),
			il_shiftl0(il_varl(value_local), il_sub(il_u8(u64(bits)), il_varl(count_local))),
		)
	}
	return il_ite(il_is_zero(il_varl(count_local)), il_varl(value_local), res)
}

m68k_lift_rotate :: proc "contextless" (ctx: ^M68k_Lifter, left, extend: bool) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	seq: ^il.Effect
	dst: ^cs.cs_m68k_op
	if ctx.detail.op_count == 1 {
		dst = &ctx.detail.operands[0]
		seq = il_setl("count", il_u8(1))
	} else {
		dst = &ctx.detail.operands[1]
		if !m68k_operand_to_local(ctx, "count", &ctx.detail.operands[0], bits, &seq) {
			il.rz_il_op_effect_free(seq)
			return nil
		}
	}

	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", dst, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(
		seq,
		il_setl("count_raw", il_logand(il_unsigned(8, il_varl("count")), il_u8(0x3f))),
		il_setl("rot_count", il_mod(il_varl("count_raw"), il_u8(u64(bits + 1 if extend else bits)))),
	)
	if extend {
		wide_bits := bits + 1
		wide := il_append(il_bool_to_bv(m68k_ccr_bit(M68K_CCR_X), 1), il_unsigned(bits, il_varl("dst")))
		seq = il_seq(
			seq,
			il_setl("wide", wide),
			il_setl("wide_res", m68k_rotate_expr("wide", "rot_count", wide_bits, left)),
			il_setl("res", il_unsigned(bits, il_varl("wide_res"))),
		)
	} else {
		seq = il_seq(seq, il_setl("res", m68k_rotate_expr("dst", "rot_count", bits, left)))
	}

	write := m68k_write_rw_operand(ctx, &dst_rw, bits, il_varl("res"))
	if write == nil {
		m68k_rw_operand_fini(&dst_rw)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)

	did_rotate := il_non_zero(il_varl("count_raw"))
	carry: ^il.Pure
	x: ^il.Pure
	if extend {
		new_x := il_msb(il_varl("wide_res"))
		carry = il_or(
			il_and(il_inv(il_dup(did_rotate)), m68k_ccr_bit(M68K_CCR_X)),
			il_and(did_rotate, il_dup(new_x)),
		)
		x = il_or(
			il_and(il_is_zero(il_varl("count_raw")), m68k_ccr_bit(M68K_CCR_X)),
			il_and(il_non_zero(il_varl("count_raw")), new_x),
		)
	} else {
		rotated_carry: ^il.Pure
		if left {
			rotated_carry = il_non_zero(il_logand(il_varl("res"), il_un(bits, 1)))
		} else {
			rotated_carry = il_msb(il_varl("res"))
		}
		carry = il_and(did_rotate, rotated_carry)
	}
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), bits, il_false(), carry, x))
}

m68k_lift_bitop :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	bitop := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	bits: u32 = 32 if dst.type == cs.M68K_OP_REG else 8
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "bit", bitop, bits, &seq) {
		return nil
	}
	dst_rw: M68k_Read_Write_Operand
	writes_dst := insn_id != cs.M68K_INS_BTST
	if writes_dst {
		if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", dst, bits, &seq) {
			return nil
		}
	} else if !m68k_operand_to_local(ctx, "dst", dst, bits, &seq) {
		return nil
	}
	idx := il_mod(il_unsigned(bits, il_varl("bit")), il_un(bits, u64(bits)))
	mask := il_shiftl0(il_un(bits, 1), il_unsigned(8, idx))
	was_set := il_non_zero(il_logand(il_varl("dst"), il_dup(mask) if writes_dst else mask))
	res: ^il.Pure
	switch insn_id {
	case cs.M68K_INS_BSET:
		res = il_logor(il_varl("dst"), mask)
	case cs.M68K_INS_BCLR:
		res = il_logand(il_varl("dst"), il_lognot(mask))
	case cs.M68K_INS_BCHG:
		res = il_logxor(il_varl("dst"), mask)
	case cs.M68K_INS_BTST:
	case:
		return nil
	}
	seq = il_seq(
		seq,
		m68k_set_ccr_from_value(
			m68k_ccr_with_flag(il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xfb)), M68K_CCR_Z, il_inv(was_set)),
		),
	)
	if res != nil {
		write := m68k_write_rw_operand(ctx, &dst_rw, bits, res)
		seq = il_seq(seq, write)
		seq = m68k_then(seq, dst_rw.post)
	}
	return seq
}

@(private = "file")
m68k_bitfield_encoded_value :: proc "contextless" (ctx: ^M68k_Lifter, encoded: u8, width: bool) -> ^il.Pure {
	if reg, is_reg := m68k_bitfield_register(encoded); is_reg {
		value := m68k_read_reg_sized(ctx, reg, 32)
		if value == nil {
			return nil
		}
		if width {
			low := il_logand(value, il_u32(0x1f))
			return il_ite(il_is_zero(il_dup(low)), il_u32(32), low)
		}
		return value
	}
	if width && encoded == 0 {
		return il_u32(32)
	}
	return il_u32(u64(encoded))
}

@(private = "file")
m68k_bitfield_mask64 :: proc "contextless" () -> ^il.Pure {
	return il_sub(il_shiftl0(il_u64(1), il_unsigned(8, il_varl("width"))), il_u64(1))
}

@(private = "file")
m68k_bitfield_mask32 :: proc "contextless" () -> ^il.Pure {
	return il_unsigned(32, m68k_bitfield_mask64())
}

@(private = "file")
m68k_bitfield_shift :: proc "contextless" () -> ^il.Pure {
	return il_sub(il_u8(64), il_unsigned(8, il_add(il_varl("bit_offset"), il_varl("width"))))
}

@(private = "file")
m68k_bitfield_field_from_container :: proc "contextless" () -> ^il.Pure {
	return il_logand(
		il_unsigned(32, il_shiftr0(il_varl("container"), m68k_bitfield_shift())),
		m68k_bitfield_mask32(),
	)
}

@(private = "file")
m68k_bitfield_container_with_field :: proc "contextless" (field: ^il.Pure) -> ^il.Pure {
	shift := m68k_bitfield_shift()
	mask := il_shiftl0(m68k_bitfield_mask64(), il_dup(shift))
	value := il_shiftl0(il_logand(il_unsigned(64, field), m68k_bitfield_mask64()), shift)
	return il_logor(il_logand(il_varl("container"), il_lognot(mask)), value)
}

@(private = "file")
m68k_bitfield_data_reg_writeback :: proc "contextless" (updated: ^il.Pure) -> ^il.Pure {
	wrapped_mask := il_unsigned(32, il_shiftl0(m68k_bitfield_mask64(), m68k_bitfield_shift()))
	upper := il_unsigned(32, il_shiftr0(il_dup(updated), il_u8(32)))
	lower := il_unsigned(32, updated)
	return il_logor(il_logand(upper, il_lognot(il_dup(wrapped_mask))), il_logand(lower, wrapped_mask))
}

@(private = "file")
m68k_bitfield_sign_extend :: proc "contextless" () -> ^il.Pure {
	sign_mask := il_shiftl0(il_u32(1), il_unsigned(8, il_sub(il_varl("width"), il_u32(1))))
	sign := il_non_zero(il_logand(il_varl("field"), sign_mask))
	return il_ite(sign, il_logor(il_varl("field"), il_lognot(m68k_bitfield_mask32())), il_varl("field"))
}

@(private = "file")
m68k_bitfield_left_aligned :: proc "contextless" () -> ^il.Pure {
	return il_shiftl0(il_varl("field"), il_sub(il_u8(32), il_unsigned(8, il_varl("width"))))
}

@(private = "file")
m68k_bitfield_memory_byte_addr :: proc "contextless" (addr_local: cstring, offset: u32) -> ^il.Pure {
	return il_add(il_varl(addr_local), il_u32(u64(offset))) if offset != 0 else il_varl(addr_local)
}

@(private = "file")
m68k_read_bitfield_memory :: proc "contextless" (addr_local: cstring) -> ^il.Effect {
	seq := il_setl("container", il_u64(0))
	for i in u32(0) ..< M68K_BITFIELD_MAX_MEMORY_BYTES {
		byte := il_unsigned(64, il_loadw(8, m68k_bitfield_memory_byte_addr(addr_local, i)))
		byte = il_shiftl0(byte, il_u8(u64(56 - i * 8)))
		load := il_setl("container", il_logor(il_varl("container"), byte))
		if i > 0 {
			load = il_branch(il_ugt(il_varl("byte_count"), il_u32(u64(i))), load, il_empty())
		}
		seq = il_seq(seq, load)
	}
	return seq
}

@(private = "file")
m68k_write_bitfield_memory :: proc "contextless" (addr_local: cstring, updated: ^il.Pure) -> ^il.Effect {
	seq := il_setl("updated_container", updated)
	for i in u32(0) ..< M68K_BITFIELD_MAX_MEMORY_BYTES {
		byte := il_unsigned(8, il_shiftr0(il_varl("updated_container"), il_u8(u64(56 - i * 8))))
		store := il_storew(m68k_bitfield_memory_byte_addr(addr_local, i), il_unsigned(8, byte))
		if i > 0 {
			store = il_branch(il_ugt(il_varl("byte_count"), il_u32(u64(i))), store, il_empty())
		}
		seq = il_seq(seq, store)
	}
	return seq
}

@(private = "file")
m68k_set_flags_bitfield :: proc "contextless" (field: ^il.Pure) -> ^il.Effect {
	value := il_logand(field, m68k_bitfield_mask32())
	sign_mask := il_shiftl0(il_u32(1), il_unsigned(8, il_sub(il_varl("width"), il_u32(1))))
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xe0))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_N, il_non_zero(il_logand(il_dup(value), sign_mask)))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_Z, il_is_zero(value))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_V, il_false())
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, il_false())
	ccr = il_logor(ccr, il_logand(il_unsigned(8, il_varg("sr")), il_u8(1 << M68K_CCR_X)))
	return m68k_set_ccr_from_value(ccr)
}

@(private = "file")
m68k_bitfield_target_to_local :: proc "contextless" (
	ctx: ^M68k_Lifter,
	op: ^cs.cs_m68k_op,
	target: ^M68k_Bitfield_Target,
	seq: ^^il.Effect,
) -> bool {
	target^ = {
		op         = op,
		memory     = m68k_op_is_mem_addr(op),
		addr_local = "bf_addr",
	}
	offset := m68k_bitfield_encoded_value(ctx, op.mem.offset, false)
	width := m68k_bitfield_encoded_value(ctx, op.mem.width, true)
	if offset == nil || width == nil {
		il.rz_il_op_pure_free(offset)
		il.rz_il_op_pure_free(width)
		return false
	}
	seq^ = m68k_then(seq^, il_setl("offset", offset))
	seq^ = il_seq(seq^, il_setl("width", width))
	if target.memory {
		ea := m68k_effective_addr(ctx, op, 32)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			return false
		}
		seq^ = il_seq(seq^, m68k_effect_pre_post(ea.pre, il_setl("base", il_unsigned(32, ea.addr)), nil))
		if _, is_reg := m68k_bitfield_register(op.mem.offset); is_reg {
			seq^ = il_seq(
				seq^,
				il_setl("bit_offset", il_logand(il_varl("offset"), il_u32(7))),
				il_setl("byte_offset", il_sdiv(il_sub(il_varl("offset"), il_varl("bit_offset")), il_s32(8))),
			)
		} else {
			seq^ = il_seq(
				seq^,
				il_setl("byte_offset", il_div(il_varl("offset"), il_u32(8))),
				il_setl("bit_offset", il_mod(il_varl("offset"), il_u32(8))),
			)
		}
		seq^ = il_seq(
			seq^,
			il_setl(target.addr_local, il_add(il_varl("base"), il_varl("byte_offset"))),
			il_setl(
				"byte_count",
				il_div(il_add(il_add(il_varl("bit_offset"), il_varl("width")), il_u32(7)), il_u32(8)),
			),
			m68k_read_bitfield_memory(target.addr_local),
		)
		target.post = ea.post
	} else if m68k_op_is_data_reg(op) {
		value := m68k_read_reg_sized(ctx, op.reg, 32)
		seq^ = il_seq(
			seq^,
			il_setl("bit_offset", il_mod(il_varl("offset"), il_u32(32))),
			il_setl("container", il_append(value, m68k_read_reg_sized(ctx, op.reg, 32))),
		)
	} else {
		return false
	}
	seq^ = il_seq(seq^, il_setl("field", m68k_bitfield_field_from_container()))
	return true
}

@(private = "file")
m68k_write_bitfield_target :: proc "contextless" (
	ctx: ^M68k_Lifter,
	target: ^M68k_Bitfield_Target,
	field: ^il.Pure,
) -> ^il.Effect {
	updated := m68k_bitfield_container_with_field(field)
	if !target.memory {
		return m68k_write_reg_sized(ctx, target.op.reg, 32, m68k_bitfield_data_reg_writeback(updated))
	}
	return m68k_effect_pre_post(nil, m68k_write_bitfield_memory(target.addr_local, updated), target.post)
}

@(private = "file")
m68k_bitfield_fffo_index :: proc "contextless" () -> ^il.Pure {
	res := il_varl("width")
	for i: i32 = 31; i >= 0; i -= 1 {
		in_range := il_ult(il_u32(u64(i)), il_varl("width"))
		is_set := il_non_zero(il_logand(il_varl("scan"), il_u32(u64(u32(1) << u32(31 - i)))))
		res = il_ite(il_and(in_range, is_set), il_u32(u64(i)), res)
	}
	return res
}

m68k_lift_bitfield :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	operands := ctx.detail.operands[:ctx.detail.op_count]
	field_index, value_index := 0, 1
	if insn_id == cs.M68K_INS_BFINS {
		field_index, value_index = 1, 0
	}
	switch insn_id {
	case cs.M68K_INS_BFEXTU, cs.M68K_INS_BFEXTS, cs.M68K_INS_BFFFO, cs.M68K_INS_BFINS:
		if len(operands) < 2 || !m68k_op_is_data_reg(&operands[value_index]) {
			return nil
		}
	}
	target: M68k_Bitfield_Target
	seq: ^il.Effect
	if operands[field_index].mem.bitfield == 0 ||
	   !m68k_bitfield_target_to_local(ctx, &operands[field_index], &target, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}

	// The local which sets the flags
	tested: cstring = "field"
	switch insn_id {
	case cs.M68K_INS_BFTST:
		seq = m68k_then(seq, target.post)
	case cs.M68K_INS_BFEXTU, cs.M68K_INS_BFEXTS:
		seq = il_seq(
			seq,
			il_setl("res", m68k_bitfield_sign_extend() if insn_id == cs.M68K_INS_BFEXTS else il_varl("field")),
			m68k_write_reg_sized(ctx, operands[value_index].reg, 32, il_varl("res")),
		)
		seq = m68k_then(seq, target.post)
	case cs.M68K_INS_BFFFO:
		seq = il_seq(
			seq,
			il_setl("scan", m68k_bitfield_left_aligned()),
			il_setl("first", m68k_bitfield_fffo_index()),
			m68k_write_reg_sized(ctx, operands[value_index].reg, 32, il_add(il_varl("offset"), il_varl("first"))),
		)
		seq = m68k_then(seq, target.post)
	case cs.M68K_INS_BFCHG:
		inverted := il_logxor(il_varl("field"), m68k_bitfield_mask32())
		seq = il_seq(seq, m68k_write_bitfield_target(ctx, &target, inverted))
	case cs.M68K_INS_BFCLR:
		seq = il_seq(seq, m68k_write_bitfield_target(ctx, &target, il_u32(0)))
	case cs.M68K_INS_BFSET:
		seq = il_seq(seq, m68k_write_bitfield_target(ctx, &target, m68k_bitfield_mask32()))
	case cs.M68K_INS_BFINS:
		tested = "src"
		value := m68k_read_reg_sized(ctx, operands[value_index].reg, 32)
		seq = il_seq(seq, il_setl("src", il_logand(value, m68k_bitfield_mask32())))
		seq = il_seq(seq, m68k_write_bitfield_target(ctx, &target, il_varl("src")))
	}
	return il_seq(seq, m68k_set_flags_bitfield(il_varl(tested)))
}
