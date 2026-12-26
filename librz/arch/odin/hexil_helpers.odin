// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Short names for what the generated functions of hexil_ops_*.odin do often.
// Like in il_builder.odin, they take the ownership of the values which they get.
//
// The operands of an instruction have the letters of its syntax in the manual:
// 's' is Rs or Rss. The functions which end with _tmp read the .new value.
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

hexil_read :: proc "contextless" (bundle: ^Hexagon_Bundle, isa_id: i8) -> ^il.Pure {
	return hexil_read_operand(bundle.packet, hex_isa_to_reg(bundle.instruction, isa_id, false), false)
}

hexil_read_tmp :: proc "contextless" (bundle: ^Hexagon_Bundle, isa_id: i8) -> ^il.Pure {
	return hexil_read_operand(bundle.packet, hex_isa_to_reg(bundle.instruction, isa_id, false), true)
}

hexil_write :: proc "contextless" (bundle: ^Hexagon_Bundle, isa_id: i8, value: ^il.Pure) -> ^il.Effect {
	return hexil_write_operand(bundle.packet, hex_isa_to_reg(bundle.instruction, isa_id, false), value)
}

// Nt.new: the register which another instruction of the packet writes.
hexil_read_new_value_tmp :: proc "contextless" (bundle: ^Hexagon_Bundle, isa_id: i8) -> ^il.Pure {
	operand := hex_nreg_to_op(bundle, isa_id)
	return hexil_read_operand(bundle.packet, &operand, true)
}

@(private = "file")
get_predicate :: proc "contextless" (number: u32) -> Hexagon_Operand {
	return hex_explicit_to_op(number, c.uint(Hexagon_Register_Class.Pred_Regs), false)
}

hexil_read_predicate :: proc "contextless" (bundle: ^Hexagon_Bundle, number: u32) -> ^il.Pure {
	operand := get_predicate(number)
	return hexil_read_operand(bundle.packet, &operand, false)
}

hexil_read_predicate_tmp :: proc "contextless" (bundle: ^Hexagon_Bundle, number: u32) -> ^il.Pure {
	operand := get_predicate(number)
	return hexil_read_operand(bundle.packet, &operand, true)
}

hexil_write_predicate :: proc "contextless" (bundle: ^Hexagon_Bundle, number: u32, value: ^il.Pure) -> ^il.Effect {
	operand := get_predicate(number)
	return hexil_write_operand(bundle.packet, &operand, value)
}

hexil_read_alias :: proc "contextless" (bundle: ^Hexagon_Bundle, alias: Hexagon_Register_Alias) -> ^il.Pure {
	operand := hex_alias_to_op(alias, false)
	return hexil_read_operand(bundle.packet, &operand, false)
}

hexil_read_alias_tmp :: proc "contextless" (bundle: ^Hexagon_Bundle, alias: Hexagon_Register_Alias) -> ^il.Pure {
	operand := hex_alias_to_op(alias, false)
	return hexil_read_operand(bundle.packet, &operand, true)
}

hexil_write_alias :: proc "contextless" (
	bundle: ^Hexagon_Bundle,
	alias: Hexagon_Register_Alias,
	value: ^il.Pure,
) -> ^il.Effect {
	operand := hex_alias_to_op(alias, false)
	return hexil_write_operand(bundle.packet, &operand, value)
}

// Set the local variable which has the letter of an immediate operand as its name.
hexil_set_immediate :: proc "contextless" (bundle: ^Hexagon_Bundle, name: cstring) -> ^il.Effect {
	isa_id := (transmute([^]i8)name)[0]
	value := hex_isa_to_imm(bundle.instruction, isa_id)
	switch isa_id {
	case 's', 'S', 'r':
		return il_setl(name, il_s32(i64(i32(value))))
	}
	return il_setl(name, il_u32(u64(u32(value))))
}

// A cast of a signed value.
hexil_s :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Pure {
	return il_cast(bits, il_msb(value), il_dup(value))
}

// A cast of an unsigned value. Also cuts a value off.
hexil_u :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Pure {
	return il_cast(bits, il_false(), value)
}

// A signed constant with 32 bits as a value with 64 bits.
hexil_s32_64 :: proc "contextless" (value: i64) -> ^il.Pure {
	return hexil_s(64, il_s32(value))
}

// (value >> shift) & mask
hexil_part :: proc "contextless" (value, shift, mask: ^il.Pure) -> ^il.Pure {
	return il_logand(il_shiftra(value, shift), mask)
}

hexil_part_s :: proc "contextless" (bits: u32, value, shift, mask: ^il.Pure) -> ^il.Pure {
	return hexil_s(bits, hexil_part(value, shift, mask))
}

hexil_part_u :: proc "contextless" (bits: u32, value, shift, mask: ^il.Pure) -> ^il.Pure {
	return hexil_u(bits, hexil_part(value, shift, mask))
}

// The signed halfword with the given index of a register: Rs.h[index]
hexil_half :: proc "contextless" (value: ^il.Pure, index: i64) -> ^il.Pure {
	return hexil_s(32, hexil_part_s(16, value, il_s32(16 * index), il_s32(0xffff)))
}

// Rs.uh[index]
hexil_half_u :: proc "contextless" (value: ^il.Pure, index: i64) -> ^il.Pure {
	return hexil_u(32, hexil_part_u(16, value, il_s32(16 * index), il_s32(0xffff)))
}

// Rss.h[index]
hexil_half_of_pair :: proc "contextless" (value: ^il.Pure, index: i64) -> ^il.Pure {
	return hexil_s(32, hexil_part_s(16, value, il_s32(16 * index), hexil_s32_64(0xffff)))
}

// Rss.uh[index]
hexil_half_of_pair_u :: proc "contextless" (value: ^il.Pure, index: i64) -> ^il.Pure {
	return hexil_u(32, hexil_part_u(16, value, il_s32(16 * index), hexil_s32_64(0xffff)))
}

// Rss.w[index]
hexil_word_of_pair :: proc "contextless" (value: ^il.Pure, index: i64) -> ^il.Pure {
	return hexil_s(64, hexil_part_s(32, value, il_s32(32 * index), il_s64(0xffffffff)))
}

// Rss.uw[index]
hexil_word_of_pair_u :: proc "contextless" (value: ^il.Pure, index: i64) -> ^il.Pure {
	return hexil_u(64, hexil_part_u(32, value, il_s32(32 * index), il_s64(0xffffffff)))
}

@(private = "file")
clear_part :: proc "contextless" (value: ^il.Pure, mask: i64, shift: ^il.Pure) -> ^il.Pure {
	return il_logand(value, il_lognot(il_shiftl0(il_s64(mask), shift)))
}

// Replace the bits of the mask, which is shifted to the left, with a part.
hexil_insert :: proc "contextless" (value: ^il.Pure, mask: i64, shift, part: ^il.Pure) -> ^il.Pure {
	return il_logor(clear_part(value, mask, shift), il_shiftl0(part, il_dup(shift)))
}

// The same with casts of the operands.
hexil_insert_u :: proc "contextless" (value: ^il.Pure, mask: i64, shift, part: ^il.Pure) -> ^il.Pure {
	return il_logor(hexil_u(64, clear_part(value, mask, shift)), il_shiftl0(hexil_u(64, part), il_dup(shift)))
}

// Rdd.w[index] = word
hexil_set_word :: proc "contextless" (value: ^il.Pure, index: i64, word: ^il.Pure) -> ^il.Pure {
	WORD :: 0xffffffff
	return hexil_insert(value, WORD, il_s32(32 * index), il_logand(word, il_s64(WORD)))
}

// The lowest bit of a predicate, which decides about conditions.
hexil_is_true :: proc "contextless" (predicate: ^il.Pure) -> ^il.Pure {
	return il_non_zero(il_logand(hexil_s(32, predicate), il_s32(1)))
}

// The counter of the loop times scale.
hexil_index :: proc "contextless" (scale: i64) -> ^il.Pure {
	return il_mul(il_varl("i"), il_s32(scale))
}

// for (i = 0; i < count; i++), old_index gets the value of i before the increment.
hexil_loop :: proc "contextless" (old_index: cstring, count: i64, body: ^il.Effect) -> ^il.Effect {
	return il_seq(
		il_setl("i", il_s32(0)),
		il_repeat(
			il_slt(il_varl("i"), il_s32(count)),
			il_seq(
				body,
				il_seq(il_setl(old_index, il_varl("i")), il_setl("i", il_add(il_varl("i"), il_u32(1)))),
			),
		),
	)
}

// What a value is saturated to and the number of its bits.
Hexil_Saturation :: enum {
	Signed_32,
	Signed_64,
	Unsigned_32,
	Unsigned_64,
}

@(private = "file")
fits :: proc "contextless" (kind: Hexil_Saturation, bits: i64, value: ^il.Pure) -> ^il.Pure {
	switch kind {
	case .Signed_32:
		return il_eq(
			il_sextract64(hexil_u(64, value), il_s32(0), il_s32(bits)),
			hexil_s(64, il_dup(value)),
		)
	case .Signed_64:
		return il_eq(il_sextract64(hexil_u(64, value), il_s32(0), il_s32(bits)), il_dup(value))
	case .Unsigned_32, .Unsigned_64:
	}
	return il_eq(il_extract64(hexil_u(64, value), il_s32(0), il_s32(bits)), hexil_u(64, il_dup(value)))
}

// Set a variable to the limit for a value, and USR.OVF if the value exceeds it.
hexil_saturate :: proc "contextless" (
	bundle: ^Hexagon_Bundle,
	limit: cstring,
	kind: Hexil_Saturation,
	bits: i64,
	value: ^il.Pure,
) -> ^il.Effect {
	is_signed := kind == .Signed_32 || kind == .Signed_64
	is_narrow := kind == .Signed_32 || kind == .Unsigned_32
	power :: proc "contextless" (exponent: i64) -> ^il.Pure {
		return il_shiftl0(il_s64(1), il_s32(exponent))
	}
	exponent := bits - 1 if is_signed else bits
	return il_seq(
		il_branch(fits(kind, bits, value), il_empty(), hexil_set_overflow(bundle)),
		il_setl(
			limit,
			il_ite(
				il_slt(il_dup(value), il_s32(0) if is_narrow else hexil_s32_64(0)),
				il_neg(power(exponent)) if is_signed else il_s64(0),
				il_sub(power(exponent), hexil_s32_64(1)),
			),
		),
	)
}

// The value, or the limit which hexil_saturate() has set.
hexil_saturated :: proc "contextless" (
	limit: cstring,
	kind: Hexil_Saturation,
	bits: i64,
	value: ^il.Pure,
) -> ^il.Pure {
	is_narrow := kind == .Signed_32 || kind == .Unsigned_32
	condition := fits(kind, bits, value)
	return il_ite(condition, hexil_s(64, il_dup(value)) if is_narrow else il_dup(value), il_varl(limit))
}

// Convert a double to an integer. Values which are out of range are saturated,
// NaN gives an integer with all bits set.
hexil_d_to_int :: proc "contextless" (
	bits: u32,
	is_signed: bool,
	mode: util.Float_Rounding_Mode,
	value: ^il.Pure,
) -> ^il.Pure {
	TWO_TO_63 :: 0h43e0000000000000
	TWO_TO_64 :: 0h43f0000000000000

	result: ^il.Pure
	if is_signed {
		result = il_ite(
			il_fge(il_dup(value), il_f64(TWO_TO_63)),
			il_s64(max(i64)),
			il_ite(
				il_flt(il_dup(value), il_f64(-TWO_TO_63)),
				il_s64(min(i64)),
				il_f2sint(64, mode, il_dup(value)),
			),
		)
	} else {
		result = il_ite(
			il_fge(il_dup(value), il_f64(TWO_TO_64)),
			il_u64(max(u64)),
			il_ite(il_flt(il_dup(value), il_f64(0)), il_u64(0), il_f2int(64, mode, il_dup(value))),
		)
	}
	if bits == 32 {
		// The range is checked after rounding.
		wide := result
		if is_signed {
			result = il_ite(
				il_sgt(wide, il_s64(i64(max(i32)))),
				il_s32(i64(max(i32))),
				il_ite(
					il_slt(il_dup(wide), il_s64(i64(min(i32)))),
					il_s32(i64(min(i32))),
					hexil_u(32, il_dup(wide)),
				),
			)
		} else {
			result = il_ite(
				il_ugt(wide, il_u64(u64(max(u32)))),
				il_u32(u64(max(u32))),
				hexil_u(32, il_dup(wide)),
			)
		}
	}
	return il_ite(il_is_fnan(value), il_un(bits, max(u64)), result)
}

// The base address of a GP relative access to the memory. It is 0 if the offset
// is extended: the extended constant is an absolute address.
hexil_gp_base :: proc "contextless" (bundle: ^Hexagon_Bundle) -> ^il.Pure {
	for node := bundle.packet.containers.head; node != nil; node = node.next {
		container := (^Hexagon_Container)(node.val)
		if container.id == u32(Hexagon_Instruction_Id.A4_Ext) &&
		   container.address + HEXAGON_INSTRUCTION_SIZE == bundle.instruction.address {
			return il_u32(0)
		}
	}
	return hexil_read_alias(bundle, .Gp)
}

// The address behind the packet.
@(private = "file")
get_next_address :: proc "contextless" (packet: ^Hexagon_Packet) -> u32 {
	return packet.address + packet.containers.length * HEXAGON_INSTRUCTION_SIZE
}

hexil_next_pc :: proc "contextless" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	return il_setl("ret_val", il_u64(u64(get_next_address(bundle.packet))))
}

// A store which is not executed.
hexil_cancel_slot :: proc "contextless" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	util.rz_bv_set(bundle.packet.il_statistics.slot_cancelled, u32(bundle.instruction.slot), true)
	return il_empty()
}

// Log a jump. hexil_set_jump_target_0() and _1() set the target of it later.
hexil_jump :: proc "contextless" (bundle: ^Hexagon_Bundle, target: ^il.Pure) -> ^il.Effect {
	i := bundle.jump_count
	if !util.precondition(i < len(bundle.jump_flags)) {
		il.rz_il_op_pure_free(target)
		return nil
	}
	bundle.jump_set_address[i] = il_setl(bundle.jump_targets[i], target)
	bundle.jump_count += 1
	return il_setl(bundle.jump_flags[i], il_true())
}

// Jump to the address of the packet plus the operand 'r'.
hexil_jump_relative :: proc "contextless" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	return il_seq(
		il_setl("r", il_logand(il_varl("r"), il_s32(-HEXAGON_INSTRUCTION_SIZE))),
		hexil_jump(bundle, il_add(il_u32(u64(bundle.packet.address)), hexil_u(32, il_varl("r")))),
	)
}

hexil_init_jump_flags :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	return il_seq(il_setl(bundle.jump_flags[0], il_false()), il_setl(bundle.jump_flags[1], il_false()))
}

hexil_set_jump_target_0 :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	if bundle.jump_count < 1 {
		util.warn_if_reached()
		return nil
	}
	return bundle.jump_set_address[0]
}

hexil_set_jump_target_1 :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	if bundle.jump_count != 2 {
		util.warn_if_reached()
		return nil
	}
	return bundle.jump_set_address[1]
}

// The first taken jump wins.
hexil_jump_to_next_packet :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	result := il_jmp(il_u32(u64(get_next_address(bundle.packet))))
	#reverse for flag, i in bundle.jump_flags[:bundle.jump_count] {
		result = il_branch(il_varl(flag), il_jmp(il_varl(bundle.jump_targets[i])), result)
	}
	return result
}
