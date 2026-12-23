// SPDX-FileCopyrightText: 2023 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Constructors of the code for common operations. All of them take ownership of
// their operands, and use duplicates where they need an operand again.
package rz_il

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_op_pure_dup :: proc(op: ^Pure) -> ^Pure ---
	rz_il_op_new_b0 :: proc() -> ^Pure ---
	rz_il_op_new_bitv_from_ut64 :: proc(length: u32, number: u64) -> ^Pure ---
	rz_il_op_new_cast :: proc(length: u32, fill, value: ^Pure) -> ^Pure ---
	rz_il_op_new_var :: proc(name: cstring, kind: Variable_Kind) -> ^Pure ---
	rz_il_op_new_let :: proc(name: cstring, value, body: ^Pure) -> ^Pure ---
	rz_il_op_new_eq :: proc(x, y: ^Pure) -> ^Pure ---
	rz_il_op_new_add :: proc(x, y: ^Pure) -> ^Pure ---
	rz_il_op_new_sub :: proc(x, y: ^Pure) -> ^Pure ---
	rz_il_op_new_log_and :: proc(x, y: ^Pure) -> ^Pure ---
	rz_il_op_new_log_or :: proc(x, y: ^Pure) -> ^Pure ---
	rz_il_op_new_log_not :: proc(x: ^Pure) -> ^Pure ---
	rz_il_op_new_shiftl :: proc(fill, value, distance: ^Pure) -> ^Pure ---
	rz_il_op_new_shiftr :: proc(fill, value, distance: ^Pure) -> ^Pure ---
	rz_il_op_new_shiftr_arith :: proc(value, distance: ^Pure) -> ^Pure ---
	rz_il_op_new_bool_and :: proc(x, y: ^Pure) -> ^Pure ---
	rz_il_op_new_bool_or :: proc(x, y: ^Pure) -> ^Pure ---
	rz_il_op_new_bool_inv :: proc(x: ^Pure) -> ^Pure ---
	rz_il_op_new_is_nan :: proc(x: ^Pure) -> ^Pure ---
	rz_il_op_new_forder :: proc(x, y: ^Pure) -> ^Pure ---
}

@(private = "file")
number32 :: #force_inline proc "contextless" (value: u32) -> ^Pure {
	return rz_il_op_new_bitv_from_ut64(32, u64(value))
}

// Shift the value to the left, or to the right if the distance is negative.
@(private = "file")
shift_by :: proc "contextless" (value: ^Pure, distance: i32) -> ^Pure {
	if distance < 0 {
		return rz_il_op_new_shiftr(rz_il_op_new_b0(), value, number32(u32(-distance)))
	}
	return rz_il_op_new_shiftl(rz_il_op_new_b0(), value, number32(u32(distance)))
}

// Get the code for a vector of this width whose lowest length bits are set.
@(private = "file")
low_mask :: proc "contextless" (width: u32, length: ^Pure) -> ^Pure {
	distance := rz_il_op_new_sub(number32(width), length)
	return rz_il_op_new_shiftr(rz_il_op_new_b0(), rz_il_op_new_bitv_from_ut64(width, max(u64)), distance)
}

@(private = "file")
extract :: proc "contextless" (width: u32, value, start, length: ^Pure) -> ^Pure {
	shifted := rz_il_op_new_shiftr(rz_il_op_new_b0(), value, start)
	return rz_il_op_new_log_and(shifted, low_mask(width, length))
}

// Extract length bits of a 32 bit value from start on: (value >> start) & (~0 >>
// (32 - length)). The length has 32 bits, start can have any width.
@(export)
rz_il_extract32 :: proc "c" (value, start, length: ^Pure) -> ^Pure {
	if !util.precondition(value != nil && start != nil && length != nil) {
		return nil
	}
	return extract(32, value, start, length)
}

// Same as rz_il_extract32() for a 64 bit value.
@(export)
rz_il_extract64 :: proc "c" (value, start, length: ^Pure) -> ^Pure {
	if !util.precondition(value != nil && start != nil && length != nil) {
		return nil
	}
	return extract(64, value, start, length)
}

@(private = "file")
extract_signed :: proc "contextless" (width: u32, value, start, length: ^Pure) -> ^Pure {
	bits_above := rz_il_op_new_sub(rz_il_op_new_sub(number32(width), length), start)
	at_top := rz_il_op_new_shiftl(rz_il_op_new_b0(), value, bits_above)
	distance := rz_il_op_new_sub(number32(width), rz_il_op_pure_dup(length))
	return rz_il_op_new_shiftr_arith(rz_il_op_new_cast(width, rz_il_op_new_b0(), at_top), distance)
}

// Extract length bits of a 32 bit value from start on and extend their sign:
// (value << (32 - length - start)) >> (32 - length), with an arithmetic shift to
// the right. Both start and length have 32 bits.
@(export)
rz_il_sextract32 :: proc "c" (value, start, length: ^Pure) -> ^Pure {
	if !util.precondition(value != nil && start != nil && length != nil) {
		return nil
	}
	return extract_signed(32, value, start, length)
}

// Same as rz_il_sextract32() for a 64 bit value.
@(export)
rz_il_sextract64 :: proc "c" (value, start, length: ^Pure) -> ^Pure {
	if !util.precondition(value != nil && start != nil && length != nil) {
		return nil
	}
	return extract_signed(64, value, start, length)
}

@(private = "file")
deposit :: proc "contextless" (width: u32, value, start, length, field: ^Pure) -> ^Pure {
	mask := rz_il_op_new_shiftl(rz_il_op_new_b0(), low_mask(width, length), start)
	rest := rz_il_op_new_log_and(value, rz_il_op_new_log_not(mask))
	shifted := rz_il_op_new_shiftl(rz_il_op_new_b0(), field, rz_il_op_pure_dup(start))
	return rz_il_op_new_log_or(rest, rz_il_op_new_log_and(shifted, rz_il_op_pure_dup(mask)))
}

// Replace length bits of a 64 bit value from start on by the lowest ones of the
// field: (value & ~mask) | ((field << start) & mask), where mask is
// (~0 >> (64 - length)) << start. The length has 32 bits, the field 64 and start
// can have any width.
@(export)
rz_il_deposit64 :: proc "c" (value, start, length, field: ^Pure) -> ^Pure {
	if !util.precondition(value != nil && start != nil && length != nil && field != nil) {
		return nil
	}
	return deposit(64, value, start, length, field)
}

// Same as rz_il_deposit64() for a value and a field of 32 bits.
@(export)
rz_il_deposit32 :: proc "c" (value, start, length, field: ^Pure) -> ^Pure {
	if !util.precondition(value != nil && start != nil && length != nil && field != nil) {
		return nil
	}
	return deposit(32, value, start, length, field)
}

// Swap the bytes of a 16 bit value.
@(export)
rz_il_bswap16 :: proc "c" (value: ^Pure) -> ^Pure {
	if !util.precondition(value != nil) {
		return nil
	}
	high := rz_il_op_new_log_and(rz_il_op_new_cast(32, rz_il_op_new_b0(), value), number32(0xff00))
	low := rz_il_op_new_log_and(
		rz_il_op_new_cast(32, rz_il_op_new_b0(), rz_il_op_pure_dup(value)),
		number32(0xff),
	)
	swapped := rz_il_op_new_log_or(rz_il_op_new_shiftr_arith(high, number32(8)), shift_by(low, 8))
	return rz_il_op_new_cast(16, rz_il_op_new_b0(), swapped)
}

// Get the code for the byte of the value whose lowest bit is at the position,
// moved to the opposite end of the value.
@(private = "file")
swapped_byte :: #force_inline proc "contextless" (width: u32, value, mask: ^Pure, position: u32) -> ^Pure {
	return shift_by(rz_il_op_new_log_and(value, mask), i32(width) - 8 - 2 * i32(position))
}

// Swap the bytes of a 32 bit value.
@(export)
rz_il_bswap32 :: proc "c" (value: ^Pure) -> ^Pure {
	if !util.precondition(value != nil) {
		return nil
	}
	byte_mask :: #force_inline proc "contextless" (position: u32) -> ^Pure {
		return rz_il_op_new_cast(32, rz_il_op_new_b0(), number32(0xff << position))
	}
	result := swapped_byte(32, value, byte_mask(0), 0)
	for position := u32(8); position < 32; position += 8 {
		moved := swapped_byte(32, rz_il_op_pure_dup(value), byte_mask(position), position)
		result = rz_il_op_new_log_or(result, moved)
	}
	return result
}

// Swap the bytes of a 64 bit value.
@(export)
rz_il_bswap64 :: proc "c" (value: ^Pure) -> ^Pure {
	if !util.precondition(value != nil) {
		return nil
	}
	byte_mask :: #force_inline proc "contextless" (position: u32) -> ^Pure {
		return rz_il_op_new_bitv_from_ut64(64, 0xff << position)
	}
	result := swapped_byte(64, value, byte_mask(0), 0)
	for position := u32(8); position < 64; position += 8 {
		moved := swapped_byte(64, rz_il_op_pure_dup(value), byte_mask(position), position)
		result = rz_il_op_new_log_or(result, moved)
	}
	return result
}

@(private = "file")
local :: #force_inline proc "contextless" (name: cstring) -> ^Pure {
	return rz_il_op_new_var(name, .Local_Pure)
}

@(private = "file")
masked :: #force_inline proc "contextless" (value: ^Pure, mask: u32) -> ^Pure {
	return rz_il_op_new_log_and(value, number32(mask))
}

// Reverse the order of the bits of a 32 bit value.
@(export)
rz_il_bitrev32 :: proc "c" (x: ^Pure) -> ^Pure {
	// Swap neighbouring groups of bits, the mask selects the lower one of each pair.
	swap_groups :: proc "contextless" (name: cstring, size: i32, mask: u32) -> ^Pure {
		return rz_il_op_new_log_or(
			shift_by(masked(local(name), mask), size),
			masked(shift_by(local(name), -size), mask),
		)
	}
	result := swap_groups("_r4", 16, 0x0000ffff)
	result = rz_il_op_new_let("_r4", swap_groups("_r3", 8, 0x00ff00ff), result)
	result = rz_il_op_new_let("_r3", swap_groups("_r2", 4, 0x0f0f0f0f), result)
	result = rz_il_op_new_let("_r2", swap_groups("_r1", 2, 0x33333333), result)
	result = rz_il_op_new_let("_r1", swap_groups("_r0", 1, 0x55555555), result)
	return rz_il_op_new_let("_r0", x, result)
}

// Count the set bits in each byte of a 32 bit value. The bytes of the result have
// the counts.
@(export)
rz_il_popcount_bytes32 :: proc "c" (x: ^Pure) -> ^Pure {
	pairs := rz_il_op_new_sub(local("_b0"), masked(shift_by(local("_b0"), -1), 0x55555555))
	nibbles := rz_il_op_new_add(
		masked(local("_b1"), 0x33333333),
		masked(shift_by(local("_b1"), -2), 0x33333333),
	)
	bytes := masked(rz_il_op_new_add(local("_b2"), shift_by(local("_b2"), -4)), 0x0f0f0f0f)
	result := rz_il_op_new_let("_b2", nibbles, bytes)
	result = rz_il_op_new_let("_b1", pairs, result)
	return rz_il_op_new_let("_b0", x, result)
}

// One step of moving bits apart or together.
@(private = "file")
fold_bits :: proc "contextless" (name: cstring, distance: i32, mask: u32) -> ^Pure {
	return masked(rz_il_op_new_log_or(local(name), shift_by(local(name), distance)), mask)
}

// Pack the even bits of a 32 bit value into the low half of the result and the odd
// ones into the high half.
@(export)
rz_il_deinterleave32 :: proc "c" (x: ^Pure) -> ^Pure {
	result := rz_il_op_new_log_or(shift_by(local("_ohi"), 16), local("_elo"))
	result = rz_il_op_new_let("_ohi", fold_bits("_o3", -8, 0x0000ffff), result)
	result = rz_il_op_new_let("_o3", fold_bits("_o2", -4, 0x00ff00ff), result)
	result = rz_il_op_new_let("_o2", fold_bits("_o1", -2, 0x0f0f0f0f), result)
	result = rz_il_op_new_let("_o1", fold_bits("_o0", -1, 0x33333333), result)
	result = rz_il_op_new_let("_o0", masked(shift_by(local("_dx"), -1), 0x55555555), result)
	result = rz_il_op_new_let("_elo", fold_bits("_e3", -8, 0x0000ffff), result)
	result = rz_il_op_new_let("_e3", fold_bits("_e2", -4, 0x00ff00ff), result)
	result = rz_il_op_new_let("_e2", fold_bits("_e1", -2, 0x0f0f0f0f), result)
	result = rz_il_op_new_let("_e1", fold_bits("_e0", -1, 0x33333333), result)
	result = rz_il_op_new_let("_e0", masked(local("_dx"), 0x55555555), result)
	return rz_il_op_new_let("_dx", x, result)
}

// Spread the low half of a 32 bit value into the even bits of the result and the
// high half into the odd ones.
@(export)
rz_il_interleave32 :: proc "c" (x: ^Pure) -> ^Pure {
	result := rz_il_op_new_log_or(shift_by(local("_hhi"), 1), local("_llo"))
	result = rz_il_op_new_let("_hhi", fold_bits("_h3", 1, 0x55555555), result)
	result = rz_il_op_new_let("_h3", fold_bits("_h2", 2, 0x33333333), result)
	result = rz_il_op_new_let("_h2", fold_bits("_h1", 4, 0x0f0f0f0f), result)
	result = rz_il_op_new_let("_h1", fold_bits("_h0", 8, 0x00ff00ff), result)
	result = rz_il_op_new_let("_h0", masked(shift_by(local("_sx"), -16), 0x0000ffff), result)
	result = rz_il_op_new_let("_llo", fold_bits("_l3", 1, 0x55555555), result)
	result = rz_il_op_new_let("_l3", fold_bits("_l2", 2, 0x33333333), result)
	result = rz_il_op_new_let("_l2", fold_bits("_l1", 4, 0x0f0f0f0f), result)
	result = rz_il_op_new_let("_l1", fold_bits("_l0", 8, 0x00ff00ff), result)
	result = rz_il_op_new_let("_l0", masked(local("_sx"), 0x0000ffff), result)
	return rz_il_op_new_let("_sx", x, result)
}

@(export)
rz_il_op_new_ne :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	equal := rz_il_op_new_eq(x, y)
	if equal == nil {
		return nil
	}
	return rz_il_op_new_bool_inv(equal)
}

// The comparisons of floats are false if an operand is NaN, except for fneq, which
// is true then.

@(private = "file")
either_is_nan :: #force_inline proc "contextless" (x, y: ^Pure) -> ^Pure {
	return rz_il_op_new_bool_or(rz_il_op_new_is_nan(x), rz_il_op_new_is_nan(y))
}

// The operands stay with the caller.
@(private = "file")
is_less :: #force_inline proc "contextless" (x, y: ^Pure) -> ^Pure {
	x_copy := rz_il_op_pure_dup(x)
	return rz_il_op_new_forder(x_copy, rz_il_op_pure_dup(y))
}

@(export)
rz_il_op_new_fneq :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	unordered := either_is_nan(x, y)
	return rz_il_op_new_bool_or(unordered, rz_il_op_new_bool_or(is_less(x, y), is_less(y, x)))
}

@(export)
rz_il_op_new_feq :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	return rz_il_op_new_bool_inv(rz_il_op_new_fneq(x, y))
}

@(export)
rz_il_op_new_flt :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	ordered := rz_il_op_new_bool_inv(either_is_nan(x, y))
	return rz_il_op_new_bool_and(ordered, is_less(x, y))
}

@(export)
rz_il_op_new_fle :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	ordered := rz_il_op_new_bool_inv(either_is_nan(x, y))
	return rz_il_op_new_bool_and(ordered, rz_il_op_new_bool_inv(is_less(y, x)))
}

@(export)
rz_il_op_new_fgt :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	ordered := rz_il_op_new_bool_inv(either_is_nan(x, y))
	return rz_il_op_new_bool_and(ordered, is_less(y, x))
}

@(export)
rz_il_op_new_fge :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	ordered := rz_il_op_new_bool_inv(either_is_nan(x, y))
	return rz_il_op_new_bool_and(ordered, rz_il_op_new_bool_inv(is_less(x, y)))
}
