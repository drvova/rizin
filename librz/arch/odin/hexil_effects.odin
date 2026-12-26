// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The functions which the pseudo code of the instructions of Hexagon calls, and
// the ends of the hardware loops. The functions set the variable "ret_val" to their
// result. The other variables have names which no instruction of a packet uses.
package rz_arch

import il "rz:il/odin"

// The fields of the control register USR.
Hexil_Usr_Field :: enum {
	Overflow,
	Loop_Configuration,
}

@(private = "file")
Bit_Range :: struct {
	offset, width: u64,
}

@(rodata, private = "file")
USR_FIELDS := [Hexil_Usr_Field]Bit_Range {
	.Overflow           = {0, 1},
	.Loop_Configuration = {8, 2},
}

@(private = "file")
return_value :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_setl("ret_val", value)
}

hexil_set_usr :: proc "contextless" (
	bundle: ^Hexagon_Bundle,
	field: Hexil_Usr_Field,
	value: ^il.Pure,
) -> ^il.Effect {
	range := USR_FIELDS[field]
	usr := hexil_u(64, hexil_read_alias_tmp(bundle, .Usr))
	return hexil_write_alias(
		bundle,
		.Usr,
		hexil_u(
			32,
			il_ite(
				il_non_zero(il_u32(range.width)),
				il_deposit64(
					usr,
					hexil_u(32, il_u32(range.offset)),
					hexil_u(32, il_u32(range.width)),
					hexil_u(64, value),
				),
				il_dup(usr),
			),
		),
	)
}

// Tell that the result of an instruction was saturated.
hexil_set_overflow :: proc "contextless" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	return hexil_set_usr(bundle, .Overflow, hexil_u(32, il_s32(1)))
}

// Set a variable to a field of USR.
@(private = "file")
get_usr :: proc "contextless" (bundle: ^Hexagon_Bundle, field: Hexil_Usr_Field, name: cstring) -> ^il.Effect {
	range := USR_FIELDS[field]
	return il_seq(
		return_value(
			il_ite(
				il_non_zero(il_u32(range.width)),
				il_extract64(
					hexil_u(64, hexil_read_alias(bundle, .Usr)),
					hexil_u(32, il_u32(range.offset)),
					hexil_u(32, il_u32(range.width)),
				),
				hexil_u(64, il_s64(0)),
			),
		),
		il_setl(name, il_unsigned(32, il_varl("ret_val"))),
	)
}

// Count the first executions of a pipelined loop. P3 is set when the prologue ends.
@(private = "file")
update_pipelined_loop :: proc "contextless" (bundle: ^Hexagon_Bundle, names: [4]cstring) -> ^il.Effect {
	return il_seq(
		get_usr(bundle, .Loop_Configuration, names[0]),
		il_branch(
			il_non_zero(il_varl(names[0])),
			il_seq(
				get_usr(bundle, .Loop_Configuration, names[3]),
				il_seq(
					il_seq(
						get_usr(bundle, .Loop_Configuration, names[1]),
						il_branch(
							il_uge(il_varl(names[1]), hexil_u(32, il_s32(2))),
							il_empty(),
							il_seq(
								get_usr(bundle, .Loop_Configuration, names[2]),
								il_branch(
									il_eq(il_varl(names[2]), hexil_u(32, il_s32(1))),
									hexil_write_predicate(bundle, 3, hexil_s(8, il_s32(0xff))),
									il_empty(),
								),
							),
						),
					),
					hexil_set_usr(
						bundle,
						.Loop_Configuration,
						il_sub(il_varl(names[3]), hexil_u(32, il_s32(1))),
					),
				),
			),
			il_empty(),
		),
	)
}

// The jump to the start of a loop and the condition for it: it is not the last time.
@(private = "file")
repeat_loop :: proc "contextless" (
	bundle: ^Hexagon_Bundle,
	start, count: Hexagon_Register_Alias,
) -> (
	condition: ^il.Pure,
	jump: ^il.Effect,
) {
	remaining := hexil_read_alias_tmp(bundle, count)
	condition = il_ugt(remaining, hexil_u(32, il_s32(1)))
	jump = il_seq(
		hexil_jump(bundle, hexil_read_alias(bundle, start)),
		hexil_write_alias(bundle, count, il_sub(il_dup(remaining), hexil_u(32, il_s32(1)))),
	)
	return
}

hexil_end_loop0 :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	update := update_pipelined_loop(bundle, {"h_tmp624", "h_tmp625", "h_tmp626", "h_tmp627"})
	condition, jump := repeat_loop(bundle, .Sa0, .Lc0)
	return il_seq(update, il_branch(condition, jump, il_empty()))
}

hexil_end_loop1 :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	condition, jump := repeat_loop(bundle, .Sa1, .Lc1)
	return il_branch(condition, jump, il_empty())
}

hexil_end_loop01 :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	update := update_pipelined_loop(bundle, {"h_tmp620", "h_tmp621", "h_tmp622", "h_tmp623"})
	is_inner, inner := repeat_loop(bundle, .Sa0, .Lc0)
	is_outer, outer := repeat_loop(bundle, .Sa1, .Lc1)
	return il_seq(update, il_branch(is_inner, inner, il_branch(is_outer, outer, il_empty())))
}

// Add an offset to Rx, which points into the circular buffer that is described by
// the modifier register M and starts at CS.
hexil_circular_add :: proc "contextless" (
	bundle: ^Hexagon_Bundle,
	offset, modifier, start: ^il.Pure,
) -> ^il.Effect {
	add_to :: proc "contextless" (name: cstring, value: ^il.Pure) -> ^il.Effect {
		return il_setl(name, il_add(il_varl(name), value))
	}
	pointer := hexil_read(bundle, 'x')
	return il_seq(
		il_setl("K_const", il_extract32(hexil_u(32, modifier), il_s32(24), il_s32(4))),
		il_setl("length", il_extract32(hexil_u(32, il_dup(modifier)), il_s32(0), il_s32(17))),
		il_setl("new_ptr", hexil_u(32, il_add(pointer, offset))),
		il_branch(
			il_and(
				il_eq(il_varl("K_const"), hexil_u(32, il_s32(0))),
				il_uge(il_varl("length"), hexil_u(32, il_s32(4))),
			),
			il_seq(
				il_setl("start_addr", hexil_u(32, start)),
				il_setl("end_addr", il_add(il_varl("start_addr"), il_varl("length"))),
			),
			// The buffer of older versions is aligned to a power of two.
			il_seq(
				il_setl(
					"circ_mask",
					il_sub(
						il_shiftl0(il_s32(1), il_add(il_varl("K_const"), hexil_u(32, il_s32(2)))),
						il_s32(1),
					),
				),
				il_setl("start_addr", hexil_u(32, il_logand(il_dup(pointer), il_lognot(il_varl("circ_mask"))))),
				il_setl("end_addr", il_logor(il_varl("start_addr"), il_varl("length"))),
			),
		),
		il_branch(
			il_uge(il_varl("new_ptr"), il_varl("end_addr")),
			il_setl("new_ptr", il_sub(il_varl("new_ptr"), il_varl("length"))),
			il_branch(
				il_ult(il_varl("new_ptr"), il_varl("start_addr")),
				add_to("new_ptr", il_varl("length")),
				il_empty(),
			),
		),
		hexil_write(bundle, 'x', hexil_u(32, il_varl("new_ptr"))),
		return_value(hexil_u(64, il_varl("new_ptr"))),
	)
}

hexil_trap :: proc "contextless" (type, immediate: ^il.Pure) -> ^il.Effect {
	return il_setl("dummy", il_add(hexil_u(32, type), immediate))
}

// The names of the variables of count_zeros().
@(private = "file")
Count_Names :: struct {
	value, count, old_count: cstring,
}

// Count the leading zeros with a binary search.
@(private = "file")
count_zeros :: proc "contextless" (bits: u32, value: ^il.Pure, names: Count_Names) -> ^il.Effect {
	names := names
	all := u64(1) << (bits - 1) | (u64(1) << (bits - 1) - 1)
	search := il_seq(
		il_branch(
			il_ule(il_varl(names.value), il_un(bits, all >> 1)),
			il_seq(
				il_seq(
					il_setl(names.old_count, il_varl(names.count)),
					il_setl(names.count, il_add(il_varl(names.count), il_un(bits, 1))),
				),
				il_empty(),
			),
			il_empty(),
		),
		return_value(hexil_u(64, il_varl(names.count)) if bits != 64 else il_varl(names.count)),
	)
	for step := u32(2); step < bits; step *= 2 {
		search = il_seq(
			il_branch(
				il_ule(il_varl(names.value), il_un(bits, all >> step)),
				il_seq(
					il_setl(names.count, il_add(il_varl(names.count), hexil_u(bits, il_s32(i64(step))))),
					il_setl(names.value, il_shiftl0(il_varl(names.value), il_s32(i64(step)))),
				),
				il_empty(),
			),
			search,
		)
	}
	return il_seq(
		il_setl(names.value, value),
		il_branch(
			il_eq(il_varl(names.value), hexil_u(bits, il_s32(0))),
			return_value(hexil_u(64, il_s32(i64(bits)))),
			il_seq(il_setl(names.count, hexil_u(bits, il_s32(0))), search),
		),
	)
}

hexil_clz32 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return count_zeros(32, value, {"clz32_x", "clz32_n", "clz32_ret"})
}

hexil_clz64 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return count_zeros(64, value, {"clz64_x", "clz64_n", "clz64_ret"})
}

// Count the leading ones.
hexil_clo32 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_seq(hexil_clz32(il_lognot(value)), il_setl("clo32_ret", il_unsigned(32, il_varl("ret_val")))),
		return_value(hexil_u(64, il_varl("clo32_ret"))),
	)
}

hexil_clo64 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_seq(hexil_clz64(il_lognot(value)), il_setl("clo64_ret", il_unsigned(64, il_varl("ret_val")))),
		return_value(il_varl("clo64_ret")),
	)
}

// Reverse the order of the bits. The order of the bytes is already reversed.
@(private = "file")
reverse_bits16 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	NAME :: "revbit16_x"
	// (value & mask) >> shift for positive shifts, to the left for negative ones
	move :: proc "contextless" (mask, shift: i64) -> ^il.Pure {
		masked := il_logand(hexil_u(32, il_varl(NAME)), il_s32(mask))
		if shift < 0 {
			masked = il_shiftl0(masked, il_s32(-shift))
		} else {
			masked = il_shiftra(masked, il_s32(shift))
		}
		return hexil_u(32, hexil_u(16, masked))
	}
	return il_seq(
		il_setl(NAME, il_bswap16(value)),
		il_setl(NAME, hexil_u(16, il_logor(move(0xf0f0, 4), move(0xf0f, -4)))),
		il_setl(
			NAME,
			hexil_u(
				16,
				il_logor(il_logor(il_logor(move(0x8888, 3), move(0x4444, 1)), move(0x2222, -1)), move(0x1111, -3)),
			),
		),
		return_value(hexil_u(64, il_varl(NAME))),
	)
}

@(private = "file")
reverse_bits :: proc "contextless" (bits: u32, name: cstring, value: ^il.Pure) -> ^il.Effect {
	move :: proc "contextless" (bits: u32, name: cstring, nibbles: u64, shift: i64) -> ^il.Pure {
		REPEATED :: 0x1111111111111111
		mask := nibbles * REPEATED
		masked := il_logand(il_varl(name), il_un(bits, mask if bits == 64 else mask & (1 << bits - 1)))
		return il_shiftl0(masked, il_s32(-shift)) if shift < 0 else il_shiftr0(masked, il_s32(shift))
	}
	swap_nibbles :: proc "contextless" (bits: u32, name: cstring) -> ^il.Pure {
		HIGH :: 0xf0f0f0f0f0f0f0f0
		LOW :: 0x0f0f0f0f0f0f0f0f
		all := max(u64) >> (64 - bits)
		return il_logor(
			il_shiftr0(il_logand(il_varl(name), il_un(bits, HIGH & all)), il_s32(4)),
			il_shiftl0(il_logand(il_varl(name), il_un(bits, LOW & all)), il_s32(4)),
		)
	}
	return il_seq(
		il_setl(name, value),
		il_setl(name, swap_nibbles(bits, name)),
		il_setl(
			name,
			il_logor(
				il_logor(il_logor(move(bits, name, 8, 3), move(bits, name, 4, 1)), move(bits, name, 2, -1)),
				move(bits, name, 1, -3),
			),
		),
		return_value(il_varl(name) if bits == 64 else hexil_u(64, il_varl(name))),
	)
}

hexil_revbit32 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return reverse_bits(32, "revbit32_x", il_bswap32(value))
}

hexil_revbit64 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return reverse_bits(64, "revbit64_x", il_bswap64(value))
}

// The address with the order of its lower 16 bits reversed.
hexil_fbrev :: proc "contextless" (address: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_seq(reverse_bits16(hexil_u(16, address)), il_setl("fbrev_ret", il_unsigned(16, il_varl("ret_val")))),
		return_value(
			hexil_u(64, il_deposit32(il_dup(address), il_s32(0), il_s32(16), hexil_u(32, il_varl("fbrev_ret")))),
		),
	)
}

// Shift a value to the right and round it to the nearest integer, or to the even
// one of two.
hexil_conv_round :: proc "contextless" (value, shift: ^il.Pure) -> ^il.Effect {
	NAME :: "conv_val"
	half := il_shiftl0(il_s32(1), il_sub(il_dup(shift), il_s32(1)))
	round_even := il_add(
		hexil_s(64, il_dup(value)),
		hexil_u(
			64,
			il_shiftr0(
				hexil_u(32, il_logand(il_shiftl0(il_s32(1), il_dup(shift)), il_dup(value))),
				il_s32(1),
			),
		),
	)
	round_half_up := il_add(hexil_s(64, il_dup(value)), hexil_s(64, half))
	return il_seq(
		il_branch(
			il_eq(shift, il_s32(0)),
			il_setl(NAME, hexil_s(64, value)),
			il_branch(
				il_eq(il_logand(il_dup(value), il_sub(il_dup(half), il_s32(1))), il_s32(0)),
				il_setl(NAME, round_even),
				il_setl(NAME, round_half_up),
			),
		),
		il_setl(NAME, il_shiftra(il_varl(NAME), il_dup(shift))),
		return_value(hexil_u(64, hexil_s(32, il_varl(NAME)))),
	)
}
