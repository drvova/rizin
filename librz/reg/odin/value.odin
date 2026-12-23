// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_reg

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The largest size of a register, in bits, whose value fits into a word.
@(private = "file")
WORD_BITS :: 64

// Returns nil if the arena is too small, which can happen when its size was
// changed after loading the profile.
@(private = "file")
arena_of :: #force_inline proc "contextless" (reg: ^Reg, item: ^Item) -> ^Arena {
	arena := reg.sets[item.arena].arena
	end := bits_to_bytes(item.offset + item.size)
	if intrinsics.expect(arena != nil && arena.bytes != nil && end <= arena.size, true) {
		return arena
	}
	report_outside(end, arena)
	return nil
}

@(private = "file")
report_outside :: #force_no_inline proc "contextless" (end: c.int, arena: ^Arena) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"reg: index (%d) exceeds arena size (%d)\n",
		end,
		arena.size if arena != nil else 0,
	)
}

// The lowest bits of a word.
@(private = "file")
mask_of :: #force_inline proc "contextless" (bits: c.int) -> u64 {
	return max(u64) >> u32(WORD_BITS - bits) if bits < WORD_BITS else max(u64)
}

// Load up to 8 bytes.
@(private = "file")
load :: #force_inline proc "contextless" (data: []u8, big_endian: bool) -> u64 {
	pointer := raw_data(data)
	switch len(data) {
	case 8:
		return(
			u64(intrinsics.unaligned_load((^u64be)(pointer))) if big_endian else u64(intrinsics.unaligned_load((^u64le)(pointer))) \
		)
	case 4:
		return(
			u64(intrinsics.unaligned_load((^u32be)(pointer))) if big_endian else u64(intrinsics.unaligned_load((^u32le)(pointer))) \
		)
	case 2:
		return(
			u64(intrinsics.unaligned_load((^u16be)(pointer))) if big_endian else u64(intrinsics.unaligned_load((^u16le)(pointer))) \
		)
	}
	result: u64
	if big_endian {
		for value in data {
			result = result << 8 | u64(value)
		}
	} else {
		#reverse for value in data {
			result = result << 8 | u64(value)
		}
	}
	return result
}

// Store the lowest bytes of value.
@(private = "file")
store :: #force_inline proc "contextless" (data: []u8, value: u64, big_endian: bool) {
	pointer := raw_data(data)
	switch len(data) {
	case 8:
		if big_endian {
			intrinsics.unaligned_store((^u64be)(pointer), u64be(value))
		} else {
			intrinsics.unaligned_store((^u64le)(pointer), u64le(value))
		}
		return
	case 4:
		if big_endian {
			intrinsics.unaligned_store((^u32be)(pointer), u32be(value))
		} else {
			intrinsics.unaligned_store((^u32le)(pointer), u32le(value))
		}
		return
	}
	value := value
	if big_endian {
		#reverse for &output in data {
			output = u8(value)
			value >>= 8
		}
	} else {
		for &output in data {
			output = u8(value)
			value >>= 8
		}
	}
}

// Returns the lowest word of a register which starts at a byte. If the size is
// no multiple of 8, the value is in the lower bits of the most significant byte.
@(private = "file")
load_aligned :: #force_inline proc "contextless" (arena: ^Arena, item: ^Item, big_endian: bool) -> u64 {
	data := arena.bytes[item.offset / 8:][:bits_to_bytes(item.size)]
	if len(data) > 8 {
		data = data[len(data) - 8:] if big_endian else data[:8]
	}
	return load(data, big_endian) & mask_of(item.size)
}

// Sets a register which starts at a byte to a word, keeping the bits which are
// not a part of the register.
@(private = "file")
store_aligned :: #force_inline proc "contextless" (arena: ^Arena, item: ^Item, word: u64, big_endian: bool) {
	data := arena.bytes[item.offset / 8:][:bits_to_bytes(item.size)]
	value := word & mask_of(item.size)
	unused := unused_bits(data, item.size, big_endian)
	if len(data) > 8 {
		low := data[len(data) - 8:] if big_endian else data[:8]
		high := data[:len(data) - 8] if big_endian else data[8:]
		for &output in high {
			output = 0
		}
		store(low, value, big_endian)
	} else {
		store(data, value, big_endian)
	}
	restore_unused_bits(data, unused, big_endian)
}

// The bits of the most significant byte above the register, which can belong to
// other registers.
@(private = "file")
unused_bits :: #force_inline proc "contextless" (data: []u8, size: c.int, big_endian: bool) -> u8 {
	if size % 8 == 0 {
		return 0
	}
	return (data[0] if big_endian else data[len(data) - 1]) & (0xff << u32(size % 8))
}

@(private = "file")
restore_unused_bits :: #force_inline proc "contextless" (data: []u8, unused: u8, big_endian: bool) {
	if unused != 0 {
		data[0 if big_endian else len(data) - 1] |= unused
	}
}

@(private = "file")
load_bit :: #force_inline proc "contextless" (arena: ^Arena, offset: c.int) -> u64 {
	return u64(arena.bytes[offset / 8] >> u32(offset % 8)) & 1
}

@(private = "file")
store_bit :: #force_inline proc "contextless" (arena: ^Arena, offset: c.int, value: bool) {
	output := &arena.bytes[offset / 8]
	mask := u8(1) << u32(offset % 8)
	output^ = output^ | mask if value else output^ &~ mask
}

// Returns the value of the register, or nil. The caller frees it.
@(export)
rz_reg_get_bv :: proc "c" (reg: ^Reg, item: ^Item) -> ^util.Bit_Vector {
	if !util.precondition(reg != nil && item != nil) {
		return nil
	}
	if item.offset < 0 {
		return util.rz_bv_new(u32(item.size))
	}
	arena := arena_of(reg, item)
	if arena == nil {
		return nil
	}
	if item.offset % 8 == 0 && item.size > 0 && item.size <= WORD_BITS {
		return util.rz_bv_new_from_ut64(u32(item.size), load_aligned(arena, item, bool(reg.big_endian)))
	}
	if item.offset % 8 != 0 && item.size == 1 {
		// The position of a flag does not depend on the endianness.
		return util.rz_bv_new_from_ut64(1, load_bit(arena, item.offset))
	}
	if !reg.big_endian {
		return util.rz_bv_new_from_bytes_le(arena.bytes, u32(item.offset), u32(item.size))
	}
	offset := item.offset
	if offset % 8 == 0 && item.size % 8 != 0 {
		// Skip the unused bits.
		offset += 8 - item.size % 8
	}
	return util.rz_bv_new_from_bytes_be(arena.bytes, u32(offset), u32(item.size))
}

// Sets the register to a value of the same size. Writes to registers which are
// read-only or not in the arena are ignored, and successful.
@(export)
rz_reg_set_bv :: proc "c" (reg: ^Reg, item: ^Item, value: ^util.Bit_Vector) -> c.bool {
	if !util.precondition(reg != nil && item != nil && value != nil) {
		return false
	}
	if item.offset < 0 || rz_reg_is_readonly(reg, item) {
		return true
	}
	if value.len != u32(item.size) {
		return false
	}
	if value.len <= WORD_BITS {
		return c.bool(store_word(reg, item, value.small))
	}
	arena := arena_of(reg, item)
	if arena == nil || !is_aligned(item) {
		return false
	}
	data := arena.bytes[item.offset / 8:][:bits_to_bytes(item.size)]
	big_endian := bool(reg.big_endian)
	unused := unused_bits(data, item.size, big_endian)
	util.rz_bv_set_to_bytes_ble(value, raw_data(data), reg.big_endian)
	if big_endian {
		restore_unused_bits(data, unused, big_endian)
	}
	return true
}

@(private = "file")
is_aligned :: proc "contextless" (item: ^Item) -> bool {
	if item.offset % 8 == 0 {
		return true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"reg: failed to set bitvector for non-byte-aligned regs (not yet supported).\n",
	)
	return false
}

@(private = "file")
store_word :: #force_inline proc "contextless" (reg: ^Reg, item: ^Item, value: u64) -> bool {
	arena := arena_of(reg, item)
	if arena == nil {
		return false
	}
	if item.offset % 8 != 0 && item.size == 1 {
		store_bit(arena, item.offset, value & 1 != 0)
		return true
	}
	if !is_aligned(item) {
		return false
	}
	store_aligned(arena, item, value, bool(reg.big_endian))
	return true
}

// Returns the lowest 64 bits of the register, or 0 if it has no value.
@(export)
rz_reg_get_value :: proc "c" (reg: ^Reg, item: ^Item) -> u64 {
	if !util.precondition(reg != nil && item != nil) {
		return 0
	}
	if item.offset < 0 {
		return 0
	}
	if item.size > 0 && (item.offset % 8 == 0 || item.size == 1) {
		arena := arena_of(reg, item)
		if arena == nil {
			return 0
		}
		if item.offset % 8 != 0 {
			return load_bit(arena, item.offset)
		}
		return load_aligned(arena, item, bool(reg.big_endian))
	}
	vector := rz_reg_get_bv(reg, item)
	if vector == nil {
		return 0
	}
	defer util.rz_bv_free(vector)
	return util.rz_bv_to_ut64(vector)
}

// Like rz_reg_set_bv(), with the bits above the value set to 0.
@(export)
rz_reg_set_value :: proc "c" (reg: ^Reg, item: ^Item, value: u64) -> c.bool {
	if !util.precondition(reg != nil && item != nil) {
		return false
	}
	if item.offset < 0 || rz_reg_is_readonly(reg, item) {
		return true
	}
	if item.size <= 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"reg: failed to allocate RzBitVector for register write\n",
		)
		return false
	}
	return c.bool(store_word(reg, item, value))
}

@(export)
rz_reg_get_value_by_role :: proc "c" (reg: ^Reg, role: c.int) -> u64 {
	if !util.precondition(reg != nil) {
		return 0
	}
	item := rz_reg_get_by_role(reg, role)
	return rz_reg_get_value(reg, item) if item != nil else 0
}

@(export)
rz_reg_set_value_by_role :: proc "c" (reg: ^Reg, role: c.int, value: u64) -> c.bool {
	if !util.precondition(reg != nil) {
		return false
	}
	item := rz_reg_get_by_role(reg, role)
	return rz_reg_set_value(reg, item, value) if item != nil else false
}

// Returns max(u64) if there is no such register.
@(export)
rz_reg_getv :: proc "c" (reg: ^Reg, name: cstring) -> u64 {
	if !util.precondition(reg != nil && name != nil) {
		return max(u64)
	}
	item := rz_reg_get(reg, name, c.int(Register_Type.Any))
	return rz_reg_get_value(reg, item) if item != nil else max(u64)
}

@(export)
rz_reg_getv_by_role_or_name :: proc "c" (reg: ^Reg, name: cstring) -> u64 {
	if !util.precondition(reg != nil && name != nil) {
		return max(u64)
	}
	item := rz_reg_get_by_role_or_name(reg, name)
	return rz_reg_get_value(reg, item) if item != nil else max(u64)
}

// Returns 1 on success, 0 on failure and max(u64) if there is no such register.
@(export)
rz_reg_setv :: proc "c" (reg: ^Reg, name: cstring, value: u64) -> u64 {
	if !util.precondition(reg != nil && name != nil) {
		return max(u64)
	}
	item := rz_reg_get(reg, name, c.int(Register_Type.Any))
	return u64(rz_reg_set_value(reg, item, value)) if item != nil else max(u64)
}
