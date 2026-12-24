// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Fields of relocations: reading and writing of values and of bits in instructions.
package rz_bin

import "base:intrinsics"
import util "rz:util/odin"

// A field in a buffer. A field which is not completely in the buffer can't be read or written.
Elf_Reloc_Place :: struct {
	buffer:     ^util.Buffer,
	address:    u64,
	big_endian: bool,
}

// Bits start to start + width of the value. width is less than 64.
elf_bits :: #force_inline proc "contextless" (value: u64, start, width: uint) -> u64 {
	return value >> start & (1 << width - 1)
}

// The low width bits of value as a signed number.
elf_sign_extend :: #force_inline proc "contextless" (value: u64, width: uint) -> i64 {
	return i64(value << (64 - width)) >> (64 - width)
}

// The place offset bytes later.
elf_place_after :: #force_inline proc "contextless" (place: Elf_Reloc_Place, offset: u64) -> Elf_Reloc_Place {
	return {place.buffer, place.address + offset, place.big_endian}
}

// Reads a number of size bytes, at most 8.
elf_read_field :: proc "contextless" (place: Elf_Reloc_Place, size: uint) -> (value: u64, ok: bool) {
	data: [8]u8
	if util.rz_buf_read_at(place.buffer, place.address, &data[0], u64(size)) != i64(size) {
		return
	}
	value = u64(transmute(u64le)data)
	if place.big_endian {
		value = intrinsics.byte_swap(value) >> (64 - size * 8)
	}
	return value, true
}

// Writes the low size bytes of value, at most 8.
elf_write_field :: proc "contextless" (place: Elf_Reloc_Place, size: uint, value: u64) -> bool {
	value := value
	if place.big_endian {
		value = intrinsics.byte_swap(value << (64 - size * 8))
	}
	data := transmute([8]u8)u64le(value)
	end := util.rz_buf_size(place.buffer)
	// The buffer would grow if the end of the field is behind its end.
	if place.address > end || u64(size) > end - place.address {
		return false
	}
	return util.rz_buf_write_at(place.buffer, place.address, &data[0], u64(size)) == i64(size)
}

// Replaces the bits of mask in a number of size bytes with those of bits.
elf_replace_bits :: proc "contextless" (place: Elf_Reloc_Place, size: uint, mask, bits: u64) -> bool {
	value := elf_read_field(place, size) or_return
	return elf_write_field(place, size, value &~ mask | bits & mask)
}

// Replaces the bits of mask with the low bits of value in the same order.
elf_patch_bits :: proc "contextless" (place: Elf_Reloc_Place, size: uint, mask, value: u64) -> bool {
	return elf_replace_bits(place, size, mask, util.rz_bits_spread(mask, value))
}

@(private = "file")
swap_halfwords :: #force_inline proc "contextless" (value: u64) -> u64 {
	return elf_bits(value, 0, 16) << 16 | elf_bits(value, 16, 16)
}

// Reads an instruction of two halfwords, the first is in the high half of the result.
elf_read_halfwords :: proc "contextless" (place: Elf_Reloc_Place) -> (instruction: u64, ok: bool) {
	value := elf_read_field(place, 4) or_return
	return value if place.big_endian else swap_halfwords(value), true
}

elf_write_halfwords :: proc "contextless" (place: Elf_Reloc_Place, instruction: u64) {
	elf_write_field(place, 4, instruction if place.big_endian else swap_halfwords(instruction))
}

// Same as elf_replace_bits() for an instruction of two halfwords.
elf_replace_halfword_bits :: proc "contextless" (place: Elf_Reloc_Place, mask, bits: u64) {
	if instruction, ok := elf_read_halfwords(place); ok {
		elf_write_halfwords(place, instruction &~ mask | bits & mask)
	}
}
