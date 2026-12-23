// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

@(private = "file")
@(default_calling_convention = "c")
foreign _ {
	rz_buf_read :: proc(buffer: rawptr, output: [^]u8, length: u64) -> i64 ---
	rz_str_num_subscript :: proc(n: u32) -> cstring ---
}

@(private = "file", rodata)
HEX_DIGITS := [16]u8{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'}

// Reverse the order of the lowest width bits, at most 8, and drop the others.
@(export)
reverse_lt_8bits :: proc "c" (value, width: u8) -> u8 {
	return intrinsics.reverse_bits(value) >> (8 - width) if width != 0 && width <= 8 else 0
}

// Set the least significant bits to value, which is cut off, and the others to
// extension.
@(private = "file")
set_word :: #force_inline proc "contextless" (bv: ^Bit_Vector, value: u64, extension: bool) {
	if bv.len <= BV_SMALL_BITS {
		bv.small = value & bv_mask(bv.len)
		return
	}
	bytes := bv_bytes(bv)
	bv_store(bytes, 0, value)
	memset(raw_data(bytes[8:]), 0xff if extension else 0, c.size_t(len(bytes) - 8))
	bv_clear_rest(bytes, bv.len)
}

@(export)
rz_bv_set_from_ut64 :: proc "c" (bv: ^Bit_Vector, value: u64) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	set_word(bv, value, false)
	return true
}

@(export)
rz_bv_set_from_st64 :: proc "c" (bv: ^Bit_Vector, value: i64) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	set_word(bv, u64(value), value < 0)
	return true
}

@(private = "file")
new_from_word :: proc "contextless" (length: u32, value: u64, extension: bool) -> ^Bit_Vector {
	if length <= BV_SMALL_BITS {
		if bv := bv_new_small(length, value & bv_mask(length)); bv != nil {
			return bv
		}
	} else if bv := rz_bv_new(length); bv != nil {
		set_word(bv, value, extension)
		return bv
	}
	rz_log(#procedure, #file, #line, .Error, nil, "RzIL: failed to allocate RzBitVector\n")
	return nil
}

@(export)
rz_bv_new_from_ut64 :: proc "c" (length: u32, value: u64) -> ^Bit_Vector {
	return new_from_word(length, value, false) if bv_precondition(length > 0) else nil
}

@(export)
rz_bv_new_from_st64 :: proc "c" (length: u32, value: i64) -> ^Bit_Vector {
	return new_from_word(length, u64(value), value < 0) if bv_precondition(length > 0) else nil
}

// Set count bits at a position to the ones at data_position, and all others to
// zero. See bv_load() for REVERSED.
@(private = "file")
set_from_bits :: #force_inline proc "contextless" (
	bv: ^Bit_Vector,
	position: u32,
	data: []u8,
	data_position: u64,
	count: u32,
	$REVERSED: bool,
) {
	if bv.len <= BV_SMALL_BITS {
		bv.small = bv_extract(data, data_position, count, REVERSED) << position
		return
	}
	bytes := bv_bytes(bv)
	for done: u32 = 0; done < count; {
		step := min(count - done, 64)
		value := bv_extract(data, data_position + u64(done), step, REVERSED)
		bv_deposit(bytes, u64(position) + u64(done), step, value)
		done += step
	}
	if position > 0 {
		bv_fill(bytes, 0, position, false)
	}
	if end := position + count; end < bv.len {
		bv_fill(bytes, end, bv.len - end, false)
	}
	bv_clear_rest(bytes, bv.len)
}

@(private = "file")
input_bits :: #force_inline proc "contextless" (data: [^]u8, end: u64) -> []u8 {
	return data[:(end + 7) / 8]
}

// Set the least significant bits of the vector to size bits of little endian data
// from bit_offset on. Additional bits of the data are ignored, additional bits of
// the vector are zero.
@(export)
rz_bv_set_from_bytes_le :: proc "c" (bv: ^Bit_Vector, data: [^]u8, bit_offset, size: u32) {
	if !bv_precondition(bv != nil && data != nil && size != 0) {
		return
	}
	count := min(size, bv.len)
	if count == 0 {
		return
	}
	offset := u64(bit_offset)
	set_from_bits(bv, 0, input_bits(data, offset + u64(count)), offset, count, false)
}

// Set the most significant bits of the vector to size bits of big endian data
// from bit_offset on. Additional bits of the data are ignored, additional bits of
// the vector are zero. Less than 8 bits are the least significant ones of a byte,
// and are not found if bit_offset skips them.
@(export)
rz_bv_set_from_bytes_be :: proc "c" (bv: ^Bit_Vector, data: [^]u8, bit_offset, size: u32) {
	if !bv_precondition(bv != nil && data != nil && size != 0) {
		return
	}
	count := min(size, bv.len)
	if count == 0 {
		return
	}
	end := u64(bit_offset) + u64(count)
	input := input_bits(data, end)
	if count >= 8 {
		// From the end, the data is little endian.
		set_from_bits(bv, bv.len - count, input, -end % 8, count, true)
		return
	}
	bits: [1]u8
	for i in 0 ..< count {
		position := u64(bit_offset) + u64(i)
		reversed := reverse_lt_8bits(input[position / 8], u8(count))
		bits[0] |= (reversed >> (position % 8) & 1) << (count - 1 - i)
	}
	set_from_bits(bv, bv.len - count, bits[:], 0, count, false)
}

@(export)
rz_bv_set_from_bytes_ble :: proc "c" (
	bv: ^Bit_Vector,
	data: [^]u8,
	bit_offset, size: u32,
	big_endian: c.bool,
) {
	if big_endian {
		rz_bv_set_from_bytes_be(bv, data, bit_offset, size)
	} else {
		rz_bv_set_from_bytes_le(bv, data, bit_offset, size)
	}
}

@(export)
rz_bv_new_from_bytes_le :: proc "c" (data: [^]u8, bit_offset, size: u32) -> ^Bit_Vector {
	if !bv_precondition(data != nil) {
		return nil
	}
	bv := rz_bv_new(size)
	if bv != nil {
		rz_bv_set_from_bytes_le(bv, data, bit_offset, size)
	}
	return bv
}

@(export)
rz_bv_new_from_bytes_be :: proc "c" (data: [^]u8, bit_offset, size: u32) -> ^Bit_Vector {
	if !bv_precondition(data != nil) {
		return nil
	}
	bv := rz_bv_new(size)
	if bv != nil {
		rz_bv_set_from_bytes_be(bv, data, bit_offset, size)
	}
	return bv
}

// Like rz_bv_set_from_bytes_le() with data from the position of an RzBuffer, which
// moves on. If the buffer ends early, then the missing bytes are the old ones of
// the vector.
@(export)
rz_bv_set_from_buffer_le :: proc "c" (bv: ^Bit_Vector, buffer: rawptr, bit_size: u32) -> c.bool {
	if !bv_precondition(bv != nil && buffer != nil && bit_size != 0) {
		return false
	}
	count := min(bit_size, bv.len)
	byte_count := bv_byte_count(count)
	switch {
	case count < 8:
		data: [1]u8
		rz_buf_read(buffer, raw_data(&data), 1)
		rz_bv_set_from_bytes_le(bv, raw_data(&data), 0, count)
	case bv.len <= BV_SMALL_BITS:
		word := u64le(bv.small)
		rz_buf_read(buffer, ([^]u8)(&word), u64(byte_count))
		bv.small = u64(word) & bv_mask(count)
	case:
		bytes := bv_bytes(bv)
		rz_buf_read(buffer, raw_data(bytes[:byte_count]), u64(byte_count))
		if count < bv.len {
			bv_fill(bytes, count, bv.len - count, false)
		}
		bv_clear_rest(bytes, bv.len)
	}
	return true
}

// Like rz_bv_set_from_bytes_be() with data from the position of an RzBuffer, which
// moves on. If the buffer ends early, then the missing bytes are the old ones of
// the vector, from the least significant one on.
@(export)
rz_bv_set_from_buffer_be :: proc "c" (bv: ^Bit_Vector, buffer: rawptr, bit_size: u32) -> c.bool {
	if !bv_precondition(bv != nil && buffer != nil && bit_size != 0) {
		return false
	}
	count := min(bit_size, bv.len)
	byte_count := bv_byte_count(count)
	unset := bv.len - count
	switch {
	case count < 8:
		data: [1]u8
		rz_buf_read(buffer, raw_data(&data), 1)
		rz_bv_set_from_bytes_be(bv, raw_data(&data), 0, count)
	case bv.len <= BV_SMALL_BITS:
		word := u64le(bv.small)
		rz_buf_read(buffer, ([^]u8)(&word), u64(byte_count))
		bv.small = intrinsics.byte_swap(u64(word)) >> (64 - bv.len) &~ bv_mask(unset)
	case:
		bytes := bv_bytes(bv)
		rz_buf_read(buffer, raw_data(bytes[:byte_count]), u64(byte_count))
		#reverse for &high, i in bytes[len(bytes) - len(bytes) / 2:] {
			low := &bytes[len(bytes) / 2 - 1 - i]
			high, low^ = low^, high
		}
		if skip := -bv.len % 8; skip != 0 {
			bv_move(bytes, 0, bytes, skip, bv.len)
			bv_clear_rest(bytes, bv.len)
		}
		if unset > 0 {
			bv_fill(bytes, 0, unset, false)
		}
	}
	return true
}

@(export)
rz_bv_set_from_buffer_ble :: proc "c" (
	bv: ^Bit_Vector,
	buffer: rawptr,
	bit_size: u32,
	big_endian: c.bool,
) -> c.bool {
	if big_endian {
		return rz_bv_set_from_buffer_be(bv, buffer, bit_size)
	}
	return rz_bv_set_from_buffer_le(bv, buffer, bit_size)
}

// Write at most 8 bytes in little endian.
@(private = "file")
write_word :: #force_inline proc "contextless" (output: [^]u8, value: u64, size: u32) {
	// Stores may overlap.
	switch {
	case size == 8:
		intrinsics.unaligned_store((^u64le)(output), u64le(value))
	case size >= 4:
		intrinsics.unaligned_store((^u32le)(output), u32le(value))
		intrinsics.unaligned_store((^u32le)(output[size - 4:]), u32le(value >> ((size - 4) * 8)))
	case size >= 2:
		intrinsics.unaligned_store((^u16le)(output), u16le(value))
		intrinsics.unaligned_store((^u16le)(output[size - 2:]), u16le(value >> ((size - 2) * 8)))
	case size == 1:
		output[0] = u8(value)
	}
}

// Write rz_bv_len_bytes() bytes. The bits of the last byte which are past the end
// of the vector are not changed.
@(export)
rz_bv_set_to_bytes_le :: proc "c" (bv: ^Bit_Vector, output: [^]u8) {
	if !bv_precondition(bv != nil && output != nil) {
		return
	}
	whole := bv.len / 8
	rest := bv.len % 8
	last: u8
	if bv.len > BV_SMALL_BITS {
		intrinsics.mem_copy(output, bv.large, int(whole))
		last = bv.large[whole] if rest != 0 else 0
	} else {
		write_word(output, bv.small, whole)
		last = u8(bv.small >> (whole * 8))
	}
	if rest != 0 {
		output[whole] = output[whole] &~ u8(bv_mask(rest)) | last
	}
}

// Write rz_bv_len_bytes() bytes. Unused bits of the first byte are zero.
@(export)
rz_bv_set_to_bytes_be :: proc "c" (bv: ^Bit_Vector, output: [^]u8) {
	if !bv_precondition(bv != nil && output != nil) {
		return
	}
	size := bv_byte_count(bv.len)
	if bv.len > BV_SMALL_BITS {
		for value, i in bv_bytes(bv) {
			output[size - 1 - u32(i)] = value
		}
		return
	}
	if size != 0 {
		write_word(output, intrinsics.byte_swap(bv.small) >> (64 - size * 8), size)
	}
}

@(export)
rz_bv_set_to_bytes_ble :: proc "c" (bv: ^Bit_Vector, output: [^]u8, big_endian: c.bool) {
	if big_endian {
		rz_bv_set_to_bytes_be(bv, output)
	} else {
		rz_bv_set_to_bytes_le(bv, output)
	}
}

@(private = "file")
low_word :: #force_inline proc "contextless" (bv: ^Bit_Vector) -> u64 {
	return bv.small if bv.len <= BV_SMALL_BITS else bv_load(bv_bytes(bv), 0, false)
}

@(export)
rz_bv_to_ut8 :: proc "c" (bv: ^Bit_Vector) -> u8 {
	return u8(low_word(bv)) if bv_precondition(bv != nil) else 0
}

@(export)
rz_bv_to_ut16 :: proc "c" (bv: ^Bit_Vector) -> u16 {
	return u16(low_word(bv)) if bv_precondition(bv != nil) else 0
}

@(export)
rz_bv_to_ut32 :: proc "c" (bv: ^Bit_Vector) -> u32 {
	return u32(low_word(bv)) if bv_precondition(bv != nil) else 0
}

@(export)
rz_bv_to_ut64 :: proc "c" (bv: ^Bit_Vector) -> u64 {
	return low_word(bv) if bv_precondition(bv != nil) else 0
}

// Hash of the content and the length. bv may be nil. The values decide the order
// of hash tables, so they must be the ones of the C version.
@(export)
rz_bv_hash :: proc "c" (bv: ^Bit_Vector) -> u32 {
	hash: u32 = 5381
	if bv == nil {
		return hash
	}
	if bv.len <= BV_SMALL_BITS {
		for value in transmute([8]u8)bv.small {
			hash = hash * 33 ~ u32(value)
		}
	} else {
		if bv.large == nil {
			return hash
		}
		for value in bv_bytes(bv) {
			hash = hash * 33 ~ u32(value)
		}
	}
	return hash ~ bv.len
}

// Returns the bits as a string of 0 and 1, to release with free().
@(export)
rz_bv_as_string :: proc "c" (bv: ^Bit_Vector) -> cstring {
	if !bv_precondition(bv != nil) {
		return nil
	}
	text := ([^]u8)(malloc(c.size_t(bv.len) + 1))
	if text == nil {
		return nil
	}
	if bv.len <= BV_SMALL_BITS {
		for i in 0 ..< bv.len {
			text[i] = '0' + u8(bv.small >> ((bv.len - 1 - i) & 63)) & 1
		}
	} else {
		bytes := bv_bytes(bv)
		for i in 0 ..< bv.len {
			position := bv.len - 1 - i
			text[i] = '0' + bytes[position / 8] >> (position % 8) & 1
		}
	}
	text[bv.len] = 0
	return cstring(text)
}

// Returns the value as a hexadecimal string, to release with free(). If pad, then
// it has leading zeros which show the length.
@(export)
rz_bv_as_hex_string :: proc "c" (bv: ^Bit_Vector, pad: c.bool) -> cstring {
	if !bv_precondition(bv != nil) {
		return nil
	}
	is_small := bv.len <= BV_SMALL_BITS
	word := transmute([8]u8)u64le(bv.small)
	bytes := word[:] if is_small else bv_bytes(bv)
	digit_count := len(bytes) * 2
	minimum := 1
	if pad {
		// Large vectors are padded to entire bytes.
		minimum = max(int(bv.len + 3) / 4, 1) if is_small else digit_count
	}
	for digit_count > minimum {
		high := bytes[(digit_count - 1) / 2]
		if (high >> 4 if digit_count % 2 == 0 else high & 0xf) != 0 {
			break
		}
		digit_count -= 1
	}

	text := ([^]u8)(malloc(c.size_t(digit_count) + 3))
	if text == nil {
		return nil
	}
	text[0] = '0'
	text[1] = 'x'
	position := 2
	if digit_count % 2 != 0 {
		text[position] = HEX_DIGITS[bytes[digit_count / 2] & 0xf]
		position += 1
	}
	#reverse for value in bytes[:digit_count / 2] {
		text[position] = HEX_DIGITS[value >> 4]
		text[position + 1] = HEX_DIGITS[value & 0xf]
		position += 2
	}
	text[position] = 0
	return cstring(text)
}

// Returns a width in Unicode subscript digits, to release with free().
@(export)
rz_bv_width_subscript :: proc "c" (width: u32) -> cstring {
	return rz_str_num_subscript(width)
}

// Returns value followed by the length of the vector in Unicode subscript digits,
// to release with free().
@(export)
rz_bv_as_unicode_string :: proc "c" (bv: ^Bit_Vector, value: cstring) -> cstring {
	if !bv_precondition(bv != nil && value != nil) {
		return nil
	}
	width := rz_bv_width_subscript(bv.len)
	if width == nil {
		return nil
	}
	defer free(rawptr(width))
	return rz_str_newf("%s%s", value, width)
}
