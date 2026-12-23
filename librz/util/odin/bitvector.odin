// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "base:runtime"
import "core:c"

// Vectors up to this length are stored in small, longer ones in large.
BV_SMALL_BITS :: 64

// Mirrors RzBitVector in rz_bitvector.h. The bits past the end of the vector are
// zero, both in small and in the last used byte of large. large may be longer
// than needed and stays allocated if a long vector becomes a short one.
Bit_Vector :: struct {
	// Little endian.
	large:       [^]u8,
	small:       u64,
	// The memory of large belongs to the caller. It is not freed or resized.
	stack_alloc: c.bool,
	// The number of bytes in large.
	capacity:    u32,
	// The number of bits.
	len:         u32,
}

// test_rz_bv_layout checks the C side of the same layout.
#assert(offset_of(Bit_Vector, large) == 0)
#assert(offset_of(Bit_Vector, small) == 8)
#assert(offset_of(Bit_Vector, stack_alloc) == 16)
#assert(offset_of(Bit_Vector, capacity) == 20)
#assert(offset_of(Bit_Vector, len) == 24)
#assert(size_of(Bit_Vector) == 32)

@(private = "file")
Bitwise_Operation :: enum {
	And,
	Or,
	Xor,
}

@(private = "file")
report_violation :: #force_no_inline proc "contextless" (
	expression: string,
	location: runtime.Source_Code_Location,
) {
	precondition(false, expression, location)
}

// precondition() for the short functions here. The report is not a part of them,
// so that they need no stack frame.
bv_precondition :: #force_inline proc "contextless" (
	ok: bool,
	expression := #caller_expression(ok),
	location := #caller_location,
) -> bool {
	when CHECKS_LEVEL == 0 {
		return true
	} else {
		if intrinsics.expect(ok, true) {
			return true
		}
		report_violation(expression, location)
		return false
	}
}

// Counterpart of rz_warn_if_reached().
bv_warn_reached :: #force_no_inline proc "contextless" (location := #caller_location) {
	rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: code should not be reached\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
	)
}

// The lowest count bits set, all of them for a count of 64 or more.
bv_mask :: #force_inline proc "contextless" (count: u32) -> u64 {
	return (u64(1) << count) - 1
}

bv_byte_count :: #force_inline proc "contextless" (bits: u32) -> u32 {
	return bits / 8 + u32(bits % 8 != 0)
}

bv_limb_count :: #force_inline proc "contextless" (bits: u32) -> int {
	return int(bits / 64 + u32(bits % 64 != 0))
}

// The used bytes of a vector with more than BV_SMALL_BITS bits, which are at
// least 9.
bv_bytes :: #force_inline proc "contextless" (bv: ^Bit_Vector) -> []u8 {
	return bv.large[:bv_byte_count(bv.len)]
}

// Read the 8 bytes at a byte offset. If REVERSED, then data is big endian and the
// offset counts from its end.
bv_load :: #force_inline proc "contextless" (data: []u8, offset: int, $REVERSED: bool) -> u64 {
	when REVERSED {
		return u64(intrinsics.unaligned_load((^u64be)(raw_data(data[len(data) - offset - 8:][:8]))))
	} else {
		return u64(intrinsics.unaligned_load((^u64le)(raw_data(data[offset:][:8]))))
	}
}

bv_store :: #force_inline proc "contextless" (data: []u8, offset: int, value: u64) {
	intrinsics.unaligned_store((^u64le)(raw_data(data[offset:][:8])), u64le(value))
}

// Read all of data, which has less than 8 bytes.
@(private = "file")
load_short :: #force_inline proc "contextless" (data: []u8, $REVERSED: bool) -> u64 {
	size := len(data)
	first, last: u64
	rest: int
	// Both parts may overlap.
	switch {
	case size >= 4:
		rest = size - 4
		first = u64(intrinsics.unaligned_load((^u32le)(raw_data(data))))
		last = u64(intrinsics.unaligned_load((^u32le)(raw_data(data[rest:]))))
	case size >= 2:
		rest = size - 2
		first = u64(intrinsics.unaligned_load((^u16le)(raw_data(data))))
		last = u64(intrinsics.unaligned_load((^u16le)(raw_data(data[rest:]))))
	case size == 1:
		first = u64(data[0])
	}
	value := first | last << (uint(rest) * 8)
	when REVERSED {
		return intrinsics.byte_swap(value) >> (uint(8 - size) * 8)
	} else {
		return value
	}
}

// Read at most 64 bits at a bit position. All of them must be inside of data.
bv_extract :: #force_inline proc "contextless" (
	data: []u8,
	position: u64,
	count: u32,
	$REVERSED: bool,
) -> u64 {
	size := len(data)
	first := int(position / 8)
	shift := u32(position % 8)
	value: u64
	if first + 8 <= size {
		value = bv_load(data, first, REVERSED) >> shift
		if shift + count > 64 {
			value |= u64(data[size - first - 9 when REVERSED else first + 8]) << (64 - shift)
		}
	} else if size >= 8 {
		// The last 8 bytes contain all requested bits.
		value = bv_load(data, size - 8, REVERSED) >> (u32(first + 8 - size) * 8 + shift)
	} else {
		value = load_short(data, REVERSED) >> position
	}
	return value & bv_mask(count)
}

// Replace at most 64 bits at a bit position. All of them must be inside of data,
// which has at least 8 bytes. The bits of value past count must be zero.
bv_deposit :: #force_inline proc "contextless" (data: []u8, position: u64, count: u32, value: u64) {
	size := len(data)
	first := int(position / 8)
	shift := u32(position % 8)
	if first + 8 > size {
		shift += u32(first + 8 - size) * 8
		first = size - 8
	}
	bv_store(data, first, bv_load(data, first, false) &~ (bv_mask(count) << shift) | value << shift)
	// The rest is only there if first was not moved, so shift is less than 8.
	if shift + count > 64 {
		rest := &data[first + 8]
		rest^ = rest^ &~ u8(bv_mask(shift + count - 64)) | u8(value >> (64 - shift))
	}
}

@(private = "file")
move_step :: #force_inline proc "contextless" (
	dst: []u8,
	dst_position: u64,
	src: []u8,
	src_position: u64,
	count: u32,
) {
	value := bv_extract(src, src_position, count, false)
	if count == 64 && dst_position % 8 == 0 {
		bv_store(dst, int(dst_position / 8), value)
	} else {
		bv_deposit(dst, dst_position, count, value)
	}
}

// Replace the lowest bits of a byte.
@(private = "file")
set_low_bits :: #force_inline proc "contextless" (target: ^u8, count: u32, value: u8) {
	mask := u8(bv_mask(count))
	target^ = target^ &~ mask | value & mask
}

// Copy bits. The ranges may overlap.
bv_move :: proc "contextless" (dst: []u8, dst_position: u32, src: []u8, src_position: u32, count: u32) {
	if (dst_position | src_position) % 8 == 0 {
		whole := count / 8
		rest := count % 8
		last: u8
		if rest != 0 {
			last = src[src_position / 8 + whole]
		}
		intrinsics.mem_copy(
			raw_data(dst[dst_position / 8:][:whole]),
			raw_data(src[src_position / 8:][:whole]),
			int(whole),
		)
		if rest != 0 {
			set_low_bits(&dst[dst_position / 8 + whole], rest, last)
		}
		return
	}
	// All steps except the first and the last one write entire bytes of dst.
	if raw_data(dst) == raw_data(src) && dst_position > src_position {
		rest := count
		for rest > 0 {
			step: u32 = 64
			if end := (dst_position + rest) % 8; end != 0 || rest < 64 {
				step = min(rest, end if end != 0 else 64)
			}
			rest -= step
			move_step(dst, u64(dst_position) + u64(rest), src, u64(src_position) + u64(rest), step)
		}
		return
	}
	done := min(-dst_position % 8, count)
	if done > 0 {
		move_step(dst, u64(dst_position), src, u64(src_position), done)
	}
	for done < count {
		step := min(count - done, 64)
		move_step(dst, u64(dst_position) + u64(done), src, u64(src_position) + u64(done), step)
		done += step
	}
}

// Set count bits from a position on to the same value.
bv_fill :: proc "contextless" (data: []u8, position, count: u32, bit: bool) {
	pattern := max(u64) if bit else 0
	if count <= 64 {
		bv_deposit(data, u64(position), count, pattern & bv_mask(count))
		return
	}
	first := position / 8
	head := -position % 8
	if head != 0 {
		mask := u8(0xff) << (position % 8)
		data[first] = data[first] | mask if bit else data[first] &~ mask
		first += 1
	}
	whole := (count - head) / 8
	memset(raw_data(data[first:][:whole]), c.int(u8(pattern)), c.size_t(whole))
	if rest := (count - head) % 8; rest != 0 {
		set_low_bits(&data[first + whole], rest, u8(pattern))
	}
}

// Clear the bits past the end in the last byte of a large vector.
bv_clear_rest :: #force_inline proc "contextless" (bytes: []u8, length: u32) {
	if length % 8 != 0 {
		bytes[length / 8] &= u8(bv_mask(length % 8))
	}
}

// Copy bits between vectors, which may be the same. The ranges must be valid.
bv_copy_range :: #force_inline proc "contextless" (
	dst: ^Bit_Vector,
	dst_position: u32,
	src: ^Bit_Vector,
	src_position: u32,
	count: u32,
) {
	if count == 0 {
		return
	}
	if dst.len <= BV_SMALL_BITS && src.len <= BV_SMALL_BITS {
		value := src.small >> (src_position & 63) & bv_mask(count)
		dst.small = dst.small &~ (bv_mask(count) << (dst_position & 63)) | value << (dst_position & 63)
		return
	}
	copy_large_range(dst, dst_position, src, src_position, count)
}

@(private = "file")
copy_large_range :: proc "contextless" (
	dst: ^Bit_Vector,
	dst_position: u32,
	src: ^Bit_Vector,
	src_position: u32,
	count: u32,
) {
	if dst.len > BV_SMALL_BITS && src.len > BV_SMALL_BITS {
		bv_move(bv_bytes(dst), dst_position, bv_bytes(src), src_position, count)
		return
	}
	value: u64
	if src.len > BV_SMALL_BITS {
		value = bv_extract(bv_bytes(src), u64(src_position), count, false)
	} else {
		value = src.small >> src_position & bv_mask(count)
	}
	if dst.len > BV_SMALL_BITS {
		bv_deposit(bv_bytes(dst), u64(dst_position), count, value)
	} else {
		dst.small = dst.small &~ (bv_mask(count) << dst_position) | value << dst_position
	}
}

// Allocate a vector with at most BV_SMALL_BITS bits. The bits of value past the
// length must be zero.
bv_new_small :: #force_inline proc "contextless" (length: u32, value: u64) -> ^Bit_Vector {
	bv := (^Bit_Vector)(malloc(size_of(Bit_Vector)))
	if bv != nil {
		bv^ = {}
		bv.small = value
		bv.len = length
	}
	return bv
}

// Initialize a vector, which is not freed before, to zero. The length must not be
// 0. Returns false if there is no memory.
@(export)
rz_bv_init :: proc "c" (bv: ^Bit_Vector, length: u32) -> c.bool {
	if !bv_precondition(bv != nil && length != 0) {
		return false
	}
	bv^ = {}
	if length > BV_SMALL_BITS {
		size := bv_byte_count(length)
		bv.large = ([^]u8)(calloc(c.size_t(size), 1))
		if bv.large == nil {
			return false
		}
		bv.capacity = size
	}
	bv.len = length
	return true
}

@(export)
rz_bv_fini :: proc "c" (bv: ^Bit_Vector) {
	if !bv_precondition(bv != nil) {
		return
	}
	if bv.large != nil && !bv.stack_alloc {
		free(bv.large)
	}
	bv^ = {}
}

@(export)
rz_bv_new :: proc "c" (length: u32) -> ^Bit_Vector {
	if !bv_precondition(length != 0) {
		return nil
	}
	if length <= BV_SMALL_BITS {
		return bv_new_small(length, 0)
	}
	bv := (^Bit_Vector)(malloc(size_of(Bit_Vector)))
	if bv == nil || !rz_bv_init(bv, length) {
		free(bv)
		return nil
	}
	return bv
}

@(export)
rz_bv_free :: proc "c" (bv: ^Bit_Vector) {
	if bv == nil {
		return
	}
	if bv.large != nil && !bv.stack_alloc {
		free(bv.large)
	}
	free(bv)
}

@(export)
rz_bv_dup :: proc "c" (bv: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(bv != nil) {
		return nil
	}
	if bv.len - 1 < BV_SMALL_BITS {
		return bv_new_small(bv.len, bv.small)
	}
	copy := rz_bv_new(bv.len)
	if copy == nil || rz_bv_copy(copy, bv) == 0 {
		rz_bv_free(copy)
		return nil
	}
	return copy
}

// Copy the content between vectors of the same length. Returns the number of
// copied bytes, which includes unused ones, or 0 on failure.
@(export)
rz_bv_copy :: proc "c" (dst, src: ^Bit_Vector) -> u32 {
	if !bv_precondition(src != nil && dst != nil) {
		return 0
	}
	if dst.len != src.len {
		bv_warn_reached()
		return 0
	}
	if dst.len <= BV_SMALL_BITS {
		dst.small = src.small
		return size_of(dst.small)
	}
	if !bv_precondition(src.large != nil && dst.large != nil) {
		return 0
	}
	size := min(dst.capacity, src.capacity)
	intrinsics.mem_copy(dst.large, src.large, int(size))
	return size
}

// Copy a range of bits. dst and src may be the same vector, and the ranges may
// overlap. Returns count, or 0 without a change if a range is not valid.
@(export)
rz_bv_copy_nbits :: proc "c" (
	dst: ^Bit_Vector,
	dst_position: u32,
	src: ^Bit_Vector,
	src_position: u32,
	count: u32,
) -> u32 {
	if !bv_precondition(src != nil && dst != nil) {
		return 0
	}
	if src_position >= src.len || dst_position >= dst.len {
		return 0
	}
	if count > min(src.len - src_position, dst.len - dst_position) {
		return 0
	}
	bv_copy_range(dst, dst_position, src, src_position, count)
	return count
}

// Returns a new vector with additional zero bits at the most significant end.
@(export)
rz_bv_prepend_zero :: proc "c" (bv: ^Bit_Vector, delta: u32) -> ^Bit_Vector {
	if !bv_precondition(bv != nil && delta <= max(u32) - bv.len) {
		return nil
	}
	result := rz_bv_new(bv.len + delta)
	if result != nil {
		bv_copy_range(result, 0, bv, 0, bv.len)
	}
	return result
}

// Returns a new vector with additional zero bits at the least significant end.
@(export)
rz_bv_append_zero :: proc "c" (bv: ^Bit_Vector, delta: u32) -> ^Bit_Vector {
	if !bv_precondition(bv != nil && delta <= max(u32) - bv.len) {
		return nil
	}
	result := rz_bv_new(bv.len + delta)
	if result != nil {
		bv_copy_range(result, delta, bv, 0, bv.len)
	}
	return result
}

// Returns a new vector without the delta most significant bits.
@(export)
rz_bv_cut_head :: proc "c" (bv: ^Bit_Vector, delta: u32) -> ^Bit_Vector {
	if !bv_precondition(bv != nil && delta <= bv.len) {
		return nil
	}
	result := rz_bv_new(bv.len - delta)
	if result != nil {
		bv_copy_range(result, 0, bv, 0, result.len)
	}
	return result
}

// Returns a new vector without the delta least significant bits.
@(export)
rz_bv_cut_tail :: proc "c" (bv: ^Bit_Vector, delta: u32) -> ^Bit_Vector {
	if !bv_precondition(bv != nil && delta <= bv.len) {
		return nil
	}
	result := rz_bv_new(bv.len - delta)
	if result != nil {
		bv_copy_range(result, 0, bv, delta, result.len)
	}
	return result
}

// Returns a new vector with low as its least significant part.
@(export)
rz_bv_append :: proc "c" (low, high: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(low != nil && high != nil && high.len <= max(u32) - low.len) {
		return nil
	}
	result := rz_bv_new(low.len + high.len)
	if result != nil {
		bv_copy_range(result, 0, low, 0, low.len)
		bv_copy_range(result, low.len, high, 0, high.len)
	}
	return result
}

// Append high, which may be the same vector, to the most significant end of low.
@(export)
rz_bv_append_inplace :: proc "c" (low, high: ^Bit_Vector) {
	if !bv_precondition(low != nil && high != nil && high.len <= max(u32) - low.len) {
		return
	}
	low_length := low.len
	high_length := high.len
	if bv_resize(low, low_length + high_length, false) {
		bv_copy_range(low, low_length, high, 0, high_length)
	}
}

// Set a bit and return its new value, or false if the position is not valid.
@(export)
rz_bv_set :: proc "c" (bv: ^Bit_Vector, position: u32, bit: c.bool) -> c.bool {
	if !bv_precondition(bv != nil && position < bv.len) {
		return false
	}
	if bv.len <= BV_SMALL_BITS {
		bv.small = bv.small &~ (1 << (position & 63)) | u64(bit) << (position & 63)
		return bit
	}
	if !bv_precondition(bv.large != nil) {
		return false
	}
	target := &bv.large[position / 8]
	target^ = target^ &~ (1 << (position % 8)) | u8(bit) << (position % 8)
	return bit
}

@(export)
rz_bv_set_all :: proc "c" (bv: ^Bit_Vector, bit: c.bool) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	if bv.len <= BV_SMALL_BITS {
		bv.small = bv_mask(bv.len) if bit else 0
		return bit
	}
	if !bv_precondition(bv.large != nil) {
		return false
	}
	bytes := bv_bytes(bv)
	memset(raw_data(bytes), 0xff if bit else 0, c.size_t(len(bytes)))
	bv_clear_rest(bytes, bv.len)
	return bit
}

// Set the bits from first to last, which is included.
@(export)
rz_bv_set_range :: proc "c" (bv: ^Bit_Vector, first, last: u32, bit: c.bool) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	if last >= bv.len || first > last {
		return false
	}
	count := last - first + 1
	if bv.len <= BV_SMALL_BITS {
		range := bv_mask(count) << first
		bv.small = bv.small | range if bit else bv.small &~ range
	} else {
		bv_fill(bv_bytes(bv), first, count, bool(bit))
	}
	return true
}

// Invert a bit and return its new value.
@(export)
rz_bv_toggle :: proc "c" (bv: ^Bit_Vector, position: u32) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	bit := !rz_bv_get(bv, position)
	rz_bv_set(bv, position, bit)
	return bit
}

@(export)
rz_bv_toggle_all :: proc "c" (bv: ^Bit_Vector) -> c.bool {
	return rz_bv_complement_1_inplace(bv)
}

@(export)
rz_bv_get :: proc "c" (bv: ^Bit_Vector, position: u32) -> c.bool {
	if !bv_precondition(bv != nil && position < bv.len) {
		return false
	}
	if bv.len <= BV_SMALL_BITS {
		return bv.small >> (position & 63) & 1 != 0
	}
	if !bv_precondition(bv.large != nil) {
		return false
	}
	return bv.large[position / 8] >> (position % 8) & 1 != 0
}

@(export)
rz_bv_msb :: proc "c" (bv: ^Bit_Vector) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	return rz_bv_get(bv, bv.len - 1)
}

@(export)
rz_bv_lsb :: proc "c" (bv: ^Bit_Vector) -> c.bool {
	return rz_bv_get(bv, 0)
}

@(export)
rz_bv_len :: proc "c" (bv: ^Bit_Vector) -> u32 {
	return bv.len if bv_precondition(bv != nil) else 0
}

@(export)
rz_bv_len_bytes :: proc "c" (bv: ^Bit_Vector) -> u32 {
	return bv_byte_count(bv.len) if bv_precondition(bv != nil) else 0
}

@(export)
rz_bv_lshift :: proc "c" (bv: ^Bit_Vector, distance: u32) -> c.bool {
	return rz_bv_lshift_fill(bv, distance, false)
}

@(export)
rz_bv_rshift :: proc "c" (bv: ^Bit_Vector, distance: u32) -> c.bool {
	return rz_bv_rshift_fill(bv, distance, false)
}

// Shift to the most significant end and set the free bits to fill.
@(export)
rz_bv_lshift_fill :: proc "c" (bv: ^Bit_Vector, distance: u32, fill: c.bool) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	switch {
	case distance == 0:
	case distance >= bv.len:
		rz_bv_set_all(bv, fill)
	case bv.len <= BV_SMALL_BITS:
		free_bits := bv_mask(distance) if fill else 0
		bv.small = (bv.small << distance | free_bits) & bv_mask(bv.len)
	case:
		bytes := bv_bytes(bv)
		bv_move(bytes, distance, bytes, 0, bv.len - distance)
		bv_fill(bytes, 0, distance, bool(fill))
		bv_clear_rest(bytes, bv.len)
	}
	return true
}

// Shift to the least significant end and set the free bits to fill.
@(export)
rz_bv_rshift_fill :: proc "c" (bv: ^Bit_Vector, distance: u32, fill: c.bool) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	switch {
	case distance == 0:
	case distance >= bv.len:
		rz_bv_set_all(bv, fill)
	case bv.len <= BV_SMALL_BITS:
		rest := bv.len - distance
		free_bits := bv_mask(distance) << rest if fill else 0
		bv.small = bv.small >> distance & bv_mask(rest) | free_bits
	case:
		bytes := bv_bytes(bv)
		rest := bv.len - distance
		bv_move(bytes, 0, bytes, distance, rest)
		bv_fill(bytes, rest, distance, bool(fill))
		bv_clear_rest(bytes, bv.len)
	}
	return true
}

// Arithmetic right shift.
@(export)
rz_bv_arshift :: proc "c" (bv: ^Bit_Vector, distance: u32) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	return rz_bv_rshift_fill(bv, distance, rz_bv_msb(bv))
}

@(private = "file")
combine :: #force_inline proc "contextless" (a, b: $T, $OPERATION: Bitwise_Operation) -> T {
	when OPERATION == .And {
		return a & b
	} else when OPERATION == .Or {
		return a | b
	} else {
		return a ~ b
	}
}

// Both vectors must have the same length.
@(private = "file")
combine_inplace :: #force_inline proc "contextless" (x, y: ^Bit_Vector, $OPERATION: Bitwise_Operation) {
	if x.len <= BV_SMALL_BITS {
		x.small = combine(x.small, y.small, OPERATION)
		return
	}
	target, operand := bv_bytes(x), bv_bytes(y)
	whole := len(target) &~ 7
	for i := 0; i < whole; i += 8 {
		bv_store(target, i, combine(bv_load(target, i, false), bv_load(operand, i, false), OPERATION))
	}
	for i in whole ..< len(target) {
		target[i] = combine(target[i], operand[i], OPERATION)
	}
}

@(private = "file")
combine_new :: #force_inline proc "contextless" (
	x, y: ^Bit_Vector,
	$OPERATION: Bitwise_Operation,
) -> ^Bit_Vector {
	if x.len != y.len {
		bv_warn_reached()
		return nil
	}
	result := rz_bv_dup(x)
	if result != nil {
		combine_inplace(result, y, OPERATION)
	}
	return result
}

@(export)
rz_bv_and_inplace :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	if x.len != y.len {
		bv_warn_reached()
		return false
	}
	combine_inplace(x, y, .And)
	return true
}

@(export)
rz_bv_and :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	return combine_new(x, y, .And) if bv_precondition(x != nil && y != nil) else nil
}

@(export)
rz_bv_or_inplace :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	if x.len != y.len {
		bv_warn_reached()
		return false
	}
	combine_inplace(x, y, .Or)
	return true
}

@(export)
rz_bv_or :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	return combine_new(x, y, .Or) if bv_precondition(x != nil && y != nil) else nil
}

@(export)
rz_bv_xor_inplace :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	if x.len != y.len {
		bv_warn_reached()
		return false
	}
	combine_inplace(x, y, .Xor)
	return true
}

@(export)
rz_bv_xor :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	return combine_new(x, y, .Xor) if bv_precondition(x != nil && y != nil) else nil
}

// Invert all bits.
@(export)
rz_bv_complement_1_inplace :: proc "c" (bv: ^Bit_Vector) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	if bv.len <= BV_SMALL_BITS {
		bv.small = ~bv.small & bv_mask(bv.len)
		return true
	}
	if !bv_precondition(bv.large != nil) {
		return false
	}
	bytes := bv_bytes(bv)
	whole := len(bytes) &~ 7
	for i := 0; i < whole; i += 8 {
		bv_store(bytes, i, ~bv_load(bytes, i, false))
	}
	for i in whole ..< len(bytes) {
		bytes[i] = ~bytes[i]
	}
	bv_clear_rest(bytes, bv.len)
	return true
}

@(export)
rz_bv_complement_1 :: proc "c" (bv: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(bv != nil) {
		return nil
	}
	result := rz_bv_dup(bv)
	if result != nil {
		rz_bv_complement_1_inplace(result)
	}
	return result
}

// Provide at least size bytes in large and keep its content. New bytes can have
// any value.
@(private = "file")
reserve_bytes :: proc "contextless" (bv: ^Bit_Vector, size: u32) -> bool {
	if size <= bv.capacity {
		return true
	}
	old := nil if bv.stack_alloc else bv.large
	bytes := ([^]u8)(realloc(old, c.size_t(size)))
	if bytes == nil {
		return false
	}
	if bv.stack_alloc && bv.large != nil {
		intrinsics.mem_copy_non_overlapping(bytes, bv.large, int(bv.capacity))
	}
	bv.large = bytes
	bv.stack_alloc = false
	bv.capacity = size
	return true
}

// Change the length and set additional bits to fill.
bv_resize :: proc "contextless" (bv: ^Bit_Vector, length: u32, fill: bool) -> bool {
	old_length := bv.len
	if length == old_length {
		return true
	}
	if length <= BV_SMALL_BITS {
		if old_length > BV_SMALL_BITS {
			bv.small = bv_extract(bv_bytes(bv), 0, length, false)
		} else {
			bv.small &= bv_mask(length)
			if fill && length > old_length {
				bv.small |= bv_mask(length) &~ bv_mask(old_length)
			}
		}
		bv.len = length
		return true
	}
	if !reserve_bytes(bv, bv_byte_count(length)) {
		bv_warn_reached()
		return false
	}
	bv.len = length
	bytes := bv_bytes(bv)
	if old_length <= BV_SMALL_BITS {
		bv_deposit(bytes, 0, old_length, bv.small)
	}
	if length > old_length {
		bv_fill(bytes, old_length, length - old_length, fill)
	}
	bv_clear_rest(bytes, length)
	return true
}

// Change the length. If it grows, then the new most significant bits are fill.
@(export)
rz_bv_cast_inplace :: proc "c" (bv: ^Bit_Vector, length: u32, fill: c.bool) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	return c.bool(bv_resize(bv, length, bool(fill)))
}

@(export)
rz_bv_cast :: proc "c" (bv: ^Bit_Vector, length: u32, fill: c.bool) -> ^Bit_Vector {
	if !bv_precondition(bv != nil) {
		return nil
	}
	result := rz_bv_new(length)
	if result != nil {
		if fill {
			rz_bv_set_all(result, true)
		}
		bv_copy_range(result, 0, bv, 0, min(bv.len, length))
	}
	return result
}

@(export)
rz_bv_signed_cast_inplace :: proc "c" (bv: ^Bit_Vector, length: u32) -> c.bool {
	return rz_bv_cast_inplace(bv, length, rz_bv_msb(bv))
}

@(export)
rz_bv_signed_cast :: proc "c" (bv: ^Bit_Vector, length: u32) -> ^Bit_Vector {
	return rz_bv_cast(bv, length, rz_bv_msb(bv))
}

@(export)
rz_bv_unsigned_cast_inplace :: proc "c" (bv: ^Bit_Vector, length: u32) -> c.bool {
	return rz_bv_cast_inplace(bv, length, false)
}

@(export)
rz_bv_unsigned_cast :: proc "c" (bv: ^Bit_Vector, length: u32) -> ^Bit_Vector {
	return rz_bv_cast(bv, length, false)
}
