// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2017 Fangrui Song <i@maskray.me>
// SPDX-FileCopyrightText: 2016 NikolaiHampton <nikolaih@3583bytesready.net>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_diff

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Bit-parallel algorithms compare the bytes of a text with this many bytes of
// a pattern at once.
@(private = "file")
WORD_BITS :: 64

// Texts up to this many words of bits need no memory from the heap.
@(private = "file")
STACK_WORDS :: 32

// Steps of limited_edit_distance() for each word of common_subsequence_length()
// after which it is given up, and the least number of edits. Measured on x86-64
// with random and with similar inputs.
@(private = "file")
EDIT_STEPS_PER_WORD :: 0.25

@(private = "file")
MIN_EDIT_LIMIT :: 8

@(private = "file")
load_word :: #force_inline proc "contextless" (bytes: []u8) -> u64 {
	return u64(intrinsics.unaligned_load((^u64le)(raw_data(bytes[:8]))))
}

// Returns the length of the common prefix.
common_prefix :: proc "contextless" (a, b: []u8) -> int {
	size := min(len(a), len(b))
	i := 0
	for ; size - i >= 8; i += 8 {
		difference := load_word(a[i:]) ~ load_word(b[i:])
		if difference != 0 {
			return i + int(intrinsics.count_trailing_zeros(difference) / 8)
		}
	}
	for i < size && a[i] == b[i] {
		i += 1
	}
	return i
}

@(private = "file")
common_suffix :: proc "contextless" (a, b: []u8) -> int {
	size := min(len(a), len(b))
	a_end, b_end := a[len(a) - size:], b[len(b) - size:]
	i := size
	for ; i >= 8; i -= 8 {
		difference := load_word(a_end[i - 8:]) ~ load_word(b_end[i - 8:])
		if difference != 0 {
			return size - i + int(intrinsics.count_leading_zeros(difference) / 8)
		}
	}
	for i > 0 && a_end[i - 1] == b_end[i - 1] {
		i -= 1
	}
	return size - i
}

@(private = "file")
trim_common :: proc "contextless" (a, b: []u8) -> ([]u8, []u8) {
	prefix := common_prefix(a, b)
	suffix := common_suffix(a[prefix:], b[prefix:])
	return a[prefix:len(a) - suffix], b[prefix:len(b) - suffix]
}

// The bytes of a pattern, as one bit for each position at which the byte occurs.
@(private = "file")
Pattern_Bits :: [256]u64

@(private = "file")
set_pattern :: #force_inline proc "contextless" (bits: ^Pattern_Bits, pattern: []u8) {
	for byte, i in pattern {
		bits[byte] |= 1 << u64(i)
	}
}

@(private = "file")
clear_pattern :: #force_inline proc "contextless" (bits: ^Pattern_Bits, pattern: []u8) {
	for byte in pattern {
		bits[byte] = 0
	}
}

@(private = "file")
low_mask :: #force_inline proc "contextless" (count: int) -> u64 {
	return max(u64) >> u64(WORD_BITS - count)
}

// Number of words with a bit for each byte of the text.
@(private = "file")
word_count :: #force_inline proc "contextless" (text: []u8) -> int {
	return (len(text) + WORD_BITS - 1) / WORD_BITS
}

// Returns the length of the longest common subsequence, computed with the
// algorithm of Hyyro for WORD_BITS rows of the matrix at once. One row is a byte
// of the pattern. carries has word_count(text) zeroes.
@(private = "file")
common_subsequence_length :: proc "contextless" (pattern, text: []u8, carries: []u64) -> (length: u64) {
	bits: Pattern_Bits
	for start := 0; start < len(pattern); start += WORD_BITS {
		part := pattern[start:min(start + WORD_BITS, len(pattern))]
		set_pattern(&bits, part)
		// The rows in which the length does not increase in this column.
		column := max(u64)
		for &carry_word, i in carries {
			carries_in := carry_word
			carries_out: u64
			for byte, j in text[i * WORD_BITS:min((i + 1) * WORD_BITS, len(text))] {
				equal := column & bits[byte]
				sum, is_carry := intrinsics.overflow_add(column, equal)
				with_carry, is_second_carry := intrinsics.overflow_add(sum, carries_in & 1)
				carries_in >>= 1
				carries_out |= u64(is_carry | is_second_carry) << u64(j)
				column = with_carry | (column - equal)
			}
			carry_word = carries_out
		}
		length += u64(intrinsics.count_ones(~column & low_mask(len(part))))
		clear_pattern(&bits, part)
	}
	return length
}

// Returns the number of insertions, deletions and substitutions which make the
// pattern the text, computed with the algorithm of Myers and Hyyro for WORD_BITS
// rows of the matrix at once. increments and decrements have word_count(text)
// elements, which are used as memory.
@(private = "file")
substitution_distance :: proc "contextless" (pattern, text: []u8, increments, decrements: []u64) -> u64 {
	bits: Pattern_Bits
	distance := i64(len(text))
	for &word in increments {
		word = max(u64)
	}
	for &word in decrements {
		word = 0
	}
	for start := 0; start < len(pattern); start += WORD_BITS {
		part := pattern[start:min(start + WORD_BITS, len(pattern))]
		set_pattern(&bits, part)
		// The rows of this column which are one more or less than the row above.
		plus, minus := max(u64), u64(0)
		for &increment_word, i in increments {
			increments_in, decrements_in := increment_word, decrements[i]
			increments_out, decrements_out: u64
			for byte, j in text[i * WORD_BITS:min((i + 1) * WORD_BITS, len(text))] {
				equal := bits[byte] | decrements_in & 1
				diagonal := (((equal & plus) + plus) ~ plus) | equal | minus
				increment := minus | ~(diagonal | plus)
				decrement := diagonal & plus
				increments_out |= increment >> (WORD_BITS - 1) << u64(j)
				decrements_out |= decrement >> (WORD_BITS - 1) << u64(j)
				increment = increment << 1 | increments_in & 1
				decrement = decrement << 1 | decrements_in & 1
				increments_in >>= 1
				decrements_in >>= 1
				plus = decrement | ~(diagonal | increment)
				minus = increment & diagonal
			}
			increment_word, decrements[i] = increments_out, decrements_out
		}
		mask := low_mask(len(part))
		distance += i64(intrinsics.count_ones(plus & mask)) - i64(intrinsics.count_ones(minus & mask))
		clear_pattern(&bits, part)
	}
	return u64(distance)
}

// Returns the number of insertions and deletions if it is at most limit, which
// needs limit^2 steps. Computed with the O(ND) algorithm of Myers.
@(private = "file")
limited_edit_distance :: proc "contextless" (a, b: []u8, limit: int) -> (edits: int, found, ok: bool) {
	a_size, b_size := len(a), len(b)
	// The furthest position in a for each diagonal, which is the difference of
	// the positions in a and b.
	below, above := min(b_size, limit) + 1, min(a_size, limit) + 1
	if below + above + 1 > max(int) / size_of(u32) {
		return 0, false, false
	}
	memory := ([^]u32)(util.malloc(c.size_t(below + above + 1) * size_of(u32)))
	if memory == nil {
		return 0, false, false
	}
	defer util.free(memory)
	furthest := memory[below:]
	furthest[1] = 0
	for distance in 0 ..= limit {
		low := -distance + 2 * max(0, distance - b_size)
		high := distance - 2 * max(0, distance - a_size)
		for diagonal := low; diagonal <= high; diagonal += 2 {
			x: int
			if diagonal == -distance || diagonal != distance && furthest[diagonal - 1] < furthest[diagonal + 1] {
				x = int(furthest[diagonal + 1])
			} else {
				x = int(furthest[diagonal - 1]) + 1
			}
			y := x - diagonal
			if x < a_size && y < b_size && a[x] == b[y] {
				x += common_prefix(a[x:], b[y:])
				y = x - diagonal
			}
			furthest[diagonal] = u32(x)
			if x == a_size && y == b_size {
				return distance, true, true
			}
		}
	}
	return 0, false, true
}

// Returns the number of insertions and deletions which make the second
// input out of the first one.
@(private = "file")
edit_distance :: proc "contextless" (first, second: []u8) -> (distance: u64, ok: bool) {
	a, b := trim_common(first, second)
	if len(a) == 0 || len(b) == 0 {
		return u64(len(a) + len(b)), true
	}
	pattern, text := a, b
	if len(a) < len(b) {
		pattern, text = b, a
	}
	// The first algorithm is fast for similar inputs, the second one takes the
	// same time for all of the same size.
	words := u64(len(pattern) + WORD_BITS - 1) / WORD_BITS * u64(len(text))
	limit := min(int(intrinsics.sqrt(f64(words) * EDIT_STEPS_PER_WORD)) + MIN_EDIT_LIMIT, len(a) + len(b))
	steps, found, allocated := limited_edit_distance(a, b, limit)
	if found || !allocated {
		return u64(steps), allocated
	}
	count := word_count(text)
	carries: []u64
	on_stack: [STACK_WORDS]u64
	if count <= STACK_WORDS {
		carries = on_stack[:count]
	} else {
		memory := ([^]u64)(util.calloc(c.size_t(count), size_of(u64)))
		if memory == nil {
			return 0, false
		}
		carries = memory[:count]
	}
	defer if count > STACK_WORDS {
		util.free(raw_data(carries))
	}
	return u64(len(a) + len(b)) - 2 * common_subsequence_length(pattern, text, carries), true
}

@(private = "file")
store_result :: proc "contextless" (distance, length: u64, distance_out: ^u32, similarity: ^f64) {
	if distance_out != nil {
		distance_out^ = u32(distance)
	}
	if similarity != nil {
		similarity^ = 1 - f64(distance) / f64(length) if length > 0 else 1
	}
}

@(export)
rz_diff_myers_distance :: proc "c" (
	a: [^]u8,
	a_size: u32,
	b: [^]u8,
	b_size: u32,
	distance: ^u32,
	similarity: ^f64,
) -> c.bool {
	if !util.precondition(a != nil && b != nil) {
		return false
	}
	edits, ok := edit_distance(a[:a_size], b[:b_size])
	if !ok {
		return false
	}
	store_result(edits, u64(a_size) + u64(b_size), distance, similarity)
	return true
}

@(export)
rz_diff_levenshtein_distance :: proc "c" (
	a: [^]u8,
	a_size: u32,
	b: [^]u8,
	b_size: u32,
	distance: ^u32,
	similarity: ^f64,
) -> c.bool {
	if !util.precondition(a != nil && b != nil) {
		return false
	}
	pattern, text := trim_common(a[:a_size], b[:b_size])
	if len(pattern) < len(text) {
		pattern, text = text, pattern
	}
	edits := u64(len(pattern))
	if len(text) > 0 {
		count := word_count(text)
		on_stack: [2 * STACK_WORDS]u64 = ---
		memory := raw_data(&on_stack)
		if count > STACK_WORDS {
			memory = ([^]u64)(util.malloc(2 * c.size_t(count) * size_of(u64)))
			if memory == nil {
				return false
			}
		}
		edits = substitution_distance(pattern, text, memory[:count], memory[count:2 * count])
		if count > STACK_WORDS {
			util.free(memory)
		}
	}
	store_result(edits, u64(max(a_size, b_size)), distance, similarity)
	return true
}

// Splits both buffers into chunks and compares the chunks at the same index.
// Those with the same fingerprint count as equal. The distance is the length of
// the longest common subsequences of the other ones, up to the end of the
// buffer with fewer chunks.
@(export)
rz_diff_lcs_rolling_distance :: proc "c" (
	a: [^]u8,
	a_size: u32,
	b: [^]u8,
	b_size: u32,
	block_size: u32,
	distance: ^u32,
	similarity: ^f64,
) -> c.bool {
	if !util.precondition(a != nil && b != nil) {
		return false
	}
	options := Fastcdc_Options {
		average_size  = u64(block_size),
		normalization = .Level_2,
	}
	a_chunks, b_chunks: Fastcdc_Chunker
	if !fastcdc_init(&a_chunks, options, a[:a_size]) || !fastcdc_init(&b_chunks, options, b[:b_size]) {
		return false
	}
	common, length: u64
	for {
		a_chunk, a_fingerprint, has_a := fastcdc_next(&a_chunks)
		b_chunk, b_fingerprint, has_b := fastcdc_next(&b_chunks)
		if has_a && has_b && a_fingerprint == b_fingerprint {
			continue
		}
		chunk_length := u64(len(a_chunk)) + u64(len(b_chunk))
		length += chunk_length
		if !has_a || !has_b {
			break
		}
		edits, _ := edit_distance(a_chunk, b_chunk)
		common += (chunk_length - edits) / 2
	}
	store_result(common, length, distance, similarity)
	return true
}
