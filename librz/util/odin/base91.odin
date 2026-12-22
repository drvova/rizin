// SPDX-FileCopyrightText: 2016 Rakholiya Jenish <rakholiyajenish.07@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

BASE91_RADIX :: 91

// A pair of symbols carries 13 bits, or 14 if the low 13 bits are at most
// BASE91_SHORT_LIMIT, since 91 * 91 leaves room for 89 values above 1 << 13.
BASE91_SHORT_BITS :: 13
BASE91_LONG_BITS :: 14
BASE91_SHORT_LIMIT :: 88

@(private = "file", rodata)
base91_alphabet: string = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\""

#assert(BASE91_RADIX * BASE91_RADIX == 1 << BASE91_SHORT_BITS + BASE91_SHORT_LIMIT + 1)

@(private = "file")
base91_value :: proc "contextless" (symbol: u8) -> (value: u32, ok: bool) {
	for candidate, index in transmute([]u8)base91_alphabet {
		if candidate == symbol {
			return u32(index), true
		}
	}
	return 0, false
}

// Decode length bytes of input, or up to the NUL if length is negative.
// Bytes outside the alphabet are skipped. Returns the number of bytes written;
// output is not NUL-terminated and needs at most 7 bytes per 8 input bytes,
// rounded up.
@(export)
rz_base91_decode :: proc "c" (output: [^]u8, input: [^]u8, length: c.int) -> c.int {
	written: int
	bits, bit_count: u32
	first: u32
	have_first := false

	for symbol in input_bytes(input, int(length)) {
		value := base91_value(symbol) or_continue
		if !have_first {
			first = value
			have_first = true
			continue
		}
		have_first = false

		pair := first + value * BASE91_RADIX
		bits |= pair << bit_count
		is_short := pair & (1 << BASE91_SHORT_BITS - 1) > BASE91_SHORT_LIMIT
		bit_count += BASE91_SHORT_BITS if is_short else BASE91_LONG_BITS
		for bit_count > 7 {
			output[written] = u8(bits)
			written += 1
			bits >>= 8
			bit_count -= 8
		}
	}
	if have_first {
		output[written] = u8(bits | first << bit_count)
		written += 1
	}
	return c.int(written)
}

// Encode length bytes of input, or up to the NUL if length is negative.
// Returns the number of symbols written; output is not NUL-terminated and needs
// at most 16 bytes per 13 input bytes, rounded up.
@(export)
rz_base91_encode :: proc "c" (output: [^]u8, input: [^]u8, length: c.int) -> c.int {
	written: int
	bits, bit_count: u32

	for byte_value in input_bytes(input, int(length)) {
		bits |= u32(byte_value) << bit_count
		bit_count += 8
		if bit_count <= BASE91_SHORT_BITS {
			continue
		}
		width: u32 = BASE91_SHORT_BITS
		if bits & (1 << BASE91_SHORT_BITS - 1) <= BASE91_SHORT_LIMIT {
			width = BASE91_LONG_BITS
		}
		pair := bits & (1 << width - 1)
		bits >>= width
		bit_count -= width
		output[written] = base91_alphabet[pair % BASE91_RADIX]
		output[written + 1] = base91_alphabet[pair / BASE91_RADIX]
		written += 2
	}
	if bit_count > 0 {
		output[written] = base91_alphabet[bits % BASE91_RADIX]
		written += 1
		if bit_count > 7 || bits >= BASE91_RADIX {
			output[written] = base91_alphabet[bits / BASE91_RADIX]
			written += 1
		}
	}
	return c.int(written)
}
