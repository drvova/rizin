// SPDX-FileCopyrightText: 2011 Remy Oukaour
// SPDX-FileCopyrightText: 2017 pancake
// SPDX-FileCopyrightText: 2025 Ahmed Ibrahim
// SPDX-License-Identifier: MIT
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

package rz_util

import "core:c"

// Ascii85: 4 big-endian bytes are encoded as 5 digits, starting at '!'.
// A final group of n bytes is encoded as n + 1 digits.
BASE85_RADIX :: 85
BASE85_BYTES :: 4
BASE85_DIGITS :: 5
BASE85_FIRST :: '!'
BASE85_LAST :: 'u'

BASE85_ZEROS :: 0
BASE85_SPACES :: 0x20202020

@(private = "file", rodata)
base85_powers := [BASE85_DIGITS]u64{85 * 85 * 85 * 85, 85 * 85 * 85, 85 * 85, 85, 1}

// Appends to a buffer and starts a new line after wrap columns, if positive.
@(private = "file")
Base85_Writer :: struct {
	output: [^]u8,
	length: int,
	column: int,
	wrap:   int,
}

@(private = "file")
base85_write :: proc "contextless" (w: ^Base85_Writer, symbol: u8) {
	if w.wrap > 0 && w.column >= w.wrap {
		w.output[w.length] = '\n'
		w.length += 1
		w.column = 0
	}
	w.output[w.length] = symbol
	w.length += 1
	w.column += 1
}

@(private = "file")
base85_encode_group :: proc "contextless" (w: ^Base85_Writer, group: []u8, abbreviate_spaces: bool) {
	bits: u32
	for byte_value, index in group {
		bits |= u32(byte_value) << uint(8 * (BASE85_BYTES - 1 - index))
	}
	if len(group) == BASE85_BYTES {
		if bits == BASE85_ZEROS {
			base85_write(w, 'z')
			return
		}
		if bits == BASE85_SPACES && abbreviate_spaces {
			base85_write(w, 'y')
			return
		}
	}
	digits: [BASE85_DIGITS]u8
	#reverse for &digit in digits {
		digit = u8(bits % BASE85_RADIX) + BASE85_FIRST
		bits /= BASE85_RADIX
	}
	for digit in digits[:len(group) + 1] {
		base85_write(w, digit)
	}
}

// Encode length bytes of source. delimiters encloses the output in <~ and ~>,
// wrap is the line width if positive, and abbreviate_spaces allows 'y' for four
// spaces. destination needs 5 * ((length + 3) / 4) + 1 bytes, plus room for the
// delimiters and newlines, and is NUL-terminated.
// Returns the encoded length without the NUL, or 0 if a pointer is nil.
@(export)
rz_base85_encode :: proc "c" (
	destination: [^]u8,
	source: [^]u8,
	length: c.size_t,
	delimiters, wrap, abbreviate_spaces: c.int,
) -> c.int {
	if destination == nil || source == nil {
		return 0
	}
	w := Base85_Writer {
		output = destination,
		wrap   = int(wrap),
	}
	if delimiters != 0 {
		base85_write(&w, '<')
		base85_write(&w, '~')
	}
	input := source[:length]
	for len(input) > 0 {
		count := min(len(input), BASE85_BYTES)
		base85_encode_group(&w, input[:count], abbreviate_spaces != 0)
		input = input[count:]
	}
	if delimiters != 0 {
		base85_write(&w, '~')
		base85_write(&w, '>')
	}
	destination[w.length] = 0
	return c.int(w.length)
}

// Encode into a new NUL-terminated string that the caller releases with free().
// Returns nil if source is nil or the allocation fails.
@(export)
rz_base85_encode_dyn :: proc "c" (
	source: [^]u8,
	length: c.size_t,
	delimiters, wrap, abbreviate_spaces: c.int,
) -> [^]u8 {
	if !precondition(source != nil) {
		return nil
	}
	capacity := BASE85_DIGITS * ((length + BASE85_BYTES - 1) / BASE85_BYTES)
	if delimiters != 0 {
		capacity += len("<~~>")
	}
	if wrap > 0 {
		capacity += capacity / c.size_t(wrap)
	}
	encoded := cast([^]u8)malloc(capacity + 1)
	if encoded != nil {
		rz_base85_encode(encoded, source, length, delimiters, wrap, abbreviate_spaces)
	}
	return encoded
}

// Consume the next byte that is not whitespace.
@(private = "file")
base85_next :: proc "contextless" (input: ^[]u8) -> (symbol: u8, ok: bool) {
	for len(input) > 0 {
		symbol = input[0]
		input^ = input[1:]
		switch symbol {
		case ' ', '\t', '\n', '\v', '\f', '\r':
			continue
		}
		return symbol, true
	}
	return 0, false
}

// Write the bytes of a group that was read from count digits.
@(private = "file")
base85_decode_group :: proc "contextless" (output: [^]u8, bits: u64, count: int) -> (written: int) {
	for index in 0 ..< count - 1 {
		output[index] = u8(bits >> uint(8 * (BASE85_BYTES - 1 - index)))
	}
	return max(count - 1, 0)
}

// Decode length bytes of source, or up to the NUL if length is negative.
// Whitespace is skipped, and so are other invalid bytes if ignore_garbage is
// set. If delimiters is set, the input must be enclosed in <~ and ~>, and
// anything after them is ignored. destination needs up to 4 bytes per input
// byte, because 'z' and 'y' stand for a whole group, and is not NUL-terminated.
// Returns the decoded length, or -1 if a pointer is nil or the input is
// malformed, in which case destination may be partly written.
@(export)
rz_base85_decode :: proc "c" (
	destination: [^]u8,
	source: [^]u8,
	length: i64,
	delimiters, ignore_garbage: c.int,
) -> i64 {
	if !precondition(destination != nil) || !precondition(source != nil) {
		return -1
	}
	input := input_bytes(source, int(length))
	if delimiters != 0 {
		first, _ := base85_next(&input)
		second, _ := base85_next(&input)
		if first != '<' || second != '~' {
			rz_log(#procedure, #file, #line, .Error, nil, "ascii85: missing <~\n")
			return -1
		}
	}

	written, count := 0, 0
	bits: u64
	terminated := false
	for symbol in base85_next(&input) {
		if count == 0 && (symbol == 'z' || symbol == 'y') {
			group: u64 = BASE85_ZEROS if symbol == 'z' else BASE85_SPACES
			written += base85_decode_group(destination[written:], group, BASE85_DIGITS)
			continue
		}
		if symbol == '~' && delimiters != 0 {
			if end, _ := base85_next(&input); end != '>' {
				rz_log(#procedure, #file, #line, .Error, nil, "ascii85: '~' not followed by '>'\n")
				return -1
			}
			terminated = true
			break
		}
		if symbol < BASE85_FIRST || symbol > BASE85_LAST {
			if ignore_garbage != 0 {
				continue
			}
			rz_log(#procedure, #file, #line, .Error, nil, "ascii85: invalid character '%c'\n", c.int(symbol))
			return -1
		}
		bits += u64(symbol - BASE85_FIRST) * base85_powers[count]
		count += 1
		if count == BASE85_DIGITS {
			written += base85_decode_group(destination[written:], bits, count)
			bits, count = 0, 0
		}
	}

	if delimiters != 0 && !terminated {
		rz_log(#procedure, #file, #line, .Error, nil, "ascii85: missing ~>\n")
		return -1
	}
	if count > 0 {
		// Round up, which is what padding the group with 'u' digits achieves.
		bits += base85_powers[count - 1]
		written += base85_decode_group(destination[written:], bits, count)
	}
	return i64(written)
}

// Decode into a new NUL-terminated buffer that the caller releases with free().
// decoded_length, if not nil, receives the length without the NUL on success.
// Returns nil if source is nil or malformed, or if the allocation fails.
@(export)
rz_base85_decode_dyn :: proc "c" (
	source: [^]u8,
	length: i64,
	delimiters, ignore_garbage: c.int,
	decoded_length: ^c.size_t,
) -> [^]u8 {
	if !precondition(source != nil) {
		return nil
	}
	input := input_bytes(source, int(length))
	decoded := cast([^]u8)malloc(c.size_t(BASE85_BYTES * len(input) + 1))
	if decoded == nil {
		return nil
	}
	written := rz_base85_decode(decoded, source, i64(len(input)), delimiters, ignore_garbage)
	if written < 0 {
		free(decoded)
		return nil
	}
	decoded[written] = 0
	if decoded_length != nil {
		decoded_length^ = c.size_t(written)
	}
	if trimmed := cast([^]u8)realloc(decoded, c.size_t(written + 1)); trimmed != nil {
		return trimmed
	}
	return decoded
}
