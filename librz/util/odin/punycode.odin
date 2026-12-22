// SPDX-FileCopyrightText: 2017 Rakholiya Jenish
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Parameters of RFC 3492, section 5.
PUNYCODE_BASE :: 36
PUNYCODE_TMIN :: 1
PUNYCODE_TMAX :: 26
PUNYCODE_SKEW :: 38
PUNYCODE_DAMP :: 700
PUNYCODE_INITIAL_N :: 128
PUNYCODE_INITIAL_BIAS :: 72

// Longest variable-length integer: every digit after the first divides a 32-bit
// value by at least BASE - TMAX, which is 10.
PUNYCODE_MAX_DIGITS :: 11

// Largest value that the 4-byte UTF-8 form can hold, beyond LAST_CODE_POINT.
PUNYCODE_LAST_VALUE :: 0x1fffff

// Decode UTF-8 up to the first NUL without checking continuation bytes or
// over-long forms. The caller releases the result with free().
@(private = "file")
punycode_from_utf8 :: proc "contextless" (input: []u8) -> (code_points: []Code_Point, ok: bool) {
	buffer := cast([^]Code_Point)calloc(c.size_t(len(input)) + 1, size_of(Code_Point))
	if buffer == nil {
		return nil, false
	}
	count := 0
	ended := false
	for rest := input; len(rest) > 0; {
		first := rest[0]
		size: int
		code_point: Code_Point
		switch {
		case first < 0x80:
			size, code_point = 1, Code_Point(first)
		case first >> 5 == 0x6:
			size, code_point = 2, Code_Point(first & 0x1f)
		case first >> 4 == 0xe:
			size, code_point = 3, Code_Point(first & 0xf)
		case first >> 3 == 0x1e:
			size, code_point = 4, Code_Point(first & 0x7)
		}
		if size == 0 || size > len(rest) {
			rz_log(#procedure, #file, #line, .Error, nil, "punycode: invalid UTF-8 input\n")
			free(buffer)
			return nil, false
		}
		for continuation in rest[1:size] {
			code_point = code_point << 6 | Code_Point(continuation & 0x3f)
		}
		rest = rest[size:]
		// Input after a NUL is ignored, but has to be well-formed.
		ended ||= code_point == 0
		if !ended {
			buffer[count] = code_point
			count += 1
		}
	}
	return buffer[:count], true
}

// Encode up to the first NUL. The caller releases the result with free().
@(private = "file")
punycode_to_utf8 :: proc "contextless" (code_points: []Code_Point) -> (output: [^]u8, length: int) {
	output = cast([^]u8)calloc(c.size_t(len(code_points)) + 1, 4)
	if output == nil {
		return nil, 0
	}
	for code_point in code_points {
		if code_point == 0 {
			break
		}
		if code_point > PUNYCODE_LAST_VALUE {
			rz_log(#procedure, #file, #line, .Error, nil, "punycode: code point 0x%x is out of range\n", code_point)
			free(output)
			return nil, 0
		}
		size: int
		lead: u8
		switch {
		case code_point < 0x80:
			size, lead = 1, 0
		case code_point < 0x800:
			size, lead = 2, 0xc0
		case code_point < 0x10000:
			size, lead = 3, 0xe0
		case:
			size, lead = 4, 0xf0
		}
		rest := code_point
		sequence := output[length:][:size]
		#reverse for &byte_value in sequence[1:] {
			byte_value = 0x80 | u8(rest & 0x3f)
			rest >>= 6
		}
		sequence[0] = lead | u8(rest)
		length += size
	}
	return
}

@(private = "file")
punycode_adapt :: proc "contextless" (delta, count: u32, is_first: bool) -> u32 {
	scaled := delta / (PUNYCODE_DAMP if is_first else 2)
	scaled += scaled / count
	k: u32
	for scaled > (PUNYCODE_BASE - PUNYCODE_TMIN) * PUNYCODE_TMAX / 2 {
		scaled /= PUNYCODE_BASE - PUNYCODE_TMIN
		k += PUNYCODE_BASE
	}
	return k + (PUNYCODE_BASE - PUNYCODE_TMIN + 1) * scaled / (scaled + PUNYCODE_SKEW)
}

@(private = "file")
punycode_threshold :: proc "contextless" (k, bias: u32) -> u32 {
	if k <= bias {
		return PUNYCODE_TMIN
	}
	return min(k - bias, PUNYCODE_TMAX)
}

@(private = "file")
punycode_digit :: proc "contextless" (value: u32) -> u8 {
	return u8(value) + 'a' if value < 26 else u8(value - 26) + '0'
}

@(private = "file")
punycode_value :: proc "contextless" (digit: u8) -> (value: u32, ok: bool) {
	switch digit {
	case '0' ..= '9':
		return u32(digit - '0') + 26, true
	case 'a' ..= 'z':
		return u32(digit - 'a'), true
	case 'A' ..= 'Z':
		return u32(digit - 'A'), true
	}
	return 0, false
}

// Write value as a variable-length integer and return its number of digits.
@(private = "file")
punycode_write_integer :: proc "contextless" (output: []u8, value, bias: u32) -> (written: int) {
	rest := value
	for k: u32 = PUNYCODE_BASE; ; k += PUNYCODE_BASE {
		threshold := punycode_threshold(k, bias)
		if rest < threshold {
			break
		}
		radix := PUNYCODE_BASE - threshold
		output[written] = punycode_digit(threshold + (rest - threshold) % radix)
		written += 1
		rest = (rest - threshold) / radix
	}
	output[written] = punycode_digit(rest)
	return written + 1
}

// Consume a variable-length integer and add it to start.
@(private = "file")
punycode_read_integer :: proc "contextless" (input: ^[]u8, start, bias: u32) -> (sum: u32, ok: bool) {
	sum = start
	weight: u32 = 1
	for k: u32 = PUNYCODE_BASE; len(input) > 0; k += PUNYCODE_BASE {
		value := punycode_value(input[0]) or_return
		input^ = input[1:]
		if value > (max(u32) - sum) / weight {
			return 0, false
		}
		sum += value * weight

		threshold := punycode_threshold(k, bias)
		if value < threshold {
			return sum, true
		}
		radix := PUNYCODE_BASE - threshold
		if weight > max(u32) / radix {
			return 0, false
		}
		weight *= radix
	}
	return 0, false
}

// Encode source_length bytes of UTF-8, or up to an earlier NUL.
// Returns a new NUL-terminated string that the caller releases with free() and
// stores its length. Returns nil and stores 0 if source is nil, empty or
// malformed, or if an allocation fails.
@(export)
rz_punycode_encode :: proc "c" (source: [^]u8, source_length: c.int, output_length: ^c.int) -> [^]u8 {
	output_length^ = 0
	if source == nil || source_length < 1 {
		return nil
	}
	code_points, ok := punycode_from_utf8(source[:source_length])
	if !ok {
		return nil
	}
	defer free(raw_data(code_points))

	// Each code point is either basic or an integer. Add the delimiter and NUL.
	capacity := len(code_points) * PUNYCODE_MAX_DIGITS + 2
	buffer := cast([^]u8)calloc(c.size_t(capacity), 1)
	if buffer == nil {
		return nil
	}
	output := buffer[:capacity]
	written := 0
	for code_point in code_points {
		if code_point < PUNYCODE_INITIAL_N {
			output[written] = u8(code_point)
			written += 1
		}
	}
	basic_count := u32(written)
	if basic_count > 0 {
		output[written] = '-'
		written += 1
	}

	n: u32 = PUNYCODE_INITIAL_N
	bias: u32 = PUNYCODE_INITIAL_BIAS
	delta: u32
	for handled := basic_count; int(handled) < len(code_points); {
		next := max(u32)
		for code_point in code_points {
			if code_point >= n {
				next = min(next, code_point)
			}
		}
		if next - n > (max(u32) - delta) / (handled + 1) {
			free(buffer)
			return nil
		}
		delta += (next - n) * (handled + 1)
		for code_point in code_points {
			if code_point < next {
				delta += 1
				if delta == 0 {
					free(buffer)
					return nil
				}
			} else if code_point == next {
				written += punycode_write_integer(output[written:], delta, bias)
				bias = punycode_adapt(delta, handled + 1, handled == basic_count)
				delta = 0
				handled += 1
			}
		}
		n = next + 1
		delta += 1
	}
	output_length^ = c.int(written)
	return buffer
}

// Decode source_length bytes of Punycode to UTF-8.
// Returns a new NUL-terminated string that the caller releases with free() and
// stores its length. Returns nil and stores 0 if source is nil, empty or
// malformed, or if an allocation fails.
@(export)
rz_punycode_decode :: proc "c" (source: [^]u8, source_length: c.int, output_length: ^c.int) -> [^]u8 {
	output_length^ = 0
	if source == nil || source_length < 1 {
		return nil
	}
	input := source[:source_length]
	delimiter := 0
	for byte_value, index in input {
		if byte_value >= 0x80 {
			return nil
		}
		if byte_value == '-' {
			delimiter = index
		}
	}

	// Every input byte yields at most one code point.
	buffer := cast([^]Code_Point)calloc(c.size_t(len(input)), size_of(Code_Point))
	if buffer == nil {
		return nil
	}
	defer free(buffer)
	code_points := buffer[:len(input)]
	for byte_value, index in input[:delimiter] {
		code_points[index] = Code_Point(byte_value)
	}

	count := delimiter
	rest := input[delimiter + 1:] if delimiter > 0 else input
	n: u32 = PUNYCODE_INITIAL_N
	bias: u32 = PUNYCODE_INITIAL_BIAS
	position: u32
	for len(rest) > 0 {
		end, ok := punycode_read_integer(&rest, position, bias)
		if !ok {
			return nil
		}
		slots := u32(count) + 1
		bias = punycode_adapt(end - position, slots, position == 0)
		if end / slots > max(u32) - n {
			return nil
		}
		n += end / slots
		position = end % slots
		copy(code_points[position + 1:], code_points[position:count])
		code_points[position] = n
		position += 1
		count += 1
	}

	output, length := punycode_to_utf8(code_points[:count])
	output_length^ = c.int(length)
	return output
}
