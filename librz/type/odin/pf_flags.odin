// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Specifiers of the pf engine for single bits: `B4(NAME=VALUE,...)` with named
// flags, `v(N)` with whole bytes as an array of bits, and the reader of `:N`,
// which is a number in a packed bitstream.
package rz_type

import "core:c"
import util "rz:util/odin"

// Appends the flags `NAME=VALUE`, which are separated by commas. start is the
// position of the list.
@(private = "file")
parse_flag_list :: proc "contextless" (parser: ^Pf_Parser, start: int, list: string, field: ^Pf_Field) {
	capacity := 8
	field.bitflags = pf_new_array(Pf_Bitflag, capacity)
	if field.bitflags == nil {
		return
	}
	position := 0
	for {
		for position < len(list) && (list[position] == ',' || pf_is_space(list[position])) {
			position += 1
		}
		if position == len(list) {
			return
		}
		entry_start := position
		length, _ := pf_index_byte(list[position:], ',')
		entry := list[position:][:length]
		position += length

		separator, has_value := pf_index_byte(entry, '=')
		if !has_value {
			message := util.rz_str_dup(
				"pf: bitfield entry without '=' (expected NAME=VALUE), skipping\n",
			)
			pf_diagnose(parser, .Error, .Syntax, start + entry_start, message)
			continue
		}
		name := pf_trim_right(entry[:separator])
		value := pf_trim_right(entry[separator + 1:])
		for len(value) > 0 && pf_is_space(value[0]) {
			value = value[1:]
		}
		if len(name) == 0 || len(value) == 0 {
			message := util.rz_str_dup("pf: bitfield entry has empty name or value, skipping\n")
			pf_diagnose(parser, .Error, .Syntax, start + entry_start, message)
			continue
		}

		base := u64(10)
		if len(value) > 1 && value[0] == '0' {
			switch value[1] {
			case 'x', 'X':
				base = 16
				value = value[2:]
			case 'b', 'B':
				base = 2
				value = value[2:]
			}
		}
		if int(field.bitflag_count) == capacity {
			capacity *= 2
			flags := ([^]Pf_Bitflag)(
				util.realloc(field.bitflags, c.size_t(capacity) * size_of(Pf_Bitflag)),
			)
			if flags == nil {
				return
			}
			field.bitflags = flags
		}
		field.bitflags[field.bitflag_count] = {
			name  = pf_clone(name),
			value = pf_parse_unsigned(value, base),
		}
		field.bitflag_count += 1
	}
}

// Parses a list of flags in parentheses, if there is one. Otherwise the field is
// not changed and 0 is returned, because parentheses without a `=` do not belong
// to the specifier.
pf_parse_bitflags :: proc "contextless" (
	parser: ^Pf_Parser,
	start: int,
	field: ^Pf_Field,
	size: c.int,
) -> int {
	list, length := pf_parse_annotation(parser, start)
	if _, has_value := pf_index_byte(list, '='); !has_value {
		return 0
	}
	field.type = .Bitfield
	field.bitfield_size = size
	parse_flag_list(parser, start + 1, list, field)
	return length
}

// `v(N)`, `v(N,lsb)` or `v(N,msb)`
pf_parse_bitvec :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	if pf_peek(parser, start + 1) != '(' {
		message := util.rz_str_dup(
			"pf: 'v' bitvector spec missing '(N)' (use 'v(N)' or 'v(N,lsb)'), skipping\n",
		)
		pf_diagnose(parser, .Error, .Syntax, start, message)
		return 1
	}
	if !pf_is_digit(pf_peek(parser, start + 2)) {
		message := util.rz_str_dup("pf: 'v(N)' missing N (use 'v(N)' with N>=1), skipping\n")
		pf_diagnose(parser, .Error, .Syntax, start, message)
		return 2
	}
	width, position := pf_parse_limited(parser, start + 2, 100_000)
	if width < 1 {
		message := util.rz_str_newf("pf: bitvector width %d must be >= 1, clamping\n", width)
		pf_diagnose(parser, .Warning, .Range, start, message)
		width = 1
	} else if width > PF_MAX_ARRAY {
		message := util.rz_str_newf(
			"pf: bitvector width %d exceeds maximum 4096, clamping\n",
			width,
		)
		pf_diagnose(parser, .Warning, .Range, start, message)
		width = PF_MAX_ARRAY
	}
	field.type = .Bitvec
	field.bit_width = width
	field.bit_order = .Msb
	if pf_peek(parser, position) == ',' {
		position += 1
		for pf_peek(parser, position) == ' ' {
			position += 1
		}
		rest := parser.source[position:]
		order := rest[:min(3, len(rest))]
		if order == "lsb" || order == "msb" {
			field.bit_order = .Lsb if order == "lsb" else .Msb
			position += 3
		} else {
			message := util.rz_str_dup(
				"pf: 'v(N,?)' unknown bit-order keyword (use 'lsb' or 'msb'); defaulting to msb\n",
			)
			pf_diagnose(parser, .Warning, .Syntax, start, message)
			for position < parser.spec_end && pf_peek(parser, position) != ')' {
				position += 1
			}
		}
	}
	if pf_peek(parser, position) == ')' {
		position += 1
	} else {
		message := util.rz_str_dup("pf: 'v(N)' missing closing ')'\n")
		pf_diagnose(parser, .Warning, .Syntax, start, message)
	}
	return position - start
}

// Reads one 0 or 1 for each bit. Returns the number of bytes.
pf_read_bitvec :: proc "contextless" (field: ^Pf_Field, data: []u8, value: ^Pf_Value) -> int {
	width := int(field.bit_width)
	size := (width + 7) / 8
	if size > len(data) {
		size = len(data)
		width = size * 8
	}
	value.scalars = pf_new_array(Pf_Scalar, max(width, 1))
	if value.scalars == nil {
		return size
	}
	value.count = c.int(width)
	value.bit_width = c.int(width)
	for &scalar, index in value.scalars[:width] {
		position := uint(index % 8)
		if field.bit_order == .Msb {
			position = 7 - position
		}
		scalar.v_u8 = (data[index / 8] >> position) & 1
	}
	return size
}

// Reads up to 64 bits, beginning at the cursor in the first byte. If the data
// ends before, the number has fewer bits. Returns the number of bytes which are
// finished and moves the cursor.
pf_read_bits :: proc "contextless" (
	field: ^Pf_Field,
	data: []u8,
	cursor: ^c.int,
	value: ^Pf_Value,
) -> int {
	width := clamp(field.bit_width, 1, 64)
	value.bit_width = width
	value.bit_offset = cursor^
	value.scalars = pf_new_array(Pf_Scalar, 1)
	if value.scalars == nil {
		return 0
	}
	value.count = 1

	end := cursor^ + width
	if end <= 64 && len(data) >= 8 {
		word := pf_load(data[:8], field.bit_order == .Msb)
		word >>= uint(64 - end) if field.bit_order == .Msb else uint(cursor^)
		value.scalars[0].v_u64 = word & (max(u64) >> uint(64 - width))
		cursor^ = end % 8
		return int(end / 8)
	}
	size := min(int(end + 7) / 8, len(data))
	available := uint(min(width, c.int(size * 8) - cursor^))
	// Up to 9 bytes.
	bits: u128
	if field.bit_order == .Msb {
		for byte in data[:size] {
			bits = bits << 8 | u128(byte)
		}
		bits >>= uint(size * 8) - uint(cursor^) - available
	} else {
		#reverse for byte in data[:size] {
			bits = bits << 8 | u128(byte)
		}
		bits >>= uint(cursor^)
	}
	value.scalars[0].v_u64 = u64(bits) & (max(u64) >> (64 - available))
	cursor^ = end % 8
	return int(end / 8)
}
