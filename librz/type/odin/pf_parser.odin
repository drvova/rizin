// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Parses the format strings of the pf engine, see doc/pf.md for the language.
// Specifiers of strings, flags, timestamps and TLV records are parsed in the
// file with their reader.
package rz_type

import "core:c"
import util "rz:util/odin"

// Limit of literal repeat counts and array lengths.
PF_MAX_ARRAY :: 4096

// The state of one rz_pf_parse(). All positions are offsets into source, and
// can be behind its end.
Pf_Parser :: struct {
	format:   ^Pf_Format,
	source:   string,
	// The specifiers end here, the names follow.
	spec_end: int,
}

// The byte at the position, or 0 behind the end like the terminator in C.
pf_peek :: #force_inline proc "contextless" (parser: ^Pf_Parser, position: int) -> u8 {
	return parser.source[position] if position < len(parser.source) else 0
}

pf_is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

// isspace() in the C locale.
pf_is_space :: #force_inline proc "contextless" (character: u8) -> bool {
	return character == ' ' || (character >= '\t' && character <= '\r')
}

pf_equal_fold :: proc "contextless" (text, lower: string) -> bool {
	if len(text) != len(lower) {
		return false
	}
	for index in 0 ..< len(text) {
		character := text[index]
		if character >= 'A' && character <= 'Z' {
			character += 'a' - 'A'
		}
		if character != lower[index] {
			return false
		}
	}
	return true
}

pf_index_byte :: proc "contextless" (text: string, wanted: u8) -> (index: int, found: bool) #optional_ok {
	for position in 0 ..< len(text) {
		if text[position] == wanted {
			return position, true
		}
	}
	return len(text), false
}

pf_trim_right :: proc "contextless" (text: string) -> string {
	end := len(text)
	for end > 0 && pf_is_space(text[end - 1]) {
		end -= 1
	}
	return text[:end]
}

// A copy which is released with free().
pf_clone :: #force_inline proc "contextless" (text: string) -> cstring {
	return util.rz_str_ndup(raw_data(text), len(text))
}

// Zeroed elements which are released with free(), or nil.
pf_new_array :: #force_inline proc "contextless" ($T: typeid, count: int) -> [^]T {
	return ([^]T)(util.calloc(c.size_t(count), size_of(T)))
}

@(private = "file")
skip_sign :: proc "contextless" (text: string) -> (position: int, is_negative: bool) {
	for position < len(text) && pf_is_space(text[position]) {
		position += 1
	}
	if position < len(text) && (text[position] == '-' || text[position] == '+') {
		is_negative = text[position] == '-'
		position += 1
	}
	return
}

// strtol() with base 10. length is 0 if there is no number.
pf_parse_decimal :: proc "contextless" (text: string) -> (value: i64, length: int) {
	position, is_negative := skip_sign(text)
	limit := u64(max(i64)) + u64(is_negative)
	magnitude: u64
	first := position
	for position < len(text) && pf_is_digit(text[position]) {
		digit := u64(text[position] - '0')
		magnitude = limit if magnitude > (limit - digit) / 10 else magnitude * 10 + digit
		position += 1
	}
	if position == first {
		return 0, 0
	}
	return i64(-magnitude if is_negative else magnitude), position
}

// atoi(), which drops the upper bits of large numbers.
@(private = "file")
parse_count :: proc "contextless" (text: string) -> c.int {
	value, _ := pf_parse_decimal(text)
	return c.int(value)
}

// strtoull() of C23 for the bases 2, 10 and 16.
pf_parse_unsigned :: proc "contextless" (text: string, base: u64) -> u64 {
	digit_at :: proc "contextless" (text: string, position: int, base: u64) -> (digit: u64, ok: bool) {
		if position >= len(text) {
			return
		}
		switch character := text[position]; character {
		case '0' ..= '9':
			digit = u64(character - '0')
		case 'a' ..= 'f':
			digit = u64(character - 'a') + 10
		case 'A' ..= 'F':
			digit = u64(character - 'A') + 10
		case:
			return
		}
		return digit, digit < base
	}

	position, is_negative := skip_sign(text)
	if base != 10 && position + 1 < len(text) && text[position] == '0' {
		prefix := text[position + 1] | 0x20
		_, has_digit := digit_at(text, position + 2, base)
		if has_digit && prefix == ('x' if base == 16 else 'b') {
			position += 2
		}
	}
	value: u64
	for {
		digit := digit_at(text, position, base) or_break
		if value > (max(u64) - digit) / base {
			return max(u64)
		}
		value = value * base + digit
		position += 1
	}
	return -value if is_negative else value
}

// Adds a diagnostic to the format and logs it. Takes ownership of the message.
pf_diagnose :: proc "contextless" (
	parser: ^Pf_Parser,
	severity: Pf_Severity,
	category: Pf_Error_Category,
	position: int,
	message: cstring,
	location := #caller_location,
) {
	if message != nil {
		util.rz_log_str(#procedure, #file, u32(location.line), .Warn, nil, message)
	}
	format := parser.format
	errors := ([^]Pf_Error)(
		util.realloc(format.errors, c.size_t(format.nerrors + 1) * size_of(Pf_Error)),
	)
	if errors == nil {
		util.free(rawptr(message))
		return
	}
	errors[format.nerrors] = {
		severity = severity,
		category = category,
		pos      = c.int(position),
		message  = message,
	}
	format.errors = errors
	format.nerrors += 1
}

// The text in the parentheses at the position, which must end in the
// specifiers. length includes the parentheses and is 0 if there are none.
pf_parse_annotation :: proc "contextless" (parser: ^Pf_Parser, position: int) -> (text: string, length: int) {
	if pf_peek(parser, position) != '(' {
		return
	}
	rest := parser.source[position + 1:]
	close, found := pf_index_byte(rest, ')')
	if !found || position + 1 + close >= parser.spec_end {
		return
	}
	return rest[:close], close + 2
}

// Reads digits until the number is not less than limit any more.
pf_parse_limited :: proc "contextless" (
	parser: ^Pf_Parser,
	start: int,
	limit: c.int,
) -> (
	value: c.int,
	position: int,
) {
	position = start
	for pf_is_digit(pf_peek(parser, position)) && value < limit {
		value = value * 10 + c.int(pf_peek(parser, position) - '0')
		position += 1
	}
	return
}

// The columns of the types with several sizes.
@(private = "file")
size_index :: proc "contextless" (size: u8) -> (index: int, ok: bool) {
	switch size {
	case '1':
		return 0, true
	case '2':
		return 1, true
	case '4':
		return 2, true
	case '8':
		return 3, true
	}
	return
}

// The first type of the integers with this representation, the ones with the
// other sizes follow it.
@(private = "file")
integer_type :: proc "contextless" (lower: u8) -> (type: Pf_Field_Type, ok: bool) {
	switch lower {
	case 'x':
		return .Hex8, true
	case 'd':
		return .Dec_S8, true
	case 'u':
		return .Dec_U8, true
	case 'o':
		return .Oct8, true
	case 'b':
		return .Bin8, true
	}
	return
}

@(private = "file")
Simple_Specifier :: struct {
	character: u8,
	type:      Pf_Field_Type,
	endian:    Pf_Endian,
	encoding:  util.String_Encoding,
	// Nil if it is not deprecated.
	warning:   cstring,
}

// Specifiers of one character without any options.
@(rodata, private = "file")
SIMPLE_SPECIFIERS := [?]Simple_Specifier {
	{'c', .Char, .Context, .Utf8, nil},
	{'p', .Pointer, .Context, .Utf8, nil},
	{'Q', .Uint128, .Context, .Utf8, nil},
	{'r', .Hexdump, .Context, .Utf8, nil},
	{'U', .Uleb128, .Context, .Utf8, nil},
	{'L', .Sleb128, .Context, .Utf8, nil},
	{'E', .Enum, .Context, .Utf8, nil},
	{'B', .Bitfield, .Context, .Utf8, nil},
	{'.', .Skip, .Context, .Utf8, nil},
	{'b', .Bin8, .Little, .Utf8, "pf: bare 'b' deprecated, use 'b1'\n"},
	{'C', .Dec_U8, .Little, .Utf8, "pf: bare 'C' deprecated, use 'u1'\n"},
	{'d', .Dec_S32, .Little, .Utf8, "pf: bare 'd' deprecated, use 'd4'\n"},
	{'o', .Oct32, .Little, .Utf8, "pf: bare 'o' deprecated, use 'o4'\n"},
	{'q', .Hex64, .Little, .Utf8, "pf: bare 'q' deprecated, use 'x8'\n"},
	{'u', .Dec_U32, .Little, .Utf8, "pf: bare 'u' deprecated, use 'u4'\n"},
	{'x', .Hex32, .Little, .Utf8, "pf: bare 'x' deprecated, use 'x4'\n"},
	{'i', .Dec_S32, .Little, .Utf8, "pf: bare 'i' deprecated, use 'd4'\n"},
	{'f', .Float32, .Little, .Utf8, "pf: bare 'f' deprecated, use 'f4'\n"},
	{'F', .Float64, .Big, .Utf8, "pf: bare 'F' deprecated, use 'F8'\n"},
	{'Z', .Z_String, .Context, .Utf16_LE, "pf: 'Z' deprecated, use 'z(utf16le)'\n"},
	{'w', .Hex16, .Little, .Utf8, "pf: 'w' deprecated, use 'x2'\n"},
	{'X', .Hexdump, .Context, .Utf8, "pf: bare 'X' (hexdump) deprecated, use 'r'\n"},
}

@(private = "file")
parse_simple :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	character := pf_peek(parser, start)
	for &specifier in SIMPLE_SPECIFIERS {
		if specifier.character != character {
			continue
		}
		if specifier.warning != nil {
			pf_diagnose(parser, .Warning, .Deprecated, start, util.rz_str_dup(specifier.warning))
		}
		field.type = specifier.type
		field.endian = specifier.endian
		field.encoding = specifier.encoding
		return 1
	}
	return 0
}

// `x4`, `U2`, `f8`, `n4` and `p8`: a character and the size in bytes.
@(private = "file")
parse_sized :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	column, has_size := size_index(pf_peek(parser, start + 1))
	if !has_size {
		return 0
	}
	character := pf_peek(parser, start)
	switch character {
	case 'n':
		field.type = .Hex8 + Pf_Field_Type(column)
		return 2
	case 'p':
		if column == 0 {
			return 0
		}
		field.type = .Pointer
		field.bit_width = 1 << uint(column)
		return 2
	case 'f', 'F':
		if column == 0 {
			return 0
		}
		field.type = .Float16 + Pf_Field_Type(column - 1)
		field.endian = .Big if character == 'F' else .Little
		return 2
	}
	type, is_integer := integer_type(character | 0x20)
	if !is_integer {
		return 0
	}
	if character == 'B' {
		length := pf_parse_bitflags(parser, start + 2, field, 1 << uint(column))
		if length > 0 {
			field.endian = .Big
			return 2 + length
		}
	}
	field.type = type + Pf_Field_Type(column)
	field.endian = .Big if character < 'a' else .Little
	return 2
}

// `G`, `G(le)`, `G(be)` or `G(ms)`.
@(private = "file")
parse_guid :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	field.type = .Guid
	field.guid_layout = .Ms
	layout, length := pf_parse_annotation(parser, start + 1)
	if length == 0 {
		return 1
	}
	switch {
	case pf_equal_fold(layout, "le"):
		field.guid_layout = .Little
	case pf_equal_fold(layout, "be"):
		field.guid_layout = .Big
	case !pf_equal_fold(layout, "ms"):
		message := util.rz_str_newf(
			"pf: G: unknown layout '%.*s', using ms (mixed-endian)\n",
			c.int(len(layout)),
			raw_data(layout),
		)
		pf_diagnose(parser, .Warning, .Semantic, start + 1, message)
	}
	return 1 + length
}

// `:N` with an optional `<` for LSB-first or `>` for MSB-first.
@(private = "file")
parse_bits :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	if !pf_is_digit(pf_peek(parser, start + 1)) {
		message := util.rz_str_dup(
			"pf: ':' bit spec missing width (use ':N' with N in 1..64), skipping\n",
		)
		pf_diagnose(parser, .Error, .Syntax, start, message)
		return 1
	}
	width, end := pf_parse_limited(parser, start + 1, 1000)
	if width < 1 || width > 64 {
		message := util.rz_str_newf("pf: bit width %d out of range, clamped to 1..64\n", width)
		pf_diagnose(parser, .Warning, .Range, start, message)
		width = clamp(width, 1, 64)
	}
	field.type = .Bits
	field.bit_width = width
	field.bit_order = .Msb
	switch pf_peek(parser, end) {
	case '<':
		field.bit_order = .Lsb
		end += 1
	case '>':
		end += 1
	}
	return end - start
}

// `@N`
@(private = "file")
parse_align :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	if !pf_is_digit(pf_peek(parser, start + 1)) {
		message := util.rz_str_dup(
			"pf: '@' alignment missing N (use '@N' with N>=1), skipping\n",
		)
		pf_diagnose(parser, .Error, .Syntax, start, message)
		return 1
	}
	alignment, end := pf_parse_limited(parser, start + 1, 1_000_000)
	if alignment < 1 {
		message := util.rz_str_newf("pf: '@%d' alignment must be >= 1, clamping to 1\n", alignment)
		pf_diagnose(parser, .Error, .Range, start, message)
		alignment = 1
	}
	field.type = .Align
	field.align_to = alignment
	return end - start
}

// Parses the specifier at the position into the field, which has the default
// values. Returns its length, or 0 if there is none. Some malformed specifiers
// leave the default type.
@(private = "file")
parse_specifier :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	character := pf_peek(parser, start)
	switch character {
	case 't', 'T':
		return pf_parse_timestamp(parser, start, field)
	case 'z', 's':
		return pf_parse_string(parser, start, field)
	case '@':
		return parse_align(parser, start, field)
	case ':':
		return parse_bits(parser, start, field)
	case 'v':
		return pf_parse_bitvec(parser, start, field)
	case 'G':
		return parse_guid(parser, start, field)
	case 'V':
		return pf_parse_tlv(parser, start, field)
	case '?':
		field.type = .Struct
		name, length := pf_parse_annotation(parser, start + 1)
		if length > 0 {
			field.type_name = pf_clone(name)
		}
		return 1 + length
	}
	if length := parse_sized(parser, start, field); length > 0 {
		return length
	}
	if character == 'D' || character == 'O' {
		message := util.rz_str_newf(
			"pf: bare '%c' is not valid, did you mean '%c4'?\n",
			c.int(character),
			c.int(character),
		)
		pf_diagnose(parser, .Error, .Syntax, start, message)
		return 1
	}
	return parse_simple(parser, start, field)
}

// `[N]` or `[@name]` in front of a specifier. N is the size of the element and
// not the length of an array for `E`, `B`, `z` and `s`. Returns its length.
@(private = "file")
parse_array_prefix :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	rest := parser.source[start + 1:]
	close, found := pf_index_byte(rest, ']')
	end := start + 1 + close
	if !found || end >= parser.spec_end {
		return 0
	}
	inner := rest[:close]
	length := close + 2
	if len(inner) > 1 && inner[0] == '@' {
		field.length_ref = pf_clone(inner[1:])
		return length
	}

	count := parse_count(inner)
	complaint: cstring
	switch pf_peek(parser, end + 1) {
	case 'E', 'B':
		if count < 1 || count > 8 {
			complaint = "pf: [%.*s] enum/bitfield width must be 1..8, defaulting to 4\n"
			count = 4
		}
		field.bit_width = count
	case 'z', 's':
		if count < 1 {
			complaint = "pf: [%.*s] string width must be >= 1, clamping to 1\n"
			count = 1
		}
		field.str_fixed_len = count
	case:
		if count < 1 {
			complaint = "pf: [%.*s] array count must be >= 1, clamping to 1\n"
			count = 1
		} else if count > PF_MAX_ARRAY {
			complaint = "pf: [%.*s] array count exceeds maximum 4096, clamping\n"
			count = PF_MAX_ARRAY
		}
		field.array_count = count
	}
	if complaint != nil {
		message := util.rz_str_newf(complaint, c.int(len(inner)), raw_data(inner))
		pf_diagnose(parser, .Error, .Range, start, message)
	}
	return length
}

// The next name of a list which is separated by spaces.
@(private = "file")
next_name :: proc "contextless" (names: ^string) -> (name: string, found: bool) {
	start := 0
	for start < len(names) && names[start] == ' ' {
		start += 1
	}
	end := start
	for end < len(names) && names[end] != ' ' {
		end += 1
	}
	name = names[start:end]
	names^ = names[end:]
	return name, len(name) > 0
}

// Gives the field its name. `(type)name` also has the name of its type.
@(private = "file")
set_name :: proc "contextless" (field: ^Pf_Field, annotated: string) {
	name := annotated
	if annotated[0] == '(' {
		if close, found := pf_index_byte(annotated, ')'); found {
			name = annotated[close + 1:]
			// Only binary numbers become a bitfield. A `d4` with a type is still
			// a decimal number.
			#partial switch field.type {
			case .Bin8, .Bin16, .Bin32, .Bin64:
				field.bitfield_size = rz_pf_field_size(field.type)
				field.type = .Bitfield
			}
			#partial switch field.type {
			case .Struct, .Enum, .Bitfield:
				util.free(rawptr(field.type_name))
				field.type_name = pf_clone(annotated[1:close])
			}
		}
	}
	field.name = pf_clone(name)
}

// The offset of the first space outside of brackets, where the names begin.
@(private = "file")
find_spec_end :: proc "contextless" (source: string, start: int) -> int {
	depth := 0
	for position in start ..< len(source) {
		switch source[position] {
		case '[', '(':
			depth += 1
		case ']', ')':
			depth -= 1
		case ' ':
			if depth == 0 {
				return position
			}
		}
	}
	return len(source)
}

// Parses the repeat counts `N` and `{N}` and the `0` of a union. Returns the
// offset of the specifiers.
@(private = "file")
parse_header :: proc "contextless" (parser: ^Pf_Parser) -> int {
	skip_space :: proc "contextless" (parser: ^Pf_Parser, start: int) -> int {
		position := start
		for pf_is_space(pf_peek(parser, position)) {
			position += 1
		}
		return position
	}

	format := parser.format
	position := skip_space(parser, 0)
	if first := pf_peek(parser, position); first >= '1' && first <= '9' {
		repeat, length := pf_parse_decimal(parser.source[position:])
		format.repeat = c.int(min(repeat, PF_MAX_ARRAY))
		position += length
	}
	position = skip_space(parser, position)
	if pf_peek(parser, position) == '{' {
		rest := parser.source[position + 1:]
		if close, found := pf_index_byte(rest, '}'); found {
			format.repeat = clamp(parse_count(rest[:close]), 1, PF_MAX_ARRAY)
			position += close + 2
		}
	}
	position = skip_space(parser, position)
	if pf_peek(parser, position) == '0' {
		format.is_union = true
		position += 1
	}
	return position
}

// Parses all fields. Returns false if there is no memory for the first ones.
@(private = "file")
parse_fields :: proc "contextless" (parser: ^Pf_Parser, start: int) -> bool {
	format := parser.format
	capacity := 16
	format.fields = pf_new_array(Pf_Field, capacity)
	if format.fields == nil {
		return false
	}
	names := parser.source[min(parser.spec_end + 1, len(parser.source)):]

	for position := start; position < parser.spec_end; {
		if int(format.nfields) >= capacity {
			capacity *= 2
			fields := ([^]Pf_Field)(
				util.realloc(format.fields, c.size_t(capacity) * size_of(Pf_Field)),
			)
			if fields == nil {
				break
			}
			format.fields = fields
		}
		field := &format.fields[format.nfields]
		field^ = {
			array_count = -1,
			encoding    = .Utf8,
		}
		if pf_peek(parser, position) == '*' {
			field.is_pointer = true
			position += 1
		}
		if pf_peek(parser, position) == '[' {
			position += parse_array_prefix(parser, position, field)
		}
		length := parse_specifier(parser, position, field)
		if length == 0 {
			message := util.rz_str_newf(
				"pf: unknown specifier '%c' at position %d, skipping\n",
				c.int(pf_peek(parser, position)),
				c.int(position - start),
			)
			pf_diagnose(parser, .Error, .Syntax, position, message)
			util.free(rawptr(field.length_ref))
			position += 1
			continue
		}
		position += length

		// Padding has no name.
		if field.type != .Skip && field.type != .Align {
			if name, found := next_name(&names); found {
				set_name(field, name)
			}
		}
		format.nfields += 1
	}
	return true
}

@(export)
rz_pf_parse :: proc "c" (text: cstring) -> ^Pf_Format {
	if text == nil {
		return nil
	}
	format := (^Pf_Format)(util.calloc(1, size_of(Pf_Format)))
	if format == nil {
		return nil
	}
	format.repeat = 1
	format.source = util.rz_str_dup(text)
	parser := Pf_Parser {
		format = format,
		source = string(text),
	}
	if len(parser.source) == 0 {
		return format
	}
	start := parse_header(&parser)
	parser.spec_end = find_spec_end(parser.source, start)
	if !parse_fields(&parser, start) {
		rz_pf_format_free(format)
		return nil
	}
	return format
}

// Releases flags and their names.
pf_free_bitflags :: proc "contextless" (flags: [^]Pf_Bitflag, count: c.int) {
	if flags == nil {
		return
	}
	for index in 0 ..< count {
		util.free(rawptr(flags[index].name))
	}
	util.free(flags)
}

@(export)
rz_pf_format_free :: proc "c" (format: ^Pf_Format) {
	if format == nil {
		return
	}
	for index in 0 ..< format.nfields {
		field := &format.fields[index]
		util.free(rawptr(field.name))
		util.free(rawptr(field.type_name))
		util.free(rawptr(field.length_ref))
		pf_free_bitflags(field.bitflags, field.bitflag_count)
		if field.tlv_spec != nil {
			util.free(rawptr(field.tlv_spec.dispatch_name))
			util.free(field.tlv_spec)
		}
	}
	util.free(format.fields)
	for index in 0 ..< format.nerrors {
		util.free(rawptr(format.errors[index].message))
	}
	util.free(format.errors)
	util.free(rawptr(format.source))
	util.free(format)
}

@(private = "file")
category_name :: proc "contextless" (category: Pf_Error_Category) -> cstring {
	switch category {
	case .Syntax:
		return "syntax"
	case .Semantic:
		return "semantic"
	case .Range:
		return "range"
	case .Deprecated:
		return "deprecated"
	case .Data:
		return "data"
	case .Depth:
		return "depth"
	}
	return "?"
}

// Each error has a line with its message, one with the format string and one
// with a caret below the position.
@(export)
rz_pf_format_errors_to_string :: proc "c" (format: ^Pf_Format) -> cstring {
	if format == nil || format.nerrors == 0 {
		return nil
	}
	buffer := util.rz_strbuf_new("")
	if buffer == nil {
		return nil
	}
	source_length := len(string(format.source))
	for index in 0 ..< format.nerrors {
		error := &format.errors[index]
		message := text_or_empty(error.message)
		util.rz_strbuf_appendf(
			buffer,
			"[%s %s @%d] %s",
			cstring("error") if error.severity == .Error else cstring("warn"),
			category_name(error.category),
			error.pos,
			message,
		)
		text := string(message)
		if len(text) == 0 || text[len(text) - 1] != '\n' {
			util.rz_strbuf_append(buffer, "\n")
		}
		if format.source != nil && error.pos >= 0 && int(error.pos) <= source_length {
			util.rz_strbuf_appendf(buffer, "  %s\n  %*s^\n", format.source, error.pos, cstring(""))
		}
	}
	return cstring(util.rz_strbuf_drain(buffer))
}

@(export)
rz_pf_parse_verbose :: proc "c" (text: cstring) -> ^Pf_Format {
	format := rz_pf_parse(text)
	if format == nil {
		return nil
	}
	if errors := rz_pf_format_errors_to_string(format); errors != nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "pf parse diagnostics:\n%s", errors)
		util.free(rawptr(errors))
	}
	return format
}
