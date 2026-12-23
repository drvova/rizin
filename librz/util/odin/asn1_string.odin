// SPDX-FileCopyrightText: 2017-2018 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2017-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Mirrors ASN1OidListEntry in asn1_oids.h.
@(private = "file")
Known_Oid :: struct {
	oid:    cstring,
	length: c.size_t,
	name:   cstring,
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_trim_tail :: proc(text: [^]u8) -> [^]u8 ---
	// The table in asn1_oids.c, declared as its first element.
	rz_asn1_known_oids: Known_Oid
	rz_asn1_known_oids_count: c.size_t
}

// Mirrors RzASN1String in rz_asn1.h. The length usually includes the NUL.
ASN1_String :: struct {
	length:    u32,
	string:    cstring,
	// Whether rz_asn1_string_free() releases the string.
	allocated: c.bool,
}

// test_rz_asn1_layout checks the C side of the same layout.
#assert(offset_of(ASN1_String, string) == size_of(rawptr))
#assert(offset_of(ASN1_String, allocated) == 2 * size_of(rawptr))
#assert(size_of(ASN1_String) == 3 * size_of(rawptr))

@(rodata)
ASN1_HEX_DIGITS := [16]u8{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'}

ASN1_HEXDUMP_COLUMNS :: 16

// Conversion of an OID stops at the first arc which ends at or after this
// length.
ASN1_OID_LENGTH :: 64

// Wrap text, which is released if that fails or if length is 0.
asn1_owned_string :: proc "contextless" (text: [^]u8, length: u32) -> ^ASN1_String {
	wrapped := rz_asn1_string_parse(cstring(text), true, length)
	if wrapped == nil {
		free(text)
	}
	return wrapped
}

asn1_constant_string :: proc "contextless" (text: cstring) -> ^ASN1_String {
	return rz_asn1_string_parse(text, false, u32(len(text)) + 1)
}

// Wrap text, or return nil if it is nil or if length is 0.
@(export)
rz_asn1_string_parse :: proc "c" (text: cstring, allocated: c.bool, length: u32) -> ^ASN1_String {
	if rawptr(text) == nil || length == 0 {
		return nil
	}
	wrapped := (^ASN1_String)(malloc(size_of(ASN1_String)))
	if wrapped != nil {
		wrapped^ = {
			length    = length,
			string    = text,
			allocated = allocated,
		}
	}
	return wrapped
}

@(export)
rz_asn1_string_free :: proc "c" (text: ^ASN1_String) {
	if text == nil {
		return
	}
	if text.allocated {
		free(rawptr(text.string))
	}
	free(text)
}

@(private = "file")
readable :: #force_inline proc "contextless" (character: u8) -> u8 {
	return character if character >= ' ' && character <= '~' else '.'
}

// Returns buffer up to the first NUL with other characters than printable ASCII
// replaced, or nil if that is empty. Its length does not include the NUL.
@(export)
rz_asn1_stringify_string :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	if buffer == nil || length == 0 {
		return nil
	}
	text := ([^]u8)(rz_str_ndup(buffer, int(length)))
	if text == nil {
		return nil
	}
	characters := text[:strlen(cstring(text))]
	for &character in characters {
		character = readable(character)
	}
	return asn1_owned_string(text, u32(len(characters)))
}

// Format a year and the digits MMDDhhmmss, which are not checked.
@(private = "file")
format_time :: proc "contextless" (year: [4]u8, digits: [^]u8) -> ^ASN1_String {
	SIZE :: len("DD/MM/YYYY hh:mm:ss GMT") + 1

	text := (^[SIZE]u8)(malloc(SIZE))
	if text == nil {
		return nil
	}
	d := (^[10]u8)(digits)
	y := year
	text^ = {
		d[2], d[3], '/', d[0], d[1], '/', y[0], y[1], y[2], y[3], ' ',
		d[4], d[5], ':', d[6], d[7], ':', d[8], d[9], ' ', 'G', 'M', 'T', 0,
	}
	return asn1_owned_string(raw_data(text), SIZE)
}

// Format YYMMDDhhmmssZ. The years start at 1950.
@(export)
rz_asn1_stringify_utctime :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	if buffer == nil || length != len("YYMMDDhhmmssZ") || buffer[length - 1] != 'Z' {
		return nil
	}
	century := [2]u8{'2', '0'} if buffer[0] < '5' else [2]u8{'1', '9'}
	return format_time({century[0], century[1], buffer[0], buffer[1]}, buffer[2:])
}

// Format YYYYMMDDhhmmssZ.
@(export)
rz_asn1_stringify_time :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	if buffer == nil || length != len("YYYYMMDDhhmmssZ") || buffer[length - 1] != 'Z' {
		return nil
	}
	return format_time({buffer[0], buffer[1], buffer[2], buffer[3]}, buffer[4:])
}

// Format a bit string which starts with the number of unused bits, beginning
// with the last bit. Existing output relies on a shift by one bit: the first bit
// is omitted and the last of the unused bits is printed. Without unused bits,
// the string starts with a NUL.
@(export)
rz_asn1_stringify_bits :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	MAX_UNUSED_BITS :: 7

	if buffer == nil || length == 0 || buffer[0] > MAX_UNUSED_BITS {
		return nil
	}
	unused := u64(buffer[0])
	bit_count := u64(length - 1) * 8
	if unused > bit_count {
		return nil
	}
	size := bit_count - unused + 1
	if size > u64(max(u32)) {
		return nil
	}
	text := ([^]u8)(malloc(c.size_t(size)))
	if text == nil {
		return nil
	}
	text[0] = 0
	end := int(size)
	for value in buffer[1:length] {
		end -= 8
		if end >= 0 {
			digits := (^[8]u8)(text[end:])
			for &digit, bit in digits {
				digit = '0' + (value >> u8(bit)) & 1
			}
		} else {
			for bit in -end ..< 8 {
				text[end + bit] = '0' + (value >> u8(bit)) & 1
			}
		}
	}
	text[size - 1] = 0
	return asn1_owned_string(text, u32(size))
}

@(export)
rz_asn1_stringify_boolean :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	if buffer == nil || length != 1 || (buffer[0] != 0 && buffer[0] != 0xff) {
		return nil
	}
	return asn1_constant_string("true" if buffer[0] != 0 else "false")
}

// Returns the bytes in hexadecimal, separated by colons, or nil if there are
// none or if the string is too long for ASN1_String.
@(export)
rz_asn1_stringify_integer :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	size := u64(length) * 3
	if buffer == nil || length == 0 || size > u64(max(u32)) {
		return nil
	}
	text := ([^]u8)(malloc(c.size_t(size)))
	if text == nil {
		return nil
	}
	for value, i in buffer[:length] {
		digits := text[i * 3:]
		digits[0] = ASN1_HEX_DIGITS[value >> 4]
		digits[1] = ASN1_HEX_DIGITS[value & 0xf]
		digits[2] = ':'
	}
	text[size - 1] = 0
	return asn1_owned_string(text, u32(size))
}

// Returns a hexdump, or nil if there are no bytes or if the string is too long
// for ASN1_String. The length is the one before trailing whitespace is removed.
@(export)
rz_asn1_stringify_bytes :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	// Two digits and a space per byte, the readable characters and a newline.
	ROW_SIZE :: ASN1_HEXDUMP_COLUMNS * 4 + 1

	rows := (u64(length) + ASN1_HEXDUMP_COLUMNS - 1) / ASN1_HEXDUMP_COLUMNS
	size := rows * ROW_SIZE
	if buffer == nil || length == 0 || size > u64(max(u32)) {
		return nil
	}
	text := ([^]u8)(malloc(c.size_t(size)))
	if text == nil {
		return nil
	}
	input := buffer[:length]
	for row in 0 ..< int(rows) {
		line := (^[ROW_SIZE]u8)(text[row * ROW_SIZE:])
		line^ = ' '
		start := row * ASN1_HEXDUMP_COLUMNS
		for value, i in input[start:min(start + ASN1_HEXDUMP_COLUMNS, len(input))] {
			line[i * 3] = ASN1_HEX_DIGITS[value >> 4]
			line[i * 3 + 1] = ASN1_HEX_DIGITS[value & 0xf]
			line[ASN1_HEXDUMP_COLUMNS * 3 + i] = readable(value)
		}
		line[ROW_SIZE - 1] = '\n'
	}
	text[size - 1] = 0
	return asn1_owned_string(rz_str_trim_tail(text), u32(size))
}

// Longest string of decode_oid(): one byte less than ASN1_OID_LENGTH, a dot and
// an arc of 64 bits.
@(private = "file")
Decoded_Oid :: [ASN1_OID_LENGTH + 20]u8

@(private = "file")
append_arc :: proc "contextless" (decoded: ^Decoded_Oid, length: int, arc: u64) -> int {
	digits: [20]u8 = ---
	first := len(digits)
	rest := arc
	for {
		first -= 1
		digits[first] = '0' + u8(rest % 10)
		rest /= 10
		if rest == 0 {
			break
		}
	}
	return length + copy(decoded[length:], digits[first:])
}

// Convert an OID to the dotted notation. Fails if the last arc is incomplete or
// if an arc needs more than 64 bits.
@(private = "file")
decode_oid :: proc "contextless" (input: []u8, decoded: ^Decoded_Oid) -> (length: int, ok: bool) {
	arc: u64
	complete := true
	for value in input {
		if length >= ASN1_OID_LENGTH {
			break
		}
		if arc > max(u64) >> 7 {
			return 0, false
		}
		arc = arc << 7 | u64(value & 0x7f)
		complete = value & 0x80 == 0
		if !complete {
			continue
		}
		if length == 0 {
			// The first two arcs are combined. The first one is at most 2, and
			// only then the second one can exceed 39.
			first := min(arc / 40, 2)
			length = append_arc(decoded, 0, first)
			arc -= first * 40
		}
		decoded[length] = '.'
		length = append_arc(decoded, length + 1, arc)
		arc = 0
	}
	return length, complete
}

// Returns the known OID which has the most arcs in common with the start of
// decoded, or nil if none consists of its first arcs.
@(private = "file")
find_known_oid :: proc "contextless" (decoded: string) -> (match: ^Known_Oid) {
	for &known in ([^]Known_Oid)(&rz_asn1_known_oids)[:rz_asn1_known_oids_count] {
		length := int(known.length)
		if length > len(decoded) || (match != nil && length < int(match.length)) {
			continue
		}
		if length < len(decoded) && decoded[length] != '.' {
			continue
		}
		if memcmp(rawptr(known.oid), raw_data(decoded), known.length) != 0 {
			continue
		}
		match = &known
		if length == len(decoded) {
			break
		}
	}
	return
}

// A known OID is printed as its name followed by the numbers, for example
// "commonName (2.5.4.3)". If only its first arcs are known, the other ones are
// appended to the name, separated by '/'. Returns nil if the OID is malformed.
@(export)
rz_asn1_stringify_oid :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	if buffer == nil || length == 0 {
		return nil
	}
	storage: Decoded_Oid = ---
	decoded_length, ok := decode_oid(buffer[:length], &storage)
	if !ok {
		return nil
	}
	decoded := storage[:decoded_length]
	name: string
	unknown_arcs: []u8
	size := len(decoded) + 1
	match := find_known_oid(string(decoded))
	if match != nil {
		name = string(match.name)
		unknown_arcs = decoded[match.length:]
		size += len(name) + len(unknown_arcs) + len(" ()")
	}
	text := ([^]u8)(malloc(c.size_t(size)))
	if text == nil {
		return nil
	}
	output := text[:size]
	if match != nil {
		output = output[copy(output, name):]
		for character, i in unknown_arcs {
			output[i] = '/' if character == '.' else character
		}
		output = output[len(unknown_arcs):]
		output = output[copy(output, " ("):]
	}
	output = output[copy(output, decoded):]
	if match != nil {
		output[0] = ')'
		output = output[1:]
	}
	output[0] = 0
	return asn1_owned_string(text, u32(size))
}

@(private = "file", rodata)
tag_names := [ASN1_TAG_MASK + 1]cstring {
	ASN1_Tag.End_Of_Contents   = "EOC",
	ASN1_Tag.Boolean           = "BOOLEAN",
	ASN1_Tag.Integer           = "INTEGER",
	ASN1_Tag.Bit_String        = "BIT STRING",
	ASN1_Tag.Octet_String      = "OCTET STRING",
	ASN1_Tag.Null              = "NULL",
	ASN1_Tag.Oid               = "OBJECT IDENTIFIER",
	ASN1_Tag.Object_Descriptor = "ObjectDescriptor",
	ASN1_Tag.External          = "EXTERNAL",
	ASN1_Tag.Real              = "REAL",
	ASN1_Tag.Enumerated        = "ENUMERATED",
	ASN1_Tag.Embedded_Pdv      = "EMBEDDED PDV",
	ASN1_Tag.Utf8_String       = "UTF8String",
	ASN1_Tag.Sequence          = "SEQUENCE",
	ASN1_Tag.Set               = "SET",
	ASN1_Tag.Numeric_String    = "NumericString",
	ASN1_Tag.Printable_String  = "PrintableString",
	ASN1_Tag.T61_String        = "TeletexString",
	ASN1_Tag.Videotex_String   = "VideotexString",
	ASN1_Tag.Ia5_String        = "IA5String",
	ASN1_Tag.Utc_Time          = "UTCTime",
	ASN1_Tag.Generalized_Time  = "GeneralizedTime",
	ASN1_Tag.Graphic_String    = "GraphicString",
	ASN1_Tag.Visible_String    = "VisibleString",
	ASN1_Tag.General_String    = "GeneralString",
	ASN1_Tag.Universal_String  = "UniversalString",
	ASN1_Tag.Bmp_String        = "BMPString",
}

// Returns the name of the tag, regardless of the class.
@(export)
asn1_stringify_tag :: proc "c" (object: ^ASN1_Object) -> ^ASN1_String {
	if object == nil {
		return nil
	}
	if tag := int(object.tag); tag < len(tag_names) && rawptr(tag_names[tag]) != nil {
		return asn1_constant_string(tag_names[tag])
	}
	return asn1_constant_string("Unknown tag")
}

// Returns the content in the format for its tag, regardless of the class, or nil
// if the tag has none.
@(export)
asn1_stringify_sector :: proc "c" (object: ^ASN1_Object) -> ^ASN1_String {
	if object == nil {
		return nil
	}
	#partial switch object.tag {
	case .Boolean:
		return asn1_constant_string("true" if object.sector[0] != 0 else "false")
	case .Real, .Integer:
		if object.length < 16 {
			return rz_asn1_stringify_integer(object.sector, object.length)
		}
		return rz_asn1_stringify_bytes(object.sector, object.length)
	case .Bit_String:
		if object.length < 20 {
			return rz_asn1_stringify_bits(object.sector, object.length)
		}
		return rz_asn1_stringify_bytes(object.sector, object.length)
	case .Octet_String:
		return rz_asn1_stringify_bytes(object.sector, object.length)
	case .Oid:
		return rz_asn1_stringify_oid(object.sector, object.length)
	case .Utf8_String, .Numeric_String, .Printable_String, .Ia5_String, .Visible_String:
		return rz_asn1_stringify_string(object.sector, object.length)
	case .Utc_Time:
		return rz_asn1_stringify_utctime(object.sector, object.length)
	case .Generalized_Time:
		return rz_asn1_stringify_time(object.sector, object.length)
	}
	return nil
}
