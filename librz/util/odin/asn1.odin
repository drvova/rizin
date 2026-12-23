// SPDX-FileCopyrightText: 2017-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// RzStructuredData is opaque here.
@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_is_printable_limited :: proc(text: cstring, size: c.size_t) -> c.bool ---
	rz_structured_data_new_map :: proc() -> rawptr ---
	rz_structured_data_map_add_array :: proc(parent: rawptr, key: cstring) -> rawptr ---
	rz_structured_data_map_add_string :: proc(parent: rawptr, key, value: cstring) -> c.bool ---
	rz_structured_data_map_add_unsigned :: proc(parent: rawptr, key: cstring, value: u64, hex: c.bool) -> c.bool ---
	rz_structured_data_array_add_map :: proc(parent: rawptr) -> rawptr ---
}

// The values of RZ_ASN1_CLASS_* in rz_asn1.h.
ASN1_Class :: enum u8 {
	Universal   = 0x00,
	Application = 0x40,
	Context     = 0x80,
	Private     = 0xc0,
}

// The values of RZ_ASN1_FORM_* in rz_asn1.h.
ASN1_Form :: enum u8 {
	Primitive   = 0x00,
	Constructed = 0x20,
}

// The values of RZ_ASN1_TAG_* in rz_asn1.h. The names only apply to objects of
// the class Universal. A tag can have any value up to ASN1_TAG_MASK.
ASN1_Tag :: enum u8 {
	End_Of_Contents   = 0x00,
	Boolean           = 0x01,
	Integer           = 0x02,
	Bit_String        = 0x03,
	Octet_String      = 0x04,
	Null              = 0x05,
	Oid               = 0x06,
	Object_Descriptor = 0x07,
	External          = 0x08,
	Real              = 0x09,
	Enumerated        = 0x0a,
	Embedded_Pdv      = 0x0b,
	Utf8_String       = 0x0c,
	Sequence          = 0x10,
	Set               = 0x11,
	Numeric_String    = 0x12,
	Printable_String  = 0x13,
	T61_String        = 0x14,
	Videotex_String   = 0x15,
	Ia5_String        = 0x16,
	Utc_Time          = 0x17,
	Generalized_Time  = 0x18,
	Graphic_String    = 0x19,
	Visible_String    = 0x1a,
	General_String    = 0x1b,
	Universal_String  = 0x1c,
	Bmp_String        = 0x1e,
}

ASN1_CLASS_MASK :: 0xc0
ASN1_FORM_MASK :: 0x20
ASN1_TAG_MASK :: 0x1f

// Set in the first length octet if it holds the number of further length octets,
// or 0 for an indefinite length.
ASN1_LONG_LENGTH :: 0x80

// Mirrors RzASN1List in rz_asn1.h.
ASN1_List :: struct {
	length:  u32,
	objects: [^]^ASN1_Object,
}

// Mirrors RzASN1Binary in rz_asn1.h.
ASN1_Binary :: struct {
	length: u32,
	binary: [^]u8,
}

// Mirrors RzASN1Object in rz_asn1.h.
ASN1_Object :: struct {
	class:      ASN1_Class,
	form:       ASN1_Form,
	tag:        ASN1_Tag,
	// Content of the object, a part of the parsed buffer.
	sector:     [^]u8,
	length:     u32,
	// Position of the header in the buffer.
	offset:     u64,
	// Size with the header.
	total_size: u64,
	list:       ASN1_List,
}

// test_rz_asn1_layout checks the C side of the same layouts.
#assert(offset_of(ASN1_List, objects) == size_of(rawptr))
#assert(size_of(ASN1_List) == 2 * size_of(rawptr))
#assert(offset_of(ASN1_Binary, binary) == size_of(rawptr))
#assert(size_of(ASN1_Binary) == 2 * size_of(rawptr))
#assert(offset_of(ASN1_Object, form) == 1)
#assert(offset_of(ASN1_Object, tag) == 2)
#assert(offset_of(ASN1_Object, sector) == size_of(rawptr))
#assert(offset_of(ASN1_Object, length) == 2 * size_of(rawptr))
#assert(offset_of(ASN1_Object, total_size) == offset_of(ASN1_Object, offset) + 8)
#assert(offset_of(ASN1_Object, list) == offset_of(ASN1_Object, offset) + 16)

// Objects which are nested deeper have no children, so that malformed input
// can't exhaust the stack. The JSON output can represent this depth.
ASN1_MAX_NESTING :: 64

ASN1_INDEFINITE_HEADER_SIZE :: 2

// Bytes at the end of the input which are not searched for the end of an object.
ASN1_INDEFINITE_TAIL_SIZE :: 3

ASN1_END_OF_CONTENTS_SIZE :: 2

// Find the length of the content of an object with indefinite length, including
// the octets which end it. The result can exceed the length of the content.
//
// This is a heuristic, which assumes that the content starts with a header and
// searches bytes and not objects. Indefinite objects can be nested as deep as
// the input is long, so the search is not recursive.
@(private = "file")
indefinite_length :: proc "contextless" (content: []u8) -> int {
	if len(content) < ASN1_INDEFINITE_TAIL_SIZE {
		return 0
	}
	depth := 0
	next := ASN1_INDEFINITE_HEADER_SIZE
	end := len(content) - ASN1_INDEFINITE_TAIL_SIZE
	// The checks of next against end keep all indexes in bounds.
	#no_bounds_check for {
		if next < end && (content[next] != 0 || content[next + 1] != 0) {
			if content[next] != ASN1_LONG_LENGTH || content[next - 1] & ASN1_FORM_MASK == 0 {
				next += 1
				continue
			}
			next -= 1
			if end - next >= ASN1_INDEFINITE_TAIL_SIZE {
				next += ASN1_INDEFINITE_HEADER_SIZE
				end -= ASN1_INDEFINITE_TAIL_SIZE
				depth += 1
				continue
			}
		}
		if depth == 0 {
			return next + ASN1_END_OF_CONTENTS_SIZE
		}
		// The byte after the end of a nested object is not checked.
		next += ASN1_END_OF_CONTENTS_SIZE + 1
		end += ASN1_INDEFINITE_TAIL_SIZE
		depth -= 1
	}
}

// Parse the header at the start of input, which is at offset in the buffer. An
// object without content is only valid if it is followed by another byte.
@(private = "file")
parse_header :: proc "contextless" (input: []u8, offset: u64) -> (object: ASN1_Object, ok: bool) {
	if len(input) < 2 {
		return
	}
	content := input[2:]
	length := u64(input[1])
	if length & ASN1_LONG_LENGTH != 0 {
		octets := int(length &~ ASN1_LONG_LENGTH)
		if octets != 0 && octets < len(content) {
			length = 0
			for octet in content[:octets] {
				length = length << 8 | u64(octet)
				if length > u64(len(content) - octets) {
					return
				}
			}
			content = content[octets:]
		} else {
			length = u64(indefinite_length(content))
		}
	}
	if length > u64(len(content)) || len(content) == 0 {
		return
	}
	object = {
		class      = ASN1_Class(input[0] & ASN1_CLASS_MASK),
		form       = ASN1_Form(input[0] & ASN1_FORM_MASK),
		tag        = ASN1_Tag(input[0] & ASN1_TAG_MASK),
		sector     = raw_data(content),
		length     = u32(length),
		offset     = offset,
		total_size = u64(len(input) - len(content)) + length,
	}
	if object.tag == .Bit_String && content[0] == 0 && length > 0 {
		// Skip the number of unused bits.
		object.sector = object.sector[1:]
		object.length -= 1
	}
	return object, true
}

@(private = "file")
new_object :: proc "contextless" (header: ASN1_Object) -> ^ASN1_Object {
	object := (^ASN1_Object)(malloc(size_of(ASN1_Object)))
	if object != nil {
		object^ = header
	}
	return object
}

@(private = "file")
count_objects :: proc "contextless" (content: []u8) -> (count: u32) {
	rest := content
	for len(rest) > 0 {
		header := parse_header(rest, 0) or_break
		rest = rest[header.total_size:]
		count += 1
	}
	return
}

@(private = "file")
parse_object :: proc "contextless" (input: []u8, offset: u64, depth: int) -> ^ASN1_Object {
	header, ok := parse_header(input, offset)
	if !ok {
		return nil
	}
	object := new_object(header)
	if object == nil || depth == ASN1_MAX_NESTING - 1 {
		return object
	}
	if object.form != .Constructed && object.tag != .Bit_String && object.tag != .Octet_String {
		return object
	}
	content := object.sector[:object.length]
	count := count_objects(content)
	if count == 0 {
		return object
	}
	object.list.objects = ([^]^ASN1_Object)(calloc(c.size_t(count), size_of(^ASN1_Object)))
	if object.list.objects == nil {
		free(object)
		return nil
	}
	object.list.length = count
	content_offset := offset + u64(uintptr(object.sector) - uintptr(raw_data(input)))
	position: u64
	for &child in object.list.objects[:count] {
		child = parse_object(content[position:], content_offset + position, depth + 1)
		if child == nil {
			break
		}
		position += child.total_size
	}
	return object
}

// Parse only the header of the DER or BER object at the start of buffer.
@(export)
rz_asn1_object_parse_header :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_Object {
	if !precondition(buffer != nil && length > 0) {
		return nil
	}
	header, ok := parse_header(buffer[:length], 0)
	return new_object(header) if ok else nil
}

// Parse the DER or BER object at the start of buffer, which has to outlive the
// result. At most ASN1_MAX_NESTING levels of objects are parsed. The content of
// an object on the last level is not parsed, so its list is empty.
@(export)
rz_asn1_object_parse :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_Object {
	if !precondition(buffer != nil && length > 0) {
		return nil
	}
	return parse_object(buffer[:length], 0, 0)
}

@(export)
rz_asn1_object_free :: proc "c" (object: ^ASN1_Object) {
	if object == nil {
		return
	}
	if object.list.objects != nil {
		for child in object.list.objects[:object.list.length] {
			rz_asn1_object_free(child)
		}
		free(object.list.objects)
	}
	free(object)
}

// Returns a copy of buffer, or nil if it is empty.
@(export)
rz_asn1_binary_parse :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_Binary {
	if buffer == nil || length == 0 {
		return nil
	}
	copied := ([^]u8)(malloc(c.size_t(length)))
	if copied == nil {
		return nil
	}
	binary := (^ASN1_Binary)(malloc(size_of(ASN1_Binary)))
	if binary == nil {
		free(copied)
		return nil
	}
	intrinsics.mem_copy_non_overlapping(copied, buffer, int(length))
	binary^ = {
		length = length,
		binary = copied,
	}
	return binary
}

@(export)
rz_asn1_binary_free :: proc "c" (binary: ^ASN1_Binary) {
	if binary != nil {
		free(binary.binary)
		free(binary)
	}
}

@(private = "file", rodata)
tag_names := [ASN1_TAG_MASK + 1]cstring {
	ASN1_Tag.End_Of_Contents   = "EOC",
	ASN1_Tag.Boolean           = "BOOLEAN",
	ASN1_Tag.Integer           = "INTEGER",
	ASN1_Tag.Bit_String        = "BIT_STRING",
	ASN1_Tag.Octet_String      = "OCTET_STRING",
	ASN1_Tag.Null              = "NULL",
	ASN1_Tag.Oid               = "OBJECT_IDENTIFIER",
	ASN1_Tag.Object_Descriptor = "OBJECT_DESCRIPTOR",
	ASN1_Tag.External          = "EXTERNAL",
	ASN1_Tag.Real              = "REAL",
	ASN1_Tag.Enumerated        = "ENUMERATED",
	ASN1_Tag.Embedded_Pdv      = "EMBEDDED_PDV",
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

// Room for the longest name which is made of a class and a tag.
@(private = "file")
Name_Buffer :: [32]u8

// Returns the name of the type, which may be stored in buffer.
@(private = "file")
type_name :: proc "contextless" (object: ^ASN1_Object, buffer: ^Name_Buffer) -> cstring {
	format: cstring = "Universal_%u"
	switch object.class {
	case .Universal:
		// An object which was not parsed can have any tag.
		if tag := int(object.tag); tag < len(tag_names) && rawptr(tag_names[tag]) != nil {
			return tag_names[tag]
		}
	case .Application:
		format = "Application_%u"
	case .Context:
		format = "Context [%u]"
	case .Private:
		format = "Private_%u"
	case:
		return ""
	}
	snprintf(raw_data(buffer), size_of(buffer^), format, c.uint(object.tag))
	return cstring(raw_data(buffer))
}

@(private = "file")
Hexdump_Printer :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String

// Returns the value of a universal object with a type that both output formats
// print in the same way, otherwise nil.
@(private = "file")
common_value :: proc "contextless" (object: ^ASN1_Object) -> ^ASN1_String {
	#partial switch object.tag {
	case .Boolean:
		if object.sector != nil {
			return asn1_constant_string("true" if object.sector[0] != 0 else "false")
		}
	case .Oid:
		return rz_asn1_stringify_oid(object.sector, object.length)
	case .Utf8_String,
	     .Numeric_String,
	     .Printable_String,
	     .T61_String,
	     .Videotex_String,
	     .Ia5_String,
	     .Graphic_String,
	     .Visible_String,
	     .Universal_String,
	     .Bmp_String:
		return rz_asn1_stringify_string(object.sector, object.length)
	case .Utc_Time:
		return rz_asn1_stringify_utctime(object.sector, object.length)
	case .Generalized_Time:
		return rz_asn1_stringify_time(object.sector, object.length)
	}
	return nil
}

// Returns the value of an object whose type has no own representation, or whose
// content is not valid for its type.
@(private = "file")
fallback_value :: proc "contextless" (object: ^ASN1_Object, hexdump: Hexdump_Printer) -> ^ASN1_String {
	if object.list.objects != nil {
		return nil
	}
	if rz_str_is_printable_limited(cstring(object.sector), c.size_t(object.length)) {
		return rz_asn1_stringify_string(object.sector, object.length)
	}
	return hexdump(object.sector, object.length)
}

@(private = "file")
text_of :: proc "contextless" (value: ^ASN1_String) -> cstring {
	return value.string if value != nil else ""
}

// Hexdump whose rows after the first one are aligned to the value column of
// rz_asn1_to_string().
@(private = "file")
padded_hexdump :: proc "c" (buffer: [^]u8, length: u32) -> ^ASN1_String {
	PADDING :: "                                        : "
	// Two digits and a space per byte, and the readable characters between bars.
	ROW_SIZE :: ASN1_HEXDUMP_COLUMNS * 4 + 2

	if buffer == nil || length == 0 {
		return nil
	}
	rows := (u64(length) + ASN1_HEXDUMP_COLUMNS - 1) / ASN1_HEXDUMP_COLUMNS
	size := rows * (ROW_SIZE + 1 + len(PADDING)) - len(PADDING)
	if size > u64(max(c.size_t)) {
		return nil
	}
	text := ([^]u8)(malloc(c.size_t(size)))
	if text == nil {
		return nil
	}
	position: c.size_t
	for rest := buffer[:length]; len(rest) > 0; {
		count := min(len(rest), ASN1_HEXDUMP_COLUMNS)
		if position != 0 {
			text[position] = '\n'
			intrinsics.mem_copy_non_overlapping(text[position + 1:], raw_data(string(PADDING)), len(PADDING))
			position += 1 + len(PADDING)
		}
		row := text[position:][:ROW_SIZE]
		readable := row[ASN1_HEXDUMP_COLUMNS * 3 + 1:]
		for &character in row {
			character = ' '
		}
		for value, i in rest[:count] {
			row[i * 3] = ASN1_HEX_DIGITS[value >> 4]
			row[i * 3 + 1] = ASN1_HEX_DIGITS[value & 0xf]
			readable[i] = value if value >= ' ' && value <= '~' else '.'
		}
		row[ASN1_HEXDUMP_COLUMNS * 3] = '|'
		row[ROW_SIZE - 1] = '|'
		position += ROW_SIZE
		rest = rest[count:]
	}
	text[position] = 0
	return asn1_owned_string(text, u32(size))
}

@(private = "file")
append_object :: proc "contextless" (object: ^ASN1_Object, depth: c.int, buffer: ^String_Buffer) {
	// Integers and bit strings with less bytes are printed without a hexdump.
	SHORT_LENGTH :: 16

	if object == nil {
		return
	}
	value: ^ASN1_String
	hex: [SHORT_LENGTH * 2]u8
	if object.class == .Universal {
		#partial switch object.tag {
		case .Bit_String, .Integer:
			if object.tag == .Bit_String && object.list.objects != nil {
				break
			}
			if object.length >= SHORT_LENGTH {
				value = padded_hexdump(object.sector, object.length)
			} else if object.sector != nil {
				for byte, i in object.sector[:object.length] {
					hex[i * 2] = ASN1_HEX_DIGITS[byte >> 4]
					hex[i * 2 + 1] = ASN1_HEX_DIGITS[byte & 0xf]
				}
			}
		case .Real:
			value = padded_hexdump(object.sector, object.length)
		case:
			value = common_value(object)
		}
	}
	text := cstring(raw_data(&hex))
	if hex[0] == 0 {
		if value == nil {
			value = fallback_value(object, padded_hexdump)
		}
		text = text_of(value)
	}
	name: Name_Buffer = ---
	rz_strbuf_appendf(
		buffer,
		"%4lld  %4u:%2d: %s %-20s: %s\n",
		c.longlong(object.offset),
		object.length,
		depth,
		cstring("prim" if object.form == .Primitive else "cons"),
		type_name(object, &name),
		text,
	)
	rz_asn1_string_free(value)
	if object.list.objects != nil {
		for child in object.list.objects[:object.list.length] {
			append_object(child, depth + 1, buffer)
		}
	}
}

// Returns one line per object, which the caller releases with free().
@(export)
rz_asn1_to_string :: proc "c" (object: ^ASN1_Object) -> [^]u8 {
	if object == nil {
		return nil
	}
	buffer := rz_strbuf_new("")
	if buffer == nil {
		return nil
	}
	append_object(object, 0, buffer)
	return rz_strbuf_drain(buffer)
}

@(private = "file")
fill_structure :: proc "contextless" (object: ^ASN1_Object, parent: rawptr, simplified: bool) {
	// Integers and bit strings with less bytes are printed without a hexdump.
	SHORT_LENGTH :: 20

	if object == nil || parent == nil {
		return
	}
	value: ^ASN1_String
	if object.class == .Universal {
		#partial switch object.tag {
		case .Integer:
			if object.length < SHORT_LENGTH {
				value = rz_asn1_stringify_integer(object.sector, object.length)
			} else {
				value = rz_asn1_stringify_bytes(object.sector, object.length)
			}
		case .Bit_String:
			if object.list.objects != nil {
				break
			}
			if object.length < SHORT_LENGTH {
				value = rz_asn1_stringify_bits(object.sector, object.length)
			} else {
				value = rz_asn1_stringify_bytes(object.sector, object.length)
			}
		case .Real:
			value = rz_asn1_stringify_bytes(object.sector, object.length)
		case:
			value = common_value(object)
		}
	}
	if value == nil {
		value = fallback_value(object, rz_asn1_stringify_bytes)
	}
	defer rz_asn1_string_free(value)

	if !simplified {
		rz_structured_data_map_add_unsigned(parent, "offset", object.offset, true)
		rz_structured_data_map_add_unsigned(parent, "length", u64(object.length), false)
		rz_structured_data_map_add_string(parent, "form", "prim" if object.form == .Primitive else "cons")
	}
	name: Name_Buffer = ---
	rz_structured_data_map_add_string(parent, "type", type_name(object, &name))

	if object.list.objects == nil {
		if text := text_of(value); ([^]u8)(text)[0] != 0 {
			rz_structured_data_map_add_string(parent, "value", text)
		}
		return
	}
	children := rz_structured_data_map_add_array(parent, "value")
	for child in object.list.objects[:object.list.length] {
		fill_structure(child, rz_structured_data_array_add_map(children), simplified)
	}
}

// Returns an RzStructuredData map. The position, length and form of the objects
// are omitted if simplified is set.
@(export)
rz_asn1_to_structure :: proc "c" (object: ^ASN1_Object, simplified: c.bool) -> rawptr {
	if object == nil {
		return nil
	}
	root := rz_structured_data_new_map()
	if root != nil {
		fill_structure(object, root, simplified)
	}
	return root
}
