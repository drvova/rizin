// SPDX-FileCopyrightText: 2021 keegan
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The table in axml_resources.h, declared as its first element.
@(private = "file")
foreign _ {
	ANDROID_ATTRIBUTE_NAMES: cstring
	ANDROID_ATTRIBUTE_NAMES_SIZE: c.size_t
}

// Resource of the first attribute name.
@(private = "file")
FIRST_ATTRIBUTE :: 0x1010000

// Index of a string which does not exist.
@(private = "file")
NO_STRING :: u32le(max(u32))

@(private = "file")
Chunk_Type :: enum u16le {
	String_Pool     = 0x0001,
	XML             = 0x0003,
	Start_Namespace = 0x0100,
	End_Namespace   = 0x0101,
	Start_Element   = 0x0102,
	End_Element     = 0x0103,
	Resource_Map    = 0x0180,
}

@(private = "file")
Value_Type :: enum u8 {
	Null      = 0x00,
	Reference = 0x01,
	String    = 0x03,
	Float     = 0x04,
	Decimal   = 0x10,
	Hex       = 0x11,
	Bool      = 0x12,
}

// The following structures are read from the file.

@(private = "file")
Chunk_Header :: struct #packed {
	type:        Chunk_Type,
	header_size: u16le,
	// Includes the header.
	size:        u32le,
}

@(private = "file")
String_Pool_Flags :: bit_set[enum {
	UTF8 = 8,
};u32le]

// Followed by the offsets of the strings.
@(private = "file")
String_Pool_Header :: struct #packed {
	string_count:   u32le,
	style_count:    u32le,
	flags:          String_Pool_Flags,
	strings_offset: u32le,
	styles_offset:  u32le,
}

@(private = "file")
Attribute :: struct #packed {
	namespace:    u32le,
	name:         u32le,
	raw_value:    u32le,
	value_size:   u16le,
	value_unused: u8,
	value_type:   Value_Type,
	value:        u32le,
}

// Start and end of an element begin with this.
@(private = "file")
Element :: struct #packed {
	line:      u32le,
	comment:   u32le,
	namespace: u32le,
	name:      u32le,
}

// Followed by the attributes.
@(private = "file")
Start_Element :: struct #packed {
	using element:   Element,
	flags:           u32le,
	attribute_count: u16le,
	unused:          [3]u16le,
}

@(private = "file")
Namespace :: struct #packed {
	line:    u32le,
	comment: u32le,
	prefix:  u32le,
	uri:     u32le,
}

#assert(size_of(Chunk_Header) == 8)
#assert(size_of(String_Pool_Header) == 20)
#assert(size_of(Attribute) == 20)
#assert(size_of(Element) == 16)
#assert(size_of(Start_Element) == 28)
#assert(size_of(Namespace) == 16)

@(private = "file")
Document :: struct {
	data:           []u8,
	// nil until the string pool is found.
	pool:           ^String_Pool_Header,
	string_offsets: [][4]u8,
	namespace:      ^Namespace,
	resource_map:   [][4]u8,
	depth:          int,
	output:         ^String_Buffer,
}

// A string which is a part of the document, constant, or stored in heap.
@(private = "file")
Text :: struct {
	bytes: []u8,
	heap:  rawptr,
}

// Printed for strings which can't be read, like printf() does for NULL.
@(private = "file")
MISSING :: "(null)"

@(private = "file")
constant_text :: proc "contextless" (text: string) -> Text {
	return {bytes = transmute([]u8)text}
}

@(private = "file")
heap_text :: proc "contextless" (text: cstring) -> Text {
	if text == nil {
		return constant_text(MISSING)
	}
	return {bytes = ([^]u8)(text)[:strlen(text)], heap = rawptr(text)}
}

@(private = "file")
append_text :: #force_inline proc "contextless" (output: ^String_Buffer, text: Text) {
	// An empty string constant has no address, which rz_strbuf_append_n() rejects.
	if len(text.bytes) != 0 {
		rz_strbuf_append_n(output, raw_data(text.bytes), len(text.bytes))
	}
}

// View size bytes at offset as a structure, which must not need an alignment.
// Returns nil if they are not inside of data.
@(private = "file")
view :: #force_inline proc "contextless" (data: []u8, offset: int, $T: typeid) -> ^T where align_of(T) == 1 {
	if len(data) - offset < size_of(T) {
		return nil
	}
	return (^T)(raw_data(data[offset:]))
}

// View as many elements as fit in data.
@(private = "file")
view_array :: #force_inline proc "contextless" (data: []u8, $T: typeid) -> []T where align_of(T) == 1 {
	return ([^]T)(raw_data(data))[:len(data) / size_of(T)]
}

@(private = "file")
load_u32 :: #force_inline proc "contextless" (bytes: [4]u8) -> u32 {
	return u32(transmute(u32le)bytes)
}

// Bytes which must follow a string.
@(private = "file")
STRING_TRAILER :: 5

@(private = "file")
utf8_string :: proc "contextless" (data: []u8, start: int) -> Text {
	position := start
	length: int
	// The length in UTF-16 code units, which is not needed, and the one in bytes.
	for _ in 0 ..< 2 {
		if position > len(data) - 2 {
			return constant_text(MISSING)
		}
		length = int(data[position])
		position += 1
		if length & 0x80 != 0 {
			length = (length & 0x7f) << 8 | int(data[position])
			position += 1
		}
	}
	if length == 0 {
		return constant_text("")
	}
	if position > len(data) - length - STRING_TRAILER {
		return constant_text(MISSING)
	}
	bytes := data[position:][:length]
	for value, index in bytes {
		if value == 0 {
			return {bytes = bytes[:index]}
		}
	}
	return {bytes = bytes}
}

@(private = "file")
utf16_string :: proc "contextless" (data: []u8, start: int) -> Text {
	if start > len(data) - 4 {
		return constant_text(MISSING)
	}
	units := int(data[start]) | int(data[start + 1]) << 8
	position := start + 2
	if units & 0x8000 != 0 {
		low := int(data[start + 2]) | int(data[start + 3]) << 8
		units = (units & 0x7fff) << 16 | low
		position += 2
	}
	size := units * 2
	if position > len(data) - size - STRING_TRAILER {
		return constant_text(MISSING)
	}
	if size == 0 {
		return constant_text("")
	}
	text := rz_str_utf16_to_utf8(raw_data(data[position:]), c.size_t(size), false)
	if text == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "Failed to decode UTF16-LE\n")
	}
	return heap_text(cstring(text))
}

// The caller releases the heap of the result with free().
@(private = "file")
find_string :: proc "contextless" (document: ^Document, index: u32) -> Text {
	if u64(index) >= u64(len(document.string_offsets)) {
		return constant_text(MISSING)
	}
	// The offset is relative to the string pool, which follows the first header.
	offset :=
		size_of(Chunk_Header) + int(document.pool.strings_offset) + int(load_u32(document.string_offsets[index]))
	if .UTF8 in document.pool.flags {
		return utf8_string(document.data, offset)
	}
	return utf16_string(document.data, offset)
}

// The caller releases the heap of the result with free().
@(private = "file")
attribute_name :: proc "contextless" (document: ^Document, index: u32) -> Text {
	name := find_string(document, index)
	if len(name.bytes) != 0 {
		return name
	}
	free(name.heap)
	// An empty name is replaced by the one of the resource.
	if u64(index) < u64(len(document.resource_map)) {
		resource := load_u32(document.resource_map[index])
		if resource >= FIRST_ATTRIBUTE && c.size_t(resource - FIRST_ATTRIBUTE) < ANDROID_ATTRIBUTE_NAMES_SIZE {
			names := ([^]cstring)(&ANDROID_ATTRIBUTE_NAMES)
			return constant_text(string(names[resource - FIRST_ATTRIBUTE]))
		}
	}
	return constant_text("null")
}

// The caller releases the heap of the result with free().
@(private = "file")
attribute_value :: proc "contextless" (document: ^Document, attribute: ^Attribute) -> Text {
	value := u32(attribute.value)
	switch attribute.value_type {
	case .Null:
		return constant_text("")
	case .Reference:
		return heap_text(rz_str_newf("@0x%x", c.uint(value)))
	case .String:
		return find_string(document, value)
	case .Float:
		return heap_text(rz_str_newf("%f", f64(transmute(f32)value)))
	case .Decimal:
		return heap_text(rz_str_newf("%d", c.int(value)))
	case .Hex:
		return heap_text(rz_str_newf("0x%x", c.uint(value)))
	case .Bool:
		return constant_text("true" if value != 0 else "false")
	}
	rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"Resource type is not recognized: %#x\n",
		c.uint(attribute.value_type),
	)
	return constant_text("null")
}

@(private = "file")
append_tag :: proc "contextless" (document: ^Document, start: cstring, name: u32) {
	text := find_string(document, name)
	defer free(text.heap)
	for _ in 0 ..< document.depth {
		rz_strbuf_append_n(document.output, raw_data(string("\t")), 1)
	}
	rz_strbuf_append(document.output, start)
	append_text(document.output, text)
}

@(private = "file")
append_attribute :: proc "contextless" (document: ^Document, attribute: ^Attribute) {
	output := document.output
	name := attribute_name(document, u32(attribute.name))
	defer free(name.heap)
	value := attribute_value(document, attribute)
	defer free(value.heap)
	// The namespace of an attribute is assumed to be the active one.
	namespace := document.namespace
	if attribute.namespace != NO_STRING && namespace != nil && namespace.prefix != NO_STRING {
		prefix := find_string(document, u32(namespace.prefix))
		defer free(prefix.heap)
		append_text(output, prefix)
		rz_strbuf_append(output, ":")
	}
	append_text(output, name)
	rz_strbuf_append(output, "=\"")
	append_text(output, value)
	rz_strbuf_append(output, "\"")
}

@(private = "file")
append_start_element :: proc "contextless" (document: ^Document, element: ^Start_Element, attributes: []Attribute) {
	output := document.output
	append_tag(document, "<", u32(element.name))
	if document.depth == 0 && document.namespace != nil {
		prefix := find_string(document, u32(document.namespace.prefix))
		defer free(prefix.heap)
		uri := find_string(document, u32(document.namespace.uri))
		defer free(uri.heap)
		rz_strbuf_append(output, " xmlns:")
		append_text(output, prefix)
		rz_strbuf_append(output, "=\"")
		append_text(output, uri)
		rz_strbuf_append(output, "\"")
	}
	for &attribute in attributes {
		rz_strbuf_append(output, " ")
		append_attribute(document, &attribute)
	}
	rz_strbuf_append(output, ">\n")
}

// Returns false if the document is invalid.
@(private = "file")
decode_document :: proc "contextless" (document: ^Document) -> bool {
	data := document.data
	header := view(data, 0, Chunk_Header)
	if header == nil || header.type != .XML || int(header.size) > len(data) {
		return false
	}
	end := int(header.size)
	offset := size_of(Chunk_Header)
	for offset < end {
		header = view(data, offset, Chunk_Header)
		if header == nil || header.size < size_of(Chunk_Header) {
			return false
		}
		offset += size_of(Chunk_Header)
		content_size := int(header.size) - size_of(Chunk_Header)
		// Only the chunks which are used completely have to be inside of data.
		is_complete := content_size <= len(data) - offset
		content := data[offset:][:min(content_size, len(data) - offset)]

		switch header.type {
		case .String_Pool:
			document.pool = view(content, 0, String_Pool_Header)
			if !is_complete || document.pool == nil {
				return false
			}
			offsets := view_array(content[size_of(String_Pool_Header):], [4]u8)
			document.string_offsets = offsets[:min(len(offsets), int(document.pool.string_count))]
		case .Start_Element:
			element := view(content, 0, Start_Element)
			if document.pool == nil || !is_complete || element == nil {
				return false
			}
			attributes := view_array(content[size_of(Start_Element):], Attribute)
			if int(element.attribute_count) > len(attributes) {
				return false
			}
			append_start_element(document, element, attributes[:element.attribute_count])
			document.depth += 1
		case .End_Element:
			element := view(data, offset, Element)
			if document.depth == 0 || element == nil {
				return false
			}
			document.depth -= 1
			append_tag(document, "</", u32(element.name))
			rz_strbuf_append(document.output, ">\n")
		case .Start_Namespace:
			document.namespace = view(data, offset, Namespace)
			if document.namespace == nil {
				return false
			}
		case .End_Namespace:
		case .Resource_Map:
			if !is_complete {
				return false
			}
			document.resource_map = view_array(content, [4]u8)
		case .XML:
			fallthrough
		case:
			rz_log(#procedure, #file, #line, .Warn, nil, "Type is not recognized: %#x\n", c.uint(header.type))
		}
		offset += content_size
	}
	return true
}

// Decode Android XML to regular XML, which the caller releases with free().
// Returns nil if the document is invalid.
@(export)
rz_axml_decode :: proc "c" (data: [^]u8, data_size: u64) -> [^]u8 {
	if !precondition(data != nil) {
		return nil
	}
	document := Document {
		data   = data[:data_size],
		output = rz_strbuf_new(""),
	}
	if data_size != 0 && !decode_document(&document) {
		rz_log(#procedure, #file, #line, .Error, nil, "Invalid Android Binary XML\n")
		rz_strbuf_free(document.output)
		return nil
	}
	return rz_strbuf_drain(document.output)
}
