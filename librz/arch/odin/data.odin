// SPDX-FileCopyrightText: 2012-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Guesses what the bytes at an address are.
package rz_arch

import "base:intrinsics"
import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

// How many bytes rz_analysis_data() checks for patterns and sequences.
@(private = "file")
PATTERN_SIZE :: 64

@(private = "file")
MIN_STRING_LENGTH :: 4

// Shown in front of the description.
@(private = "file")
SHOWN_BYTES :: 8

@(private = "file")
Data_Info :: Analysis_Data_Info_Type

@(private = "file")
is_filled_with :: proc "contextless" (bytes: []u8, value: u8) -> bool {
	for byte in bytes {
		if byte != value {
			return false
		}
	}
	return true
}

@(private = "file")
is_invalid :: proc "contextless" (bytes: []u8) -> bool {
	return is_filled_with(bytes[:min(len(bytes), 8)], 0xff)
}

// Returns the address, 1 for the null pointer, or 0 if it is not a pointer.
@(private = "file")
pointer_value :: proc "contextless" (analysis: ^Analysis, bytes: []u8) -> u64 {
	addr := util.rz_mem_get_num(raw_data(bytes), c.int(min(len(bytes), 32)))
	if addr == 0 {
		return 1
	}
	return addr if analysis.iob.is_valid_offset(analysis.iob.io, addr, 0) else 0
}

// Returns 0 for numbers which are too large as well.
@(private = "file")
small_number :: proc "contextless" (bytes: []u8) -> u64 {
	number := util.rz_mem_get_num(raw_data(bytes), c.int(len(bytes)))
	return u64(i64(i32(number))) if number < u64(max(u32)) else 0
}

// The signatures of Mach-O, ELF and PE or DOS files. There are at least 4 bytes.
@(private = "file")
is_file_header :: proc "contextless" (bytes: []u8) -> bool {
	magic := string(bytes[:4])
	return magic == "\xcf\xfa\xed\xfe" || magic == "\x7fELF" || magic[:2] == "MZ"
}

// Looks for bytes which are all the same, or each one more than the previous one.
// Returns their count without the first one.
@(private = "file")
find_pattern :: proc "contextless" (bytes: []u8) -> (type: Data_Info, length: c.int, found: bool) {
	same_count, sequence_length: int
	first := bytes[0]
	next := first + 1
	for byte in bytes[1:] {
		if byte == next {
			next += 1
			sequence_length += 1
		} else {
			sequence_length = 0
		}
		if byte == first {
			same_count += 1
		}
	}
	if sequence_length > len(bytes) - 2 {
		return .Sequence, c.int(sequence_length), true
	}
	if same_count > len(bytes) - 2 {
		return .Pattern, c.int(same_count), true
	}
	return
}

@(private = "file")
find_string :: proc "contextless" (analysis: ^Analysis, bytes: []u8) -> ^util.Detected_String {
	encoding := util.String_Encoding.Guess
	if analysis.binb.bin != nil {
		encoding = analysis.binb.bin.str_search_cfg.string_encoding
	} else if analysis.core != nil {
		encoding = util.String_Encoding(analysis.coreb.cfggeti(analysis.core, "str.encoding"))
	}
	// The length of the string has the type int in C.
	size := c.int(len(bytes))
	if size < 1 {
		return nil
	}
	options := util.Scan_Options {
		max_str_length    = c.size_t(size),
		min_str_length    = MIN_STRING_LENGTH,
		prefer_big_endian = analysis.big_endian != 0,
	}
	detected: ^util.Detected_String
	if !util.rz_scan_strings_single_at_start_raw(raw_data(bytes), u64(size), &options, encoding, &detected) {
		return nil
	}
	return detected
}

// Takes the text of the string.
@(private = "file")
new_string_data :: proc "contextless" (
	addr: u64,
	bytes: [^]u8,
	detected: ^util.Detected_String,
) -> ^Analysis_Data {
	data := (^Analysis_Data)(util.calloc(1, size_of(Analysis_Data)))
	if data == nil {
		return nil
	}
	data.addr = addr
	data.type = c.int(Data_Info.String)
	data.buf = ([^]u8)(util.malloc(c.size_t(detected.size)))
	if data.buf == nil {
		util.rz_log(
			"rz_analysis_data_new_string",
			#file,
			#line,
			.Error,
			nil,
			"Cannot allocate %d byte(s)\n",
			detected.size,
		)
		rz_analysis_data_free(data)
		return nil
	}
	intrinsics.mem_copy_non_overlapping(data.buf, bytes, int(detected.size))
	data.str = cstring(detected.text)
	detected.text = nil
	data.len = c.int(detected.size)
	return data
}

// Copies at most 8 bytes, 0 if bytes is nil. The length is cut to that as well, except
// for patterns and sequences. Returns nil for a length below 1.
@(export)
rz_analysis_data_new :: proc "c" (
	addr: u64,
	type: Data_Info,
	value: u64,
	bytes: [^]u8,
	length: c.int,
) -> ^Analysis_Data {
	if length < 1 {
		return nil
	}
	data := (^Analysis_Data)(util.calloc(1, size_of(Analysis_Data)))
	if data == nil {
		return nil
	}
	stored_length := min(length, c.int(len(data.sbuf)))
	if bytes != nil {
		intrinsics.mem_copy_non_overlapping(&data.sbuf[0], bytes, int(stored_length))
	}
	data.buf = &data.sbuf[0]
	data.addr = addr
	data.type = c.int(type)
	data.len = length if type == .Pattern || type == .Sequence else stored_length
	data.ptr = value
	return data
}

@(export)
rz_analysis_data_free :: proc "c" (data: ^Analysis_Data) {
	if data == nil {
		return
	}
	if data.buf != &data.sbuf[0] {
		util.free(data.buf)
	}
	util.free(rawptr(data.str))
	util.free(data)
}

// Returns the most likely type of the bytes at addr, which the caller frees with
// rz_analysis_data_free(), or nil if there are less than 4. word_size is the size of
// numbers and pointers in bytes, 0 for the one of the architecture.
@(export)
rz_analysis_data :: proc "c" (
	analysis: ^Analysis,
	addr: u64,
	buffer: [^]u8,
	size: c.size_t,
	word_size: c.int,
) -> ^Analysis_Data {
	if !util.precondition(analysis != nil && buffer != nil) || size < 4 {
		return nil
	}
	NO_VALUE :: max(u64)
	bytes := buffer[:size]
	length := word_size if word_size > 0 else min(8, analysis.bits / 8)
	has_word := size >= c.size_t(length)
	word := bytes[:length] if has_word else nil
	short_length := length if has_word else c.int(size)

	if has_word && is_invalid(word) {
		return rz_analysis_data_new(addr, .Invalid, NO_VALUE, buffer, length)
	}
	if type, count, found := find_pattern(bytes[:min(size, PATTERN_SIZE)]); found {
		return rz_analysis_data_new(addr, type, NO_VALUE, buffer, count)
	}
	if has_word && is_filled_with(word, 0) {
		return rz_analysis_data_new(addr, .Null, NO_VALUE, buffer, length)
	}
	if is_file_header(bytes) {
		return rz_analysis_data_new(addr, .Header, NO_VALUE, buffer, short_length)
	}
	if has_word {
		target := pointer_value(analysis, word)
		if target != 0 {
			return rz_analysis_data_new(addr, .Pointer, target, buffer, length)
		}
	}
	detected := find_string(analysis, bytes)
	if detected != nil {
		data := new_string_data(addr, buffer, detected)
		util.rz_detected_string_free(detected)
		return data
	}
	if has_word {
		number := small_number(word)
		if number != 0 {
			return rz_analysis_data_new(addr, .Number, number, buffer, length)
		}
	}
	return rz_analysis_data_new(addr, .Unknown, 0, buffer, short_length)
}

// Classify a longer buffer by the types of the data in it.
@(export)
rz_analysis_data_kind :: proc "c" (
	analysis: ^Analysis,
	addr: u64,
	buffer: [^]u8,
	size: c.size_t,
) -> Analysis_Data_Kind {
	if !util.precondition(analysis != nil && buffer != nil) {
		return .Unknown
	}
	total, invalid, unknown, strings, numbers: c.size_t
	word := c.size_t(analysis.bits / 8)
	for offset: c.size_t = 0; offset < size; total += 1 {
		if strings != 0 && buffer[offset] == 0 {
			strings += 1
		}
		data := rz_analysis_data(analysis, addr + u64(offset), buffer[offset:], size - offset, 0)
		step := word
		if data != nil {
			#partial switch Data_Info(data.type) {
			case .Invalid:
				invalid += 1
			case .Number:
				if data.ptr > 1000 {
					numbers += 1
				}
			case .Unknown:
				unknown += 1
			case .String:
				strings += 1
				step = c.size_t(data.len)
			}
			rz_analysis_data_free(data)
		}
		offset += step
	}
	switch {
	case total == 0:
		return .Unknown
	case invalid * 100 / total > 60:
		return .Invalid
	case unknown * 100 / total > 60, numbers * 100 / total > 60:
		return .Code
	case strings * 100 / total > 40:
		return .String
	}
	return .Data
}

// Returns a string which the caller frees, or nil without data. It has colors if
// there is a palette.
@(export)
rz_analysis_data_to_string :: proc "c" (data: ^Analysis_Data, palette: ^cons.Printable_Palette) -> cstring {
	RESET :: cstring(cons.ANSI_RESET)
	INITIAL_CAPACITY :: 1024
	if data == nil {
		return nil
	}
	text := util.rz_strbuf_new(nil)
	if text == nil {
		return nil
	}
	if !util.rz_strbuf_reserve(text, INITIAL_CAPACITY) {
		util.rz_log(
			"rz_analysis_data_to_string",
			#file,
			#line,
			.Error,
			nil,
			"Cannot allocate %d byte(s)\n",
			c.int(INITIAL_CAPACITY),
		)
		util.rz_strbuf_free(text)
		return nil
	}

	// All colors are empty without a palette.
	offset, comment, number, invalid, null, reset: cstring = "", "", "", "", "", ""
	if palette != nil {
		offset, comment, number = palette.offset, palette.comment, palette.num
		invalid, null, reset = palette.invalid, palette.b0x00, RESET
	}
	util.rz_strbuf_appendf(text, "%s0x%08llx%s  ", offset, data.addr, reset)
	shown := min(data.len, SHOWN_BYTES)
	for i in 0 ..< shown {
		util.rz_strbuf_appendf(text, "%02x", c.uint(data.buf[i]))
	}
	if data.len > SHOWN_BYTES {
		util.rz_strbuf_append(text, "..")
	}
	util.rz_strbuf_append(text, "  ")

	#partial switch Data_Info(data.type) {
	case .String:
		util.rz_strbuf_appendf(text, "%sstring \"%s\"%s", comment, data.str, reset)
	case .Number:
		is_short := data.ptr <= u64(max(u32))
		short := u32(data.ptr)
		if palette != nil {
			if is_short {
				util.rz_strbuf_appendf(text, "%snumber %d (0x%x)%s", number, short, short, reset)
			} else {
				util.rz_strbuf_appendf(text, "%snumber %lld (0x%llx)%s", number, data.ptr, data.ptr, reset)
			}
		} else if is_short {
			util.rz_strbuf_appendf(text, "number %d 0x%x", short, short)
		} else {
			util.rz_strbuf_appendf(text, "number %lld 0x%llx", data.ptr, data.ptr)
		}
	case .Pointer:
		util.rz_strbuf_appendf(text, "pointer  %s0x%08llx", offset, data.ptr)
	case .Invalid:
		util.rz_strbuf_appendf(text, "%sinvalid%s", invalid, reset)
	case .Header:
		util.rz_strbuf_append(text, "header")
	case .Sequence:
		util.rz_strbuf_append(text, "sequence")
	case .Pattern:
		util.rz_strbuf_append(text, "pattern")
	case .Unknown:
		util.rz_strbuf_appendf(text, "%sunknown%s", invalid, reset)
	case:
		util.rz_strbuf_appendf(text, "%s(null)%s", null, reset)
	}
	return cstring(util.rz_strbuf_drain(text))
}

// Returns nil for unknown types.
@(export)
rz_analysis_datatype_to_string :: proc "c" (type: Analysis_Data_Type) -> cstring {
	switch type {
	case .Null:
		return nil
	case .Array:
		return "array"
	case .Object:
		return "object"
	case .String:
		return "string"
	case .Class:
		return "class"
	case .Boolean:
		return "boolean"
	case .Int16:
		return "int16"
	case .Int32:
		return "int32"
	case .Int64:
		return "int64"
	case .Float:
		return "float"
	}
	return nil
}
