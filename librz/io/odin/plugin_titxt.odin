// SPDX-FileCopyrightText: 2025 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// TI-TXT files of Texas Instruments: sections with an address and the bytes, 16
// in a line, and an end marker.
//
//	@1000
//	00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
//	10 11 13
//	@2000
//	FF FF
//	q
//
// https://manpages.org/srec_ti_txt/5
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
SCHEME :: "titxt://"
@(private = "file")
SECTION_PREFIX :: '@'
@(private = "file")
END_MARKER :: 'q'

@(private = "file")
ADDRESS_DIGITS_MAX :: 8

// Data bytes in a line that is written.
@(private = "file")
LINE_SIZE :: 16

@(private = "file")
is_space_at :: #force_inline proc "contextless" (text: string, position: int) -> bool {
	if position >= len(text) {
		return false
	}
	switch text[position] {
	case ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

@(private = "file")
skip_spaces :: #force_inline proc "contextless" (text: string, position: int) -> int {
	position := position
	for is_space_at(text, position) {
		position += 1
	}
	return position
}

// Parses the section at position and moves it to the next section or the end
// marker, or to the place of the error.
@(private = "file")
parse_section :: proc "contextless" (text: string, position: ^int, buffer: ^util.Buffer) -> bool {
	if position^ >= len(text) || text[position^] != SECTION_PREFIX {
		util.rz_log(#procedure, #file, #line, .Error, nil, "titxt:parse_section(): section prefix missing\n")
		return false
	}
	position^ += 1

	address: u64
	digit_count := 0
	for digit_count < ADDRESS_DIGITS_MAX {
		digit := parse_hex(text[position^:], 1) or_break
		address = address << 4 | u64(digit)
		digit_count += 1
		position^ += 1
	}
	if digit_count == 0 || !is_space_at(text, position^) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "titxt:parse_section(): invalid address format\n")
		return false
	}
	position^ = skip_spaces(text, position^)

	data: [4096]u8 = ---
	size := 0
	for position^ < len(text) {
		value, ok := parse_hex(text[position^:], 2)
		if !ok {
			// after the invalid digit
			_, is_first_valid := parse_hex(text[position^:], 1)
			position^ = min(position^ + (2 if is_first_valid else 1), len(text))
			util.rz_log(#procedure, #file, #line, .Error, nil, "titxt:parse_section(): invalid hex digit\n")
			return false
		}
		position^ += 2
		if !is_space_at(text, position^) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"titxt:parse_section(): expected whitespace / newline after byte\n",
			)
			return false
		}
		position^ = skip_spaces(text, position^)
		is_end := position^ < len(text) && (text[position^] == END_MARKER || text[position^] == SECTION_PREFIX)

		data[size] = u8(value)
		size += 1
		if size == len(data) || is_end {
			if util.rz_buf_write_at(buffer, address, raw_data(&data), u64(size)) != i64(size) {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"titxt:parse_section(): cannot write data bytes to RzBuffer\n",
				)
				return false
			}
			address += u64(size)
			size = 0
		}
		if is_end {
			return true
		}
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "titxt:parse_section(): end marker missing\n")
	return false
}

// Lines end with "\n", "\r\n" or "\r". Both numbers start at 1.
@(private = "file")
line_and_column :: proc "contextless" (text: string) -> (line, column: c.int) {
	line, column = 1, 1
	for i := 0; i < len(text); i += 1 {
		switch text[i] {
		case '\r':
			if i + 1 < len(text) && text[i + 1] == '\n' {
				i += 1
			}
			fallthrough
		case '\n':
			line += 1
			column = 1
		case:
			column += 1
		}
	}
	return line, column
}

@(private = "file")
parse_file :: proc "contextless" (buffer: ^util.Buffer, text: string) -> bool {
	position := 0
	// A file without sections is valid.
	for position >= len(text) || text[position] != END_MARKER {
		if !parse_section(text, &position, buffer) {
			line, column := line_and_column(text[:position])
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"titxt:parse(): failed to parse section in TI-TXT file at line %d, column %d\n",
				line,
				column,
			)
			return false
		}
	}
	return true
}

@(private = "file")
write_section :: proc "contextless" (file: ^libc.FILE, address: u64, data: []u8) {
	libc.fprintf(file, "@%04llX\n", c.ulonglong(address))
	for rest := data; len(rest) > 0; {
		size := min(len(rest), LINE_SIZE)
		line: Text_Line = ---
		line.length = 0
		for byte, i in rest[:size] {
			put_hex(&line, u32(byte), 2, .Upper)
			put_text(&line, "\n" if i == size - 1 else " ")
		}
		flush_line(&line, file)
		rest = rest[size:]
	}
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !util.precondition(io != nil && uri != nil) {
		return nil
	}
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	return sparse_file_open(io, &rz_io_plugin_titxt, uri, SCHEME, perm, parse_file)
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	return sparse_file_close(descriptor)
}

@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return 0
	}
	return sparse_file_seek(io, descriptor, offset, whence)
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && descriptor != nil && descriptor.data != nil && data != nil && length > 0) {
		return -1
	}
	return sparse_file_read(io, descriptor, data[:length])
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(
		descriptor != nil && descriptor.data != nil && descriptor.perm & PERM_W != 0 && length > 0,
	) {
		return -1
	}
	buffer := (^util.Buffer)(descriptor.data)
	if !sparse_file_has_space(io, buffer, length) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"titxt:write(): the address is too large for the format\n",
		)
		return -1
	}
	path := after_scheme(descriptor.name, SCHEME)
	file := util.rz_sys_fopen(path, "w")
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "titxt:write(): cannot open '%s' for writing\n", path)
		return -1
	}
	defer libc.fclose(file)
	if !sparse_file_store(io, buffer, data, length) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"titxt:write(): cannot write %zu bytes into buffer\n",
			length,
		)
		return -1
	}
	for chunk in sparse_file_chunks(buffer) {
		write_section(file, chunk.from, chunk_data(chunk))
	}
	libc.fprintf(file, "q\n")
	return c.int(length)
}

@(private = "file")
resize :: proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return false
	}
	return size <= SPARSE_FILE_SIZE_MAX && util.rz_buf_resize((^util.Buffer)(descriptor.data), size)
}

@(export)
rz_io_plugin_titxt: Plugin = {
	name    = "titxt",
	desc    = "Texas Instruments TI-TXT file format",
	uris    = SCHEME,
	license = "LGPL-3",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = lseek,
	write   = write,
	resize  = resize,
}
