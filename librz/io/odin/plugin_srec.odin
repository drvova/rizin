// SPDX-FileCopyrightText: 2021 Manolache183 <manolache.alexandru8@gmail.com>
// SPDX-FileCopyrightText: 2021 swym  <0xfd000000@gmail.com>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Motorola S-records "ST<count><address><data><checksum>": the type, the number
// of bytes after the count, the address with 2 to 4 bytes and a checksum, with
// which the sum of all bytes is 0xff.
// https://en.wikipedia.org/wiki/SREC_(file_format)
package rz_io

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

@(private = "file")
SCHEME :: "srec://"

// Offset of the address in a record.
@(private = "file")
ADDRESS_OFFSET :: 4

// Data bytes in a line that is written.
@(private = "file")
LINE_SIZE :: 64

// Contiguous records are joined to sections up to this size.
@(private = "file")
SECTION_SIZE_MAX :: 0xffff

@(private = "file")
Record_Kind :: enum {
	Header,
	Data,
	Count,
	Terminator,
}

@(private = "file")
Record_Format :: struct {
	kind:           Record_Kind,
	address_length: int,
	// What to report if the address is invalid.
	address_name:   cstring,
}

@(private = "file")
record_format :: proc "contextless" (type: u8) -> (format: Record_Format, ok: bool) {
	switch type {
	case '0':
		return {.Header, 2, "header hexadecimal address 16-bit"}, true
	case '1':
		return {.Data, 2, "data hexadecimal address 16-bit"}, true
	case '2':
		return {.Data, 3, "data hexadecimal address 24-bit"}, true
	case '3':
		return {.Data, 4, "hexadecimal address 32-bit"}, true
	case '5':
		return {.Count, 2, "count hexadecimal address 16-bit"}, true
	case '6':
		return {.Count, 3, "hexadecimal address 24-bit"}, true
	case '7':
		return {.Terminator, 4, "hexadecimal address 32-bit"}, true
	case '8':
		return {.Terminator, 3, "hexadecimal address 24-bit"}, true
	case '9':
		return {.Terminator, 2, "terminator hexadecimal address 16-bit"}, true
	}
	return {}, false
}

// Whether text has length characters before the end of the line and the next
// record.
@(private = "file")
has_record :: proc "contextless" (text: string, length: int) -> bool {
	if len(text) < length {
		return false
	}
	for i in 0 ..< length {
		if text[i] == '\r' || text[i] == '\n' || (i > 0 && text[i] == 'S') {
			return false
		}
	}
	return true
}

@(private = "file")
Section :: struct {
	buffer:  ^util.Buffer,
	// SECTION_SIZE_MAX bytes
	data:    [^]u8,
	size:    int,
	address: u32,
}

@(private = "file")
flush_section :: proc "contextless" (section: ^Section) -> bool {
	size := section.size
	if size > 0 && util.rz_buf_write_at(section.buffer, u64(section.address), section.data, u64(size)) != i64(size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "srec:parse(): cannot write buffer at 0x%x\n", section.address)
		return false
	}
	section.size = 0
	return true
}

// Adds the bytes in the hexadecimal text and returns their sum.
@(private = "file")
append_record :: proc "contextless" (section: ^Section, address: u32, text: string, line: c.int) -> (sum: u8, ok: bool) {
	size := len(text) / 2
	if section.address + u32(section.size) != address || section.size + size > SECTION_SIZE_MAX {
		if !flush_section(section) {
			return 0, false
		}
		section.address = address
	}
	for &byte, i in section.data[section.size:][:size] {
		value, valid := parse_hex(text[2 * i:], 2)
		if !valid {
			util.rz_log(#procedure, #file, #line, .Error, nil, "srec:parse(): invalid hexadecimal value at line %d\n", line)
			return 0, false
		}
		byte = u8(value)
		sum += byte
	}
	section.size += size
	return sum, true
}

@(private = "file")
report_invalid_value :: proc "contextless" (line: c.int) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "srec:parse(): invalid hexadecimal value! at line %d\n", line)
}

@(private = "file")
parse_records :: proc "contextless" (buffer: ^util.Buffer, text: string) -> bool {
	if len(text) == 0 || text[0] != 'S' {
		return false
	}
	section := Section {
		buffer = buffer,
		data   = ([^]u8)(util.malloc(SECTION_SIZE_MAX)),
	}
	if section.data == nil {
		return false
	}
	defer util.free(section.data)

	record := text
	for line: c.int = 1;; line += 1 {
		count: u32
		has_prefix := has_record(record, ADDRESS_OFFSET)
		if has_prefix {
			count, has_prefix = parse_hex(record[2:], 2)
		}
		if !has_prefix {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"srec:parse(): invalid prefix in Motorola S-record file at line %d\n",
				line,
			)
			return false
		}
		type := record[1]
		record_length := 1
		// Records of the type 4 are reserved and ignored.
		if type != '4' {
			format, is_known := record_format(type)
			if !is_known {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"srec:parse(): invalid Motorola S-record type '%c' at line %d\n",
					c.int(i8(type)),
					line,
				)
				return false
			}
			record_length = ADDRESS_OFFSET + int(count) * 2
			if int(count) < format.address_length + 1 || !has_record(record, record_length) {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"srec:parse(): invalid byte count %d at line %d\n",
					count,
					line,
				)
				return false
			}
			data_offset := ADDRESS_OFFSET + format.address_length * 2
			address, is_address := parse_hex(record[ADDRESS_OFFSET:], format.address_length * 2)
			if !is_address {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"srec:parse(): invalid %s at line %d\n",
					format.address_name,
					line,
				)
				return false
			}
			sum := u8(count) + u8(address) + u8(address >> 8) + u8(address >> 16) + u8(address >> 24)
			data := record[data_offset:record_length - 2]
			switch format.kind {
			case .Header:
				for i := 0; i < len(data); i += 2 {
					value, ok := parse_hex(data[i:], 2)
					if !ok {
						report_invalid_value(line)
						return false
					}
					sum += u8(value)
				}
			case .Data:
				sum += append_record(&section, address, data, line) or_return
			case .Count, .Terminator:
			}
			expected, ok := parse_hex(record[record_length - 2:], 2)
			if !ok {
				report_invalid_value(line)
				return false
			}
			if ~sum != u8(expected) {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"srec:parse(): checksum test failed (calculated %02x, but expected %02x) at line %d\n",
					c.uint(~sum),
					expected,
					line,
				)
				return false
			}
			if format.kind == .Terminator {
				break
			}
		}
		next := strings.index_byte(record[record_length:], 'S')
		if next < 0 {
			break
		}
		record = record[record_length + next:]
	}
	return flush_section(&section)
}

@(private = "file")
parse_file :: proc "contextless" (buffer: ^util.Buffer, text: string) -> bool {
	if !parse_records(buffer, text) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "srec: failed to parse file\n")
		return false
	}
	return true
}

@(private = "file")
write_data :: proc "contextless" (file: ^libc.FILE, address: u32, data: []u8) {
	line: Text_Line = ---
	line.length = 0
	count := u8(size_of(address) + len(data) + 1)
	put_text(&line, "S3")
	put_hex(&line, u32(count), 2, .Lower)
	put_hex(&line, address, 8, .Lower)
	sum := count + u8(address) + u8(address >> 8) + u8(address >> 16) + u8(address >> 24)
	for byte in data {
		sum += byte
		put_hex(&line, u32(byte), 2, .Lower)
	}
	put_hex(&line, u32(~sum), 2, .Lower)
	put_text(&line, "\n")
	flush_line(&line, file)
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
	return sparse_file_open(io, &rz_io_plugin_srec, uri, SCHEME, perm, parse_file)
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
			"srec:write(): the address is too large for the format\n",
		)
		return -1
	}
	path := after_scheme(descriptor.name, SCHEME)
	file := util.rz_sys_fopen(path, "w")
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "srec:write(): cannot open '%s' for writing\n", path)
		return -1
	}
	defer libc.fclose(file)
	// A header with the text "rizin-srec"
	libc.fprintf(file, "S00E000072697A696E2D7372656300EB\n")
	if !sparse_file_store(io, buffer, data, length) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "srec:write(): cannot write into buffer\n")
		return -1
	}
	for chunk in sparse_file_chunks(buffer) {
		address := u32(chunk.from)
		for rest := chunk_data(chunk); len(rest) > 0; {
			size := min(len(rest), LINE_SIZE)
			write_data(file, address, rest[:size])
			address += u32(size)
			rest = rest[size:]
		}
	}
	libc.fprintf(file, "S70500000000FA\n")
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
rz_io_plugin_srec: Plugin = {
	name    = "srec",
	desc    = "Motorola S-record file format",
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
