// SPDX-FileCopyrightText: 2013-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2017 fenugrec <fenugrec@users.sourceforge.net>
// SPDX-License-Identifier: LGPL-3.0-only

// Intel HEX files. Each line is a record ":SSAAAATT<data>KK": the number of data
// bytes, the lower 16 bits of the address, the type and a checksum, with which
// the sum of all bytes is 0.
package rz_io

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

@(private = "file")
SCHEME :: "ihex://"

@(private = "file")
RECORD_DATA :: 0
@(private = "file")
RECORD_END :: 1
// The data are bits 4 to 19 of the address of the following records.
@(private = "file")
RECORD_SEGMENT :: 2
@(private = "file")
RECORD_START_SEGMENT :: 3
// The data are bits 16 to 31 of the address of the following records.
@(private = "file")
RECORD_LINEAR :: 4
@(private = "file")
RECORD_START_LINEAR :: 5

// Offset of the data in a record.
@(private = "file")
DATA_OFFSET :: 9

// Data bytes in a line that is written.
@(private = "file")
LINE_SIZE :: 16

@(private = "file")
print_error :: proc "contextless" (message: cstring) {
	libc.fprintf(libc.stderr, "%s", message)
}

// Parses the data and the checksum of record. sum is the sum of the bytes
// before the data.
@(private = "file")
parse_data :: proc "contextless" (record: string, sum: u8, data: []u8) -> bool {
	sum := sum
	text := record[DATA_OFFSET:]
	for &byte in data {
		value, ok := parse_hex(text, 2)
		if !ok {
			print_error("unparsable data !\n")
			return false
		}
		byte = u8(value)
		sum += byte
		text = text[2:]
	}
	checksum, ok := parse_hex(text, 2)
	if !ok {
		print_error("unparsable data !\n")
		return false
	}
	if total := sum + u8(checksum); total != 0 {
		libc.fprintf(
			libc.stderr,
			"Checksum failed %02x (got %02x expected %02x)\n",
			c.uint(total),
			c.uint(checksum),
			c.uint(-sum),
		)
		return false
	}
	return true
}

// Each data record becomes a chunk of the buffer. The end record can be missing.
@(private = "file")
parse_records :: proc "contextless" (buffer: ^util.Buffer, text: string) -> bool {
	record := text
	base: u32
	for {
		size, address, type: u32
		ok := len(record) > 0 && record[0] == ':'
		if ok {
			size, ok = parse_hex(record[1:], 2)
		}
		if ok {
			address, ok = parse_hex(record[3:], 4)
		}
		if ok {
			type, ok = parse_hex(record[7:], 2)
		}
		if !ok {
			libc.fprintf(
				libc.stderr,
				"Invalid data in ihex file (%.*s)\n",
				c.int(min(len(record), 80)),
				raw_data(record),
			)
			return false
		}
		sum := u8(size) + u8(address >> 8) + u8(address) + u8(type)
		storage: [max(u8)]u8 = ---
		data := storage[:size]
		switch type {
		case RECORD_DATA:
			parse_data(record, sum, data) or_return
			if size > 0 && util.rz_buf_write_at(buffer, u64(base + address), raw_data(data), u64(size)) != i64(size) {
				print_error("sparse buffer problem, giving up\n")
				return false
			}
		case RECORD_END:
			// Its checksum is not validated.
			return true
		case RECORD_SEGMENT, RECORD_LINEAR:
			if size != 2 || address != 0 {
				print_error("invalid type 02/04 record!\n")
				return false
			}
			parse_data(record, sum, data) or_return
			base = (u32(data[0]) << 8 | u32(data[1])) << (4 if type == RECORD_SEGMENT else 16)
		case RECORD_START_SEGMENT, RECORD_START_LINEAR:
		case:
			libc.fprintf(libc.stderr, "invalid record type %02x in ihex file\n", type)
			return false
		}
		next := strings.index_byte(record[1:], ':')
		if next < 0 {
			return true
		}
		record = record[1 + next:]
	}
}

@(private = "file")
write_linear_address :: proc "contextless" (file: ^libc.FILE, high: u16) -> bool {
	line: Text_Line = ---
	line.length = 0
	put_text(&line, ":02000004")
	put_hex(&line, u32(high), 4, .Upper)
	put_hex(&line, u32(-(6 + u8(high >> 8) + u8(high))), 2, .Upper)
	put_text(&line, "\n")
	return flush_line(&line, file)
}

@(private = "file")
write_data :: proc "contextless" (file: ^libc.FILE, address: u16, data: []u8, style: Hex_Digits) -> bool {
	line: Text_Line = ---
	line.length = 0
	put_text(&line, ":")
	put_hex(&line, u32(len(data)), 2, style)
	put_hex(&line, u32(address), 4, style)
	put_text(&line, "00")
	sum := u8(len(data)) + u8(address >> 8) + u8(address)
	for byte in data {
		sum += byte
		put_hex(&line, u32(byte), 2, style)
	}
	put_hex(&line, u32(-sum), 2, style)
	put_text(&line, "\n")
	return flush_line(&line, file)
}

// Writes data which does not cross a multiple of 64 KiB. The upper half of the
// address must have been written before.
@(private = "file")
write_block :: proc "contextless" (file: ^libc.FILE, address: u32, data: []u8) -> bool {
	address, data := address, data
	for len(data) > LINE_SIZE {
		write_data(file, u16(address), data[:LINE_SIZE], .Lower) or_return
		if u16(address) < LINE_SIZE {
			write_linear_address(file, u16(address >> 16)) or_return
		}
		address += LINE_SIZE
		data = data[LINE_SIZE:]
	}
	return write_data(file, u16(address), data, .Upper)
}

@(private = "file")
write_chunks :: proc "contextless" (file: ^libc.FILE, chunks: []util.Sparse_Chunk) -> bool {
	// The parser starts with the same value.
	current_high: u16
	for chunk in chunks {
		data := chunk_data(chunk)
		address := chunk.from
		for len(data) > 0 {
			high := u16(address >> 16)
			if high != current_high {
				current_high = high
				if !write_linear_address(file, high) {
					print_error("ihex:write: file error\n")
					return false
				}
			}
			size := min(u64(len(data)), 0x10000 - address & 0xffff)
			if !write_block(file, u32(address), data[:size]) {
				print_error("ihex:fwblock error 2\n" if size == u64(len(data)) else "ihex:fwblock error\n")
				return false
			}
			address += size
			data = data[size:]
		}
	}
	return true
}

@(private = "file")
write_file :: proc "contextless" (descriptor: ^Descriptor) -> bool {
	path := after_scheme(descriptor.name, SCHEME)
	file := util.rz_sys_fopen(path, "w")
	if file == nil {
		libc.fprintf(libc.stderr, "Cannot open '%s' for writing\n", path)
		return false
	}
	defer libc.fclose(file)
	write_chunks(file, sparse_file_chunks((^util.Buffer)(descriptor.data))) or_return
	libc.fprintf(file, ":00000001FF\n")
	return true
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	return sparse_file_open(io, &rz_io_plugin_ihex, uri, SCHEME, perm, parse_file)
}

@(private = "file")
parse_file :: proc "contextless" (buffer: ^util.Buffer, text: string) -> bool {
	if !parse_records(buffer, text) {
		print_error("ihex: failed to parse file\n")
		return false
	}
	return true
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	return sparse_file_close(descriptor)
}

@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if descriptor == nil || descriptor.data == nil {
		return max(u64)
	}
	return sparse_file_seek(io, descriptor, offset, whence)
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || length == 0 {
		return -1
	}
	return sparse_file_read(io, descriptor, data[:length])
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || descriptor.perm & PERM_W == 0 || length == 0 {
		return -1
	}
	buffer := (^util.Buffer)(descriptor.data)
	if !sparse_file_has_space(io, buffer, length) {
		print_error("ihex:write(): the address is too large for the format\n")
		return -1
	}
	if !sparse_file_store(io, buffer, data, length) {
		print_error("ihex:write(): sparse write failed\n")
		return -1
	}
	if !write_file(descriptor) {
		return -1
	}
	return c.int(length)
}

@(private = "file")
resize :: proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	if descriptor == nil || descriptor.data == nil || descriptor.perm & PERM_W == 0 || size > SPARSE_FILE_SIZE_MAX {
		return false
	}
	return util.rz_buf_resize((^util.Buffer)(descriptor.data), size) && c.bool(write_file(descriptor))
}

@(export)
rz_io_plugin_ihex: Plugin = {
	name    = "ihex",
	desc    = "Open intel HEX file",
	uris    = SCHEME,
	license = "LGPL",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = lseek,
	write   = write,
	resize  = resize,
}
