// SPDX-FileCopyrightText: 2013-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// What the plugins for text files with addresses (ihex, srec, titxt) have in
// common. The data of their descriptors is a sparse ^util.Buffer with the
// content, and each write replaces the whole file.
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

// The addresses of the formats have 32 bits.
SPARSE_FILE_SIZE_MAX :: 1 << 32

// Fills buffer with the content of a file. It reports errors.
Sparse_File_Parser :: proc "contextless" (buffer: ^util.Buffer, text: string) -> bool

sparse_file_open :: proc "contextless" (
	io: ^Io,
	plugin: ^Plugin,
	uri: cstring,
	scheme: string,
	perm: c.int,
	parse: Sparse_File_Parser,
) -> ^Descriptor {
	text := util.rz_file_slurp(after_scheme(uri, scheme), nil)
	if text == nil {
		return nil
	}
	defer util.free(text)
	buffer := util.rz_buf_new_sparse(u8(io.overflow_byte))
	if buffer == nil {
		return nil
	}
	if !parse(buffer, string(cstring(text))) {
		util.rz_buf_free(buffer)
		return nil
	}
	descriptor := rz_io_desc_new(io, plugin, uri, perm, buffer)
	if descriptor == nil {
		util.rz_buf_free(buffer)
	}
	return descriptor
}

sparse_file_close :: proc "contextless" (descriptor: ^Descriptor) -> c.int {
	util.rz_buf_free((^util.Buffer)(descriptor.data))
	descriptor.data = nil
	return 0
}

sparse_file_seek :: proc "contextless" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	io.offset = u64(util.rz_buf_seek((^util.Buffer)(descriptor.data), i64(offset), whence))
	return io.offset
}

// Always reads length bytes, because there is no end of the data: what the file
// does not define is read as overflow_byte.
sparse_file_read :: proc "contextless" (io: ^Io, descriptor: ^Descriptor, data: []u8) -> c.int {
	buffer := (^util.Buffer)(descriptor.data)
	util.memset(raw_data(data), io.overflow_byte, len(data))
	if util.rz_buf_read_at(buffer, io.offset, raw_data(data), u64(len(data))) < 0 {
		return -1
	}
	util.rz_buf_seek(buffer, i64(len(data)), util.BUFFER_SEEK_CURRENT)
	return c.int(len(data))
}

// Whether the formats can store the buffer with length more bytes at the current
// offset.
sparse_file_has_space :: proc "contextless" (io: ^Io, buffer: ^util.Buffer, length: c.size_t) -> bool {
	return(
		io.offset <= SPARSE_FILE_SIZE_MAX &&
		u64(length) <= SPARSE_FILE_SIZE_MAX - io.offset &&
		util.rz_buf_size(buffer) <= SPARSE_FILE_SIZE_MAX \
	)
}

// Writes to the buffer, but not to the file.
sparse_file_store :: proc "contextless" (io: ^Io, buffer: ^util.Buffer, data: [^]u8, length: c.size_t) -> bool {
	if util.rz_buf_write_at(buffer, io.offset, data, u64(length)) != i64(length) {
		return false
	}
	util.rz_buf_seek(buffer, i64(length), util.BUFFER_SEEK_CURRENT)
	return true
}

sparse_file_chunks :: proc "contextless" (buffer: ^util.Buffer) -> []util.Sparse_Chunk {
	count: c.size_t
	chunks := util.rz_buf_sparse_get_chunks(buffer, &count)
	return chunks[:count]
}

chunk_data :: #force_inline proc "contextless" (chunk: util.Sparse_Chunk) -> []u8 {
	return chunk.data[:chunk.to - chunk.from + 1]
}

Hex_Digits :: enum {
	Lower,
	Upper,
}

// The line of a file which is being written. The longest one is an S-record with
// 64 bytes.
Text_Line :: struct {
	bytes:  [160]u8,
	length: int,
}

put_text :: proc "contextless" (line: ^Text_Line, text: string) {
	line.length += copy(line.bytes[line.length:], text)
}

put_hex :: proc "contextless" (line: ^Text_Line, value: u32, digits: int, style: Hex_Digits) {
	symbols := "0123456789abcdef" if style == .Lower else "0123456789ABCDEF"
	output := line.bytes[line.length:][:digits]
	value := value
	#reverse for &symbol in output {
		symbol = symbols[value & 0xf]
		value >>= 4
	}
	line.length += digits
}

// Writes the line and clears it.
flush_line :: proc "contextless" (line: ^Text_Line, file: ^libc.FILE) -> bool {
	length := c.size_t(line.length)
	line.length = 0
	return libc.fwrite(&line.bytes, 1, length, file) == length
}

// Parses a number of exactly digits hexadecimal digits at the start of text.
parse_hex :: proc "contextless" (text: string, digits: int) -> (value: u32, ok: bool) {
	if len(text) < digits {
		return 0, false
	}
	for i in 0 ..< digits {
		digit := text[i]
		switch digit {
		case '0' ..= '9':
			digit -= '0'
		case 'a' ..= 'f':
			digit -= 'a' - 10
		case 'A' ..= 'F':
			digit -= 'A' - 10
		case:
			return 0, false
		}
		value = value << 4 | u32(digit)
	}
	return value, true
}
