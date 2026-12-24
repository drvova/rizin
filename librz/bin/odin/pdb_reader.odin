// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// A cursor in the content of a stream, which is little endian.
Pdb_Reader :: struct {
	data:   []u8,
	// Can be behind the end of data.
	offset: int,
}

// Start at the cursor of the buffer, which a stream that is used for several
// purposes shares between them.
pdb_open_stream :: proc "contextless" (stream: ^Pdb_Stream) -> Pdb_Reader {
	return {pdb_stream_bytes(stream.data), int(util.rz_buf_tell(stream.data))}
}

pdb_close_stream :: proc "contextless" (stream: ^Pdb_Stream, r: Pdb_Reader) {
	util.rz_buf_seek(stream.data, i64(r.offset), util.BUFFER_SEEK_SET)
}

// The content of a buffer in memory.
pdb_stream_bytes :: proc "contextless" (buffer: ^util.Buffer) -> []u8 {
	size: u64
	data := util.rz_buf_data(buffer, &size)
	return data[:size] if data != nil else nil
}

pdb_at_end :: #force_inline proc "contextless" (r: ^Pdb_Reader) -> bool {
	return r.offset >= len(r.data)
}

// Read an integer, or an enum or bit_field which is based on one.
pdb_read :: #force_inline proc "contextless" (r: ^Pdb_Reader, value: ^$T) -> bool {
	if len(r.data) - r.offset < size_of(T) {
		return false
	}
	source := raw_data(r.data[r.offset:])
	when size_of(T) == 1 {
		value^ = transmute(T)source[0]
	} else when size_of(T) == 2 {
		value^ = transmute(T)u16(intrinsics.unaligned_load((^u16le)(source)))
	} else when size_of(T) == 4 {
		value^ = transmute(T)u32(intrinsics.unaligned_load((^u32le)(source)))
	} else {
		#assert(size_of(T) == 8)
		value^ = transmute(T)u64(intrinsics.unaligned_load((^u64le)(source)))
	}
	r.offset += size_of(T)
	return true
}

// Returns a reader for the next length bytes, or for all others if there are
// fewer, and moves on behind them.
pdb_take :: proc "contextless" (r: ^Pdb_Reader, length: int) -> Pdb_Reader {
	begin := min(r.offset, len(r.data))
	r.offset += length
	return {data = r.data[begin:min(begin + length, len(r.data))]}
}

pdb_align :: proc "contextless" (r: ^Pdb_Reader, alignment: int) -> bool {
	padding := (alignment - r.offset % alignment) % alignment
	if len(r.data) - r.offset < padding {
		return false
	}
	r.offset += padding
	return true
}

// Returns the index of the first NUL, or the length if there is none.
@(private = "file")
find_terminator :: proc "contextless" (data: []u8) -> int {
	terminator := libc.memchr(raw_data(data), 0, len(data))
	return int(uintptr(terminator) - uintptr(raw_data(data))) if terminator != nil else len(data)
}

// Read a string to be released with free().
pdb_read_string :: proc "contextless" (r: ^Pdb_Reader, result: ^[^]u8) -> bool {
	if pdb_at_end(r) {
		return false
	}
	rest := r.data[r.offset:]
	length := find_terminator(rest)
	if length == len(rest) {
		return false
	}
	result^ = util.str_new(raw_data(rest), c.size_t(length))
	r.offset += length + 1
	return result^ != nil
}

// Read a string which starts with its length, to be released with free(). It is
// cut at the first NUL.
pdb_read_pascal_string :: proc "contextless" (r: ^Pdb_Reader, result: ^[^]u8) -> bool {
	length: u8
	if !pdb_read(r, &length) || len(r.data) - r.offset < int(length) {
		return false
	}
	name := r.data[r.offset:][:length]
	r.offset += int(length)
	result^ = util.str_new(raw_data(name), c.size_t(find_terminator(name)))
	return result^ != nil
}
