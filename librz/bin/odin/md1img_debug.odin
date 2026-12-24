// SPDX-FileCopyrightText: 2025 godcodehunter
// SPDX-License-Identifier: LGPL-3.0-only

// Debug symbols of MediaTek modems (CATI):
// https://github.com/nccgroup/mtk_bp/blob/main/mtk_structs/mtk_dbg_info.ksy
package rz_bin

import util "rz:util/odin"

@(private = "file")
MAGIC :: "CATI"
// "CTNR"
@(private = "file")
TYPE_CONTAINER :: 0x524e5443
@(private = "file")
TYPE_DEBUG :: 1
@(private = "file")
TYPE_DEBUG_DSP :: 2
// Magic number, type, an unknown number and the size.
@(private = "file")
CONTAINER_HEADER_SIZE :: 16
// Protects against files without the empty name at the end.
@(private = "file")
MAX_SYMBOLS_OF_ENTRY :: 500000

Md1img_Symbol :: struct {
	name:    cstring,
	address: u32,
	size:    u32,
}

@(private = "file")
free_symbol :: proc "c" (symbol: ^Md1img_Symbol) {
	if symbol != nil {
		util.free(rawptr(symbol.name))
		util.free(symbol)
	}
}

// Reads at the position of the buffer.
@(private = "file")
next_number :: #force_inline proc "contextless" (buffer: ^util.Buffer) -> (value: u32, ok: bool) {
	data: u32le
	ok = util.rz_buf_read(buffer, ([^]u8)(&data), size_of(data)) == size_of(data)
	return u32(data), ok
}

@(private = "file")
next_symbol :: proc "contextless" (buffer: ^util.Buffer) -> (symbol: Md1img_Symbol, ok: bool) {
	name: [^]u8
	length := util.rz_buf_read_string(buffer, &name)
	if length != 0 && name != nil && name[0] != 0 {
		start, end: u32
		start, ok = next_number(buffer)
		if ok {
			end, ok = next_number(buffer)
		}
		if ok {
			return {cstring(name), start, end - start if end > start else 0}, true
		}
	}
	util.free(name)
	return {}, false
}

// Reads an entry behind its type. It has a number, four texts, two offsets and the
// symbols. Hot loop.
@(private = "file")
read_entry :: proc "contextless" (buffer: ^util.Buffer, symbols: ^util.Pointer_Vector) -> bool {
	util.rz_buf_seek(buffer, size_of(u32), util.BUFFER_SEEK_CURRENT)
	for _ in 0 ..< 4 {
		if util.rz_buf_read_string(buffer, nil) == 0 {
			return false
		}
	}
	util.rz_buf_seek(buffer, 2 * size_of(u32), util.BUFFER_SEEK_CURRENT)
	count := 0
	for count < MAX_SYMBOLS_OF_ENTRY {
		symbol := next_symbol(buffer) or_break
		if !dump_append(symbols, symbol) {
			util.free(rawptr(symbol.name))
			break
		}
		count += 1
	}
	return count > 0
}

@(private = "file")
has_magic :: proc "contextless" (magic: ^[4]u8) -> bool {
	return string(magic[:]) == MAGIC
}

@(private = "file")
is_entry_type :: #force_inline proc "contextless" (type: u32) -> bool {
	return type == TYPE_DEBUG || type == TYPE_DEBUG_DSP
}

@(private = "file")
read_container :: proc "contextless" (buffer: ^util.Buffer, symbols: ^util.Pointer_Vector) -> bool {
	next_number(buffer) or_return
	size := next_number(buffer) or_return
	if size < CONTAINER_HEADER_SIZE {
		return false
	}
	end := min(util.rz_buf_tell(buffer) + u64(size - CONTAINER_HEADER_SIZE), util.rz_buf_size(buffer))
	for util.rz_buf_tell(buffer) + len(MAGIC) + size_of(u32) <= end {
		magic: [len(MAGIC)]u8
		if util.rz_buf_read(buffer, &magic[0], len(magic)) != len(magic) || !has_magic(&magic) {
			break
		}
		type := next_number(buffer) or_break
		if !is_entry_type(type) {
			break
		}
		read_entry(buffer, symbols)
	}
	return vector_length(symbols) != 0
}

// Returns a new vector of ^Md1img_Symbol, or nil if there are none. It moves the position
// of the buffer.
md1img_new_symbols :: proc "contextless" (buffer: ^util.Buffer) -> ^util.Pointer_Vector {
	magic: [len(MAGIC)]u8
	if !buffer_read_record(buffer, 0, &magic) || !has_magic(&magic) {
		return nil
	}
	util.rz_buf_seek(buffer, len(MAGIC), util.BUFFER_SEEK_SET)
	type, ok := next_number(buffer)
	symbols := util.rz_pvector_new(util.Pointer_Free(free_symbol)) if ok else nil
	if symbols == nil {
		return nil
	}
	ok = false
	if type == TYPE_CONTAINER {
		ok = read_container(buffer, symbols)
	} else if is_entry_type(type) {
		ok = read_entry(buffer, symbols)
	}
	if !ok {
		util.rz_pvector_free(symbols)
		return nil
	}
	return symbols
}

// Like md1img_new_symbols(), for data which can be compressed.
md1img_new_packed_symbols :: proc "contextless" (buffer: ^util.Buffer) -> ^util.Pointer_Vector {
	BLOCK_SIZE :: 4096
	symbols := md1img_new_symbols(buffer)
	if symbols != nil {
		return symbols
	}
	unpacked := util.rz_buf_new_empty(0)
	if unpacked != nil && util.rz_lzma_alone_dec_buf(buffer, unpacked, BLOCK_SIZE) {
		symbols = md1img_new_symbols(unpacked)
	}
	util.rz_buf_free(unpacked)
	return symbols
}

// Moves all symbols of the second vector to the first one and releases the second one.
md1img_join_symbols :: proc "contextless" (target, source: ^util.Pointer_Vector) {
	for element in elements(source, Md1img_Symbol) {
		append_pointer(target, element)
	}
	source.v.free = nil
	util.rz_pvector_free(source)
}
