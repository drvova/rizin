// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The clipboard, Core.yank_buf.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_print_hexdump :: proc(core: ^Core, addr: u64, data: [^]u8, length, base, step: c.int, zoom_size: c.size_t) ---
}

// Mirrors RZ_CORE_FOREIGN_ADDR, the source of data which is not from the address space.
FOREIGN_ADDRESS :: max(u64)

// Yanks length bytes, or everything behind the offset if length is max(u64).
@(private = "file")
yank_descriptor :: proc "contextless" (
	core: ^Core,
	descriptor: ^io.Descriptor,
	offset, length: u64,
	file: cstring,
) -> bool {
	size := io.rz_io_desc_size(descriptor)
	length := length
	if length == max(u64) && offset < size {
		length = size - offset
	}
	if offset >= size || length == 0 || length > size - offset {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Unable to yank from file: addr+len (0x%llx) > file_sz (0x%llx)\n",
			offset + length,
			size,
		)
		return false
	}
	data := ([^]u8)(util.calloc(1, c.size_t(length)))
	if data == nil {
		return false
	}
	defer util.free(data)
	if io.rz_io_desc_read_at(descriptor, offset, data, c.size_t(length)) < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unable to yank data from file: %s\n", file)
		return false
	}
	return bool(rz_core_yank_set(core, FOREIGN_ADDRESS, data, length))
}

@(private = "file")
yank_file :: proc "contextless" (core: ^Core, offset, length: u64, file: cstring) -> bool {
	// opening the file may change the current descriptor
	fd := core.file.fd if core.file != nil else -1
	descriptor := io.rz_io_open_nomap(core.io, file, io.PERM_R, 0o644)
	if descriptor == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unable to open file: %s\n", file)
		return false
	}
	result := yank_descriptor(core, descriptor, offset, length, file)
	io.rz_io_desc_close(descriptor)
	if fd != -1 {
		io.rz_io_use_fd(core.io, fd)
		core.switch_file_view = 1
		rz_core_block_read(core)
	}
	return result
}

// addr is where the data was yanked from.
@(export)
rz_core_yank_set :: proc "c" (core: ^Core, addr: u64, data: [^]u8, length: u64) -> c.bool {
	if !util.precondition(data != nil) || length == 0 {
		return false
	}
	util.rz_buf_set_bytes(core.yank_buf, data, length)
	core.yank_addr = addr
	return true
}

// Sets the clipboard to the text and its terminator.
@(export)
rz_core_yank_set_str :: proc "c" (core: ^Core, addr: u64, text: cstring) -> c.bool {
	if !util.precondition(text != nil) {
		return false
	}
	return rz_core_yank_set(core, addr, ([^]u8)(text), u64(len(text)) + 1)
}

// Reads from another address, with the core there as long as this takes.
@(private = "file")
read_at :: proc "contextless" (core: ^Core, addr: u64, data: [^]u8, length: u64) -> (previous: u64) {
	previous = core.offset
	if addr != previous {
		rz_core_seek(core, addr, true)
	}
	io.rz_io_read_at_mapped(core.io, addr, data, c.size_t(length))
	return previous
}

@(private = "file")
seek_back :: proc "contextless" (core: ^Core, previous, addr: u64) {
	if previous != addr {
		rz_core_seek(core, previous, true)
	}
}

// Yanks length bytes, or a block if length is 0.
@(export)
rz_core_yank :: proc "c" (core: ^Core, addr, length: u64) -> c.bool {
	length := length if length != 0 else u64(core.blocksize)
	data := ([^]u8)(util.malloc(c.size_t(length)))
	if data == nil {
		return false
	}
	previous := read_at(core, addr, data, length)
	rz_core_yank_set(core, addr, data, length)
	seek_back(core, previous, addr)
	util.free(data)
	return true
}

// Yanks a terminated string of at most max_length bytes, but not more than a block. If
// max_length is not 0, the string is not searched for its terminator.
@(export)
rz_core_yank_string :: proc "c" (core: ^Core, addr, max_length: u64) -> c.bool {
	size := u64(core.blocksize)
	data := ([^]u8)(util.calloc(1, c.size_t(size + 1)))
	if data == nil {
		return false
	}
	previous := read_at(core, addr, data, size)
	length := min(max_length, size)
	if length == 0 {
		length = u64(util.rz_str_nlen(data, c.size_t(size)))
	}
	rz_core_yank_set(core, addr, data, length)
	seek_back(core, previous, addr)
	util.free(data)
	return true
}

// Writes the first length bytes of the clipboard, or all if length is 0.
@(export)
rz_core_yank_paste :: proc "c" (core: ^Core, addr, length: u64) -> c.bool {
	size := util.rz_buf_size(core.yank_buf)
	length := length if length != 0 && length < size else size
	data := ([^]u8)(util.malloc(c.size_t(length)))
	if data == nil {
		return false
	}
	util.rz_buf_read_at(core.yank_buf, 0, data, length)
	result := rz_core_write_at(core, addr, data, c.int(length))
	util.free(data)
	return result
}

// Copies length bytes of the current offset to addr.
@(export)
rz_core_yank_to :: proc "c" (core: ^Core, length, addr: u64) -> c.bool {
	return rz_core_yank(core, core.offset, length) && rz_core_yank_paste(core, addr, length)
}

// Returns the clipboard from a position on as hexadecimal digits. The caller owns the result.
@(export)
rz_core_yank_as_string :: proc "c" (core: ^Core, position: u64) -> cstring {
	buffer := util.rz_strbuf_new("")
	size := util.rz_buf_size(core.yank_buf)
	for i := u64(i64(c.int(position))); i < size; i += 1 {
		value: u8
		if !util.rz_buf_read8_at(core.yank_buf, i, &value) {
			util.rz_strbuf_free(buffer)
			return nil
		}
		util.rz_strbuf_appendf(buffer, "%02x", c.int(value))
	}
	return cstring(util.rz_strbuf_drain(buffer))
}

@(private = "file")
remaining_size :: proc "contextless" (core: ^Core, position: u64) -> (size: u64, ok: bool) {
	total := c.int(util.rz_buf_size(core.yank_buf))
	if total <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No buffer yanked already\n")
		return 0, false
	}
	if position >= u64(total) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Position exceeds buffer length.\n")
		return 0, false
	}
	return u64(total) - position, true
}

@(export)
rz_core_yank_dump :: proc "c" (core: ^Core, position: u64, state: ^Command_Output) -> c.bool {
	if _, ok := remaining_size(core, position); !ok {
		return false
	}
	text := rz_core_yank_as_string(core, position)
	if text == nil {
		return false
	}
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_println(core.cons, text)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_kn(pj, "addr", core.yank_addr)
		util.pj_ks(pj, "bytes", text)
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(
			core.cons,
			"0x%08llx %lld ",
			core.yank_addr + position,
			util.rz_buf_size(core.yank_buf) - position,
		)
		cons.rz_cons_println(core.cons, text)
	case:
		util.warn_if_reached()
	}
	util.free(rawptr(text))
	return true
}

// Returns a copy of the clipboard from a position on, which the caller has to free.
@(private = "file")
copy_from :: proc "contextless" (core: ^Core, position: u64) -> (data: [^]u8, size: u64) {
	ok: bool
	size, ok = remaining_size(core, position)
	if !ok {
		return nil, 0
	}
	data = ([^]u8)(util.malloc(c.size_t(size)))
	if data != nil {
		util.rz_buf_read_at(core.yank_buf, position, data, size)
	}
	return data, size
}

@(export)
rz_core_yank_print_hexdump :: proc "c" (core: ^Core, position: u64) -> c.bool {
	data, size := copy_from(core, position)
	if data == nil {
		return false
	}
	rz_core_print_hexdump(core, position, data, c.int(size), 16, 1, 1)
	util.free(data)
	return true
}

@(private = "file")
print_bytes :: proc "contextless" (core: ^Core, data: [^]u8, size: u64) {
	cons.rz_cons_memcat(core.cons, data, c.int(size))
	cons.rz_cons_newline(core.cons)
	util.free(data)
}

@(export)
rz_core_yank_print :: proc "c" (core: ^Core, position: u64) -> c.bool {
	data, size := copy_from(core, position)
	if data == nil {
		return false
	}
	print_bytes(core, data, size)
	return true
}

@(export)
rz_core_yank_print_string :: proc "c" (core: ^Core, position: u64) -> c.bool {
	data, size := copy_from(core, position)
	if data == nil {
		return false
	}
	print_bytes(core, data, u64(util.rz_str_nlen(data, c.size_t(size))))
	return true
}

// Frees the text.
@(private = "file")
yank_selection :: proc "contextless" (core: ^Core, text: cstring) -> bool {
	result := !util.str_is_empty(text) && bool(rz_core_yank_set_str(core, FOREIGN_ADDRESS, text))
	util.free(rawptr(text))
	return result
}

@(export)
rz_core_yank_hud_file :: proc "c" (core: ^Core, input: cstring) -> c.bool {
	if util.str_is_empty(input) {
		return false
	}
	return c.bool(yank_selection(core, cons.rz_cons_hud_file(core.cons, input)))
}

@(export)
rz_core_yank_hud_path :: proc "c" (core: ^Core, input: cstring, directory: c.int) -> c.bool {
	if util.str_is_empty(input) {
		return false
	}
	return c.bool(yank_selection(core, cons.rz_cons_hud_path(core.cons, input, directory)))
}

@(export)
rz_core_yank_hexpair :: proc "c" (core: ^Core, text: cstring) -> c.bool {
	if util.str_is_empty(text) {
		return false
	}
	data := ([^]u8)(util.malloc(len(text) + 1))
	if data == nil {
		return false
	}
	length := util.rz_hex_str2bin(([^]u8)(text), data)
	if length > 0 {
		rz_core_yank_set(core, core.offset, data, u64(length))
	}
	util.free(data)
	return true
}

// Yanks length bytes of the file from the position addr on.
@(export)
rz_core_yank_file :: proc "c" (core: ^Core, length, addr: u64, file: cstring) -> c.bool {
	return c.bool(!util.str_is_empty(file) && yank_file(core, addr, length, file))
}

@(export)
rz_core_yank_file_all :: proc "c" (core: ^Core, file: cstring) -> c.bool {
	return c.bool(!util.str_is_empty(file) && yank_file(core, 0, max(u64), file))
}
