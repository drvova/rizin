// SPDX-FileCopyrightText: 2018-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// One instruction with its bytes and its text.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(export)
rz_asm_op_new :: proc "c" () -> ^Asm_Op {
	return (^Asm_Op)(util.calloc(1, size_of(Asm_Op)))
}

@(export)
rz_asm_op_free :: proc "c" (op: ^Asm_Op) {
	rz_asm_op_fini(op)
	util.free(op)
}

// Clear op without releasing what it has.
@(export)
rz_asm_op_init :: proc "c" (op: ^Asm_Op) {
	if op != nil {
		op^ = {}
	}
}

// Release what op has, but not op itself. It can be used again.
@(export)
rz_asm_op_fini :: proc "c" (op: ^Asm_Op) {
	if op == nil {
		return
	}
	util.rz_strbuf_fini(&op.buf)
	util.rz_strbuf_fini(&op.buf_asm)
	util.rz_buf_free(op.buf_inc)
	op.buf_inc = nil
	rz_asm_token_string_free(op.asm_toks)
	op.asm_toks = nil
}

@(export)
rz_asm_op_get_hex :: proc "c" (op: ^Asm_Op) -> cstring {
	if !util.precondition(op != nil) {
		return nil
	}
	size := c.int(util.rz_strbuf_length(&op.buf))
	text := ([^]u8)(util.calloc(c.size_t(size) + 1, 2))
	if !util.precondition(text != nil) {
		return nil
	}
	util.rz_hex_bin2str(util.rz_strbuf_get(&op.buf), size, text)
	return cstring(text)
}

@(export)
rz_asm_op_get_asm :: proc "c" (op: ^Asm_Op) -> cstring {
	if !util.precondition(op != nil) {
		return nil
	}
	return cstring(util.rz_strbuf_get(&op.buf_asm))
}

@(export)
rz_asm_op_get_buf :: proc "c" (op: ^Asm_Op) -> [^]u8 {
	if !util.precondition(op != nil) {
		return nil
	}
	return util.rz_strbuf_get(&op.buf)
}

// Returns the size without the payload, which is at least 1.
@(export)
rz_asm_op_get_size :: proc "c" (op: ^Asm_Op) -> c.int {
	if !util.precondition(op != nil) {
		return 1
	}
	return max(1, op.size - op.payload)
}

@(export)
rz_asm_op_set_asm :: proc "c" (op: ^Asm_Op, text: cstring) {
	if util.precondition(op != nil && text != nil) {
		util.rz_strbuf_set(&op.buf_asm, text)
	}
}

@(export)
rz_asm_op_setf_asm :: proc "c" (op: ^Asm_Op, format: cstring, #c_vararg args: ..any) {
	if !util.precondition(op != nil && format != nil) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	util.rz_strbuf_vsetf(&op.buf_asm, format, util.va_list_argument(&arguments))
}

// Set the bytes to the ones which text has in hexadecimal. Returns their number,
// or the negative result of rz_hex_str2bin().
@(export)
rz_asm_op_set_hex :: proc "c" (op: ^Asm_Op, text: cstring) -> c.int {
	if !util.precondition(op != nil && text != nil) {
		return 0
	}
	bytes := ([^]u8)(util.malloc(util.strlen(text) + 1))
	if bytes == nil {
		return 0
	}
	defer util.free(bytes)
	length := util.rz_hex_str2bin(([^]u8)(text), bytes)
	if length > 0 {
		util.rz_strbuf_setbin(&op.buf, bytes, c.size_t(length))
	}
	return length
}

// Set the bytes, but keep the old ones if length is 0.
@(export)
rz_asm_op_set_hexbuf :: proc "c" (op: ^Asm_Op, bytes: [^]u8, length: c.int) -> c.int {
	if !util.precondition(op != nil && bytes != nil && length >= 0) {
		return 0
	}
	if length > 0 && !util.rz_strbuf_setbin(&op.buf, bytes, c.size_t(length)) {
		return 0
	}
	return length
}

@(export)
rz_asm_op_set_buf :: proc "c" (op: ^Asm_Op, bytes: [^]u8, length: c.int) {
	if util.precondition(op != nil && bytes != nil && length >= 0) {
		util.rz_strbuf_setbin(&op.buf, bytes, c.size_t(length))
	}
}
