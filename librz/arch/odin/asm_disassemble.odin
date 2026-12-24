// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Disassembles one instruction or a buffer with the current plugin.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Replace the text by its pseudo code, if parser supports it.
@(private = "file")
apply_output_filter :: proc "contextless" (parser: ^Parse, text: ^util.String_Buffer) {
	pseudo := rz_parse_pseudocode(parser, cstring(util.rz_strbuf_get(text)))
	if pseudo != nil {
		util.rz_strbuf_set(text, pseudo)
		util.free(rawptr(pseudo))
	}
}

// Show bytes which are no instruction as data. The missing bytes of a short
// buffer are shown as 0.
@(private = "file")
set_data_text :: proc "contextless" (a: ^Asm, op: ^Asm_Op, bytes: []u8) {
	value: u32
	for byte, index in bytes[:min(len(bytes), 4)] {
		value |= u32(byte) << (8 * uint(index))
	}
	if a.bits == 16 {
		rz_asm_op_setf_asm(op, ".word 0x%04x", value & 0xffff)
	} else {
		rz_asm_op_setf_asm(op, ".dword 0x%08x", value)
	}
}

// Call the plugin with the bytes shifted by the bits of the last instruction
// which had no whole number of bytes.
@(private = "file")
call_plugin :: proc "contextless" (a: ^Asm, op: ^Asm_Op, buffer: [^]u8, length: c.int) -> c.int {
	if a.bitshift <= 0 {
		return a.cur.disassemble(a, op, buffer, length)
	}
	shifted := ([^]u8)(util.calloc(c.size_t(length), 1))
	if shifted == nil {
		return 0
	}
	defer util.free(shifted)
	util.rz_mem_copybits_delta(shifted, 0, buffer, a.bitshift, length * 8 - a.bitshift)
	return a.cur.disassemble(a, op, shifted, length)
}

// Disassemble the instruction at the current address into op, which is cleared
// without releasing what it has. Returns the result of the plugin, 0 if it is an
// error, or -1 if the address is not aligned. The size is op.size.
@(export)
rz_asm_disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, buffer: [^]u8, length: c.int) -> c.int {
	if !util.precondition(a != nil && buffer != nil && op != nil) {
		return -1
	}
	if length < 1 {
		return 0
	}
	op^ = {}
	op.size = 4
	if a.pcalign > 1 {
		if remainder := c.int(a.pc % u64(a.pcalign)); remainder != 0 {
			op.size = a.pcalign - remainder
			util.rz_strbuf_set(&op.buf_asm, "unaligned")
			return -1
		}
	}
	result: c.int
	if a.cur != nil && a.cur.disassemble != nil {
		result = max(call_plugin(a, op, buffer, length), 0)
	}
	if op.bitsize > 0 {
		op.size = op.bitsize / 8
		a.bitshift += op.bitsize % 8
		if bytes := a.bitshift / 8; bytes > 0 {
			op.size += bytes
			a.bitshift %= 8
		}
	}
	if op.size < 1 || string(cstring(util.rz_strbuf_get(&op.buf_asm))) == "invalid" {
		if a.invhex != 0 {
			set_data_text(a, op, buffer[:length])
		} else {
			util.rz_strbuf_set(&op.buf_asm, "invalid")
		}
	}
	if a.ofilter != nil {
		apply_output_filter(a.ofilter, &op.buf_asm)
	}
	size := min(length, op.size) if op.size > 0 else 1
	rz_asm_op_set_buf(op, buffer, size)
	return result
}

// Disassemble a whole buffer. The text has one line for each instruction. The
// address is the one of the last instruction afterwards.
@(export)
rz_asm_mdisassemble :: proc "c" (a: ^Asm, buffer: [^]u8, length: c.int) -> ^Asm_Code {
	if !util.precondition(a != nil && buffer != nil && length >= 0) {
		return nil
	}
	code := rz_asm_code_new()
	if code == nil {
		return nil
	}
	code.bytes = ([^]u8)(util.malloc(1 + c.size_t(length)))
	text := util.rz_strbuf_new(nil)
	if code.bytes == nil || text == nil {
		util.rz_strbuf_free(text)
		return (^Asm_Code)(rz_asm_code_free(code))
	}
	copy(code.bytes[:length], buffer[:length])
	start := a.pc
	offset: u64
	for offset < u64(length) {
		a.pc = start + offset
		op: Asm_Op
		size := rz_asm_disassemble(a, &op, buffer[offset:], c.int(u64(length) - offset))
		if a.ofilter != nil {
			apply_output_filter(a.ofilter, &op.buf_asm)
		}
		util.rz_strbuf_append(text, cstring(util.rz_strbuf_get(&op.buf_asm)))
		util.rz_strbuf_append(text, "\n")
		rz_asm_op_fini(&op)
		offset += u64(max(size, 1))
	}
	code.assembly = cstring(util.rz_strbuf_drain(text))
	// The last instruction can be longer than the rest of the bytes.
	code.len = c.int(min(offset, u64(length)))
	return code
}

// Disassemble bytes which are given in hexadecimal. The text is converted to
// pseudo code if parser, which may be nil, supports it.
@(export)
rz_asm_mdisassemble_hexstr :: proc "c" (a: ^Asm, parser: ^Parse, hex: cstring) -> ^Asm_Code {
	bytes := ([^]u8)(util.malloc(util.strlen(hex) + 1))
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	length := util.rz_hex_str2bin(([^]u8)(hex), bytes)
	if length < 1 {
		return nil
	}
	code := rz_asm_mdisassemble(a, bytes, length)
	if code != nil && parser != nil {
		if pseudo := rz_parse_pseudocode(parser, code.assembly); pseudo != nil {
			util.free(rawptr(code.assembly))
			code.assembly = pseudo
		}
	}
	return code
}

// Returns the text of all instructions in buffer, which starts at address.
@(export)
rz_asm_to_string :: proc "c" (a: ^Asm, address: u64, buffer: [^]u8, length: c.int) -> cstring {
	if !util.precondition(a != nil && buffer != nil && length >= 0) {
		return nil
	}
	a.pc = address
	code := rz_asm_mdisassemble(a, buffer, length)
	if code == nil {
		return nil
	}
	text := code.assembly
	code.assembly = nil
	rz_asm_code_free(code)
	return text
}

// Fill op, which is cleared before, with the software breakpoint of the current
// architecture. original is the instruction which it replaces.
@(export)
rz_asm_software_breakpoint :: proc "c" (a: ^Asm, address: u64, original, op: ^Asm_Op) -> c.bool {
	if !util.precondition(a != nil && op != nil) {
		return false
	}
	op^ = {}
	if a.cur == nil || a.cur.sw_breakpoint == nil {
		return false
	}
	return a.cur.sw_breakpoint(a, address, original, op)
}
