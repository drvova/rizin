// SPDX-FileCopyrightText: 2022 Peiwei Hu <jlu.hpw@foxmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Texts of instructions: converts between assembly, bytes and ESIL, and writes bytes as
// source code. The caller releases the results with free().
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_print_disasm :: proc(core: ^Core, addr: u64, data: [^]u8, length, lines: c.int, state: ^Command_Output, options: ^Disassembly_Options) -> c.int ---
}

// The bytes in each line of the string in C.
@(private = "file")
C_STRING_CHUNK :: 16

// Returns the definition of a string in C with the bytes of the block.
@(export)
rz_core_print_string_c_cpp :: proc "c" (core: ^Core) -> [^]u8 {
	output := util.rz_strbuf_new(nil)
	util.rz_strbuf_appendf(
		output,
		"#define STRING_SIZE %zu\nconst char s[STRING_SIZE] = \"",
		c.size_t(core.blocksize),
	)
	for byte, index in core.block[:core.blocksize] {
		if index > 0 && index % C_STRING_CHUNK == 0 {
			util.rz_strbuf_append(output, "\"\n                            \"")
		}
		util.rz_strbuf_appendf(output, "\\x%02x", c.int(byte))
	}
	util.rz_strbuf_append(output, "\";")
	return util.rz_strbuf_drain(output)
}

@(private = "file")
assemble_at_seek :: proc "contextless" (core: ^Core, assembly: cstring) -> ^arch.Asm_Code {
	arch.rz_asm_set_pc(core.rasm, core.offset)
	code := arch.rz_asm_massemble(core.rasm, assembly)
	if code == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Fail to assemble by rz_asm_massemble()\n")
	}
	return code
}

@(export)
rz_core_hex_of_assembly :: proc "c" (core: ^Core, assembly: cstring) -> [^]u8 {
	code := assemble_at_seek(core, assembly)
	if code == nil {
		return nil
	}
	defer arch.rz_asm_code_free(code)
	output := util.rz_strbuf_new("")
	for byte in code.bytes[:max(code.len, 0)] {
		util.rz_strbuf_appendf(output, "%02x", c.int(byte))
	}
	return util.rz_strbuf_drain(output)
}

@(export)
rz_core_esil_of_assembly :: proc "c" (core: ^Core, assembly: cstring) -> [^]u8 {
	code := assemble_at_seek(core, assembly)
	if code == nil {
		return nil
	}
	defer arch.rz_asm_code_free(code)
	return rz_core_esil_of_hex(core, code.bytes, code.len)
}

@(export)
rz_core_assembly_of_hex :: proc "c" (core: ^Core, bytes: [^]u8, length: c.int) -> [^]u8 {
	arch.rz_asm_set_pc(core.rasm, core.offset)
	code := arch.rz_asm_mdisassemble(core.rasm, bytes, length)
	if code == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid hexstr\n")
		return nil
	}
	defer arch.rz_asm_code_free(code)
	return ([^]u8)(util.rz_str_dup(text_or_empty(code.assembly)))
}

// Returns one line for each instruction of bytes which are at the seek, or nil if one of
// them is invalid.
@(export)
rz_core_esil_of_hex :: proc "c" (core: ^Core, bytes: [^]u8, length: c.int) -> [^]u8 {
	output := util.rz_strbuf_new("")
	for offset := c.int(0); offset < length; {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		used := arch.rz_analysis_op(
			core.analysis,
			&op,
			core.offset + u64(offset),
			bytes[offset:],
			u64(length - offset),
			arch.OP_MASK_ESIL,
		)
		if used <= 0 || op.size < 1 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot decode instruction\n")
			util.rz_strbuf_free(output)
			return nil
		}
		util.rz_strbuf_appendf(output, "%s\n", text_or_empty(cstring(util.rz_strbuf_get(&op.esil))))
		offset += op.size
	}
	return util.rz_strbuf_drain(output)
}

// Returns the bytes at an address as source code for an assembler, with the instructions
// in comments.
@(export)
rz_core_print_bytes_with_inst :: proc "c" (core: ^Core, bytes: [^]u8, addr: u64, length: c.int) -> [^]u8 {
	if !util.precondition(core != nil && bytes != nil) {
		return nil
	}
	output := util.rz_strbuf_new(nil)
	util.rz_strbuf_appendf(output, "sub_0x%08llx:\n", addr)
	for offset := c.int(0); offset < length; {
		op: arch.Asm_Op
		defer arch.rz_asm_op_fini(&op)
		arch.rz_asm_set_pc(core.rasm, addr + u64(offset))
		arch.rz_asm_disassemble(core.rasm, &op, bytes[offset:], length - offset)
		size := min(max(op.size, 1), length - offset)
		util.rz_strbuf_append(output, " .byte ")
		for byte, index in bytes[offset:][:size] {
			util.rz_strbuf_appendf(output, "%s0x%02x", cstring(", ") if index > 0 else cstring(""), c.int(byte))
		}
		util.rz_strbuf_appendf(output, "  // %s\n", util.rz_strbuf_get(&op.buf_asm))
		offset += size
	}
	util.rz_strbuf_appendf(output, ".equ shellcode_len, %d", length)
	return util.rz_strbuf_drain(output)
}

// Returns the disassembly at an address as it is shown on the console. It ends after the
// bytes or the instructions, whatever comes first. A limit of 0 is ignored, but one of
// them is needed.
@(export)
rz_core_print_cons_disassembly :: proc "c" (
	core: ^Core,
	addr: u64,
	byte_count, instruction_count: u32,
) -> cstring {
	if !util.precondition(core != nil && (byte_count > 0 || instruction_count > 0)) {
		return nil
	}
	options := Disassembly_Options {
		cbytes = 1 if byte_count > 0 else 0,
	}
	length := byte_count if byte_count > 0 else instruction_count
	lines := instruction_count if instruction_count > 0 else byte_count
	block := ([^]u8)(util.malloc(c.size_t(length) + 1))
	if block == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate buffer\n")
		return nil
	}
	defer util.free(block)
	if io.rz_io_nread_at(core.io, addr, block, c.size_t(length)) == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Fail to read from 0x%llx.\n", addr)
		return nil
	}
	cons.rz_cons_push(core.cons)
	rz_core_print_disasm(core, addr, block, c.int(length), c.int(lines), nil, &options)
	cons.rz_cons_filter(core.cons)
	text := util.rz_str_dup(text_or_empty(cstring(cons.rz_cons_get_buffer(core.cons))))
	cons.rz_cons_pop(core.cons)
	cons.rz_cons_echo(core.cons, nil)
	return text
}

// Returns the command which shows the stack.
@(export)
rz_core_print_stack_command :: proc "c" (core: ^Core) -> cstring {
	if !util.precondition(core != nil) {
		return nil
	}
	if config.rz_config_get_b(core.config, "dbg.slow") {
		return "pxr"
	}
	if config.rz_config_get_b(core.config, "stack.bytes") {
		return "px"
	}
	switch arch.rz_asm_get_bits(core.rasm) {
	case 64:
		return "pxq"
	case 32:
		return "pxw"
	}
	return "px"
}
