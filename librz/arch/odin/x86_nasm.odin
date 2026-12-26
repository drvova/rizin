// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Assembles x86 with nasm.
package rz_arch

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

// More of the output file than this is not read.
@(private = "file")
OUTPUT_SIZE :: 512

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, instructions: cstring) -> c.int {
	if a.syntax != c.int(Asm_Syntax.Intel) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: x86.nasm: the assembler does not support non-intel syntax\n",
		)
		return -1
	}
	input_path, output_path: [^]u8
	input := posix.FD(util.rz_file_mkstemp("rz_nasm", &input_path))
	if input == -1 {
		return -1
	}
	defer {
		posix.unlink(cstring(input_path))
		util.free(input_path)
	}
	output := posix.FD(util.rz_file_mkstemp("rz_nasm", &output_path))
	if output == -1 {
		posix.close(input)
		return -1
	}
	defer {
		posix.close(output)
		posix.unlink(cstring(output_path))
		util.free(output_path)
	}
	source := util.rz_str_newf("[BITS %i]\nORG 0x%llx\n%s\n", a.bits, a.pc, instructions)
	if source != nil {
		posix.write(input, ([^]u8)(source), util.strlen(source))
		util.free(rawptr(source))
	}
	posix.close(input)

	if util.rz_sys_cmdf("nasm %s -o %s", input_path, output_path) != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: x86.nasm: failed to run command 'nasm %s -o %s'\n",
			input_path,
			output_path,
		)
		return op.size
	}
	bytes: [OUTPUT_SIZE]u8 = ---
	op.size = c.int(posix.read(output, raw_data(bytes[:]), len(bytes)))
	if op.size >= 0 {
		rz_asm_op_set_buf(op, raw_data(bytes[:]), op.size)
	}
	return op.size
}

@(export)
rz_asm_plugin_x86_nasm: Asm_Plugin = {
	name     = "x86.nasm",
	desc     = "X86 nasm assembler",
	arch     = "x86",
	license  = "LGPL3",
	bits     = 16 | 32 | 64,
	endian   = SYSTEM_ENDIAN_LITTLE,
	assemble = assemble,
}
