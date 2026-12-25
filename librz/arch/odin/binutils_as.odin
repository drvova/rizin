// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 eagleoflqj <liumeo@pku.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// Assembles with the assembler of GNU binutils.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

// More of the output file than this is not read.
@(private = "file")
OUTPUT_SIZE :: 4096

@(private = "file")
O_RDONLY :: 0

@(private = "file")
BEGIN_MARK :: "BEGINMARK"
@(private = "file")
END_MARK :: "ENDMARK"

// Assemble instructions between two marks, which are found in the object file
// later, without knowledge of its format.
@(private = "file")
write_source :: proc "contextless" (fd: posix.FD, header, instructions: cstring) -> bool {
	source := util.rz_str_newf(
		"%s.ascii \"   " + BEGIN_MARK + "\"\n%s\n.ascii \"" + END_MARK + "\"\n",
		header,
		instructions,
	)
	if source == nil {
		return false
	}
	defer util.free(rawptr(source))
	length := util.strlen(source)
	return posix.write(fd, ([^]u8)(source), length) == int(length)
}

// Set the bytes to the ones between the marks. Returns their number.
@(private = "file")
read_output :: proc "contextless" (op: ^Asm_Op, path: cstring) -> (size: c.int, ok: bool) {
	fd := posix.FD(util.rz_sys_open(path, O_RDONLY, 0o644))
	if fd < 0 {
		return 0, false
	}
	defer posix.close(fd)
	output: [OUTPUT_SIZE]u8 = ---
	length := c.int(posix.read(fd, raw_data(output[:]), len(output)))
	begin_mark, end_mark := BEGIN_MARK, END_MARK
	begin := util.rz_mem_mem(raw_data(output[:]), length, raw_data(begin_mark), len(BEGIN_MARK))
	end := util.rz_mem_mem(raw_data(output[:]), length, raw_data(end_mark), len(END_MARK))
	if begin == nil || end == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find water marks BEGINMARK or/and ENDMARK\n",
		)
		return 0, true
	}
	bytes := begin[len(BEGIN_MARK):]
	size = c.int(int(uintptr(end)) - int(uintptr(bytes)))
	if size <= 0 {
		return 0, true
	}
	util.rz_strbuf_setbin(&op.buf, bytes, c.size_t(size))
	return size, true
}

// Assemble instructions, which come after header, into op. The program is the
// one in the environment variable, or program. Returns the number of bytes, -1
// if there is an error, or 1 if there is no program.
@(export)
binutils_assemble :: proc "c" (
	a: ^Asm,
	op: ^Asm_Op,
	instructions, program, variable, header, options: cstring,
) -> c.int {
	configured := util.rz_sys_getenv(variable)
	defer util.free(configured)
	program := cstring(configured) if configured != nil else program
	if util.str_is_empty(program) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Please set '%s' env to define a '%s' assembler program\n",
			variable,
			a.cur.arch,
		)
		return 1
	}
	input_path, output_path: [^]u8
	input := posix.FD(util.rz_file_mkstemp("rz_as", &input_path))
	if input == -1 {
		return -1
	}
	defer {
		posix.close(input)
		posix.unlink(cstring(input_path))
		util.free(input_path)
	}
	output := posix.FD(util.rz_file_mkstemp("rz_as", &output_path))
	if output == -1 {
		return -1
	}
	defer {
		posix.unlink(cstring(output_path))
		util.free(output_path)
	}
	posix.close(output)
	if !write_source(input, header, instructions) {
		return -1
	}
	command: [4096]u8 = ---
	util.snprintf(
		raw_data(command[:]),
		len(command),
		"%s %s %s -o %s",
		program,
		options,
		input_path,
		output_path,
	)
	if libc.system(cstring(raw_data(command[:]))) != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to run command: '%s'\n", raw_data(command[:]))
		return -1
	}
	size, ok := read_output(op, cstring(output_path))
	if !ok {
		return -1
	}
	op.size = size
	return size
}
