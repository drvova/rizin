// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The directives in the source code of the assembler. A line is evaluated once
// in each stage, so they must not change it.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:encoding/endian"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

@(private = "file")
Directive :: enum u8 {
	Unknown,
	Intel_Syntax,
	Att_Syntax,
	Endian,
	Big_Endian,
	Little_Endian,
	Ascii,
	Asciz,
	Align,
	Arm,
	Thumb,
	Arch,
	Bits,
	Fill,
	Cpu,
	Os,
	Hex,
	Int16,
	Int32,
	Int64,
	Byte,
	Ignored,
	Not_Implemented,
	Equ,
	Org,
	Offset,
	Text,
	Data,
	Incbin,
}

// A line has a directive if it starts with its name. The names with a space need
// an argument.
@(private = "file", rodata)
directives := [?]struct {
	name:      cstring,
	length:    u8,
	directive: Directive,
} {
	{".intel_syntax", 13, .Intel_Syntax},
	{".att_syntax", 11, .Att_Syntax},
	{".endian", 7, .Endian},
	{".big_endian", 11, .Big_Endian},
	{".lil_endian", 11, .Little_Endian},
	{".asciz", 6, .Asciz},
	{".string ", 8, .Asciz},
	{".ascii", 6, .Ascii},
	{".align", 6, .Align},
	{".arm", 4, .Arm},
	{".thumb", 6, .Thumb},
	{".arch ", 6, .Arch},
	{".bits ", 6, .Bits},
	{".fill ", 6, .Fill},
	{".kernel ", 8, .Os},
	{".cpu ", 5, .Cpu},
	{".os ", 4, .Os},
	{".hex ", 5, .Hex},
	{".int16 ", 7, .Int16},
	{".short ", 7, .Int16},
	{".int32 ", 7, .Int32},
	{".int64 ", 7, .Int64},
	{".size", 5, .Ignored},
	{".section", 8, .Ignored},
	{".byte ", 6, .Byte},
	{".int8 ", 6, .Byte},
	{".glob", 5, .Not_Implemented},
	{".equ ", 5, .Equ},
	{".org ", 5, .Org},
	{".offset ", 8, .Offset},
	{".text", 5, .Text},
	{".data", 5, .Data},
	{".incbin", 7, .Incbin},
}

// Set the bytes to a string in quotes. Returns their number.
@(private = "file")
set_string :: proc "contextless" (op: ^Asm_Op, argument: cstring, is_terminated: bool) -> c.int {
	text := util.rz_str_trim_dup(argument)
	if text == nil {
		return 0
	}
	defer util.free(text)
	length := int(util.strlen(cstring(text)))
	if length < 2 {
		return 0
	}
	if text[length - 1] == '"' {
		text[length - 1] = 0
	}
	content := text[1:] if text[0] == '"' else text
	size := util.rz_str_unescape(content)
	// The size is 0 if there is an invalid escape sequence.
	content[size] = 0
	if is_terminated {
		size += 1
	}
	util.rz_strbuf_setbin(&op.buf, content, c.size_t(size))
	return size
}

@(private = "file")
set_number :: proc "contextless" (a: ^Asm, op: ^Asm_Op, argument: cstring, size: c.int) -> c.int {
	number := util.rz_num_math_ut64(nil, argument)
	bits := uint(size) * 8
	if size != 8 && number >> bits != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot write a number that does not fit within a int%d type.\n",
			c.int(bits),
		)
		return 0
	}
	bytes: [8]u8
	if a.big_endian != 0 {
		endian.unchecked_put_u64be(bytes[:], number << (64 - bits))
	} else {
		endian.unchecked_put_u64le(bytes[:], number)
	}
	util.rz_strbuf_setbin(&op.buf, raw_data(bytes[:]), c.size_t(size))
	return size
}

// Split argument into words, which commas or spaces separate. The result, which
// the caller releases, has the words with a NUL after each one.
@(private = "file")
split_words :: proc "contextless" (argument: cstring) -> (words: [^]u8, count: c.int) {
	words = ([^]u8)(util.rz_str_dup(argument))
	if words == nil {
		return
	}
	util.rz_str_replace_char(words, ',', ' ')
	util.rz_str_trim(words)
	count = util.rz_str_word_set0(words)
	return
}

@(private = "file")
number_word :: proc "contextless" (words: [^]u8, index: c.int) -> u64 {
	return util.rz_num_math_ut64(nil, util.rz_str_word_get0(cstring(words), index))
}

@(private = "file")
set_bytes :: proc "contextless" (op: ^Asm_Op, argument: cstring) -> c.int {
	words, count := split_words(argument)
	if words == nil {
		return 0
	}
	defer util.free(words)
	bytes := ([^]u8)(util.malloc(c.size_t(count)))
	if bytes == nil {
		return 0
	}
	defer util.free(bytes)
	for index in 0 ..< count {
		bytes[index] = u8(number_word(words, index))
	}
	util.rz_strbuf_setbin(&op.buf, bytes, c.size_t(count))
	return count
}

// Set the bytes to repeat * size copies of a number with 4 bytes.
@(private = "file")
fill :: proc "contextless" (op: ^Asm_Op, argument: cstring) -> c.int {
	repeat, size, value: c.int
	libc.sscanf(argument, "%d,%d,%d", &repeat, &size, &value)
	size *= size_of(value) * repeat
	if size <= 0 {
		return 0
	}
	values := ([^]c.int)(util.malloc(c.size_t(size)))
	if values != nil {
		for &element in values[:size / size_of(value)] {
			element = value
		}
		util.rz_strbuf_setbin(&op.buf, ([^]u8)(values), c.size_t(size))
		util.free(values)
	}
	return size
}

// Set the bytes to a part of a file. argument has its name, and optionally the
// number of bytes to skip and to read. Returns the number of bytes, which is 0 if
// the file is shorter, or -1 if it cannot be read.
@(private = "file")
include_file :: proc "contextless" (op: ^Asm_Op, argument: cstring) -> c.int {
	words, count := split_words(argument)
	if words == nil {
		return -1
	}
	defer util.free(words)
	skip := c.size_t(number_word(words, 1)) if count > 1 else 0
	length := c.size_t(number_word(words, 2)) if count > 2 else 0
	size: c.size_t
	content := util.rz_file_slurp(cstring(words), &size)
	if content == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not open '%s'.\n", words)
		return -1
	}
	defer util.free(content)
	skip = min(skip, size)
	available := size - skip
	if length == 0 {
		length = available
	} else if length > available {
		length = 0
	}
	if length > c.size_t(max(i32)) {
		return -1
	}
	util.rz_strbuf_setbin(&op.buf, content[skip:], length)
	return c.int(length)
}

// Define a name which is replaced in the following lines. line is restored.
@(private = "file")
define_equ :: proc "contextless" (equs: ^Equ_Index, argument: [^]u8) {
	separators := [?]c.int{',', '=', ' '}
	for separator in separators {
		end := ([^]u8)(libc.strchr(cstring(argument), separator))
		if end == nil {
			continue
		}
		end[0] = 0
		equ_index_set(equs, cstring(argument), cstring(end[1:]))
		end[0] = u8(separator)
		return
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Invalid syntax for '.equ': Use '.equ <word> <word>'\n",
	)
}

@(private = "file")
set_system :: proc "contextless" (a: ^Asm, os: cstring) {
	if a.syscall == nil {
		return
	}
	arch := a.cur.arch if a.cur != nil else nil
	syscall.rz_syscall_setup(a.syscall, a.sdb_opcodes_path, arch, a.bits, nil, os)
}

// Append size bytes of instructions without effect to buffer, if their size divides
// size.
append_nops :: proc "contextless" (a: ^Asm, buffer: ^util.String_Buffer, size: c.int) -> bool {
	nop: Asm_Op
	nop_size := rz_asm_assemble(a, &nop, "nop")
	defer rz_asm_op_fini(&nop)
	if nop_size <= 0 || size % nop_size != 0 || util.rz_strbuf_length(&nop.buf) != c.size_t(nop_size) {
		return false
	}
	for _ in 0 ..< size / nop_size {
		util.rz_strbuf_append_n(buffer, ([^]u8)(util.rz_strbuf_get(&nop.buf)), c.size_t(nop_size))
	}
	return true
}

// Set the bytes to the padding up to the next multiple of the number in argument:
// instructions without effect, or zeros if none fit.
@(private = "file")
align :: proc "contextless" (a: ^Asm, code: ^Asm_Code, op: ^Asm_Op, argument: cstring) -> c.int {
	alignment := util.rz_num_math_ut64(nil, argument)
	if alignment > u64(max(i32)) {
		return -1
	}
	code.code_align = c.int(alignment)
	util.rz_strbuf_fini(&op.buf)
	util.rz_strbuf_init(&op.buf)
	if alignment <= 1 {
		return 0
	}
	size := c.int((alignment - a.pc % alignment) % alignment)
	// The bytes behind the ones of the op are zeros.
	if size > 0 {
		append_nops(a, &op.buf, size)
	}
	return size
}

// Evaluate the directive in line, which starts with a '.' and has no white space
// at its end. Returns the number of bytes, which are in op, or a negative one if
// there is an error. ok is false if the directive is unknown.
asm_directive :: proc "contextless" (
	a: ^Asm,
	equs: ^Equ_Index,
	op: ^Asm_Op,
	line: [^]u8,
) -> (
	size: c.int,
	ok: bool,
) {
	code := equs.code
	directive: Directive
	rest: [^]u8
	for entry in directives {
		if util.rz_str_startswith(cstring(line), entry.name) {
			directive = entry.directive
			rest = line[entry.length:]
			break
		}
	}
	argument := cstring(rest)
	// The character after a name without a space is ignored.
	optional_argument := cstring(rest[1:]) if rest != nil && rest[0] != 0 else ""
	switch directive {
	case .Unknown:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown directive named '%s'\n", line)
		return 0, false
	case .Intel_Syntax:
		a.syntax = c.int(Asm_Syntax.Intel)
	case .Att_Syntax:
		a.syntax = c.int(Asm_Syntax.Att)
	case .Endian:
		rz_asm_set_big_endian(a, libc.atoi(argument) != 0)
	case .Big_Endian:
		rz_asm_set_big_endian(a, true)
	case .Little_Endian:
		rz_asm_set_big_endian(a, false)
	case .Asciz:
		size = set_string(op, argument if line[1] == 's' else optional_argument, true)
	case .Ascii:
		size = set_string(op, optional_argument, false)
	case .Align:
		size = align(a, code, op, optional_argument)
	case .Arm:
		rz_asm_use(a, "arm")
		rz_asm_set_bits(a, 32)
	case .Thumb:
		rz_asm_use(a, "arm")
		rz_asm_set_bits(a, 16)
	case .Arch:
		if !rz_asm_use(a, argument) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown asm plugin name '%s'\n", argument)
			return -1, true
		}
	case .Bits:
		if rz_asm_set_bits(a, c.int(util.rz_num_math_ut64(nil, argument))) == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Unsupported bits (%s) value for the selected asm plugin.\n",
				argument,
			)
			return -1, true
		}
	case .Fill:
		size = fill(op, argument)
	case .Cpu:
		rz_asm_set_cpu(a, argument)
	case .Os:
		set_system(a, argument)
	case .Hex:
		size = rz_asm_op_set_hex(op, argument)
	case .Int16:
		size = set_number(a, op, argument, 2)
	case .Int32:
		size = set_number(a, op, argument, 4)
	case .Int64:
		size = set_number(a, op, argument, 8)
	case .Byte:
		size = set_bytes(op, argument)
	case .Ignored:
	case .Not_Implemented:
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, ".global directive not yet implemented\n")
		}
	case .Equ:
		define_equ(equs, rest)
	case .Org:
		rz_asm_set_pc(a, util.rz_num_math_ut64(nil, argument))
	case .Offset:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid use of the .offset directory. This directive is only supported in rizin -c 'waf'.\n",
		)
	case .Text:
		code.code_offset = a.pc
	case .Data:
		code.data_offset = a.pc
	case .Incbin:
		if rest[0] != ' ' {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Invalid syntax for '.incbin': Use '.incbin <filename>'\n",
			)
			return 0, true
		}
		size = include_file(op, optional_argument)
	}
	return size, true
}
