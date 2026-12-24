// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Assembles one instruction, or source code with labels and directives.
package rz_arch

import "core:c"
import "core:c/libc"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// All lines are assembled this often, because the addresses of labels depend on
// the sizes of the instructions, which depend on these addresses. Only the last
// stage writes the bytes, and errors in the ones before are ignored.
@(private = "file")
STAGE_COUNT :: 5
// These stages are only needed if there are labels.
@(private = "file")
LABEL_STAGE_COUNT :: 2

@(private = "file")
Assemble :: type_of(Asm_Plugin{}.assemble)

// The directives which are handled by the preprocessor.
@(private = "file", rodata)
preprocessor_directives := [?]cstring {
	".include",
	".error",
	".warning",
	".echo",
	".if",
	".ifeq",
	".endif",
	".else",
	".set",
	".get",
}

// Mirrors the types of rzspp/spp.h.
@(private = "file")
Spp_Output :: struct {
	text: ^util.String_Buffer,
	file: ^libc.FILE,
	size: c.int,
}

@(private = "file")
Spp_Processor :: struct {
	name:               cstring,
	tags, args:         rawptr,
	eof, fputs:         rawptr,
	tag_pre, tag_post:  cstring,
	token, multiline:   cstring,
	chop:               c.int,
	tag_begin:          c.int,
	default_echo:       c.int,
	line_number:        c.int,
	echo:               [128]c.int,
	if_level:           c.int,
	line:               [^]u8,
	line_size, line_at: c.int,
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	spp_proc_set :: proc(processor: ^Spp_Processor, name: cstring, fail: c.int) ---
	spp_eval :: proc(text: [^]u8, output: ^Spp_Output) ---
}

// Returns the last plugin for the current architecture which assembles, or the
// first one whose name contains suffix, unless that is nil.
@(private = "file")
find_assembler :: proc "contextless" (a: ^Asm, suffix: cstring) -> Assemble {
	if a.acur != nil && a.acur.assemble != nil {
		return a.acur.assemble
	}
	iterator: util.Iterator
	if !util.ht_sp_as_iter(a.plugins, &iterator) {
		return nil
	}
	defer util.rz_iterator_fini(&iterator)
	result: Assemble
	for {
		value := (^^Asm_Plugin)(util.rz_iterator_next(&iterator))
		if value == nil {
			return result
		}
		plugin := value^
		if plugin.arch == nil || plugin.assemble == nil || !asm_plugin_has_bits(plugin, a.bits) {
			continue
		}
		if !util.rz_str_startswith(plugin.arch, a.cur.arch) {
			continue
		}
		if suffix == nil {
			result = plugin.assemble
		} else if util.strstr(plugin.name, suffix) != nil {
			return plugin.assemble
		}
	}
}

// Assemble the instruction text into op, which is cleared without releasing what
// it has. Returns its size, or the error of the plugin.
@(export)
rz_asm_assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	if !util.precondition(a != nil && op != nil && text != nil) {
		return 0
	}
	line: [^]u8
	if a.ifilter != nil {
		line = ([^]u8)(rz_parse_pseudocode(a.ifilter, text))
	}
	if line == nil {
		line = ([^]u8)(util.rz_str_dup(text))
	}
	if line == nil {
		return 0
	}
	defer util.free(line)
	util.rz_str_case(line, false)
	op^ = {}
	if a.cur == nil {
		return 0
	}
	assemble := a.cur.assemble
	if assemble == nil {
		if a.syntax == c.int(Asm_Syntax.Att) {
			assemble = find_assembler(a, ".as")
		} else {
			assemble = find_assembler(a, ".ks")
			if assemble == nil {
				assemble = find_assembler(a, ".nz")
			}
			if assemble == nil {
				assemble = find_assembler(a, nil)
			}
		}
	}
	if assemble == nil {
		return 0
	}
	size := assemble(a, op, cstring(line))
	if size > 0 {
		op.size = size
		util.rz_strbuf_set(&op.buf_asm, cstring(line))
		rz_asm_op_set_buf(op, util.rz_strbuf_get(&op.buf), size)
	}
	return size
}

@(export)
rz_asm_list_directives :: proc "c" () {
	for directive in preprocessor_directives {
		libc.printf("%s\n", directive)
	}
}

// Rewrite each ".name argument" to the "<{name argument}>" of the preprocessor.
// text is on the heap, and may be released.
@(private = "file")
replace_directive :: proc "contextless" (text: [^]u8, directive: cstring) -> [^]u8 {
	if util.strstr(cstring(text), directive) == nil {
		return text
	}
	result := util.rz_strbuf_new("")
	rest := text
	for {
		start := ([^]u8)(util.strstr(cstring(rest), directive))
		if start == nil {
			util.rz_strbuf_append(result, cstring(rest))
			break
		}
		util.rz_strbuf_append_n(result, rest, c.size_t(uintptr(start) - uintptr(rest)))
		length := libc.strcspn(cstring(start), "\n")
		util.rz_strbuf_append(result, "<{")
		util.rz_strbuf_append_n(result, start[1:], length - 1)
		util.rz_strbuf_append(result, "}>\n")
		if start[length] == 0 {
			break
		}
		rest = start[length + 1:]
	}
	util.free(text)
	return util.rz_strbuf_drain(result)
}

// Replace each "$sys.<name>" by the number of the system call. text is on the
// heap, and released. Returns nil if a name is unknown.
@(private = "file")
replace_syscalls :: proc "contextless" (calls: ^syscall.Syscall, text: [^]u8) -> [^]u8 {
	PREFIX :: "$sys."
	name := ([^]u8)(util.strstr(cstring(text), PREFIX))
	if name == nil {
		return text
	}
	defer util.free(text)
	result := util.rz_strbuf_new("")
	if result == nil {
		return nil
	}
	rest := text
	for name != nil {
		util.rz_strbuf_append_n(result, rest, c.size_t(uintptr(name) - uintptr(rest)))
		name = name[len(PREFIX):]
		length := int(libc.strcspn(cstring(name), " \t\r\n#;,"))
		rest = name[length:]
		key := util.rz_str_ndup(name, length)
		number: c.int
		is_known := key != nil && syscall.rz_syscall_get_num(calls, key, &number)
		util.free(rawptr(key))
		if !is_known {
			util.rz_strbuf_free(result)
			return nil
		}
		util.rz_strbuf_appendf(result, "%d", number)
		name = ([^]u8)(util.strstr(cstring(rest), PREFIX))
	}
	util.rz_strbuf_append(result, cstring(rest))
	return util.rz_strbuf_drain(result)
}

// Returns a copy of source without the aliases which do not depend on the
// architecture, or nil if it has an unknown system call.
@(private = "file")
prepare_source :: proc "contextless" (a: ^Asm, source: cstring) -> [^]u8 {
	text := util.rz_str_replace(([^]u8)(util.rz_str_dup(source)), ",,", "\n", 1)
	if text == nil {
		return nil
	}
	// If there are several lines, a ';' starts a comment.
	if line_end := ([^]u8)(libc.strchr(cstring(text), '\n')); line_end != nil {
		if libc.strchr(cstring(line_end[1:]), '\n') != nil {
			util.rz_str_replace_char(text, ';', '#')
		}
	}
	address: [32]u8
	util.snprintf(raw_data(address[:]), len(address), "0x%llx", c.ulonglong(a.pc))
	text = util.rz_str_replace(text, "$$", cstring(raw_data(address[:])), 1)
	if text != nil && a.syscall != nil {
		text = replace_syscalls(a.syscall, text)
	}
	return text
}

// Cut text at each line end and ';'. Returns the number of lines, whose starts
// are in the result, or nil if there is not enough memory.
@(private = "file")
split_lines :: proc "contextless" (text: [^]u8) -> (lines: [^][^]u8, count: int) {
	SEPARATORS :: ";\n\r"
	count = 1
	for index := 0; text[index] != 0; index += 1 {
		switch text[index] {
		case ';', '\n', '\r':
			count += 1
		}
	}
	lines = ([^][^]u8)(util.malloc(c.size_t(count) * size_of([^]u8)))
	if lines == nil {
		return nil, 0
	}
	line := text
	for index in 0 ..< count {
		lines[index] = line
		line = line[libc.strcspn(cstring(line), SEPARATORS):]
		if index + 1 < count {
			line[0] = 0
			line = line[1:]
		}
	}
	return
}

// Mirrors IS_SEPARATOR(). For AVR, a ':' is a part of the operand.
@(private = "file")
is_line_separator :: proc "contextless" (character: u8, is_avr: bool) -> bool {
	switch character {
	case ' ', '\t', '\n', '\r', ',', ';', '[', ']', '(', ')', '{', '}':
		return true
	case ':':
		return !is_avr
	}
	return false
}

// Cut the comment after a '#', unless it is likely the start of an immediate.
@(private = "file")
cut_comment :: proc "contextless" (line: [^]u8) {
	hash := ([^]u8)(libc.strchr(cstring(line), '#'))
	if hash == nil {
		return
	}
	// The second operand of 8051 is often "#symbol".
	comma := ([^]u8)(libc.strchr(cstring(line), ','))
	if comma != nil && uintptr(comma) < uintptr(hash) {
		is_second_operand := true
		for position := comma[1:]; position != hash; position = position[1:] {
			if libc.isspace(c.int(position[0])) == 0 {
				is_second_operand = false
				break
			}
		}
		if is_second_operand {
			return
		}
	}
	switch hash[1] {
	case '0' ..= '9', '-':
		return
	}
	hash[0] = 0
}

// The bytes, equs and offsets of the source which is assembled.
@(private = "file")
Assembler :: struct {
	a:           ^Asm,
	code:        ^Asm_Code,
	// The bytes of the last instruction or directive.
	op:          Asm_Op,
	has_labels:  bool,
	line_number: c.int,
}

@(private = "file")
Line_Status :: enum {
	// The line has no bytes.
	Empty,
	Assembled,
	Failed,
}

// If line starts with a label, add it, and return the text after it.
@(private = "file")
define_label :: proc "contextless" (state: ^Assembler, line: [^]u8) -> [^]u8 {
	colon := ([^]u8)(libc.strchr(cstring(line), ':'))
	if colon == nil || libc.strchr(cstring(line), ' ') != nil {
		return line
	}
	// A ':' alone, which AVR operands can start with, is no label.
	if line[1] != 0 {
		address := state.a.pc
		if alignment := u64(state.code.code_align); state.code.code_align > 1 {
			address += alignment - address % alignment
		}
		value := util.rz_str_newf("0x%llx", c.ulonglong(address))
		if value != nil {
			util.ht_ss_insert(state.a.flags, cstring(line), value)
			colon[0] = 0
			rz_asm_code_set_equ(state.code, cstring(line), value)
			colon[0] = ':'
			util.free(rawptr(value))
		}
	}
	return colon[1:]
}

// Assemble one line. size is added to the address and to the number of bytes,
// even if it is the negative error of a plugin.
@(private = "file")
assemble_line :: proc "contextless" (
	state: ^Assembler,
	line: [^]u8,
	is_last_stage: bool,
) -> (
	size: c.int,
	status: Line_Status,
) {
	line := line
	cut_comment(line)
	if line[0] == 0 {
		return 0, .Empty
	}
	state.line_number += 1
	if state.has_labels {
		line = define_label(state, line)
		if line[0] == 0 {
			return 0, .Empty
		}
	}
	util.rz_str_trim(line)
	if line[0] == 0 {
		return 0, .Empty
	}
	if line[0] == '.' {
		ok: bool
		size, ok = asm_directive(state.a, state.code, &state.op, line)
		if !ok {
			return 0, .Failed
		}
		if size == 0 {
			return 0, .Empty
		}
		if size < 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Something went wrong when handling the directive '%s'.\n",
				line,
			)
			return 0, .Failed
		}
		return size, .Assembled
	}
	rz_asm_op_fini(&state.op)
	state.op = {}
	if state.code.equs != nil {
		text := rz_asm_code_equ_replace(state.code, util.rz_str_dup(cstring(line)))
		size = rz_asm_assemble(state.a, &state.op, text)
		util.free(rawptr(text))
	} else {
		size = rz_asm_assemble(state.a, &state.op, cstring(line))
	}
	if is_last_stage && size < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot assemble '%s' at line %d\n",
			line,
			state.line_number,
		)
		return size, .Failed
	}
	return size, .Assembled
}

// Write the bytes of the last line at offset. Bytes which the plugin did not set
// are 0.
@(private = "file")
write_bytes :: proc "contextless" (state: ^Assembler, offset, size: c.int) -> bool {
	code := state.code
	capacity := (offset + size) * 2
	bytes := ([^]u8)(util.realloc(code.bytes, c.size_t(capacity)))
	if bytes == nil {
		return false
	}
	code.bytes = bytes
	code.len = offset + size
	source := util.rz_strbuf_get(&state.op.buf)
	count := min(c.int(min(util.rz_strbuf_length(&state.op.buf), c.size_t(max(c.int)))), size)
	copy(bytes[offset:][:count], source[:count])
	for &byte in bytes[offset + count:capacity] {
		byte = 0
	}
	return true
}

@(private = "file")
assemble_lines :: proc "contextless" (state: ^Assembler, lines: [][^]u8) -> bool {
	a := state.a
	start := a.pc
	for stage in 0 ..< STAGE_COUNT {
		if stage < LABEL_STAGE_COUNT && !state.has_labels {
			continue
		}
		is_last_stage := stage == STAGE_COUNT - 1
		in_comment := false
		a.pc = start
		offset, size: c.int
		for first in lines {
			offset += size
			a.pc += u64(size)
			size = 0
			if in_comment {
				in_comment = util.strstr(cstring(first), "*/") == nil
				continue
			}
			line := first
			is_avr := a.cur != nil && util.rz_str_startswith(a.cur.arch, "avr")
			for is_line_separator(line[0], is_avr) {
				line = line[1:]
			}
			if line[0] == '/' && line[1] == '*' {
				in_comment = util.strstr(cstring(line[2:]), "*/") == nil
				continue
			}
			status: Line_Status
			size, status = assemble_line(state, line, is_last_stage)
			if status == .Failed {
				return false
			}
			if is_last_stage && status == .Assembled && !write_bytes(state, offset, size) {
				return false
			}
		}
	}
	return true
}

// Assemble source, whose lines are separated by line ends or, if there is only
// one, by ';'. Returns nil if there is an error, which is logged.
@(export)
rz_asm_massemble :: proc "c" (a: ^Asm, source: cstring) -> ^Asm_Code {
	if source == nil {
		return nil
	}
	util.ht_ss_free(a.flags)
	a.flags = util.ht_ss_new(.Duplicate, .Duplicate)
	if a.flags == nil {
		return nil
	}
	code := rz_asm_code_new()
	if code == nil {
		return nil
	}
	code.assembly = util.rz_str_dup(source)
	code.bytes = ([^]u8)(util.calloc(1, 64))
	code.code_align = 1
	text := prepare_source(a, source)
	defer util.free(text)
	if code.assembly == nil || code.bytes == nil || text == nil {
		return (^Asm_Code)(rz_asm_code_free(code))
	}
	state := Assembler {
		a          = a,
		code       = code,
		has_labels = libc.strchr(cstring(text), ':') != nil,
	}
	defer rz_asm_op_fini(&state.op)
	lines, count := split_lines(text)
	defer util.free(lines)
	if lines == nil || !assemble_lines(&state, lines[:count]) {
		return (^Asm_Code)(rz_asm_code_free(code))
	}
	return code
}

// Returns the bytes of source, which starts at address, or nil. length may be
// nil.
@(export)
rz_asm_from_string :: proc "c" (a: ^Asm, address: u64, source: cstring, length: ^c.int) -> [^]u8 {
	rz_asm_set_pc(a, address)
	code := rz_asm_massemble(a, source)
	if code == nil {
		return nil
	}
	bytes := code.bytes
	code.bytes = nil
	if length != nil {
		length^ = code.len
	}
	rz_asm_code_free(code)
	return bytes
}

// Same as rz_asm_massemble(), but use_spp evaluates the preprocessor directives
// before.
@(export)
rz_asm_rasm_assemble :: proc "c" (a: ^Asm, source: cstring, use_spp: c.bool) -> ^Asm_Code {
	if !util.precondition(a != nil && source != nil) {
		return nil
	}
	if !use_spp {
		return rz_asm_massemble(a, source)
	}
	text := ([^]u8)(util.rz_str_dup(source))
	if text == nil {
		return nil
	}
	// The first directive is replaced twice, which also finds one inside of the
	// argument of another one.
	text = replace_directive(text, preprocessor_directives[0])
	for directive in preprocessor_directives {
		text = replace_directive(text, directive)
	}
	output := Spp_Output {
		text = util.rz_strbuf_new(""),
	}
	defer util.rz_strbuf_free(output.text)
	processor: Spp_Processor
	spp_proc_set(&processor, "spp", 1)
	spp_eval(text, &output)
	util.free(text)
	return rz_asm_massemble(a, cstring(util.rz_strbuf_get(output.text)))
}
