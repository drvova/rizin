// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Assembles one instruction, or source code with labels and directives.
package rz_arch

import "core:c"
import "core:c/libc"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// The sizes of the instructions depend on the addresses of the labels, which depend on
// these sizes. An instruction which got longer again this often keeps its size, because
// some programs have no solution with the shortest instructions.
@(private = "file")
MAX_REGROWN :: 8
// Each stage can shorten only one of a chain of jumps.
@(private = "file")
MAX_STAGES :: 8192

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

// Cut text at each line end and ';'. Returns the lines and their number, or nil if
// there is not enough memory.
@(private = "file")
split_lines :: proc "contextless" (text: [^]u8) -> (lines: [^]Line, count: int) {
	SEPARATORS :: ";\n\r"
	count = 1
	for index := 0; text[index] != 0; index += 1 {
		switch text[index] {
		case ';', '\n', '\r':
			count += 1
		}
	}
	lines = ([^]Line)(util.calloc(c.size_t(count), size_of(Line)))
	if lines == nil {
		return nil, 0
	}
	line := text
	for index in 0 ..< count {
		lines[index].text = line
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

// What the last stage found out about a line.
@(private = "file")
Line :: struct {
	text:    [^]u8,
	// The address of the label.
	label:   u64,
	// The size of the instruction or the directive.
	size:    c.int,
	// The number of times it got longer after it had got shorter.
	regrown: u8,
	shrunk:  bool,
}

// The state of the source which is assembled.
@(private = "file")
Assembler :: struct {
	a:             ^Asm,
	code:          ^Asm_Code,
	equs:          Equ_Index,
	// The size of the memory for the bytes of the code.
	capacity:      int,
	// The bytes of the last instruction or directive.
	op:            Asm_Op,
	has_labels:    bool,
	line_number:   c.int,
	// This stage changed no address of a label.
	settled:       bool,
	// The first instruction with an error, which may be only one until the labels
	// are known.
	failed:        [^]u8,
	failed_number: c.int,
}

@(private = "file")
Line_Status :: enum {
	// The line has no bytes.
	Empty,
	Assembled,
	// The instruction has an error.
	Invalid,
	Failed,
}

// If line starts with a label, add it, and return the text after it.
@(private = "file")
define_label :: proc "contextless" (state: ^Assembler, info: ^Line, line: [^]u8) -> [^]u8 {
	colon := ([^]u8)(libc.strchr(cstring(line), ':'))
	if colon == nil || libc.strchr(cstring(line), ' ') != nil {
		return line
	}
	// A ':' alone, which AVR operands can start with, is no label.
	if line[1] != 0 {
		address := state.a.pc
		value := util.rz_str_newf("0x%llx", c.ulonglong(address))
		if value != nil {
			util.ht_ss_insert(state.a.flags, cstring(line), value)
			colon[0] = 0
			equ_index_set(&state.equs, cstring(line), value)
			colon[0] = ':'
			util.free(rawptr(value))
		}
		if info.label != address {
			info.label = address
			state.settled = false
		}
	}
	return colon[1:]
}

// Update the size of the line, and extend the instruction in the op if its size must
// not change any more. Returns the size, or 0 if it cannot be extended.
@(private = "file")
settle_size :: proc "contextless" (state: ^Assembler, info: ^Line, size: c.int) -> c.int {
	if size > info.size {
		if info.shrunk && info.regrown < MAX_REGROWN {
			info.regrown += 1
		}
		info.shrunk = false
	} else if size < info.size {
		if info.regrown == MAX_REGROWN {
			extended :=
				util.rz_strbuf_length(&state.op.buf) == c.size_t(size) &&
				append_nops(state.a, &state.op.buf, info.size - size)
			return info.size if extended else 0
		}
		info.shrunk = true
	}
	info.size = size
	return size
}

// Assemble one line. size is added to the address and to the number of bytes.
@(private = "file")
assemble_line :: proc "contextless" (
	state: ^Assembler,
	info: ^Line,
	line: [^]u8,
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
		line = define_label(state, info, line)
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
		size, ok = asm_directive(state.a, &state.equs, &state.op, line)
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
	if text := ([^]u8)(util.rz_str_dup(cstring(line))); text != nil {
		text = equ_index_replace(&state.equs, text)
		size = rz_asm_assemble(state.a, &state.op, cstring(text))
		util.free(text)
	}
	if size > 0 {
		size = settle_size(state, info, size)
	}
	if size < 1 {
		if state.failed == nil {
			state.failed = line
			state.failed_number = state.line_number
		}
		return info.size, .Invalid
	}
	return size, .Assembled
}

// Write the bytes of the last line at offset. Bytes which the plugin did not set
// are 0.
@(private = "file")
write_bytes :: proc "contextless" (state: ^Assembler, offset, size: c.int) -> bool {
	code := state.code
	end := int(offset) + int(size)
	if end > int(max(i32)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "The assembled code is too large.\n")
		return false
	}
	if end > state.capacity {
		bytes := ([^]u8)(util.realloc(code.bytes, c.size_t(end * 2)))
		if bytes == nil {
			return false
		}
		code.bytes = bytes
		state.capacity = end * 2
	}
	code.len = c.int(end)
	source := util.rz_strbuf_get(&state.op.buf)
	count := min(c.int(min(util.rz_strbuf_length(&state.op.buf), c.size_t(max(c.int)))), size)
	copy(code.bytes[offset:][:count], source[:count])
	for &byte in code.bytes[offset + count:end] {
		byte = 0
	}
	return true
}

// Assemble all lines once from the address start.
@(private = "file")
assemble_stage :: proc "contextless" (state: ^Assembler, lines: []Line, start: u64) -> bool {
	a := state.a
	a.pc = start
	state.code.len = 0
	state.line_number = 0
	state.failed = nil
	in_comment := false
	offset, size: c.int
	for &info in lines {
		offset += size
		a.pc += u64(size)
		size = 0
		if in_comment {
			in_comment = util.strstr(cstring(info.text), "*/") == nil
			continue
		}
		line := info.text
		is_avr := a.cur != nil && util.rz_str_startswith(a.cur.arch, "avr")
		for is_line_separator(line[0], is_avr) {
			line = line[1:]
		}
		if line[0] == '/' && line[1] == '*' {
			in_comment = util.strstr(cstring(line[2:]), "*/") == nil
			continue
		}
		status: Line_Status
		size, status = assemble_line(state, &info, line)
		if status == .Failed {
			return false
		}
		if status == .Assembled && !write_bytes(state, offset, size) {
			return false
		}
	}
	return true
}

// The settings which directives can change.
@(private = "file")
Mode :: struct {
	plugin:                   ^Asm_Plugin,
	cpu, features, platforms: cstring,
	bits:                     c.int,
	syntax:                   c.int,
	big_endian:               c.int,
}

@(private = "file")
save_mode :: proc "contextless" (a: ^Asm) -> Mode {
	return {
		plugin = a.cur,
		cpu = util.rz_str_dup(a.cpu),
		features = util.rz_str_dup(a.features),
		platforms = util.rz_str_dup(a.platforms),
		bits = a.bits,
		syntax = a.syntax,
		big_endian = a.big_endian,
	}
}

@(private = "file")
free_mode :: proc "contextless" (mode: ^Mode) {
	util.free(rawptr(mode.cpu))
	util.free(rawptr(mode.features))
	util.free(rawptr(mode.platforms))
}

// Set the mode at the start of the source again, which the directives of the last
// stage changed.
@(private = "file")
restore_mode :: proc "contextless" (a: ^Asm, mode: Mode) {
	if a.cur != mode.plugin && mode.plugin != nil {
		// rz_asm_use() would keep a plugin whose architecture has this name.
		finish_asm_plugin(a)
		a.cur = nil
		rz_asm_use(a, mode.plugin.name)
	}
	rz_asm_set_cpu(a, mode.cpu)
	rz_asm_set_features(a, mode.features)
	rz_asm_set_platforms(a, mode.platforms)
	a.bits = mode.bits
	a.syntax = mode.syntax
	a.big_endian = mode.big_endian
}

// Assemble all lines again until the addresses of the labels do not change any more.
@(private = "file")
assemble_lines :: proc "contextless" (state: ^Assembler, lines: []Line) -> bool {
	start := state.a.pc
	mode := save_mode(state.a)
	defer free_mode(&mode)
	for stage in 0 ..< MAX_STAGES {
		if stage > 0 {
			restore_mode(state.a, mode)
		}
		// The first stage does not know the names which are defined behind their use.
		state.settled = stage > 0
		if !assemble_stage(state, lines, start) {
			return false
		}
		if !state.settled {
			continue
		}
		if state.failed != nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Cannot assemble '%s' at line %d\n",
				state.failed,
				state.failed_number,
			)
			return false
		}
		for &byte in state.code.bytes[state.code.len:state.capacity] {
			byte = 0
		}
		return true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Cannot find the addresses of the labels, because the sizes of the instructions do not settle.\n",
	)
	return false
}

// Assemble source, whose lines are separated by line ends or, if there is only
// one, by ';'. Returns nil if there is an error, which is logged.
@(export)
rz_asm_massemble :: proc "c" (a: ^Asm, source: cstring) -> ^Asm_Code {
	INITIAL_CAPACITY :: 64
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
	code.bytes = ([^]u8)(util.calloc(1, INITIAL_CAPACITY))
	code.code_align = 1
	text := prepare_source(a, source)
	defer util.free(text)
	if code.assembly == nil || code.bytes == nil || text == nil {
		return (^Asm_Code)(rz_asm_code_free(code))
	}
	state := Assembler {
		a          = a,
		code       = code,
		capacity   = INITIAL_CAPACITY,
		has_labels = libc.strchr(cstring(text), ':') != nil,
	}
	defer equ_index_fini(&state.equs)
	defer rz_asm_op_fini(&state.op)
	lines, count := split_lines(text)
	defer util.free(lines)
	if lines == nil || !equ_index_init(&state.equs, code) || !assemble_lines(&state, lines[:count]) {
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
