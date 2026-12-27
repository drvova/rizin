// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Printing of RzIL statements with colors.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_pava :: proc(core: ^Core, addr: u64) -> u64 ---
}

// Smallest number of bytes which are read at once if more instructions are needed.
@(private = "file")
MIN_READ_SIZE :: 16

@(private = "file")
is_digit :: proc "contextless" (code_point: util.Code_Point) -> bool {
	return code_point >= '0' && code_point <= '9'
}

@(private = "file")
append_span :: proc "contextless" (buffer: ^util.String_Buffer, span: string, color: cstring) {
	if len(span) == 0 {
		return
	}
	if color != nil {
		util.rz_strbuf_append(buffer, color)
	}
	util.rz_strbuf_append_n(buffer, raw_data(span), c.size_t(len(span)))
	if color != nil {
		util.rz_strbuf_append(buffer, util.COLOR_RESET_ALL)
	}
}

// Appends the statement in ASCII notation: S-expressions, whose first word is the operation.
@(private = "file")
append_colored_body :: proc "contextless" (
	buffer: ^util.String_Buffer,
	palette: ^cons.Printable_Palette,
	statement: string,
) {
	color: cstring
	start := 0
	for i in 0 ..< len(statement) {
		switch char := statement[i]; char {
		case '(', ')':
			append_span(buffer, statement[start:i], color)
			append_span(buffer, statement[i:i + 1], palette.meta)
			start = i + 1
			color = palette.flow if char == '(' else nil
		case ' ':
			append_span(buffer, statement[start:i], color)
			util.rz_strbuf_append_n(buffer, raw_data(statement[i:]), 1)
			start = i + 1
			color = nil
		case:
			if i == start && start > 0 && statement[start - 1] == ' ' {
				color = palette.num if is_digit(util.Code_Point(char)) else palette.comment
			}
		}
	}
	append_span(buffer, statement[start:], color)
}

// Classes of the characters in the Unicode notation.
@(private = "file")
Token :: enum {
	Space,
	Name,
	Number,
	Operator,
	Parenthesis,
}

// The class depends on the previous character: digits can be a part of a name, and letters of a
// number.
@(private = "file")
next_token :: proc "contextless" (previous: Token, code_point: util.Code_Point) -> Token {
	switch code_point {
	case '0' ..= '9':
		return .Name if previous == .Name else .Number
	case 'x', 'X', '.', 'a' ..= 'f', 'A' ..= 'F', 0x2080 ..= 0x2089:
		// The last ones are the subscript digits
		if previous == .Number {
			return .Number
		}
	}
	switch code_point {
	case '_', 'a' ..= 'z', 'A' ..= 'Z':
		return .Name
	case '(', ')':
		return .Parenthesis
	case ' ', '\t', '\n', '\r':
		return .Space
	}
	return .Operator
}

@(private = "file")
token_color :: proc "contextless" (palette: ^cons.Printable_Palette, token: Token) -> cstring {
	switch token {
	case .Space:
		return nil
	case .Name:
		return palette.comment
	case .Number:
		return palette.num
	case .Operator:
		return palette.flow
	case .Parenthesis:
		return palette.meta
	}
	return nil
}

@(private = "file")
append_colored_unicode_body :: proc "contextless" (
	buffer: ^util.String_Buffer,
	palette: ^cons.Printable_Palette,
	statement: string,
) {
	token := Token.Space
	start, i := 0, 0
	for i < len(statement) {
		code_point: util.Code_Point
		rest := statement[i:]
		size := util.rz_utf8_decode(raw_data(rest), c.size_t(len(rest)), &code_point, false)
		next := next_token(token, code_point)
		if next != token {
			append_span(buffer, statement[start:i], token_color(palette, token))
			token = next
			start = i
		}
		i += max(1, int(size))
	}
	append_span(buffer, statement[start:], token_color(palette, token))
}

@(private = "file")
append_colored_address :: proc "contextless" (
	buffer: ^util.String_Buffer,
	palette: ^cons.Printable_Palette,
	addr: u64,
	delimiter: c.int,
) {
	util.rz_strbuf_appendf(buffer, "%s0x%llx" + util.COLOR_RESET_ALL + "%c", palette.label, addr, delimiter)
}

@(private = "file")
text_of :: proc "contextless" (buffer: ^util.String_Buffer) -> string {
	return string(util.rz_strbuf_get(buffer)[:util.rz_strbuf_length(buffer)])
}

@(private = "file")
stringify_unicode :: proc "contextless" (
	effect: ^il.Effect,
	addr: u64,
	buffer: ^util.String_Buffer,
) -> bool {
	// Further lines start behind the address
	address_length := util.snprintf(nil, 0, "0x%llx", addr)
	stringify_context := il.Stringify_Context {
		indent           = c.size_t(address_length) + 1,
		indent_increment = 2,
	}
	return il.rz_il_op_effect_stringify_unicode(&stringify_context, effect, buffer)
}

// Prints only the statement, without its address and a newline.
@(export)
rz_core_il_colorize_body :: proc "c" (ctx: ^cons.Context, statement: cstring, console: ^cons.Cons) {
	if !util.precondition(ctx != nil && console != nil) || util.str_is_empty(statement) {
		return
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	append_colored_body(&buffer, &ctx.pal, string(statement))
	cons.rz_cons_strcat(console, cstring(util.rz_strbuf_get(&buffer)))
	util.rz_strbuf_fini(&buffer)
}

@(private = "file")
arrow_target :: proc "contextless" (addr: u64, reflines: ^util.Pointer_Vector) -> u64 {
	if !util.precondition(reflines != nil) {
		return max(u64)
	}
	for refline in ([^]^arch.Analysis_Refline)(reflines.v.a)[:reflines.v.len] {
		if refline.from == addr {
			return refline.to
		}
	}
	return max(u64)
}

@(private = "file")
reset_jump_shortcuts :: proc "contextless" (core: ^Core) {
	if core.keep_asmqjmps {
		return
	}
	core.asmqjmps_count = 0
	shortcuts := util.realloc(core.asmqjmps, ASMQJMPS_NUM * size_of(u64))
	if shortcuts != nil {
		core.asmqjmps_size = ASMQJMPS_NUM
		core.asmqjmps = ([^]u64)(shortcuts)
		util.memset(shortcuts, 0xff, ASMQJMPS_NUM * size_of(u64))
	}
}

// Appends the text of the instruction at the start of bytes. Returns the size of the instruction and
// the target of its arrow.
@(private = "file")
append_instruction :: proc "contextless" (
	core: ^Core,
	buffer: ^util.String_Buffer,
	addr: u64,
	bytes: []u8,
	options: ^Il_Print_Options,
	reflines: ^util.Pointer_Vector,
) -> (
	size: int,
	arrow: u64,
) {
	arrow = max(u64)
	delimiter: c.int = '\n' if options.pretty else ' '
	if .Unallocated in core.print.flags && !io.rz_io_is_valid_offset(core.io, addr, 0) {
		util.rz_strbuf_appendf(buffer, "0x%llx%cunmapped", addr, delimiter)
		return 1, arrow
	}
	rz_core_seek_arch_bits(core, addr)
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	op_size := arch.rz_analysis_op(
		core.analysis,
		&op,
		addr,
		raw_data(bytes),
		u64(len(bytes)),
		arch.OP_MASK_IL,
	)
	if op_size < 1 {
		util.rz_strbuf_appendf(buffer, "0x%llx%cinvalid", addr, delimiter)
		arch.rz_analysis_op_fini(&op)
		return 1, arrow
	}
	size = int(op.size)
	if op.il_op == nil {
		when arch.BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "Empty IL at 0x%08llx...", op.addr)
		}
		util.rz_strbuf_appendf(buffer, "0x%llx%cempty il", op.addr, delimiter)
		arch.rz_analysis_op_fini(&op)
		return
	}
	statement: util.String_Buffer
	util.rz_strbuf_init(&statement)
	if !options.unicode {
		il.rz_il_op_effect_stringify(op.il_op, &statement, bool(options.pretty))
	} else if !stringify_unicode(op.il_op, op.addr, &statement) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to stringify unicode IL at 0x%08llx\n",
			op.addr,
		)
		// What was written until the failure stays in front of the message
		util.rz_strbuf_append(buffer, cstring(util.rz_strbuf_get(&statement)))
		util.rz_strbuf_appendf(buffer, "0x%llx%c ustringify failed", op.addr, delimiter)
		util.rz_strbuf_fini(&statement)
		arch.rz_analysis_op_fini(&op)
		return
	}
	text := text_of(&statement)
	palette := &core.cons.current.pal
	if !options.colorize {
		util.rz_strbuf_appendf(buffer, "0x%llx%c", op.addr, delimiter)
		util.rz_strbuf_append(buffer, cstring(raw_data(text)))
	} else {
		append_colored_address(buffer, palette, op.addr, delimiter)
		if options.unicode {
			append_colored_unicode_body(buffer, palette, text)
		} else {
			append_colored_body(buffer, palette, text)
		}
		if options.unicode || len(text) == 0 {
			util.rz_strbuf_append(buffer, "\n")
		}
	}
	util.rz_strbuf_fini(&statement)
	arrow = arrow_target(rz_core_pava(core, addr), reflines)
	arch.rz_analysis_op_fini(&op)
	return
}

// Decodes up to line_count instructions (the block size for 0) and appends their texts to
// options.vec. Returns the number of the instructions.
@(export)
rz_core_il_print_rzil :: proc "c" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	length, line_count: c.size_t,
	options: ^Il_Print_Options,
) -> c.int {
	if !util.precondition(
		core != nil && bytes != nil && options != nil && (line_count != 0 || length != 0),
	) {
		return 0
	}
	if options.vec == nil {
		return 0
	}
	line_count := int(line_count) if line_count != 0 else int(core.blocksize)
	min_op_size := max(1, int(arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)))
	block := bytes[:length]
	block_addr := addr
	// Set if the bytes of the caller are not enough
	owned: rawptr
	count := 0
	for {
		reflines := arch.rz_analysis_reflines_get(
			core.analysis,
			block_addr,
			raw_data(block),
			u64(len(block)),
			c.int(line_count),
			c.int(config.rz_config_get_i(core.config, "asm.lines.out")),
			c.int(
				config.rz_config_get_b(core.config, "asm.lines") &&
				config.rz_config_get_b(core.config, "asm.lines.call"),
			),
		)
		arch.rz_analysis_set_reflines(core.analysis, reflines)
		reset_jump_shortcuts(core)

		next := block_addr
		for offset := 0; count < line_count && offset < len(block); count += 1 {
			at := block_addr + u64(offset)
			buffer: util.String_Buffer
			util.rz_strbuf_init(&buffer)
			size, arrow := append_instruction(core, &buffer, at, block[offset:], options, reflines)
			if size == 0 {
				size = min_op_size
			}
			item := (^Disassembly_Text)(util.calloc(1, size_of(Disassembly_Text)))
			item.offset = rz_core_pava(core, at)
			item.arrow = arrow
			item.text = cstring(util.rz_strbuf_drain_nofree(&buffer))
			if util.rz_vector_push(&options.vec.v, &item) == nil {
				util.free(rawptr(item.text))
				util.free(item)
			}
			offset += size
			next = at + u64(size)
		}
		arch.rz_analysis_set_reflines(core.analysis, nil)
		util.rz_pvector_free(reflines)

		if options.cbytes || count >= line_count {
			break
		}
		size := max(len(block), MIN_READ_SIZE)
		util.free(owned)
		owned = util.malloc(c.size_t(size))
		if owned == nil {
			break
		}
		block = ([^]u8)(owned)[:size]
		block_addr = next
		io.rz_io_read_at_mapped(core.io, block_addr, raw_data(block), c.size_t(size))
	}
	util.free(owned)
	return c.int(count)
}

// Prints the statements of the instructions until one without IL, and what the validation finds.
@(export)
rz_core_il_cons_print :: proc "c" (core: ^Core, iterator: ^util.Iterator, pretty, unicode: c.bool) {
	if !util.precondition(core != nil && iterator != nil) {
		return
	}
	colorize := i64(config.rz_config_get_i(core.config, "scr.color")) > 0
	delimiter: c.int = '\n' if pretty else ' '
	// Without RzIL in the plugin the statements cannot be validated.
	plugin := arch.rz_analysis_plugin_current(core.analysis)
	has_il := plugin != nil && plugin.il_config != nil
	vm := arch.rz_analysis_il_vm_new(core.analysis, nil) if has_il else nil
	validation := il.rz_il_validate_global_context_new_from_vm(vm.vm) if vm != nil else nil
	palette := &core.cons.current.pal
	buffer: util.String_Buffer

	for {
		op := (^arch.Analysis_Op)(util.rz_iterator_next(iterator))
		if op == nil {
			break
		}
		if op.il_op == nil {
			when arch.BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "Empty IL at 0x%08llx...\n", op.addr)
			}
			break
		}
		util.rz_strbuf_init(&buffer)
		if !unicode {
			il.rz_il_op_effect_stringify(op.il_op, &buffer, bool(pretty))
		} else if !stringify_unicode(op.il_op, op.addr, &buffer) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to stringify IL at 0x%08llx\n",
				op.addr,
			)
			util.rz_strbuf_fini(&buffer)
			break
		}
		if colorize {
			text := text_of(&buffer)
			line: util.String_Buffer
			util.rz_strbuf_init(&line)
			append_colored_address(&line, palette, op.addr, delimiter)
			if unicode {
				append_colored_unicode_body(&line, palette, text)
			} else {
				append_colored_body(&line, palette, text)
			}
			cons.rz_cons_println(core.cons, cstring(util.rz_strbuf_get(&line)))
			util.rz_strbuf_fini(&line)
		} else {
			cons.rz_cons_printf(core.cons, "0x%llx%c", op.addr, delimiter)
			cons.rz_cons_println(core.cons, cstring(util.rz_strbuf_get(&buffer)))
		}
		if validation != nil {
			type: il.Effect_Type
			report: cstring
			il.rz_il_validate_effect(op.il_op, validation, nil, &type, &report)
			if report != nil {
				cons.rz_cons_println(core.cons, report)
				util.free(rawptr(report))
			}
		}
		util.rz_strbuf_fini(&buffer)
	}
	arch.rz_analysis_il_vm_free(vm)
	il.rz_il_validate_global_context_free(validation)
}
