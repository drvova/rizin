// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Variables, strings and arithmetic expressions of the egg language.

is_variable :: proc "contextless" (text: [^]u8) -> bool {
	return text[0] == '.' || ((text[0] == '*' || text[0] == '&') && text[1] == '.')
}

// Tells if an emitter must load an operand, which rz_egg_lang_mkvar() only gives the
// address of, before it can use its value: `*.var0`, `&.var0` and a size as in `.var0:1`.
must_load_operand :: proc "contextless" (operand: cstring) -> bool {
	text := skip_spaces(([^]u8)(operand))
	return text[0] == '*' || text[0] == '&' || (text[0] == '.' && find_character(text, ':') != nil)
}

// Returns the level of an operator, a higher one binds more tightly, or 0.
@(private = "file")
operator_level :: proc "contextless" (text: [^]u8) -> int {
	if is_variable(text) {
		return 0
	}
	switch text[0] {
	case '-', '+':
		return 2
	case '*', '/':
		return 3
	case '^', '|', '&':
		return 4
	}
	return 0
}

// Returns the next operator, or the end of the text and level 0.
@(private = "file")
find_operator :: proc "contextless" (text: [^]u8) -> (at: [^]u8, level: int) {
	at = text
	for at[0] != 0 {
		if level = operator_level(at); level != 0 {
			return
		}
		at = at[1:]
	}
	return at, 0
}

// Same as strtol() with base 0 in C, which accepts the prefix 0b.
@(private = "file")
parse_number :: proc "contextless" (text: [^]u8) -> c.int {
	digits, is_negative := util.binary_digits(cstring(text))
	if digits == nil {
		return c.int(libc.strtol(cstring(text), nil, 0))
	}
	LIMIT :: c.ulong(max(c.long))
	magnitude := libc.strtoul(digits, nil, 2)
	return c.int(-min(magnitude, LIMIT + 1) if is_negative else min(magnitude, LIMIT))
}

// Emit an operation with register and the first operand of text.
@(private = "file")
emit_operation :: proc "contextless" (egg: ^Egg, text, register: cstring, operator: u8) {
	lang := &egg.lang
	emit := egg.remit
	copied := ([^]u8)(util.rz_str_dup(text))
	if copied == nil {
		return
	}
	defer util.free(copied)
	if end, level := find_operator(copied); level != 0 {
		end[0] = 0
	}
	operand := cstring(skip_spaces(copied))
	type: c.int = '$'
	variable: cstring
	defer util.free(rawptr(variable))
	if is_variable(([^]u8)(operand)) {
		operand_buffer: [OPERAND_SIZE]u8 = ---
		variable = rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), operand, 0)
		operand = variable
		type = ' '
		if variable != nil && lang.varxs == '*' {
			emit.load(egg, variable, lang.varsize)
			operand = emit.regs(egg, 0)
		} else if variable != nil && lang.varxs == '&' {
			emit.load_ptr(egg, variable)
			operand = emit.regs(egg, 0)
		}
	}
	if operand != nil && ([^]u8)(operand)[0] != 0 {
		emit.mathop(egg, c.int(operator), lang.varsize, type, operand, register)
	}
}

// Emit the operations of an expression from level on and return the end of what
// was handled. The result is in the register with the number level - 1.
emit_expression :: proc "contextless" (egg: ^Egg, text: [^]u8, level: int) -> [^]u8 {
	at := skip_spaces(text)
	if at[0] == 0 {
		return at
	}
	register := egg.remit.regs(egg, c.int(level - 1))
	next := at[1:]
	for {
		operator: u8 = '='
		if operator_level(at) != 0 {
			operator = at[0]
			at = at[1:]
		}
		next_level: int
		next, next_level = find_operator(next)
		if next_level > level {
			at = emit_expression(egg, at, next_level)
			emit_operation(egg, egg.remit.regs(egg, c.int(next_level - 1)), register, operator)
			next = at[1:]
		} else {
			emit_operation(egg, cstring(at), register, operator)
			at = next
			next = next[1:]
		}
		if at[0] == 0 || next_level < level {
			return at
		}
	}
}

// Replace the escape sequences \t, \n, \e and \x.. in place.
@(private = "file")
unescape :: proc "contextless" (lang: ^Lang, text: [^]u8) {
	for i := 0; text[i] != 0; i += 1 {
		if text[i] != '\\' {
			continue
		}
		length := 1
		switch text[i + 1] {
		case 't':
			text[i] = '\t'
		case 'n':
			text[i] = '\n'
		case 'e':
			text[i] = 0x1b
		case 'x':
			value := util.rz_hex_pair2bin(text[i + 2:])
			if value == -1 {
				libc.fprintf(libc.stderr, "%s:%d Error string format\n", lang.file, lang.line)
			}
			text[i] = u8(value)
			length = 3
		case:
			continue
		}
		rest := text[i + 1:]
		size := int(util.strlen(cstring(rest)))
		length = min(length, size)
		copy(rest[:size + 1], rest[length:size + 1])
	}
}

// Emit the code which stores text in the variable lang.dstvar, and release its name.
push_string :: proc "contextless" (egg: ^Egg, text: [^]u8, is_escaped: bool) {
	lang := &egg.lang
	emit := egg.remit
	emit.comment(
		egg,
		"encode %s string (%s) (%s)",
		cstring("filtered" if is_escaped else "unfiltered"),
		cstring(text),
		lang.callname,
	)
	if is_escaped {
		unescape(lang, text)
	}
	length := c.int(util.strlen(cstring(text)))
	emit.set_string(egg, lang.dstvar, cstring(text), length - length % emit.size + emit.size)
	release_text(&lang.dstvar)
}

// The operand of .arg without a number is the number of the called syscall.
@(private = "file")
syscall_number :: proc "contextless" (lang: ^Lang) -> cstring {
	if lang.callname == nil {
		libc.fprintf(libc.stderr, "NO CALLNAME\n")
		return nil
	}
	for definition in lang.syscalls[:lang.nsyscalls] {
		if equals_text(definition.name, lang.callname) {
			return util.rz_str_dup(definition.arg)
		}
	}
	libc.fprintf(libc.stderr, "Unknown arg for syscall '%s'\n", lang.callname)
	return nil
}

// name starts with a dot. Returns the operand, which is output or allocated.
@(private = "file")
variable_operand :: proc "contextless" (egg: ^Egg, output: [^]u8, name: [^]u8, delta: c.int) -> cstring {
	lang := &egg.lang
	emit := egg.remit
	output[0] = 0
	offset := delta + emit.size
	switch {
	case has_prefix(name, ".ret"):
		util.rz_str_ncpy(output, "" if emit.retvar == nil else emit.retvar, OPERAND_SIZE)
	case has_prefix(name, ".fix"):
		emit.get_var(egg, 0, output, parse_number(name[4:]) + offset - lang.stackfixed)
	case has_prefix(name, ".var"):
		emit.get_var(egg, 0, output, parse_number(name[4:]) + offset)
	case has_prefix(name, ".rarg"):
		if emit.get_ar != nil {
			emit.get_ar(egg, output, parse_number(name[5:]))
		}
	case has_prefix(name, ".arg"):
		if name[4] == 0 {
			if number := syscall_number(lang); number != nil {
				return number
			}
			break
		}
		// The fixed part of the frame is only for variables.
		offset += parse_number(name[4:]) - lang.stackfixed
		if lang.stackframe == 0 {
			// Behind the return address
			emit.get_var(egg, 3 if lang.mode == MODE_NAKED else 1, output, offset)
		} else {
			// Behind the saved frame pointer and the return address
			emit.get_var(egg, 2, output, offset + emit.size)
		}
	case has_prefix(name, ".reg"):
		util.snprintf(
			output,
			OPERAND_SIZE,
			"%%%s" if lang.attsyntax != 0 else "%s",
			emit.regs(egg, libc.atoi(cstring(name[4:]))),
		)
	case:
		libc.fprintf(libc.stderr, "Something is really wrong\n")
		return copy_text(name)
	}
	return copy_text(output)
}

// Store a string, which starts with a quote, in the fixed part of the stack and
// return the operand for the pointer to it.
@(private = "file")
string_operand :: proc "contextless" (egg: ^Egg, output: [^]u8, quoted: [^]u8) -> cstring {
	lang := &egg.lang
	text := quoted[1:]
	// The last character is the closing quote.
	length := max(int(util.strlen(cstring(text))) - 1, 0)
	// Each string has 16 bytes, or more if the emitter puts a longer one on the stack.
	offset := max(lang.nargs * 16, lang.strings_end)
	if lang.stackfixed == 0 || int(lang.stackfixed) < int(offset) + length {
		libc.fprintf(
			libc.stderr,
			"WARNING: No room in the static stackframe! (%d must be %d)\n",
			lang.stackfixed,
			offset + c.int(length),
		)
	}
	text[length] = 0

	name_buffer: [32]u8 = ---
	name := cstring(raw_data(&name_buffer))
	util.snprintf(raw_data(&name_buffer), size_of(name_buffer), ".fix%d", offset)
	destination := lang.dstvar
	lang.dstvar = util.rz_str_dup(name)
	push_string(egg, text, quoted[0] == '"')
	lang.dstvar = destination
	return rz_egg_lang_mkvar(egg, output, name, 0)
}

// Returns the operand for a variable, a string or anything else, which the
// caller frees, or nil if text is nil. output has at least OPERAND_SIZE bytes for
// the operand of a variable, which is empty if there is none. delta is added to
// the offset of a variable.
//
// Emits the code which stores a string in the stack. Sets the size and the prefix
// of the variable in the state of the parser.
@(export)
rz_egg_lang_mkvar :: proc "c" (egg: ^Egg, output: [^]u8, text: cstring, delta: c.int) -> cstring {
	if text == nil {
		return nil
	}
	lang := &egg.lang
	copied := ([^]u8)(copy_text(skip_spaces(([^]u8)(text))))
	name := copied
	lang.varsize = 'l'
	if colon := find_character(name, ':'); colon != nil {
		colon[0] = 0
		if libc.atoi(cstring(colon[1:])) == 1 {
			lang.varsize = 'b'
		}
	}
	lang.varxs = 0
	if name[0] == '*' || name[0] == '&' {
		lang.varxs = c.int(name[0])
		name = name[1:]
	}
	operand: cstring
	switch name[0] {
	case '.':
		operand = variable_operand(egg, output, name, delta + lang.stackfixed)
	case '"', '\'':
		operand = string_operand(egg, output, name)
	case:
		return cstring(copied)
	}
	util.free(copied)
	return operand
}
