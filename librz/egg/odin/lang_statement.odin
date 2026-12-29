// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Statements and blocks of the egg language.

@(private = "file")
DSTVAL_SIZE :: 4096

// The longest label is "  __begin_%d_%d_%d\n" and shorter than this.
@(private = "file")
LABEL_SIZE :: 128

@(private = "file")
set_callname :: proc "contextless" (lang: ^Lang, name: cstring) {
	release_text(&lang.callname)
	lang.nargs = 0
	copied := ([^]u8)(copy_text(skip_spaces(([^]u8)(name))))
	end := 0
	for copied[end] != 0 && !is_space(copied[end]) {
		end += 1
	}
	copied[end] = 0
	lang.callname = cstring(copied)
	lang.pushargs = c.int(!equals_text(name, "goto") && !equals_text(name, "break"))
}

@(private = "file")
reset_callname :: proc "contextless" (lang: ^Lang) {
	release_text(&lang.callname)
	lang.nargs = 0
}

// Set the buffer for the content of a block. It is the one of the syscall body
// between "@syscall() {" and its end.
@(private = "file")
set_block_buffer :: proc "contextless" (lang: ^Lang, buffer: rawptr) {
	if rawptr(lang.dstval) != rawptr(lang.syscallbody) {
		util.free(rawptr(lang.dstval))
	}
	lang.dstval = cstring(buffer)
	lang.ndstval = 0
}

// Returns the content of a string or an alias, which the caller frees, or nil.
@(private = "file")
find_alias :: proc "contextless" (lang: ^Lang, text: [^]u8) -> cstring {
	if text[0] == '"' {
		return copy_text(text)
	}
	end := 0
	for text[end] != 0 && !is_space(text[end]) {
		end += 1
	}
	text[end] = 0
	for alias in lang.aliases[:lang.nalias] {
		if equals_text(cstring(text), alias.name) {
			return util.rz_str_dup(alias.content)
		}
	}
	return nil
}

// Returns the path of an include, which the caller frees. prefix is a directory
// or the name of an environment variable after a '$'.
@(private = "file")
find_include :: proc "contextless" (prefix, file: cstring) -> cstring {
	directory := prefix
	from_environment: [^]u8
	defer util.free(from_environment)
	if directory == nil {
		directory = ""
	} else if ([^]u8)(directory)[0] == '$' {
		from_environment = util.rz_sys_getenv(cstring(([^]u8)(directory)[1:]))
		directory = "" if from_environment == nil else cstring(from_environment)
	}
	if places := util.rz_sys_getenv(INCDIR_ENV); places != nil {
		defer util.free(places)
		place := places
		for place != nil {
			next := find_character(place, ':')
			if next != nil {
				next[0] = 0
				next = next[1:]
			}
			path := util.rz_str_newf("%s/%s/%s", cstring(place), directory, file)
			if util.rz_file_exists(path) {
				return path
			}
			util.free(rawptr(path))
			place = next
		}
	}
	return util.rz_str_newf("%s/%s", directory, file)
}

@(private = "file")
push_argument :: proc "contextless" (egg: ^Egg, text: [^]u8) {
	lang := &egg.lang
	operand_buffer: [OPERAND_SIZE]u8 = ---
	operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), cstring(text), 0)
	replace_text(&lang.ctxpush[egg.context_], operand)
	lang.nargs += 1
	if lang.pushargs != 0 {
		egg.remit.push_arg(egg, lang.varxs, lang.nargs, operand)
	}
}

// Handle the arguments of a call or a condition from the last to the first.
@(private = "file")
push_arguments :: proc "contextless" (egg: ^Egg, text: [^]u8) {
	is_inside := false
	#reverse for character, i in text[:util.strlen(cstring(text))] {
		if character == '"' {
			is_inside = !is_inside
		} else if character == ',' && !is_inside {
			text[i] = 0
			push_argument(egg, skip_spaces(text[i + 1:]))
		}
	}
	push_argument(egg, text)
}

@(private = "file")
define_alias :: proc "contextless" (egg: ^Egg, content: cstring) {
	lang := &egg.lang
	if lang.dstvar == nil {
		libc.fprintf(libc.stderr, "does not set name or content for alias\n")
		return
	}
	egg.remit.equ(egg, lang.dstvar, content)
	if int(lang.nalias) >= len(lang.aliases) {
		libc.fprintf(libc.stderr, "global-buffer-overflow in aliases\n")
		return
	}
	index := lang.nalias
	for alias, i in lang.aliases[:lang.nalias] {
		if equals_text(lang.dstvar, alias.name) {
			index = c.int(i)
			break
		}
	}
	if index == lang.nalias {
		lang.nalias += 1
	}
	replace_text(&lang.aliases[index].name, lang.dstvar)
	replace_text(&lang.aliases[index].content, util.rz_str_dup(content))
	lang.dstvar = nil
	lang.mode = MODE_NORMAL
}

@(private = "file")
define_syscall :: proc "contextless" (lang: ^Lang, number: cstring) {
	if lang.dstvar == nil {
		libc.fprintf(libc.stderr, "does not set name or arg for syscall\n")
		return
	}
	if int(lang.nsyscalls) >= len(lang.syscalls) {
		libc.fprintf(libc.stderr, "global-buffer-overflow in syscalls\n")
		return
	}
	index := lang.nsyscalls
	for definition, i in lang.syscalls[:lang.nsyscalls] {
		if equals_text(lang.dstvar, definition.name) {
			index = c.int(i)
			break
		}
	}
	if index == lang.nsyscalls {
		lang.nsyscalls += 1
	}
	replace_text(&lang.syscalls[index].name, lang.dstvar)
	replace_text(&lang.syscalls[index].arg, util.rz_str_dup(number))
	lang.dstvar = nil
}

// text is a string or an alias of one.
@(private = "file")
set_include_directory :: proc "contextless" (lang: ^Lang, text: [^]u8) {
	release_text(&lang.includedir)
	content := find_alias(lang, skip_spaces(text))
	if content == nil {
		return
	}
	defer util.free(rawptr(content))
	quote := find_character(([^]u8)(content), '"')
	if quote == nil {
		libc.fprintf(libc.stderr, "wrong include syntax\n")
		return
	}
	directory := quote[1:]
	if end := find_character(directory, '"'); end != nil {
		end[0] = 0
	} else {
		libc.fprintf(libc.stderr, "loss back quote in include directory\n")
	}
	lang.includedir = copy_text(directory)
}

// The size of the variables of a function and, after a comma, of its strings.
@(private = "file")
set_frame :: proc "contextless" (egg: ^Egg, text: [^]u8) {
	lang := &egg.lang
	fixed: c.int
	if comma := find_character(text, ','); comma != nil {
		comma[0] = 0
		fixed = libc.atoi(cstring(comma[1:]))
	}
	lang.stackframe = libc.atoi(cstring(text)) + fixed
	lang.stackfixed = fixed
	if lang.mode != MODE_NAKED {
		egg.remit.frame(egg, lang.stackframe + lang.stackfixed)
	}
}

// Handle the content of parentheses or of a string, which is changed.
finish_element :: proc "contextless" (egg: ^Egg, text: [^]u8) {
	lang := &egg.lang
	if egg.context_ != 0 {
		if lang.slurp == '"' {
			if lang.mode == MODE_NORMAL {
				if lang.dstvar == nil {
					lang.dstvar = util.rz_str_dup(".fix0")
				}
				push_string(egg, text, true)
			}
			return
		}
		arguments := text
		if lang.callname != nil && (contains_text(lang.callname, "while") || contains_text(lang.callname, "if")) {
			replace_text(&lang.conditionstr, copy_text(text))
			// The emitters negate the comparison with 0.
			if operand := skip_spaces(text); operand[0] == '!' {
				arguments = operand[1:]
			}
			// Only the left side is an argument, the branch reads the other one.
			if skip_spaces(arguments)[0] != '"' {
				arguments[libc.strcspn(cstring(arguments), "<>=!")] = 0
			}
		}
		lang.nargs = 0
		lang.strings_end = 0
		if lang.mode == MODE_GOTO {
			lang.mode = MODE_NORMAL
		}
		push_arguments(egg, arguments)
		return
	}
	switch lang.mode {
	case MODE_ALIAS:
		define_alias(egg, cstring(text))
	case MODE_SYSCALL:
		define_syscall(lang, cstring(text))
	case MODE_GOTO:
		egg.remit.jmp(egg, cstring(terminate_element(lang)), 0)
	case MODE_INCLUDE:
		set_include_directory(lang, text)
	case:
		set_frame(egg, text)
	}
	clear_element(lang)
}

// Handle "name@type(" outside of a function.
@(private = "file")
begin_definition :: proc "contextless" (egg: ^Egg, name: [^]u8, type: cstring) {
	lang := &egg.lang
	lang.mode = MODE_NORMAL
	switch {
	case contains_text(type, "env"):
		replace_text(&lang.setenviron, copy_text(skip_spaces(name)))
		lang.slurp = 0
	case contains_text(type, "fastcall"):
	case contains_text(type, "syscall"):
		if name[0] != 0 {
			lang.mode = MODE_SYSCALL
			replace_text(&lang.dstvar, copy_text(skip_spaces(name)))
			return
		}
		lang.mode = MODE_INLINE
		body := util.calloc(1, DSTVAL_SIZE)
		set_block_buffer(lang, body)
		replace_text(&lang.syscallbody, cstring(body))
		release_text(&lang.dstvar)
	case contains_text(type, "include"):
		lang.mode = MODE_INCLUDE
		replace_text(&lang.includefile, copy_text(skip_spaces(name)))
	case contains_text(type, "alias"):
		lang.mode = MODE_ALIAS
		copied := ([^]u8)(copy_text(skip_spaces(name)))
		end := 0
		for copied[end] != 0 && !is_space(copied[end]) {
			end += 1
		}
		copied[end] = 0
		replace_text(&lang.dstvar, cstring(copied))
	case contains_text(type, "data"):
		lang.mode = MODE_DATA
		replace_text(&lang.dstvar, copy_text(skip_spaces(name)))
		set_block_buffer(lang, util.malloc(DSTVAL_SIZE))
	case contains_text(type, "naked"):
		lang.mode = MODE_NAKED
		rz_egg_printf(egg, "%s:\n", cstring(name))
	case contains_text(type, "inline"):
		lang.mode = MODE_INLINE
		replace_text(&lang.dstvar, copy_text(skip_spaces(name)))
		set_block_buffer(lang, util.malloc(DSTVAL_SIZE))
	case:
		if ([^]u8)(type)[0] != 0 {
			rz_egg_printf(egg, "\n.%s %s\n", type, cstring(name))
		}
		rz_egg_printf(egg, "%s:\n", cstring(name))
	}
}

// Handle what is in front of parentheses or a string: a definition, a call or
// an assignment. text is changed and does not start with spaces.
begin_statement :: proc "contextless" (egg: ^Egg, text: [^]u8) {
	lang := &egg.lang
	if egg.context_ == 0 {
		if at := find_character(text, '@'); at != nil {
			at[0] = 0
			begin_definition(egg, text, cstring(at[1:]))
		} else if equals_text(cstring(text), "goto") {
			lang.mode = MODE_GOTO
		} else {
			egg.remit.call(egg, cstring(text), 0)
		}
		return
	}
	if equal := find_character(text, '='); equal != nil {
		equal[0] = 0
		replace_text(&lang.dstvar, copy_text(text))
		if value := skip_spaces(equal[1:]); value[0] != 0 {
			set_callname(lang, cstring(value))
		}
		return
	}
	set_callname(lang, cstring(text))
	egg.remit.comment(egg, "rcc_fun %d (%s)", egg.context_, lang.callname)
}

// Set the text which ends the current block and drop the ones of inner blocks.
@(private = "file")
set_nested :: proc "contextless" (egg: ^Egg, text: cstring) {
	INNER_LEVELS :: 9
	lang := &egg.lang
	context_ := int(egg.context_)
	replace_text(&lang.nested[context_], util.rz_str_dup(text))
	for &inner in lang.nested[context_ + 1:min(context_ + 1 + INNER_LEVELS, len(lang.nested))] {
		release_text(&inner)
	}
}

// Emit the branch to label, which is taken if the current condition is false, and forget
// the condition.
@(private = "file")
emit_branch :: proc "contextless" (egg: ^Egg, label: cstring) {
	lang := &egg.lang
	less, greater, equal, not: [^]u8
	if condition := ([^]u8)(lang.conditionstr); condition != nil {
		less = find_character(condition, '<')
		greater = find_character(condition, '>')
		equal = find_character(condition, '=')
		not = find_character(condition, '!')
	}
	// The emitters pop the left side before they use the right one.
	lang.nargs = 0
	egg.remit.branch(egg, less, greater, equal, not, lang.varsize, label)
	release_text(&lang.conditionstr)
}

// Emit the branch for the condition in front of a block.
@(private = "file")
emit_condition :: proc "contextless" (egg: ^Egg, is_opened: bool) {
	lang := &egg.lang
	emit := egg.remit
	outer := egg.context_ - 1
	emit.comment(egg, "cond frame %s (%s)", lang.callname, cstring(skip_spaces(raw_data(&lang.elem))))
	is_while := equals_text(lang.callname, "while")
	if is_while {
		label: [LABEL_SIZE]u8 = ---
		util.snprintf(
			raw_data(&label),
			size_of(label),
			"__begin_%d_%d_%d",
			lang.nfunctions,
			outer,
			lang.nestedi[outer] - 1,
		)
		text: [WHILE_END_SIZE]u8 = ---
		emit.get_while_end(egg, raw_data(&text), lang.ctxpush[outer], cstring(raw_data(&label)))
		if is_opened {
			set_nested(egg, cstring(raw_data(&text)))
		}
		set_callname(lang, "if")
	}
	if !is_while && !equals_text(lang.callname, "if") {
		return
	}
	label: [LABEL_SIZE]u8 = ---
	util.snprintf(
		raw_data(&label),
		size_of(label),
		"__end_%d_%d_%d",
		lang.nfunctions,
		outer,
		lang.nestedi[outer] - 1,
	)
	emit_branch(egg, cstring(raw_data(&label)))
	reset_callname(lang)
}

@(private = "file")
enter_context :: proc "contextless" (egg: ^Egg) {
	lang := &egg.lang
	if egg.context_ < 0 || egg.context_ >= MAX_CONTEXT {
		return
	}
	lang.nestedi[egg.context_] += 1
	replace_text(
		&lang.nested_callname[egg.context_],
		nil if lang.callname == nil else util.rz_str_dup(lang.callname),
	)
	egg.context_ += 1
	lang.lastctxdelta = 1
	if lang.callname != nil {
		emit_condition(egg, true)
	}
}

@(private = "file")
leave_context :: proc "contextless" (egg: ^Egg) {
	lang := &egg.lang
	if egg.context_ <= 0 || egg.context_ > MAX_CONTEXT {
		return
	}
	egg.context_ -= 1
	lang.lastctxdelta = -1
	if egg.context_ > 0 {
		if lang.callname != nil {
			emit_condition(egg, false)
		}
		return
	}
	if lang.mode != MODE_NAKED {
		egg.remit.frame_end(egg, lang.stackframe + lang.stackfixed, lang.nbrackets)
	}
	if lang.mode == MODE_NORMAL {
		lang.stackframe = 0
	}
	lang.mode = MODE_NORMAL
}

// Whether the block with the given index was opened by an "if" and has an
// element in ifelse_table.
@(private = "file")
is_if_block :: proc "contextless" (lang: ^Lang, outer, index: c.int) -> bool {
	callname := lang.nested_callname[outer]
	return callname != nil && contains_text(callname, "if") && index >= 0 && int(index) < len(lang.ifelse_table[outer])
}

open_block :: proc "contextless" (egg: ^Egg) {
	lang := &egg.lang
	current := egg.context_
	if current > 0 {
		if current >= MAX_CONTEXT {
			libc.fprintf(libc.stderr, "Sinking before overflow\n")
			egg.context_ = 0
			return
		}
		callname := lang.nested_callname[current]
		if callname != nil && contains_text(callname, "if") && contains_text(cstring(raw_data(&lang.elem)), "else") {
			clear_element(lang)
			if index := lang.nestedi[current] - 1; is_if_block(lang, current, index) {
				replace_text(
					&lang.ifelse_table[current][index],
					util.rz_str_newf("  __end_%d_%d_%d", lang.nfunctions, current, lang.nestedi[current]),
				)
			}
		}
		rz_egg_printf(egg, "  __begin_%d_%d_%d:\n", lang.nfunctions, current, lang.nestedi[current])
	}
	enter_context(egg)
}

close_block :: proc "contextless" (egg: ^Egg) {
	lang := &egg.lang
	if egg.context_ <= 0 || egg.context_ > MAX_CONTEXT {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: unexpected '}'\n")
		return
	}
	if lang.nested[egg.context_] != nil {
		rz_egg_printf(egg, "%s", lang.nested[egg.context_])
		release_text(&lang.nested[egg.context_])
	}
	if egg.context_ > 1 {
		outer := egg.context_ - 1
		index := lang.nestedi[outer] - 1
		if is_if_block(lang, outer, index) {
			label: [LABEL_SIZE]u8 = ---
			util.snprintf(raw_data(&label), size_of(label), "__ifelse_%d_%d", outer, index)
			egg.remit.jmp(egg, cstring(raw_data(&label)), 0)
			replace_text(
				&lang.ifelse_table[outer][index],
				util.rz_str_newf("__end_%d_%d_%d", lang.nfunctions, outer, index),
			)
		}
		rz_egg_printf(egg, "  __end_%d_%d_%d:\n", lang.nfunctions, outer, index)
	}
	lang.nbrackets += 1
	leave_context(egg)
	if egg.context_ != 0 {
		return
	}
	// The end of a function, which is followed by the jumps out of its if blocks.
	rz_egg_printf(egg, "\n")
	for &labels, i in lang.ifelse_table {
		for j in 0 ..< clamp(int(lang.nestedi[i]), 0, len(labels)) {
			if labels[j] != nil {
				rz_egg_printf(egg, "  __ifelse_%d_%d:\n", c.int(i), c.int(j))
				egg.remit.jmp(egg, labels[j], 0)
				release_text(&labels[j])
			}
		}
	}
	lang.nbrackets = 0
	lang.nfunctions += 1
}

@(private = "file")
append_to_block :: proc "contextless" (lang: ^Lang, character: u8) {
	if lang.dstval != nil && lang.ndstval < DSTVAL_SIZE - 1 {
		([^]u8)(lang.dstval)[lang.ndstval] = character
		lang.ndstval += 1
	}
}

@(private = "file")
emit_data :: proc "contextless" (egg: ^Egg) {
	lang := &egg.lang
	([^]u8)(lang.dstval)[lang.ndstval] = 0
	egg.remit.comment(egg, "data (%s)(%s)size=(%d)\n", lang.dstvar, lang.dstval, lang.stackframe)
	rz_egg_printf(egg, ".data\n%s:\n", lang.dstvar)
	is_string := skip_spaces(([^]u8)(lang.dstval))[0] == '"'
	count := lang.stackframe if lang.stackframe != 0 else 1
	for i in 0 ..< count {
		if is_string {
			end: cstring = "\"\\x00\"" if i == count - 1 else ""
			rz_egg_printf(egg, ".ascii %s%s\n", lang.dstval, end)
		} else {
			rz_egg_printf(egg, ".long %s\n", lang.dstval)
		}
	}
	rz_egg_printf(egg, ".text\n")
}

// Parse "NUMBER) { ... }" of a data definition. Returns true at its end.
parse_data :: proc "contextless" (egg: ^Egg, character: u8) -> bool {
	lang := &egg.lang
	if lang.dstval == nil {
		return false
	}
	if character == '{' {
		enter_context(egg)
		lang.inlinectr += 1
		if lang.inlinectr == 1 {
			lang.ndstval = 0
			return false
		}
	} else if lang.inlinectr == 0 {
		if character == ')' {
			([^]u8)(lang.dstval)[lang.ndstval] = 0
			lang.stackframe = libc.atoi(lang.dstval)
			lang.ndstval = 0
		} else {
			append_to_block(lang, character)
		}
		return false
	}
	if character == '}' && egg.context_ < 2 {
		lang.inlinectr = 0
		leave_context(egg)
		lang.slurp = 0
		lang.mode = MODE_NORMAL
		if lang.dstvar != nil {
			emit_data(egg)
			release_text(&lang.dstvar)
			release_text(&lang.dstval)
			lang.ndstval = 0
			egg.context_ = 0
			return true
		}
	}
	append_to_block(lang, character)
	return false
}

// Parse the rest of an inline definition or of the syscall body. Returns true at
// its end.
parse_inline :: proc "contextless" (egg: ^Egg, character: u8) -> bool {
	lang := &egg.lang
	if character == '{' {
		enter_context(egg)
		lang.inlinectr += 1
		if lang.inlinectr == 1 {
			return false
		}
	} else if lang.inlinectr == 0 {
		return false
	}
	if character == '}' && egg.context_ < 2 {
		leave_context(egg)
		lang.slurp = 0
		lang.mode = MODE_NORMAL
		lang.inlinectr = 0
		if lang.dstvar == nil && rawptr(lang.dstval) == rawptr(lang.syscallbody) {
			lang.dstval = nil
			return true
		}
		if lang.dstval != nil && lang.dstvar != nil {
			([^]u8)(lang.dstval)[lang.ndstval] = 0
			if int(lang.ninlines) < len(lang.inlines) {
				lang.inlines[lang.ninlines] = {
					name = copy_text(skip_spaces(([^]u8)(lang.dstvar))),
					body = copy_text(skip_spaces(([^]u8)(lang.dstval))),
				}
				lang.ninlines += 1
			}
			release_text(&lang.dstvar)
			release_text(&lang.dstval)
			return true
		}
		libc.fprintf(libc.stderr, "Parse error\n")
	}
	append_to_block(lang, character)
	if lang.dstval != nil {
		([^]u8)(lang.dstval)[lang.ndstval] = 0
	}
	return false
}

@(private = "file")
include_file :: proc "contextless" (egg: ^Egg, depth: int) -> bool {
	lang := &egg.lang
	drop_last_of_element(lang)
	path := find_include(lang.includedir, lang.includefile)
	if path == nil {
		libc.fprintf(libc.stderr, "Cannot find include file '%s'\n", cstring(raw_data(&lang.elem)))
		return true
	}
	defer util.free(rawptr(path))
	release_text(&lang.includefile)
	release_text(&lang.includedir)
	reset_callname(lang)
	text := util.rz_file_slurp(path, nil)
	if text == nil {
		libc.fprintf(libc.stderr, "Cannot find '%s'\n", path)
		return true
	}
	defer util.free(text)
	line := lang.line + 1
	clear_element(lang)
	lang.line = 0
	is_parsed := parse_nested(egg, text, depth)
	lang.line = line
	return is_parsed
}

@(private = "file")
Call_Result :: enum {
	Unknown,
	Done,
	Aborted,
}

@(private = "file")
call_syscall :: proc "contextless" (egg: ^Egg, name: cstring, depth: int) -> Call_Result {
	lang := &egg.lang
	emit := egg.remit
	is_known := false
	for definition in lang.syscalls[:lang.nsyscalls] {
		if equals_text(name, definition.name) {
			is_known = true
			break
		}
	}
	if !is_known {
		return .Unknown
	}
	emit.comment(egg, "set syscall args")
	emit.syscall_args(egg, lang.nargs)
	emit.comment(egg, "syscall")
	// A copy, because the body can define another one.
	body := util.rz_str_dup(lang.syscallbody) if lang.syscallbody != nil else emit.syscall(egg, lang.nargs)
	defer util.free(rawptr(body))
	lang.docall = 0
	end_line(egg, depth)
	if body == nil {
		libc.fprintf(libc.stderr, "Cannot get @syscall payload\n")
		return .Done
	}
	return .Done if parse_nested(egg, ([^]u8)(body), depth) else .Aborted
}

@(private = "file")
call_inline :: proc "contextless" (egg: ^Egg, name: cstring, depth: int) -> Call_Result {
	lang := &egg.lang
	for inline in lang.inlines[:lang.ninlines] {
		if equals_text(name, inline.name) {
			egg.remit.comment(egg, "inline")
			lang.docall = 0
			end_line(egg, depth)
			return .Done if parse_nested(egg, ([^]u8)(inline.body), depth) else .Aborted
		}
	}
	return .Unknown
}

// Handle a call whose arguments are already pushed, or the end of a do loop.
@(private = "file")
finish_call :: proc "contextless" (egg: ^Egg, depth: int) -> bool {
	lang := &egg.lang
	emit := egg.remit
	if equal := find_character(([^]u8)(lang.callname), '='); equal != nil {
		equal[0] = 0
	}
	name := skip_spaces(([^]u8)(lang.callname))
	operand_buffer: [OPERAND_SIZE]u8 = ---
	output := raw_data(&operand_buffer)
	callee := rz_egg_lang_mkvar(egg, output, cstring(name), 0)
	defer util.free(rawptr(callee))
	if equals_text(callee, "while") {
		if lang.lastctxdelta >= 0 || egg.context_ < 1 {
			libc.fprintf(libc.stderr, "ERROR: Unsupported while syntax\n")
			return true
		}
		label: [LABEL_SIZE]u8 = ---
		util.snprintf(
			raw_data(&label),
			size_of(label),
			"__begin_%d_%d_%d\n",
			lang.nfunctions,
			egg.context_,
			lang.nestedi[egg.context_] - 1,
		)
		if lang.conditionstr != nil && libc.strpbrk(lang.conditionstr, "<>=!") != nil {
			end: [LABEL_SIZE]u8 = ---
			util.snprintf(
				raw_data(&end),
				size_of(end),
				"__done_%d_%d_%d",
				lang.nfunctions,
				egg.context_,
				lang.nestedi[egg.context_] - 1,
			)
			emit_branch(egg, cstring(raw_data(&end)))
			emit.jmp(egg, cstring(raw_data(&label)), 0)
			rz_egg_printf(egg, "  %s:\n", cstring(raw_data(&end)))
		} else {
			emit.while_end(egg, cstring(raw_data(&label)))
		}
		lang.nargs = 0
	} else {
		result := call_syscall(egg, callee, depth)
		if result == .Unknown {
			result = call_inline(egg, callee, depth)
		}
		switch result {
		case .Aborted:
			reset_callname(lang)
			return false
		case .Done:
			lang.docall = 0
		case .Unknown:
			if name[0] == '.' {
				emit.call(egg, callee, 1)
			} else {
				emit.comment(egg, "call in egg->lang.mode %d", lang.mode)
				emit.call(egg, callee, 0)
			}
		}
	}
	if lang.nargs > 0 {
		emit.restore_stack(egg, lang.nargs * emit.size)
		lang.nargs = 0
	}
	if lang.dstvar != nil {
		output[0] = 0
		result := rz_egg_lang_mkvar(egg, output, lang.dstvar, 0)
		if output[0] == 0 {
			libc.fprintf(libc.stderr, "Cannot resolve variable '%s'\n", lang.dstvar)
		} else {
			emit.get_result(egg, cstring(output))
		}
		util.free(rawptr(result))
		release_text(&lang.dstvar)
	}
	reset_callname(lang)
	return true
}

// Handle an assignment, a break or an instruction which is only an operand.
@(private = "file")
finish_assignment :: proc "contextless" (egg: ^Egg) {
	EXPRESSION_LEVEL :: 2
	lang := &egg.lang
	emit := egg.remit
	text := skip_spaces(terminate_element(lang))
	if text[0] == 0 {
		return
	}
	equal := find_character(text, '=')
	if equal == nil {
		if equals_text(cstring(text), "break") {
			emit.trap(egg)
			reset_callname(lang)
		} else {
			emit.mathop(egg, '=', 'l', '$', cstring(text), nil)
		}
		return
	}
	register := emit.regs(egg, EXPRESSION_LEVEL - 1)
	equal[0] = 0
	emit.mathop(egg, '=', 'l', '$', "0", register)
	// The operands are parts of elem, which no callback changes.
	emit_expression(egg, skip_spaces(equal[1:]), EXPRESSION_LEVEL)

	operand_buffer: [OPERAND_SIZE]u8 = ---
	output := raw_data(&operand_buffer)
	destination := rz_egg_lang_mkvar(egg, output, cstring(text), 0)
	type: c.int = '$'
	if is_variable(([^]u8)(destination)) {
		// The name of an unknown variable
		replace_text(&destination, rz_egg_lang_mkvar(egg, output, destination, 0))
		if lang.varxs == '*' || lang.varxs == '&' {
			libc.fprintf(libc.stderr, "not support for *ptr in egg->lang.dstvar\n")
		}
		type = ' '
	}
	emit.mathop(egg, '=', lang.varsize, type, register, destination)
	util.free(rawptr(destination))
}

// Handle the end of a statement, which is inside of depth includes, inlines and
// syscall bodies. Returns false if the statement was aborted.
finish_statement :: proc "contextless" (egg: ^Egg, depth: int) -> bool {
	lang := &egg.lang
	if lang.setenviron != nil {
		drop_last_of_element(lang)
		util.rz_sys_setenv(lang.setenviron, cstring(raw_data(&lang.elem)))
		release_text(&lang.setenviron)
		return true
	}
	if lang.includefile != nil {
		return include_file(egg, depth)
	}
	lang.docall = 1
	switch {
	case lang.callname == nil:
		finish_assignment(egg)
		return true
	case equals_text(lang.callname, "goto"):
		if lang.nargs != 1 {
			libc.fprintf(libc.stderr, "Invalid number of arguments for goto()\n")
			return true
		}
		egg.remit.jmp(egg, lang.ctxpush[egg.context_], 0)
	case equals_text(lang.callname, "break"):
		egg.remit.trap(egg)
	case:
		return finish_call(egg, depth)
	}
	reset_callname(lang)
	return true
}
