// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The state of the parser of the egg language, and the splitting of its
// characters into elements, statements and blocks. It emits assembly through
// egg.remit as soon as something is complete.

INCDIR_ENV :: "EGG_INCDIR"

// Relative to the prefix of the installation.
@(private = "file")
INCDIR_PATH :: "/lib/rizin/" + util.RZ_VERSION + "/egg"

// Includes, inlines and syscall bodies inside of each other.
@(private = "file")
MAX_DEPTH :: 64

// Index of the last element of the arrays with an element for each context.
MAX_CONTEXT :: len(Lang{}.nested) - 1

// The values of Lang.mode, which mirror the ones of egg_lang.c.
MODE_NORMAL :: 0
MODE_ALIAS :: 1
MODE_INCLUDE :: 2
MODE_DATA :: 3
MODE_INLINE :: 4
MODE_NAKED :: 5
MODE_SYSCALL :: 6
MODE_GOTO :: 8

@(private = "file")
Result :: enum c.int {
	// The rest of the statement must be skipped.
	Aborted     = -2,
	Unsupported = -1,
	Continue    = 0,
	// The end of a data or inline block
	Block_End   = 1,
}

is_space :: proc "contextless" (character: u8) -> bool {
	switch character {
	case ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

skip_spaces :: proc "contextless" (text: [^]u8) -> [^]u8 {
	text := text
	for is_space(text[0]) {
		text = text[1:]
	}
	return text
}

// Returns the first occurrence of character in text, or nil.
find_character :: proc "contextless" (text: [^]u8, character: u8) -> [^]u8 {
	return libc.strchr(cstring(text), c.int(character))
}

contains_text :: proc "contextless" (text: cstring, part: cstring) -> bool {
	return util.strstr(text, part) != nil
}

equals_text :: proc "contextless" (a, b: cstring) -> bool {
	return util.strcmp(a, b) == 0
}

has_prefix :: proc "contextless" (text: [^]u8, prefix: string) -> bool {
	for i in 0 ..< len(prefix) {
		if text[i] != prefix[i] {
			return false
		}
	}
	return true
}

copy_text :: proc "contextless" (text: [^]u8) -> cstring {
	return util.rz_str_dup(cstring(text))
}

release_text :: proc "contextless" (text: ^cstring) {
	util.free(rawptr(text^))
	text^ = nil
}

// Free the string in place and set it to text, which must be owned by the
// caller. text can't be a part of the old string.
replace_text :: proc "contextless" (place: ^cstring, text: cstring) {
	util.free(rawptr(place^))
	place^ = text
}

// Append to the current element. An element which is too long is cut, and elem_n
// is the size of the buffer from then on, which rz_egg_compile() reports.
@(private = "file")
append_to_element :: #force_inline proc "contextless" (lang: ^Lang, character: u8) {
	if lang.elem_n < len(lang.elem) - 1 {
		lang.elem[lang.elem_n] = character
	}
	if lang.elem_n < len(lang.elem) {
		lang.elem_n += 1
	}
}

// Terminate the current element and return it.
terminate_element :: proc "contextless" (lang: ^Lang) -> [^]u8 {
	lang.elem[min(lang.elem_n, len(lang.elem) - 1)] = 0
	return raw_data(&lang.elem)
}

clear_element :: proc "contextless" (lang: ^Lang) {
	lang.elem[0] = 0
	lang.elem_n = 0
}

// Remove the last character of the element, which is a closing quote.
drop_last_of_element :: proc "contextless" (lang: ^Lang) {
	if lang.elem_n > 0 {
		lang.elem[lang.elem_n - 1] = 0
	}
}

@(export)
rz_egg_lang_init :: proc "c" (egg: ^Egg) {
	lang := &egg.lang
	lang.varsize = 'l'
	lang.failed = 0
	lang.docall = 1
	lang.line = 1
	lang.file = "stdin"
	lang.oc = '\n'
	lang.mode = MODE_NORMAL
}

// Free everything which the parser owns and reset its state.
@(export)
rz_egg_lang_free :: proc "c" (egg: ^Egg) {
	lang := &egg.lang
	// Not only the first nsyscalls, because callers forget the syscalls by
	// setting it to 0.
	for &definition in lang.syscalls {
		release_text(&definition.name)
		release_text(&definition.arg)
	}
	for &alias in lang.aliases[:lang.nalias] {
		release_text(&alias.name)
		release_text(&alias.content)
	}
	for &inline in lang.inlines[:lang.ninlines] {
		release_text(&inline.name)
		release_text(&inline.body)
	}
	for i in 0 ..= MAX_CONTEXT {
		release_text(&lang.ctxpush[i])
		release_text(&lang.nested[i])
		release_text(&lang.nested_callname[i])
		for &label in lang.ifelse_table[i] {
			release_text(&label)
		}
	}
	if rawptr(lang.dstval) != rawptr(lang.syscallbody) {
		release_text(&lang.dstval)
	}
	release_text(&lang.syscallbody)
	release_text(&lang.conditionstr)
	release_text(&lang.includefile)
	release_text(&lang.setenviron)
	release_text(&lang.mathline)
	release_text(&lang.callname)
	release_text(&lang.dstvar)
	release_text(&lang.includedir)
	lang^ = {}
}

// Add a directory in front of the ones where includes are searched.
@(export)
rz_egg_lang_include_path :: proc "c" (egg: ^Egg, path: cstring) {
	directories := util.rz_sys_getenv(INCDIR_ENV)
	if directories == nil || directories[0] == 0 {
		rz_egg_lang_include_init(egg)
		util.free(directories)
		directories = util.rz_sys_getenv(INCDIR_ENV)
	}
	extended := util.rz_str_newf("%s:%s", path, "" if directories == nil else cstring(directories))
	util.free(directories)
	if extended != nil {
		util.rz_sys_setenv(INCDIR_ENV, extended)
		util.free(rawptr(extended))
	}
}

// Search includes in the current directory and in the installation.
@(export)
rz_egg_lang_include_init :: proc "c" (egg: ^Egg) {
	directories := util.rz_str_newf(".:%s/%s", util.rz_path_prefix(egg.sys_path), cstring(INCDIR_PATH))
	util.rz_sys_setenv(INCDIR_ENV, directories)
	util.free(rawptr(directories))
}

// Parse the content of an include, an inline or a syscall body, which is inside
// of depth others. Returns false if the statement which caused this must be
// aborted.
parse_nested :: proc "contextless" (egg: ^Egg, text: [^]u8, depth: int) -> bool {
	lang := &egg.lang
	if depth >= MAX_DEPTH {
		libc.fprintf(
			libc.stderr,
			"%s:%d Includes, inlines and syscalls are nested too deeply\n",
			lang.file,
			lang.line,
		)
		return false
	}
	for i := 0; text[i] != 0; i += 1 {
		if parse_character(egg, text[i], depth + 1) == .Aborted || lang.elem_n >= len(lang.elem) {
			return false
		}
	}
	return true
}

// End the line of a statement before its inline or syscall body is parsed.
end_line :: proc "contextless" (egg: ^Egg, depth: int) {
	parse_character(egg, '\n', depth)
}

// Text which is copied to the assembly up to the end of the line, except for
// variables in backquotes.
@(private = "file")
parse_quoted :: proc "contextless" (egg: ^Egg, character: u8) {
	lang := &egg.lang
	switch {
	case lang.quotelinevar != 1:
		if character == '`' {
			lang.elem_n = 0
			lang.quotelinevar = 1
		} else {
			rz_egg_printf(egg, "%c", c.int(character))
		}
	case character == '`':
		name := terminate_element(lang)
		lang.elem_n = 0
		operand_buffer: [OPERAND_SIZE]u8 = ---
		operand := rz_egg_lang_mkvar(egg, raw_data(&operand_buffer), cstring(name), 0)
		rz_egg_printf(egg, "%s", operand)
		util.free(rawptr(operand))
		lang.quotelinevar = 0
	case:
		append_to_element(lang, character)
	}
}

// The content of parentheses or of a string.
@(private = "file")
parse_enclosed :: proc "contextless" (egg: ^Egg, character: u8) -> Result {
	lang := &egg.lang
	if lang.slurp != '"' && c.int(character) == lang.slurpin {
		libc.fprintf(
			libc.stderr,
			"%s:%d Nesting of expressions not yet supported\n",
			lang.file,
			lang.line,
		)
		return .Unsupported
	}
	if c.int(character) == lang.slurp && lang.oc != '\\' {
		if lang.elem_n > 0 {
			finish_element(egg, terminate_element(lang))
		} else {
			lang.elem[0] = 0
			if egg.context_ == 0 {
				// A function without a frame, and not a call without arguments
				lang.stackframe = 0
				lang.stackfixed = 0
				if lang.mode != MODE_NAKED {
					egg.remit.frame(egg, 0)
				}
			}
		}
		lang.elem_n = 0
		lang.slurp = 0
	} else {
		append_to_element(lang, character)
	}
	terminate_element(lang)
	return .Continue
}

@(private = "file")
parse_code :: proc "contextless" (egg: ^Egg, character: u8, depth: int) -> Result {
	lang := &egg.lang
	switch character {
	case ';':
		if !finish_statement(egg, depth) {
			return .Aborted
		}
		// The next statement can be on the same line.
		clear_element(lang)
	case '"':
		lang.slurp = '"'
	case '(':
		lang.slurpin = '('
		lang.slurp = ')'
	case '{':
		open_block(egg)
		clear_element(lang)
	case '}':
		close_block(egg)
		clear_element(lang)
	case ':':
		if lang.oc == '\n' || lang.oc == '}' {
			lang.quoteline = '\n'
		} else {
			append_to_element(lang, character)
		}
	case '#':
		if lang.oc == '\n' {
			lang.skipline = 1
		}
	case '/':
		if lang.oc == '/' {
			lang.skipline = 1
		} else {
			append_to_element(lang, character)
		}
	case:
		append_to_element(lang, character)
	}
	if lang.slurp != 0 {
		// The element is what is in front of the parenthesis or the string.
		if lang.elem_n != 0 {
			begin_statement(egg, skip_spaces(terminate_element(lang)))
		}
		lang.elem_n = 0
	}
	return .Continue
}

@(private = "file")
parse_character :: proc "contextless" (egg: ^Egg, character: u8, depth: int) -> Result {
	lang := &egg.lang
	// oc is compared as a char, which is signed.
	extended := c.int(i8(character))
	if character == '\n' {
		lang.line += 1
		lang.elem_n = 0
	}
	if lang.skipline != 0 {
		if character != '\n' {
			lang.oc = extended
			return .Continue
		}
		lang.skipline = 0
	}
	switch lang.mode {
	case MODE_DATA:
		return .Block_End if parse_data(egg, character) else .Continue
	case MODE_INLINE:
		return .Block_End if parse_inline(egg, character) else .Continue
	}
	if lang.quoteline != 0 {
		if extended != lang.quoteline {
			parse_quoted(egg, character)
			lang.oc = extended
			return .Continue
		}
		rz_egg_printf(egg, "\n")
		lang.quoteline = 0
	}
	if lang.commentmode != 0 {
		if character == '/' && lang.oc == '*' {
			lang.commentmode = 0
		}
		lang.oc = extended
		return .Continue
	}
	if character == '*' && lang.oc == '/' {
		lang.commentmode = 1
	}
	result := parse_enclosed(egg, character) if lang.slurp != 0 else parse_code(egg, character, depth)
	if result == .Continue && character != '\t' && character != ' ' {
		lang.oc = extended
	}
	return result
}

// Parse the next character of the program. Returns 0 to continue, 1 at the end
// of a data or inline block, or a negative number if the current statement is
// not supported.
@(export)
rz_egg_lang_parsechar :: proc "c" (egg: ^Egg, character: i8) -> c.int {
	return c.int(parse_character(egg, u8(character), 0))
}
