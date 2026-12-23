// SPDX-FileCopyrightText: 2023 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

// Mirrors the macro of the same name, which is only defined if PCRE2 is built
// with its JIT compiler. Meson passes the value.
SUPPORTS_PCRE2_JIT :: #config(SUPPORTS_PCRE2_JIT, true)

// PCRE2 stays a C library. Its opaque structures are rawptr, and so is text,
// whose element size depends on the function.
@(private = "file", default_calling_convention = "c")
foreign _ {
	pcre2_config_8 :: proc(what: u32, value: rawptr) -> c.int ---
	pcre2_compile_8 :: proc(pattern: rawptr, length: c.size_t, flags: u32, status: ^c.int, offset: ^c.size_t, compile_context: rawptr) -> rawptr ---
	pcre2_code_copy_with_tables_8 :: proc(code: rawptr) -> rawptr ---
	pcre2_code_free_8 :: proc(code: rawptr) ---
	pcre2_compile_context_create_8 :: proc(general_context: rawptr) -> rawptr ---
	pcre2_compile_context_free_8 :: proc(compile_context: rawptr) ---
	pcre2_set_newline_8 :: proc(compile_context: rawptr, newline: u32) -> c.int ---
	pcre2_match_8 :: proc(code, text: rawptr, length, offset: c.size_t, flags: u32, data, match_context: rawptr) -> c.int ---
	pcre2_match_data_create_from_pattern_8 :: proc(code, general_context: rawptr) -> rawptr ---
	pcre2_match_data_free_8 :: proc(data: rawptr) ---
	pcre2_get_ovector_pointer_8 :: proc(data: rawptr) -> [^]c.size_t ---
	pcre2_match_context_create_8 :: proc(general_context: rawptr) -> rawptr ---
	pcre2_match_context_free_8 :: proc(match_context: rawptr) ---
	pcre2_jit_compile_8 :: proc(code: rawptr, flags: u32) -> c.int ---
	pcre2_jit_stack_create_8 :: proc(start_size, max_size: c.size_t, general_context: rawptr) -> rawptr ---
	pcre2_jit_stack_assign_8 :: proc(match_context, callback, callback_data: rawptr) ---
	pcre2_jit_stack_free_8 :: proc(stack: rawptr) ---

	pcre2_config_16 :: proc(what: u32, value: rawptr) -> c.int ---
	pcre2_compile_16 :: proc(pattern: rawptr, length: c.size_t, flags: u32, status: ^c.int, offset: ^c.size_t, compile_context: rawptr) -> rawptr ---
	pcre2_code_copy_with_tables_16 :: proc(code: rawptr) -> rawptr ---
	pcre2_code_free_16 :: proc(code: rawptr) ---
	pcre2_compile_context_create_16 :: proc(general_context: rawptr) -> rawptr ---
	pcre2_compile_context_free_16 :: proc(compile_context: rawptr) ---
	pcre2_set_newline_16 :: proc(compile_context: rawptr, newline: u32) -> c.int ---
	pcre2_match_16 :: proc(code, text: rawptr, length, offset: c.size_t, flags: u32, data, match_context: rawptr) -> c.int ---
	pcre2_match_data_create_from_pattern_16 :: proc(code, general_context: rawptr) -> rawptr ---
	pcre2_match_data_free_16 :: proc(data: rawptr) ---
	pcre2_get_ovector_pointer_16 :: proc(data: rawptr) -> [^]c.size_t ---
	pcre2_match_context_create_16 :: proc(general_context: rawptr) -> rawptr ---
	pcre2_match_context_free_16 :: proc(match_context: rawptr) ---
	pcre2_jit_compile_16 :: proc(code: rawptr, flags: u32) -> c.int ---
	pcre2_jit_stack_create_16 :: proc(start_size, max_size: c.size_t, general_context: rawptr) -> rawptr ---
	pcre2_jit_stack_assign_16 :: proc(match_context, callback, callback_data: rawptr) ---
	pcre2_jit_stack_free_16 :: proc(stack: rawptr) ---

	pcre2_config_32 :: proc(what: u32, value: rawptr) -> c.int ---
	pcre2_compile_32 :: proc(pattern: rawptr, length: c.size_t, flags: u32, status: ^c.int, offset: ^c.size_t, compile_context: rawptr) -> rawptr ---
	pcre2_code_copy_with_tables_32 :: proc(code: rawptr) -> rawptr ---
	pcre2_code_free_32 :: proc(code: rawptr) ---
	pcre2_compile_context_create_32 :: proc(general_context: rawptr) -> rawptr ---
	pcre2_compile_context_free_32 :: proc(compile_context: rawptr) ---
	pcre2_set_newline_32 :: proc(compile_context: rawptr, newline: u32) -> c.int ---
	pcre2_match_32 :: proc(code, text: rawptr, length, offset: c.size_t, flags: u32, data, match_context: rawptr) -> c.int ---
	pcre2_match_data_create_from_pattern_32 :: proc(code, general_context: rawptr) -> rawptr ---
	pcre2_match_data_free_32 :: proc(data: rawptr) ---
	pcre2_get_ovector_pointer_32 :: proc(data: rawptr) -> [^]c.size_t ---
	pcre2_match_context_create_32 :: proc(general_context: rawptr) -> rawptr ---
	pcre2_match_context_free_32 :: proc(match_context: rawptr) ---
	pcre2_jit_compile_32 :: proc(code: rawptr, flags: u32) -> c.int ---
	pcre2_jit_stack_create_32 :: proc(start_size, max_size: c.size_t, general_context: rawptr) -> rawptr ---
	pcre2_jit_stack_assign_32 :: proc(match_context, callback, callback_data: rawptr) ---
	pcre2_jit_stack_free_32 :: proc(stack: rawptr) ---

	pcre2_get_error_message_8 :: proc(status: c.int, output: [^]u8, size: c.size_t) -> c.int ---
	pcre2_pattern_info_8 :: proc(code: rawptr, what: u32, value: rawptr) -> c.int ---
}

// The constants mirror pcre2.h and rz_regex.h.
REGEX_LITERAL :: 0x0200_0000
REGEX_CASELESS :: 0x0000_0008
REGEX_EXTENDED :: 0x0000_0080
REGEX_EXTENDED_MORE :: 0x0100_0000
REGEX_MULTILINE :: 0x0000_0400
REGEX_DOTALL :: 0x0000_0020
REGEX_ZERO_TERMINATED :: max(c.size_t)
REGEX_ERROR_NOMATCH :: -1

@(private = "file")
UCP :: 0x0002_0000
@(private = "file")
UTF :: 0x0008_0000
@(private = "file")
MATCH_INVALID_UTF :: 0x0400_0000
@(private = "file")
ANCHORED :: 0x8000_0000
@(private = "file")
NO_UTF_CHECK :: 0x4000_0000
@(private = "file")
NOTEMPTY_ATSTART :: 0x0000_0008
@(private = "file")
JIT_COMPLETE :: 0x0000_0001
@(private = "file")
NEWLINE_NUL :: 6
@(private = "file")
CONFIG_UNICODE :: 9
@(private = "file")
INFO_ALL_OPTIONS :: 0
@(private = "file")
INFO_NAME_COUNT :: 17
@(private = "file")
INFO_NAME_ENTRY_SIZE :: 18
@(private = "file")
INFO_NAME_TABLE :: 19

// The wildcard pattern for strings needs more than the default of 32 KiB. The
// maximum is the largest reasonable size according to the PCRE2 documentation.
@(private = "file")
JIT_STACK_MIN :: 32 * 1024
@(private = "file")
JIT_STACK_MAX :: 1024 * 1024

// Mirrors RzRegexType in rz_regex.h.
Regex_Encoding :: enum c.int {
	Utf8,
	Utf16,
	Utf32,
}

// Mirrors RzRegexMulti in rz_regex.h, whose members are owned.
Regex_Multi :: struct {
	encoding:        Regex_Encoding,
	jit_flags:       u32,
	code:            rawptr,
	// Must only be used by one thread at a time.
	jit_stack:       rawptr,
	compile_context: rawptr,
}

// Mirrors RzRegexMatch in rz_regex.h. start and length are in code units. A
// group which did not take part in a match starts at max(c.size_t).
Regex_Match :: struct {
	group, start, length: c.size_t,
}

// test_rz_regex_layout checks the C side of the same layouts.
#assert(offset_of(Regex_Multi, jit_flags) == 4)
#assert(offset_of(Regex_Multi, code) == 8)
#assert(offset_of(Regex_Multi, jit_stack) == 8 + size_of(rawptr))
#assert(offset_of(Regex_Multi, compile_context) == 8 + 2 * size_of(rawptr))
#assert(size_of(Regex_Multi) == 8 + 3 * size_of(rawptr))
#assert(offset_of(Regex_Match, start) == size_of(rawptr))
#assert(offset_of(Regex_Match, length) == 2 * size_of(rawptr))
#assert(size_of(Regex_Match) == 3 * size_of(rawptr))

// The functions of PCRE2 which exist once for each size of a code unit.
@(private = "file")
Pcre2 :: struct {
	config:                         proc "c" (what: u32, value: rawptr) -> c.int,
	compile:                        proc "c" (pattern: rawptr, length: c.size_t, flags: u32, status: ^c.int, offset: ^c.size_t, compile_context: rawptr) -> rawptr,
	code_copy_with_tables:          proc "c" (code: rawptr) -> rawptr,
	code_free:                      proc "c" (code: rawptr),
	compile_context_create:         proc "c" (general_context: rawptr) -> rawptr,
	compile_context_free:           proc "c" (compile_context: rawptr),
	set_newline:                    proc "c" (compile_context: rawptr, newline: u32) -> c.int,
	match:                          proc "c" (code, text: rawptr, length, offset: c.size_t, flags: u32, data, match_context: rawptr) -> c.int,
	match_data_create_from_pattern: proc "c" (code, general_context: rawptr) -> rawptr,
	match_data_free:                proc "c" (data: rawptr),
	get_ovector_pointer:            proc "c" (data: rawptr) -> [^]c.size_t,
	match_context_create:           proc "c" (general_context: rawptr) -> rawptr,
	match_context_free:             proc "c" (match_context: rawptr),
	jit_compile:                    proc "c" (code: rawptr, flags: u32) -> c.int,
	jit_stack_create:               proc "c" (start_size, max_size: c.size_t, general_context: rawptr) -> rawptr,
	jit_stack_assign:               proc "c" (match_context, callback, callback_data: rawptr),
	jit_stack_free:                 proc "c" (stack: rawptr),
}

@(private = "file", rodata)
pcre2 := [Regex_Encoding]Pcre2 {
	.Utf8 = {
		config                         = pcre2_config_8,
		compile                        = pcre2_compile_8,
		code_copy_with_tables          = pcre2_code_copy_with_tables_8,
		code_free                      = pcre2_code_free_8,
		compile_context_create         = pcre2_compile_context_create_8,
		compile_context_free           = pcre2_compile_context_free_8,
		set_newline                    = pcre2_set_newline_8,
		match                          = pcre2_match_8,
		match_data_create_from_pattern = pcre2_match_data_create_from_pattern_8,
		match_data_free                = pcre2_match_data_free_8,
		get_ovector_pointer            = pcre2_get_ovector_pointer_8,
		match_context_create           = pcre2_match_context_create_8,
		match_context_free             = pcre2_match_context_free_8,
		jit_compile                    = pcre2_jit_compile_8,
		jit_stack_create               = pcre2_jit_stack_create_8,
		jit_stack_assign               = pcre2_jit_stack_assign_8,
		jit_stack_free                 = pcre2_jit_stack_free_8,
	},
	.Utf16 = {
		config                         = pcre2_config_16,
		compile                        = pcre2_compile_16,
		code_copy_with_tables          = pcre2_code_copy_with_tables_16,
		code_free                      = pcre2_code_free_16,
		compile_context_create         = pcre2_compile_context_create_16,
		compile_context_free           = pcre2_compile_context_free_16,
		set_newline                    = pcre2_set_newline_16,
		match                          = pcre2_match_16,
		match_data_create_from_pattern = pcre2_match_data_create_from_pattern_16,
		match_data_free                = pcre2_match_data_free_16,
		get_ovector_pointer            = pcre2_get_ovector_pointer_16,
		match_context_create           = pcre2_match_context_create_16,
		match_context_free             = pcre2_match_context_free_16,
		jit_compile                    = pcre2_jit_compile_16,
		jit_stack_create               = pcre2_jit_stack_create_16,
		jit_stack_assign               = pcre2_jit_stack_assign_16,
		jit_stack_free                 = pcre2_jit_stack_free_16,
	},
	.Utf32 = {
		config                         = pcre2_config_32,
		compile                        = pcre2_compile_32,
		code_copy_with_tables          = pcre2_code_copy_with_tables_32,
		code_free                      = pcre2_code_free_32,
		compile_context_create         = pcre2_compile_context_create_32,
		compile_context_free           = pcre2_compile_context_free_32,
		set_newline                    = pcre2_set_newline_32,
		match                          = pcre2_match_32,
		match_data_create_from_pattern = pcre2_match_data_create_from_pattern_32,
		match_data_free                = pcre2_match_data_free_32,
		get_ovector_pointer            = pcre2_get_ovector_pointer_32,
		match_context_create           = pcre2_match_context_create_32,
		match_context_free             = pcre2_match_context_free_32,
		jit_compile                    = pcre2_jit_compile_32,
		jit_stack_create               = pcre2_jit_stack_create_32,
		jit_stack_assign               = pcre2_jit_stack_assign_32,
		jit_stack_free                 = pcre2_jit_stack_free_32,
	},
}

@(private = "file")
is_valid :: proc "contextless" (encoding: Regex_Encoding) -> bool {
	return encoding >= min(Regex_Encoding) && encoding <= max(Regex_Encoding)
}

@(private = "file")
log_compile_error :: proc "contextless" (pattern: [^]u8, length: c.size_t, status: c.int, offset: c.size_t) {
	message: [256]u8
	pcre2_get_error_message_8(status, raw_data(&message), size_of(message))
	rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Regex compilation for '%.*s' failed at %zu: %s\n",
		c.int(min(length, c.size_t(max(c.int)))),
		pattern,
		offset,
		cstring(raw_data(&message)),
	)
}

// Returns a copy of pattern with "\s" in place of unescaped spaces, or nil if
// there is no memory. An escaped space matches a space in extended patterns as
// well, so it is kept.
@(private = "file")
replace_pattern_spaces :: proc "contextless" (pattern: cstring) -> [^]u8 {
	input := str_slice(pattern)
	output := ([^]u8)(malloc(c.size_t(len(input)) * 2 + 1))
	if output == nil {
		return nil
	}
	used := 0
	escaped := false
	for value in input {
		if value == ' ' && !escaped {
			output[used] = '\\'
			output[used + 1] = 's'
			used += 2
		} else {
			output[used] = value
			used += 1
		}
		escaped = value == '\\' && !escaped
	}
	output[used] = 0
	return output
}

// Compile code for the JIT, if it is supported. A failure is only reported,
// because the pattern works without it.
@(private = "file")
compile_jit :: proc "contextless" (
	encoding: Regex_Encoding,
	code: rawptr,
	jit_flags: u32,
	pattern: [^]u8,
	length: c.size_t,
) {
	when SUPPORTS_PCRE2_JIT {
		status := pcre2[encoding].jit_compile(code, jit_flags if jit_flags != 0 else JIT_COMPLETE)
		if status < 0 {
			log_compile_error(pattern, length, status, 0)
		}
	}
}

@(private = "file")
compile :: proc "contextless" (
	encoding: Regex_Encoding,
	pattern: cstring,
	flags, jit_flags: u32,
	compile_context: rawptr,
) -> rawptr {
	library := &pcre2[encoding]
	unicode: u32
	library.config(CONFIG_UNICODE, &unicode)
	if unicode != 1 {
		rz_log(#procedure, #file, #line, .Error, nil, "Unicode not supported by PCRE2 library.\n")
		return nil
	}

	// PCRE2 ignores spaces in extended patterns, but the callers rely on them.
	text := pattern
	replaced: [^]u8
	defer free(replaced)
	if flags & (REGEX_EXTENDED | REGEX_EXTENDED_MORE) != 0 && libc.strchr(pattern, ' ') != nil {
		replaced = replace_pattern_spaces(pattern)
		if replaced == nil {
			return nil
		}
		text = cstring(replaced)
	}
	flags := flags
	flags |= UTF | MATCH_INVALID_UTF
	if flags & REGEX_LITERAL == 0 {
		flags |= UCP
	}

	BIG_ENDIAN :: ODIN_ENDIAN == .Big
	converted: rawptr
	defer free(converted)
	switch encoding {
	case .Utf8:
	case .Utf16:
		converted = rz_str_utf8_to_utf16(text, BIG_ENDIAN)
	case .Utf32:
		converted = rz_str_utf8_to_utf32(text, BIG_ENDIAN)
	}
	input := rawptr(text) if encoding == .Utf8 else converted
	status: c.int
	offset: c.size_t
	code := library.compile(input, REGEX_ZERO_TERMINATED, flags, &status, &offset, compile_context)
	if code == nil {
		log_compile_error(([^]u8)(text), strlen(text), status, offset)
		if encoding == .Utf16 {
			rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"PCRE2 pattern offset might be invalid, due to different encoding.\n",
			)
		}
		return nil
	}
	compile_jit(encoding, code, jit_flags, ([^]u8)(text), strlen(text))
	return code
}

// Compile pattern, whose spaces match white space even if it is extended.
// jit_flags is 0 unless the pattern is used for partial matches, and
// compile_context may be nil. An error is logged, and nil is returned.
@(export)
rz_regex_new :: proc "c" (pattern: cstring, flags, jit_flags: u32, compile_context: rawptr) -> rawptr {
	if !precondition(pattern != nil) {
		return nil
	}
	return compile(.Utf8, pattern, flags, jit_flags, compile_context)
}

// Same as rz_regex_new(), but the result matches UTF-16 text in the byte order
// of the host. pattern is still UTF-8.
@(export)
rz_regex_new_16 :: proc "c" (pattern: cstring, flags, jit_flags: u32, compile_context: rawptr) -> rawptr {
	if !precondition(pattern != nil) {
		return nil
	}
	return compile(.Utf16, pattern, flags, jit_flags, compile_context)
}

@(export)
rz_regex_new_32 :: proc "c" (pattern: cstring, flags, jit_flags: u32, compile_context: rawptr) -> rawptr {
	if !precondition(pattern != nil) {
		return nil
	}
	return compile(.Utf32, pattern, flags, jit_flags, compile_context)
}

@(private = "file")
jit_stack_new :: proc "contextless" (encoding: Regex_Encoding) -> rawptr {
	return pcre2[encoding].jit_stack_create(JIT_STACK_MIN, JIT_STACK_MAX, nil)
}

// Compile pattern, which is UTF-8, for text with this encoding. Only NUL is a
// newline for the result, which has its own JIT stack.
@(export)
rz_regex_new_multi :: proc "c" (
	pattern: cstring,
	flags, jit_flags: u32,
	encoding: Regex_Encoding,
) -> ^Regex_Multi {
	if !is_valid(encoding) {
		warn_if_reached()
		return nil
	}
	regex := (^Regex_Multi)(calloc(1, size_of(Regex_Multi)))
	if regex == nil {
		return nil
	}
	regex.encoding = encoding
	regex.jit_flags = jit_flags if jit_flags != 0 else JIT_COMPLETE
	library := &pcre2[encoding]
	regex.compile_context = library.compile_context_create(nil)
	if regex.compile_context == nil {
		rz_regex_free_multi(regex)
		return nil
	}
	library.set_newline(regex.compile_context, NEWLINE_NUL)
	if precondition(pattern != nil) {
		regex.code = compile(encoding, pattern, flags, regex.jit_flags, regex.compile_context)
	}
	if regex.code == nil {
		rz_regex_free_multi(regex)
		return nil
	}
	when SUPPORTS_PCRE2_JIT {
		regex.jit_stack = jit_stack_new(encoding)
		if regex.jit_stack == nil {
			warn_if_reached()
			rz_regex_free_multi(regex)
			return nil
		}
	}
	return regex
}

// Same as rz_regex_new() for bytes which are not UTF-8 and may contain a NUL.
// Spaces in extended patterns are ignored. If the pattern enables UTF itself, with
// "(*UTF)", invalid UTF-8 in the text is not matched.
@(export)
rz_regex_new_bytes :: proc "c" (
	pattern: [^]u8,
	length: c.size_t,
	flags, jit_flags: u32,
	compile_context: rawptr,
) -> rawptr {
	if !precondition(pattern != nil) {
		return nil
	}
	status: c.int
	offset: c.size_t
	code := pcre2_compile_8(pattern, length, flags, &status, &offset, compile_context)
	options: u32
	if code != nil {
		pcre2_pattern_info_8(code, INFO_ALL_OPTIONS, &options)
	}
	if options & (UTF | MATCH_INVALID_UTF) == UTF {
		// The text is not checked, so invalid UTF-8 in it would be read beyond its end.
		pcre2_code_free_8(code)
		code = pcre2_compile_8(pattern, length, flags | MATCH_INVALID_UTF, &status, &offset, compile_context)
	}
	if code == nil {
		log_compile_error(pattern, length, status, offset)
		return nil
	}
	compile_jit(.Utf8, code, jit_flags, pattern, length)
	return code
}

@(export)
rz_regex_free :: proc "c" (regex: rawptr) {
	pcre2_code_free_8(regex)
}

@(export)
rz_regex_free_16 :: proc "c" (regex: rawptr) {
	pcre2_code_free_16(regex)
}

@(export)
rz_regex_free_32 :: proc "c" (regex: rawptr) {
	pcre2_code_free_32(regex)
}

// Returns a copy which another thread can use, to be released with
// rz_regex_free_multi_clone(). Without JIT support, patterns can be shared and
// this is regex itself. Returns nil on failure.
@(export)
rz_regex_multi_clone :: proc "c" (regex: ^Regex_Multi, clone_jit: c.bool) -> ^Regex_Multi {
	if !precondition(regex != nil) {
		return nil
	}
	when SUPPORTS_PCRE2_JIT {
		if !is_valid(regex.encoding) {
			return nil
		}
		clone := (^Regex_Multi)(calloc(1, size_of(Regex_Multi)))
		if clone == nil {
			return nil
		}
		clone.encoding = regex.encoding
		clone.jit_flags = regex.jit_flags
		library := &pcre2[clone.encoding]
		clone.code = library.code_copy_with_tables(regex.code)
		if clone.code == nil {
			free(clone)
			return nil
		}
		if clone_jit {
			library.jit_compile(clone.code, clone.jit_flags)
			clone.jit_stack = jit_stack_new(clone.encoding)
			if clone.jit_stack == nil {
				rz_regex_free_multi(clone)
				return nil
			}
		}
		return clone
	} else {
		return regex
	}
}

// Release the result of rz_regex_multi_clone(), which is not a copy without JIT
// support.
@(export)
rz_regex_free_multi_clone :: proc "c" (regex: ^Regex_Multi) {
	when SUPPORTS_PCRE2_JIT {
		rz_regex_free_multi(regex)
	}
}

@(export)
rz_regex_free_multi :: proc "c" (regex: ^Regex_Multi) {
	if regex == nil {
		return
	}
	if is_valid(regex.encoding) {
		library := &pcre2[regex.encoding]
		library.code_free(regex.code)
		library.compile_context_free(regex.compile_context)
		when SUPPORTS_PCRE2_JIT {
			library.jit_stack_free(regex.jit_stack)
		}
	}
	free(regex)
}

// What is needed to match one pattern several times.
@(private = "file")
Matcher :: struct {
	encoding:             Regex_Encoding,
	code, data, context_: rawptr,
}

@(private = "file")
matcher_init :: proc "contextless" (
	encoding: Regex_Encoding,
	code, jit_stack: rawptr,
) -> (
	matcher: Matcher,
	ok: bool,
) {
	library := &pcre2[encoding]
	matcher = {encoding, code, library.match_data_create_from_pattern(code, nil), nil}
	if matcher.data == nil {
		return matcher, false
	}
	when SUPPORTS_PCRE2_JIT {
		if jit_stack != nil {
			matcher.context_ = library.match_context_create(nil)
			if matcher.context_ == nil {
				return matcher, false
			}
			library.jit_stack_assign(matcher.context_, nil, jit_stack)
		}
	}
	return matcher, true
}

@(private = "file")
matcher_fini :: proc "contextless" (matcher: Matcher) {
	library := &pcre2[matcher.encoding]
	library.match_data_free(matcher.data)
	library.match_context_free(matcher.context_)
}

// Returns the bounds of the first match and of its groups, which are valid until
// the next search, or nil if there is none. An error is logged.
@(private = "file")
search :: proc "contextless" (matcher: Matcher, text: rawptr, length, offset: c.size_t, flags: u32) -> [][2]c.size_t {
	library := &pcre2[matcher.encoding]
	count := library.match(matcher.code, text, length, offset, flags | NO_UTF_CHECK, matcher.data, matcher.context_)
	if count == REGEX_ERROR_NOMATCH {
		return nil
	}
	if count < 0 {
		message: [256]u8
		pcre2_get_error_message_8(count, raw_data(&message), size_of(message))
		rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Regex matching failed: %s\n",
			cstring(raw_data(&message)),
		)
		return nil
	}
	return ([^][2]c.size_t)(library.get_ovector_pointer(matcher.data))[:count]
}

// Returns a new vector with the match and its groups. It ends in front of a
// match whose start was moved behind its end by \K in a lookahead.
@(private = "file")
match_vector_new :: proc "contextless" (bounds: [][2]c.size_t) -> ^Pointer_Vector {
	matches := rz_pvector_new(free)
	if matches == nil {
		return nil
	}
	for bound, group in bounds {
		if bound[0] > bound[1] {
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Usage of \\K to set start of the pattern later than the end, is not implemented.\n",
			)
			break
		}
		match := (^Regex_Match)(malloc(size_of(Regex_Match)))
		if match == nil {
			rz_pvector_free(matches)
			return nil
		}
		match^ = {c.size_t(group), bound[0], bound[1] - bound[0]}
		if rz_vector_push(&matches.v, &match) == nil {
			free(match)
			rz_pvector_free(matches)
			return nil
		}
	}
	return matches
}

@(private = "file")
match_status :: proc "contextless" (
	encoding: Regex_Encoding,
	code, text: rawptr,
	length, offset: c.size_t,
	flags: u32,
) -> c.int {
	library := &pcre2[encoding]
	data := library.match_data_create_from_pattern(code, nil)
	defer library.match_data_free(data)
	return library.match(code, text, length, offset, flags | NO_UTF_CHECK, data, nil)
}

// Returns the number of groups in the first match plus 1, or a negative error,
// which is REGEX_ERROR_NOMATCH if there is no match. length may be
// REGEX_ZERO_TERMINATED. It and offset are in code units.
@(export)
rz_regex_match :: proc "c" (regex: rawptr, text: cstring, length, offset: c.size_t, flags: u32) -> c.int {
	if !precondition(regex != nil && text != nil) {
		return REGEX_ERROR_NOMATCH
	}
	return match_status(.Utf8, regex, rawptr(text), length, offset, flags)
}

@(export)
rz_regex_match_16 :: proc "c" (regex: rawptr, text: [^]u16, length, offset: c.size_t, flags: u32) -> c.int {
	if !precondition(regex != nil && text != nil) {
		return REGEX_ERROR_NOMATCH
	}
	return match_status(.Utf16, regex, text, length, offset, flags)
}

@(export)
rz_regex_match_32 :: proc "c" (regex: rawptr, text: [^]u32, length, offset: c.size_t, flags: u32) -> c.int {
	if !precondition(regex != nil && text != nil) {
		return REGEX_ERROR_NOMATCH
	}
	return match_status(.Utf32, regex, text, length, offset, flags)
}

// Write the message for a negative result of rz_regex_match() to output, which
// has size bytes. It is truncated if it does not fit.
@(export)
rz_regex_error_msg :: proc "c" (status: c.int, output: [^]u8, size: c.size_t) {
	pcre2_get_error_message_8(status, output, size)
}

// An entry is the big-endian index of a group, its name and a NUL.
@(private = "file")
Name_Table :: struct {
	entries:           [^]u8,
	count, entry_size: u32,
}

@(private = "file")
name_table :: proc "contextless" (regex: rawptr) -> (table: Name_Table) {
	pcre2_pattern_info_8(regex, INFO_NAME_COUNT, &table.count)
	pcre2_pattern_info_8(regex, INFO_NAME_TABLE, &table.entries)
	pcre2_pattern_info_8(regex, INFO_NAME_ENTRY_SIZE, &table.entry_size)
	return table
}

@(private = "file")
name_entry :: #force_inline proc "contextless" (table: Name_Table, i: u32) -> (group: u32, name: cstring) {
	entry := table.entries[uint(i) * uint(table.entry_size):]
	return u32(entry[0]) << 8 | u32(entry[1]), cstring(entry[2:])
}

// Returns the name of a group, which is borrowed from regex, or nil if it has
// none.
@(export)
rz_regex_get_match_name :: proc "c" (regex: rawptr, group: u32) -> cstring {
	if !precondition(regex != nil) {
		return nil
	}
	table := name_table(regex)
	for i in 0 ..< table.count {
		if entry_group, name := name_entry(table, i); entry_group == group {
			return name
		}
	}
	return nil
}

// Returns the index of the group with this name or REGEX_ERROR_NOMATCH.
@(export)
rz_regex_get_group_idx_by_name :: proc "c" (regex: rawptr, name: cstring) -> c.int {
	if !precondition(regex != nil) || name == nil {
		return REGEX_ERROR_NOMATCH
	}
	table := name_table(regex)
	for i in 0 ..< table.count {
		if group, entry_name := name_entry(table, i); strcmp(entry_name, name) == 0 {
			return c.int(group)
		}
	}
	return REGEX_ERROR_NOMATCH
}

@(private = "file")
match_first :: proc "contextless" (
	encoding: Regex_Encoding,
	regex, text: rawptr,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	matcher, ok := matcher_init(encoding, regex, nil)
	defer matcher_fini(matcher)
	if !ok {
		return nil
	}
	bounds := search(matcher, text, length, offset, flags)
	return match_vector_new(bounds) if bounds != nil else nil
}

// Returns a vector with the first match, which is a Regex_Match, followed by its
// groups, or nil if there is none or on failure. length may be
// REGEX_ZERO_TERMINATED. It and offset are in code units.
@(export)
rz_regex_match_first :: proc "c" (
	regex: rawptr,
	text: cstring,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	if !precondition(regex != nil && text != nil) {
		return nil
	}
	return match_first(.Utf8, regex, rawptr(text), length, offset, flags)
}

@(export)
rz_regex_match_first_16 :: proc "c" (
	regex: rawptr,
	text: [^]u16,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	if !precondition(regex != nil && text != nil) {
		return nil
	}
	return match_first(.Utf16, regex, text, length, offset, flags)
}

@(export)
rz_regex_match_first_32 :: proc "c" (
	regex: rawptr,
	text: [^]u32,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	if !precondition(regex != nil && text != nil) {
		return nil
	}
	return match_first(.Utf32, regex, text, length, offset, flags)
}

@(private = "file")
text_length :: proc "contextless" (encoding: Regex_Encoding, text: rawptr) -> (length: c.size_t) {
	switch encoding {
	case .Utf8:
		length = strlen(cstring(text))
	case .Utf16:
		for ([^]u16)(text)[length] != 0 {
			length += 1
		}
	case .Utf32:
		for ([^]u32)(text)[length] != 0 {
			length += 1
		}
	}
	return length
}

@(private = "file")
Matches :: enum {
	// Search again behind a match.
	Separate,
	// Search again one code unit behind the start of a match.
	Overlapping,
}

@(private = "file")
free_matches :: proc "c" (matches: rawptr) {
	rz_pvector_free((^Pointer_Vector)(matches))
}

// Returns a vector with a vector like the one of rz_regex_match_first() for each
// match that is not empty. length and offset are in code units.
@(private = "file")
match_all :: proc "contextless" (
	encoding: Regex_Encoding,
	regex, text: rawptr,
	length, offset: c.size_t,
	flags: u32,
	matches: Matches,
	jit_stack: rawptr = nil,
	location := #caller_location,
) -> ^Pointer_Vector {
	if !precondition(regex != nil && text != nil, location = location) {
		return nil
	}
	result := rz_pvector_new(free_matches)
	if result == nil {
		return nil
	}
	matcher, ok := matcher_init(encoding, regex, jit_stack)
	defer matcher_fini(matcher)
	if !ok {
		return result
	}

	length := text_length(encoding, text) if length == REGEX_ZERO_TERMINATED else length
	offset := offset
	// Set after an empty match, to look for a longer one at the same offset.
	recheck := false
	for {
		bounds := search(
			matcher,
			text,
			length,
			offset,
			flags | NOTEMPTY_ATSTART | ANCHORED if recheck else flags,
		)
		if bounds != nil && bounds[0][0] == bounds[0][1] {
			offset = bounds[0][0]
			recheck = true
			continue
		}
		groups := match_vector_new(bounds) if bounds != nil else nil
		if groups == nil || groups.v.len == 0 {
			rz_pvector_free(groups)
			if !recheck || offset >= length {
				return result
			}
			recheck = false
			offset += 1
			continue
		}
		recheck = false
		offset = bounds[0][1] if matches == .Separate else bounds[0][0] + 1
		if rz_vector_push(&result.v, &groups) == nil {
			rz_pvector_free(groups)
			return result
		}
	}
}

// Same as rz_regex_match_all(), but the groups of all matches are in one vector.
// Each match has the group index 0 and is followed by its groups.
@(export)
rz_regex_match_all_not_grouped :: proc "c" (
	regex: rawptr,
	text: cstring,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	if !precondition(regex != nil && text != nil) {
		return nil
	}
	grouped := match_all(.Utf8, regex, rawptr(text), length, offset, flags, .Separate)
	if grouped == nil {
		return nil
	}
	defer rz_pvector_free(grouped)
	result := rz_pvector_new(free)
	if result == nil {
		return nil
	}
	for groups in ([^]^Pointer_Vector)(grouped.v.a)[:grouped.v.len] {
		rz_pvector_join(result, groups)
	}
	return result
}

// Returns a vector with a vector for each match that is not empty, which contains
// the match and its groups, or nil on failure. length may be
// REGEX_ZERO_TERMINATED. It and offset are in code units.
@(export)
rz_regex_match_all :: proc "c" (
	regex: rawptr,
	text: cstring,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all(.Utf8, regex, rawptr(text), length, offset, flags, .Separate)
}

@(export)
rz_regex_match_all_16 :: proc "c" (
	regex: rawptr,
	text: [^]u16,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all(.Utf16, regex, text, length, offset, flags, .Separate)
}

@(export)
rz_regex_match_all_32 :: proc "c" (
	regex: rawptr,
	text: [^]u32,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all(.Utf32, regex, text, length, offset, flags, .Separate)
}

// Same as rz_regex_match_all(), but a match can start inside of the previous one.
@(export)
rz_regex_match_all_overlap :: proc "c" (
	regex: rawptr,
	text: cstring,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all(.Utf8, regex, rawptr(text), length, offset, flags, .Overlapping)
}

@(export)
rz_regex_match_all_overlap_16 :: proc "c" (
	regex: rawptr,
	text: [^]u16,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all(.Utf16, regex, text, length, offset, flags, .Overlapping)
}

@(export)
rz_regex_match_all_overlap_32 :: proc "c" (
	regex: rawptr,
	text: [^]u32,
	length, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all(.Utf32, regex, text, length, offset, flags, .Overlapping)
}

@(private = "file")
match_all_multi :: proc "contextless" (
	regex: ^Regex_Multi,
	text: rawptr,
	size, offset: c.size_t,
	flags: u32,
	matches: Matches,
) -> ^Pointer_Vector {
	if !is_valid(regex.encoding) {
		warn_if_reached()
		return nil
	}
	code_unit := c.size_t(1) << uint(regex.encoding)
	length := size if size == REGEX_ZERO_TERMINATED else size / code_unit
	return match_all(
		regex.encoding,
		regex.code,
		text,
		length,
		offset / code_unit,
		flags,
		matches,
		regex.jit_stack,
	)
}

// Same as rz_regex_match_all() for text with the encoding of regex. size and
// offset are in bytes, but the matches are in code units. size may be
// REGEX_ZERO_TERMINATED.
@(export)
rz_regex_match_all_multi :: proc "c" (
	regex: ^Regex_Multi,
	text: [^]u8,
	size, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all_multi(regex, text, size, offset, flags, .Separate)
}

@(export)
rz_regex_match_all_overlap_multi :: proc "c" (
	regex: ^Regex_Multi,
	text: [^]u8,
	size, offset: c.size_t,
	flags: u32,
) -> ^Pointer_Vector {
	return match_all_multi(regex, text, size, offset, flags, .Overlapping)
}

// Returns whether text contains a match of pattern, which may be empty.
@(export)
rz_regex_contains :: proc "c" (pattern, text: cstring, length: c.size_t, compile_flags, flags: u32) -> c.bool {
	regex := rz_regex_new(pattern, compile_flags, 0, nil)
	if regex == nil {
		return false
	}
	defer rz_regex_free(regex)
	matches := rz_regex_match_first(regex, text, length, 0, flags)
	defer rz_pvector_free(matches)
	return matches != nil && matches.v.len > 0
}

// Returns a new buffer with all matches of pattern which are not empty, joined by
// separator. It is empty if pattern is invalid.
@(export)
rz_regex_full_match_str :: proc "c" (
	pattern, text: cstring,
	length: c.size_t,
	compile_flags, flags: u32,
	separator: cstring,
) -> ^String_Buffer {
	if !precondition(pattern != nil && text != nil && separator != nil) {
		return nil
	}
	buffer := rz_strbuf_new("")
	regex := rz_regex_new(pattern, compile_flags, 0, nil)
	if regex == nil {
		return buffer
	}
	defer rz_regex_free(regex)
	matches := rz_regex_match_all(regex, text, length, 0, flags)
	defer rz_pvector_free(matches)
	if matches == nil || buffer == nil {
		return buffer
	}
	for groups, i in ([^]^Pointer_Vector)(matches.v.a)[:matches.v.len] {
		match := ([^]^Regex_Match)(groups.v.a)[0]
		if c.int(match.length) < 0 {
			break
		}
		if i > 0 && !rz_strbuf_append(buffer, separator) {
			break
		}
		// The text of a match ends at a NUL, because the result is a string.
		start := ([^]u8)(text)[match.start:]
		if !rz_strbuf_append_n(buffer, start, rz_str_nlen(start, match.length)) {
			break
		}
	}
	return buffer
}

// Returns the offset of the first match of pattern in text, or max(c.size_t) if
// there is none or on failure.
@(export)
rz_regex_find :: proc "c" (
	pattern, text: cstring,
	length, offset: c.size_t,
	compile_flags, flags: u32,
) -> c.size_t {
	NOT_FOUND :: max(c.size_t)
	if !precondition(pattern != nil && text != nil) {
		return NOT_FOUND
	}
	regex := rz_regex_new(pattern, compile_flags, 0, nil)
	if regex == nil {
		return NOT_FOUND
	}
	defer rz_regex_free(regex)
	matches := rz_regex_match_first(regex, text, length, offset, flags)
	defer rz_pvector_free(matches)
	if matches == nil || matches.v.len == 0 {
		return NOT_FOUND
	}
	return ([^]^Regex_Match)(matches.v.a)[0].start
}

@(export)
rz_regex_compile_context_new :: proc "c" () -> rawptr {
	return pcre2_compile_context_create_8(nil)
}

@(export)
rz_regex_compile_context_free :: proc "c" (compile_context: rawptr) {
	pcre2_compile_context_free_8(compile_context)
}

@(export)
rz_regex_set_nul_as_newline :: proc "c" (compile_context: rawptr) {
	pcre2_set_newline_8(compile_context, NEWLINE_NUL)
}

// Returns the compile flags for a description with one letter for each of them,
// or ~0 if it is invalid. 'r' stands for the default. Nothing but 'i' can be
// combined with 'l', and nothing but 'i', 'd' and 'm' with 'r'.
@(export)
rz_regex_parse_flag_desc :: proc "c" (description: cstring) -> u32 {
	if description == nil {
		return 0
	}
	Letter :: struct {
		letter:  u8,
		is_last: bool,
		flag:    u32,
	}
	letters := [?]Letter {
		{'i', false, REGEX_CASELESS},
		{'l', true, REGEX_LITERAL},
		{'d', false, REGEX_DOTALL},
		{'m', false, REGEX_MULTILINE},
		{'r', true, 0},
		{'e', false, REGEX_EXTENDED},
		{'E', false, REGEX_EXTENDED_MORE},
	}
	flags: u32
	found: c.size_t
	for entry in letters {
		if libc.strchr(description, c.int(entry.letter)) == nil {
			continue
		}
		flags |= entry.flag
		found += 1
		if entry.is_last {
			break
		}
	}
	if found != strlen(description) {
		rz_log(#procedure, #file, #line, .Error, nil, "Flag combination '%s' is invalid.\n", description)
		return ~u32(0)
	}
	return flags
}

// The characters which belong to a string in a binary file, including newlines.
@(private = "file")
STRING_WILDCARD :: "[\\w\\e\\pS\\s\\n\\r\\pP]"

// Returns a new pattern for min_length to max_length characters of a string. The
// length is not limited if max_length is smaller, or if both are 0.
@(export)
rz_regex_create_wildcard_pattern :: proc "c" (min_length, max_length: c.size_t) -> cstring {
	if min_length == 0 && max_length == 0 {
		return rz_str_dup(STRING_WILDCARD + "*")
	}
	if min_length > max_length {
		return rz_str_newf(STRING_WILDCARD + "{%zu,}", min_length)
	}
	return rz_str_newf(STRING_WILDCARD + "{%zu,%zu}", min_length, max_length)
}
