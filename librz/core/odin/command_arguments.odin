// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The name and the arguments of a command as the parser gives them, and their quoting.
package rz_core

import "core:c"
import util "rz:util/odin"

parsed_arguments :: #force_inline proc "contextless" (args: ^Parsed_Args) -> []cstring {
	return args.argv[:max(args.argc, 0)]
}

@(private = "file")
is_valid :: #force_inline proc "contextless" (args: ^Parsed_Args) -> bool {
	return args != nil && args.argv != nil && args.argv[0] != nil
}

@(private = "file")
free_strings :: proc "contextless" (strings: []cstring) {
	for text in strings {
		util.free(rawptr(text))
	}
	util.free(raw_data(strings))
}

// Copies the arguments, the caller keeps its ones.
@(export)
rz_cmd_parsed_args_new :: proc "c" (command: cstring, count: c.int, arguments: [^]cstring) -> ^Parsed_Args {
	if !util.precondition(command != nil && count >= 0) {
		return nil
	}
	args := new_zeroed(Parsed_Args)
	if args == nil {
		return nil
	}
	args.argv = ([^]cstring)(util.calloc(c.size_t(count) + 2, size_of(cstring)))
	if args.argv == nil {
		util.free(args)
		return nil
	}
	args.has_space_after_cmd = true
	args.argc = count + 1
	args.argv[0] = util.rz_str_dup(command)
	for argument, i in arguments[:count] {
		args.argv[i + 1] = util.rz_str_dup(argument)
	}
	return args
}

@(export)
rz_cmd_parsed_args_newcmd :: proc "c" (command: cstring) -> ^Parsed_Args {
	return rz_cmd_parsed_args_new(command, 0, nil)
}

@(export)
rz_cmd_parsed_args_newargs :: proc "c" (count: c.int, arguments: [^]cstring) -> ^Parsed_Args {
	return rz_cmd_parsed_args_new("", count, arguments)
}

@(export)
rz_cmd_parsed_args_free :: proc "c" (args: ^Parsed_Args) {
	if args == nil {
		return
	}
	free_strings(parsed_arguments(args))
	util.free(args)
}

// Replaces the arguments and keeps the name.
@(export)
rz_cmd_parsed_args_setargs :: proc "c" (args: ^Parsed_Args, count: c.int, arguments: [^]cstring) -> c.bool {
	if !util.precondition(is_valid(args)) {
		return false
	}
	new_args := ([^]cstring)(util.calloc(c.size_t(count) + 2, size_of(cstring)))
	if new_args == nil {
		return false
	}
	new_args[0] = util.rz_str_dup(args.argv[0])
	for argument, i in arguments[:count] {
		new_args[i + 1] = util.rz_str_dup(argument)
		if new_args[i + 1] == nil {
			free_strings(new_args[:count + 1])
			return false
		}
	}
	free_strings(parsed_arguments(args))
	args.argv = new_args
	args.argc = count + 1
	return true
}

@(export)
rz_cmd_parsed_args_addarg :: proc "c" (args: ^Parsed_Args, argument: cstring) -> c.bool {
	argv := ([^]cstring)(util.realloc(args.argv, size_of(cstring) * c.size_t(args.argc + 2)))
	if argv == nil {
		return false
	}
	args.argv = argv
	argv[args.argc] = util.rz_str_dup(argument)
	argv[args.argc + 1] = nil
	args.argc += 1
	return true
}

@(export)
rz_cmd_parsed_args_setcmd :: proc "c" (args: ^Parsed_Args, command: cstring) -> c.bool {
	if !util.precondition(is_valid(args)) {
		return false
	}
	copy := util.rz_str_dup(command)
	if copy == nil {
		return false
	}
	util.free(rawptr(args.argv[0]))
	args.argv[0] = copy
	return true
}

@(private = "file")
append_arguments :: proc "contextless" (buffer: ^util.String_Buffer, args: ^Parsed_Args) {
	for argument, i in parsed_arguments(args)[1:] {
		if i > 0 {
			util.rz_strbuf_append(buffer, " ")
		}
		util.rz_strbuf_append(buffer, argument)
	}
}

// The arguments without the name, separated by spaces. The caller owns the result.
@(export)
rz_cmd_parsed_args_argstr :: proc "c" (args: ^Parsed_Args) -> cstring {
	if !util.precondition(is_valid(args)) {
		return nil
	}
	buffer := util.rz_strbuf_new("")
	append_arguments(buffer, args)
	return cstring(util.rz_strbuf_drain(buffer))
}

// The whole command. The caller owns the result.
@(export)
rz_cmd_parsed_args_execstr :: proc "c" (args: ^Parsed_Args) -> cstring {
	if !util.precondition(is_valid(args)) {
		return nil
	}
	buffer := util.rz_strbuf_new(args.argv[0])
	if args.argc > 1 && args.has_space_after_cmd {
		util.rz_strbuf_append(buffer, " ")
	}
	append_arguments(buffer, args)
	if args.extra != nil {
		util.rz_strbuf_append(buffer, args.extra)
	}
	return cstring(util.rz_strbuf_drain(buffer))
}

@(export)
rz_cmd_parsed_args_cmd :: proc "c" (args: ^Parsed_Args) -> cstring {
	return args.argv[0] if util.precondition(is_valid(args)) else nil
}

// The characters which need a backslash. They must agree with SPECIAL_CHARACTERS of the grammar in
// subprojects/rizin-shell-parser, except for quotes and spaces, which let a command substitution
// make several arguments.
@(rodata, private = "file")
SPECIAL_CHARACTERS := [Command_Escape]string {
	.One_Arg           = "@;~$#|`\"'()<> ",
	.Multi_Arg         = "@;~$#|`\"'()<>",
	.Pf_Arg            = "@;~$#|`\"'<>",
	.Double_Quoted_Arg = "\"$()`",
	.Single_Quoted_Arg = "'",
}

@(private = "file")
is_known_escape :: #force_inline proc "contextless" (escape: Command_Escape) -> bool {
	return util.precondition(escape >= min(Command_Escape) && escape <= max(Command_Escape))
}

@(private = "file")
is_one_of :: #force_inline proc "contextless" (char: u8, set: string) -> bool {
	for i in 0 ..< len(set) {
		if set[i] == char {
			return true
		}
	}
	return false
}

// Escapes a text which should become an argument of a command. The caller owns the result.
@(export)
rz_cmd_escape_arg :: proc "c" (argument: cstring, escape: Command_Escape) -> cstring {
	if !is_known_escape(escape) {
		return util.rz_str_dup(argument)
	}
	special := SPECIAL_CHARACTERS[escape]
	source := string(argument)
	result := ([^]u8)(util.malloc(c.size_t(len(source)) * 2 + 1))
	if result == nil {
		return nil
	}
	length := 0
	for i in 0 ..< len(source) {
		if is_one_of(source[i], special) {
			result[length] = '\\'
			length += 1
		}
		result[length] = source[i]
		length += 1
	}
	result[length] = 0
	return cstring(result)
}

// The opposite of rz_cmd_escape_arg(). Two backslashes stay, one at the end is dropped. The caller
// owns the result.
@(export)
rz_cmd_unescape_arg :: proc "c" (argument: cstring, escape: Command_Escape) -> cstring {
	if !is_known_escape(escape) {
		return util.rz_str_dup(argument)
	}
	special := SPECIAL_CHARACTERS[escape]
	source := string(argument)
	result := ([^]u8)(util.malloc(c.size_t(len(source)) + 1))
	if result == nil {
		return nil
	}
	length := 0
	for i := 0; i < len(source); i += 1 {
		if source[i] == '\\' {
			if i + 1 == len(source) {
				break
			}
			if source[i + 1] == '\\' {
				result[length] = '\\'
				length += 1
				i += 1
			} else if is_one_of(source[i + 1], special) {
				i += 1
			}
		}
		result[length] = source[i]
		length += 1
	}
	result[length] = 0
	return cstring(result)
}
