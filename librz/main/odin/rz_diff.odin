// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: the options.
package rz_main

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

Diff_Action :: enum {
	// Prints the help and fails.
	None,
	Fail,
	Usage,
	Help,
	Version,
	Distance,
	Unified,
	Functions,
	Hex_View,
}

Diff_Mode :: enum {
	Standard,
	JSON,
	Quiet,
}

Diff_Distance :: enum {
	Myers,
	Levenshtein,
	LCS_Rolling,
	SSDeep,
	Mutual_Information,
}

Diff_Type :: enum {
	Bytes,
	Classes,
	Command,
	Entries,
	Fields,
	Functions,
	Graphs,
	Imports,
	Libraries,
	Lines,
	Sections,
	Strings,
	Symbols,
}

// All texts belong to the command line, and are nil without their option.
Diff_Options :: struct {
	action:            Diff_Action,
	mode:              Diff_Mode,
	distance:          Diff_Distance,
	type:              Diff_Type,
	files:             [2]cstring,
	// Of the options -0 and -1.
	inputs:            [2]cstring,
	architecture:      cstring,
	// 0 for the default.
	bits:              u32,
	theme:             cstring,
	// Owned texts, assignments of configuration variables
	variables:         ^util.List,
	// 0 for the size of the terminal.
	width, height:     c.int,
	compare_addresses: bool,
	show_time:         bool,
	colors:            bool,
	analyze_all:       bool,
	is_command_line:   bool,
	is_verbose:        bool,
}

@(rodata, private = "file")
DISTANCES := [Diff_Distance]cstring {
	.Myers              = "myers",
	.Levenshtein        = "leven",
	.LCS_Rolling        = "lcs-roll",
	.SSDeep             = "ssdeep",
	.Mutual_Information = "mutualinfo",
}

@(rodata, private = "file")
TYPES := [Diff_Type]cstring {
	.Bytes     = "bytes",
	.Classes   = "classes",
	.Command   = "command",
	.Entries   = "entries",
	.Fields    = "fields",
	.Functions = "functions",
	.Graphs    = "graphs",
	.Imports   = "imports",
	.Libraries = "libraries",
	.Lines     = "lines",
	.Sections  = "sections",
	.Strings   = "strings",
	.Symbols   = "symbols",
}

// The arguments which are checked after all options are known.
@(private = "file")
Pending :: struct {
	distance: cstring,
	type:     cstring,
	size:     cstring,
}

// Every option can be used only once. expected is the name of the value before that.
@(private = "file")
fail_repeated :: proc "contextless" (options: ^Diff_Options, letter: c.int, expected: cstring) -> bool {
	options.action = .None
	log_tool_error(
		"rz-diff: error, invalid combination of arguments for '-%c' (expected %s but found something else)\n",
		letter,
		expected,
	)
	return false
}

@(private = "file")
set_text :: proc "contextless" (options: ^Diff_Options, letter: c.int, place: ^cstring, value: cstring) -> bool {
	if place^ != nil {
		return fail_repeated(options, letter, "NULL")
	}
	place^ = value
	return true
}

@(private = "file")
set_flag :: proc "contextless" (options: ^Diff_Options, letter: c.int, place: ^bool) -> bool {
	if place^ {
		return fail_repeated(options, letter, "false")
	}
	place^ = true
	return true
}

@(private = "file")
set_action :: proc "contextless" (options: ^Diff_Options, letter: c.int, action: Diff_Action) -> bool {
	if options.action != .None {
		return fail_repeated(options, letter, "DIFF_OPT_UNKNOWN")
	}
	options.action = action
	return true
}

@(private = "file")
set_mode :: proc "contextless" (options: ^Diff_Options, letter: c.int, mode: Diff_Mode) -> bool {
	if options.mode != .Standard {
		return fail_repeated(options, letter, "DIFF_MODE_STANDARD")
	}
	options.mode = mode
	return true
}

@(private = "file")
set_bits :: proc "contextless" (options: ^Diff_Options, text: cstring) -> bool {
	options.bits = u32(parse_u64(text))
	if options.bits == 0 {
		options.action = .None
		log_tool_error("rz-diff: error, argument must be > 0\n")
		return false
	}
	return true
}

// Returns false after an error, with the action for it in options.
@(private = "file")
parse_option :: proc "contextless" (
	options: ^Diff_Options,
	pending: ^Pending,
	letter: c.int,
	argument: cstring,
) -> bool {
	switch letter {
	case '0':
		return set_text(options, letter, &options.inputs[0], argument)
	case '1':
		return set_text(options, letter, &options.inputs[1], argument)
	case 'A':
		return set_flag(options, letter, &options.compare_addresses)
	case 'B':
		return set_flag(options, letter, &options.analyze_all)
	case 'C':
		options.colors = false
	case 'T':
		return set_flag(options, letter, &options.show_time)
	case 'a':
		return set_text(options, letter, &options.architecture, argument)
	case 'b':
		return set_bits(options, argument)
	case 'd':
		return set_text(options, letter, &pending.distance, argument)
	case 'h':
		return set_action(options, letter, .Help)
	case 'i':
		return set_flag(options, letter, &options.is_command_line)
	case 'j':
		return set_mode(options, letter, .JSON)
	case 'q':
		return set_mode(options, letter, .Quiet)
	case 't':
		return set_text(options, letter, &pending.type, argument)
	case 'v':
		return set_action(options, letter, .Version)
	case 'V':
		return set_flag(options, letter, &options.is_verbose)
	case 'S':
		return set_text(options, letter, &pending.size, argument)
	case 'H':
		return set_action(options, letter, .Hex_View)
	case 'e':
		util.rz_list_append(options.variables, rawptr(util.rz_str_dup(argument)))
	case 'K':
		return set_text(options, letter, &options.theme, argument)
	case:
		options.action = .Fail
		log_tool_error("rz-diff: error, unknown flag '%c'\n", letter)
		return false
	}
	return true
}

@(private = "file")
check_file_name :: proc "contextless" (path: cstring) -> bool {
	if util.str_is_empty(path) {
		log_tool_error("rz-diff: error, cannot open a file without a name.\n")
		return false
	}
	if util.rz_file_is_directory(path) {
		log_tool_error("rz-diff: error, cannot open directories (%s).\n", path)
		return false
	}
	return true
}

@(private = "file")
set_distance :: proc "contextless" (options: ^Diff_Options, name: cstring, has_type: bool) {
	if has_type {
		options.action = .Fail
		log_tool_error("rz-diff: error, option -t argument is not compatible with -d.\n")
		return
	}
	if options.show_time {
		options.action = .Fail
		log_tool_error("rz-diff: error, option -T argument is not compatible with -d.\n")
		return
	}
	if !set_action(options, 'd', .Distance) {
		return
	}
	for known, distance in DISTANCES {
		if known == name {
			options.distance = distance
			return
		}
	}
	options.action = .Fail
	log_tool_error("rz-diff: error, option -d argument '%s' is not a recognized algorithm.\n", name)
}

@(private = "file")
find_type :: proc "contextless" (name: cstring) -> (type: Diff_Type, ok: bool) {
	for known, candidate in TYPES {
		if known == name {
			return candidate, true
		}
	}
	return
}

@(private = "file")
set_type :: proc "contextless" (options: ^Diff_Options, name: cstring) {
	if !set_action(options, 't', .Unified) {
		return
	}
	if options.is_command_line {
		options.action = .Fail
		log_tool_error("rz-diff: error, option -i is not supported with -t flag.\n")
		return
	}
	type, is_known := find_type(name)
	if !is_known {
		options.action = .Fail
		log_tool_error("rz-diff: error, option -t argument '%s' is not a recognized type.\n", name)
		return
	}
	options.type = type
	#partial switch type {
	case .Functions:
		options.action = .Functions
		if options.inputs[1] != nil {
			options.action = .Fail
			log_tool_error("rz-diff: error, option -t '%s' does not support -1.\n", name)
		}
	case .Command, .Graphs:
		if type == .Graphs {
			options.action = .Functions
		}
		if options.inputs[0] == nil {
			options.action = .Fail
			log_tool_error(
				"rz-diff: error, option -t '%s' requires -0 <%s>.\n",
				name,
				cstring("command") if type == .Command else cstring("fcn name|address"),
			)
		} else if options.inputs[1] == nil {
			options.inputs[1] = options.inputs[0]
		}
	}
}

@(private = "file")
set_size :: proc "contextless" (options: ^Diff_Options, size: cstring) {
	MIN_WIDTH :: 120
	MIN_HEIGHT :: 20
	width, height: u64
	if separator := libc.strchr(size, 'x'); separator != nil {
		width = parse_u64(size)
		height = parse_u64(cstring(separator[1:]))
	}
	switch {
	case width < 1 || width > u64(max(u16)) || height < 1 || height > u64(max(u16)):
		options.action = .Usage
		log_tool_error(
			"rz-diff: error, invalid format for -S; example 120x20 where width=120 and height=20.\n",
		)
	case width < MIN_WIDTH || height < MIN_HEIGHT:
		options.action = .Usage
		log_tool_error("rz-diff: error, Min width=120, Min height=20.\n")
	case:
		options.width = c.int(width)
		options.height = c.int(height)
	}
}

@(private = "file")
parse_arguments :: proc "contextless" (options: ^Diff_Options, argc: c.int, argv: [^]cstring) {
	pending: Pending
	getopt: util.Getopt
	util.rz_getopt_init(&getopt, argc, argv, raw_data(string("hHjqvViABCTa:b:K:e:d:t:0:1:S:")))
	for letter := util.rz_getopt_next(&getopt); letter != -1; letter = util.rz_getopt_next(&getopt) {
		if !parse_option(options, &pending, letter, getopt.arg) {
			return
		}
	}
	if options.action == .Help || options.action == .Version {
		return
	}

	if argc - getopt.ind != 2 {
		options.action = .Usage
		log_tool_error("rz-diff: error, expected 2 files but got %d.\n", argc - getopt.ind)
		return
	}
	options.files = {argv[getopt.ind], argv[getopt.ind + 1]}
	for path in options.files {
		if !check_file_name(path) {
			options.action = .Usage
			return
		}
	}

	switch {
	case pending.distance != nil:
		set_distance(options, pending.distance, pending.type != nil)
	case pending.type != nil:
		set_type(options, pending.type)
	case pending.size != nil:
		set_size(options, pending.size)
	case options.action == .None:
		options.action = .Usage
		log_tool_error("rz-diff: error, option -t or -d is required to be specified.\n")
	}
}

@(private = "file")
run :: proc "contextless" (options: ^Diff_Options) -> bool {
	switch options.action {
	case .None:
		print_diff_help()
	case .Fail:
	case .Usage:
		print_diff_usage()
	case .Help:
		print_diff_help()
		return true
	case .Version:
		return print_tool_version("rz-diff") == 0
	case .Distance:
		return diff_distance(options)
	case .Unified:
		return diff_unified(options)
	case .Functions:
		return diff_functions(options)
	case .Hex_View:
		return diff_hex_view(options)
	}
	return false
}

@(export)
rz_main_rz_diff :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	options := Diff_Options {
		colors    = util.rz_sys_getenv_as_unsigned("RZ_COLOR", 1) != 0,
		variables = util.rz_list_newf(util.free),
	}
	defer util.rz_list_free(options.variables)
	parse_arguments(&options, argc, argv)
	return 0 if run(&options) else 1
}
