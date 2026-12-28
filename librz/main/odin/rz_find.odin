// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-find: the options and the files and directories which are searched.
package rz_main

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

Find_Mode :: enum {
	Strings,
	Keywords,
	Regular_Expressions,
	Magic,
}

Keyword_Type :: enum {
	Text,
	Wide_Text,
	Hexadecimal,
}

Find_Options :: struct {
	mode:           Find_Mode,
	// The type of all keywords, given by the last option.
	keyword_type:   Keyword_Type,
	// Owned texts
	keywords:       ^util.List,
	// The next three belong to the command line, and can be nil.
	mask:           cstring,
	shell_command:  cstring,
	rizin_command:  cstring,
	alignment:      c.int,
	block_size:     u64,
	// max(u64) for to is the end of the file.
	from, to:       u64,
	// Prints the bytes of hits if it is not nil.
	hexdump:        ^util.Print,
	identify:       bool,
	search_imports: bool,
	search_symbols: bool,
	show_text:      bool,
	is_verbose:     bool,
	is_quiet:       bool,
	is_json:        bool,
	// Prints a command for each hit, which creates a flag. JSON goes before it.
	print_commands: bool,
	no_colors:      bool,
	force_raw:      bool,
	ignore_errors:  bool,
	// Whether the array of the JSON output has elements.
	has_results:    bool,
	// Number of flags in the commands, which makes their names unique for all files.
	flag_count:     c.int,
}

Find_Input :: struct {
	path:     cstring,
	// Whether path is malloc:// for the contents of stdin.
	is_stdin: bool,
	stdin:    []u8,
}

@(private = "file")
set_log_level :: proc "contextless" () {
	DEFAULT :: util.Log_Level.Warn
	// Only the low 32 bits count, as for the enumeration in C.
	level := u32(util.rz_sys_getenv_as_unsigned("RZ_LOGLEVEL", u64(DEFAULT)))
	if level > u32(util.Log_Level.Fatal) {
		log_tool_error("Invalid log level %d.\n", c.int(level))
		level = u32(DEFAULT)
	}
	util.rz_log_set_level(util.Log_Level(level))
}

@(private = "file")
add_keyword :: proc "contextless" (options: ^Find_Options, text: cstring) {
	util.rz_list_append(options.keywords, rawptr(util.rz_str_dup(text)))
}

@(private = "file")
add_search_keyword :: proc "contextless" (options: ^Find_Options, type: Keyword_Type, text: cstring) {
	options.mode = .Keywords
	options.keyword_type = type
	add_keyword(options, text)
}

@(private = "file")
add_keyword_file :: proc "contextless" (options: ^Find_Options, path: cstring) -> bool {
	size: c.size_t
	contents := util.rz_file_slurp(path, &size)
	if contents == nil {
		libc.fprintf(libc.stderr, "Cannot slurp '%s'\n", path)
		return false
	}
	defer util.free(contents)
	digits := util.rz_hex_bin2strdup(contents, c.int(size))
	defer util.free(digits)
	if digits != nil {
		add_search_keyword(options, .Hexadecimal, cstring(digits))
	}
	return true
}

// Returns false if the program ends here, with exit_code.
@(private = "file")
parse_option :: proc "contextless" (
	options: ^Find_Options,
	letter: c.int,
	argument: cstring,
) -> (
	exit_code: c.int,
	ok: bool,
) {
	switch letter {
	case 'a':
		options.alignment = c.int(util.rz_num_math_ut64(nil, argument))
		if intrinsics.count_ones(i64(options.alignment)) != 1 {
			log_tool_error("Alignment must only have one bit set.\n")
			return 1, false
		}
	case 'b':
		options.block_size = util.rz_num_math_ut64(nil, argument)
		if options.block_size == 0 {
			log_tool_error("The block size must not be 0.\n")
			return 1, false
		}
	case 'B':
		options.force_raw = true
	case 'C':
		options.no_colors = true
	case 'e':
		options.mode = .Regular_Expressions
		add_keyword(options, argument)
	case 'E':
		options.is_quiet = true
		options.shell_command = argument
	case 'f':
		options.from = util.rz_num_math_ut64(nil, argument)
	case 'F':
		if !add_keyword_file(options, argument) {
			return 1, false
		}
	case 'h':
		print_find_help()
		return 0, false
	case 'i':
		options.identify = true
	case 'I':
		options.search_imports = true
		add_keyword(options, argument)
	case 'j':
		options.is_json = true
	case 'm':
		options.mode = .Magic
	case 'M':
		options.mask = argument
	case 'n':
		options.ignore_errors = true
	case 'q':
		options.is_quiet = true
	case 'r':
		options.print_commands = true
	case 'R':
		options.is_quiet = true
		options.rizin_command = argument
	case 's':
		add_search_keyword(options, .Text, argument)
	case 'S':
		options.search_symbols = true
		add_keyword(options, argument)
	case 't':
		options.to = util.rz_num_math_ut64(nil, argument)
	case 'v':
		return print_tool_version("rz-find"), false
	case 'V':
		options.is_verbose = true
	case 'w':
		add_search_keyword(options, .Wide_Text, argument)
	case 'x':
		add_search_keyword(options, .Hexadecimal, argument)
	case 'X':
		if options.hexdump == nil {
			options.hexdump = util.rz_print_new()
		}
	case 'z':
		options.mode = .Strings
	case 'Z':
		options.show_text = true
	case:
		print_find_usage()
		return 0, false
	}
	return 0, true
}

// Prints the comma between two elements of the JSON output.
print_find_separator :: proc "contextless" (options: ^Find_Options) {
	if options.has_results {
		libc.printf(",")
	}
	options.has_results = true
}

// Prints a member of a JSON object, which is not the first one. The text can be nil.
print_find_member :: proc "contextless" (key, text: cstring) {
	escaped := util.rz_str_escape_utf8_for_json(text if text != nil else "", -1)
	defer util.free(escaped)
	libc.printf(",\"%s\":\"%s\"", key, escaped)
}

// Prints the command which creates a flag for a hit, also if there is one at the address. The detail says what was found, and is
// nil if the user already knows it.
print_hit_command :: proc "contextless" (path, name: cstring, size, address: u64, detail: cstring) {
	// Escaped, because a new line would end the comment and start a command
	escaped_path := util.rz_str_escape_utf8_for_json(path, -1)
	defer util.free(escaped_path)
	escaped_detail := util.rz_str_escape_utf8_for_json(detail if detail != nil else "", -1)
	defer util.free(escaped_detail)
	separator := cstring(": ") if detail != nil else ""
	libc.printf("f+ %s %llu @ 0x%08llx # %s%s%s\n", name, size, address, escaped_path, separator, escaped_detail)
}

@(private = "file")
search_directory :: proc "contextless" (options: ^Find_Options, directory: cstring) -> bool {
	names := util.rz_sys_dir(directory)
	if names == nil {
		return true
	}
	defer util.rz_list_free(names)
	ok := true
	for node := names.head; node != nil; node = node.next {
		name := ([^]u8)(node.val)
		if name[0] == '.' {
			continue
		}
		path := util.rz_file_path_join(directory, cstring(name))
		defer util.free(path)
		ok &= search_path(options, cstring(path))
	}
	return ok
}

@(private = "file")
search_stdin :: proc "contextless" (options: ^Find_Options) -> bool {
	length: c.int
	contents := util.rz_stdin_slurp(&length)
	if contents == nil {
		return true
	}
	defer util.free(contents)
	path := util.rz_str_newf("malloc://%d", length)
	defer util.free(rawptr(path))
	return search_input(options, {path = path, is_stdin = true, stdin = contents[:length]})
}

@(private = "file")
search_path :: proc "contextless" (options: ^Find_Options, path: cstring) -> bool {
	switch {
	case path == "-":
		return search_stdin(options)
	case bool(util.rz_file_is_directory(path)):
		return search_directory(options, path)
	}
	return search_input(options, {path = path})
}

@(private = "file")
search_input :: proc "contextless" (options: ^Find_Options, input: Find_Input) -> bool {
	if options.is_verbose {
		stream := libc.stderr if options.is_json || options.print_commands else libc.stdout
		libc.fprintf(stream, "Scanning: %s\n", input.path)
	}
	switch {
	case options.identify:
		return identify_input(options, input)
	case options.search_imports || options.search_symbols:
		return search_names(options, input)
	}
	return search_contents(options, input)
}

@(export)
rz_main_rz_find :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	options := Find_Options {
		keywords   = util.rz_list_newf(util.free),
		block_size = 4096,
		to         = max(u64),
		no_colors  = util.rz_sys_getenv_as_unsigned("RZ_COLOR", 1) == 0,
	}
	defer util.rz_list_free(options.keywords)
	defer util.rz_print_free(options.hexdump)
	set_log_level()

	getopt: util.Getopt
	util.rz_getopt_init(&getopt, argc, argv, raw_data(string("a:ie:b:jmM:rs:w:S:I:x:Xzf:F:t:E:R:qnChvVBZ")))
	for letter := util.rz_getopt_next(&getopt); letter != -1; letter = util.rz_getopt_next(&getopt) {
		if exit_code, ok := parse_option(&options, letter, getopt.arg); !ok {
			return exit_code
		}
	}
	paths := argv[getopt.ind:argc]
	if len(paths) == 0 {
		print_find_usage()
		return 0
	}
	if len(paths) == 1 && !util.str_is_empty(paths[0]) && !util.rz_file_is_directory(paths[0]) {
		options.is_quiet |= !options.is_verbose
	}
	if options.no_colors && options.hexdump != nil {
		options.hexdump.flags -= {.Color}
	}

	if options.is_json {
		libc.printf("[")
	}
	ok := true
	for path in paths {
		if util.str_is_empty(path) {
			libc.fprintf(libc.stderr, "Cannot open empty path\n")
			ok = false
			continue
		}
		ok &= search_path(&options, path)
	}
	if options.is_json {
		libc.printf("]\n")
	}
	return 0 if ok else 1
}
