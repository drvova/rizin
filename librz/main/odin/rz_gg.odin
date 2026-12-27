// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-gg: compiles programs for shellcodes and adds payloads, encoders and patches to them.
package rz_main

import "core:c"
import "core:c/libc"
import egg "rz:egg/odin"
import util "rz:util/odin"

// Mirrors RZ_SYS_ARCH in rz_types.h.
when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 {
	@(private = "file")
	SYSTEM_ARCH :: "x86"
} else when ODIN_ARCH == .arm64 || ODIN_ARCH == .arm32 {
	@(private = "file")
	SYSTEM_ARCH :: "arm"
} else when ODIN_ARCH == .riscv64 {
	@(private = "file")
	SYSTEM_ARCH :: "riscv"
} else {
	#panic("RZ_SYS_ARCH is not known for this architecture")
}

// Mirrors RZ_EGG_OS_NAME and RZ_EGG_FORMAT_DEFAULT for Linux.
@(private = "file")
SYSTEM_OS :: "linux"
@(private = "file")
SYSTEM_FORMAT :: "elf"

Gg_Execution :: enum {
	None,
	Code,
	Rop_Chain,
}

// Texts which are nil were not given. All but bytes belong to the command line.
Gg_Options :: struct {
	file:            cstring,
	arch, os:        cstring,
	bits:            c.int,
	format:          cstring,
	text:            cstring,
	contents:        cstring,
	shellcode:       cstring,
	encoder:         cstring,
	padding:         cstring,
	pattern:         cstring,
	// Hexadecimal digits of all options -B, allocated.
	bytes:           [^]u8,
	debruijn:        cstring,
	output:          cstring,
	default_output:  bool,
	execution:       Gg_Execution,
	show_assembly:   bool,
	show_code:       bool,
	is_raw:          bool,
	is_c_string:     bool,
	// A number was appended to the egg while the options were parsed.
	has_number:      bool,
}

// Splits <offset>:<value>.
@(private = "file")
split_patch :: proc "contextless" (text: cstring, letter: c.int) -> (offset: u64, value: cstring, ok: bool) {
	colon := libc.strchr(text, ':')
	if colon == nil {
		log_tool_error("rz-gg: missing colon in -%c\n", letter)
		return
	}
	colon[0] = 0
	offset = util.rz_num_math_ut64(nil, text)
	colon[0] = ':'
	return offset, cstring(colon[1:]), true
}

// Allocated, nil if there are no bytes.
bytes_of_hex :: proc "contextless" (digits: cstring) -> []u8 {
	bytes := ([^]u8)(libc.malloc(len(digits) + 1))
	if bytes == nil {
		return nil
	}
	length := util.rz_hex_str2bin(([^]u8)(digits), bytes)
	if length <= 0 {
		util.free(bytes)
		return nil
	}
	return bytes[:length]
}

@(private = "file")
patch_bytes :: proc "contextless" (state: ^egg.Egg, text: cstring) -> bool {
	offset, digits := split_patch(text, 'w') or_return
	bytes := bytes_of_hex(digits)
	if bytes == nil {
		log_tool_error("rz-gg: invalid hexstr for -w\n")
		return false
	}
	defer util.free(raw_data(bytes))
	egg.rz_egg_patch(state, c.int(offset), raw_data(bytes), c.int(len(bytes)))
	return true
}

// Offset -1 appends the number. It is little endian, because the options are parsed before
// rz_egg_setup().
@(private = "file")
patch_number :: proc "contextless" (state: ^egg.Egg, offset: c.int, number: cstring, bits: u32) -> bool {
	if !egg.rz_egg_patch_num(state, offset, util.rz_num_math_ut64(nil, number), bits) {
		log_tool_error("rz-gg: error patching num\n")
		return false
	}
	return true
}

@(private = "file")
set_egg_option :: proc "contextless" (state: ^egg.Egg, assignment: cstring) {
	value: cstring = "true"
	if equals := libc.strchr(assignment, '='); equals != nil {
		equals[0] = 0
		value = cstring(equals[1:])
	}
	egg.rz_egg_option_set(state, assignment, value)
}

@(private = "file")
list_plugins :: proc "contextless" (state: ^egg.Egg) {
	compare_names :: proc "c" (a, b, user: rawptr) -> c.int {
		return util.rz_str_cmp((^egg.Plugin)(a).name, (^egg.Plugin)(b).name, -1)
	}
	print_plugins :: proc "contextless" (plugins: ^util.List, type: c.int) {
		for node := plugins.head; node != nil; node = node.next {
			plugin := (^egg.Plugin)(node.val)
			if plugin.type == type {
				libc.printf("%10s : %s\n", plugin.name, plugin.desc)
			}
		}
	}

	libc.printf("shellcodes:\n")
	iterator: util.Iterator
	if !util.ht_sp_as_iter(state.plugins, &iterator) {
		return
	}
	defer util.rz_iterator_fini(&iterator)
	plugins := util.rz_list_new_from_iterator(&iterator)
	if plugins == nil {
		return
	}
	defer util.rz_list_free(plugins)
	util.rz_list_sort(plugins, compare_names, nil)
	print_plugins(plugins, egg.PLUGIN_SHELLCODE)
	libc.printf("encoders:\n")
	print_plugins(plugins, egg.PLUGIN_ENCODER)
}

// Returns false if the program ends here, with exit_code.
@(private = "file")
parse_option :: proc "contextless" (
	options: ^Gg_Options,
	state: ^egg.Egg,
	letter: c.int,
	argument: cstring,
) -> (
	exit_code: c.int,
	ok: bool,
) {
	exit_code = 1
	switch letter {
	case 'a':
		options.arch = argument
		if argument == "trace" {
			options.show_assembly = true
			options.show_code = false
		}
	case 'b':
		options.bits = libc.atoi(argument)
	case 'B':
		options.bytes = util.rz_str_append(options.bytes, argument)
	case 'c':
		set_egg_option(state, argument)
	case 'C':
		if util.str_is_empty(argument) {
			log_tool_error("rz-gg: cannot open empty contents path\n")
			return
		}
		options.contents = argument
	case 'd', 'D':
		offset, number := split_patch(argument, letter) or_return
		patch_number(state, c.int(offset), number, 64 if letter == 'D' else 32) or_return
	case 'e':
		options.encoder = argument
	case 'f':
		options.format = argument
		options.show_assembly = false
	case 'F':
		options.format = SYSTEM_FORMAT
		options.show_assembly = false
	case 'h':
		print_gg_help()
		return
	case 'i':
		options.shellcode = argument
	case 'I':
		if util.str_is_empty(argument) {
			log_tool_error("rz-gg: cannot open empty include path\n")
			return
		}
		egg.rz_egg_lang_include_path(state, argument)
	case 'k':
		options.os = argument
	case 'L':
		list_plugins(state)
		return 0, false
	case 'n', 'N':
		patch_number(state, -1, argument, 64 if letter == 'N' else 32) or_return
		options.has_number = true
	case 'o':
		options.output = argument
	case 'O':
		options.default_output = true
	case 'p':
		options.padding = argument
	case 'P':
		options.pattern = argument
	case 'q':
		options.debruijn = argument
	case 'r':
		options.is_raw = true
	case 's':
		options.show_assembly = true
		options.show_code = false
	case 'S':
		options.text = argument
	case 'v':
		return rz_main_version_print(state.sys_path, "rz-gg"), false
	case 'V':
		util.rz_log_set_level(.Debug)
	case 'w':
		patch_bytes(state, argument) or_return
	case 'x':
		options.execution = .Code if options.execution == .None else options.execution
	case 'X':
		options.execution = .Rop_Chain
	case 'z':
		options.is_c_string = true
	case:
		return
	}
	return 0, true
}

@(private = "file")
has_input :: proc "contextless" (options: Gg_Options) -> bool {
	return(
		options.file != nil ||
		options.shellcode != nil ||
		options.bytes != nil ||
		options.contents != nil ||
		options.encoder != nil ||
		options.padding != nil ||
		options.pattern != nil ||
		options.debruijn != nil ||
		options.text != nil ||
		options.has_number \
	)
}

// Prints the offsets of a number in the De Bruijn sequence.
@(private = "file")
print_debruijn_offsets :: proc "contextless" (number: cstring) -> bool {
	if !util.rz_str_startswith(number, "0x") {
		log_tool_error("rz-gg: need hex value with `0x' prefix e.g. 0x41414142\n")
		return false
	}
	value := util.rz_num_math_ut64(nil, number)
	libc.printf("Little endian: %d\n", util.rz_debruijn_offset(0, nil, value, false))
	libc.printf("Big endian: %d\n", util.rz_debruijn_offset(0, nil, value, true))
	return true
}

@(export)
rz_main_rz_gg :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	state := egg.rz_egg_new()
	defer egg.rz_egg_free(state)
	options := Gg_Options {
		arch      = SYSTEM_ARCH,
		os        = SYSTEM_OS,
		bits      = 64 if size_of(rawptr) == 8 else 32,
		format    = "raw",
		show_code = true,
	}
	defer util.free(options.bytes)

	getopt: util.Getopt
	util.rz_getopt_init(&getopt, argc, argv, raw_data(string("n:N:he:a:b:f:o:sVxXrk:FOI:Li:c:p:P:B:C:vd:D:w:zq:S:")))
	for letter := util.rz_getopt_next(&getopt); letter != -1; letter = util.rz_getopt_next(&getopt) {
		if exit_code, ok := parse_option(&options, state, letter, getopt.arg); !ok {
			return exit_code
		}
	}
	if getopt.ind < argc {
		options.file = argv[getopt.ind]
	}

	if !has_input(options) {
		print_gg_usage()
		return 1
	}
	if options.debruijn != nil {
		return 0 if print_debruijn_offsets(options.debruijn) else 1
	}
	if options.bits == 64 {
		switch options.format {
		case "mach0":
			options.format = "mach064"
		case "elf":
			options.format = "elf64"
		}
	}
	if !build_egg(state, options) {
		return 1
	}
	if options.show_assembly {
		assembly := egg.rz_egg_get_assembly(state)
		defer util.free(rawptr(assembly))
		libc.printf("%s\n", assembly)
	}
	switch options.execution {
	case .Code:
		return egg.rz_egg_run(state)
	case .Rop_Chain:
		return egg.rz_egg_run_rop(state)
	case .None:
	}
	return 0 if print_egg(state, options) else 1
}
