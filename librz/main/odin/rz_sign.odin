// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-sign: creates, converts and prints FLIRT signatures.
package rz_main

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_new :: proc() -> ^core.Core ---
	rz_core_free :: proc(core: ^core.Core) ---
	rz_core_loadlibs :: proc(core: ^core.Core, kinds: u32) -> c.int ---
	rz_core_file_open :: proc(core: ^core.Core, path: cstring, perm: c.int, address: u64) -> rawptr ---
	rz_core_bin_load :: proc(core: ^core.Core, uri: cstring, base_address: u64) -> c.bool ---
	rz_core_bin_update_arch_bits :: proc(core: ^core.Core) -> c.int ---
	rz_core_cmd0 :: proc(core: ^core.Core, command: cstring) -> c.int ---
	rz_core_flirt_convert_file :: proc(core: ^core.Core, input, output: cstring) -> c.bool ---
	rz_core_flirt_create_file :: proc(core: ^core.Core, output: cstring, written_nodes: ^u32) -> c.bool ---
	rz_core_flirt_dump_file :: proc(core: ^core.Core, path: cstring) -> c.bool ---
}

@(private = "file")
Action :: enum {
	None,
	Convert,
	Create,
	Dump,
}

@(private = "file")
Options :: struct {
	action:     Action,
	// All texts belong to the command line.
	input:      cstring,
	output:     cstring,
	is_quiet:   bool,
	// Number of -a.
	complexity: int,
	// ^cstring, assignments of configuration variables
	variables:  ^util.List,
}

@(rodata, private = "file")
OPTIONS := [?]cstring {
	"-h", "", "Show this help",
	"-a, -aa", "", "Add extra 'a' to analysis command (available only with -o option)",
	"-e", "k=v", "Set an evaluable config variable (available only with -o option)",
	"-c", "output.pat input.sig", "Parse a FLIRT signature and convert it to its other format",
	"-o", "output.sig input.bin", "Perform an analysis on the binary and generate the FLIRT signature",
	"-d", "flirt.sig", "Parse a FLIRT signature and dump its content",
	"-q", "", "Quiet mode",
	"-v", "", "Show version information",
}

@(private = "file")
print_help :: proc "contextless" () {
	libc.printf(
		TITLE_COLOR + "Usage: " + TITLE_RESET + "rz-sign [-aqv] [-e k=v] (-c pat sig | -o sig bin | -d sig)\n",
	)
	util.rz_print_colored_help(&OPTIONS[0], len(OPTIONS), false)
	libc.printf(
		"Examples:\n" +
		"  rz-sign -d signature.sig\n" +
		"  rz-sign -c new_signature.pat old_signature.sig\n" +
		"  rz-sign -o libc.sig libc.so.6\n",
	)
}

@(private = "file")
select_action :: proc "contextless" (options: ^Options, letter: c.int, action: Action) -> bool {
	if options.action != .None {
		log_tool_error("rz-sign: cannot combine option -%c with previous options\n", letter)
		return false
	}
	options.action = action
	return true
}

// Returns false if the program ends here, with exit_code.
@(private = "file")
parse_options :: proc "contextless" (options: ^Options, argc: c.int, argv: [^]cstring) -> (exit_code: c.int, ok: bool) {
	exit_code = -1
	state: util.Getopt
	util.rz_getopt_init(&state, argc, argv, raw_data(string("aqhdc:o:e:v")))
	for {
		letter := util.rz_getopt_next(&state)
		switch letter {
		case -1:
			if state.ind >= argc {
				log_tool_error("rz-sign: input file was not provided\n")
				print_help()
				return
			}
			if options.action == .Create && options.complexity > 2 {
				log_tool_error("rz-sign: Invalid analysis complexity (too many -a defined, max -aa)\n")
				print_help()
				return
			}
			options.input = argv[state.ind]
			return 0, true
		case 'a':
			options.complexity += 1
		case 'c':
			select_action(options, letter, .Convert) or_return
			options.output = state.arg
		case 'o':
			select_action(options, letter, .Create) or_return
			options.output = state.arg
		case 'd':
			select_action(options, letter, .Dump) or_return
		case 'e':
			util.rz_list_append(options.variables, rawptr(state.arg))
		case 'q':
			options.is_quiet = true
		case 'v':
			return print_tool_version("rz-sign"), false
		case 'h':
			print_help()
			return 0, false
		case:
			log_tool_error("rz-sign: invalid option -%c\n", letter)
			print_help()
			return
		}
	}
}

@(private = "file")
create_signatures :: proc "contextless" (core: ^core.Core, options: Options) -> bool {
	command: cstring = "aaaa"
	switch options.complexity {
	case 0:
		command = "aa"
	case 1:
		command = "aaa"
	}
	rz_core_cmd0(core, command)
	written: u32
	rz_core_flirt_create_file(core, options.output, &written) or_return
	if !options.is_quiet {
		cons.rz_cons_printf(core.cons, "rz-sign: written %u signatures to %s.\n", written, options.output)
	}
	return true
}

@(private = "file")
run_action :: proc "contextless" (core: ^core.Core, options: Options) -> bool {
	switch options.action {
	case .Convert:
		rz_core_flirt_convert_file(core, options.input, options.output) or_return
		if !options.is_quiet {
			cons.rz_cons_printf(core.cons, "rz-sign: %s was converted to %s.\n", options.input, options.output)
		}
	case .Create:
		return create_signatures(core, options)
	case .Dump:
		return bool(rz_core_flirt_dump_file(core, options.input))
	case .None:
		log_tool_error("rz-sign: missing option, please set -c or -d or -o\n")
		return false
	}
	return true
}

@(private = "file")
open_core :: proc "contextless" (core: ^core.Core, options: Options) -> bool {
	config.rz_config_set_b(core.config, "scr.interactive", false)
	config.rz_config_set_b(core.config, "analysis.apply.signature", false)
	cons.rz_cons_reset(core.cons)
	cons.rz_cons_set_interactive(core.cons, false)

	rz_core_loadlibs(core, max(u32))
	if rz_core_file_open(core, options.input, 0, 0) == nil {
		log_tool_error("rz-sign: Could not open file %s\n", options.input)
		return false
	}
	rz_core_bin_load(core, nil, max(u64))
	rz_core_bin_update_arch_bits(core)

	if options.is_quiet {
		config.rz_config_set_b(core.config, "scr.prompt", false)
		config.rz_config_set_i(core.config, "scr.color", u64(cons.Color_Mode.Disabled))
	}
	for node := options.variables.head; node != nil; node = node.next {
		variable := cstring(node.val)
		if !config.rz_config_eval(core.config, variable) {
			log_tool_error("rz-sign: invalid option '%s'\n", variable)
			return false
		}
	}
	return true
}

@(export)
rz_main_rz_sign :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	options := Options {
		variables = util.rz_list_new(),
	}
	if options.variables == nil {
		log_tool_error("rz-sign: cannot allocate RzList\n")
		return -1
	}
	defer util.rz_list_free(options.variables)
	if exit_code, ok := parse_options(&options, argc, argv); !ok {
		return exit_code
	}

	core := rz_core_new()
	if core == nil {
		log_tool_error("rz-sign: Cannot allocate RzCore\n")
		return -1
	}
	defer rz_core_free(core)
	if !open_core(core, options) {
		return -1
	}
	is_done := run_action(core, options)
	cons.rz_cons_flush(core.cons)
	return 0 if is_done else -1
}
