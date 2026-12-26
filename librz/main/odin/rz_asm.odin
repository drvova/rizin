// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-asm: the options, the plugins and the inputs.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_init :: proc(state: ^core.Command_Output, mode: core.Output_Mode, target: ^core.Core) -> c.bool ---
	rz_cmd_state_output_fini :: proc(state: ^core.Command_Output) ---
	rz_cmd_state_output_print :: proc(state: ^core.Command_Output, console: ^cons.Cons) ---
}

@(private = "file")
SYSTEM_BITS :: 64 when size_of(rawptr) == 8 else 32

Asm_Task :: enum {
	Assemble,
	Analyze,
	Disassemble,
	Disassemble_With_Bytes,
	Show_Esil,
	Show_IL,
}

// The texts of the options belong to the command line or the environment, and can be nil.
Asm_Tool :: struct {
	assembler:   ^arch.Asm,
	analysis:    ^arch.Analysis,
	sys_path:    ^util.Path,
	lib:         ^util.Lib,
	task:        Asm_Task,
	// The input or output has binary instead of hexadecimal bytes.
	is_binary:   bool,
	is_big:      bool,
	is_quiet:    bool,
	use_json:    bool,
	use_c_code:  bool,
	use_dwords:  bool,
	use_spp:     bool,
	is_describe: bool,
	address:     u64,
	// Number of bytes to ignore at the start of the input.
	skip:        u64,
	// Maximum length of files and stdin, or 0.
	limit:       u64,
	arch:        cstring,
	cpu:         cstring,
	kernel:      cstring,
	filters:     cstring,
	file:        cstring,
	bits:        c.int,
	help_count:  int,
	// The file in which -O redirected stdout, or -1.
	output:      posix.FD,
}

@(private = "file")
load_asm_plugins :: proc "contextless" (tool: ^Asm_Tool) {
	add_asm :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return arch.rz_asm_plugin_add((^Asm_Tool)(user).assembler, (^arch.Asm_Plugin)(data))
	}
	add_analysis :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return arch.rz_analysis_plugin_add((^Asm_Tool)(user).analysis, (^arch.Analysis_Plugin)(data))
	}
	add_arch :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		tool := (^Asm_Tool)(user)
		plugin := (^arch.Arch_Plugin)(data)
		if plugin.p_asm == nil && plugin.p_analysis == nil {
			return false
		}
		if plugin.p_asm != nil && !arch.rz_asm_plugin_add(tool.assembler, plugin.p_asm) {
			return false
		}
		return plugin.p_analysis == nil || arch.rz_analysis_plugin_add(tool.analysis, plugin.p_analysis)
	}
	if util.rz_sys_getenv_as_bool("RZ_NOPLUGINS", false) {
		return
	}
	util.rz_lib_add_handler(tool.lib, LIB_ASM, "(dis)assembly plugins (deprecated)", add_asm, nil, tool)
	util.rz_lib_add_handler(tool.lib, LIB_ANALYSIS, "analysis/emulation plugins (deprecated)", add_analysis, nil, tool)
	util.rz_lib_add_handler(tool.lib, LIB_ARCH, "(dis)assembly/analysis/emulation plugins", add_arch, nil, tool)
	open_plugin_directories(tool.lib, tool.sys_path)
}

@(private = "file")
init_asm_tool :: proc "contextless" (tool: ^Asm_Tool) {
	tool.lib = util.rz_lib_new(nil, nil)
	tool.assembler = arch.rz_asm_new()
	tool.analysis = arch.rz_analysis_new(nil)
	tool.sys_path = util.rz_path_new()
	tool.bits = 32
	tool.output = -1
	load_asm_plugins(tool)
	arch.rz_asm_use(tool.assembler, syscall.SYSTEM_ARCH)
	arch.rz_analysis_use(tool.analysis, syscall.SYSTEM_ARCH)
	arch.rz_asm_set_bits(tool.assembler, SYSTEM_BITS)
	arch.rz_analysis_set_bits(tool.analysis, SYSTEM_BITS)
}

@(private = "file")
fini_asm_tool :: proc "contextless" (tool: ^Asm_Tool) {
	arch.rz_asm_free(tool.assembler)
	arch.rz_analysis_free(tool.analysis)
	util.rz_lib_free(tool.lib)
	util.rz_path_free(tool.sys_path)
	if tool.output != -1 {
		posix.close(tool.output)
	}
}

// Prints the plugins, or the CPUs of the architecture name if it is not nil.
@(private = "file")
list_asm_plugins :: proc "contextless" (tool: ^Asm_Tool, name: cstring) {
	// The printers need a core, but only use its plugins and console.
	printer := rz_core_new()
	defer rz_core_free(printer)
	assembler, analysis := printer.rasm, printer.analysis
	printer.rasm, printer.analysis = tool.assembler, tool.analysis
	defer printer.rasm, printer.analysis = assembler, analysis

	state: core.Command_Output
	rz_cmd_state_output_init(&state, .Json if tool.use_json else .Standard, printer)
	if name != nil {
		rz_core_asm_cpu_plugin_print(printer, &state, name)
	} else {
		rz_core_asm_plugins_print(printer, &state, nil)
	}
	rz_cmd_state_output_print(&state, printer.cons)
	rz_cmd_state_output_fini(&state)
	cons.rz_cons_flush(printer.cons)
}

@(private = "file")
list_asm_cpus :: proc "contextless" (tool: ^Asm_Tool, plugin: cstring) -> bool {
	printer := rz_core_new()
	defer rz_core_free(printer)
	assembler := printer.rasm
	printer.rasm = tool.assembler
	defer printer.rasm = assembler
	status := rz_core_cpu_descs_print(printer, plugin)
	cons.rz_cons_flush(printer.cons)
	return status == .Ok
}

// Handles one option. The exit code is only valid if the program ends here.
@(private = "file")
set_asm_option :: proc "contextless" (tool: ^Asm_Tool, option: c.int, options: ^util.Getopt) -> (code: c.int, ends: bool) {
	argument := options.arg
	switch option {
	case 'a':
		tool.arch = argument
	case 'A':
		if tool.task == .Assemble {
			tool.task = .Analyze
		}
	case 'b':
		tool.bits = c.int(util.rz_num_math_ut64(nil, argument))
	case 'B':
		tool.is_binary = true
	case 'c':
		tool.cpu = argument
	case 'C':
		tool.use_c_code = true
	case 'd':
		tool.task = .Disassemble
	case 'D':
		tool.task = .Disassemble_With_Bytes
	case 'e':
		tool.is_big = true
	case 'E':
		tool.task = .Show_Esil
	case 'I':
		tool.task = .Show_IL
	case 'f':
		tool.file = argument
	case 'F':
		tool.filters = argument
	case 'h':
		tool.help_count += 1
	case 'i':
		tool.skip = util.rz_num_math_ut64(nil, argument)
	case 'j':
		tool.use_json = true
	case 'k':
		tool.kernel = argument
	case 'l':
		tool.limit = util.rz_num_math_ut64(nil, argument)
	case 'L':
		list_asm_plugins(tool, options.argv[options.ind])
		return 1, true
	case 'm':
		return 0 if list_asm_cpus(tool, argument) else 1, true
	case '@', 'o':
		tool.address = util.rz_num_math_ut64(nil, argument)
	case 'O':
		tool.output = posix.open(argument, {.TRUNC, .RDWR, .CREAT}, {.IRUSR, .IWUSR, .IRGRP, .IROTH})
		if tool.output == -1 {
			libc.fprintf(libc.stderr, "rz-asm: Cannot open file %s\n", argument)
			return 1, true
		}
		posix.dup2(tool.output, posix.STDOUT_FILENO)
	case 'p':
		tool.use_spp = true
	case 'q':
		tool.is_quiet = true
	case 's':
		if ([^]u8)(argument)[0] == '?' {
			libc.printf("att\nintel\nmasm\njz\nregnum\n")
			return 0, true
		}
		syntax := arch.rz_asm_syntax_from_string(argument)
		if syntax == -1 {
			return 1, true
		}
		arch.rz_asm_set_syntax(tool.assembler, arch.Asm_Syntax(syntax))
	case 'v':
		if tool.is_quiet {
			libc.printf("%s\n", cstring(util.RZ_VERSION))
			return 0, true
		}
		return print_tool_version("rz-asm"), true
	case 'w':
		tool.is_describe = true
	case 'x':
		tool.use_dwords = true
	case:
		print_asm_help(.Options)
		return 0, true
	}
	return 0, false
}

// Configures the plugins for the options. bits_override comes from the environment, and
// replaces the bits if it is not empty.
@(private = "file")
select_arch :: proc "contextless" (tool: ^Asm_Tool, bits_override: cstring) -> bool {
	if !arch.rz_asm_use(tool.assembler, tool.arch) {
		libc.fprintf(libc.stderr, "rz-asm: Unknown asm plugin '%s'\n", tool.arch)
		return false
	}
	arch.rz_analysis_use(tool.analysis, tool.arch)
	arch.rz_asm_set_cpu(tool.assembler, tool.cpu)
	arch.rz_analysis_set_cpu(tool.analysis, tool.cpu)
	bits := tool.bits if util.str_is_empty(bits_override) else libc.atoi(bits_override)
	arch.rz_asm_set_bits(tool.assembler, bits)
	arch.rz_analysis_set_bits(tool.analysis, bits)
	calls := syscall.rz_syscall_new()
	syscall.rz_syscall_setup(calls, tool.sys_path, tool.arch, tool.bits, tool.cpu, tool.kernel)
	arch.rz_asm_set_syscall(tool.assembler, calls)
	is_big := arch.rz_asm_set_big_endian(tool.assembler, tool.is_big)
	if tool.is_big && !is_big {
		libc.fprintf(libc.stderr, "Warning: This architecture can't swap to big endian.\n")
	}
	arch.rz_analysis_set_big_endian(tool.analysis, c.int(is_big))
	return true
}

// Selects the plugins of "input:output". A single name is for the task.
@(private = "file")
select_filters :: proc "contextless" (tool: ^Asm_Tool) {
	if tool.filters == nil {
		return
	}
	separator := libc.strchr(tool.filters, ':')
	if separator == nil {
		if tool.task == .Assemble || tool.task == .Analyze {
			arch.rz_asm_sub_names_input(tool.assembler, tool.filters)
		} else {
			arch.rz_asm_sub_names_output(tool.assembler, tool.filters)
		}
		return
	}
	separator[0] = 0
	if !util.str_is_empty(tool.filters) {
		arch.rz_asm_sub_names_input(tool.assembler, tool.filters)
	}
	if separator[1] != 0 {
		arch.rz_asm_sub_names_output(tool.assembler, cstring(separator[1:]))
	}
	separator[0] = ':'
}

@(private = "file")
describe_mnemonic :: proc "contextless" (tool: ^Asm_Tool, mnemonic: cstring) -> bool {
	description := arch.rz_asm_describe(tool.assembler, mnemonic)
	if description == nil {
		return false
	}
	libc.printf("%s\n", description)
	util.free(rawptr(description))
	return true
}

// Runs the task on the content of a file or stdin. The byte behind it must be writable.
@(private = "file")
run_asm_on_content :: proc "contextless" (tool: ^Asm_Tool, content: []u8) -> c.int {
	content := content
	if tool.limit != 0 && tool.limit < u64(len(content)) {
		content = content[:tool.limit]
	}
	if tool.is_binary && tool.skip < u64(len(content)) {
		content = content[tool.skip:]
	}
	raw_data(content)[len(content)] = 0
	return asm_run_task(tool, cstring(raw_data(content)), c.int(len(content)))
}

// Runs the task on each line that is typed, at the address behind the previous one.
@(private = "file")
run_asm_on_terminal :: proc "contextless" (tool: ^Asm_Tool) -> bool {
	line: [1024]u8
	for {
		length := posix.read(posix.STDIN_FILENO, &line[0], len(line) - 1)
		if length <= 0 {
			return true
		}
		size := run_asm_on_content(tool, line[:length])
		if size == 0 {
			return false
		}
		tool.address += u64(size)
	}
}

@(private = "file")
run_asm_on_stdin :: proc "contextless" (tool: ^Asm_Tool) -> bool {
	length: c.int
	content := util.rz_stdin_slurp(&length)
	defer util.free(content)
	if content == nil {
		if tool.file != nil {
			libc.fprintf(libc.stderr, "Nothing to do.\n")
		}
		return true
	}
	return run_asm_on_content(tool, content[:length]) != 0
}

@(private = "file")
run_asm_on_file :: proc "contextless" (tool: ^Asm_Tool) -> bool {
	length: c.size_t
	content := util.rz_file_slurp(tool.file, &length)
	if content == nil {
		libc.fprintf(libc.stderr, "rz-asm: Cannot open file %s\n", tool.file)
		return false
	}
	defer util.free(content)
	if length > c.size_t(max(i32)) {
		libc.fprintf(libc.stderr, "rz-asm: File %s is too big\n", tool.file)
		return false
	}
	return run_asm_on_content(tool, content[:length]) != 0
}

@(private = "file")
run_asm_on_argument :: proc "contextless" (tool: ^Asm_Tool, argument: cstring) -> bool {
	text := string(argument)
	if tool.task != .Assemble && tool.task != .Analyze {
		if tool.skip != 0 && u64(len(text)) > tool.skip {
			digits := tool.skip * 2
			if digits > u64(len(text)) {
				libc.fprintf(
					libc.stderr,
					"rz-asm: invalid skip value (skip %llu > %llu len).\n",
					digits,
					u64(len(text)),
				)
				return false
			}
			text = text[digits:]
		}
		if len(text) >= 2 && text[:2] == "0x" {
			text = text[2:]
		}
	}
	return asm_run_task(tool, cstring(raw_data(text)), c.int(len(text))) != 0
}

@(private = "file")
run_asm_tool :: proc "contextless" (tool: ^Asm_Tool, argc: c.int, argv: [^]cstring) -> c.int {
	tool_arch := util.rz_sys_getenv("RZ_ASM_ARCH")
	defer util.free(tool_arch)
	tool_bits := util.rz_sys_getenv("RZ_ASM_BITS")
	defer util.free(tool_bits)
	config_arch := util.rz_sys_getenv("RZ_ARCH")
	defer util.free(config_arch)
	tool.arch = cstring(config_arch)
	if bits := util.rz_sys_getenv("RZ_BITS"); bits != nil {
		tool.bits = c.int(util.rz_num_math_ut64(nil, cstring(bits)))
		util.free(bits)
	}

	state: util.Getopt
	util.rz_getopt_init(&state, argc, argv, raw_data(string("a:Ab:Bc:CdDeEIf:F:hi:jk:l:Lm:@:o:O:pqs:vwx")))
	for {
		option := util.rz_getopt_next(&state)
		if option == -1 {
			break
		}
		if code, ends := set_asm_option(tool, option, &state); ends {
			return code
		}
	}
	if tool.help_count > 0 {
		print_asm_help(.Long if tool.help_count > 1 else .Options)
		return 0
	}
	if tool.arch == nil {
		tool.arch = "x86" if tool_arch == nil else cstring(tool_arch)
	}
	if !select_arch(tool, cstring(tool_bits)) {
		return 0
	}
	argument := state.argv[state.ind]
	if tool.is_describe {
		return 0 if describe_mnemonic(tool, argument) else 1
	}
	select_filters(tool)
	ok := true
	switch {
	case tool.file != nil && tool.file != "-":
		ok = run_asm_on_file(tool)
	case tool.file != nil:
		ok = run_asm_on_stdin(tool)
	case argument == nil:
	case argument == "-":
		ok = run_asm_on_terminal(tool) if posix.isatty(posix.STDIN_FILENO) else run_asm_on_stdin(tool)
	case:
		ok = run_asm_on_argument(tool, argument)
	}
	return 0 if ok else 1
}

@(export)
rz_main_rz_asm :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	if argc < 2 {
		print_asm_help(.Usage)
		return 0
	}
	tool: Asm_Tool
	init_asm_tool(&tool)
	defer fini_asm_tool(&tool)
	return run_asm_tool(&tool, argc, argv)
}
