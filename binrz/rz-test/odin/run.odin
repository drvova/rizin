// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_test

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

// Set in builds with sanitizers, as for the C version.
@(private = "file")
ASAN :: #config(ASAN, false)

// A program and what is different in its environment.
Command :: struct {
	file:        cstring,
	args:        []cstring,
	env_names:   []cstring,
	env_values:  []cstring,
	// In milliseconds.
	timeout:     u64,
}

// Runs or prints a command. The caller owns the result, which can be nil.
Runner :: #type proc "contextless" (command: ^Command) -> ^util.Subprocess_Output

@(private = "file")
execute :: proc "contextless" (command: ^Command) -> ^util.Subprocess_Output {
	process := util.rz_subprocess_start(
		command.file,
		raw_data(command.args),
		len(command.args),
		raw_data(command.env_names),
		raw_data(command.env_values),
		len(command.env_names),
	)
	if process == nil {
		return nil
	}
	defer util.rz_subprocess_free(process)
	timed_out := util.rz_subprocess_wait(process, command.timeout) == .Timed_Out
	if timed_out {
		util.rz_subprocess_kill(process)
	}
	output := util.rz_subprocess_drain(process)
	if output != nil {
		output.timeout = timed_out
	}
	return output
}

// How a test starts rizin or another tool.
@(private = "file")
Invocation :: struct {
	// nil or empty for rizin.
	tool:         cstring,
	cmds:         cstring,
	timeout:      u64,
	// The lists can be nil, and empty strings in them are ignored.
	extra_args:   ^util.List,
	files:        ^util.List,
	// The only file if there is none in files. Can be nil.
	default_file: cstring,
	// Strings like NAME=value, which are changed.
	envs:         ^util.List,
	load_plugins: bool,
	color:        bool,
	utf8:         bool,
}

@(rodata, private = "file")
RIZIN_ARGS := [?]cstring {
	"-escr.utf8=0",
	"-escr.color=0",
	"-escr.interactive=0",
	"-eflirt.sigdb.load.system=false",
	"-esearch.show_progress=false",
	"-eflirt.sigdb.load.home=false",
	"-N",
}

// Returns whether the list has a string which is not empty.
@(private = "file")
push_strings :: proc "contextless" (vector: ^util.Pointer_Vector, list: ^util.List) -> (found: bool) {
	if list == nil {
		return
	}
	for node := list.head; node != nil; node = node.next {
		if !is_empty(cstring(node.val)) {
			push(vector, node.val)
			found = true
		}
	}
	return
}

@(private = "file")
invoke :: proc "contextless" (config: ^Run_Config, invocation: ^Invocation, runner: Runner) -> ^util.Subprocess_Output {
	args, env_names, env_values: util.Pointer_Vector
	util.rz_pvector_init(&args, nil)
	util.rz_pvector_init(&env_names, nil)
	util.rz_pvector_init(&env_values, nil)
	defer util.rz_pvector_clear(&args)
	defer util.rz_pvector_clear(&env_names)
	defer util.rz_pvector_clear(&env_values)

	is_rizin := is_empty(invocation.tool)
	if is_rizin {
		for arg in RIZIN_ARGS {
			push_text(&args, arg)
		}
	}
	push_strings(&args, invocation.extra_args)
	if is_rizin || invocation.cmds != nil {
		push_text(&args, "-qc" if is_rizin else "-c")
		push_text(&args, invocation.cmds)
	}
	if !push_strings(&args, invocation.files) && !is_empty(invocation.default_file) {
		push_text(&args, invocation.default_file)
	}

	push_env :: proc "contextless" (names, values: ^util.Pointer_Vector, name, value: cstring) {
		push_text(names, name)
		push_text(values, value)
	}
	push_env(&env_names, &env_values, "RZ_COLOR", "1" if invocation.color else "0")
	push_env(&env_names, &env_values, "RZ_UTF8", "1" if invocation.utf8 else "0")
	if !invocation.load_plugins {
		push_env(&env_names, &env_values, "RZ_NOPLUGINS", "1")
	}
	if invocation.envs != nil {
		for node := invocation.envs.head; node != nil; node = node.next {
			name := cstring(node.val)
			if is_empty(name) {
				continue
			}
			value := cstring("")
			if assign := strings.index_byte(string(name), '='); assign >= 0 {
				bytes := ([^]u8)(name)
				bytes[assign] = 0
				value = cstring(bytes[assign + 1:])
			}
			push_env(&env_names, &env_values, name, value)
		}
	}

	file := find_executable("rizin" if is_rizin else invocation.tool, config.bin_path)
	defer util.free(rawptr(file))
	command := Command {
		file       = file,
		args       = elements(cstring, &args),
		env_names  = elements(cstring, &env_names),
		env_values = elements(cstring, &env_values),
		timeout    = invocation.timeout,
	}
	return runner(&command)
}

// Search a program in bin_path, or in PATH if that is empty. The caller owns the
// result, which is only the name if the program was not found.
find_executable :: proc "contextless" (name, bin_path: cstring) -> cstring {
	if is_empty(bin_path) {
		return cstring(util.rz_file_path(name))
	}
	path := util.rz_str_newf("%s/%s", bin_path, name)
	if util.rz_file_exists(path) {
		return path
	}
	util.free(rawptr(path))
	return util.rz_str_dup(name)
}

// Whether the program can be run and "file -v" succeeds.
is_tool_available :: proc "contextless" (file: cstring) -> bool {
	args := [?]cstring{"-v"}
	process := util.rz_subprocess_start(file, raw_data(&args), len(args), nil, nil, 0)
	if process == nil {
		return false
	}
	defer util.rz_subprocess_free(process)
	util.rz_subprocess_wait(process, max(u64))
	return util.rz_subprocess_ret(process) == 0
}

run_cmd_test :: proc "contextless" (
	config: ^Run_Config,
	test: ^Cmd_Test,
	runner: Runner = execute,
) -> ^util.Subprocess_Output {
	split :: proc "contextless" (text: Text, separator: cstring) -> ^util.List {
		return util.rz_str_split_duplist(text.value, separator, true) if text.value != nil else nil
	}
	invocation := Invocation {
		tool         = test.texts[.Tool].value,
		cmds         = test.texts[.Cmds].value,
		timeout      = config.timeout,
		extra_args   = split(test.texts[.Args], " "),
		files        = split(test.texts[.File], "\n"),
		envs         = split(test.texts[.Envs], "\n"),
		load_plugins = test.load_plugins,
		color        = test.flags[.Color].value,
		utf8         = test.flags[.Utf8].value,
	}
	defer util.rz_list_free(invocation.extra_args)
	defer util.rz_list_free(invocation.files)
	defer util.rz_list_free(invocation.envs)
	if is_empty(invocation.tool) {
		invocation.default_file = "="
	}
	if test.numbers[.Timeout].set {
		invocation.timeout = test.numbers[.Timeout].value * 1000
	}
	return invoke(config, &invocation, runner)
}

@(private = "file")
run_json_test :: proc "contextless" (config: ^Run_Config, test: ^Json_Test) -> ^util.Subprocess_Output {
	invocation := Invocation {
		cmds         = test.cmd,
		timeout      = config.timeout,
		default_file = config.json_test_file,
		load_plugins = test.load_plugins,
	}
	return invoke(config, &invocation, execute)
}

run_fuzz_test :: proc "contextless" (
	config: ^Run_Config,
	test: ^Fuzz_Test,
	runner: Runner = execute,
) -> ^util.Subprocess_Output {
	invocation := Invocation {
		cmds         = "e analysis.nopskip=0; aaa",
		timeout      = config.timeout,
		default_file = test.file,
	}
	when ASAN {
		if has_suffix(string(test.file), "/swift_read") {
			invocation.cmds = "?F"
		}
	}
	return invoke(config, &invocation, runner)
}

// Run rz-asm with the arguments. The output is only kept if it succeeds, unless
// keep_failed is set, and never if it has a NUL. Returns false if it could not be
// started.
@(private = "file")
run_asm_phase :: proc "contextless" (
	file: cstring,
	args: ^util.Pointer_Vector,
	timeout: u64,
	keep_failed := false,
) -> (
	phase: Asm_Phase,
	ok: bool,
) {
	phase.status = max(c.int)
	process := util.rz_subprocess_start(file, ([^]cstring)(args.v.a), args.v.len, nil, nil, 0)
	if process == nil {
		return
	}
	defer util.rz_subprocess_free(process)
	if util.rz_subprocess_wait(process, timeout) == .Timed_Out {
		util.rz_subprocess_kill(process)
		phase.timed_out = true
		return phase, true
	}
	phase.error = util.rz_subprocess_err(process, nil)
	util.rz_str_trim(phase.error)
	phase.status = util.rz_subprocess_ret(process)
	if phase.status == 0 || keep_failed {
		length: c.int
		phase.text = util.rz_subprocess_out(process, &length)
		if phase.text != nil && has_nul(phase.text, length) {
			util.free(phase.text)
			phase.text = nil
		}
	}
	return phase, true
}

// Bring the output to the form of a single line, as in the test files.
@(private = "file")
join_lines :: proc "contextless" (text: [^]u8) {
	if text != nil {
		util.rz_str_trim(text)
		util.rz_str_replace_char(text, '\n', ';')
	}
}

@(private = "file")
destroy_asm_output :: proc "contextless" (output: ^Asm_Output) {
	for phase in ([?]^Asm_Phase{&output.assembly, &output.disassembly, &output.il}) {
		util.free(phase.text)
		util.free(phase.error)
	}
	util.free(output.bytes)
}

// Run rz-asm for each mode of the test. Returns false if it could not be
// started, without anything to release.
@(private = "file")
run_asm_test :: proc "contextless" (config: ^Run_Config, test: ^Asm_Test) -> (output: Asm_Output, ok: bool) {
	output.assembly.status = max(c.int)
	output.disassembly.status = max(c.int)
	output.il.status = max(c.int)
	file := find_executable("rz-asm", config.bin_path)
	defer util.free(rawptr(file))
	defer if !ok {
		destroy_asm_output(&output)
	}

	args: util.Pointer_Vector
	util.rz_pvector_init(&args, nil)
	defer util.rz_pvector_clear(&args)
	if test.arch != nil {
		push_text(&args, "-a")
		push_text(&args, test.arch)
	}
	if test.cpu != nil {
		push_text(&args, "-c")
		push_text(&args, test.cpu)
	}
	bits, offset: [32]u8
	if test.bits != 0 {
		libc.snprintf(raw_data(&bits), len(bits), "%d", test.bits)
		push_text(&args, "-b")
		push(&args, &bits)
	}
	if .Big_Endian in test.mode {
		push_text(&args, "-e")
	}
	if test.offset != 0 {
		libc.snprintf(raw_data(&offset), len(offset), "0x%llx", test.offset)
		push_text(&args, "-o")
		push(&args, &offset)
	}
	common := args.v.len

	if .Assemble in test.mode {
		push_text(&args, test.disasm)
		output.assembly = run_asm_phase(file, &args, config.timeout) or_return
		args.v.len = common
		decode_assembly(&output)
	}
	hex := util.rz_hex_bin2strdup(test.bytes, c.int(test.bytes_size))
	if hex == nil {
		return output, true
	}
	defer util.free(hex)
	if .Disassemble in test.mode {
		push_text(&args, "-d")
		push(&args, hex)
		output.disassembly = run_asm_phase(file, &args, config.timeout) or_return
		args.v.len = common
		join_lines(output.disassembly.text)
	}
	if test.il != nil {
		push_text(&args, "-I")
		push(&args, hex)
		output.il = run_asm_phase(file, &args, config.timeout, keep_failed = true) or_return
		args.v.len = common
		join_lines(output.il.text)
	}
	return output, true
}

@(private = "file")
decode_assembly :: proc "contextless" (output: ^Asm_Output) {
	hex := output.assembly.text
	if hex == nil || hex[0] == 0 {
		return
	}
	bytes := ([^]u8)(util.malloc(util.strlen(cstring(hex))))
	if bytes == nil {
		return
	}
	size := util.rz_hex_str2bin(hex, bytes)
	if size <= 0 {
		util.free(bytes)
		return
	}
	output.bytes = bytes
	output.bytes_size = int(size)
}

// All matches of the extended regex in the text, one per line. It is empty if the
// regex is not valid. The caller owns the result.
match_all :: proc "contextless" (regex, text: cstring) -> ^util.String_Buffer {
	return util.rz_regex_full_match_str(regex, text, util.REGEX_ZERO_TERMINATED, util.REGEX_EXTENDED, 0, "\n")
}

@(private = "file")
is_valid_regex :: proc "contextless" (regex: cstring) -> bool {
	compiled := util.rz_regex_new(regex, util.REGEX_EXTENDED, 0, nil)
	util.rz_regex_free(compiled)
	return compiled != nil
}

// Compare the output with the expected text. With a regex, only its matches are
// compared, and a newline at the end is ignored if the expected text has one.
is_expected_output :: proc "contextless" (output, expected, regex: cstring) -> bool {
	if regex == nil {
		return string(output) == string(expected)
	}
	matches := match_all(regex, output)
	if matches == nil {
		return false
	}
	defer util.rz_strbuf_free(matches)
	actual := string(cstring(util.rz_strbuf_get(matches)))
	// An invalid regex has no matches either, and must not pass a test which
	// expects none.
	if actual == "" && !is_valid_regex(regex) {
		return false
	}
	wanted := string(expected)
	if has_suffix(wanted, "\n") {
		wanted = wanted[:len(wanted) - 1]
		if has_suffix(actual, "\n") {
			actual = actual[:len(actual) - 1]
		}
	}
	return actual == wanted
}

// A NUL hides the rest of the output from functions for strings.
has_nul :: proc "contextless" (output: [^]u8, length: c.int) -> bool {
	return length > 0 && strings.index_byte(string(output[:length]), 0) >= 0
}

@(private = "file")
is_complete_output :: proc "contextless" (output: ^util.Subprocess_Output) -> bool {
	return output != nil && output.out != nil && output.err != nil && !output.timeout
}

@(private = "file")
check_cmd_test :: proc "contextless" (output: ^util.Subprocess_Output, test: ^Cmd_Test) -> bool {
	if !is_complete_output(output) || u64(output.ret) != test.numbers[.Exit_Status].value {
		return false
	}
	matches :: proc "contextless" (output: [^]u8, length: c.int, expected, regex: cstring) -> bool {
		return expected == nil || !has_nul(output, length) && is_expected_output(cstring(output), expected, regex)
	}
	texts := &test.texts
	return(
		matches(output.out, output.out_len, texts[.Expect].value, texts[.Regexp_Filter_Out].value) &&
		matches(output.err, output.err_len, texts[.Expect_Err].value, texts[.Regexp_Filter_Err].value) \
	)
}

@(private = "file")
check_json_test :: proc "contextless" (output: ^util.Subprocess_Output) -> bool {
	return(
		is_complete_output(output) &&
		output.ret == 0 &&
		!has_nul(output.out, output.out_len) &&
		bool(util.rz_json_validate_stream(cstring(output.out))) \
	)
}

has_expected_bytes :: proc "contextless" (output: ^Asm_Output, test: ^Asm_Test) -> bool {
	return output.bytes != nil && string(output.bytes[:output.bytes_size]) == string(test.bytes[:test.bytes_size])
}

has_expected_disassembly :: proc "contextless" (output: ^Asm_Output, test: ^Asm_Test) -> bool {
	return output.disassembly.text != nil && string(cstring(output.disassembly.text)) == string(test.disasm)
}

@(private = "file")
check_asm_test :: proc "contextless" (output: ^Asm_Output, test: ^Asm_Test) -> bool {
	if .Assemble in test.mode && !has_expected_bytes(output, test) {
		return false
	}
	if .Disassemble in test.mode && !has_expected_disassembly(output, test) {
		return false
	}
	if test.il == nil {
		return true
	}
	il := &output.il
	return il.text != nil && il.status == 0 && is_empty(cstring(il.error)) && string(cstring(il.text)) == string(test.il)
}

// Run a test and compare its output. The caller releases the result with
// destroy_result().
run_test :: proc "contextless" (config: ^Run_Config, test: ^Test) -> (result: Result) {
	result.test = test
	success: bool
	output: ^util.Subprocess_Output
	start := util.rz_time_now_mono()
	switch &body in test.body {
	case Cmd_Test:
		output = run_cmd_test(config, &body)
		success = check_cmd_test(output, &body)
	case Json_Test:
		output = run_json_test(config, &body)
		success = check_json_test(output)
	case Fuzz_Test:
		output = run_fuzz_test(config, &body)
		success = is_complete_output(output) && output.ret == 0
	case Asm_Test:
		asm_output, started := run_asm_test(config, &body)
		result.run_failed = !started
		if started {
			success = check_asm_test(&asm_output, &body)
			result.timed_out =
				asm_output.assembly.timed_out || asm_output.disassembly.timed_out || asm_output.il.timed_out
			result.output = asm_output
		}
	}
	if _, is_asm := test.body.(Asm_Test); !is_asm {
		result.run_failed = output == nil
		if output != nil {
			result.timed_out = output.timeout
			result.output = output
		}
	}
	result.elapsed = util.rz_time_now_mono() - start
	if is_expected_to_fail(test) {
		result.verdict = .Fixed if success else .Broken
	} else {
		result.verdict = .Ok if success else .Failed
	}
	return
}

destroy_result :: proc "contextless" (result: ^Result) {
	switch &output in result.output {
	case ^util.Subprocess_Output:
		util.rz_subprocess_output_free(output)
	case Asm_Output:
		destroy_asm_output(&output)
	}
	result.output = nil
}
