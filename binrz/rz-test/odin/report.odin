// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_test

import "core:c"
import "core:c/libc"
import diff "rz:diff/odin"
import util "rz:util/odin"

RED :: "\x1b[31m"
GREEN :: "\x1b[32m"
YELLOW :: "\x1b[33m"
BLUE :: "\x1b[34m"
CYAN :: "\x1b[36m"
RESET :: "\x1b[0m"

@(private = "file")
CURSOR_UP :: "\x1b[A"
@(private = "file")
CLEAR_LINE :: "\x1b[2K\r"

@(rodata, private = "file")
VERDICT_NAMES := [Verdict]cstring {
	.Ok     = "ok",
	.Failed = "failed",
	.Broken = "broken",
	.Fixed  = "fixed",
}

@(rodata, private = "file")
VERDICT_LABELS := [Verdict]cstring {
	.Ok     = GREEN + "[OK]" + RESET,
	.Failed = RED + "[XX]" + RESET,
	.Broken = BLUE + "[BR]" + RESET,
	.Fixed  = CYAN + "[FX]" + RESET,
}

// The caller owns the result.
@(private = "file")
format_elapsed :: proc "contextless" (microseconds: u64) -> cstring {
	milliseconds := microseconds / 1000
	seconds := milliseconds / 1000
	minutes := seconds / 60
	hours := minutes / 60
	return util.rz_str_newf(
		"%02uh%02um%02us%03ums",
		u32(hours % 60),
		u32(minutes % 60),
		u32(seconds % 60),
		u32(milliseconds % 1000),
	)
}

write_json :: proc "contextless" (j: ^util.Pj, result: ^Result) {
	util.pj_o(j)
	util.pj_k(j, "type")
	switch &body in result.test.body {
	case Cmd_Test:
		name := body.texts[.Name].value
		util.pj_s(j, "cmd")
		util.pj_ks(j, "name", name if name != nil else "missing name")
	case Asm_Test:
		util.pj_s(j, "asm")
		util.pj_ks(j, "arch", body.arch)
		util.pj_ki(j, "bits", body.bits)
		util.pj_kn(j, "line", body.line)
	case Json_Test:
		util.pj_s(j, "json")
		util.pj_ks(j, "cmd", body.cmd)
	case Fuzz_Test:
		util.pj_s(j, "fuzz")
		util.pj_ks(j, "file", body.file)
	}
	util.pj_ks(j, "result", VERDICT_NAMES[result.verdict])
	util.pj_ks(j, "path", result.test.path)
	util.pj_kb(j, "run_failed", result.run_failed)
	util.pj_kn(j, "time_elapsed", result.elapsed)
	elapsed := format_elapsed(result.elapsed)
	util.pj_ks(j, "time_elapsed_human", elapsed)
	util.free(rawptr(elapsed))
	util.pj_kb(j, "timeout", result.timed_out)
	util.pj_end(j)
}

// The matches of the regex, ending with a newline unless there are none. The
// caller owns the result.
filter_output :: proc "contextless" (regex, output: cstring) -> cstring {
	matches := match_all(regex, output)
	if matches == nil {
		return nil
	}
	length := util.rz_strbuf_length(matches)
	if length > 0 && util.rz_strbuf_get(matches)[length - 1] != '\n' {
		util.rz_strbuf_append(matches, "\n")
	}
	return cstring(util.rz_strbuf_drain(matches))
}

@(private = "file")
print_diff :: proc "contextless" (actual, expected: cstring, regex: cstring = nil) {
	filtered := filter_output(regex, actual) if regex != nil else nil
	defer util.free(rawptr(filtered))
	comparison := diff.rz_diff_lines_new(expected, filtered if regex != nil else actual, nil)
	if comparison == nil {
		return
	}
	defer diff.rz_diff_free(comparison)
	text := diff.rz_diff_unified_text(comparison, "expected", "actual", false, true)
	if text != nil {
		libc.puts(cstring(text))
		util.free(text)
	}
}

// Print how the program can be started in a shell. This does not run anything.
@(private = "file")
print_command :: proc "contextless" (command: ^Command) -> ^util.Subprocess_Output {
	for name, i in command.env_names {
		libc.printf("%s=%s ", name, command.env_values[i])
	}
	libc.printf("%s", command.file)
	for arg in command.args {
		needs_quotes := libc.strpbrk(arg, "\n '\"") != nil
		libc.printf(" '%s'" if needs_quotes else " %s", arg)
	}
	libc.printf("\n")
	return nil
}

@(private = "file")
print_asm_status :: proc "contextless" (mode: cstring, phase: ^Asm_Phase) {
	libc.printf("-- %s exit status: ", mode)
	if phase.timed_out {
		libc.printf(CYAN + "TIMEOUT" + RESET)
	} else if phase.status != 0 {
		libc.printf(RED + "%d" + RESET, phase.status)
	} else {
		libc.printf("0")
	}
	libc.printf("\n")
	if !is_empty(cstring(phase.error)) {
		libc.printf("-- %s stderr\n" + RED + "%s" + RESET + "\n", mode, phase.error)
	}
}

@(private = "file")
print_cmd_details :: proc "contextless" (test: ^Cmd_Test, output: ^util.Subprocess_Output) {
	texts := &test.texts
	expected := texts[.Expect].value
	regex := texts[.Regexp_Filter_Out].value
	out := cstring(output.out)
	if expected != nil && !is_expected_output(out, expected, regex) {
		libc.printf("-- stdout\n")
		print_diff(out, expected, regex)
	}
	if expected != nil && has_nul(output.out, output.out_len) {
		libc.printf("-- stdout has a NUL byte\n")
	}
	expected = texts[.Expect_Err].value
	regex = texts[.Regexp_Filter_Err].value
	err := cstring(output.err)
	if expected != nil && !is_expected_output(err, expected, regex) {
		libc.printf("-- stderr\n")
		print_diff(err, expected, regex)
	} else if !is_empty(err) {
		libc.printf("-- stderr\n%s\n", err)
	}
	if expected != nil && has_nul(output.err, output.err_len) {
		libc.printf("-- stderr has a NUL byte\n")
	}
	if u64(output.ret) != test.numbers[.Exit_Status].value {
		libc.printf("-- exit status: " + RED + "%d" + RESET + "\n", output.ret)
	}
}

@(private = "file")
print_asm_details :: proc "contextless" (test: ^Asm_Test, output: ^Asm_Output) {
	expected_hex := cstring(util.rz_hex_bin2strdup(test.bytes, c.int(test.bytes_size)))
	defer util.free(rawptr(expected_hex))
	libc.printf(
		"-- <asm> " + YELLOW + "%s %c--%c %s%s" + RESET + "\n",
		test.disasm,
		c.int('<' if .Disassemble in test.mode else '-'),
		c.int('>' if .Assemble in test.mode else '-'),
		expected_hex if expected_hex != nil else "",
		cstring(" ---> <IL>" if test.il != nil else ""),
	)
	if .Disassemble in test.mode {
		if output.disassembly.text != nil && !has_expected_disassembly(output, test) {
			libc.printf("-- disassembly\n")
			print_diff(cstring(output.disassembly.text), test.disasm)
		}
	}
	if .Assemble in test.mode {
		libc.printf("-- assembly\n")
		if output.bytes != nil && !has_expected_bytes(output, test) {
			hex := cstring(util.rz_hex_bin2strdup(output.bytes, c.int(output.bytes_size)))
			print_diff(hex if hex != nil else "", expected_hex if expected_hex != nil else "")
			util.free(rawptr(hex))
		}
	}
	if test.il != nil && output.il.text != nil {
		actual := cstring(output.il.text)
		if string(actual) != string(test.il) {
			libc.printf("-- IL\n")
			print_diff(actual, test.il)
		}
	}
	if .Disassemble in test.mode {
		print_asm_status("disasm", &output.disassembly)
	}
	if .Assemble in test.mode {
		print_asm_status("asm", &output.assembly)
	}
	if test.il != nil {
		print_asm_status("IL", &output.il)
	}
}

// Print how the result differs from what the test expects.
print_details :: proc "contextless" (config: ^Run_Config, result: ^Result) {
	if result.run_failed {
		libc.printf(RED + "RUN FAILED (e.g. wrong rizin path)" + RESET + "\n")
		return
	}
	switch &body in result.test.body {
	case Cmd_Test:
		run_cmd_test(config, &body, print_command)
		print_cmd_details(&body, result.output.(^util.Subprocess_Output) or_else nil)
	case Asm_Test:
		print_asm_details(&body, &result.output.(Asm_Output) or_else nil)
	case Json_Test:
	case Fuzz_Test:
		run_fuzz_test(config, &body, print_command)
		output := result.output.(^util.Subprocess_Output) or_else nil
		libc.printf("-- stdout\n%s\n", output.out)
		libc.printf("-- stderr\n%s\n", output.err)
		libc.printf("-- exit status: " + RED + "%d" + RESET + "\n", output.ret)
	}
}

// The callers of the following procedures hold the lock of the state.

// Print the results from the given index on and add them to the JSON output.
@(private = "file")
print_new_results :: proc "contextless" (state: ^State, first: int) {
	for &result in state.results[first:state.completed] {
		if state.json != nil {
			write_json(state.json, &result)
		}
		if !state.verbose && result.verdict != .Failed {
			continue
		}
		name := test_name(result.test)
		if name == nil {
			continue
		}
		libc.printf("\n" + CURSOR_UP + CLEAR_LINE)
		libc.printf("%s", VERDICT_LABELS[result.verdict])
		if result.timed_out {
			libc.printf(CYAN + " TIMEOUT" + RESET)
		}
		elapsed := format_elapsed(result.elapsed)
		libc.printf(
			BLUE + " %s" + RESET + " %s " + YELLOW + "%s" + RESET + "\n",
			elapsed,
			result.test.path,
			name,
		)
		if result.verdict == .Failed || (state.verbose && !state.no_diffing && result.verdict == .Broken) {
			print_details(&state.config, &result)
		}
		util.free(rawptr(elapsed))
		util.free(rawptr(name))
	}
}

@(private = "file")
print_counts :: proc "contextless" (counts: ^[Verdict]u64) {
	libc.printf(
		"%8llu OK  %5llu BR %8llu XX %5llu FX",
		counts[.Ok],
		counts[.Broken],
		counts[.Failed],
		counts[.Fixed],
	)
}

// Print the new results and replace the line with the status.
print_state :: proc "contextless" (state: ^State, printed: int) {
	COLUMN :: 20
	print_new_results(state, printed)
	libc.printf(CLEAR_LINE)
	width := libc.printf("[%llu/%llu]", u64(state.completed), u64(len(state.results)))
	for width >= 0 && width < COLUMN {
		libc.printf(" ")
		width += 1
	}
	libc.printf(" ")
	print_counts(&state.counts)
	libc.fflush(libc.stdout)
}

// Print the new results and a line for each file whose tests are done.
print_log :: proc "contextless" (state: ^State, printed, printed_files: int) {
	print_new_results(state, printed)
	directory := util.rz_sys_getdir()
	defer util.free(directory)
	for path in elements(cstring, &state.completed_files)[printed_files:] {
		progress := (^File_Progress)(util.ht_sp_find(state.files, path, nil))
		elapsed: cstring
		if progress != nil {
			for count, verdict in progress.counts {
				state.counts[verdict] += count
			}
			elapsed = format_elapsed(progress.elapsed)
		}
		relative: [^]u8
		if util.rz_file_is_abspath(path) {
			relative = util.rz_file_relpath(cstring(directory), path)
		}
		libc.printf(
			"%s [**] %-60s ",
			elapsed if elapsed != nil else "",
			cstring(relative) if relative != nil else path,
		)
		util.free(rawptr(elapsed))
		util.free(relative)
		print_counts(&state.counts)
		libc.printf("\n")
		libc.fflush(libc.stdout)
	}
}
