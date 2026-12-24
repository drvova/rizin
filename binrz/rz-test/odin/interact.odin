// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_test

import "core:c"
import "core:c/libc"
import "core:strings"
import "core:sys/posix"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sync :: proc() ---
}

// Variation selector for the emoji style. Repeated because terminals disagree
// about the width.
@(private = "file")
VS16 :: "\uFE0F"

@(private = "file")
MENU ::
	"Wat do?    " +
	"(f)ix \u2705" +
	VS16 +
	VS16 +
	VS16 +
	"    " +
	"(i)gnore \U0001F648    " +
	"(b)roken \u2620" +
	VS16 +
	VS16 +
	VS16 +
	"    " +
	"%s" +
	"(q)uit \U0001F6AA\n"

@(private = "file")
MENU_COMMANDS :: "(c)ommands \u2328" + VS16 + "    "

// The results of failed tests as ^Result, in the order of their completion.
@(private = "file")
find_failed :: proc "contextless" (state: ^State) -> (failed: util.Pointer_Vector) {
	util.rz_pvector_init(&failed, nil)
	for &result in state.results {
		if result.verdict == .Failed {
			push(&failed, &result)
		}
	}
	return
}

@(private = "file")
Answer :: enum {
	Next,
	Again,
	Quit,
}

// Ask what to do with a failed test, and do it.
@(private = "file")
ask :: proc "contextless" (result: ^Result, failed: []^Result) -> Answer {
	LINE_SIZE :: 0x30
	_, is_cmd := result.test.body.(Cmd_Test)
	libc.printf(MENU, cstring(MENU_COMMANDS if is_cmd else ""))
	libc.printf("> ")
	line: [LINE_SIZE]u8
	if libc.fgets(raw_data(&line), LINE_SIZE, libc.stdin) == nil {
		return .Quit
	}
	if util.strlen(cstring(raw_data(&line))) != 2 {
		return .Again
	}
	switch line[0] {
	case 'f':
		if !fix(result, failed) {
			libc.printf("This test has failed too hard to be fixed.\n")
			return .Again
		}
	case 'i':
	case 'b':
		mark_broken(result, failed)
	case 'c':
		if !is_cmd {
			return .Again
		}
		edit_commands(result, failed)
	case 'q':
		return .Quit
	case:
		return .Again
	}
	return .Next
}

@(private = "file")
is_fixable :: proc "contextless" (result: ^Result) -> bool {
	#partial switch _ in result.test.body {
	case Cmd_Test, Asm_Test:
		return true
	}
	return false
}

// Ask for each failed test how to change its file.
interact :: proc "contextless" (state: ^State) {
	vector := find_failed(state)
	defer util.rz_pvector_clear(&vector)
	failed := elements(^Result, &vector)
	if len(failed) == 0 {
		return
	}
	libc.printf("\n")
	libc.printf("#####################\n")
	libc.printf(" %llu failed test(s) \U0001F6A8\n", u64(len(failed)))
	for result, i in failed {
		if !is_fixable(result) {
			continue
		}
		libc.printf("#####################\n\n")
		name := test_name(result.test)
		if name != nil {
			libc.printf(
				RED + "[XX]" + RESET + " %s " + YELLOW + "%s" + RESET + " (%d/%zu)\n",
				result.test.path,
				name,
				c.int(i + 1),
				c.size_t(len(failed)),
			)
			util.free(rawptr(name))
		}
		print_details(&state.config, result)
		answer := ask(result, failed)
		for answer == .Again {
			answer = ask(result, failed)
		}
		if answer == .Quit {
			return
		}
	}
}

// Change the files of all failed tests so that they expect the output.
accept_all :: proc "contextless" (state: ^State) {
	vector := find_failed(state)
	defer util.rz_pvector_clear(&vector)
	failed := elements(^Result, &vector)
	for result in failed {
		if is_fixable(result) && !fix(result, failed) {
			name := test_name(result.test)
			libc.printf("This test %s has failed too hard to be fixed.\n", name if name != nil else "")
			util.free(rawptr(name))
		}
	}
}

// Whether load_tests() reads the text back from the output of write_key(). Text
// of several lines always ends with a newline, and it is terminated by the first
// line which starts with EOF.
@(private = "file")
can_store :: proc "contextless" (text: cstring) -> bool {
	text := string(text)
	if strings.index_byte(text, '\n') < 0 {
		is_quoted := len(text) > 1 && text[0] == '\'' && text[len(text) - 1] == '\''
		return !has_prefix(text, "<<") && !is_quoted && !has_suffix(text, "\r")
	}
	return(
		has_suffix(text, "\n") &&
		strings.index(text, "\r\n") < 0 &&
		!has_prefix(text, "EOF") &&
		strings.index(text, "\nEOF") < 0 \
	)
}

// Returns the index of a line, whose number starts at 1.
@(private = "file")
find_line :: proc "contextless" (text: string, number: u64) -> (index: int, ok: bool) {
	for _ in 1 ..< number {
		length := strings.index_byte(text[index:], '\n')
		if length < 0 {
			return len(text), false
		}
		index += length + 1
	}
	return index, true
}

// Replace the lines from begin to end, which is exclusive, by the new text. The
// file is not changed if it has no line begin. Returns false in this case or
// after an error.
@(private = "file")
replace_lines :: proc "contextless" (path: cstring, begin, end: u64, text: cstring) -> bool {
	contents := util.rz_file_slurp(path, nil)
	if contents == nil {
		libc.fprintf(libc.stderr, "Failed to read file \"%s\"\n", path)
		return false
	}
	defer util.free(contents)
	old := string(cstring(contents))
	first := find_line(old, begin) or_return
	last := max(first, find_line(old, end) or_else len(old))

	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	stored :=
		bool(util.rz_strbuf_append_n(&buffer, contents, c.size_t(first))) &&
		bool(util.rz_strbuf_append(&buffer, text)) &&
		bool(util.rz_strbuf_append(&buffer, "\n")) &&
		bool(util.rz_strbuf_append(&buffer, cstring(contents[last:])))
	if !stored {
		return false
	}
	if util.rz_file_dump(path, util.rz_strbuf_get(&buffer), -1, false) {
		sync()
	} else {
		libc.fprintf(libc.stderr, "Failed to write file \"%s\"\n", path)
	}
	return true
}

// Correct the line numbers of all tests after the lines from begin to end, which
// is exclusive, were replaced. If both are equal, lines were inserted there.
// delta wraps around if there are fewer lines now.
@(private = "file")
move_lines :: proc "contextless" (failed: []^Result, path: cstring, begin, end, delta: u64) {
	for result in failed {
		test, is_cmd := &result.test.body.(Cmd_Test)
		// The paths are pooled.
		if !is_cmd || rawptr(result.test.path) != rawptr(path) {
			continue
		}
		if test.run_line >= end {
			test.run_line += delta
		}
		for &text in test.texts {
			if text.value == nil {
				continue
			}
			if text.line_begin >= end {
				text.line_begin += delta
			}
			if text.line_end >= end && text.line_end > begin {
				text.line_end += delta
			}
		}
		for &flag in test.flags {
			if flag.set && flag.line >= end {
				flag.line += delta
			}
		}
		for &number in test.numbers {
			if number.set && number.line >= end {
				number.line += delta
			}
		}
	}
}

// Write a key in place of the lines from begin to end, which is exclusive.
@(private = "file")
write_key :: proc "contextless" (failed: []^Result, path: cstring, begin, end: u64, key, value: cstring) {
	is_multiline := strings.index_byte(string(value), '\n') >= 0
	line := util.rz_str_newf("%s=<<EOF\n%sEOF" if is_multiline else "%s=%s", key, value)
	if line == nil {
		return
	}
	defer util.free(rawptr(line))
	if replace_lines(path, begin, end, line) {
		count: u64 = 1
		for symbol in transmute([]u8)string(line) {
			count += u64(symbol == '\n')
		}
		move_lines(failed, path, begin, end, count - (end - begin))
	}
}

// The caller owns the result.
@(private = "file")
new_expectation :: proc "contextless" (output, regex: cstring) -> cstring {
	return filter_output(regex, output) if regex != nil else util.rz_str_dup(output)
}

@(private = "file")
fix_cmd_test :: proc "contextless" (result: ^Result, test: ^Cmd_Test, failed: []^Result) -> bool {
	output := result.output.(^util.Subprocess_Output) or_else nil
	if output == nil || u64(output.ret) != test.numbers[.Exit_Status].value {
		return false
	}
	Change :: struct {
		key, filter: Text_Key,
		output:      [^]u8,
		length:      c.int,
		text:        cstring,
	}
	changes := [?]Change {
		{key = .Expect, filter = .Regexp_Filter_Out, output = output.out, length = output.out_len},
		{key = .Expect_Err, filter = .Regexp_Filter_Err, output = output.err, length = output.err_len},
	}
	defer for change in changes {
		util.free(rawptr(change.text))
	}
	for &change in changes {
		if test.texts[change.key].value == nil || change.output == nil {
			continue
		}
		if has_nul(change.output, change.length) {
			return false
		}
		change.text = new_expectation(cstring(change.output), test.texts[change.filter].value)
		if change.text != nil && !can_store(change.text) {
			return false
		}
	}
	for change in changes {
		if change.text != nil {
			// Writing the first change moves the lines of the second one.
			lines := test.texts[change.key]
			write_key(
				failed,
				result.test.path,
				lines.line_begin,
				lines.line_end,
				TEXT_KEY_NAMES[change.key],
				change.text,
			)
		}
	}
	return true
}

// Write an asm test in place of its line.
@(private = "file")
write_asm_test :: proc "contextless" (path: cstring, test: ^Asm_Test) {
	hex := util.rz_hex_bin2strdup(test.bytes, c.int(test.bytes_size))
	if hex == nil {
		return
	}
	defer util.free(hex)
	offset: [32]u8
	if test.offset != 0 || test.il != nil {
		libc.snprintf(raw_data(&offset), len(offset), " 0x%llx", test.offset)
	}
	line := util.rz_str_newf(
		"%s%s%s%s \"%s\" %s%s%s%s",
		cstring("a" if .Assemble in test.mode else ""),
		cstring("d" if .Disassemble in test.mode else ""),
		cstring("E" if .Big_Endian in test.mode else ""),
		cstring("B" if .Broken in test.mode else ""),
		test.disasm,
		hex,
		cstring(raw_data(&offset)),
		cstring(" " if test.il != nil else ""),
		test.il if test.il != nil else "",
	)
	if line != nil {
		replace_lines(path, test.line, test.line + 1, line)
		util.free(rawptr(line))
	}
}

@(private = "file")
fix_asm_test :: proc "contextless" (result: ^Result, test: ^Asm_Test) -> bool {
	output, has_output := &result.output.(Asm_Output)
	if !has_output {
		return false
	}
	fixed := test^
	if .Disassemble in test.mode {
		fixed.disasm = cstring(output.disassembly.text)
	}
	// A disassembly with quotes can't be written to the file.
	if fixed.disasm == nil || strings.index_byte(string(fixed.disasm), '"') >= 0 {
		return false
	}
	if .Assemble in test.mode {
		fixed.bytes = output.bytes
		fixed.bytes_size = output.bytes_size
	}
	if fixed.bytes == nil {
		return false
	}
	// If both directions are wrong, it is unlikely that the result makes sense.
	if test.mode >= {.Assemble, .Disassemble} &&
	   !has_expected_disassembly(output, test) &&
	   !has_expected_bytes(output, test) {
		return false
	}
	// This can only be fixed in the code.
	if test.il != nil && (output.il.status != 0 || output.il.text == nil) {
		return false
	}
	fixed.il = cstring(output.il.text)
	write_asm_test(result.test.path, &fixed)
	return true
}

// Change the file of the test so that it expects the output. Returns false if
// this is not possible.
@(private = "file")
fix :: proc "contextless" (result: ^Result, failed: []^Result) -> bool {
	#partial switch &body in result.test.body {
	case Cmd_Test:
		return fix_cmd_test(result, &body, failed)
	case Asm_Test:
		return fix_asm_test(result, &body)
	}
	return false
}

@(private = "file")
mark_broken :: proc "contextless" (result: ^Result, failed: []^Result) {
	#partial switch &body in result.test.body {
	case Cmd_Test:
		begin, end := body.run_line, body.run_line
		if broken := body.flags[.Broken]; broken.set {
			begin, end = broken.line, broken.line + 1
		}
		write_key(failed, result.test.path, begin, end, "BROKEN", "1")
	case Asm_Test:
		broken := body
		broken.mode += {.Broken}
		write_asm_test(result.test.path, &broken)
	}
}

@(private = "file")
write_all :: proc "contextless" (file: c.int, text: cstring) -> bool {
	length := util.strlen(text)
	written := posix.write(posix.FD(file), ([^]u8)(text), length)
	posix.close(posix.FD(file))
	return written == c.ssize_t(length)
}

// Open the commands of the test in an editor, and write them back.
@(private = "file")
edit_commands :: proc "contextless" (result: ^Result, failed: []^Result) {
	test, is_cmd := &result.test.body.(Cmd_Test)
	if !is_cmd || test.texts[.Cmds].value == nil {
		return
	}
	name: [^]u8
	defer util.free(name)
	file := util.rz_file_mkstemp("rz-test-cmds", &name)
	if file == -1 {
		libc.fprintf(libc.stderr, "Failed to open tmp file\n")
		return
	}
	defer util.rz_file_rm(cstring(name))
	if !write_all(file, test.texts[.Cmds].value) {
		libc.fprintf(libc.stderr, "Failed to write to tmp file\n")
		return
	}

	editor := util.rz_sys_getenv("EDITOR")
	util.rz_sys_cmdf("%s '%s'", cstring(editor) if !is_empty(cstring(editor)) else "vim", name)
	util.free(editor)

	commands := util.rz_file_slurp(cstring(name), nil)
	if commands == nil {
		libc.fprintf(libc.stderr, "Failed to read edited command file\n")
		return
	}
	defer util.free(commands)
	util.rz_str_trim(commands)
	// Several lines need exactly one newline at the end.
	is_multiline := strings.index_byte(string(cstring(commands)), '\n') >= 0
	text := util.rz_str_newf("%s\n" if is_multiline else "%s", commands)
	defer util.free(rawptr(text))
	if text == nil {
		return
	}
	if !can_store(text) {
		libc.fprintf(libc.stderr, "The edited commands can't be written to the test file\n")
		return
	}
	lines := test.texts[.Cmds]
	write_key(failed, result.test.path, lines.line_begin, lines.line_end, TEXT_KEY_NAMES[.Cmds], text)
}
