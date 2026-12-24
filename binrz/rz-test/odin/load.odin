// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_test

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

// Nested directories which are searched for tests.
@(private = "file")
DEPTH_LIMIT :: 4

// Only these programs are run, so that a test file can't start others.
@(rodata)
VALID_TOOLS := [?]cstring {
	"rizin",
	"rz-ar",
	"rz-asm",
	"rz-ax",
	"rz-bin",
	"rz-diff",
	"rz-find",
	"rz-gg",
	"rz-hash",
	"rz-run",
	"rz-sign",
	"rz-test",
}

@(rodata)
TEXT_KEY_NAMES := [Text_Key]cstring {
	.Name              = "NAME",
	.File              = "FILE",
	.Args              = "ARGS",
	.Tool              = "TOOL",
	.Envs              = "ENVS",
	.Source            = "SOURCE",
	.Cmds              = "CMDS",
	.Expect            = "EXPECT",
	.Expect_Err        = "EXPECT_ERR",
	.Regexp_Filter_Out = "REGEXP_FILTER_OUT",
	.Regexp_Filter_Err = "REGEXP_FILTER_ERR",
}

@(rodata, private = "file")
FLAG_KEY_NAMES := [Flag_Key]cstring {
	.Broken = "BROKEN",
	.Color  = "COLOR",
	.Utf8   = "UTF8",
}

@(rodata, private = "file")
NUMBER_KEY_NAMES := [Number_Key]cstring {
	.Timeout     = "TIMEOUT",
	.Exit_Status = "EXIT_STATUS",
}

// Splits a text in place. Each line is a string which is followed by a NUL, and
// has neither the newline nor a CR in front of it.
@(private = "file")
Line_Reader :: struct {
	rest:     string,
	finished: bool,
	// Number of the last line, starting at 1.
	line:     u64,
}

// Terminate a part of the buffer of a Line_Reader at the given index.
@(private = "file")
cut :: #force_inline proc "contextless" (text: string, index: int) -> string {
	raw_data(text)[index] = 0
	return text[:index]
}

// Only for a string which is followed by a NUL.
@(private = "file")
c_string :: #force_inline proc "contextless" (text: string) -> cstring {
	return cstring(raw_data(text))
}

@(private = "file")
next_line :: proc "contextless" (reader: ^Line_Reader) -> (line: string, ok: bool) {
	if reader.finished {
		return "", false
	}
	reader.line += 1
	line = reader.rest
	end := strings.index_byte(line, '\n')
	if end < 0 {
		reader.finished = true
		return line, true
	}
	reader.rest = line[end + 1:]
	if end > 0 && line[end - 1] == '\r' {
		end -= 1
	}
	return cut(line, end), true
}

// The text of a file up to the first NUL, which the caller has to free.
@(private = "file")
open_reader :: proc "contextless" (path: cstring) -> (reader: Line_Reader, contents: [^]u8) {
	contents = util.rz_file_slurp(path, nil)
	if contents == nil {
		libc.fprintf(libc.stderr, "Failed to open file \"%s\"\n", path)
		return
	}
	reader.rest = string(cstring(contents))
	return
}

// Read the text of a key, whose first line is value. Text of several lines looks
// like
//
//	CMDS=<<EOF
//	first
//	second
//	EOF
//
// and is returned with a newline after each line. The caller owns the result,
// which is nil after an error.
@(private = "file")
read_text :: proc "contextless" (reader: ^Line_Reader, value: string) -> cstring {
	END_TOKEN :: "EOF"

	if len(value) > 1 && value[0] == '\'' && value[len(value) - 1] == '\'' {
		libc.fprintf(libc.stderr, "Error: Invalid string syntax, use <<EOF instead of '...'\n")
		return nil
	}
	if !has_prefix(value, "<<") {
		return util.rz_str_dup(c_string(value))
	}
	token := value[2:]
	if token == "" {
		libc.fprintf(libc.stderr, "Error: Missing opening end token after <<\n")
		return nil
	}
	if token != END_TOKEN {
		libc.fprintf(libc.stderr, "Error: End token must be \"EOF\", got \"%s\" instead.", c_string(token))
		return nil
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	for line in next_line(reader) {
		if has_prefix(line, END_TOKEN) {
			return cstring(util.rz_strbuf_drain_nofree(&buffer))
		}
		util.rz_strbuf_append_n(&buffer, raw_data(line), len(line))
		util.rz_strbuf_append_n(&buffer, raw_data(string("\n")), 1)
	}
	util.rz_strbuf_fini(&buffer)
	libc.fprintf(libc.stderr, "Error: Missing closing end token %s\n", cstring(END_TOKEN))
	return nil
}

// Remove a comment and the spaces in front of it, but keep the first character.
@(private = "file")
strip_comment :: proc "contextless" (value: string) -> string {
	end := strings.index_byte(value, '#')
	if end < 0 {
		return value
	}
	for end > 1 && value[end - 1] == ' ' {
		end -= 1
	}
	return cut(value, end)
}

@(private = "file")
is_valid_tool :: proc "contextless" (tool: cstring) -> bool {
	for valid in VALID_TOOLS {
		if string(tool) == string(valid) {
			return true
		}
	}
	return false
}

@(private = "file")
warn_duplicate_key :: proc "contextless" (path: cstring, line: u64, key: cstring) {
	libc.fprintf(libc.stderr, "%s, line %llu: Warning: Duplicate key \"%s\"\n", path, line, key)
}

// Set the value of a key. Returns false after an error.
@(private = "file")
load_key :: proc "contextless" (
	test: ^Cmd_Test,
	path: cstring,
	reader: ^Line_Reader,
	key, value: string,
) -> bool {
	for name, index in TEXT_KEY_NAMES {
		if key != string(name) {
			continue
		}
		text := &test.texts[index]
		if text.value != nil {
			util.free(rawptr(text.value))
			warn_duplicate_key(path, reader.line, name)
		}
		text.line_begin = reader.line
		text.value = read_text(reader, value)
		text.line_end = reader.line + 1
		if text.value == nil {
			libc.fprintf(
				libc.stderr,
				"%s, line %llu: Error: Failed to read value for key \"%s\"\n",
				path,
				reader.line,
				name,
			)
			return false
		}
		return true
	}
	for name, index in FLAG_KEY_NAMES {
		if key != string(name) {
			continue
		}
		flag := &test.flags[index]
		if flag.value {
			warn_duplicate_key(path, reader.line, name)
		}
		flag.set = true
		flag.line = reader.line
		text := strip_comment(value)
		if text != "0" && text != "1" {
			libc.fprintf(
				libc.stderr,
				"%s, line %llu: Error: Invalid value \"%s\" for boolean key \"%s\", only \"1\" or \"0\" allowed.\n",
				path,
				reader.line,
				c_string(text),
				name,
			)
			return false
		}
		flag.value = text == "1"
		return true
	}
	for name, index in NUMBER_KEY_NAMES {
		if key != string(name) {
			continue
		}
		number := &test.numbers[index]
		if number.value != 0 {
			warn_duplicate_key(path, reader.line, name)
		}
		number.set = true
		number.line = reader.line
		text := strip_comment(value)
		end: [^]u8
		number.value = u64(libc.strtol(c_string(text), &end, 0))
		if end[0] != 0 {
			libc.fprintf(
				libc.stderr,
				"%s, line %llu: Error: Invalid value \"%s\" for numeric key \"%s\", only numbers allowed.\n",
				path,
				reader.line,
				c_string(text),
				name,
			)
			return false
		}
		return true
	}
	libc.fprintf(libc.stderr, "%s, line %llu: Unknown key \"%s\".\n", path, reader.line, c_string(key))
	return true
}

@(private = "file")
is_complete :: proc "contextless" (test: ^Cmd_Test, path: cstring) -> bool {
	texts := &test.texts
	tool := texts[.Tool].value
	switch {
	case is_empty(tool) && texts[.Cmds].value == nil:
		libc.fprintf(libc.stderr, "%s, line %llu: Error: Rizin test without CMDS key\n", path, test.run_line)
		return false
	case !is_empty(tool) && texts[.Args].value == nil:
		libc.fprintf(libc.stderr, "%s, line %llu: Error: Custom test without ARGS key\n", path, test.run_line)
		return false
	case !is_empty(tool) && !is_valid_tool(tool):
		libc.fprintf(
			libc.stderr,
			"%s, line %llu: Error: TOOL key is set to '%s': this is not a valid rizin tool\n",
			path,
			test.run_line,
			tool,
		)
		return false
	case texts[.Expect].value == nil && texts[.Expect_Err].value == nil:
		libc.fprintf(
			libc.stderr,
			"%s, line %llu: Error: Test without EXPECT or EXPECT_ERR key (did you forget an EOF?)\n",
			path,
			test.run_line,
		)
		return false
	}
	return true
}

@(private = "file")
destroy_cmd_test :: proc "contextless" (test: ^Cmd_Test) {
	for text in test.texts {
		util.free(rawptr(text.value))
	}
}

destroy_test :: proc "c" (pointer: rawptr) {
	test := (^Test)(pointer)
	if test == nil {
		return
	}
	switch &body in test.body {
	case Cmd_Test:
		destroy_cmd_test(&body)
	case Asm_Test:
		util.free(rawptr(body.disasm))
		util.free(body.bytes)
		util.free(rawptr(body.il))
	case Json_Test:
		util.free(rawptr(body.cmd))
	case Fuzz_Test:
		util.free(rawptr(body.file))
	}
	util.free(test)
}

@(private = "file")
add_test :: proc "contextless" (database: ^Database, path: cstring) -> ^Test {
	test := (^Test)(util.calloc(1, size_of(Test)))
	if test == nil {
		return nil
	}
	test.path = path
	if !push(&database.tests, test) {
		util.free(test)
		return nil
	}
	return test
}

// The loaders of files take a path of the pool of the database. After an error
// they return false, and the database can have a part of the tests of the file.

@(private = "file")
load_cmd_file :: proc "contextless" (database: ^Database, path: cstring, load_plugins: bool) -> bool {
	reader, contents := open_reader(path)
	if contents == nil {
		return false
	}
	defer util.free(contents)

	current: Cmd_Test
	defer destroy_cmd_test(&current)
	for line in next_line(&reader) {
		if line == "" || line[0] == '#' {
			continue
		}
		key, value := line, ""
		assign := strings.index_byte(line, '=')
		if assign >= 0 {
			key, value = cut(line, assign), line[assign + 1:]
		} else if key != "RUN" {
			libc.fprintf(libc.stderr, "Error: No value for key \"%s\".\n", c_string(key))
			return false
		}
		if key != "RUN" {
			if !load_key(&current, path, &reader, key, value) {
				return false
			}
			continue
		}
		current.run_line = reader.line
		if !is_complete(&current, path) {
			return false
		}
		test := add_test(database, path)
		if test == nil {
			libc.fprintf(libc.stderr, "Error: Failed to allocate a test\n")
			return false
		}
		current.load_plugins = load_plugins
		test.body = current
		current = {}
	}
	if current.texts[.Name].value != nil || current.texts[.Cmds].value != nil || current.texts[.Expect].value != nil {
		libc.fprintf(
			libc.stderr,
			"Warning: found test tokens at the end of \"%s\" without RUN (line: %llu).\n",
			path,
			reader.line,
		)
	}
	return true
}

@(private = "file")
Asm_Target :: struct {
	arch, cpu: cstring,
	bits:      c.int,
}

// The name of a file is ARCH, ARCH_BITS or ARCH_CPU_BITS.
@(private = "file")
parse_asm_target :: proc "contextless" (database: ^Database, path: cstring) -> (target: Asm_Target, ok: bool) {
	tokens := util.rz_str_split_duplist(path, "/", true)
	defer util.rz_list_free(tokens)
	if tokens == nil || tokens.tail == nil {
		return
	}
	name := string(cstring(tokens.tail.val))
	if name == "" {
		return
	}
	if first := strings.index_byte(name, '_'); first >= 0 {
		rest := name[first + 1:]
		name = cut(name, first)
		if second := strings.index_byte(rest, '_'); second >= 0 {
			target.cpu = util.rz_str_constpool_get(&database.strings, c_string(cut(rest, second)))
			rest = rest[second + 1:]
		}
		target.bits = libc.atoi(c_string(rest))
	}
	target.arch = util.rz_str_constpool_get(&database.strings, c_string(name))
	return target, true
}

@(private = "file")
report_asm_error :: proc "contextless" (path: cstring, line: u64, message: cstring) {
	libc.fprintf(libc.stderr, "%s, line %llu: %s\n", path, line, message)
}

// Parse a line like
//
//	dB "disassembly" 0a0b0c 0x1000 (il)
//
// whose offset and IL are optional. is_test is false if it has to be skipped.
@(private = "file")
load_asm_line :: proc "contextless" (
	path: cstring,
	number: u64,
	line: string,
) -> (
	test: Asm_Test,
	is_test: bool,
	ok: bool,
) {
	line := line
	test.line = number
	for line != "" && line[0] != ' ' {
		switch line[0] {
		case 'a':
			test.mode += {.Assemble}
		case 'd':
			test.mode += {.Disassemble}
		case 'E':
			test.mode += {.Big_Endian}
		case 'B':
			test.mode += {.Broken}
		case:
			libc.fprintf(
				libc.stderr,
				"%s, line %llu: Warning: Invalid mode char '%c'\n",
				path,
				number,
				c.int(line[0]),
			)
			return
		}
		line = line[1:]
	}
	if test.mode & {.Assemble, .Disassemble} == {} {
		report_asm_error(path, number, "Warning: Mode specifies neither assemble nor disassemble.")
		return test, false, true
	}

	quote := strings.index_byte(line, '"')
	if quote < 0 {
		report_asm_error(path, number, "Error: Expected \" to begin disassembly.")
		return
	}
	disasm := line[quote + 1:]
	quote = strings.index_byte(disasm, '"')
	if quote < 0 {
		report_asm_error(path, number, "Error: Expected \" to end disassembly.")
		return
	}
	hex := disasm[quote + 1:]
	disasm = cut(disasm, quote)
	util.rz_str_trim(raw_data(disasm))

	for hex != "" && hex[0] == ' ' {
		hex = hex[1:]
	}
	if comment := strings.index_byte(hex, '#'); comment >= 0 {
		hex = cut(hex, comment)
	}
	// Spaces before the comment must not be taken for an empty offset or IL.
	util.rz_str_trim_tail(raw_data(hex))
	hex = string(c_string(hex))

	offset, il: cstring
	if space := strings.index_byte(hex, ' '); space >= 0 {
		rest := hex[space + 1:]
		hex = cut(hex, space)
		if space = strings.index_byte(rest, ' '); space >= 0 {
			il = c_string(rest[space + 1:])
			rest = cut(rest, space)
		}
		offset = c_string(rest)
	}

	if hex == "" {
		report_asm_error(path, number, "Error: Expected hex chars.")
		return
	}
	if !load_asm_bytes(&test, path, hex) {
		return
	}
	if offset != nil {
		end: [^]u8
		test.offset = u64(libc.strtoull(offset, &end, 0))
		if end[0] != 0 {
			libc.fprintf(libc.stderr, "%s, line %llu: Error: Invalid offset string: \"%s\"\n", path, number, offset)
			util.free(test.bytes)
			return
		}
	}
	test.disasm = util.rz_str_dup(c_string(disasm))
	test.il = util.rz_str_dup(il)
	return test, true, true
}

@(private = "file")
load_asm_bytes :: proc "contextless" (test: ^Asm_Test, path: cstring, hex: string) -> bool {
	bytes := ([^]u8)(util.malloc(len(hex)))
	if bytes == nil {
		return false
	}
	size := util.rz_hex_str2bin(raw_data(hex), bytes)
	if size <= 0 {
		util.free(bytes)
		if size == 0 {
			report_asm_error(path, test.line, "Error: Expected hex chars.")
		} else {
			libc.fprintf(
				libc.stderr,
				"%s, line %llu: Error: Odd number of hex chars: %s\n",
				path,
				test.line,
				c_string(hex),
			)
		}
		return false
	}
	test.bytes = bytes
	test.bytes_size = int(size)
	return true
}

@(private = "file")
load_asm_file :: proc "contextless" (database: ^Database, path: cstring) -> bool {
	target, valid := parse_asm_target(database, path)
	if !valid {
		libc.fprintf(libc.stderr, "Failed to parse arch/cpu/bits from path %s\n", path)
		return false
	}
	reader, contents := open_reader(path)
	if contents == nil {
		return false
	}
	defer util.free(contents)

	for line in next_line(&reader) {
		if line == "" || line[0] == '#' {
			continue
		}
		body, is_test := load_asm_line(path, reader.line, line) or_return
		if !is_test {
			continue
		}
		body.arch = target.arch
		body.cpu = target.cpu
		body.bits = target.bits
		test := add_test(database, path)
		if test == nil {
			util.free(rawptr(body.disasm))
			util.free(body.bytes)
			util.free(rawptr(body.il))
			return false
		}
		test.body = body
	}
	return true
}

// Each line is a command, which can be followed by BROKEN.
@(private = "file")
load_json_file :: proc "contextless" (database: ^Database, path: cstring, load_plugins: bool) -> bool {
	reader, contents := open_reader(path)
	if contents == nil {
		return false
	}
	defer util.free(contents)

	for line in next_line(&reader) {
		if line == "" || line[0] == '#' {
			continue
		}
		line := line
		broken := strings.index(line, "BROKEN")
		if broken >= 0 {
			line = cut(line, broken)
		}
		util.rz_str_trim(raw_data(line))
		if is_empty(c_string(line)) {
			continue
		}
		cmd := util.rz_str_dup(c_string(line))
		test := add_test(database, path)
		if test == nil || cmd == nil {
			util.free(rawptr(cmd))
			return false
		}
		test.body = Json_Test {
			cmd          = cmd,
			broken       = broken >= 0,
			load_plugins = load_plugins,
		}
	}
	return true
}

@(private = "file")
Test_Kind :: enum {
	Cmd,
	Asm,
	Json,
}

// The kind depends on the names of the directories, the last one wins. Whitespace
// around the names is ignored.
@(private = "file")
classify :: proc "contextless" (path: string) -> (kind: Test_Kind, load_plugins: bool) {
	is_whitespace :: proc "contextless" (symbol: u8) -> bool {
		return symbol == ' ' || symbol == '\t' || symbol == '\n' || symbol == '\r'
	}
	rest := path
	for {
		slash := strings.index_byte(rest, '/')
		if slash < 0 {
			return
		}
		name := rest[:slash]
		for name != "" && is_whitespace(name[0]) {
			name = name[1:]
		}
		for name != "" && is_whitespace(name[len(name) - 1]) {
			name = name[:len(name) - 1]
		}
		switch name {
		case "asm":
			kind = .Asm
		case "json":
			kind = .Json
		case "extras":
			load_plugins = true
		}
		rest = rest[slash + 1:]
	}
}

// Whether a directory of archos is for other platforms. Its name is like
// linux-x64, linux-any, not-linux-x64 or not-linux-any.
@(private = "file")
is_other_platform :: proc "contextless" (name: string) -> bool {
	ANY :: "-any"
	if name == TEST_ARCH_OS {
		return false
	}
	if has_prefix(name, "not-") {
		excluded := name[len("not-"):]
		dash := strings.index_byte(excluded, '-')
		if !util.precondition(dash >= 0) {
			return true
		}
		arch := name[strings.last_index_byte(name, '-'):]
		return has_prefix(TEST_ARCH_OS, excluded[:dash]) || !(has_suffix(TEST_ARCH_OS, arch) || has_suffix(name, ANY))
	}
	return !(has_suffix(name, ANY) && has_prefix(TEST_ARCH_OS, name[:len(name) - len(ANY)]))
}

@(private = "file")
load_directory :: proc "contextless" (database: ^Database, path: cstring, depth: int) -> bool {
	names := util.rz_sys_dir(path)
	if names == nil {
		return false
	}
	defer util.rz_list_free(names)
	is_archos := string(path) == "archos" || has_suffix(string(path), "/archos")
	for node := names.head; node != nil; node = node.next {
		name := cstring(node.val)
		if has_prefix(string(name), ".") {
			continue
		}
		if string(name) == "extras" {
			libc.fprintf(
				libc.stderr,
				"Skipping %s/%s because it requires additional dependencies.\n",
				path,
				name,
			)
			continue
		}
		if is_archos && is_other_platform(string(name)) {
			libc.fprintf(
				libc.stderr,
				"Skipping %s/%s because it does not match the current platform.\n",
				path,
				name,
			)
			continue
		}
		subpath := util.rz_str_newf("%s/%s", path, name)
		defer util.free(rawptr(subpath))
		load_path(database, subpath, depth - 1) or_return
	}
	return true
}

@(private = "file")
load_path :: proc "contextless" (database: ^Database, path: cstring, depth: int) -> bool {
	if path == nil {
		return false
	}
	if depth <= 0 {
		libc.fprintf(libc.stderr, "Directories for loading tests too deep: %s\n", path)
		return false
	}
	if util.rz_file_is_directory(path) {
		return load_directory(database, path, depth)
	}
	if !util.rz_file_exists(path) {
		libc.fprintf(libc.stderr, "Path \"%s\" does not exist\n", path)
		return false
	}
	pooled := util.rz_str_constpool_get(&database.strings, path)
	kind, load_plugins := classify(string(path))
	switch kind {
	case .Cmd:
		return load_cmd_file(database, pooled, load_plugins)
	case .Asm:
		return load_asm_file(database, pooled)
	case .Json:
		return load_json_file(database, pooled, load_plugins)
	}
	return false
}

init_database :: proc "contextless" (database: ^Database) {
	util.rz_pvector_init(&database.tests, destroy_test)
	util.rz_str_constpool_init(&database.strings)
}

destroy_database :: proc "contextless" (database: ^Database) {
	util.rz_pvector_clear(&database.tests)
	util.rz_str_constpool_fini(&database.strings)
}

// Add the tests of a file or a directory. After an error the database can have a
// part of them.
load_tests :: proc "contextless" (database: ^Database, path: cstring) -> bool {
	return load_path(database, path, DEPTH_LIMIT)
}

@(private = "file")
add_fuzz_test :: proc "contextless" (database: ^Database, path, file: cstring) {
	test := add_test(database, util.rz_str_constpool_get(&database.strings, path))
	if test != nil {
		test.body = Fuzz_Test{util.rz_str_dup(file)}
	}
}

// Add a test for the file, or for each file directly in the directory.
load_fuzz_tests :: proc "contextless" (database: ^Database, path: cstring) -> bool {
	if util.rz_file_is_directory(path) {
		names := util.rz_sys_dir(path)
		if names == nil {
			return false
		}
		defer util.rz_list_free(names)
		for node := names.head; node != nil; node = node.next {
			name := cstring(node.val)
			if has_prefix(string(name), ".") {
				continue
			}
			subpath := util.rz_str_newf("%s/%s", path, name)
			defer util.free(rawptr(subpath))
			if !util.rz_file_is_directory(subpath) {
				add_fuzz_test(database, path, subpath)
			}
		}
		return true
	}
	if !util.rz_file_exists(path) {
		libc.fprintf(libc.stderr, "Path \"%s\" does not exist\n", path)
		return false
	}
	add_fuzz_test(database, path, path)
	return true
}
