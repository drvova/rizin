// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-find: searches the contents of a file for keywords and prints the hits.
package rz_main

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import config "rz:config/odin"
import core "rz:core/odin"
import io "rz:io/odin"
import search "rz:search/odin"
import util "rz:util/odin"

// Number of bytes which the option -X prints for a hit.
@(private = "file")
DUMP_SIZE :: 78

// Longest text of a hit for a wide keyword.
@(private = "file")
WIDE_TEXT_LENGTH :: 80

@(private = "file")
Scan :: struct {
	options: ^Find_Options,
	input:   Find_Input,
	io:      ^io.Io,
	// nil without the option -R.
	core:    ^core.Core,
	// Has the block size of the options.
	buffer:  [^]u8,
	// The bytes of the file at address which are searched, in buffer.
	address: u64,
	block:   []u8,
}

@(private = "file")
is_printable :: proc "contextless" (character: u8) -> bool {
	return character >= ' ' && character <= '~'
}

// Quotes would have to be escaped in the output.
@(private = "file")
append_character :: proc "contextless" (text: ^util.String_Buffer, character: u8) {
	character := character
	if character == '"' || character == '\\' {
		character = '\''
	}
	util.rz_strbuf_append_n(text, &character, 1)
}

@(private = "file")
append_text :: proc "contextless" (text: ^util.String_Buffer, bytes: []u8) {
	for character in bytes {
		if !is_printable(character) {
			break
		}
		append_character(text, character)
	}
}

// bytes are UTF-16 in little endian.
@(private = "file")
append_wide_text :: proc "contextless" (text: ^util.String_Buffer, bytes: []u8) {
	length := 0
	for i := 0; i < len(bytes) && is_printable(bytes[i]); i += 2 {
		append_character(text, bytes[i])
		length += 1
		if length > WIDE_TEXT_LENGTH {
			util.rz_strbuf_append(text, "...")
			break
		}
		if i + 1 >= len(bytes) || bytes[i + 1] != 0 {
			break
		}
	}
}

// Collects the text at a hit, which can start in the block before the current one.
@(private = "file")
append_hit_text :: proc "contextless" (scan: ^Scan, address: u64, text: ^util.String_Buffer) {
	append := append_wide_text if scan.options.keyword_type == .Wide_Text else append_text
	if address >= scan.address {
		append(text, scan.block[address - scan.address:])
		return
	}
	previous := int(scan.address - address)
	bytes := ([^]u8)(libc.malloc(c.size_t(previous + len(scan.block))))
	if bytes == nil {
		return
	}
	defer util.free(bytes)
	if int(io.rz_io_pread_at(scan.io, address, bytes, c.size_t(previous))) == previous {
		copy(bytes[previous:][:len(scan.block)], scan.block)
		append(text, bytes[:previous + len(scan.block)])
	}
}

@(private = "file")
print_hit_bytes :: proc "contextless" (scan: ^Scan, address: u64) {
	bytes: [DUMP_SIZE]u8 = ---
	length := io.rz_io_pread_at(scan.io, address, &bytes[0], len(bytes))
	if length < 1 {
		return
	}
	dump := util.rz_print_hexdump_str(scan.options.hexdump, address, &bytes[0], length, 16, 1, 1)
	defer util.free(dump)
	if dump != nil {
		libc.printf("%s", dump)
	}
}

@(private = "file")
run_shell_command :: proc "contextless" (scan: ^Scan) {
	path := util.rz_str_escape_sh(scan.input.path)
	defer util.free(path)
	// The output of the command must not get between the JSON objects.
	format: cstring = "(%s \"%s\") 1>&2" if scan.options.is_json else "%s \"%s\""
	command := util.rz_str_newf(format, scan.options.shell_command, path)
	defer util.free(rawptr(command))
	// The output of the command comes after that of the hit.
	libc.fflush(libc.stdout)
	if libc.system(command) == -1 {
		log_tool_error("Failed to execute command: %s\n", command)
	}
}

@(private = "file")
run_rizin_command :: proc "contextless" (scan: ^Scan, address: u64) {
	core.rz_core_seek(scan.core, address, true)
	output := rz_core_cmd_str(scan.core, scan.options.rizin_command)
	defer util.free(output)
	if scan.options.is_json {
		print_find_member("output", cstring(output))
	} else if output != nil {
		libc.printf("%s", output)
	}
}

@(private = "file")
print_hit :: proc "c" (keyword: ^search.Keyword, user: rawptr, address: u64) -> c.int {
	scan := (^Scan)(user)
	options := scan.options
	if address >= scan.address && address - scan.address >= u64(len(scan.block)) {
		log_tool_error("Invalid delta\n")
		return 0
	}
	if !options.is_quiet && !options.is_json && !options.print_commands {
		libc.printf("File: %s\n", scan.input.path)
	}

	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	switch {
	case options.is_json:
		append_hit_text(scan, address, &text)
		print_find_separator(options)
		libc.printf(
			"{\"offset\":%lld,\"type\":\"string\",\"data\":\"%s\"",
			i64(address),
			util.rz_strbuf_get(&text),
		)
	case options.print_commands:
		name := util.rz_str_newf("hit%d_%d", keyword.index, options.flag_count)
		defer util.free(rawptr(name))
		options.flag_count += 1
		print_hit_command(scan.input.path, name, u64(keyword.length), address, nil)
	case options.show_text:
		append_hit_text(scan, address, &text)
		libc.printf("0x%llx %s\n", address, util.rz_strbuf_get(&text))
	case:
		libc.printf("0x%llx\n", address)
		if options.hexdump != nil {
			print_hit_bytes(scan, address)
		}
	}

	if options.shell_command == nil && scan.core != nil {
		run_rizin_command(scan, address)
	}
	if options.is_json {
		libc.printf("}")
	}
	if options.shell_command != nil {
		run_shell_command(scan)
	}
	return 1
}

// Returns /<expression>/ with escaped slashes, as rz_search_keyword_new_regexp() expects it.
@(private = "file")
regex_keyword :: proc "contextless" (expression: cstring) -> ^search.Keyword {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	util.rz_strbuf_append(&text, "/")
	is_escaped := false
	characters := transmute([]u8)string(expression)
	for &character in characters {
		if character == '/' && !is_escaped {
			util.rz_strbuf_append(&text, "\\")
		}
		is_escaped = character == '\\' && !is_escaped
		util.rz_strbuf_append_n(&text, &character, 1)
	}
	util.rz_strbuf_append(&text, "/")
	return search.rz_search_keyword_new_regexp(cstring(util.rz_strbuf_get(&text)), nil)
}

@(private = "file")
new_keyword :: proc "contextless" (options: ^Find_Options, text: cstring) -> ^search.Keyword {
	if options.mode == .Regular_Expressions {
		return regex_keyword(text)
	}
	switch options.keyword_type {
	case .Hexadecimal:
		if options.mask != nil {
			return search.rz_search_keyword_new_hex(text, options.mask, nil)
		}
		return search.rz_search_keyword_new_hexmask(text, nil)
	case .Wide_Text:
		return search.rz_search_keyword_new_wide(text, options.mask, nil, 0)
	case .Text:
	}
	return search.rz_search_keyword_new_str(text, options.mask, nil, 0)
}

@(private = "file")
add_keywords :: proc "contextless" (options: ^Find_Options, finder: ^search.Search) -> bool {
	for node := options.keywords.head; node != nil; node = node.next {
		text := cstring(node.val)
		keyword := new_keyword(options, text)
		if search.rz_search_kw_add(finder, keyword) != 0 {
			continue
		}
		search.rz_search_keyword_free(keyword)
		if options.mode == .Regular_Expressions {
			libc.fprintf(libc.stderr, "Invalid regular expression '%s'\n", text)
			return false
		}
	}
	return true
}

// Returns false after an error message. The core opens the file again for the option -R.
@(private = "file")
open_command_core :: proc "contextless" (path: cstring) -> (opened: ^core.Core, ok: bool) {
	opened = core.rz_core_new()
	if opened == nil {
		libc.fprintf(libc.stderr, "Cannot allocate core for rizin command execution\n")
		return
	}
	core.rz_core_loadlibs(opened, -1)
	config.rz_config_set_b(opened.config, "scr.interactive", false)
	config.rz_config_set_b(opened.config, "scr.prompt", false)
	config.rz_config_set_b(opened.config, "cfg.debug", false)
	if core.rz_core_file_open(opened, path, io.PERM_R, 0) == nil {
		libc.fprintf(libc.stderr, "Cannot open file '%s' in core for rizin command\n", path)
		core.rz_core_free(opened)
		return nil, false
	}
	core.rz_core_bin_load(opened, nil, max(u64))
	return opened, true
}

@(private = "file")
search_blocks :: proc "contextless" (scan: ^Scan, finder: ^search.Search) -> bool {
	options := scan.options
	size := options.block_size
	end := io.rz_io_size(scan.io) if options.to == max(u64) else options.to
	is_last := false
	for scan.address = options.from; !is_last && scan.address < end; scan.address += size {
		if scan.address + size > end {
			size = end - scan.address
			is_last = true
		}
		length := io.rz_io_pread_at(scan.io, scan.address, scan.buffer, c.size_t(size))
		if length == 0 {
			if options.ignore_errors {
				continue
			}
			return false
		}
		if length > 0 {
			size = u64(length)
			scan.block = scan.buffer[:length]
		}
		if search.rz_search_update(finder, scan.address, scan.buffer, c.long(length)) == -1 {
			libc.fprintf(libc.stderr, "search: update read error at 0x%08llx\n", scan.address)
		}
	}
	return true
}

@(private = "file")
search_keywords :: proc "contextless" (scan: ^Scan) -> bool {
	finder := search.rz_search_new(.Regexp if scan.options.mode == .Regular_Expressions else .Keyword)
	if finder == nil {
		return false
	}
	defer search.rz_search_free(finder)
	finder.alignment = scan.options.alignment
	search.rz_search_set_callback(finder, print_hit, scan)
	add_keywords(scan.options, finder) or_return
	search.rz_search_begin(finder)
	return search_blocks(scan, finder)
}

// Searches for strings, keywords or signatures.
search_contents :: proc "contextless" (options: ^Find_Options, input: Find_Input) -> bool {
	scan := Scan {
		options = options,
		input   = input,
		io      = io.rz_io_new(),
	}
	if scan.io == nil {
		return false
	}
	defer io.rz_io_free(scan.io)
	scan.io.ff = 1
	descriptor := open_find_input(scan.io, input)
	if descriptor == nil {
		libc.fprintf(libc.stderr, "Cannot open file '%s'\n", input.path)
		return false
	}
	scan.buffer = ([^]u8)(libc.calloc(1, c.size_t(options.block_size)))
	if scan.buffer == nil {
		libc.fprintf(libc.stderr, "Cannot allocate %lld bytes\n", i64(options.block_size))
		return false
	}
	defer util.free(scan.buffer)
	if options.rizin_command != nil {
		scan.core = open_command_core(input.path) or_return
	}
	defer core.rz_core_free(scan.core)

	// Also opened for the other modes, to report what is wrong with the file.
	bin := binary.rz_bin_new()
	if bin == nil {
		return false
	}
	defer binary.rz_bin_free(bin)
	file := open_find_file(options, bin, scan.io, input, descriptor)

	switch options.mode {
	case .Strings:
		if file == nil {
			return false
		}
		print_file_strings(options, input, bin, file)
	case .Magic:
		return search_magic(options, input)
	case .Keywords, .Regular_Expressions:
		return search_keywords(&scan)
	}
	return true
}
