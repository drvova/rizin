// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-gg: builds the egg and writes it in the selected format.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import binary "rz:bin/odin"
import egg "rz:egg/odin"
import util "rz:util/odin"

// Mirrors the members of RzLangByteArrayType which are used here.
@(private = "file")
Language :: enum c.int {
	C      = 3,
	Json   = 12,
	Python = 16,
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_lang_byte_array :: proc(data: [^]u8, size: c.size_t, type: Language) -> [^]u8 ---
}

@(private = "file")
load_stdin :: proc "contextless" (state: ^egg.Egg) {
	line: [1024]u8 = ---
	for libc.fgets(&line[0], len(line), libc.stdin) != nil {
		egg.rz_egg_load(state, cstring(&line[0]), 0)
	}
}

@(private = "file")
load_source :: proc "contextless" (state: ^egg.Egg, path: cstring) -> bool {
	switch path {
	case "":
		log_tool_error("rz-gg: cannot open empty path\n")
		return false
	case "-":
		load_stdin(state)
		return true
	}
	if !egg.rz_egg_load_file(state, path) {
		log_tool_error("rz-gg: cannot load file \"%s\"\n", path)
		return false
	}
	return true
}

@(private = "file")
append_file :: proc "contextless" (state: ^egg.Egg, path: cstring) -> bool {
	size: c.size_t
	contents := util.rz_file_slurp(path, &size)
	defer util.free(contents)
	if contents == nil || size == 0 {
		log_tool_error("rz-gg: error loading '%s'\n", path)
		return false
	}
	egg.rz_egg_raw(state, contents, c.int(size))
	return true
}

@(private = "file")
append_hex :: proc "contextless" (state: ^egg.Egg, digits: cstring) -> bool {
	bytes := bytes_of_hex(digits)
	if bytes == nil {
		log_tool_error("rz-gg: invalid hexpair string for -B\n")
		return false
	}
	defer util.free(raw_data(bytes))
	if egg.rz_egg_raw(state, raw_data(bytes), c.int(len(bytes))) == 0 {
		log_tool_error("rz-gg: cannot append '%s'\n", digits)
		return false
	}
	return true
}

// Everything which comes before the assembler, in the order of the output.
@(private = "file")
append_payloads :: proc "contextless" (state: ^egg.Egg, options: Gg_Options) -> bool {
	if !util.str_is_empty(options.text) {
		if egg.rz_egg_raw(state, ([^]u8)(options.text), c.int(len(options.text))) == 0 {
			log_tool_error("rz-gg: cannot append string\n")
			return false
		}
	}
	if options.contents != nil {
		append_file(state, options.contents) or_return
	}
	if options.shellcode != nil && egg.rz_egg_shellcode(state, options.shellcode) == 0 {
		log_tool_error("rz-gg: unknown shellcode '%s'\n", options.shellcode)
		return false
	}
	if options.bytes != nil {
		append_hex(state, cstring(options.bytes)) or_return
	}
	return true
}

// Redirects stdout to an executable file.
@(private = "file")
redirect_stdout :: proc "contextless" (path: cstring) -> bool {
	file := posix.open(path, {.RDWR, .CREAT}, {.IRUSR, .IWUSR, .IRGRP, .IROTH})
	if file == -1 {
		// A file of somebody else in a directory like /tmp can be opened, but not with CREAT.
		file = posix.open(path, {.RDWR})
	}
	if file == -1 {
		return false
	}
	defer posix.close(file)
	posix.fchmod(file, {.IRUSR, .IWUSR, .IXUSR, .IRGRP, .IXGRP, .IROTH, .IXOTH})
	if posix.ftruncate(file, 0) != .OK {
		log_tool_error("rz-gg: could not resize\n")
	}
	posix.dup2(file, posix.STDOUT_FILENO)
	return true
}

// The file without its extension, else a.out. Allocated.
@(private = "file")
default_output :: proc "contextless" (file: cstring) -> cstring {
	name := util.rz_file_basename(file) if file != nil else nil
	extension := libc.strrchr(([^]u8)(name), '.') if name != nil else nil
	if extension == nil || rawptr(extension) == rawptr(name) {
		return util.rz_str_dup("a.out")
	}
	return util.rz_str_ndup(([^]u8)(file), int(uintptr(extension) - uintptr(rawptr(file))))
}

@(private = "file")
open_output :: proc "contextless" (options: Gg_Options) -> bool {
	if options.default_output {
		path := default_output(options.file)
		defer util.free(rawptr(path))
		if path == nil || !redirect_stdout(path) {
			log_tool_error("rz-gg: cannot open the default output file\n")
			return false
		}
	}
	if options.output != nil && !redirect_stdout(options.output) {
		log_tool_error("rz-gg: cannot open file '%s'\n", options.output)
		return false
	}
	return true
}

// Compiles, assembles and patches the egg. Also redirects stdout to the output file, so
// that nothing is created if the source is wrong.
build_egg :: proc "contextless" (state: ^egg.Egg, options: Gg_Options) -> bool {
	egg.rz_egg_setup(state, options.arch, options.bits, 0, options.os)
	if options.file != nil {
		load_source(state, options.file) or_return
	}
	if egg.rz_egg_compile(state) == 0 {
		log_tool_error("rz-gg: rz_egg_compile: fail\n")
		return false
	}
	append_payloads(state, options) or_return
	open_output(options) or_return

	if !egg.rz_egg_assemble(state) {
		log_tool_error("rz-gg: rz_egg_assemble: invalid assembly\n")
		return false
	}
	if options.encoder != nil && egg.rz_egg_encode(state, options.encoder) == 0 {
		log_tool_error("rz-gg: invalid encoder '%s'\n", options.encoder)
		return false
	}
	if options.padding != nil && egg.rz_egg_padding(state, options.padding) == 0 {
		log_tool_error("rz-gg: cannot add padding\n")
		return false
	}
	if options.pattern != nil {
		size := c.int(util.rz_num_math_ut64(nil, options.pattern))
		if !egg.rz_egg_pattern(state, size) {
			log_tool_error("rz-gg: cannot add pattern\n")
			return false
		}
	}
	if state.bin == nil {
		state.bin = util.rz_buf_new_with_bytes(nil, 0)
	}
	if egg.rz_egg_get_bin(state) == nil {
		log_tool_error("rz-gg: rz_egg_get_bin: invalid egg :(\n")
		return false
	}
	egg.rz_egg_finalize(state)
	return true
}

@(private = "file")
write_buffer :: proc "contextless" (buffer: ^util.Buffer) -> bool {
	size: u64
	bytes := util.rz_buf_data(buffer, &size)
	if u64(posix.write(posix.STDOUT_FILENO, bytes, c.size_t(size))) != size {
		log_tool_error("rz-gg: failed to write buffer\n")
		return false
	}
	return true
}

@(private = "file")
write_executable :: proc "contextless" (options: Gg_Options, code: []u8) -> bool {
	bin := binary.rz_bin_new()
	defer binary.rz_bin_free(bin)
	target: binary.Bin_Arch_Options
	binary.rz_bin_arch_options_init(&target, options.arch, options.bits)
	file := binary.rz_bin_create(bin, options.format, raw_data(code), c.int(len(code)), nil, 0, &target)
	if file == nil {
		log_tool_error("rz-gg: cannot create binary for this format '%s'.\n", options.format)
		return false
	}
	defer util.rz_buf_free(file)
	return write_buffer(file)
}

@(private = "file")
print_byte_array :: proc "contextless" (code: []u8, language: Language) {
	text := rz_lang_byte_array(raw_data(code), len(code), language)
	defer util.free(text)
	libc.printf("%s\n", text)
}

@(private = "file")
print_hex :: proc "contextless" (code: []u8, format, begin, end: cstring) {
	libc.printf("%s", begin)
	for byte in code {
		libc.printf(format, c.int(byte))
	}
	libc.printf("%s\n", end)
}

// Prints the code in the format, of which only the first letters count.
print_egg :: proc "contextless" (state: ^egg.Egg, options: Gg_Options) -> bool {
	buffer := egg.rz_egg_get_bin(state)
	if options.is_raw {
		return write_buffer(buffer)
	}
	if !options.show_code {
		return true
	}
	size: u64
	code := util.rz_buf_data(buffer, &size)[:size]
	format := ([^]u8)(options.format)
	switch format[0] {
	case 'c':
		print_byte_array(code, .C)
		return true
	case 'j':
		print_byte_array(code, .Json)
		return true
	case 'r':
		if options.is_c_string {
			print_hex(code, "\\x%02x", "\"", "\"")
		} else {
			print_hex(code, "%02x", "", "")
		}
		return true
	case 'p':
		if format[1] == 'y' {
			print_byte_array(code, .Python)
			return true
		}
		fallthrough
	case 'e', 'm':
		if !write_executable(options, code) {
			log_tool_error("rz-gg: error in creating binary\n")
			return false
		}
		return true
	}
	log_tool_error("rz-gg: unknown executable format (%s)\n", options.format)
	return false
}
