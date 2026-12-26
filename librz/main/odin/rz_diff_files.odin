// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: opens the files to compare.
package rz_main

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import config "rz:config/odin"
import core "rz:core/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_new :: proc() -> ^core.Core ---
	rz_core_free :: proc(core: ^core.Core) ---
	rz_core_loadlibs :: proc(core: ^core.Core, kinds: u32) -> c.int ---
	rz_core_file_open :: proc(state: ^core.Core, path: cstring, perm: c.int, address: u64) -> ^core.Core_File ---
	rz_core_bin_load :: proc(core: ^core.Core, uri: cstring, base_address: u64) -> c.bool ---
	rz_core_bin_update_arch_bits :: proc(core: ^core.Core) -> c.int ---
	rz_core_analysis_everything :: proc(core: ^core.Core, experimental: c.bool, debug_handler: [^]u8) -> c.bool ---
}

// A file without any maps, for its bytes.
Raw_File :: struct {
	path: cstring,
	size: u64,
	io:   ^io.Io,
}

open_raw_file :: proc "contextless" (path: cstring) -> (file: Raw_File, ok: bool) {
	state := io.rz_io_new()
	if state == nil {
		log_tool_error("rz-diff: error, cannot allocate io\n")
		return
	}
	descriptor := io.rz_io_open_nomap(state, path, io.PERM_R, 0)
	if descriptor == nil {
		log_tool_error("rz-diff: error, cannot open file '%s'\n", path)
		io.rz_io_free(state)
		return
	}
	return {path = path, size = io.rz_io_desc_size(descriptor), io = state}, true
}

close_raw_file :: proc "contextless" (file: Raw_File) {
	io.rz_io_free(file.io)
}

// All bytes of a file, followed by a NUL. Free the result with util.free().
read_whole_file :: proc "contextless" (path: cstring) -> (contents: []u8, ok: bool) {
	file := open_raw_file(path) or_return
	defer close_raw_file(file)
	data := ([^]u8)(libc.malloc(c.size_t(file.size) + 1))
	if data == nil {
		log_tool_error("rz-diff: error, cannot allocate buffer\n")
		return
	}
	data[file.size] = 0
	if u64(io.rz_io_pread_at(file.io, 0, data, c.size_t(file.size))) != file.size {
		log_tool_error("rz-diff: error, cannot read buffer correctly\n")
		util.free(data)
		return
	}
	return data[:file.size], true
}

// The information which rz_bin has about a file.
Parsed_File :: struct {
	using raw: Raw_File,
	bin:       ^binary.Bin,
	object:    ^binary.Bin_Object,
}

open_parsed_file :: proc "contextless" (path: cstring) -> (file: Parsed_File, ok: bool) {
	file.raw = open_raw_file(path) or_return
	defer if !ok {
		close_parsed_file(file)
	}
	file.bin = binary.rz_bin_new()
	if file.bin == nil {
		log_tool_error("rz-diff: error, cannot allocate bin\n")
		return
	}
	io.rz_io_bind(file.io, (^io.Io_Bind)(&file.bin.iob))

	settings: binary.Bin_Options
	binary.rz_bin_options_init(&settings, file.io.descriptor.fd, 0, 0, false)
	settings.obj_opts.elf_load_sections = true
	settings.obj_opts.elf_checks_sections = true
	settings.obj_opts.elf_checks_segments = true
	settings.sz = file.size
	opened := binary.rz_bin_open_io(file.bin, &settings)
	if opened == nil {
		log_tool_error("rz-diff: error, cannot open bin file via io\n")
		return
	}
	file.object = opened.o
	return file, true
}

close_parsed_file :: proc "contextless" (file: Parsed_File) {
	binary.rz_bin_free(file.bin)
	close_raw_file(file.raw)
}

@(private = "file")
load_file :: proc "contextless" (options: ^Diff_Options, state: ^core.Core, path: cstring) -> bool {
	settings := state.config
	config.rz_config_set_i(settings, "scr.color", 1 if options.colors else 0)
	config.rz_config_set_b(settings, "scr.interactive", false)
	config.rz_config_set_b(settings, "cfg.debug", false)
	config.rz_config_set_b(settings, "scr.prompt", false)
	state.print.scr_prompt = false
	file := rz_core_file_open(state, path, 0, 0)
	if file == nil {
		log_tool_error("rz-diff: error, cannot open file '%s'\n", path)
		return false
	}
	if !rz_core_bin_load(state, nil, max(u64)) {
		log_tool_error("rz-diff: error, cannot load file '%s'\n", path)
		return false
	}
	if rz_core_bin_update_arch_bits(state) == 0 {
		log_tool_error("rz-diff: error, cannot set architecture with bits\n")
		return false
	}
	files := binary.elements(&file.binfiles, binary.Bin_File)
	if len(files) == 0 || files[0] == nil {
		log_tool_error("rz-diff: error, cannot get architecture with bits\n")
		return false
	}

	if len(binary.elements(files[0].o.maps, binary.Bin_Map)) == 0 {
		config.rz_config_set_i(settings, "io.va", 0)
	}
	if options.architecture != nil {
		config.rz_config_set(settings, "asm.arch", options.architecture)
	}
	if options.bits != 0 {
		config.rz_config_set_i(settings, "asm.bits", u64(options.bits))
	}
	for node := options.variables.head; node != nil; node = node.next {
		config.rz_config_eval(settings, cstring(node.val))
	}
	return true
}

// Loads a file like rizin, with the configuration of the options. Free the result with
// rz_core_free().
open_core :: proc "contextless" (options: ^Diff_Options, path: cstring) -> (state: ^core.Core, ok: bool) {
	if options.is_verbose {
		libc.fprintf(libc.stderr, "rz-diff: loading file '%s'\n", path)
	}
	state = rz_core_new()
	if state == nil {
		log_tool_error("rz-diff: error, cannot allocate core\n")
		return
	}
	rz_core_loadlibs(state, max(u32))
	if !load_file(options, state, path) {
		rz_core_free(state)
		return nil, false
	}
	return state, true
}

// Finds all functions of the file.
analyze_core :: proc "contextless" (options: ^Diff_Options, state: ^core.Core, path: cstring) -> bool {
	if options.is_verbose {
		libc.fprintf(libc.stderr, "rz-diff: analysing file '%s'\n", path)
	}
	if !rz_core_analysis_everything(state, false, nil) {
		log_tool_error("rz-diff: error, cannot analyze binary '%s'\n", path)
		return false
	}
	return true
}
