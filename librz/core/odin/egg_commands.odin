// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which compile shellcode (g).
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import egg "rz:egg/odin"
import util "rz:util/odin"

@(private = "file", rodata)
OPTIONS := [?]cstring{"egg.shellcode", "egg.encoder", "egg.padding", "key", "cmd", "suid"}

@(private = "file")
print_options :: proc "contextless" (core: ^Core, compiler: ^egg.Egg) {
	for name in OPTIONS {
		value := egg.rz_egg_option_get(compiler, name)
		cons.rz_cons_printf(core.cons, "%s : %s\n", name, text_or_empty(value))
		util.free(rawptr(value))
	}
}

@(private = "file")
print_buffer :: proc "contextless" (core: ^Core, buffer: ^util.Buffer) {
	size := util.rz_buf_size(buffer)
	if size == 0 {
		return
	}
	util.rz_buf_seek(buffer, 0, util.BUFFER_SEEK_SET)
	for _ in 0 ..< size {
		byte: u8
		if !util.rz_buf_read8(buffer, &byte) {
			return
		}
		cons.rz_cons_printf(core.cons, "%02x", c.uint(byte))
	}
	cons.rz_cons_newline(core.cons)
}

// Compiles the source which was loaded, applies the options, and prints the bytes.
@(private = "file")
compile :: proc "contextless" (core: ^Core, compiler: ^egg.Egg) -> bool {
	egg.rz_egg_compile(compiler)
	if !egg.rz_egg_assemble(compiler) {
		report_error("core: rz_egg_assemble: invalid assembly\n")
		return false
	}
	padding := egg.rz_egg_option_get(compiler, "egg.padding")
	if !util.str_is_empty(padding) {
		egg.rz_egg_padding(compiler, padding)
	}
	util.free(rawptr(padding))
	encoder := egg.rz_egg_option_get(compiler, "egg.encoder")
	if !util.str_is_empty(encoder) {
		egg.rz_egg_encode(compiler, encoder)
	}
	util.free(rawptr(encoder))
	buffer := egg.rz_egg_get_bin(compiler)
	if buffer == nil {
		return false
	}
	print_buffer(core, buffer)
	return true
}

@(private = "file")
compile_shellcode :: proc "contextless" (core: ^Core, compiler: ^egg.Egg) -> bool {
	name := egg.rz_egg_option_get(compiler, "egg.shellcode")
	defer util.free(rawptr(name))
	if util.str_is_empty(name) {
		report_error("core: Setup a shellcode before (gi command)\n")
		return false
	}
	if egg.rz_egg_shellcode(compiler, name) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Unknown shellcode '%s'\n", name)
		return false
	}
	ok := compile(core, compiler)
	egg.rz_egg_option_set(compiler, "egg.shellcode", "")
	egg.rz_egg_option_set(compiler, "egg.padding", "")
	egg.rz_egg_option_set(compiler, "egg.encoder", "")
	egg.rz_egg_option_set(compiler, "key", "")
	egg.rz_egg_reset(compiler)
	return ok
}

// Returns the compiler for the configured target, or nil.
@(private = "file")
configured_compiler :: proc "contextless" (core: ^Core) -> ^egg.Egg {
	arch := config.rz_config_get(core.config, "asm.arch")
	os := config.rz_config_get(core.config, "asm.os")
	bits := c.int(config.rz_config_get_i(core.config, "asm.bits"))
	if !egg.rz_egg_setup(core.egg, arch, bits, 0, os) {
		report_error("Cannot setup shellcode compiler for chosen configuration\n")
		return nil
	}
	return core.egg
}

@(export)
rz_egg_compile_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	if argc <= 1 {
		if !compile_shellcode(core, compiler) {
			report_error("Cannot compile the shellcode\n")
			return .Error
		}
		return .Ok
	}
	path := argv[1]
	if !egg.rz_egg_load_file(compiler, path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot load file \"%s\"\n", path)
		return .Error
	}
	if !compile(core, compiler) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot compile file \"%s\"\n", path)
		return .Error
	}
	return .Ok
}

// Sets an option from "name=value", or prints the one with the name.
@(private = "file")
handle_option :: proc "contextless" (core: ^Core, compiler: ^egg.Egg, argument: cstring) -> bool {
	parts := util.rz_str_split_duplist_n(argument, "=", 1, false)
	if parts == nil {
		return false
	}
	defer util.rz_list_free(parts)
	name := cstring(util.rz_list_get_n(parts, 0))
	if util.str_is_empty(name) {
		report_error("No config option name specified\n")
		return false
	}
	if list_length(parts) == 1 {
		value := egg.rz_egg_option_get(compiler, name)
		if value == nil {
			report_error("No such config option exists\n")
			return false
		}
		print_text(core, value)
		util.free(rawptr(value))
		return true
	}
	value := cstring(util.rz_list_get_n(parts, 1))
	if util.str_is_empty(value) {
		report_error("No config option value  specified\n")
		return false
	}
	egg.rz_egg_option_set(compiler, name, value)
	return true
}

@(export)
rz_egg_config_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	if argc < 2 {
		print_options(core, compiler)
		return .Ok
	}
	for argument in argv[1:argc] {
		if !handle_option(core, compiler, argument) {
			return .Error
		}
	}
	return .Ok
}

@(export)
rz_egg_list_plugins_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	iterator: util.Iterator
	if !util.ht_sp_as_iter(compiler.plugins, &iterator) {
		return .Error
	}
	defer util.rz_iterator_fini(&iterator)
	for {
		value := (^^egg.Plugin)(util.rz_iterator_next(&iterator))
		if value == nil {
			return .Ok
		}
		plugin := value^
		type: cstring = "shc" if plugin.type == egg.PLUGIN_SHELLCODE else "enc"
		cons.rz_cons_printf(core.cons, "%s  %6s : %s\n", type, plugin.name, plugin.desc)
	}
}

@(export)
rz_egg_syscall_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	// The buffer belongs to the compiler
	buffer := rz_core_syscall(core, argv[1], argv[2] if argc > 2 else "")
	if buffer != nil {
		print_buffer(core, buffer)
	}
	compiler.lang.nsyscalls = 0
	return .Ok
}

@(export)
rz_egg_type_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	egg.rz_egg_option_set(compiler, "egg.shellcode", argv[1])
	return .Ok
}

@(export)
rz_egg_padding_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	egg.rz_egg_option_set(compiler, "egg.padding", argv[1])
	return .Ok
}

@(export)
rz_egg_encoder_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	egg.rz_egg_option_set(compiler, "key", argv[2])
	egg.rz_egg_option_set(compiler, "egg.encoder", argv[1])
	return .Ok
}

@(export)
rz_egg_reset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	egg.rz_egg_option_set(compiler, "egg.padding", "")
	egg.rz_egg_option_set(compiler, "egg.shellcode", "")
	egg.rz_egg_option_set(compiler, "egg.encoder", "")
	return .Ok
}

@(export)
rz_egg_show_config_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compiler := configured_compiler(core)
	if compiler == nil {
		return .Error
	}
	print_text(core, "Configuration options\n")
	print_options(core, compiler)
	print_text(core, "\nTarget options\n")
	cons.rz_cons_printf(core.cons, "arch : %s\n", rz_core_get_cpu(core))
	cons.rz_cons_printf(core.cons, "os   : %s\n", rz_core_get_os(core))
	cons.rz_cons_printf(core.cons, "bits : %u\n", rz_core_get_bits(core))
	return .Ok
}
