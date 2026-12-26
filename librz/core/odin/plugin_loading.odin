// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Loads the plugins of all libraries which are dynamic libraries or scripts.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import crypto "rz:crypto/odin"
import debug "rz:debug/odin"
import demangler "rz:demangler/odin"
import egg "rz:egg/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import lang "rz:lang/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_run_script :: proc(core: ^Core, file: cstring) -> c.bool ---
}

// Directory of the plugins below the prefixes, from rz_userconf.h.
@(private = "file")
PLUGINS_DIRECTORY :: #config(RZ_PLUGINS, "lib/rizin/plugins")

// Mirrors RZ_LIB_ENV.
@(private = "file")
PLUGINS_VARIABLE :: "RZ_LIB_PLUGINS"

// Mirrors RZ_CORE_LOADLIBS_*.
@(private = "file")
Plugin_Sources :: bit_set[enum {
	Environment,
	Home,
	System,
	Config,
	Extra,
};u32]

// Mirrors RzLibType.
@(private = "file")
Plugin_Type :: enum c.int {
	Io,
	Debug,
	Lang,
	Asm,
	Analysis,
	Parse,
	Bin,
	Bin_Xtr,
	Bin_Ldr,
	Breakpoint,
	Syscall,
	Fastcall,
	Crypto,
	Hash,
	Core,
	Egg,
	Demangler,
	Arch,
}

@(private = "file")
Plugin_Handler :: struct {
	type:        Plugin_Type,
	description: cstring,
	add:         util.Lib_Callback,
	remove:      util.Lib_Callback,
}

@(rodata, private = "file")
plugin_handlers := []Plugin_Handler {
	{.Demangler, "demangler plugins", add_demangler, remove_demangler},
	{.Io, "io plugins", add_io, remove_io},
	{.Core, "core plugins", add_core, remove_core},
	{.Crypto, "crypto plugins", add_crypto, remove_crypto},
	{.Debug, "debugger plugins", add_debug, remove_debug},
	{.Lang, "language plugins", add_lang, remove_lang},
	{.Analysis, "analysis plugins", add_analysis, remove_analysis},
	{.Asm, "(dis)assembler plugins", add_asm, remove_asm},
	{.Parse, "parsing plugins", add_parse, remove_parse},
	{.Bin, "bin plugins", add_bin, remove_bin},
	{.Egg, "egg plugins", add_egg, remove_egg},
	{.Hash, "hash plugins", add_hash, remove_hash},
	{.Arch, "(dis)assembler & analysis plugins", add_arch, remove_arch},
}

@(private = "file")
add_demangler :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return demangler.rz_demangler_plugin_add((^Core)(user).bin.demangler, (^demangler.Demangler_Plugin)(data))
}

@(private = "file")
remove_demangler :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return demangler.rz_demangler_plugin_del((^Core)(user).bin.demangler, (^demangler.Demangler_Plugin)(data))
}

@(private = "file")
add_io :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return io.rz_io_plugin_add((^Core)(user).io, (^io.Plugin)(data))
}

@(private = "file")
remove_io :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return io.rz_io_plugin_del((^Core)(user).io, (^io.Plugin)(data))
}

@(private = "file")
add_core :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return rz_core_plugin_add((^Core)(user), (^Core_Plugin)(data))
}

@(private = "file")
remove_core :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return rz_core_plugin_del((^Core)(user), (^Core_Plugin)(data))
}

@(private = "file")
add_crypto :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return crypto.rz_crypto_plugin_add((^Core)(user).crypto, (^crypto.Crypto_Plugin)(data))
}

@(private = "file")
remove_crypto :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return crypto.rz_crypto_plugin_del((^Core)(user).crypto, (^crypto.Crypto_Plugin)(data))
}

@(private = "file")
add_debug :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return debug.rz_debug_plugin_add((^Core)(user).dbg, (^debug.Debug_Plugin)(data))
}

@(private = "file")
remove_debug :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return debug.rz_debug_plugin_del((^Core)(user).dbg, (^debug.Debug_Plugin)(data))
}

@(private = "file")
add_lang :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return lang.rz_lang_plugin_add((^Core)(user).lang, (^lang.Plugin)(data))
}

@(private = "file")
remove_lang :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return lang.rz_lang_plugin_del((^Core)(user).lang, (^lang.Plugin)(data))
}

@(private = "file")
add_analysis :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return arch.rz_analysis_plugin_add((^Core)(user).analysis, (^arch.Analysis_Plugin)(data))
}

@(private = "file")
remove_analysis :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return arch.rz_analysis_plugin_del((^Core)(user).analysis, (^arch.Analysis_Plugin)(data))
}

@(private = "file")
add_asm :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return arch.rz_asm_plugin_add((^Core)(user).rasm, (^arch.Asm_Plugin)(data))
}

@(private = "file")
remove_asm :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return arch.rz_asm_plugin_del((^Core)(user).rasm, (^arch.Asm_Plugin)(data))
}

@(private = "file")
add_parse :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return arch.rz_parse_plugin_add((^Core)(user).parser, (^arch.Parse_Plugin)(data))
}

@(private = "file")
remove_parse :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return arch.rz_parse_plugin_del((^Core)(user).parser, (^arch.Parse_Plugin)(data))
}

@(private = "file")
add_bin :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return binary.rz_bin_plugin_add((^Core)(user).bin, (^binary.Bin_Plugin)(data))
}

@(private = "file")
remove_bin :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return binary.rz_bin_plugin_del((^Core)(user).bin, (^binary.Bin_Plugin)(data))
}

@(private = "file")
add_egg :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return egg.rz_egg_plugin_add((^Core)(user).egg, (^egg.Plugin)(data))
}

@(private = "file")
remove_egg :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return egg.rz_egg_plugin_del((^Core)(user).egg, (^egg.Plugin)(data))
}

@(private = "file")
add_hash :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return hash.rz_hash_plugin_add((^Core)(user).hash, (^hash.Hash_Plugin)(data))
}

@(private = "file")
remove_hash :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	return hash.rz_hash_plugin_del((^Core)(user).hash, (^hash.Hash_Plugin)(data))
}

// An arch plugin consists of plugins for up to three registries.
@(private = "file")
add_arch :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	plugin := (^arch.Arch_Plugin)(data)
	if plugin.p_asm != nil {
		arch.rz_asm_plugin_add(core.rasm, plugin.p_asm) or_return
	}
	if plugin.p_analysis != nil {
		arch.rz_analysis_plugin_add(core.analysis, plugin.p_analysis) or_return
	}
	if plugin.p_parse != nil {
		arch.rz_parse_plugin_add(core.parser, plugin.p_parse) or_return
	}
	return true
}

@(private = "file")
remove_arch :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	plugin := (^arch.Arch_Plugin)(data)
	removed := true
	if plugin.p_asm != nil {
		removed &= bool(arch.rz_asm_plugin_del(core.rasm, plugin.p_asm))
	}
	if plugin.p_analysis != nil {
		removed &= bool(arch.rz_analysis_plugin_del(core.analysis, plugin.p_analysis))
	}
	if plugin.p_parse != nil {
		removed &= bool(arch.rz_parse_plugin_del(core.parser, plugin.p_parse))
	}
	return c.bool(removed)
}

// Takes the ownership of the path, which can be nil.
@(private = "file")
load_directory :: proc "contextless" (core: ^Core, path: [^]u8) {
	if path != nil {
		util.rz_lib_opendir(core.lib, cstring(path), false)
		util.free(path)
	}
}

@(private = "file")
load_directories :: proc "contextless" (core: ^Core, sources: Plugin_Sources) {
	directory := config.rz_config_get(core.config, "dir.plugins")
	if .Config in sources {
		util.rz_lib_opendir(core.lib, directory, false)
	}
	if .Environment in sources {
		path := util.rz_sys_getenv(PLUGINS_VARIABLE)
		if util.str_is_empty(cstring(path)) {
			util.free(path)
		} else {
			load_directory(core, path)
		}
	}
	if .Home in sources {
		load_directory(core, util.rz_path_home_prefix(PLUGINS_DIRECTORY))
	}
	if .System in sources {
		load_directory(core, util.rz_path_system(core.sys_path, PLUGINS_DIRECTORY))
	}
	if .Extra in sources {
		load_directory(core, util.rz_path_extra(PLUGINS_DIRECTORY))
	}
}

@(private = "file")
is_script :: proc "contextless" (name: cstring) -> bool {
	extension := util.rz_str_lchr(name, '.')
	if extension == nil {
		return false
	}
	switch extension {
	case ".py", ".js", ".lua":
		return true
	}
	return false
}

@(private = "file")
load_scripts :: proc "contextless" (core: ^Core) {
	directory := cstring(util.rz_path_home_prefix(PLUGINS_DIRECTORY))
	defer util.free(rawptr(directory))
	files := util.rz_sys_dir(directory)
	if files == nil {
		return
	}
	defer util.rz_list_free(files)
	for node := files.head; node != nil; node = node.next {
		name := cstring(node.val)
		if !is_script(name) {
			continue
		}
		path := util.rz_str_newf("%s/%s", directory, name)
		defer util.free(rawptr(path))
		if !rz_core_run_script(core, path) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find script '%s'\n", path)
		}
	}
}

@(export)
rz_core_loadlibs_init :: proc "c" (core: ^Core) {
	start := util.rz_time_now_mono()
	core.lib = util.rz_lib_new(nil, nil)
	for handler in plugin_handlers {
		util.rz_lib_add_handler(
			core.lib,
			util.Lib_Type(handler.type),
			handler.description,
			handler.add,
			handler.remove,
			core,
		)
	}
	core.times.loadlibs_init_time = util.rz_time_now_mono() - start
}

@(export)
rz_core_loadlibs :: proc "c" (core: ^Core, sources: c.int) -> c.int {
	start := util.rz_time_now_mono()
	load_directories(core, transmute(Plugin_Sources)sources)
	if config.rz_config_get_i(core.config, "cfg.plugins") == 0 {
		core.times.loadlibs_time = 0
		return 0
	}
	load_scripts(core)
	core.times.loadlibs_time = util.rz_time_now_mono() - start
	return 1
}
