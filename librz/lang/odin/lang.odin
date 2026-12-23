// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_lang, exported through the C ABI declared in
// librz/include/rz_lang.h. See doc/odin.md for the porting rules.
package rz_lang

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Mirrors RzLang. test_rz_lang_layout checks the C side of the same layouts.
Lang :: struct {
	// nil if no plugin was chosen.
	current:     ^Plugin,
	// Passed to the commands, the RzCore.
	user:        rawptr,
	// ^Definition
	definitions: ^util.List,
	// ^Plugin
	plugins:     ^util.List,
	printf:      util.Printf_Callback,
	// Runs a command and returns its output, which belongs to the caller.
	cmd_str:     proc "c" (core: rawptr, command: cstring) -> cstring,
	cmdf:        proc "c" (core: rawptr, format: cstring, #c_vararg args: ..any) -> c.int,
	sys_path:    ^util.Path,
	interrupt:   ^util.Interrupt,
	// Arguments of the next script. They belong to the caller of set_argv.
	argc:        c.int,
	argv:        [^]cstring,
}

#assert(offset_of(Lang, definitions) == 2 * size_of(rawptr))
#assert(offset_of(Lang, printf) == 4 * size_of(rawptr))
#assert(offset_of(Lang, cmd_str) == 5 * size_of(rawptr))
#assert(offset_of(Lang, sys_path) == 7 * size_of(rawptr))
#assert(offset_of(Lang, interrupt) == 8 * size_of(rawptr))
#assert(offset_of(Lang, argc) == 9 * size_of(rawptr))
#assert(offset_of(Lang, argv) == 10 * size_of(rawptr))
#assert(size_of(Lang) == 11 * size_of(rawptr))

// Mirrors RzLangPlugin. All procedures are optional.
Plugin :: struct {
	name:        cstring,
	alias:       cstring,
	description: cstring,
	license:     cstring,
	help:        ^cstring,
	extension:   cstring,
	init:        proc "c" (lang: ^Lang) -> c.int,
	setup:       proc "c" (lang: ^Lang) -> c.bool,
	fini:        proc "c" (lang: ^Lang) -> c.int,
	prompt:      proc "c" (lang: ^Lang) -> c.int,
	run:         proc "c" (lang: ^Lang, code: cstring, length: c.int) -> c.int,
	run_file:    proc "c" (lang: ^Lang, file: cstring) -> c.int,
	set_argv:    proc "c" (lang: ^Lang, argc: c.int, argv: [^]cstring) -> c.int,
}

#assert(offset_of(Plugin, help) == 4 * size_of(rawptr))
#assert(offset_of(Plugin, extension) == 5 * size_of(rawptr))
#assert(offset_of(Plugin, init) == 6 * size_of(rawptr))
#assert(offset_of(Plugin, setup) == 7 * size_of(rawptr))
#assert(offset_of(Plugin, fini) == 8 * size_of(rawptr))
#assert(offset_of(Plugin, prompt) == 9 * size_of(rawptr))
#assert(offset_of(Plugin, run) == 10 * size_of(rawptr))
#assert(offset_of(Plugin, run_file) == 11 * size_of(rawptr))
#assert(offset_of(Plugin, set_argv) == 12 * size_of(rawptr))
#assert(size_of(Plugin) == 13 * size_of(rawptr))

// Mirrors RzLangDef.
Definition :: struct {
	name:  cstring,
	type:  cstring,
	value: rawptr,
}

#assert(offset_of(Definition, type) == size_of(rawptr))
#assert(offset_of(Definition, value) == 2 * size_of(rawptr))
#assert(size_of(Definition) == 3 * size_of(rawptr))

// The configured plugins in lang_plugins.c, declared as the first element.
@(private = "file")
foreign _ {
	rz_lang_static_plugins: ^Plugin
	rz_lang_static_plugins_count: c.size_t
}

@(export)
rz_lang_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(private = "file")
finish_plugin :: proc "contextless" (lang: ^Lang, plugin: ^Plugin) -> bool {
	return plugin.fini == nil || plugin.fini(lang) != 0
}

@(private = "file")
release_definition :: proc "c" (definition: rawptr) {
	rz_lang_def_free((^Definition)(definition))
}

@(export)
rz_lang_new :: proc "c" () -> ^Lang {
	lang := (^Lang)(util.calloc(1, size_of(Lang)))
	if lang == nil {
		return nil
	}
	lang.sys_path = util.rz_path_new()
	if lang.sys_path == nil {
		util.free(lang)
		return nil
	}
	lang.plugins = util.rz_list_new()
	lang.definitions = util.rz_list_newf(release_definition)
	if lang.plugins == nil || lang.definitions == nil {
		rz_lang_free(lang)
		return nil
	}
	lang.printf = util.rz_cb_default_printf
	plugins := ([^]^Plugin)(&rz_lang_static_plugins)[:rz_lang_static_plugins_count]
	for plugin in plugins {
		rz_lang_plugin_add(lang, plugin)
	}
	return lang
}

@(export)
rz_lang_free :: proc "c" (lang: ^Lang) {
	if lang == nil {
		return
	}
	if lang.plugins != nil {
		for node := lang.plugins.head; node != nil; node = node.next {
			finish_plugin(lang, (^Plugin)(node.val))
		}
	}
	util.rz_list_free(lang.plugins)
	util.rz_list_free(lang.definitions)
	util.rz_path_free(lang.sys_path)
	util.free(lang)
}

@(export)
rz_lang_set_user_ptr :: proc "c" (lang: ^Lang, user: rawptr) {
	lang.user = user
}

@(private = "file")
find_definition :: proc "contextless" (lang: ^Lang, name: cstring) -> ^util.List_Node {
	if lang.definitions == nil {
		return nil
	}
	for node := lang.definitions.head; node != nil; node = node.next {
		if util.rz_str_casecmp(name, (^Definition)(node.val).name) == 0 {
			return node
		}
	}
	return nil
}

// An existing definition with this name gets the value, but keeps its type.
@(export)
rz_lang_define :: proc "c" (lang: ^Lang, type, name: cstring, value: rawptr) -> c.bool {
	if node := find_definition(lang, name); node != nil {
		(^Definition)(node.val).value = value
		return true
	}
	definition := (^Definition)(util.calloc(1, size_of(Definition)))
	if definition == nil {
		return false
	}
	definition^ = {
		name  = util.rz_str_dup(name),
		type  = util.rz_str_dup(type),
		value = value,
	}
	util.rz_list_append(lang.definitions, definition)
	return true
}

@(export)
rz_lang_def_free :: proc "c" (definition: ^Definition) {
	util.free(rawptr(definition.name))
	util.free(rawptr(definition.type))
	util.free(definition)
}

// Remove the definition with the given name, or all of them if there is no name.
@(export)
rz_lang_undef :: proc "c" (lang: ^Lang, name: cstring) {
	if name == nil || ([^]u8)(name)[0] == 0 {
		util.rz_list_purge(lang.definitions)
		return
	}
	if node := find_definition(lang, name); node != nil {
		util.rz_list_delete(lang.definitions, node)
	}
}

@(export)
rz_lang_setup :: proc "c" (lang: ^Lang) -> c.bool {
	if lang == nil || lang.current == nil || lang.current.setup == nil {
		return false
	}
	return lang.current.setup(lang)
}

@(export)
rz_lang_plugin_add :: proc "c" (lang: ^Lang, plugin: ^Plugin) -> c.bool {
	if !util.precondition(lang != nil && plugin != nil && plugin.name != nil) {
		return false
	}
	if rz_lang_get_by_name(lang, plugin.name) != nil {
		return false
	}
	util.rz_list_append(lang.plugins, plugin)
	if plugin.init != nil {
		plugin.init(lang)
	}
	return true
}

@(export)
rz_lang_plugin_del :: proc "c" (lang: ^Lang, plugin: ^Plugin) -> c.bool {
	if !util.precondition(lang != nil && plugin != nil) {
		return false
	}
	if !finish_plugin(lang, plugin) {
		return false
	}
	if lang.current == plugin {
		lang.current = nil
	}
	return util.rz_list_delete_val(lang.plugins, plugin)
}

// extension may also be the name of a file which has the extension.
@(export)
rz_lang_get_by_extension :: proc "c" (lang: ^Lang, extension: cstring) -> ^Plugin {
	extension := extension
	if dot := util.rz_str_lchr(extension, '.'); dot != nil {
		extension = cstring(([^]u8)(dot)[1:])
	}
	if lang.plugins == nil {
		return nil
	}
	for node := lang.plugins.head; node != nil; node = node.next {
		plugin := (^Plugin)(node.val)
		if util.rz_str_casecmp(plugin.extension, extension) == 0 {
			return plugin
		}
	}
	return nil
}

@(export)
rz_lang_get_by_name :: proc "c" (lang: ^Lang, name: cstring) -> ^Plugin {
	if lang.plugins == nil {
		return nil
	}
	for node := lang.plugins.head; node != nil; node = node.next {
		plugin := (^Plugin)(node.val)
		if util.rz_str_casecmp(plugin.name, name) == 0 {
			return plugin
		}
		if plugin.alias != nil && util.rz_str_casecmp(plugin.alias, name) == 0 {
			return plugin
		}
	}
	return nil
}

@(export)
rz_lang_use :: proc "c" (lang: ^Lang, name: cstring) -> c.bool {
	plugin := rz_lang_get_by_name(lang, name)
	if plugin == nil {
		return false
	}
	lang.current = plugin
	return true
}

@(export)
rz_lang_set_argv :: proc "c" (lang: ^Lang, argc: c.int, argv: [^]cstring) -> c.bool {
	if lang.current == nil || lang.current.set_argv == nil {
		return false
	}
	return lang.current.set_argv(lang, argc, argv) != 0
}

@(export)
rz_lang_run :: proc "c" (lang: ^Lang, code: cstring, length: c.int) -> c.int {
	if lang.current == nil || lang.current.run == nil {
		return 0
	}
	return lang.current.run(lang, code, length)
}

@(export)
rz_lang_run_string :: proc "c" (lang: ^Lang, code: cstring) -> c.int {
	return rz_lang_run(lang, code, c.int(len(code)))
}

// Plugins which can't run a file get its content.
@(export)
rz_lang_run_file :: proc "c" (lang: ^Lang, file: cstring) -> c.int {
	plugin := lang.current
	if plugin == nil {
		return 0
	}
	if plugin.run_file != nil {
		return plugin.run_file(lang, file)
	}
	if plugin.run == nil {
		return 0
	}
	size: c.size_t
	// It does not keep the address.
	code := util.rz_file_slurp(file, (^c.size_t)(rawptr(&size)))
	if code == nil {
		libc.fprintf(libc.stderr, "Could not open '%s'.\n", file)
		return 0
	}
	defer util.free(code)
	return plugin.run(lang, cstring(code), c.int(size))
}
