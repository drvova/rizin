// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_demangler, exported through the C ABI declared in
// librz/include/rz_demangler.h. See doc/odin.md for the porting rules.
package rz_demangler

import "core:c"
import util "rz:util/odin"

// Mirrors RzDemanglerFlag. Values without a name are passed on unchanged.
Demangler_Flags :: enum c.uint {
	Base     = 0,
	Simplify = 1 << 0,
}

// Mirrors RzDemanglerPlugin. test_demangler_layout checks the C side of all
// layouts in this file.
Demangler_Plugin :: struct {
	language: cstring,
	author:   cstring,
	license:  cstring,
	// Returns a string for the caller to free, or nil.
	demangle: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring,
}

#assert(offset_of(Demangler_Plugin, author) == size_of(rawptr))
#assert(offset_of(Demangler_Plugin, license) == 2 * size_of(rawptr))
#assert(offset_of(Demangler_Plugin, demangle) == 3 * size_of(rawptr))
#assert(size_of(Demangler_Plugin) == 4 * size_of(rawptr))

// Mirrors RzDemangler.
Demangler :: struct {
	flags:   Demangler_Flags,
	// Borrowed ^Demangler_Plugin, one for each language
	plugins: ^util.List,
}

#assert(offset_of(Demangler, plugins) == size_of(rawptr))
#assert(size_of(Demangler) == 2 * size_of(rawptr))

Plugin_Callback :: proc "c" (plugin: ^Demangler_Plugin, flags: Demangler_Flags, data: rawptr) -> c.bool

// The table in demangler_plugins.c, declared as its first element.
@(private = "file")
foreign _ {
	rz_demangler_static_plugins: ^Demangler_Plugin
	rz_demangler_static_plugins_count: c.size_t
}

// Counterpart of rz_warn_if_fail().
@(private = "file")
warn_unless :: proc "contextless" (ok: bool, expression := #caller_expression(ok), location := #caller_location) {
	if ok {
		return
	}
	util.rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: runtime check failed: (%.*s)\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
	)
}

@(private = "file")
find_plugin :: proc "contextless" (demangler: ^Demangler, language: cstring) -> (node: ^util.List_Node, plugin: ^Demangler_Plugin) {
	for node = demangler.plugins.head; node != nil; node = node.next {
		plugin = (^Demangler_Plugin)(node.val)
		if util.strcmp(plugin.language, language) == 0 {
			return node, plugin
		}
	}
	return nil, nil
}

@(export)
rz_demangler_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

// Returns a demangler with the configured plugins.
@(export)
rz_demangler_new :: proc "c" () -> ^Demangler {
	demangler := (^Demangler)(util.calloc(1, size_of(Demangler)))
	if demangler == nil {
		return nil
	}
	demangler.plugins = util.rz_list_new()
	if demangler.plugins == nil {
		util.free(demangler)
		return nil
	}
	plugins := ([^]^Demangler_Plugin)(&rz_demangler_static_plugins)[:rz_demangler_static_plugins_count]
	for plugin, index in plugins {
		warn_unless(plugin.language != nil)
		warn_unless(plugin.license != nil)
		warn_unless(plugin.author != nil)
		warn_unless(plugin.demangle != nil)
		if plugin.demangle == nil || util.rz_list_append(demangler.plugins, plugin) == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"rz_demangler: failed to add '%s' plugin at index %u\n",
				plugin.language if plugin.language != nil else "",
				u32(index),
			)
		}
	}
	return demangler
}

@(export)
rz_demangler_free :: proc "c" (demangler: ^Demangler) {
	if demangler == nil {
		return
	}
	util.rz_list_free(demangler.plugins)
	util.free(demangler)
}

@(export)
rz_demangler_set_flags :: proc "c" (demangler: ^Demangler, flags: Demangler_Flags) {
	if !util.precondition(demangler != nil) {
		return
	}
	demangler.flags = flags
}

@(export)
rz_demangler_get_flags :: proc "c" (demangler: ^Demangler) -> Demangler_Flags {
	if !util.precondition(demangler != nil) {
		return .Base
	}
	return demangler.flags
}

// Calls callback for each plugin until it returns false.
@(export)
rz_demangler_plugin_iterate :: proc "c" (demangler: ^Demangler, callback: Plugin_Callback, data: rawptr) {
	if !util.precondition(demangler != nil && demangler.plugins != nil && callback != nil) {
		return
	}
	for node := demangler.plugins.head; node != nil; node = node.next {
		if !callback((^Demangler_Plugin)(node.val), demangler.flags, data) {
			break
		}
	}
}

// Adds the plugin, which is borrowed, and removes the old one for its language.
@(export)
rz_demangler_plugin_add :: proc "c" (demangler: ^Demangler, plugin: ^Demangler_Plugin) -> c.bool {
	if !util.precondition(demangler != nil && demangler.plugins != nil && plugin != nil && plugin.language != nil) {
		return false
	}
	warn_unless(plugin.author != nil)
	warn_unless(plugin.license != nil)
	if node, _ := find_plugin(demangler, plugin.language); node != nil {
		util.rz_list_delete(demangler.plugins, node)
	}
	util.rz_list_append(demangler.plugins, plugin)
	return true
}

// Returns false if exactly this plugin was not added.
@(export)
rz_demangler_plugin_del :: proc "c" (demangler: ^Demangler, plugin: ^Demangler_Plugin) -> c.bool {
	if !util.precondition(demangler != nil && demangler.plugins != nil && plugin != nil && plugin.language != nil) {
		return false
	}
	return util.rz_list_delete_val(demangler.plugins, plugin)
}

// Returns nil if the language is not supported.
@(export)
rz_demangler_plugin_get :: proc "c" (demangler: ^Demangler, language: cstring) -> ^Demangler_Plugin {
	is_valid := language != nil && ([^]u8)(language)[0] != 0
	if !util.precondition(is_valid && demangler != nil && demangler.plugins != nil) {
		return nil
	}
	_, plugin := find_plugin(demangler, language)
	return plugin
}

// Sets output to a string for the caller to free, or to nil if the symbol is not
// mangled. Returns false without a change of output if the language is not
// supported, except for an empty symbol.
@(export)
rz_demangler_resolve :: proc "c" (demangler: ^Demangler, symbol, language: cstring, output: ^cstring) -> c.bool {
	if !util.precondition(language != nil && demangler != nil && demangler.plugins != nil && output != nil) {
		return false
	}
	if symbol == nil || ([^]u8)(symbol)[0] == 0 {
		output^ = nil
		return true
	}
	node, plugin := find_plugin(demangler, language)
	if node == nil {
		return false
	}
	output^ = plugin.demangle(symbol, demangler.flags)
	return true
}
