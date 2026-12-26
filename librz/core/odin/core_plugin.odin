// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import util "rz:util/odin"

// The configured plugins in core_plugins.c, declared as the first element.
@(private = "file")
foreign _ {
	rz_core_static_plugins: ^Core_Plugin
	rz_core_static_plugins_count: c.size_t
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_get_root :: proc(registry: ^Command_Registry) -> ^Command_Descriptor ---
	rz_cmd_desc_argv_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, callback: Argv_Callback, help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_group_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, callback: Argv_Callback, help, group_help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_remove :: proc(registry: ^Command_Registry, descriptor: ^Command_Descriptor) -> c.bool ---
}

@(private = "file")
finish_plugin :: proc "contextless" (core: ^Core, plugin: ^Core_Plugin) -> bool {
	user := rz_core_plugin_context_get(core, plugin)
	if plugin.fini != nil && !plugin.fini(core, user) {
		return false
	}
	if core.plugin_contexts != nil {
		util.ht_sp_delete(core.plugin_contexts, plugin.name)
	}
	return true
}

@(export)
rz_core_plugin_fini :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core.plugins != nil) {
		return false
	}
	iterator: util.Iterator
	if !util.ht_sp_as_iter(core.plugins, &iterator) {
		return false
	}
	for item := util.rz_iterator_next(&iterator); item != nil; item = util.rz_iterator_next(&iterator) {
		finish_plugin(core, (^^Core_Plugin)(item)^)
	}
	util.rz_iterator_fini(&iterator)
	util.ht_sp_free(core.plugins)
	util.ht_sp_free(core.plugin_contexts)
	util.ht_sp_free(core.plugin_configs)
	core.plugins = nil
	core.plugin_contexts = nil
	return true
}

// Starts the plugin and keeps its state for this core.
@(private = "file")
start_plugin :: proc "contextless" (core: ^Core, plugin: ^Core_Plugin) -> bool {
	user: rawptr
	is_started := bool(plugin.init(core, &user))
	if is_started && user != nil {
		is_started = core.plugin_contexts != nil && bool(util.ht_sp_insert(core.plugin_contexts, plugin.name, user))
	}
	if !is_started && user != nil && plugin.fini != nil {
		plugin.fini(core, user)
	}
	return is_started
}

@(export)
rz_core_plugin_add :: proc "c" (core: ^Core, plugin: ^Core_Plugin) -> c.bool {
	if !util.precondition(core != nil) ||
	   !util.precondition(
			   plugin != nil &&
			   plugin.init != nil &&
			   plugin.name != nil &&
			   plugin.author != nil &&
			   plugin.license != nil,
		   ) {
		return false
	}
	found: c.bool
	util.ht_sp_find(core.plugins, plugin.name, &found)
	if found {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Plugin '%s' was already added.\n", plugin.name)
		return false
	}
	if !util.ht_sp_insert(core.plugins, plugin.name, plugin) {
		return false
	}
	if !start_plugin(core, plugin) {
		util.ht_sp_delete(core.plugins, plugin.name)
		return false
	}
	return true
}

@(export)
rz_core_plugin_del :: proc "c" (core: ^Core, plugin: ^Core_Plugin) -> c.bool {
	if !util.precondition(core != nil && plugin != nil) {
		return false
	}
	util.ht_sp_delete(core.plugin_configs, plugin.name)
	return c.bool(finish_plugin(core, plugin)) && util.ht_sp_delete(core.plugins, plugin.name)
}

@(export)
rz_core_plugin_init :: proc "c" (core: ^Core) -> c.bool {
	core.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	core.plugin_contexts = util.ht_sp_new(.Duplicate, nil, nil)
	if core.plugins == nil || core.plugin_contexts == nil {
		util.ht_sp_free(core.plugins)
		util.ht_sp_free(core.plugin_contexts)
		core.plugins = nil
		core.plugin_contexts = nil
		return false
	}
	result := true
	plugins := ([^]^Core_Plugin)(&rz_core_static_plugins)[:rz_core_static_plugins_count]
	for plugin in plugins {
		if !rz_core_plugin_add(core, plugin) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: error loading core plugin '%s'\n", plugin.name)
			result = false
		}
	}
	return c.bool(result)
}

// Returns the state which the plugin created for this core.
@(export)
rz_core_plugin_context_get :: proc "c" (core: ^Core, plugin: ^Core_Plugin) -> rawptr {
	if !util.precondition(core != nil && plugin != nil && plugin.name != nil) {
		return nil
	}
	return util.ht_sp_find(core.plugin_contexts, plugin.name, nil) if core.plugin_contexts != nil else nil
}

@(export)
rz_core_plugin_cmd_desc_argv_new :: proc "c" (
	core: ^Core,
	name: cstring,
	callback: Argv_Callback,
	help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(core != nil && core.rcmd != nil && name != nil && callback != nil && help != nil) {
		return nil
	}
	root := rz_cmd_get_root(core.rcmd)
	return rz_cmd_desc_argv_new(core.rcmd, root, name, callback, help) if root != nil else nil
}

@(export)
rz_core_plugin_cmd_desc_group_new :: proc "c" (
	core: ^Core,
	name: cstring,
	callback: Argv_Callback,
	help, group_help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if !util.precondition(core != nil && core.rcmd != nil && name != nil && group_help != nil) {
		return nil
	}
	root := rz_cmd_get_root(core.rcmd)
	return rz_cmd_desc_group_new(core.rcmd, root, name, callback, help, group_help) if root != nil else nil
}

@(export)
rz_core_plugin_cmd_desc_remove :: proc "c" (core: ^Core, descriptor: ^Command_Descriptor) -> c.bool {
	if !util.precondition(core != nil && core.rcmd != nil) {
		return false
	}
	return rz_cmd_desc_remove(core.rcmd, descriptor) if descriptor != nil else true
}
