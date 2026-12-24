// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(export)
rz_debug_plugin_init :: proc "c" (debug: ^Debug) {
	debug.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	for plugin in ([^]^Debug_Plugin)(&rz_debug_static_plugins)[:rz_debug_static_plugins_count] {
		rz_debug_plugin_add(debug, plugin)
	}
}

@(private = "file")
fini_plugin :: proc "contextless" (debug: ^Debug) {
	if debug.cur != nil && debug.cur.fini != nil {
		debug.cur.fini(debug, debug.plugin_data)
	}
}

@(private = "file")
start_plugin :: proc "contextless" (debug: ^Debug) -> bool {
	plugin := debug.cur
	if plugin.init != nil && !plugin.init(debug, &debug.plugin_data) {
		return false
	}
	// Syncing the profile here can fail if the plugin is not ready, but it at
	// least removes the old registers.
	return bool(rz_debug_reg_profile_sync(debug))
}

// Selects the plugin of this name, or none if it is nil.
@(export)
rz_debug_use :: proc "c" (debug: ^Debug, name: cstring) -> c.bool {
	if !util.precondition(debug != nil) {
		return false
	}
	plugin: ^Debug_Plugin
	if name != nil {
		found: c.bool
		plugin = (^Debug_Plugin)(util.ht_sp_find(debug.plugins, name, &found))
		if !found {
			return false
		}
	}
	if plugin == debug.cur {
		return true
	}
	fini_plugin(debug)
	debug.cur = plugin
	debug.plugin_data = nil
	if plugin == nil {
		return true
	}

	arch := rz_analysis_get_arch(debug.analysis) if debug.analysis != nil else SYSTEM_ARCH
	rz_debug_set_arch(debug, arch, debug.bits)
	debug.bp.breakpoint = plugin.breakpoint
	debug.bp.user = debug
	if start_plugin(debug) {
		return true
	}
	fini_plugin(debug)
	debug.plugin_data = nil
	debug.bp.breakpoint = nil
	debug.cur = nil
	return false
}

// The plugin must exist as long as the debugger. Returns true if another one
// has the name already.
@(export)
rz_debug_plugin_add :: proc "c" (debug: ^Debug, plugin: ^Debug_Plugin) -> c.bool {
	if !util.precondition(debug != nil && plugin != nil && plugin.name != nil) {
		return false
	}
	if !util.ht_sp_insert(debug.plugins, plugin.name, plugin) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Plugin '%s' was already added.\n", plugin.name)
	}
	return true
}

@(export)
rz_debug_plugin_del :: proc "c" (debug: ^Debug, plugin: ^Debug_Plugin) -> c.bool {
	if !util.precondition(debug != nil && plugin != nil) {
		return false
	}
	if debug.cur == plugin {
		fini_plugin(debug)
		debug.cur = nil
		debug.plugin_data = nil
		debug.bp.breakpoint = nil
	}
	return util.ht_sp_delete(debug.plugins, plugin.name)
}

// Passes the content of the file to the plugin.
@(export)
rz_debug_plugin_set_reg_profile :: proc "c" (debug: ^Debug, profile: cstring) -> c.bool {
	text := util.rz_file_slurp(profile, nil)
	if text == nil {
		libc.fprintf(libc.stderr, "rz_debug_plugin_set_reg_profile: Cannot find '%s'\n", profile)
		return false
	}
	defer util.free(text)
	if debug == nil || debug.cur == nil || debug.cur.set_reg_profile == nil {
		return false
	}
	return debug.cur.set_reg_profile(debug, cstring(text)) != 0
}
