// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists of the plugins and caches of rz_io.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

@(private = "file")
print_plugin_json :: proc "contextless" (pj: ^util.Pj, plugin: ^io.Plugin, permissions: cstring) {
	util.pj_o(pj)
	util.pj_ks(pj, "permissions", permissions)
	util.pj_ks(pj, "name", plugin.name)
	util.pj_ks(pj, "description", plugin.desc)
	util.pj_ks(pj, "license", plugin.license)
	if plugin.uris != nil {
		uris := ([^]u8)(util.rz_str_dup(plugin.uris))
		list := util.rz_str_split_list(uris, ",", 0)
		util.pj_k(pj, "uris")
		util.pj_a(pj)
		for node := list.head if list != nil else nil; node != nil; node = node.next {
			util.pj_s(pj, cstring(node.val))
		}
		util.pj_end(pj)
		util.rz_list_free(list)
		util.free(uris)
	}
	if plugin.version != nil {
		util.pj_ks(pj, "version", plugin.version)
	}
	if plugin.author != nil {
		util.pj_ks(pj, "author", plugin.author)
	}
	util.pj_end(pj)
}

@(export)
rz_core_io_plugin_print :: proc "c" (
	plugin: ^io.Plugin,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	permission_text := [4]u8{'r', 'w' if plugin.write != nil else '_', 'd' if plugin.isdbg else '_', 0}
	permissions := cstring(&permission_text[0])
	#partial switch state.mode {
	case .Json:
		print_plugin_json(state.d.pj, plugin, permissions)
	case .Table:
		util.rz_table_set_columnsf(
			state.d.t,
			"sssss",
			cstring("perm"),
			cstring("license"),
			cstring("name"),
			cstring("uri"),
			cstring("description"),
		)
		util.rz_table_add_rowf(
			state.d.t,
			"sssss",
			permissions,
			plugin.license,
			plugin.name,
			plugin.uris,
			plugin.desc,
		)
	case .Quiet:
		cons.rz_cons_printf(console, "%s\n", plugin.name)
	case .Standard:
		cons.rz_cons_printf(
			console,
			"%s  %-8s %s (%s)",
			permissions,
			plugin.name,
			plugin.desc,
			plugin.license,
		)
		if plugin.uris != nil {
			cons.rz_cons_printf(console, " %s", plugin.uris)
		}
		if plugin.version != nil {
			cons.rz_cons_printf(console, " v%s", plugin.version)
		}
		if plugin.author != nil {
			cons.rz_cons_printf(console, " %s", plugin.author)
		}
		cons.rz_cons_printf(console, "\n")
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

@(private = "file")
compare_plugins :: proc "c" (a, b, user: rawptr) -> c.int {
	return util.rz_str_cmp((^io.Plugin)(a).name, (^io.Plugin)(b).name, -1)
}

@(export)
rz_core_io_plugins_print :: proc "c" (
	registry: ^io.Io,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if !util.precondition(registry != nil && state != nil && console != nil) {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"sssss",
		cstring("perm"),
		cstring("license"),
		cstring("name"),
		cstring("uri"),
		cstring("description"),
	)
	iterator: util.Iterator
	plugins: ^util.List
	if util.ht_sp_as_iter(registry.plugins, &iterator) {
		plugins = util.rz_list_new_from_iterator(&iterator)
	}
	if plugins != nil {
		util.rz_list_sort(plugins, compare_plugins, nil)
		for node := plugins.head; node != nil; node = node.next {
			rz_core_io_plugin_print((^io.Plugin)(node.val), state, console)
		}
	}
	util.rz_list_free(plugins)
	util.rz_iterator_fini(&iterator)
	rz_cmd_state_output_array_end(state)
	return .Ok if plugins != nil else .Error
}

@(private = "file")
print_bytes :: proc "contextless" (console: ^cons.Cons, data: []u8) {
	for value in data {
		cons.rz_cons_printf(console, "%02x", c.int(value))
	}
}

@(private = "file")
add_bytes :: proc "contextless" (pj: ^util.Pj, key: cstring, data: []u8) {
	text := util.rz_hex_bin2strdup(raw_data(data), c.int(len(data)))
	util.pj_ks(pj, key, cstring(text) if text != nil else "")
	util.free(text)
}

@(export)
rz_core_io_cache_print :: proc "c" (core: ^Core, state: ^Command_Output) -> Command_Status {
	if !util.precondition(core != nil && core.io != nil) {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	entries := ([^]^io.Cache_Entry)(core.io.cache.v.a)[:core.io.cache.v.len]
	for entry, i in entries {
		old := entry.odata[:entry.interval.size]
		new := entry.data[:entry.interval.size]
		#partial switch state.mode {
		case .Standard:
			cons.rz_cons_printf(
				core.cons,
				"idx=%zu addr=0x%08llx size=%llu ",
				c.size_t(i),
				entry.interval.addr,
				entry.interval.size,
			)
			print_bytes(core.cons, old)
			cons.rz_cons_printf(core.cons, " -> ")
			print_bytes(core.cons, new)
			state_text := cstring("(written)") if entry.written != 0 else "(not written)"
			cons.rz_cons_printf(core.cons, " %s\n", state_text)
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kn(pj, "idx", u64(i))
			util.pj_kn(pj, "addr", entry.interval.addr)
			util.pj_kn(pj, "size", entry.interval.size)
			add_bytes(pj, "before", old)
			add_bytes(pj, "after", new)
			util.pj_kb(pj, "written", entry.written != 0)
			util.pj_end(pj)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_core_io_pcache_print :: proc "c" (
	core: ^Core,
	descriptor: ^io.Descriptor,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(core != nil && core.io != nil) || !util.precondition(descriptor != nil) {
		return .Error
	}
	caches := io.rz_io_desc_cache_list(descriptor)
	rz_cmd_state_output_array_start(state)
	for node := caches.head if caches != nil else nil; node != nil; node = node.next {
		entry := (^io.Cache_Entry)(node.val)
		old := entry.odata[:entry.interval.size]
		new := entry.data[:entry.interval.size]
		#partial switch state.mode {
		case .Standard:
			cons.rz_cons_printf(core.cons, "0x%08llx: ", entry.interval.addr)
			print_bytes(core.cons, old)
			cons.rz_cons_printf(core.cons, " -> ")
			print_bytes(core.cons, new)
			cons.rz_cons_printf(core.cons, "\n")
		case .Json:
			// The same keys as for the entries of rz_core_io_cache_print()
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kn(pj, "addr", entry.interval.addr)
			util.pj_kn(pj, "size", entry.interval.size)
			add_bytes(pj, "before", old)
			add_bytes(pj, "after", new)
			util.pj_end(pj)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
	util.rz_list_free(caches)
	return .Ok
}
