// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies and prints the resources of a binary.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

@(private = "file")
resource_key :: proc "contextless" (buffer: ^[64]u8, index: c.int, field: cstring) -> cstring {
	util.snprintf(&buffer[0], len(buffer), "resource.%d%s", index, field)
	return cstring(&buffer[0])
}

// Sets flags for the resources of PE files, which are in the database of the
// binary.
@(export)
rz_core_bin_apply_resources :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	info := bin_file_info(file)
	if info == nil || info.rclass == nil {
		return false
	}
	if !util.rz_str_startswith(info.rclass, "pe") {
		return true
	}
	database := util.sdb_ns_path(core.sdb, "bin/cur/info/pe_resource", 0)
	if database == nil {
		return false
	}
	util.rz_spaces_push(&core.flags.spaces, "resources")
	defer util.rz_spaces_pop(&core.flags.spaces)
	key: [64]u8
	for index: c.int = 0; util.sdb_const_get(database, resource_key(&key, index, ".timestr")) != nil; index += 1 {
		address := util.sdb_num_get(database, resource_key(&key, index, ".vaddr"))
		size := util.sdb_num_get(database, resource_key(&key, index, ".size"))
		flag.rz_flag_set(core.flags, resource_key(&key, index, ""), address, u32(size))
	}
	return true
}

@(private = "file")
print_resource :: proc "contextless" (
	console: ^cons.Cons,
	resource: ^binary.Bin_Resource,
	digests: ^util.HtSS,
	algorithms: ^util.List,
) {
	size: [8]u8
	util.rz_num_units(&size[0], len(size), resource.size)
	cons.rz_cons_printf(console, "Resource %zd\n", resource.index)
	cons.rz_cons_printf(console, "  name: %s\n", resource.name)
	cons.rz_cons_printf(console, "  timestamp: %s\n", resource.time)
	cons.rz_cons_printf(console, "  vaddr: 0x%08llx\n", resource.vaddr)
	cons.rz_cons_printf(console, "  paddr: 0x%08llx\n", resource.paddr)
	cons.rz_cons_printf(console, "  size: %s\n", cstring(&size[0]))
	cons.rz_cons_printf(console, "  type: %s\n", resource.type)
	cons.rz_cons_printf(console, "  language: %s\n", resource.language)
	if digests == nil {
		return
	}
	for node := algorithms.head; node != nil; node = node.next {
		algorithm := cstring(node.val)
		if digest := util.ht_ss_find(digests, algorithm, nil); digest != nil {
			cons.rz_cons_printf(console, "  %s: %s\n", algorithm, digest)
		}
	}
}

@(private = "file")
resource_to_json :: proc "contextless" (
	pj: ^util.Pj,
	resource: ^binary.Bin_Resource,
	digests: ^util.HtSS,
	algorithms: ^util.List,
) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", resource.name)
	util.pj_ki(pj, "index", c.int(resource.index))
	util.pj_ks(pj, "type", resource.type)
	util.pj_kn(pj, "vaddr", resource.vaddr)
	util.pj_kn(pj, "paddr", resource.paddr)
	util.pj_ki(pj, "size", c.int(resource.size))
	util.pj_ks(pj, "lang", resource.language)
	util.pj_ks(pj, "timestamp", resource.time)
	if digests != nil {
		for node := algorithms.head; node != nil; node = node.next {
			algorithm := cstring(node.val)
			if digest := util.ht_ss_find(digests, algorithm, nil); digest != nil {
				util.pj_ks(pj, algorithm, digest)
			}
		}
	}
	util.pj_end(pj)
}

@(export)
rz_core_bin_resources_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	algorithms: ^util.List,
) -> c.bool {
	if !util.precondition(core != nil && state != nil && file != nil && file.o != nil) {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"dssXXxss",
		cstring("index"),
		cstring("name"),
		cstring("type"),
		cstring("vaddr"),
		cstring("paddr"),
		cstring("size"),
		cstring("lang"),
		cstring("timestamp"),
	)
	bin_add_digest_columns(core, state, algorithms)
	for resource in binary.elements(binary.rz_bin_object_get_resources(file.o), binary.Bin_Resource) {
		digests := bin_optional_digests(core, resource.paddr, resource.size, algorithms)
		defer util.ht_ss_free(digests)
		#partial switch state.mode {
		case .Standard:
			print_resource(core.cons, resource, digests, algorithms)
		case .Table:
			util.rz_table_add_rowf(
				state.d.t,
				"dssXXxss",
				c.int(resource.index),
				resource.name,
				resource.type,
				resource.vaddr,
				resource.paddr,
				resource.size,
				resource.language,
				resource.time,
			)
			bin_add_digest_cells(state.d.t, digests, algorithms)
		case .Json:
			resource_to_json(state.d.pj, resource, digests, algorithms)
		case:
			util.warn_if_reached()
		}
	}
	return true
}
