// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Creation of an Analysis, and the choice of its plugin, CPU, bits and system.
package rz_arch

import "core:c"
import "core:c/libc"
import hash "rz:hash/odin"
import regs "rz:reg/odin"
import syscall "rz:syscall/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_hint_storage_init :: proc "c" (analysis: ^Analysis) ---
	rz_analysis_hint_storage_fini :: proc "c" (analysis: ^Analysis) ---
	rz_analysis_hint_clear :: proc "c" (analysis: ^Analysis) ---
	rz_analysis_hint_get :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Hint ---
	rz_analysis_xrefs_init :: proc "c" (analysis: ^Analysis) -> c.bool ---
	rz_analysis_function_free :: proc "c" (fcn: rawptr) ---
	rz_analysis_get_fcn_in :: proc "c" (analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function ---
	rz_analysis_var_global_free :: proc "c" (variable: rawptr) ---
	rz_analysis_debug_info_new :: proc "c" () -> ^Analysis_Debug_Info ---
	rz_analysis_debug_info_free :: proc "c" (debug_info: ^Analysis_Debug_Info) ---
	rz_analysis_il_vm_setup :: proc "c" (analysis: ^Analysis) -> c.bool ---
	rz_analysis_il_vm_cleanup :: proc "c" (analysis: ^Analysis) ---
	rz_analysis_esil_free :: proc "c" (esil: ^Esil) ---
	rz_esil_config_init :: proc "c" (config: ^Esil_Config) ---
	rz_esil_config_fini :: proc "c" (config: ^Esil_Config) ---
	rz_platform_target_new :: proc "c" () -> ^Platform_Target ---
	rz_platform_target_free :: proc "c" (target: ^Platform_Target) ---
	rz_platform_target_index_new :: proc "c" () -> ^Platform_Target_Index ---
	rz_platform_target_index_free :: proc "c" (target: ^Platform_Target_Index) ---
	rz_meta_space_unset_for :: proc "c" (analysis: ^Analysis, space: ^util.Space) ---
	rz_meta_space_count_for :: proc "c" (analysis: ^Analysis, space: ^util.Space) -> c.int ---
	__block_free_rb :: proc "c" (node: ^util.RB_Node, user: rawptr) ---
}

@(private = "file")
SDB_TYPES :: RZ_SDB + "/types"

@(private = "file")
analysis_of_spaces :: proc "contextless" (event: ^util.Event) -> ^Analysis {
	return container_of((^util.Spaces)(event.user), Analysis, "meta_spaces")
}

@(private = "file")
on_meta_space_unset :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	rz_meta_space_unset_for(analysis_of_spaces(event), (^util.Space_Event)(data).space)
}

@(private = "file")
on_meta_space_count :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	space_event := (^util.Space_Event)(data)
	space_event.result = rz_meta_space_count_for(analysis_of_spaces(event), space_event.space)
}

@(private = "file")
meta_item_free :: proc "c" (data: rawptr) {
	item := (^Analysis_Meta_Item)(data)
	if item != nil {
		util.free(rawptr(item.str))
		util.free(item)
	}
}

@(private = "file")
set_free :: proc "c" (set: rawptr) {
	util.rz_set_u_free((^util.Integer_Set)(set))
}

@(private = "file")
default_types_path :: proc "contextless" () -> cstring {
	path := util.rz_path_new()
	if path == nil {
		return nil
	}
	defer util.rz_path_free(path)
	return cstring(util.rz_path_system(path, SDB_TYPES))
}

// The types are loaded from sdb_types_path, or from the installed files if it is nil.
@(export)
rz_analysis_new :: proc "c" (sdb_types_path: cstring) -> ^Analysis {
	analysis := (^Analysis)(util.calloc(1, size_of(Analysis)))
	if analysis == nil {
		return nil
	}
	if sdb_types_path != nil {
		analysis.sdb_types_path = util.rz_str_dup(sdb_types_path)
	} else {
		analysis.sdb_types_path = default_types_path()
		if analysis.sdb_types_path == nil {
			util.free(analysis)
			return nil
		}
	}
	if !util.rz_str_constpool_init(&analysis.constpool) {
		util.free(rawptr(analysis.sdb_types_path))
		util.free(analysis)
		return nil
	}
	analysis.ht_addr_fun = util.ht_up_new(nil, nil)
	analysis.ht_name_fun = util.ht_sp_new(.Duplicate, nil, nil)
	analysis.os = util.rz_str_dup(syscall.SYSTEM_NAME)
	analysis.cpp_abi = .Itanium
	analysis.opt.nopskip = 1
	analysis.opt.depth = 32
	analysis.opt.bb_max_size = c.int(BLOCK_MAX_SIZE)
	analysis.opt.fcn_max_size = 256 * 1024

	util.rz_spaces_init(&analysis.meta_spaces, "CS")
	util.rz_event_hook(analysis.meta_spaces.event, c.int(util.Space_Event_Type.Unset), on_meta_space_unset, nil)
	util.rz_event_hook(analysis.meta_spaces.event, c.int(util.Space_Event_Type.Count), on_meta_space_count, nil)
	rz_analysis_hint_storage_init(analysis)
	util.rz_interval_tree_init(&analysis.meta, meta_item_free)
	rz_analysis_set_limits(analysis, max(u64), max(u64))

	analysis.typedb = types.rz_type_db_new()
	analysis.sdb = util.sdb_new0()
	analysis.sdb_fmts = util.sdb_ns(analysis.sdb, "spec", 1)
	analysis.sdb_cc = util.sdb_ns(analysis.sdb, "cc", 1)
	analysis.sdb_classes = util.sdb_ns(analysis.sdb, "classes", 1)
	analysis.sdb_classes_attrs = util.sdb_ns(analysis.sdb_classes, "attrs", 1)
	analysis.sdb_noret = util.sdb_ns(analysis.sdb, "noreturn", 1)
	rz_analysis_xrefs_init(analysis)
	analysis.syscall = syscall.rz_syscall_new()
	analysis.arch_target = rz_platform_target_new()
	analysis.platform_target = rz_platform_target_index_new()
	analysis.reg = regs.rz_reg_new()
	analysis.fcns = util.rz_list_newf(rz_analysis_function_free)
	analysis.imports = util.rz_list_newf(util.free)
	rz_analysis_set_bits(analysis, 32)

	analysis.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	if analysis.plugins != nil {
		count := rz_arch_get_n_plugins()
		for i in 0 ..< count {
			plugin := rz_arch_get_analysis_plugin(i)
			if plugin != nil {
				rz_analysis_plugin_add(analysis, plugin)
			}
		}
	}
	analysis.ht_global_var = util.ht_sp_new(.Duplicate, nil, rz_analysis_var_global_free)
	analysis.hash = hash.rz_hash_new()
	analysis.debug_info = rz_analysis_debug_info_new()
	analysis.cmpval = max(u64)
	analysis.lea_jmptbl_ip = max(u64)
	analysis.ht_virtual_xrefs = util.ht_sp_new(.Duplicate, nil, set_free)
	rz_esil_config_init(&analysis.esil_config)
	return analysis
}

@(export)
plugin_fini :: proc "c" (analysis: ^Analysis) {
	plugin := analysis.cur
	if plugin != nil && plugin.fini != nil && !plugin.fini(analysis.plugin_data) {
		util.rz_log(
			"plugin_fini",
			#file,
			#line,
			.Error,
			nil,
			"analysis plugin '%s' failed to terminate.\n",
			plugin.name,
		)
	}
	analysis.plugin_data = nil
}

gadget_cache_free :: proc "contextless" (cache: ^Gadget_Cache) {
	if cache != nil {
		util.rz_rbtree_free(cache.tree, cache.free, nil)
		util.free(cache)
	}
}

@(export)
rz_analysis_free :: proc "c" (analysis: ^Analysis) {
	if analysis == nil {
		return
	}
	plugin_fini(analysis)

	hash.rz_hash_free(analysis.hash)
	rz_analysis_il_vm_cleanup(analysis)
	util.rz_list_free(analysis.fcns)
	util.ht_up_free(analysis.ht_addr_fun)
	util.ht_sp_free(analysis.ht_name_fun)
	util.rz_set_u_free(analysis.visited)
	rz_analysis_hint_storage_fini(analysis)
	util.rz_interval_tree_fini(&analysis.meta)
	util.free(rawptr(analysis.cpu))
	util.free(rawptr(analysis.os))
	util.rz_rbtree_free(analysis.bb_tree, __block_free_rb, nil)
	util.rz_spaces_fini(&analysis.meta_spaces)
	syscall.rz_syscall_free(analysis.syscall)
	rz_platform_target_free(analysis.arch_target)
	rz_platform_target_index_free(analysis.platform_target)
	regs.rz_reg_free(analysis.reg)
	util.ht_up_free(analysis.ht_xrefs_from)
	util.ht_up_free(analysis.ht_xrefs_to)
	util.rz_list_free(analysis.leaddrs)
	types.rz_type_db_free(analysis.typedb)
	util.sdb_free(analysis.sdb)
	rz_analysis_esil_free(analysis.esil)
	util.free(analysis.last_disasm_reg)
	util.rz_list_free(analysis.imports)
	util.rz_str_constpool_fini(&analysis.constpool)
	util.ht_sp_free(analysis.ht_global_var)
	util.ht_up_free(analysis.ht_gadget_semantics)
	for cache in analysis.gadget_cache {
		gadget_cache_free(cache)
	}
	util.ht_sp_free(analysis.plugins)
	rz_analysis_debug_info_free(analysis.debug_info)
	util.ht_sp_free(analysis.ht_virtual_xrefs)
	util.free(rawptr(analysis.sdb_types_path))
	rz_esil_config_fini(&analysis.esil_config)
	util.free(analysis)
}

// Remove the results of the analysis, but keep its configuration.
@(export)
rz_analysis_purge :: proc "c" (analysis: ^Analysis) {
	rz_analysis_hint_clear(analysis)
	util.rz_interval_tree_fini(&analysis.meta)
	util.rz_interval_tree_init(&analysis.meta, meta_item_free)
	types.rz_type_db_purge(analysis.typedb)
	util.sdb_reset(analysis.sdb_classes)
	util.sdb_reset(analysis.sdb_classes_attrs)
	util.sdb_reset(analysis.sdb_cc)
	util.sdb_reset(analysis.sdb_noret)
	util.rz_list_free(analysis.fcns)
	analysis.fcns = util.rz_list_newf(rz_analysis_function_free)
	rz_analysis_purge_imports(analysis)
}

@(export)
rz_analysis_bind :: proc "c" (analysis: ^Analysis, bind: ^Analysis_Bind) {
	if bind != nil {
		bind^ = {analysis, rz_analysis_get_fcn_in, rz_analysis_hint_get}
	}
}

@(export)
rz_analysis_plugin_support_esil :: proc "c" (analysis: ^Analysis) -> c.bool {
	return util.precondition(analysis != nil) && analysis.cur != nil && analysis.cur.esil != 0
}

@(export)
rz_analysis_plugin_is_arch :: proc "c" (analysis: ^Analysis, arch: cstring) -> c.bool {
	if !util.precondition(analysis != nil && !util.str_is_empty(arch)) || analysis.cur == nil {
		return false
	}
	return util.rz_str_cmp(analysis.cur.arch, arch, -1) == 0
}

@(export)
rz_analysis_plugin_current :: proc "c" (analysis: ^Analysis) -> ^Analysis_Plugin {
	return analysis.cur if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_plugin_iterator :: proc "c" (analysis: ^Analysis, iterator: ^util.Iterator) -> c.bool {
	return util.precondition(analysis != nil) && util.ht_sp_as_iter(analysis.plugins, iterator)
}

// The plugin is borrowed. A second one with the same name is ignored.
@(export)
rz_analysis_plugin_add :: proc "c" (analysis: ^Analysis, plugin: ^Analysis_Plugin) -> c.bool {
	if !util.precondition(analysis != nil && plugin != nil) {
		return false
	}
	if !util.ht_sp_insert(analysis.plugins, plugin.name, plugin) {
		util.rz_log(
			"rz_analysis_plugin_add",
			#file,
			#line,
			.Warn,
			nil,
			"Plugin '%s' was already added.\n",
			plugin.name,
		)
	}
	return true
}

@(export)
rz_analysis_plugin_del :: proc "c" (analysis: ^Analysis, plugin: ^Analysis_Plugin) -> c.bool {
	if !util.precondition(analysis != nil && plugin != nil) {
		return false
	}
	if analysis.cur == plugin {
		plugin_fini(analysis)
		analysis.cur = nil
	}
	return util.ht_sp_delete(analysis.plugins, plugin.name)
}

// The names in the plugins count, not the ones in the table.
@(private = "file")
find_plugin :: proc "contextless" (analysis: ^Analysis, name: cstring) -> ^Analysis_Plugin {
	iterator: util.Iterator
	if !util.ht_sp_as_iter(analysis.plugins, &iterator) {
		return nil
	}
	defer util.rz_iterator_fini(&iterator)
	for {
		element := (^^Analysis_Plugin)(util.rz_iterator_next(&iterator))
		if element == nil {
			return nil
		}
		plugin := element^
		if plugin != nil && plugin.name != nil && util.strcmp(plugin.name, name) == 0 {
			return plugin
		}
	}
}

// Select the plugin called name, whose name is also the initial CPU. The plugin
// stays selected if it cannot be initialized.
@(export)
rz_analysis_use :: proc "c" (analysis: ^Analysis, name: cstring) -> c.bool {
	if !util.precondition(analysis != nil && name != nil) {
		return false
	}
	if analysis.cur != nil && util.strcmp(analysis.cur.name, name) == 0 {
		return true
	}
	plugin := find_plugin(analysis, name)
	if plugin == nil {
		return false
	}
	plugin_fini(analysis)
	analysis.cur = plugin
	rz_analysis_set_cpu(analysis, name)
	if plugin.init != nil && !plugin.init(&analysis.plugin_data) {
		util.rz_log(
			"rz_analysis_use",
			#file,
			#line,
			.Error,
			nil,
			"analysis plugin '%s' failed to initialize.\n",
			plugin.name,
		)
		return false
	}
	rz_analysis_set_reg_profile(analysis)
	if analysis.il_vm != nil {
		rz_analysis_il_vm_setup(analysis)
	}
	return true
}

// Whether name occurs anywhere in the text of the register profile.
@(export)
rz_analysis_is_reg_in_profile :: proc "c" (analysis: ^Analysis, name: cstring) -> c.bool {
	if !util.precondition(analysis != nil && name != nil) {
		return false
	}
	profile := rz_analysis_get_reg_profile(analysis)
	if profile == nil {
		return false
	}
	defer util.free(rawptr(profile))
	return libc.strstr(profile, name) != nil
}

@(export)
rz_analysis_set_reg_profile :: proc "c" (analysis: ^Analysis) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	profile := rz_analysis_get_reg_profile(analysis)
	if profile == nil {
		return false
	}
	regs.rz_reg_set_profile_string(analysis.reg, profile)
	util.free(rawptr(profile))
	return true
}

// Returns a string which the caller frees, or nil.
@(export)
rz_analysis_get_reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	if !util.precondition(analysis != nil) || analysis.cur == nil || analysis.cur.get_reg_profile == nil {
		return nil
	}
	return analysis.cur.get_reg_profile(analysis)
}

@(private = "file")
set_os :: proc "contextless" (analysis: ^Analysis, name: cstring) {
	os := name if !util.str_is_empty(name) else syscall.SYSTEM_NAME
	if analysis.os != nil && util.strcmp(analysis.os, os) == 0 {
		return
	}
	copy := util.rz_str_dup(os)
	util.free(rawptr(analysis.os))
	analysis.os = copy
	types.rz_type_db_set_os(analysis.typedb, analysis.os)
	types.rz_type_db_reload(analysis.typedb, analysis.sdb_types_path)
}

// An empty os stands for the one Rizin runs on, an empty arch and bits < 1 for the
// current values.
@(export)
rz_analysis_set_triplet :: proc "c" (analysis: ^Analysis, os, arch: cstring, bits: c.int) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	new_arch := arch
	if util.str_is_empty(arch) {
		new_arch = analysis.cur.arch if analysis.cur != nil else syscall.SYSTEM_ARCH
	}
	new_bits := bits if bits >= 1 else analysis.bits
	set_os(analysis, os)
	rz_analysis_set_bits(analysis, new_bits)
	return rz_analysis_use(analysis, new_arch)
}

@(export)
rz_analysis_set_os :: proc "c" (analysis: ^Analysis, os: cstring) {
	rz_analysis_set_triplet(analysis, os, nil, -1)
}

@(private = "file")
is_switching_arm_and_thumb :: proc "contextless" (analysis: ^Analysis, bits: c.int) -> bool {
	if analysis.cpu == nil || util.strcmp(analysis.cpu, "arm") != 0 {
		return false
	}
	return (analysis.bits == 16 && bits == 32) || (analysis.bits == 32 && bits == 16)
}

@(private = "file")
update_pc_align :: proc "contextless" (analysis: ^Analysis) {
	analysis.pcalign = u32(max(1, rz_analysis_archinfo(analysis, .Text_Align)))
}

@(export)
rz_analysis_set_bits :: proc "c" (analysis: ^Analysis, bits: c.int) -> c.bool {
	switch bits {
	case 8, 16, 27, 32, 64:
	case:
		return false
	}
	if analysis.bits == bits {
		return true
	}
	// The types are the same for ARM and Thumb.
	needs_reload := !is_switching_arm_and_thumb(analysis, bits)
	analysis.bits = bits
	update_pc_align(analysis)
	types.rz_type_db_set_bits(analysis.typedb, bits)
	types.rz_type_db_set_address_bits(analysis.typedb, rz_analysis_get_address_bits(analysis))
	if needs_reload {
		types.rz_type_db_reload(analysis.typedb, analysis.sdb_types_path)
	}
	rz_analysis_set_reg_profile(analysis)
	return true
}

// The size of an address in bits. It differs from the bits of the analysis for
// Thumb, which has 16 bits but addresses of 32, and for CPUs like the 6502.
@(export)
rz_analysis_get_address_bits :: proc "c" (analysis: ^Analysis) -> c.int {
	if analysis.cur == nil || analysis.cur.address_bits == nil {
		return analysis.bits
	}
	bits := analysis.cur.address_bits(analysis, analysis.bits)
	return bits if bits > 0 else analysis.bits
}

@(export)
rz_analysis_set_cpu :: proc "c" (analysis: ^Analysis, cpu: cstring) {
	if util.rz_str_cmp(cpu, analysis.cpu, -1) == 0 {
		return
	}
	util.free(rawptr(analysis.cpu))
	analysis.cpu = util.rz_str_dup(cpu)
	update_pc_align(analysis)
	rz_analysis_set_reg_profile(analysis)
	if util.rz_str_cmp(cpu, analysis.typedb.target.cpu, -1) == 0 {
		return
	}
	types.rz_type_db_set_cpu(analysis.typedb, cpu)
	types.rz_type_db_reload(analysis.typedb, analysis.sdb_types_path)
}

@(export)
rz_analysis_is_cpu :: proc "c" (analysis: ^Analysis, cpu: cstring) -> c.bool {
	return util.precondition(analysis != nil) && cpu != nil && util.rz_str_cmp(cpu, analysis.cpu, -1) == 0
}

@(export)
rz_analysis_set_big_endian :: proc "c" (analysis: ^Analysis, big_endian: c.int) -> c.int {
	analysis.big_endian = big_endian
	if analysis.reg != nil {
		analysis.reg.big_endian = big_endian != 0
	}
	types.rz_type_db_set_endian(analysis.typedb, big_endian != 0)
	return 1
}

// Returns a negative number if the answer is not known.
@(export)
rz_analysis_archinfo :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	if !util.precondition(analysis != nil && query < .Enum_Size) {
		return -1
	}
	is_known := analysis.cur != nil && analysis.cur.archinfo != nil
	value := analysis.cur.archinfo(analysis, query) if is_known else -1
	#partial switch query {
	case .Text_Align, .Data_Align, .Min_Op_Size:
		return max(value, 1)
	case .Can_Use_Pointers:
		return value if value >= 0 else 1
	}
	return value
}

// Returns a list of ^search.Keyword which the caller frees, or nil.
@(export)
rz_analysis_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	if analysis.cur == nil || analysis.cur.preludes == nil {
		return nil
	}
	return analysis.cur.preludes(analysis)
}

@(private = "file")
find_import :: proc "contextless" (analysis: ^Analysis, name: cstring) -> ^util.List_Node {
	if analysis.imports == nil {
		return nil
	}
	for node := analysis.imports.head; node != nil; node = node.next {
		if util.strcmp(cstring(node.val), name) == 0 {
			return node
		}
	}
	return nil
}

@(export)
rz_analysis_add_import :: proc "c" (analysis: ^Analysis, name: cstring) {
	if find_import(analysis, name) != nil {
		return
	}
	copy := util.rz_str_dup(name)
	if copy != nil {
		util.rz_list_push(analysis.imports, rawptr(copy))
	}
}

@(export)
rz_analysis_remove_import :: proc "c" (analysis: ^Analysis, name: cstring) {
	node := find_import(analysis, name)
	if node != nil {
		util.rz_list_delete(analysis.imports, node)
	}
}

@(export)
rz_analysis_purge_imports :: proc "c" (analysis: ^Analysis) {
	util.rz_list_purge(analysis.imports)
}
