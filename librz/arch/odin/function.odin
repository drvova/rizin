// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions: their life cycle, the tables of all functions of an analysis, and the
// blocks which they consist of.
package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

// The blocks of the function.
fcn_blocks :: #force_inline proc "contextless" (function: ^Analysis_Function) -> []rawptr {
	return util.pointers(function.bbs) if function.bbs != nil else nil
}

@(private = "file")
collect_functions :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	if block.fcns == nil {
		return true
	}
	list := (^util.List)(user)
	for node := block.fcns.head; node != nil; node = node.next {
		if !util.rz_list_contains(list, node.val) {
			util.rz_list_push(list, node.val)
		}
	}
	return true
}

// Returns all functions with a block which contains the address. The caller frees
// only the list.
@(export)
rz_analysis_get_functions_in :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.List {
	list := util.rz_list_new()
	if list != nil {
		rz_analysis_blocks_foreach_in(analysis, addr, collect_functions, list)
	}
	return list
}

@(private = "file")
store_first_function :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	if block.fcns != nil && block.fcns.head != nil {
		(^^Analysis_Function)(user)^ = (^Analysis_Function)(block.fcns.head.val)
	}
	return true
}

// Returns the first function of the last block which contains the address, or nil.
@(export)
rz_analysis_first_function_in :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Function {
	if !util.precondition(analysis != nil) {
		return nil
	}
	function: ^Analysis_Function
	rz_analysis_blocks_foreach_in(analysis, addr, store_first_function, &function)
	return function
}

@(private = "file")
free_var :: proc "c" (var: rawptr) {
	rz_analysis_var_free((^Analysis_Var)(var))
}

@(private = "file")
free_vector :: proc "c" (vector: rawptr) {
	util.rz_pvector_free((^util.Pointer_Vector)(vector))
}

// Allocates a function which is not added to the analysis yet.
@(export)
rz_analysis_function_new :: proc "c" (analysis: ^Analysis) -> ^Analysis_Function {
	function := (^Analysis_Function)(util.calloc(1, size_of(Analysis_Function)))
	if function == nil {
		return nil
	}
	function.analysis = analysis
	function.addr = max(u64)
	function.cc = util.rz_str_constpool_get(&analysis.constpool, rz_analysis_cc_default(analysis))
	function.bits = analysis.bits
	function.bbs = util.rz_pvector_new(nil)
	function.has_changed = true
	function.bp_frame = true
	function.meta._min = max(u64)
	util.rz_pvector_init(&function.vars, free_var)
	function.inst_vars = util.ht_up_new(nil, free_vector)
	function.labels = util.ht_up_new(nil, util.free)
	function.label_addrs = util.ht_sp_new(.Duplicate, nil, util.free)
	return function
}

@(export)
rz_analysis_function_free :: proc "c" (value: rawptr) {
	function := (^Analysis_Function)(value)
	if function == nil {
		return
	}
	for element in fcn_blocks(function) {
		block := (^Analysis_Block)(element)
		util.rz_list_delete_val(block.fcns, function)
		rz_analysis_block_unref(block)
	}
	util.rz_pvector_free(function.bbs)

	// Another function can have taken the address or the name.
	analysis := function.analysis
	if util.ht_up_find(analysis.ht_addr_fun, function.addr, nil) == value {
		util.ht_up_delete(analysis.ht_addr_fun, function.addr)
	}
	if function.name != nil && util.ht_sp_find(analysis.ht_name_fun, function.name, nil) == value {
		util.ht_sp_delete(analysis.ht_name_fun, function.name)
	}

	util.rz_pvector_fini(&function.vars)
	util.ht_up_free(function.inst_vars)
	util.ht_up_free(function.labels)
	util.ht_sp_free(function.label_addrs)
	types.rz_type_free(function.ret_type)
	util.free(rawptr(function.name))
	util.rz_list_free(function.imports)
	util.free(function)
}

@(private = "file")
is_name_usable :: proc "contextless" (analysis: ^Analysis, name: cstring, addr: u64) -> bool {
	if addr == max(u64) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid function address (-1) '%s'\n", name)
		return false
	}
	if name == nil {
		util.rz_log(#procedure, #file, #line, .Info, nil, "Empty function name, we must auto generate one\n")
		return false
	}
	return util.ht_sp_find(analysis.ht_name_fun, name, nil) == nil
}

// Adds the function to the analysis, which owns it afterwards. Returns false if its
// name or its address are used already.
@(export)
rz_analysis_add_function :: proc "c" (analysis: ^Analysis, function: ^Analysis_Function) -> c.bool {
	if !util.precondition(analysis != nil && function != nil) {
		return false
	}
	if !is_name_usable(analysis, function.name, function.addr) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Function name '%s' already exists\n", function.name)
		return false
	}
	if rz_analysis_get_function_at(analysis, function.addr) != nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Function '%s' already defined at specified address 0x%08llx\n", function.name, function.addr)
		return false
	}
	if analysis.cb.on_fcn_new != nil {
		analysis.cb.on_fcn_new(analysis, analysis.core, function)
	}
	if analysis.cb.flg_fcn_set != nil {
		analysis.cb.flg_fcn_set(
			analysis.flb.flag,
			function.name,
			function.addr,
			u32(rz_analysis_function_size_from_entry(function)),
		)
	}
	function.is_noreturn = bool(rz_analysis_noreturn_at_addr(analysis, function.addr))
	util.rz_list_append(analysis.fcns, function)
	return(
		util.ht_sp_insert(analysis.ht_name_fun, function.name, function) &&
		util.ht_up_insert(analysis.ht_addr_fun, function.addr, function) \
	)
}

// Creates a function and adds it to the analysis. Without a name, it gets one with
// the configured prefix and its address.
@(export)
rz_analysis_create_function :: proc "c" (
	analysis: ^Analysis,
	name: cstring,
	addr: u64,
	type: c.int,
) -> ^Analysis_Function {
	function := rz_analysis_function_new(analysis)
	if function == nil {
		return nil
	}
	function.addr = addr
	function.type = type
	if name != nil {
		function.name = util.rz_str_dup(name)
	} else {
		prefix: cstring
		if analysis.coreb.cfgGet != nil {
			prefix = analysis.coreb.cfgGet(analysis.coreb.core, "analysis.fcnprefix")
		}
		if util.str_is_empty(prefix) {
			prefix = "fcn"
		}
		function.name = util.rz_str_newf("%s.%08llx", prefix, addr)
	}
	if !rz_analysis_add_function(analysis, function) {
		rz_analysis_function_free(function)
		return nil
	}
	return function
}

// Creates a function, with its address as a suffix of the name if another one has the name:
// different functions can have the same name in debug information. Returns nil if there is one
// at the address already or both names are used.
create_function_with_free_name :: proc "contextless" (
	analysis: ^Analysis,
	name: cstring,
	addr: u64,
	type: c.int,
) -> ^Analysis_Function {
	if util.str_is_empty(name) ||
	   !rz_analysis_function_exists_with_name(analysis, name) ||
	   rz_analysis_get_function_at(analysis, addr) != nil {
		return rz_analysis_create_function(analysis, name, addr, type)
	}
	unique := util.rz_str_newf("%s_%llx", name, addr)
	if unique == nil {
		return nil
	}
	defer util.free(rawptr(unique))
	return rz_analysis_create_function(analysis, unique, addr, type)
}

@(export)
rz_analysis_function_delete :: proc "c" (function: ^Analysis_Function) -> c.bool {
	return util.rz_list_delete_val(function.analysis.fcns, function)
}

@(export)
rz_analysis_function_delete_all :: proc "c" (analysis: ^Analysis) {
	if !util.precondition(analysis != nil) {
		return
	}
	util.rz_list_purge(analysis.fcns)
}

// Deletes all functions with a block which contains the address.
@(export)
rz_analysis_function_delete_address :: proc "c" (analysis: ^Analysis, addr: u64) {
	if !util.precondition(analysis != nil) || analysis.fcns == nil {
		return
	}
	next: ^util.List_Node
	for node := analysis.fcns.head; node != nil; node = next {
		next = node.next
		function := (^Analysis_Function)(node.val)
		if rz_analysis_function_contains(function, addr) {
			rz_analysis_function_delete(function)
		}
	}
}

// Returns the function with its entry at the address, or nil.
@(export)
rz_analysis_get_function_at :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Function {
	return (^Analysis_Function)(util.ht_up_find(analysis.ht_addr_fun, addr, nil))
}

@(export)
rz_analysis_function_list_size :: proc "c" (analysis: ^Analysis) -> c.size_t {
	if !util.precondition(analysis != nil) || analysis.fcns == nil {
		return 0
	}
	return c.size_t(analysis.fcns.length)
}

@(export)
rz_analysis_function_list :: proc "c" (analysis: ^Analysis) -> ^util.List {
	return analysis.fcns if util.precondition(analysis != nil) else nil
}

@(private = "file")
Relocated_Vars :: struct {
	table: ^util.HtUP,
	delta: u64,
}

@(private = "file")
relocate_vars_of_instruction :: proc "c" (user: rawptr, offset: u64, vars: rawptr) -> c.bool {
	relocated := (^Relocated_Vars)(user)
	util.ht_up_insert(relocated.table, offset - relocated.delta, vars)
	return true
}

// Moves the entry of the function, but not its blocks. Returns false if there is
// another function at the address.
@(export)
rz_analysis_function_relocate :: proc "c" (function: ^Analysis_Function, addr: u64) -> c.bool {
	if function.addr == addr {
		return true
	}
	analysis := function.analysis
	if rz_analysis_get_function_at(analysis, addr) != nil {
		return false
	}
	util.ht_up_delete(analysis.ht_addr_fun, function.addr)

	// The accesses of the variables are relative to the entry. Addresses and their
	// differences wrap.
	delta := addr - function.addr
	for element in util.pointers(&function.vars) {
		accesses := &(^Analysis_Var)(element).accesses
		for &access in ([^]Analysis_Var_Access)(accesses.a)[:accesses.len] {
			access.offset = i64(u64(access.offset) - delta)
		}
	}
	relocated := Relocated_Vars {
		table = util.ht_up_new(nil, free_vector),
		delta = delta,
	}
	if relocated.table != nil {
		util.ht_up_foreach(function.inst_vars, relocate_vars_of_instruction, &relocated)
		// The new table owns the vectors now.
		function.inst_vars.options.finalize = nil
		util.ht_up_free(function.inst_vars)
		function.inst_vars = relocated.table
	}

	function.addr = addr
	util.ht_up_insert(analysis.ht_addr_fun, addr, function)
	return true
}

@(export)
rz_analysis_function_add_block :: proc "c" (function: ^Analysis_Function, block: ^Analysis_Block) {
	if util.rz_list_contains(block.fcns, function) {
		return
	}
	util.rz_list_append(block.fcns, function)
	rz_analysis_block_ref(block)
	append_pointer(function.bbs, block)

	if function.meta._min != max(u64) {
		function.meta._max = max(function.meta._max, block.addr + block.size)
		function.meta._min = min(function.meta._min, block.addr)
	}
	analysis := function.analysis
	if analysis.cb.on_fcn_bb_new != nil {
		analysis.cb.on_fcn_bb_new(analysis, analysis.core, function, block)
	}
}

// The block is freed if nothing else refers to it.
@(export)
rz_analysis_function_remove_block :: proc "c" (function: ^Analysis_Function, block: ^Analysis_Block) {
	util.rz_list_delete_val(block.fcns, function)
	if function.meta._min == block.addr || function.meta._max == block.addr + block.size {
		// The range is calculated on demand.
		function.meta._min = max(u64)
	}
	util.rz_pvector_remove_data(function.bbs, block)
	rz_analysis_block_unref(block)
}

// Calculates the range of all blocks if it is unknown, which is a minimum of
// max(u64).
@(private = "file")
ensure_range :: proc "contextless" (function: ^Analysis_Function) {
	if function.meta._min != max(u64) {
		return
	}
	start, end := max(u64), u64(0)
	for element in fcn_blocks(function) {
		block := (^Analysis_Block)(element)
		start = min(start, block.addr)
		end = max(end, block.addr + block.size)
	}
	function.meta._min = start
	function.meta._max = max(u64) if start == max(u64) else end
}

@(export)
rz_analysis_function_linear_size :: proc "c" (function: ^Analysis_Function) -> u64 {
	ensure_range(function)
	return function.meta._max - function.meta._min
}

@(export)
rz_analysis_function_min_addr :: proc "c" (function: ^Analysis_Function) -> u64 {
	ensure_range(function)
	return function.meta._min
}

@(export)
rz_analysis_function_max_addr :: proc "c" (function: ^Analysis_Function) -> u64 {
	ensure_range(function)
	return function.meta._max
}

// The size from the entry to the end of the last block.
@(export)
rz_analysis_function_size_from_entry :: proc "c" (function: ^Analysis_Function) -> u64 {
	ensure_range(function)
	return 0 if function.meta._min == max(u64) else function.meta._max - function.addr
}

// The sum of the sizes of all blocks.
@(export)
rz_analysis_function_realsize :: proc "c" (function: ^Analysis_Function) -> u64 {
	size: u64
	for element in fcn_blocks(function) {
		size += (^Analysis_Block)(element).size
	}
	return size
}

@(private = "file")
is_not_of_function :: proc "c" (block: ^Analysis_Block, function: rawptr) -> c.bool {
	return !util.rz_list_contains(block.fcns, function)
}

// HOT: called for every branch of all functions.
@(export)
rz_analysis_function_contains :: proc "c" (function: ^Analysis_Function, addr: u64) -> c.bool {
	return !rz_analysis_blocks_foreach_in(function.analysis, addr, is_not_of_function, function)
}

@(export)
rz_analysis_function_was_modified :: proc "c" (function: ^Analysis_Function) -> c.bool {
	if !util.precondition(function != nil) {
		return false
	}
	for element in fcn_blocks(function) {
		if rz_analysis_block_was_modified((^Analysis_Block)(element)) {
			return true
		}
	}
	return false
}
