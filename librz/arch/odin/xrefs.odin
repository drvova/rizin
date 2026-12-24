// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 defragger <rlaemmert@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Cross references between addresses. There is at most one between two of them.
//
// Each one is in two tables of tables, which are indexed by its source and target,
// and by its target and source. The latter owns it.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_block_get_op_offset :: proc(block: ^Analysis_Block, index: c.size_t) -> u16 ---
}

@(private = "file")
free_table :: proc "c" (table: rawptr) {
	util.ht_up_free((^util.HtUP)(table))
}

@(export)
rz_analysis_xref_list_new :: proc "c" () -> ^util.List {
	return util.rz_list_newf(util.free)
}

@(private = "file")
append_copy :: proc "c" (list: rawptr, _: u64, xref: rawptr) -> c.bool {
	copy := (^Xref)(util.malloc(size_of(Xref)))
	if copy == nil {
		return false
	}
	copy^ = (^Xref)(xref)^
	util.rz_list_append((^util.List)(list), copy)
	return true
}

@(private = "file")
append_copies :: proc "c" (list: rawptr, _: u64, table: rawptr) -> c.bool {
	util.ht_up_foreach((^util.HtUP)(table), append_copy, list)
	return true
}

// max(u64) selects the references of all addresses.
// Hot path: called for each instruction of a function.
@(private = "file")
append_at :: proc "contextless" (list: ^util.List, tables: ^util.HtUP, addr: u64) {
	if addr == max(u64) {
		util.ht_up_foreach(tables, append_copies, list)
	} else if table := (^util.HtUP)(util.ht_up_find(tables, addr, nil)); table != nil {
		util.ht_up_foreach(table, append_copy, list)
	}
}

@(private = "file")
compare_xrefs :: proc "c" (a, b, _: rawptr) -> c.int {
	x, y := (^Xref)(a), (^Xref)(b)
	if x.from != y.from {
		return -1 if x.from < y.from else 1
	}
	if x.to != y.to {
		return -1 if x.to < y.to else 1
	}
	return 0
}

@(private = "file")
sort_xrefs :: proc "contextless" (list: ^util.List) {
	util.rz_list_sort(list, compare_xrefs, nil)
}

// Set tables[outer][inner]. The inner tables release their elements with release.
@(private = "file")
set_entry :: proc "contextless" (
	tables: ^util.HtUP,
	outer, inner: u64,
	xref: ^Xref,
	release: proc "c" (_: rawptr),
) -> bool {
	table := (^util.HtUP)(util.ht_up_find(tables, outer, nil))
	if table == nil {
		table = util.ht_up_new(nil, release)
		if table == nil {
			return false
		}
		if !util.ht_up_insert(tables, outer, table) {
			util.ht_up_free(table)
			return false
		}
	}
	return bool(util.ht_up_update(table, inner, xref))
}

// Same as rz_analysis_xrefs_set(), but the addresses do not have to be mapped,
// because a project is loaded before its files are.
xrefs_set_raw :: proc "contextless" (analysis: ^Analysis, from, to: u64, type: Xref_Type) -> bool {
	if analysis == nil || from == to {
		return false
	}
	xref := (^Xref)(util.malloc(size_of(Xref)))
	if xref == nil {
		return false
	}
	xref^ = {from, to, type}
	if !set_entry(analysis.ht_xrefs_from, from, to, xref, nil) {
		util.free(xref)
		return false
	}
	if !set_entry(analysis.ht_xrefs_to, to, from, xref, util.free) {
		rz_analysis_xrefs_deln(analysis, from, to, type)
		util.free(xref)
		return false
	}
	return true
}

@(export)
rz_analysis_xrefs_set :: proc "c" (analysis: ^Analysis, from, to: u64, type: Xref_Type) -> c.bool {
	if analysis == nil || from == to {
		return false
	}
	if iob := &analysis.iob; iob.is_valid_offset != nil {
		if !iob.is_valid_offset(iob.io, from, 0) || !iob.is_valid_offset(iob.io, to, 0) {
			return false
		}
	}
	return c.bool(xrefs_set_raw(analysis, from, to, type))
}

// The type does not matter. Returns true if there was no such reference, too.
@(export)
rz_analysis_xrefs_deln :: proc "c" (analysis: ^Analysis, from, to: u64, _: Xref_Type) -> c.bool {
	if analysis == nil {
		return false
	}
	if table := (^util.HtUP)(util.ht_up_find(analysis.ht_xrefs_from, from, nil)); table != nil {
		util.ht_up_delete(table, to)
	}
	if table := (^util.HtUP)(util.ht_up_find(analysis.ht_xrefs_to, to, nil)); table != nil {
		util.ht_up_delete(table, from)
	}
	return true
}

@(export)
rz_analysis_xref_del :: proc "c" (analysis: ^Analysis, from, to: u64) -> c.bool {
	return rz_analysis_xrefs_deln(analysis, from, to, .Null)
}

// Returns the sorted references, or nil if there are none.
@(private = "file")
list_at :: proc "contextless" (tables: ^util.HtUP, addr: u64) -> ^util.List {
	list := rz_analysis_xref_list_new()
	if list == nil {
		return nil
	}
	append_at(list, tables, addr)
	if list.length == 0 {
		util.rz_list_free(list)
		return nil
	}
	sort_xrefs(list)
	return list
}

@(export)
rz_analysis_xrefs_get_to :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.List {
	return list_at(analysis.ht_xrefs_to, addr)
}

@(export)
rz_analysis_xrefs_get_from :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.List {
	return list_at(analysis.ht_xrefs_from, addr)
}

@(export)
rz_analysis_xrefs_list :: proc "c" (analysis: ^Analysis) -> ^util.List {
	if !util.precondition(analysis != nil) {
		return nil
	}
	list := rz_analysis_xref_list_new()
	if list != nil {
		util.ht_up_foreach(analysis.ht_xrefs_from, append_copies, list)
		sort_xrefs(list)
	}
	return list
}

@(export)
rz_analysis_xrefs_type_tostring :: proc "c" (type: Xref_Type) -> cstring {
	switch type {
	case .Code:
		return "CODE"
	case .Call:
		return "CALL"
	case .Data:
		return "DATA"
	case .String:
		return "STRING"
	case .Mem_Write:
		return "MEM_WRITE"
	case .Null:
	}
	return "UNKNOWN"
}

@(export)
rz_analysis_xrefs_type :: proc "c" (char: i8) -> Xref_Type {
	switch char {
	case 'c', 'C', 'd', 's', 'w':
		return Xref_Type(char)
	}
	return .Null
}

@(export)
rz_analysis_xrefs_init :: proc "c" (analysis: ^Analysis) -> c.bool {
	util.ht_up_free(analysis.ht_xrefs_from)
	util.ht_up_free(analysis.ht_xrefs_to)
	analysis.ht_xrefs_from = util.ht_up_new(nil, free_table)
	analysis.ht_xrefs_to = util.ht_up_new(nil, free_table)
	if analysis.ht_xrefs_from == nil || analysis.ht_xrefs_to == nil {
		util.ht_up_free(analysis.ht_xrefs_from)
		util.ht_up_free(analysis.ht_xrefs_to)
		analysis.ht_xrefs_from = nil
		analysis.ht_xrefs_to = nil
		return false
	}
	return true
}

@(private = "file")
add_size :: proc "c" (sum: rawptr, _: u64, table: rawptr) -> c.bool {
	(^u64)(sum)^ += u64(util.ht_up_size((^util.HtUP)(table)))
	return true
}

@(export)
rz_analysis_xrefs_count :: proc "c" (analysis: ^Analysis) -> (count: u64) {
	util.ht_up_foreach(analysis.ht_xrefs_to, add_size, &count)
	return
}

@(private = "file")
list_of_function :: proc "contextless" (function: ^Analysis_Function, tables: ^util.HtUP) -> ^util.List {
	list := rz_analysis_xref_list_new()
	if list == nil {
		return nil
	}
	for pointer in util.pointers(function.bbs) {
		block := (^Analysis_Block)(pointer)
		for i in 0 ..< block.ninstr {
			append_at(list, tables, block.addr + u64(rz_analysis_block_get_op_offset(block, c.size_t(i))))
		}
	}
	sort_xrefs(list)
	return list
}

// The references of all instructions of the function.
@(export)
rz_analysis_function_get_xrefs_from :: proc "c" (function: ^Analysis_Function) -> ^util.List {
	if !util.precondition(function != nil) {
		return nil
	}
	return list_of_function(function, function.analysis.ht_xrefs_from)
}

@(export)
rz_analysis_function_get_xrefs_to :: proc "c" (function: ^Analysis_Function) -> ^util.List {
	if !util.precondition(function != nil) {
		return nil
	}
	return list_of_function(function, function.analysis.ht_xrefs_to)
}

@(export)
rz_analysis_ref_type_tostring :: proc "c" (type: Xref_Type) -> cstring {
	switch type {
	case .Null:
		return "null"
	case .Code:
		return "code"
	case .Call:
		return "call"
	case .Data:
		return "data"
	case .String:
		return "string"
	case .Mem_Write:
		return "write"
	}
	return "unknown"
}
