// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the classes of vtables without RTTI. A constructor refers to the vtable
// of its class, so a vtable belongs to the class with the closest known method in
// the callers of the code which refers to it.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_xrefs_get_to :: proc(analysis: ^Analysis, addr: u64) -> ^util.List ---
	rz_analysis_get_fcn_in :: proc(analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function ---
	rz_analysis_class_get_all :: proc(analysis: ^Analysis, sorted: c.bool) -> ^util.Pointer_Vector ---
	rz_analysis_class_method_get_all :: proc(analysis: ^Analysis, class_name: cstring) -> ^util.Vector ---
}

// Callers which are further away most likely use the class only.
@(private = "file")
DEPTH_MAX :: 5

@(private = "file")
Search :: struct {
	analysis:  ^Analysis,
	// Name of a function => name of the class with this method
	classes:   ^util.HtSS,
	vtable:    ^Vtable_Info,
	// Functions whose references are or will be followed. Following them for each
	// of their references would take exponential time.
	seen:      ^util.Integer_Set,
	// Of u64, the addresses whose references are followed next
	addresses: util.Vector,
}

@(private = "file")
add_methods :: proc "contextless" (analysis: ^Analysis, classes: ^util.HtSS) {
	names := rz_analysis_class_get_all(analysis, false)
	for pair in binary.elements(names, util.SdbKv) {
		methods := rz_analysis_class_method_get_all(analysis, pair.key)
		if methods == nil {
			continue
		}
		for method in binary.vector_elements(methods, Analysis_Method) {
			function := rz_analysis_get_fcn_in(analysis, method.addr, FCN_TYPE_ROOT)
			if function == nil {
				function = rz_analysis_get_fcn_in(analysis, method.addr, FCN_TYPE_NULL)
			}
			if function == nil || function.name == nil || util.ht_ss_find(classes, function.name, nil) != nil {
				continue
			}
			util.ht_ss_insert(classes, function.name, pair.key)
		}
		util.rz_vector_free(methods)
	}
	util.rz_pvector_free(names)
}

// Follows the references to an address. Returns whether a method is among the
// functions which have them.
@(private = "file")
follow :: proc "contextless" (search: ^Search, addr: u64, callers: ^util.Vector) -> bool {
	xrefs := rz_analysis_xrefs_get_to(search.analysis, addr)
	if xrefs == nil {
		return false
	}
	defer util.rz_list_free(xrefs)
	is_found := false
	for node := xrefs.head; node != nil; node = node.next {
		function := rz_analysis_get_fcn_in(search.analysis, (^Xref)(node.val).from, 0)
		if function == nil {
			continue
		}
		if !util.rz_set_u_contains(search.seen, function.addr) {
			util.rz_set_u_add(search.seen, function.addr)
			util.rz_vector_push(callers, &function.addr)
		}
		if function.name == nil {
			continue
		}
		class_name := util.ht_ss_find(search.classes, function.name, nil)
		if class_name == nil {
			continue
		}
		is_found = true
		rtti_add_vtable_methods(search.analysis, class_name, search.vtable)
		rtti_add_vtable(search.analysis, class_name, search.vtable.saddr, 0, 0)
	}
	return is_found
}

@(private = "file")
find_class :: proc "contextless" (analysis: ^Analysis, classes: ^util.HtSS, vtable: ^Vtable_Info) {
	search := Search {
		analysis = analysis,
		classes  = classes,
		vtable   = vtable,
		seen     = util.rz_set_u_new(),
	}
	util.rz_vector_init(&search.addresses, size_of(u64), nil, nil)
	util.rz_vector_push(&search.addresses, &vtable.saddr)
	for depth := 0; depth < DEPTH_MAX && search.addresses.len != 0 && search.seen != nil; depth += 1 {
		callers: util.Vector
		util.rz_vector_init(&callers, size_of(u64), nil, nil)
		is_found := false
		for addr in binary.vector_elements(&search.addresses, u64) {
			is_found |= follow(&search, addr, &callers)
		}
		util.rz_vector_fini(&search.addresses)
		search.addresses = callers
		if is_found {
			break
		}
	}
	util.rz_vector_fini(&search.addresses)
	util.rz_set_u_free(search.seen)
}

@(export)
rz_analysis_no_rtti_analysis :: proc "c" (vt: ^Vtable_Context, vtables: ^util.List) {
	classes := util.ht_ss_new(.Duplicate, .Duplicate)
	if classes == nil {
		return
	}
	add_methods(vt.analysis, classes)
	for node := vtables.head if vtables != nil else nil; node != nil; node = node.next {
		find_class(vt.analysis, classes, (^Vtable_Info)(node.val))
	}
	util.ht_ss_free(classes)
}
