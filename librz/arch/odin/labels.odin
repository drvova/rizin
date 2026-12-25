// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Labels of a function. There is at most one at an address, and each name is unique.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Returns max(u64) if there is no such label.
@(export)
rz_analysis_function_get_label :: proc "c" (fcn: ^Analysis_Function, name: cstring) -> u64 {
	if !util.precondition(fcn != nil) {
		return max(u64)
	}
	addr := (^u64)(util.ht_sp_find(fcn.label_addrs, name, nil))
	return addr^ if addr != nil else max(u64)
}

// Returns the name, which the function owns, or nil.
@(export)
rz_analysis_function_get_label_at :: proc "c" (fcn: ^Analysis_Function, addr: u64) -> cstring {
	if !util.precondition(fcn != nil) {
		return nil
	}
	return cstring(util.ht_up_find(fcn.labels, addr, nil))
}

@(export)
rz_analysis_function_set_label :: proc "c" (fcn: ^Analysis_Function, name: cstring, addr: u64) -> c.bool {
	if !util.precondition(fcn != nil && name != nil) || util.ht_sp_find(fcn.label_addrs, name, nil) != nil {
		return false
	}
	copy := util.rz_str_dup(name)
	if !util.ht_up_insert(fcn.labels, addr, rawptr(copy)) {
		util.free(rawptr(copy))
		return false
	}
	value := (^u64)(util.malloc(size_of(u64)))
	if value != nil {
		value^ = addr
	}
	util.ht_sp_insert(fcn.label_addrs, name, value)
	return true
}

@(export)
rz_analysis_function_delete_label :: proc "c" (fcn: ^Analysis_Function, name: cstring) -> c.bool {
	if !util.precondition(fcn != nil && name != nil) {
		return false
	}
	value := (^u64)(util.ht_sp_find(fcn.label_addrs, name, nil))
	if value == nil {
		return false
	}
	// name may be the string owned by labels, so that entry goes last.
	addr := value^
	util.ht_sp_delete(fcn.label_addrs, name)
	util.ht_up_delete(fcn.labels, addr)
	return true
}

@(export)
rz_analysis_function_delete_label_at :: proc "c" (fcn: ^Analysis_Function, addr: u64) -> c.bool {
	if !util.precondition(fcn != nil) {
		return false
	}
	name := cstring(util.ht_up_find(fcn.labels, addr, nil))
	if name == nil {
		return false
	}
	util.ht_sp_delete(fcn.label_addrs, name)
	util.ht_up_delete(fcn.labels, addr)
	return true
}
