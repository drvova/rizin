// SPDX-FileCopyrightText: 2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Tables of the virtual methods of classes. Their content is "addr,offset,size".
package rz_arch

import "core:c"
import util "rz:util/odin"

// Free the members.
@(export)
rz_analysis_class_vtable_fini :: proc "c" (vtable: ^Class_Vtable) {
	util.free(rawptr(vtable.id))
}

@(private = "file")
finalize :: proc "c" (element, _: rawptr) {
	rz_analysis_class_vtable_fini((^Class_Vtable)(element))
}

// The id is owned by the caller. The vtable is undefined after an error.
@(export)
rz_analysis_class_vtable_get :: proc "c" (
	analysis: ^Analysis,
	class_name, vtable_id: cstring,
	vtable: ^Class_Vtable,
) -> Analysis_Class_Err {
	content := class_attr_get(analysis, class_name, .Vtable, vtable_id)
	if content == nil {
		return .Nonexistent_Attr
	}
	defer util.free(rawptr(content))
	rest := ([^]u8)(content)
	addr, _ := class_next_element(&rest)
	vtable.addr = util.rz_num_math_ut64(nil, addr)
	offset, has_offset := class_next_element(&rest)
	if !has_offset {
		return .Other
	}
	vtable.offset = util.rz_num_math_ut64(nil, offset)
	size, has_size := class_next_element(&rest)
	vtable.size = util.rz_num_get(nil, size) if has_size else 0
	vtable.id = class_sanitize(vtable_id)
	return .Success
}

// Returns an owned vector of Class_Vtable.
@(export)
rz_analysis_class_vtable_get_all :: proc "c" (analysis: ^Analysis, class_name: cstring) -> ^util.Vector {
	if util.str_is_empty(class_name) {
		return nil
	}
	vector := util.rz_vector_new(size_of(Class_Vtable), finalize, nil)
	if vector == nil {
		return nil
	}
	ids := class_attr_ids(analysis, class_name, .Vtable)
	util.rz_vector_reserve(vector, c.size_t(util.sdb_alen(ids)))
	rest := ([^]u8)(ids)
	for id in class_next_element(&rest) {
		vtable: Class_Vtable = ---
		if rz_analysis_class_vtable_get(analysis, class_name, id, &vtable) == .Success {
			util.rz_vector_push(vector, &vtable)
		}
	}
	util.free(rawptr(ids))
	return vector
}

@(private = "file")
has_vtable_at :: proc "contextless" (analysis: ^Analysis, class_name: cstring, addr: u64) -> bool {
	vtables := rz_analysis_class_vtable_get_all(analysis, class_name)
	if vtables == nil {
		return false
	}
	defer util.rz_vector_free(vtables)
	for vtable in ([^]Class_Vtable)(vtables.a)[:vtables.len] {
		if vtable.addr == addr {
			return true
		}
	}
	return false
}

// Fails if the class already has a vtable at the address. The id becomes a new one
// if it is nil. Only then the flag is set.
@(export)
rz_analysis_class_vtable_set :: proc "c" (
	analysis: ^Analysis,
	class_name: cstring,
	vtable: ^Class_Vtable,
) -> (
	err: Analysis_Class_Err,
) {
	if has_vtable_at(analysis, class_name, vtable.addr) {
		return .Other
	}
	content := util.rz_str_newf("0x%llx,%llu,%llu", vtable.addr, vtable.offset, vtable.size)
	if content == nil {
		return .Other
	}
	defer util.free(rawptr(content))
	if vtable.id != nil {
		return class_attr_set(analysis, class_name, .Vtable, vtable.id, content)
	}
	vtable.id, err = class_attr_add(analysis, class_name, .Vtable, content)
	if err == .Success {
		class_flag_set(analysis, class_flag_name(.Vtable, class_name, vtable.id), vtable.addr, u32(vtable.size))
	}
	return
}

// Only rename and delete the flags of the vtables. The names must be sanitized.
class_vtable_rename_class :: proc "contextless" (analysis: ^Analysis, old_class, new_class: cstring) {
	ids := class_attr_ids(analysis, old_class, .Vtable)
	rest := ([^]u8)(ids)
	for id in class_next_element(&rest) {
		class_flag_rename(
			analysis,
			class_flag_name(.Vtable, old_class, id),
			class_flag_name(.Vtable, new_class, id),
		)
	}
	util.free(rawptr(ids))
}

class_vtable_delete_class :: proc "contextless" (analysis: ^Analysis, class_name: cstring) {
	ids := class_attr_ids(analysis, class_name, .Vtable)
	rest := ([^]u8)(ids)
	for id in class_next_element(&rest) {
		class_flag_unset(analysis, class_flag_name(.Vtable, class_name, id))
	}
	util.free(rawptr(ids))
}

@(export)
rz_analysis_class_vtable_delete :: proc "c" (
	analysis: ^Analysis,
	class_name, vtable_id: cstring,
) -> Analysis_Class_Err {
	err := class_attr_delete(analysis, class_name, .Vtable, vtable_id)
	if err == .Success {
		class_flag_unset(analysis, class_flag_name(.Vtable, class_name, vtable_id))
	}
	return err
}
