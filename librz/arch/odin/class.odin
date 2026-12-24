// SPDX-FileCopyrightText: 2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Classes of object oriented programs, whose methods, base classes and vtables are
// attributes of them.
//
// sdb_classes has a key for each class. sdb_classes_attrs has these keys, where all
// names and ids only have characters which are valid in a key of an sdb:
//
//	attrtypes.<class>                     the types of the attributes of a class
//	attr.<class>.<type>                   the ids of the attributes of a type
//	attr.<class>.<type>.<id>              the content of an attribute
//	attr.<class>.<type>.<id>.specific     additional content
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_rtti_recover_all :: proc(analysis: ^Analysis) ---
}

// Mirrors RzAnalysisClassAttrType, which is a part of the events.
Class_Attr_Type :: enum c.int {
	Method,
	Vtable,
	Base,
}

// The capacity of a generated id, which C callers may rely on.
CLASS_ID_SIZE :: 16

// Mirrors the events for classes in rz_event.h.
@(private = "file")
Class_Event_Type :: enum c.int {
	New         = 4,
	Del         = 5,
	Rename      = 6,
	Attr_Set    = 7,
	Attr_Del    = 8,
	Attr_Rename = 9,
}

@(private = "file")
Class_Event :: struct {
	name: cstring,
}

@(private = "file")
Class_Rename_Event :: struct {
	old_name, new_name: cstring,
}

@(private = "file")
Attr_Event :: struct {
	class_name: cstring,
	type:       Class_Attr_Type,
	id:         cstring,
}

@(private = "file")
Attr_Set_Event :: struct {
	using attr: Attr_Event,
	content:    cstring,
}

@(private = "file")
Attr_Rename_Event :: struct {
	using attr: Attr_Event,
	new_id:     cstring,
}

@(private = "file")
send :: proc "contextless" (analysis: ^Analysis, type: Class_Event_Type, event: rawptr) {
	if analysis.ev != nil {
		util.rz_event_send(analysis.ev, c.int(type), event)
	}
}

@(private = "file")
type_name :: proc "contextless" (type: Class_Attr_Type) -> cstring {
	switch type {
	case .Method:
		return "method"
	case .Vtable:
		return "vtable"
	case .Base:
		return "base"
	}
	return nil
}

// Returns an owned name or id for the keys, or nil if it is empty.
class_sanitize :: #force_inline proc "contextless" (name: cstring) -> cstring {
	return cstring(util.rz_str_sanitize_sdb_key(name))
}

// The keys are owned.
@(private = "file")
types_key :: proc "contextless" (class_name: cstring) -> cstring {
	return cstring(util.sdb_concatenate("attrtypes.", string(class_name)))
}

@(private = "file")
ids_key :: proc "contextless" (class_name, type: cstring) -> cstring {
	return cstring(util.sdb_concatenate("attr.", string(class_name), ".", string(type)))
}

@(private = "file")
content_key :: proc "contextless" (class_name, type, id: cstring) -> cstring {
	return cstring(util.sdb_concatenate("attr.", string(class_name), ".", string(type), ".", string(id)))
}

@(private = "file")
specific_key :: proc "contextless" (class_name, type, id: cstring) -> cstring {
	return cstring(util.sdb_concatenate("attr.", string(class_name), ".", string(type), ".", string(id), ".specific"))
}

// Take the next element from an array of an sdb and terminate it.
class_next_element :: proc "contextless" (rest: ^[^]u8) -> (element: cstring, ok: bool) {
	if rest^ == nil {
		return nil, false
	}
	return cstring(util.sdb_anext(rest^, rest)), true
}

@(private = "file")
rename_key :: proc "contextless" (db: ^util.Sdb, old, new: cstring) -> bool {
	content := util.sdb_get(db, old)
	if content == nil {
		return false
	}
	util.sdb_remove(db, old)
	util.sdb_set(db, new, content)
	util.free(rawptr(content))
	return true
}

// Same as rename_key(), and frees the keys.
@(private = "file")
rename_attr_key :: proc "contextless" (analysis: ^Analysis, old, new: cstring) {
	if old != nil && new != nil {
		rename_key(analysis.sdb_classes_attrs, old, new)
	}
	util.free(rawptr(old))
	util.free(rawptr(new))
}

@(private = "file")
remove_attr_key :: proc "contextless" (analysis: ^Analysis, key: cstring) {
	if key != nil {
		util.sdb_remove(analysis.sdb_classes_attrs, key)
		util.free(rawptr(key))
	}
}

@(private = "file")
get_attr_key :: proc "contextless" (analysis: ^Analysis, key: cstring) -> cstring {
	if key == nil {
		return nil
	}
	value := util.sdb_get(analysis.sdb_classes_attrs, key)
	util.free(rawptr(key))
	return value
}

@(export)
rz_analysis_class_recover_from_rzbin :: proc "c" (analysis: ^Analysis) {
	util.rz_interrupt_break_push(analysis.intr, nil, nil)
	if object := binary.rz_bin_cur_object(analysis.binb.bin); object != nil {
		if classes := binary.rz_bin_object_get_classes(object); classes != nil {
			for pointer in util.pointers(classes) {
				if util.rz_interrupt_is_breaked(analysis.intr) {
					break
				}
				class := (^binary.Bin_Class)(pointer)
				if rz_analysis_class_exists(analysis, class.name) {
					continue
				}
				rz_analysis_class_create(analysis, class.name)
				if class.methods != nil {
					rz_analysis_class_method_recover(analysis, class, class.methods)
				}
			}
		}
	}
	util.rz_interrupt_break_pop(analysis.intr)
}

@(export)
rz_analysis_class_create :: proc "c" (analysis: ^Analysis, name: cstring) -> Analysis_Class_Err {
	key := class_sanitize(name)
	if key == nil {
		return .Other
	}
	err := Analysis_Class_Err.Clash
	if !util.sdb_exists(analysis.sdb_classes, key) {
		err = .Success
		util.sdb_set(analysis.sdb_classes, key, "c")
		send(analysis, .New, &Class_Event{key})
	}
	util.free(rawptr(key))
	return err
}

@(private = "file")
delete_attrs :: proc "contextless" (analysis: ^Analysis, class_name: cstring) {
	types := get_attr_key(analysis, types_key(class_name))
	rest_types := ([^]u8)(types)
	for type in class_next_element(&rest_types) {
		ids := get_ids(analysis, class_name, type)
		remove_attr_key(analysis, ids_key(class_name, type))
		rest_ids := ([^]u8)(ids)
		for id in class_next_element(&rest_ids) {
			remove_attr_key(analysis, content_key(class_name, type, id))
			remove_attr_key(analysis, specific_key(class_name, type, id))
		}
		util.free(rawptr(ids))
	}
	util.free(rawptr(types))
	remove_attr_key(analysis, types_key(class_name))
}

@(private = "file")
get_ids :: #force_inline proc "contextless" (analysis: ^Analysis, class_name, type: cstring) -> cstring {
	return get_attr_key(analysis, ids_key(class_name, type))
}

@(export)
rz_analysis_class_delete :: proc "c" (analysis: ^Analysis, name: cstring) {
	class_name := class_sanitize(name)
	if class_name == nil {
		return
	}
	class_base_delete_class(analysis, class_name)
	class_method_delete_class(analysis, class_name)
	class_vtable_delete_class(analysis, class_name)
	if util.sdb_remove(analysis.sdb_classes, class_name) {
		delete_attrs(analysis, class_name)
		send(analysis, .Del, &Class_Event{class_name})
	}
	util.free(rawptr(class_name))
}

// The name must be sanitized.
class_exists_raw :: #force_inline proc "contextless" (analysis: ^Analysis, name: cstring) -> bool {
	return bool(util.sdb_exists(analysis.sdb_classes, name))
}

@(export)
rz_analysis_class_exists :: proc "c" (analysis: ^Analysis, name: cstring) -> c.bool {
	class_name := class_sanitize(name)
	if class_name == nil {
		return false
	}
	exists := class_exists_raw(analysis, class_name)
	util.free(rawptr(class_name))
	return c.bool(exists)
}

// Returns an owned vector of ^util.SdbKv, whose keys are the classes.
@(export)
rz_analysis_class_get_all :: proc "c" (analysis: ^Analysis, sorted: c.bool) -> ^util.Pointer_Vector {
	return util.sdb_get_items(analysis.sdb_classes, sorted)
}

@(export)
rz_analysis_class_foreach :: proc "c" (analysis: ^Analysis, callback: Sdb_Foreach, user: rawptr) {
	util.sdb_foreach(analysis.sdb_classes, callback, user)
}

@(private = "file")
rename_attrs :: proc "contextless" (analysis: ^Analysis, old, new: cstring) {
	types := get_attr_key(analysis, types_key(old))
	rest_types := ([^]u8)(types)
	for type in class_next_element(&rest_types) {
		ids := get_ids(analysis, old, type)
		rest_ids := ([^]u8)(ids)
		for id in class_next_element(&rest_ids) {
			rename_attr_key(analysis, content_key(old, type, id), content_key(new, type, id))
		}
		util.free(rawptr(ids))
		rename_attr_key(analysis, ids_key(old, type), ids_key(new, type))
	}
	util.free(rawptr(types))
	rename_attr_key(analysis, types_key(old), types_key(new))
}

@(export)
rz_analysis_class_rename :: proc "c" (analysis: ^Analysis, old_name, new_name: cstring) -> Analysis_Class_Err {
	if rz_analysis_class_exists(analysis, new_name) {
		return .Clash
	}
	old, new := class_sanitize(old_name), class_sanitize(new_name)
	defer {
		util.free(rawptr(old))
		util.free(rawptr(new))
	}
	if old == nil || new == nil {
		return .Other
	}
	class_base_rename_class(analysis, old, new)
	class_method_rename_class(analysis, old, new)
	class_vtable_rename_class(analysis, old, new)
	if !rename_key(analysis.sdb_classes, old, new) {
		return .Nonexistent_Class
	}
	rename_attrs(analysis, old, new)
	send(analysis, .Rename, &Class_Rename_Event{old, new})
	return .Success
}

// The names and ids of the following functions do not have to be sanitized.

// Returns the owned content, or nil if there is no such attribute.
class_attr_get :: proc "contextless" (
	analysis: ^Analysis,
	class_name: cstring,
	type: Class_Attr_Type,
	id: cstring,
) -> cstring {
	class_key, id_key := class_sanitize(class_name), class_sanitize(id)
	content: cstring
	if class_key != nil && id_key != nil {
		content = get_attr_key(analysis, content_key(class_key, type_name(type), id_key))
	}
	util.free(rawptr(class_key))
	util.free(rawptr(id_key))
	return content
}

// Returns the owned array of the ids, or nil if there are none.
class_attr_ids :: proc "contextless" (analysis: ^Analysis, class_name: cstring, type: Class_Attr_Type) -> cstring {
	class_key := class_sanitize(class_name)
	if class_key == nil {
		return nil
	}
	ids := get_ids(analysis, class_key, type_name(type))
	util.free(rawptr(class_key))
	return ids
}

class_attr_set :: proc "contextless" (
	analysis: ^Analysis,
	class_name: cstring,
	type: Class_Attr_Type,
	id, content: cstring,
) -> Analysis_Class_Err {
	class_key, id_key := class_sanitize(class_name), class_sanitize(id)
	defer {
		util.free(rawptr(class_key))
		util.free(rawptr(id_key))
	}
	if class_key == nil || id_key == nil {
		return .Other
	}
	if !class_exists_raw(analysis, class_key) {
		return .Nonexistent_Class
	}

	db := analysis.sdb_classes_attrs
	name := type_name(type)
	if key := types_key(class_key); key != nil {
		util.sdb_array_add(db, key, name)
		util.free(rawptr(key))
	}
	if key := ids_key(class_key, name); key != nil {
		util.sdb_array_add(db, key, id_key)
		util.free(rawptr(key))
	}
	if key := content_key(class_key, name, id_key); key != nil {
		util.sdb_set(db, key, content)
		util.free(rawptr(key))
	}
	send(analysis, .Attr_Set, &Attr_Set_Event{{class_key, type, id_key}, content})
	return .Success
}

class_attr_delete :: proc "contextless" (
	analysis: ^Analysis,
	class_name: cstring,
	type: Class_Attr_Type,
	id: cstring,
) -> Analysis_Class_Err {
	class_key, id_key := class_sanitize(class_name), class_sanitize(id)
	defer {
		util.free(rawptr(class_key))
		util.free(rawptr(id_key))
	}
	if class_key == nil || id_key == nil {
		return .Other
	}

	db := analysis.sdb_classes_attrs
	name := type_name(type)
	remove_attr_key(analysis, content_key(class_key, name, id_key))
	remove_attr_key(analysis, specific_key(class_key, name, id_key))
	if key := ids_key(class_key, name); key != nil {
		util.sdb_array_remove(db, key, id_key)
		if !util.sdb_exists(db, key) {
			if types := types_key(class_key); types != nil {
				util.sdb_array_remove(db, types, name)
				util.free(rawptr(types))
			}
		}
		util.free(rawptr(key))
	}
	send(analysis, .Attr_Del, &Attr_Event{class_key, type, id_key})
	return .Success
}

@(private = "file")
rename_id :: proc "contextless" (
	analysis: ^Analysis,
	class_name: cstring,
	type: Class_Attr_Type,
	old, new: cstring,
) -> Analysis_Class_Err {
	db := analysis.sdb_classes_attrs
	name := type_name(type)
	ids := ids_key(class_name, name)
	if ids == nil {
		return .Other
	}
	defer util.free(rawptr(ids))
	if util.sdb_array_contains(db, ids, new) {
		return .Clash
	}
	if util.sdb_array_remove(db, ids, old) == 0 {
		return .Nonexistent_Attr
	}
	util.sdb_array_add(db, ids, new)
	rename_attr_key(analysis, content_key(class_name, name, old), content_key(class_name, name, new))
	rename_attr_key(analysis, specific_key(class_name, name, old), specific_key(class_name, name, new))
	send(analysis, .Attr_Rename, &Attr_Rename_Event{{class_name, type, old}, new})
	return .Success
}

class_attr_rename :: proc "contextless" (
	analysis: ^Analysis,
	class_name: cstring,
	type: Class_Attr_Type,
	old_id, new_id: cstring,
) -> Analysis_Class_Err {
	class_key, old, new := class_sanitize(class_name), class_sanitize(old_id), class_sanitize(new_id)
	err := Analysis_Class_Err.Other
	if class_key != nil && old != nil && new != nil {
		err = rename_id(analysis, class_key, type, old, new)
	}
	util.free(rawptr(class_key))
	util.free(rawptr(old))
	util.free(rawptr(new))
	return err
}

// Add an attribute with the smallest number that is not used as id yet, and return
// the owned id.
class_attr_add :: proc "contextless" (
	analysis: ^Analysis,
	class_name: cstring,
	type: Class_Attr_Type,
	content: cstring,
) -> (
	id: cstring,
	err: Analysis_Class_Err,
) {
	class_key := class_sanitize(class_name)
	buffer := ([^]u8)(util.malloc(CLASS_ID_SIZE))
	ids := ids_key(class_key, type_name(type)) if class_key != nil else nil
	err = .Other
	if buffer != nil && ids != nil {
		id = cstring(buffer)
		number: u64 = 0
		for {
			format_id(buffer, number)
			if !util.sdb_array_contains(analysis.sdb_classes_attrs, ids, id) {
				break
			}
			number += 1
		}
		err = class_attr_set(analysis, class_key, type, id, content)
	}
	util.free(rawptr(ids))
	util.free(rawptr(class_key))
	if err != .Success {
		util.free(buffer)
		return nil, err
	}
	return
}

@(private = "file")
format_id :: proc "contextless" (buffer: [^]u8, number: u64) {
	digits: [CLASS_ID_SIZE]u8
	start := len(digits)
	for rest := number; start == len(digits) || rest != 0; rest /= 10 {
		start -= 1
		digits[start] = '0' + u8(rest % 10)
	}
	copy(buffer[:CLASS_ID_SIZE], digits[start:])
	buffer[len(digits) - start] = 0
}

// Returns the owned name of the flag for an attribute, or nil.
class_flag_name :: proc "contextless" (type: Class_Attr_Type, class_name, id: cstring) -> cstring {
	class_key, id_key := class_sanitize(class_name), class_sanitize(id)
	name: cstring
	if class_key != nil && id_key != nil {
		name = cstring(util.sdb_concatenate(string(type_name(type)), ".", string(class_key), ".", string(id_key)))
	}
	util.free(rawptr(class_key))
	util.free(rawptr(id_key))
	return name
}

// These functions free the names.
class_flag_set :: proc "contextless" (analysis: ^Analysis, name: cstring, addr: u64, size: u32) {
	if name != nil && analysis.cb.flg_class_set != nil {
		analysis.cb.flg_class_set(analysis.flb.flag, name, addr, size)
	}
	util.free(rawptr(name))
}

class_flag_unset :: proc "contextless" (analysis: ^Analysis, name: cstring) {
	flb, cb := &analysis.flb, &analysis.cb
	if name != nil &&
	   flb.unset_name != nil &&
	   cb.flg_class_get != nil &&
	   cb.flg_class_get(flb.flag, name) != nil {
		flb.unset_name(flb.flag, name)
	}
	util.free(rawptr(name))
}

class_flag_rename :: proc "contextless" (analysis: ^Analysis, old, new: cstring) {
	flb, cb := &analysis.flb, &analysis.cb
	if old != nil && new != nil && flb.unset != nil && cb.flg_class_get != nil && cb.flg_class_set != nil {
		if item := cb.flg_class_get(flb.flag, old); item != nil {
			addr := item.offset
			flb.unset(flb.flag, item)
			cb.flg_class_set(flb.flag, new, addr, 0)
		}
	}
	util.free(rawptr(old))
	util.free(rawptr(new))
}

@(export)
rz_analysis_class_recover_all :: proc "c" (analysis: ^Analysis) {
	rz_analysis_class_recover_from_rzbin(analysis)
	rz_analysis_rtti_recover_all(analysis)
}
