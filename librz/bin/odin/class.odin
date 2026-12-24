// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Procedures of files which are still in C.
@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_class_free :: proc(class: ^Bin_Class) ---
}

// Orders addresses with the unknown one, max(u64), in front of all others.
@(private = "file")
compare_address :: #force_inline proc "contextless" (a, b: u64) -> c.int {
	// The unknown address wraps around to 0.
	return c.int(a + 1 > b + 1) - c.int(a + 1 < b + 1)
}

@(private = "file")
compare_name :: #force_inline proc "contextless" (a, b: cstring) -> c.int {
	return util.strcmp(a, b) if a != nil && b != nil else 0
}

@(private = "file")
compare_class :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Bin_Class)(a), (^Bin_Class)(b)
	if order := compare_name(a.name, b.name); order != 0 {
		return order
	}
	return compare_address(a.addr, b.addr)
}

@(private = "file")
compare_member :: #force_inline proc "contextless" (a, b: ^$T) -> c.int {
	if order := compare_address(a.vaddr, b.vaddr); order != 0 {
		return order
	}
	if order := compare_address(a.paddr, b.paddr); order != 0 {
		return order
	}
	if order := compare_name(a.classname, b.classname); order != 0 {
		return order
	}
	return compare_name(a.name, b.name)
}

@(private = "file")
compare_method :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_member((^Bin_Symbol)(a), (^Bin_Symbol)(b))
}

@(private = "file")
compare_field :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_member((^Bin_Class_Field)(a), (^Bin_Class_Field)(b))
}

@(private = "file")
new_method_list :: proc "contextless" () -> ^util.List {
	return util.rz_list_newf(util.List_Free(rawptr(rz_bin_symbol_free)))
}

@(private = "file")
new_field_list :: proc "contextless" () -> ^util.List {
	return util.rz_list_newf(util.List_Free(rawptr(rz_bin_class_field_free)))
}

// Returns the key of a method or a field in the tables of the object for the
// caller to free.
@(private = "file")
member_key :: #force_inline proc "contextless" (class, member: cstring) -> cstring {
	return util.rz_str_newf("%s#%s", class, member)
}

@(private = "file")
insert_member :: proc "contextless" (table: ^util.HtSP, class, name: cstring, member: rawptr) -> bool {
	key := member_key(class, name)
	if key == nil {
		return false
	}
	util.ht_sp_insert(table, key, member)
	util.free(rawptr(key))
	return true
}

@(private = "file")
find_member :: proc "contextless" (table: ^util.HtSP, class, name: cstring) -> rawptr {
	key := member_key(class, name)
	if key == nil {
		return nil
	}
	member := util.ht_sp_find(table, key, nil)
	util.free(rawptr(key))
	return member
}

@(export)
rz_bin_object_find_class :: proc "c" (object: ^Bin_Object, name: cstring) -> ^Bin_Class {
	if !util.precondition(object != nil && name != nil) {
		return nil
	}
	return (^Bin_Class)(util.ht_sp_find(object.name_to_class_object, name, nil))
}

@(private = "file")
insert_class :: proc "contextless" (object: ^Bin_Object, class: ^Bin_Class) -> bool {
	return util.rz_pvector_insert_sorted(object.classes, class, compare_class, nil) != nil
}

// Returns the class with the name, which is added if there is none. The base
// class and the address, max(u64) if unknown, are set if they are missing.
@(export)
rz_bin_object_add_class :: proc "c" (object: ^Bin_Object, name, super: cstring, vaddr: u64) -> ^Bin_Class {
	if !util.precondition(object != nil && !util.str_is_empty(name)) {
		return nil
	}
	if class := (^Bin_Class)(util.ht_sp_find(object.name_to_class_object, name, nil)); class != nil {
		if super != nil && class.super == nil {
			class.super = util.rz_str_dup(super)
		}
		if class.addr == max(u64) && vaddr != max(u64) {
			// A plugin can have several classes with this name, which are
			// ordered by address. The vector keeps its capacity, so this
			// can not fail.
			util.rz_pvector_remove_data(object.classes, class)
			class.addr = vaddr
			insert_class(object, class)
		}
		return class
	}

	class := (^Bin_Class)(util.calloc(1, size_of(Bin_Class)))
	if class == nil {
		return nil
	}
	class.name = util.rz_str_dup(name)
	class.super = util.rz_str_dup(super)
	class.methods = new_method_list()
	class.fields = new_field_list()
	class.addr = vaddr
	if !insert_class(object, class) {
		rz_bin_class_free(class)
		return nil
	}
	util.ht_sp_insert(object.name_to_class_object, name, class)
	return class
}

// A plugin does not have to order its list.
@(private = "file")
add_sorted :: proc "contextless" (list: ^util.List, value: rawptr, compare: util.List_Compare) {
	if !list.sorted {
		util.rz_list_sort(list, compare, nil)
	}
	util.rz_list_add_sorted(list, value, compare, nil)
}

@(export)
rz_bin_object_find_method :: proc "c" (object: ^Bin_Object, class, method: cstring) -> ^Bin_Symbol {
	if !util.precondition(object != nil && class != nil && method != nil) {
		return nil
	}
	return (^Bin_Symbol)(find_member(object.glue_to_class_method, class, method))
}

@(export)
rz_bin_object_find_method_by_vaddr :: proc "c" (object: ^Bin_Object, vaddr: u64) -> ^Bin_Symbol {
	if !util.precondition(object != nil) {
		return nil
	}
	return (^Bin_Symbol)(util.ht_up_find(object.vaddr_to_class_method, vaddr, nil))
}

// Returns the method of the class. Both are added if they are not known, and
// addresses which are max(u64) are set.
@(export)
rz_bin_object_add_method :: proc "c" (object: ^Bin_Object, class_name, name: cstring, paddr, vaddr: u64) -> ^Bin_Symbol {
	if !util.precondition(object != nil && !util.str_is_empty(class_name) && !util.str_is_empty(name)) {
		return nil
	}
	if method := rz_bin_object_find_method(object, class_name, name); method != nil {
		if method.paddr == max(u64) {
			method.paddr = paddr
		}
		if method.vaddr == max(u64) && vaddr != max(u64) {
			method.vaddr = vaddr
			util.ht_up_insert(object.vaddr_to_class_method, vaddr, method)
		}
		return method
	}

	class := rz_bin_object_add_class(object, class_name, nil, max(u64))
	if class == nil {
		return nil
	}
	if class.methods == nil {
		class.methods = new_method_list()
		if class.methods == nil {
			return nil
		}
	}
	method := rz_bin_symbol_new(name, paddr, vaddr)
	if method == nil {
		return nil
	}
	method.classname = util.rz_str_dup(class_name)
	add_sorted(class.methods, method, compare_method)
	insert_member(object.glue_to_class_method, class_name, name, method)
	if vaddr != max(u64) {
		util.ht_up_insert(object.vaddr_to_class_method, vaddr, method)
	}
	return method
}

@(export)
rz_bin_object_find_field :: proc "c" (object: ^Bin_Object, class, field: cstring) -> ^Bin_Class_Field {
	if !util.precondition(object != nil && class != nil && field != nil) {
		return nil
	}
	return (^Bin_Class_Field)(find_member(object.glue_to_class_field, class, field))
}

// Returns the field of the class. Both are added if they are not known, and
// addresses which are max(u64) are set.
@(export)
rz_bin_object_add_field :: proc "c" (
	object: ^Bin_Object,
	class_name, name: cstring,
	paddr, vaddr: u64,
) -> ^Bin_Class_Field {
	if !util.precondition(object != nil && !util.str_is_empty(class_name) && !util.str_is_empty(name)) {
		return nil
	}
	if field := rz_bin_object_find_field(object, class_name, name); field != nil {
		if field.paddr == max(u64) {
			field.paddr = paddr
		}
		if field.vaddr == max(u64) {
			field.vaddr = vaddr
		}
		return field
	}

	class := rz_bin_object_add_class(object, class_name, nil, max(u64))
	if class == nil {
		return nil
	}
	if class.fields == nil {
		class.fields = new_field_list()
		if class.fields == nil {
			return nil
		}
	}
	field := rz_bin_class_field_new(vaddr, paddr, name, class_name, nil, nil)
	if field == nil {
		return nil
	}
	add_sorted(class.fields, field, compare_field)
	insert_member(object.glue_to_class_field, class_name, name, field)
	return field
}

@(private = "file")
register_class :: proc "contextless" (object: ^Bin_Object, class: ^Bin_Class) {
	if class.name == nil {
		class.name = util.rz_str_dup("unknown_class")
	}
	if !util.ht_sp_insert(object.name_to_class_object, class.name, class) {
		log_text(.Warn, "Found duplicated class: %s\n", class.name, "process_handle_class")
	}

	node := class.methods.head if class.methods != nil else nil
	for value in next_value(&node) {
		method := (^Bin_Symbol)(value)
		method.paddr += object.opts.loadaddr
		if !insert_member(object.glue_to_class_method, method.classname, method.name, method) {
			log_error("bin: failed to allocate class-method string\n", "process_class_method")
			continue
		}
		util.ht_up_insert(object.vaddr_to_class_method, method.vaddr, method)
	}
	node = class.fields.head if class.fields != nil else nil
	for value in next_value(&node) {
		field := (^Bin_Class_Field)(value)
		field.paddr += object.opts.loadaddr
		if !insert_member(object.glue_to_class_field, field.classname, field.name, field) {
			log_error("bin: failed to allocate class-field string\n", "process_class_field")
		}
	}

	if class.methods != nil {
		util.rz_list_sort(class.methods, compare_method, nil)
	}
	if class.fields != nil {
		util.rz_list_sort(class.fields, compare_field, nil)
	}
}

// Counterpart of rz_warn_if_fail().
@(private = "file")
warn_unless :: proc "contextless" (ok: bool, expression := #caller_expression(ok), location := #caller_location) {
	if ok {
		return
	}
	util.rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: runtime check failed: (%.*s)\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
	)
}

load_classes :: proc "contextless" (file: ^Bin_File, object: ^Bin_Object) {
	get_classes := object.plugin.classes
	if file.rbin.filter_rules & (BIN_REQ_CLASSES | BIN_REQ_CLASSES_SOURCES) == 0 {
		get_classes = nil
	}
	replace_vector(&object.classes, get_classes, file, util.Pointer_Free(rawptr(rz_bin_class_free)))
	warn_unless(object.classes.v.free_user != nil)

	util.ht_sp_free(object.name_to_class_object)
	util.ht_sp_free(object.glue_to_class_method)
	util.ht_sp_free(object.glue_to_class_field)
	util.ht_up_free(object.vaddr_to_class_method)
	object.name_to_class_object = util.ht_sp_new(.Duplicate, nil, nil)
	object.glue_to_class_method = util.ht_sp_new(.Duplicate, nil, nil)
	object.glue_to_class_field = util.ht_sp_new(.Duplicate, nil, nil)
	object.vaddr_to_class_method = util.ht_up_new(nil, nil)

	// The tables have the first class of the plugin for each name, so fill
	// them before the classes are sorted.
	for class in elements(object.classes, Bin_Class) {
		register_class(object, class)
	}
	util.rz_pvector_sort(object.classes, compare_class, nil)
}
