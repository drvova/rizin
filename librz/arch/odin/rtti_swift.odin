// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Recovers the inheritance of Swift classes from their type metadata, whose
// second member points to the one of the superclass.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_class_get_all :: proc(analysis: ^Analysis, sorted: c.bool) -> ^util.Pointer_Vector ---
	rz_analysis_class_method_get_all :: proc(analysis: ^Analysis, class_name: cstring) -> ^util.Vector ---
	rz_analysis_class_method_set :: proc(analysis: ^Analysis, class_name: cstring, method: ^Analysis_Method) -> Analysis_Class_Err ---
}

@(private = "file")
is_metadata :: proc "contextless" (field: ^binary.Bin_Class_Field) -> bool {
	return field != nil && field.name != nil && util.strstr(field.name, "type metadata for ") != nil
}

@(private = "file")
add_superclass :: proc "contextless" (analysis: ^Analysis, class: ^binary.Bin_Class, names: ^util.HtUP) {
	addr := max(u64)
	for node := class.fields.head; node != nil; node = node.next {
		if field := (^binary.Bin_Class_Field)(node.val); is_metadata(field) {
			addr = field.vaddr
			break
		}
	}
	if addr == max(u64) {
		return
	}
	superclass_addr, _ := rtti_read_u64(analysis, addr + size_of(u64))
	found: c.bool
	name := cstring(util.ht_up_find(names, superclass_addr, &found))
	if found {
		rtti_add_base(analysis, class.name, util.rz_str_dup(name), 0)
	}
}

// Constructors and destructors are recognised by their name.
@(private = "file")
detect_special_methods :: proc "contextless" (analysis: ^Analysis) {
	contains :: proc "contextless" (name, part: cstring) -> bool {
		return util.strstr(name, part) != nil
	}

	names := rz_analysis_class_get_all(analysis, false)
	for pair in binary.elements(names, util.SdbKv) {
		methods := rz_analysis_class_method_get_all(analysis, pair.key)
		if methods == nil {
			continue
		}
		for &method in binary.vector_elements(methods, Analysis_Method) {
			if method.name == nil {
				continue
			}
			if contains(method.name, "_init") && !contains(method.name, "_allocating_init") {
				method.method_type = .Constructor
			} else if contains(method.name, "_deinit") && !contains(method.name, "_deallocating_deinit") {
				method.method_type = .Destructor
			} else {
				continue
			}
			rz_analysis_class_method_set(analysis, pair.key, &method)
		}
		util.rz_vector_free(methods)
	}
	util.rz_pvector_free(names)
}

@(export)
rz_analysis_rtti_swift :: proc "c" (analysis: ^Analysis) {
	object := binary.rz_bin_cur_object(analysis.binb.bin)
	classes := binary.rz_bin_object_get_classes(object)
	if classes == nil {
		return
	}
	// Address of the type metadata => borrowed name of the class
	names := util.ht_up_new(nil, nil)
	if names == nil {
		return
	}
	for class in binary.elements(classes, binary.Bin_Class) {
		if class == nil || class.fields == nil {
			continue
		}
		for node := class.fields.head; node != nil; node = node.next {
			if field := (^binary.Bin_Class_Field)(node.val); is_metadata(field) {
				util.ht_up_insert(names, field.vaddr, rawptr(class.name))
			}
		}
	}
	for class in binary.elements(classes, binary.Bin_Class) {
		if class != nil && class.fields != nil {
			add_superclass(analysis, class, names)
		}
	}
	util.ht_up_free(names)
	detect_special_methods(analysis)
}
