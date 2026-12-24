// SPDX-FileCopyrightText: 2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Methods of classes. Their content is "addr,vtable_offset,method_type,real_name".
package rz_arch

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import util "rz:util/odin"

// A comma of the real name, such as in foo<char, int>, which would end the element
@(private = "file")
ESCAPED_COMMA :: "#_#"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
}

@(private = "file")
flag_name :: proc "contextless" (class_name, method_name: cstring) -> cstring {
	if util.rz_str_startswith(method_name, "method.") {
		return util.rz_str_dup(method_name)
	}
	return class_flag_name(.Method, class_name, method_name)
}

// Free the members.
@(export)
rz_analysis_class_method_fini :: proc "c" (method: ^Analysis_Method) {
	if method != nil {
		util.free(rawptr(method.name))
		util.free(rawptr(method.real_name))
	}
}

@(private = "file")
finalize :: proc "c" (element, _: rawptr) {
	rz_analysis_class_method_fini((^Analysis_Method)(element))
}

@(private = "file")
methods_of :: #force_inline proc "contextless" (vector: ^util.Vector) -> []Analysis_Method {
	return ([^]Analysis_Method)(vector.a)[:vector.len]
}

// Add the methods of a class of the binary, of ^binary.Bin_Symbol.
@(export)
rz_analysis_class_method_recover :: proc "c" (analysis: ^Analysis, class: ^binary.Bin_Class, methods: ^util.List) {
	for node := methods.head if methods != nil else nil; node != nil; node = node.next {
		symbol := (^binary.Bin_Symbol)(node.val)
		if rz_analysis_class_method_exists(analysis, class.name, symbol.name) {
			continue
		}
		real_name := util.rz_str_dup(symbol.name)
		if real_name != nil {
			util.rz_str_split(([^]u8)(real_name), '(')
		}
		function := rz_analysis_get_function_at(analysis, symbol.vaddr)
		// Constructors and destructors are not detected yet
		method := Analysis_Method {
			name          = util.rz_str_dup(function.name if function != nil else real_name),
			real_name     = real_name,
			addr          = symbol.vaddr,
			vtable_offset = -1,
			method_type   = .Default,
		}
		rz_analysis_class_method_set(analysis, class.name, &method)
		rz_analysis_class_method_fini(&method)
	}
}

@(export)
rz_analysis_class_method_exists :: proc "c" (analysis: ^Analysis, class_name, method_name: cstring) -> c.bool {
	content := class_attr_get(analysis, class_name, .Method, method_name)
	util.free(rawptr(content))
	return content != nil
}

@(export)
rz_analysis_class_method_exists_by_addr :: proc "c" (
	analysis: ^Analysis,
	class_name: cstring,
	addr: u64,
) -> c.bool {
	vector := rz_analysis_class_method_get_all(analysis, class_name)
	if vector == nil {
		return false
	}
	defer util.rz_vector_free(vector)
	for method in methods_of(vector) {
		if method.addr == addr {
			return true
		}
	}
	return false
}

// Only writes the method on success. Its strings are owned by the caller.
@(export)
rz_analysis_class_method_get_by_addr :: proc "c" (
	analysis: ^Analysis,
	class_name: cstring,
	addr: u64,
	result: ^Analysis_Method,
) -> Analysis_Class_Err {
	vector := rz_analysis_class_method_get_all(analysis, class_name)
	if vector == nil {
		return .Other
	}
	defer util.rz_vector_free(vector)
	for &method in methods_of(vector) {
		if method.addr == addr {
			result^ = method
			// Take the strings from the vector
			method.name = nil
			method.real_name = nil
			return .Success
		}
	}
	return .Other
}

// The method is undefined after an error. Its strings are owned by the caller.
@(export)
rz_analysis_class_method_get :: proc "c" (
	analysis: ^Analysis,
	class_name, method_name: cstring,
	method: ^Analysis_Method,
) -> Analysis_Class_Err {
	content := class_attr_get(analysis, class_name, .Method, method_name)
	if content == nil {
		return .Nonexistent_Attr
	}
	defer util.free(rawptr(content))

	rest := ([^]u8)(content)
	addr, _ := class_next_element(&rest)
	method.addr = util.rz_num_math_ut64(nil, addr)
	vtable_offset := class_next_element(&rest) or_else nil
	if vtable_offset == nil {
		return .Other
	}
	method.vtable_offset = i64(libc.atoll(vtable_offset))
	type := class_next_element(&rest) or_else nil
	if type == nil {
		return .Other
	}
	method.method_type = Analysis_Method_Type(util.rz_num_math_ut64(nil, type))
	real_name := class_next_element(&rest) or_else nil
	if real_name == nil {
		return .Other
	}
	method.real_name = cstring(
		util.rz_str_replace(([^]u8)(util.rz_str_dup(real_name)), ESCAPED_COMMA, ",", 1),
	)
	method.name = class_sanitize(method_name)
	return .Success
}

// Returns an owned vector of Analysis_Method.
@(export)
rz_analysis_class_method_get_all :: proc "c" (analysis: ^Analysis, class_name: cstring) -> ^util.Vector {
	if util.str_is_empty(class_name) {
		return nil
	}
	vector := util.rz_vector_new(size_of(Analysis_Method), finalize, nil)
	if vector == nil {
		return nil
	}
	ids := class_attr_ids(analysis, class_name, .Method)
	util.rz_vector_reserve(vector, c.size_t(util.sdb_alen(ids)))
	rest := ([^]u8)(ids)
	for id in class_next_element(&rest) {
		method: Analysis_Method = ---
		if rz_analysis_class_method_get(analysis, class_name, id, &method) == .Success {
			util.rz_vector_push(vector, &method)
		}
	}
	util.free(rawptr(ids))
	return vector
}

// Add the method, or replace the one with the same name, and set its flag.
@(export)
rz_analysis_class_method_set :: proc "c" (
	analysis: ^Analysis,
	class_name: cstring,
	method: ^Analysis_Method,
) -> Analysis_Class_Err {
	real_name := method.real_name if method.real_name != nil else ""
	escaped := util.rz_str_replace(([^]u8)(util.rz_str_dup(real_name)), ",", ESCAPED_COMMA, 1)
	if escaped == nil {
		return .Other
	}
	content := util.rz_str_newf(
		"%llu,%lld,%u,%s",
		method.addr,
		method.vtable_offset,
		u32(method.method_type),
		cstring(escaped),
	)
	util.free(escaped)
	if content == nil {
		return .Other
	}
	err := class_attr_set(analysis, class_name, .Method, method.name, content)
	util.free(rawptr(content))
	if err == .Success {
		class_flag_set(analysis, flag_name(class_name, method.name), method.addr, 0)
	}
	return err
}

@(export)
rz_analysis_class_method_rename :: proc "c" (
	analysis: ^Analysis,
	class_name, old_name, new_name: cstring,
) -> Analysis_Class_Err {
	method: Analysis_Method
	if rz_analysis_class_method_get(analysis, class_name, old_name, &method) == .Success {
		util.free(rawptr(method.real_name))
		method.real_name = util.rz_str_dup(new_name)
		rz_analysis_class_method_set(analysis, class_name, &method)
		rz_analysis_class_method_fini(&method)
	}
	err := class_attr_rename(analysis, class_name, .Method, old_name, new_name)
	if err == .Success {
		class_flag_rename(analysis, flag_name(class_name, old_name), flag_name(class_name, new_name))
	}
	return err
}

// Only rename and delete the flags of the methods. The names must be sanitized.
class_method_rename_class :: proc "contextless" (analysis: ^Analysis, old_class, new_class: cstring) {
	ids := class_attr_ids(analysis, old_class, .Method)
	rest := ([^]u8)(ids)
	for id in class_next_element(&rest) {
		class_flag_rename(analysis, flag_name(old_class, id), flag_name(new_class, id))
	}
	util.free(rawptr(ids))
}

class_method_delete_class :: proc "contextless" (analysis: ^Analysis, class_name: cstring) {
	ids := class_attr_ids(analysis, class_name, .Method)
	rest := ([^]u8)(ids)
	for id in class_next_element(&rest) {
		class_flag_unset(analysis, flag_name(class_name, id))
	}
	util.free(rawptr(ids))
}

@(export)
rz_analysis_class_method_delete :: proc "c" (
	analysis: ^Analysis,
	class_name, method_name: cstring,
) -> Analysis_Class_Err {
	err := class_attr_delete(analysis, class_name, .Method, method_name)
	if err == .Success {
		// The flag of a method with the name "method.x" has the sanitized name
		class_flag_unset(analysis, class_flag_name(.Method, class_name, method_name))
	}
	return err
}
