// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import demangler "rz:demangler/odin"
import util "rz:util/odin"

// Symbols, imports, libraries, strings and addresses of a class.

@(rodata, private = "file")
field_flag_names := [16]cstring {
	0  = "public",
	1  = "private",
	2  = "protected",
	3  = "static",
	4  = "final",
	6  = "volatile",
	7  = "transient",
	12 = "synthetic",
	14 = "enum",
}

@(rodata, private = "file")
method_flag_names := [16]cstring {
	0  = "public",
	1  = "private",
	2  = "protected",
	3  = "static",
	4  = "final",
	5  = "synchronized",
	6  = "bridge",
	7  = "varargs",
	8  = "native",
	9  = "interface",
	10 = "abstract",
	11 = "strict",
	12 = "synthetic",
	13 = "annotation",
	14 = "enum",
}

// Both return the names for the caller to free, or nil if there is none.

java_field_flags :: proc "contextless" (field: ^Java_Member) -> cstring {
	return java_flag_names(field.access_flags, &field_flag_names)
}

java_method_flags :: proc "contextless" (method: ^Java_Member) -> cstring {
	return java_flag_names(method.access_flags, &method_flag_names)
}

java_demangle :: #force_inline proc "contextless" (mangled: cstring) -> cstring {
	return demangler.rz_demangler_java(mangled, .Simplify)
}

// Same as java_demangle(), but takes the text, which can be nil. The replacements
// of names which can't be found have no mangled form.
@(private = "file")
demangle_and_free :: proc "contextless" (mangled: cstring) -> cstring {
	if mangled == nil || util.rz_str_startswith(mangled, "unknown_") {
		return mangled
	}
	defer util.free(rawptr(mangled))
	return java_demangle(mangled)
}

// Returns the demangled name of a class, and the name with its package. Takes the
// mangled name.
@(private = "file")
class_names :: proc "contextless" (mangled: cstring) -> (class, library: cstring) {
	if mangled == nil {
		return nil, nil
	}
	if util.rz_str_startswith(mangled, "unknown_") {
		return mangled, util.rz_str_dup(mangled)
	}
	defer util.free(rawptr(mangled))
	class = java_demangle(mangled)
	return class, dex_library_name(mangled, class) if class != nil else nil
}

// Returns the type of the class with a name.
@(private = "file")
class_type :: #force_inline proc "contextless" (name: cstring) -> cstring {
	return util.rz_str_newf("L%s;", name)
}

@(private = "file")
qualified_name :: proc "contextless" (name, class: cstring) -> cstring {
	return util.rz_str_newf("%s.%s", class, name) if class != nil else util.rz_str_dup(name)
}

@(private = "file")
bind_of :: proc "contextless" (member: ^Java_Member) -> cstring {
	GLOBAL :: ACCESS_FLAG_PUBLIC | ACCESS_FLAG_STATIC | ACCESS_FLAG_FINAL
	return BIN_BIND_GLOBAL_STR if member.access_flags & GLOBAL == GLOBAL else BIN_BIND_LOCAL_STR
}

// The flag of synchronized methods means super for classes and is not used.
@(private = "file")
method_flags_of :: #force_inline proc "contextless" (member: ^Java_Member) -> u64 {
	return dex_method_flags(u64(member.access_flags &~ ACCESS_FLAG_SYNCHRONIZED))
}

// Returns the name of a field or method for the caller to free, or nil.
@(private = "file")
member_name :: proc "contextless" (class: ^Java_Class, member: ^Java_Member, message, procedure: cstring) -> cstring {
	constant := java_constant_at(class, u32(member.name_index))
	if constant == nil || !java_constant_is_string(constant) {
		java_log_index(message, u32(member.name_index), procedure)
		return nil
	}
	return java_constant_text(constant)
}

@(private = "file")
text_or :: proc "contextless" (class: ^Java_Class, index: u16, other: cstring) -> cstring {
	text := java_text_at(class, index)
	return text if text != nil else util.rz_str_dup(other)
}

@(private = "file")
free_symbol :: proc "c" (value: rawptr) {
	rz_bin_symbol_free((^Bin_Symbol)(value))
}

// Returns a list of ^Bin_Symbol for the caller to free, or nil.
@(export)
rz_bin_java_class_methods_as_symbols :: proc "c" (class: ^Java_Class) -> ^util.List {
	if !util.precondition(class != nil) {
		return nil
	}
	symbols := util.rz_list_newf(free_symbol)
	if symbols == nil || class.methods == nil {
		return symbols
	}
	for method in class.methods[:class.methods_count] {
		if method == nil {
			util.warn_if_reached()
			continue
		}
		name := member_name(
			class,
			method,
			"java bin: can't resolve method with constant pool index %u\n",
			"rz_bin_java_class_methods_as_symbols",
		)
		if name == nil {
			continue
		}
		defer util.free(rawptr(name))
		address := max(u64)
		size: u32
		if attribute, code, _ := java_code_of(method); code != nil {
			address = u64(code.code_offset)
			size = attribute.attribute_length
		}
		symbol := rz_bin_symbol_new(nil, address, address)
		if symbol == nil {
			util.warn_if_reached()
			continue
		}
		descriptor := text_or(class, method.descriptor_index, "(?)V")
		defer util.free(rawptr(descriptor))
		symbol.classname, symbol.libname = class_names(rz_bin_java_class_name(class))
		symbol.dname = demangle_and_free(util.rz_str_newf("%s%s", name, descriptor))
		symbol.name = qualified_name(name, symbol.classname)
		symbol.size = size
		symbol.bind = bind_of(method)
		symbol.type = BIN_TYPE_FUNC_STR
		symbol.ordinal = symbols.length
		symbol.visibility = u32(method.access_flags)
		symbol.visibility_str = java_method_flags(method)
		symbol.method_flags = method_flags_of(method)
		util.rz_list_append(symbols, symbol)
	}
	return symbols
}

@(private = "file")
UNRESOLVED_FIELD :: "java bin: can't resolve field with constant pool index %u\n"

// Returns a list of ^Bin_Symbol for the caller to free, or nil.
@(export)
rz_bin_java_class_fields_as_symbols :: proc "c" (class: ^Java_Class) -> ^util.List {
	if !util.precondition(class != nil) {
		return nil
	}
	symbols := util.rz_list_newf(free_symbol)
	if symbols == nil || class.fields == nil {
		return symbols
	}
	for field, i in class.fields[:class.fields_count] {
		if field == nil {
			util.warn_if_reached()
			continue
		}
		name := member_name(class, field, UNRESOLVED_FIELD, "rz_bin_java_class_fields_as_symbols")
		if name == nil {
			continue
		}
		defer util.free(rawptr(name))
		symbol := rz_bin_symbol_new(nil, field.offset, field.offset)
		if symbol == nil {
			util.warn_if_reached()
			continue
		}
		symbol.classname, symbol.libname = class_names(rz_bin_java_class_name(class))
		symbol.name = qualified_name(name, symbol.classname)
		symbol.dname = java_demangle(symbol.name)
		symbol.bind = bind_of(field)
		symbol.type = BIN_TYPE_OBJECT_STR
		symbol.ordinal = u32(i)
		symbol.visibility = u32(field.access_flags)
		symbol.visibility_str = java_field_flags(field)
		symbol.method_flags = method_flags_of(field)
		util.rz_list_append(symbols, symbol)
	}
	return symbols
}

// Returns a list of ^Bin_Class_Field for the caller to free, or nil.
@(export)
rz_bin_java_class_fields_as_binfields :: proc "c" (class: ^Java_Class) -> ^util.List {
	if !util.precondition(class != nil) {
		return nil
	}
	free_field :: proc "c" (value: rawptr) {
		rz_bin_class_field_free((^Bin_Class_Field)(value))
	}
	fields := util.rz_list_newf(free_field)
	if fields == nil || class.fields == nil {
		return fields
	}
	for field in class.fields[:class.fields_count] {
		if field == nil {
			util.warn_if_reached()
			continue
		}
		name := member_name(class, field, UNRESOLVED_FIELD, "rz_bin_java_class_fields_as_binfields")
		if name == nil {
			continue
		}
		defer util.free(rawptr(name))
		type := demangle_and_free(java_text_at(class, field.descriptor_index))
		defer util.free(rawptr(type))
		result := rz_bin_class_field_new(field.offset, field.offset, name, nil, nil, type)
		if result == nil {
			continue
		}
		result.classname, result.libname = class_names(rz_bin_java_class_name(class))
		result.visibility = u32(field.access_flags)
		result.flags = method_flags_of(field)
		util.rz_list_append(fields, result)
	}
	return fields
}

@(private = "file")
import_type :: proc "contextless" (constant: ^Java_Constant) -> cstring {
	#partial switch constant.tag {
	case .Method_Ref:
		return BIN_TYPE_METH_STR
	case .Field_Ref:
		return BIN_TYPE_FIELD_STR
	case .Interface_Method:
		return "IMETH"
	}
	return BIN_TYPE_UNKNOWN_STR
}

// The indices of the strings of an imported field or method.
@(private = "file")
Import_Names :: struct {
	class, name, descriptor: u16,
}

@(private = "file")
import_names :: proc "contextless" (class: ^Java_Class, constant: ^Java_Constant) -> (names: Import_Names, ok: bool) {
	_, class_index, name_and_type_index := java_constant_references(constant)
	name_and_type := java_constant_at(class, u32(name_and_type_index))
	if name_and_type == nil {
		return
	}
	count: int
	count, names.name, names.descriptor = java_constant_references(name_and_type)
	if count != 2 {
		return
	}
	names.class = java_reference_at(class, class_index) or_return
	return names, true
}

// Returns a list of ^Bin_Symbol with all imported fields and methods before the
// first malformed one for the caller to free, or nil.
@(export)
rz_bin_java_class_const_pool_as_symbols :: proc "c" (class: ^Java_Class) -> ^util.List {
	if !util.precondition(class != nil) {
		return nil
	}
	symbols := util.rz_list_newf(free_symbol)
	if symbols == nil || class.constant_pool == nil {
		return symbols
	}
	for constant, i in class.constant_pool[:class.constant_pool_count] {
		if constant == nil || !java_constant_is_import(constant) {
			continue
		}
		names, ok := import_names(class, constant)
		if !ok {
			java_log_index(
				"java bin: can't resolve symbol with constant pool index %u\n",
				u32(i),
				"rz_bin_java_class_const_pool_as_symbols",
			)
			break
		}
		symbol := rz_bin_symbol_new(nil, constant.offset, constant.offset)
		if symbol == nil {
			util.warn_if_reached()
			break
		}
		descriptor := text_or(class, names.descriptor, "(?)V")
		defer util.free(rawptr(descriptor))
		name := text_or(class, names.name, "unknown_method")
		defer util.free(rawptr(name))
		class_name := text_or(class, names.class, "unknown_class")
		defer util.free(rawptr(class_name))

		symbol.classname, symbol.libname = class_names(class_type(class_name))
		symbol.name = qualified_name(name, symbol.classname)
		is_method := ([^]u8)(descriptor)[0] == '('
		symbol.dname = demangle_and_free(util.rz_str_newf("%s%s", name, descriptor if is_method else ""))
		symbol.bind = BIN_BIND_IMPORT_STR
		symbol.type = BIN_TYPE_FUNC_STR if string(name) == "main" else import_type(constant)
		symbol.ordinal = u32(i)
		symbol.is_imported = true
		util.rz_list_append(symbols, symbol)
	}
	return symbols
}

// Returns a vector of ^Bin_Import with all imported fields and methods and all
// interfaces for the caller to free, or nil.
@(export)
rz_bin_java_class_const_pool_as_imports :: proc "c" (class: ^Java_Class) -> ^util.Pointer_Vector {
	PROCEDURE :: "rz_bin_java_class_const_pool_as_imports"
	if !util.precondition(class != nil) {
		return nil
	}
	free_import :: proc "c" (value: rawptr) {
		rz_bin_import_free((^Bin_Import)(value))
	}
	imports := util.rz_pvector_new(free_import)
	if imports == nil {
		return nil
	}
	// Append an import from the class whose name has an index.
	add :: proc "contextless" (imports: ^util.Pointer_Vector, class: ^Java_Class, name_index: u16, ordinal: int) -> ^Bin_Import {
		name := java_text_at(class, name_index)
		if name == nil {
			return nil
		}
		defer util.free(rawptr(name))
		entry := new_zeroed(Bin_Import)
		if entry == nil {
			util.warn_if_reached()
			return nil
		}
		entry.classname, entry.libname = class_names(class_type(name))
		entry.ordinal = u32(ordinal)
		append_pointer(imports, entry)
		return entry
	}
	if class.constant_pool != nil {
		for constant, i in class.constant_pool[:class.constant_pool_count] {
			if constant == nil || !java_constant_is_import(constant) {
				continue
			}
			names, ok := import_names(class, constant)
			if !ok {
				java_log_index("java bin: can't resolve import with constant pool index %u\n", u32(i), PROCEDURE)
				continue
			}
			entry := add(imports, class, names.class, i)
			if entry == nil {
				continue
			}
			entry.name = java_text_at(class, names.name)
			is_main := entry.name != nil && string(entry.name) == "main"
			entry.bind = BIN_BIND_GLOBAL_STR if is_main else nil
			entry.type = BIN_TYPE_FUNC_STR if is_main else import_type(constant)
			entry.descriptor = java_text_at(class, names.descriptor)
		}
	}
	if class.interfaces != nil {
		for item, i in class.interfaces[:class.interfaces_count] {
			if item == nil {
				continue
			}
			index, ok := java_reference_at(class, item.index)
			if !ok {
				java_log_index("java bin: can't resolve interface with constant pool index %u\n", u32(i), PROCEDURE)
				continue
			}
			if entry := add(imports, class, index, i); entry != nil {
				entry.name = util.rz_str_dup("*")
				entry.bind = BIN_BIND_WEAK_STR
				entry.type = BIN_TYPE_IFACE_STR
			}
		}
	}
	return imports
}

// Returns a vector of strings with the names of all classes which are used for
// the caller to free, or nil.
@(export)
rz_bin_java_class_as_libraries :: proc "c" (class: ^Java_Class) -> ^util.Pointer_Vector {
	if !util.precondition(class != nil) {
		return nil
	}
	libraries := util.rz_pvector_new(util.free)
	known := util.rz_set_s_new(.Constant)
	defer util.rz_set_s_free(known)
	if libraries == nil || known == nil {
		util.rz_pvector_free(libraries)
		return nil
	}
	if class.constant_pool == nil {
		return libraries
	}
	for constant, i in class.constant_pool[:class.constant_pool_count] {
		if constant == nil {
			continue
		}
		_, index, _ := java_constant_references(constant)
		if java_constant_is_import(constant) {
			// The first index is the class.
			ok: bool
			if index, ok = java_reference_at(class, index); !ok {
				java_log_index(
					"java bin: can't resolve library with constant pool index %u\n",
					u32(i),
					"rz_bin_java_class_as_libraries",
				)
				break
			}
		} else if constant.tag != .Class {
			continue
		}
		name := java_text_at(class, index)
		if name != nil && !util.rz_set_s_contains(known, name) {
			append_pointer(libraries, rawptr(name))
			util.rz_set_s_add(known, name)
		} else {
			util.free(rawptr(name))
		}
	}
	return libraries
}

// Returns a vector of ^Bin_String for the caller to free, or nil.
@(export)
rz_bin_java_class_strings :: proc "c" (class: ^Java_Class) -> ^util.Pointer_Vector {
	if !util.precondition(class != nil) {
		return nil
	}
	free_string :: proc "c" (value: rawptr) {
		rz_bin_string_free((^Bin_String)(value))
	}
	strings := util.rz_pvector_new(free_string)
	if strings == nil {
		return nil
	}
	// Append a string, which is taken.
	add :: proc "contextless" (
		strings: ^util.Pointer_Vector,
		text: cstring,
		offset: u64,
		size: u32,
		encoding: util.String_Encoding,
	) {
		entry := new_zeroed(Bin_String)
		if entry == nil {
			util.free(rawptr(text))
			util.warn_if_reached()
			return
		}
		entry.string = text
		entry.paddr = offset
		entry.length = size
		entry.size = size
		entry.type = encoding
		append_pointer(strings, entry)
	}
	if class.constant_pool != nil {
		for constant in class.constant_pool[:class.constant_pool_count] {
			if constant == nil || !java_constant_is_string(constant) || constant.size == 0 {
				continue
			}
			text := java_constant_text(constant)
			if text == nil {
				log_error("java bin: expecting a string, got NULL\n", "rz_bin_java_class_strings")
				continue
			}
			add(strings, text, constant.offset, constant.size, .Mutf8)
		}
	}
	if class.attributes != nil {
		for attribute in class.attributes[:class.attributes_count] {
			if attribute != nil && attribute.type == .Source_Debug_Extension && attribute.info != nil {
				text := util.rz_str_dup(cstring(attribute.info))
				add(strings, text, attribute.offset, attribute.attribute_length, .Utf8)
			}
		}
	}
	return strings
}

@(private = "file")
is_constructor :: #force_inline proc "contextless" (name: string) -> bool {
	return name == "<init>" || name == "<clinit>"
}

// Returns the address of the first method with a name which symbol accepts, for
// the caller to free, or nil on failure. All other special symbols are the first
// method. Only the offset is max(u64) if there is no such method.
@(export)
rz_bin_java_class_resolve_symbol :: proc "c" (class: ^Java_Class, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	if !util.precondition(class != nil) {
		return nil
	}
	address := new_zeroed(Bin_Addr)
	if address == nil {
		return nil
	}
	address.paddr = max(u64)
	if class.methods == nil {
		return address
	}
	for method in class.methods[:class.methods_count] {
		name := java_text_at(class, method.name_index) if method != nil else nil
		if name == nil {
			continue
		}
		defer util.free(rawptr(name))
		#partial switch symbol {
		case .Entry, .Init:
			is_constructor(string(name)) or_continue
		case .Main:
			if string(name) != "main" {
				continue
			}
		}
		_, code, _ := java_code_of(method)
		if code == nil {
			log_error("java bin: can't resolve symbol address\n", "rz_bin_java_class_resolve_symbol")
			continue
		}
		address.paddr = u64(code.code_offset)
		break
	}
	return address
}

// Returns a vector of ^Bin_Addr with all static methods, constructors and main
// methods for the caller to free, or nil.
@(export)
rz_bin_java_class_entrypoints :: proc "c" (class: ^Java_Class) -> ^util.Pointer_Vector {
	if !util.precondition(class != nil) {
		return nil
	}
	entrypoints := util.rz_pvector_new(util.free)
	if entrypoints == nil || class.methods == nil {
		return entrypoints
	}
	for method in class.methods[:class.methods_count] {
		if method == nil {
			util.warn_if_reached()
			continue
		}
		if method.access_flags & ACCESS_FLAG_STATIC == 0 {
			name := java_text_at(class, method.name_index)
			if name == nil {
				continue
			}
			is_entrypoint := string(name) == "main" || is_constructor(string(name))
			util.free(rawptr(name))
			if !is_entrypoint {
				continue
			}
		}
		_, code, _ := java_code_of(method)
		if code == nil {
			log_error("java bin: can't resolve entrypoint address\n", "rz_bin_java_class_entrypoints")
			continue
		}
		entrypoint := new_zeroed(Bin_Addr)
		if entrypoint == nil {
			util.warn_if_reached()
			continue
		}
		entrypoint.vaddr = u64(code.code_offset)
		entrypoint.paddr = u64(code.code_offset)
		append_pointer(entrypoints, entrypoint)
	}
	return entrypoints
}

// Returns a vector with the only ^Bin_Class for the caller to free, or nil.
@(export)
rz_bin_java_class_as_classes :: proc "c" (class: ^Java_Class) -> ^util.Pointer_Vector {
	if !util.precondition(class != nil) {
		return nil
	}
	free_class :: proc "c" (value: rawptr) {
		rz_bin_class_free((^Bin_Class)(value))
	}
	classes := util.rz_pvector_new(free_class)
	if classes == nil {
		return nil
	}
	result := new_zeroed(Bin_Class)
	if result == nil {
		util.rz_pvector_free(classes)
		return nil
	}
	append_pointer(classes, result)
	result.name = demangle_and_free(rz_bin_java_class_name(class))
	result.super = demangle_and_free(rz_bin_java_class_super(class))
	result.visibility = c.int(class.access_flags)
	// All classes have the flag for super.
	result.visibility_str = rz_bin_java_class_access_flags_readable(class, max(u16) &~ JAVA_ACCESS_FLAG_SUPER)
	result.methods = rz_bin_java_class_methods_as_symbols(class)
	result.fields = rz_bin_java_class_fields_as_binfields(class)
	if result.methods == nil || result.fields == nil {
		util.rz_pvector_free(classes)
		return nil
	}
	return classes
}
