// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import demangler "rz:demangler/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Classes, symbols, imports, strings and sections of a file.

@(private = "file")
Flag_Name :: struct {
	flag: u32,
	name: cstring,
}

// The flag for a variable number of arguments has no name.
@(rodata, private = "file")
flag_names := [?]Flag_Name {
	{ACCESS_FLAG_PUBLIC, "public"},
	{ACCESS_FLAG_PRIVATE, "private"},
	{ACCESS_FLAG_PROTECTED, "protected"},
	{ACCESS_FLAG_STATIC, "static"},
	{ACCESS_FLAG_FINAL, "final"},
	{ACCESS_FLAG_SYNCHRONIZED, "synchronized"},
	{ACCESS_FLAG_BRIDGE, "bridge"},
	{ACCESS_FLAG_NATIVE, "native"},
	{ACCESS_FLAG_INTERFACE, "interface"},
	{ACCESS_FLAG_ABSTRACT, "abstract"},
	{ACCESS_FLAG_STRICT, "strict"},
	{ACCESS_FLAG_SYNTHETIC, "synthetic"},
	{ACCESS_FLAG_ANNOTATION, "annotation"},
	{ACCESS_FLAG_ENUM, "enum"},
	{ACCESS_FLAG_MODULE, "module"},
	{ACCESS_FLAG_CONSTRUCTOR, "constructor"},
	{ACCESS_FLAG_DECLARED_SYNCHRONIZED, "synchronized"},
}

@(private = "file")
Method_Flag :: struct {
	access: u32,
	method: u64,
}

// Interfaces, annotations, enumerations and modules have no counterpart.
@(rodata, private = "file")
method_flags := [?]Method_Flag {
	{ACCESS_FLAG_PUBLIC, BIN_METH_PUBLIC},
	{ACCESS_FLAG_PRIVATE, BIN_METH_PRIVATE},
	{ACCESS_FLAG_PROTECTED, BIN_METH_PROTECTED},
	{ACCESS_FLAG_STATIC, BIN_METH_STATIC},
	{ACCESS_FLAG_FINAL, BIN_METH_FINAL},
	{ACCESS_FLAG_SYNCHRONIZED, BIN_METH_SYNCHRONIZED},
	{ACCESS_FLAG_BRIDGE, BIN_METH_BRIDGE},
	{ACCESS_FLAG_VARARGS, BIN_METH_VARARGS},
	{ACCESS_FLAG_NATIVE, BIN_METH_NATIVE},
	{ACCESS_FLAG_ABSTRACT, BIN_METH_ABSTRACT},
	{ACCESS_FLAG_STRICT, BIN_METH_STRICT},
	{ACCESS_FLAG_SYNTHETIC, BIN_METH_SYNTHETIC},
	{ACCESS_FLAG_CONSTRUCTOR, BIN_METH_CONSTRUCTOR},
	{ACCESS_FLAG_DECLARED_SYNCHRONIZED, BIN_METH_DECLARED_SYNCHRONIZED},
}

// Returns the names of the flags for the caller to free, or nil if there is none.
@(export)
rz_bin_dex_access_flags_readable :: proc "c" (access_flags: u32) -> cstring {
	// All names together have less than 256 characters.
	text: [256]u8
	length := 0
	for &entry in flag_names {
		if access_flags & entry.flag == 0 {
			continue
		}
		if length > 0 {
			text[length] = ' '
			length += 1
		}
		length += copy(text[length:], string(entry.name))
	}
	return util.rz_str_ndup(&text[0], length) if length > 0 else nil
}

// Returns the BIN_METH_* flags. Java classes have the same access flags, except
// for ACCESS_FLAG_SYNCHRONIZED.
dex_method_flags :: proc "contextless" (access_flags: u64) -> (flags: u64) {
	for &entry in method_flags {
		if access_flags & u64(entry.access) != 0 {
			flags |= entry.method
		}
	}
	return
}

// Returns a string for the caller to free, or nil.
@(private = "file")
demangle :: #force_inline proc "contextless" (mangled: cstring) -> cstring {
	return demangler.rz_demangler_java(mangled, .Simplify) if mangled != nil else nil
}

@(private = "file")
demangled_prototype :: proc "contextless" (dex: ^Bin_Dex, name: cstring, index: u16, varargs: bool) -> cstring {
	mangled := dex_prototype(dex, name, u32(index), varargs)
	defer util.free(rawptr(mangled))
	return demangle(mangled)
}

// Returns the demangled name of a class with its package for the caller to free.
// The demangler removes the package from the classes of java.lang.
dex_library_name :: proc "contextless" (mangled, class: cstring) -> cstring {
	if util.rz_str_startswith(mangled, "Ljava/lang") && !util.rz_str_startswith(class, "java.lang") {
		return util.rz_str_newf("java.lang.%s", class)
	}
	return util.rz_str_dup(class)
}

@(private = "file")
class_names :: proc "contextless" (dex: ^Bin_Dex, class_idx: u16) -> (class, library: cstring) {
	mangled := dex_borrow_type(dex, u32(class_idx))
	class = demangle(mangled)
	return class, dex_library_name(mangled, class) if class != nil else nil
}

@(private = "file")
bind_of :: #force_inline proc "contextless" (access_flags: u64) -> cstring {
	return BIN_BIND_GLOBAL_STR if access_flags & ACCESS_FLAG_STATIC != 0 else BIN_BIND_LOCAL_STR
}

@(private = "file")
method_symbol :: proc "contextless" (dex: ^Bin_Dex, method: ^Dex_Encoded_Method, id: ^Dex_Method_Id) -> ^Bin_Symbol {
	symbol := new_zeroed(Bin_Symbol)
	if symbol == nil {
		return nil
	}
	symbol.name = util.rz_str_dup(dex_borrow_string(dex, id.name_idx))
	symbol.classname, symbol.libname = class_names(dex, id.class_idx)
	symbol.dname = demangled_prototype(dex, symbol.name, id.proto_idx, method.access_flags & ACCESS_FLAG_VARARGS != 0)
	symbol.bind = bind_of(method.access_flags)
	symbol.visibility = u32(method.access_flags)
	symbol.visibility_str = rz_bin_dex_access_flags_readable(symbol.visibility)
	symbol.size = method.code_size
	symbol.vaddr, symbol.paddr = dex_code_address(method.code_offset)
	symbol.ordinal = u32(method.method_idx)
	symbol.method_flags = dex_method_flags(method.access_flags)
	symbol.type = BIN_TYPE_METH_STR
	return symbol
}

@(private = "file")
field_symbol :: proc "contextless" (dex: ^Bin_Dex, field: ^Dex_Encoded_Field, id: ^Dex_Field_Id) -> ^Bin_Symbol {
	symbol := new_zeroed(Bin_Symbol)
	if symbol == nil {
		return nil
	}
	symbol.name = util.rz_str_dup(dex_borrow_string(dex, id.name_idx))
	symbol.classname, symbol.libname = class_names(dex, id.class_idx)
	symbol.bind = bind_of(field.access_flags)
	symbol.visibility = u32(field.access_flags)
	symbol.visibility_str = rz_bin_dex_access_flags_readable(symbol.visibility)
	symbol.vaddr = DEX_VIRT_ADDRESS + field.offset
	symbol.paddr = field.offset
	symbol.ordinal = u32(field.field_idx)
	symbol.method_flags = dex_method_flags(field.access_flags)
	symbol.type = BIN_TYPE_FIELD_STR
	return symbol
}

@(private = "file")
class_field :: proc "contextless" (dex: ^Bin_Dex, field: ^Dex_Encoded_Field, id: ^Dex_Field_Id, is_static: bool) -> ^Bin_Class_Field {
	result := new_zeroed(Bin_Class_Field)
	if result == nil {
		return nil
	}
	access_flags := field.access_flags | (ACCESS_FLAG_STATIC if is_static else 0)
	result.vaddr = DEX_VIRT_ADDRESS + field.offset
	result.paddr = field.offset
	result.visibility = u32(field.access_flags)
	result.visibility_str = rz_bin_dex_access_flags_readable(u32(access_flags))
	result.classname, result.libname = class_names(dex, id.class_idx)
	result.name = util.rz_str_dup(dex_borrow_string(dex, id.name_idx))
	result.type = demangle(dex_borrow_type(dex, u32(id.type_idx)))
	result.flags = dex_method_flags(access_flags)
	return result
}

@(private = "file")
log_member :: #force_no_inline proc "contextless" (format: cstring, index: u64, procedure: cstring, location := #caller_location) {
	util.rz_log(procedure, #file, u32(location.line), .Info, nil, format, index)
}

@(private = "file")
Method_List :: struct {
	methods: ^util.List,
	message: cstring,
}

@(private = "file")
method_lists :: #force_inline proc "contextless" (class: ^Dex_Class_Def) -> [2]Method_List {
	return {
		{class.direct_methods, "cannot find direct method with index %lu\n"},
		{class.virtual_methods, "cannot find virtual method with index %lu\n"},
	}
}

@(private = "file")
Field_List :: struct {
	fields:    ^util.List,
	is_static: bool,
	message:   cstring,
}

@(private = "file")
field_lists :: #force_inline proc "contextless" (class: ^Dex_Class_Def) -> [2]Field_List {
	return {
		{class.static_fields, true, "cannot find static field with index %lu\n"},
		{class.instance_fields, false, "cannot find instance field with index %lu\n"},
	}
}

// Append a symbol for each method of a class which is not marked in seen, and
// mark it. append takes the symbol.
@(private = "file")
add_method_symbols :: #force_inline proc "contextless" (
	dex: ^Bin_Dex,
	class: ^Dex_Class_Def,
	seen: [^]bool,
	output: ^$T,
	$append: proc "contextless" (output: ^T, value: rawptr) -> bool,
) {
	ids := util.pointers(dex.method_ids)
	lists := method_lists(class)
	for list in lists {
		for node := list.methods.head; node != nil; node = node.next {
			method := (^Dex_Encoded_Method)(node.val)
			if method.method_idx >= u64(len(ids)) {
				log_member(list.message, method.method_idx, "dex_resolve_methods_in_class")
				continue
			}
			if seen[method.method_idx] {
				continue
			}
			seen[method.method_idx] = true
			symbol := method_symbol(dex, method, (^Dex_Method_Id)(ids[method.method_idx]))
			if symbol == nil || !append(output, symbol) {
				rz_bin_symbol_free(symbol)
				break
			}
		}
	}
}

@(private = "file")
append_to_list :: #force_inline proc "contextless" (list: ^util.List, value: rawptr) -> bool {
	return util.rz_list_append(list, value) != nil
}

@(private = "file")
append_to_vector :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, value: rawptr) -> bool {
	return append_pointer(vector, value)
}

@(private = "file")
free_symbol :: proc "c" (value: rawptr) {
	rz_bin_symbol_free((^Bin_Symbol)(value))
}

@(private = "file")
free_class_field :: proc "c" (value: rawptr) {
	rz_bin_class_field_free((^Bin_Class_Field)(value))
}

@(private = "file")
free_import :: proc "c" (value: rawptr) {
	rz_bin_import_free((^Bin_Import)(value))
}

// Append the fields of a class which are not marked in seen, and mark them.
@(private = "file")
add_class_fields :: proc "contextless" (dex: ^Bin_Dex, class: ^Dex_Class_Def, seen: [^]bool, output: ^util.List) {
	ids := util.pointers(dex.field_ids)
	lists := field_lists(class)
	for list in lists {
		for node := list.fields.head; node != nil; node = node.next {
			field := (^Dex_Encoded_Field)(node.val)
			if field.field_idx >= u64(len(ids)) {
				log_member(list.message, field.field_idx, "dex_resolve_fields_in_class")
				continue
			}
			if seen[field.field_idx] {
				continue
			}
			seen[field.field_idx] = true
			result := class_field(dex, field, (^Dex_Field_Id)(ids[field.field_idx]), list.is_static)
			if result == nil || !append_to_list(output, result) {
				rz_bin_class_field_free(result)
				break
			}
		}
	}
}

// Append a symbol for each field of a class, also for repeated ones, and mark
// them in seen.
@(private = "file")
add_field_symbols :: proc "contextless" (dex: ^Bin_Dex, class: ^Dex_Class_Def, seen: [^]bool, output: ^util.Pointer_Vector) {
	ids := util.pointers(dex.field_ids)
	lists := field_lists(class)
	for list in lists {
		for node := list.fields.head; node != nil; node = node.next {
			field := (^Dex_Encoded_Field)(node.val)
			if field.field_idx >= u64(len(ids)) {
				log_member(list.message, field.field_idx, "dex_resolve_fields_in_class_as_symbols")
				continue
			}
			seen[field.field_idx] = true
			symbol := field_symbol(dex, field, (^Dex_Field_Id)(ids[field.field_idx]))
			if symbol == nil || !append_pointer(output, symbol) {
				rz_bin_symbol_free(symbol)
				break
			}
		}
	}
}

// One flag for each entry of a table.
@(private = "file")
new_marks :: #force_inline proc "contextless" (table: ^util.Pointer_Vector) -> [^]bool {
	return new_zeroed_array(bool, u64(vector_length(table)))
}

// Returns a vector of ^Bin_Class for the caller to free, or nil.
@(export)
rz_bin_dex_classes :: proc "c" (dex: ^Bin_Dex) -> ^util.Pointer_Vector {
	if !util.precondition(dex != nil) {
		return nil
	}
	seen_methods, seen_fields := new_marks(dex.method_ids), new_marks(dex.field_ids)
	defer util.free(seen_methods)
	defer util.free(seen_fields)
	if seen_methods == nil || seen_fields == nil {
		return nil
	}
	free_class :: proc "c" (value: rawptr) {
		rz_bin_class_free((^Bin_Class)(value))
	}
	classes := util.rz_pvector_new(free_class)
	if classes == nil {
		return nil
	}
	for pointer in util.pointers(dex.class_defs) {
		definition := (^Dex_Class_Def)(pointer)
		class := new_zeroed(Bin_Class)
		if class == nil {
			break
		}
		class.name = demangle(dex_borrow_type(dex, u32(definition.class_idx)))
		class.super = demangle(dex_borrow_type(dex, u32(definition.superclass_idx)))
		class.visibility = c.int(definition.access_flags)
		class.visibility_str = rz_bin_dex_access_flags_readable(definition.access_flags)
		class.addr = definition.offset
		class.methods = util.rz_list_newf(free_symbol)
		if class.methods != nil {
			add_method_symbols(dex, definition, seen_methods, class.methods, append_to_list)
		}
		class.fields = util.rz_list_newf(free_class_field)
		if class.fields != nil {
			add_class_fields(dex, definition, seen_fields, class.fields)
		}
		if !append_pointer(classes, class) {
			rz_bin_class_free(class)
			break
		}
	}
	return classes
}

// Returns a list of ^Bin_Class_Field for the caller to free, or nil.
@(export)
rz_bin_dex_fields :: proc "c" (dex: ^Bin_Dex) -> ^util.List {
	if !util.precondition(dex != nil) {
		return nil
	}
	seen := new_marks(dex.field_ids)
	defer util.free(seen)
	fields := util.rz_list_newf(free_class_field) if seen != nil else nil
	if fields == nil {
		return nil
	}
	for pointer in util.pointers(dex.class_defs) {
		add_class_fields(dex, (^Dex_Class_Def)(pointer), seen, fields)
	}
	return fields
}

// Returns a vector of ^Bin_Symbol for the caller to free, or nil. The fields and
// methods which no class of the file has are imported.
@(export)
rz_bin_dex_symbols :: proc "c" (dex: ^Bin_Dex) -> ^util.Pointer_Vector {
	if !util.precondition(dex != nil) {
		return nil
	}
	seen_methods, seen_fields := new_marks(dex.method_ids), new_marks(dex.field_ids)
	defer util.free(seen_methods)
	defer util.free(seen_fields)
	if seen_methods == nil || seen_fields == nil {
		return nil
	}
	symbols := util.rz_pvector_new(free_symbol)
	if symbols == nil {
		return nil
	}
	for pointer in util.pointers(dex.class_defs) {
		class := (^Dex_Class_Def)(pointer)
		add_field_symbols(dex, class, seen_fields, symbols)
		add_method_symbols(dex, class, seen_methods, symbols, append_to_vector)
	}
	for pointer, i in util.pointers(dex.field_ids) {
		if seen_fields[i] {
			continue
		}
		id := (^Dex_Field_Id)(pointer)
		symbol := new_zeroed(Bin_Symbol)
		if symbol == nil {
			break
		}
		symbol.name = util.rz_str_dup(dex_borrow_string(dex, id.name_idx))
		symbol.classname, symbol.libname = class_names(dex, id.class_idx)
		symbol.bind = BIN_BIND_WEAK_STR
		symbol.type = BIN_TYPE_FIELD_STR
		symbol.is_imported = true
		symbol.vaddr = max(u64)
		symbol.paddr = max(u64)
		if !append_pointer(symbols, symbol) {
			rz_bin_symbol_free(symbol)
			break
		}
	}
	for pointer, i in util.pointers(dex.method_ids) {
		if seen_methods[i] {
			continue
		}
		id := (^Dex_Method_Id)(pointer)
		symbol := new_zeroed(Bin_Symbol)
		if symbol == nil {
			break
		}
		symbol.name = util.rz_str_dup(dex_borrow_string(dex, id.name_idx))
		symbol.classname, symbol.libname = class_names(dex, id.class_idx)
		symbol.dname = demangled_prototype(dex, symbol.name, id.proto_idx, false)
		symbol.bind = BIN_BIND_WEAK_STR
		symbol.is_imported = true
		symbol.type = BIN_TYPE_METH_STR
		symbol.vaddr, symbol.paddr = dex_code_address(id.code_offset)
		symbol.size = u32(id.code_size)
		if !append_pointer(symbols, symbol) {
			rz_bin_symbol_free(symbol)
			break
		}
	}
	return symbols
}

// Returns for each type whether the file has a definition of the class.
@(private = "file")
defined_classes :: proc "contextless" (dex: ^Bin_Dex) -> [^]bool {
	defined := new_zeroed_array(bool, DEX_MAX_TYPES)
	if defined != nil {
		for pointer in util.pointers(dex.class_defs) {
			defined[(^Dex_Class_Def)(pointer).class_idx] = true
		}
	}
	return defined
}

// Append an import whose name is taken, or free it.
@(private = "file")
add_import :: proc "contextless" (imports: ^util.Pointer_Vector, dex: ^Bin_Dex, name, type: cstring, class_idx: u16) -> bool {
	entry := new_zeroed(Bin_Import)
	if entry == nil {
		util.free(rawptr(name))
		return false
	}
	entry.name = name
	entry.classname, entry.libname = class_names(dex, class_idx)
	entry.bind = BIN_BIND_WEAK_STR
	entry.type = type
	entry.ordinal = u32(vector_length(imports))
	if !append_pointer(imports, entry) {
		rz_bin_import_free(entry)
		return false
	}
	return true
}

// Returns a vector of ^Bin_Import with the fields and methods of all classes
// which the file doesn't define for the caller to free, or nil. A file without
// classes has no imports.
@(export)
rz_bin_dex_imports :: proc "c" (dex: ^Bin_Dex) -> ^util.Pointer_Vector {
	if !util.precondition(dex != nil) {
		return nil
	}
	if vector_length(dex.class_defs) == 0 {
		return util.rz_pvector_new(free_import)
	}
	defined := defined_classes(dex)
	defer util.free(defined)
	imports := util.rz_pvector_new(free_import) if defined != nil else nil
	if imports == nil {
		return nil
	}
	for pointer in util.pointers(dex.field_ids) {
		id := (^Dex_Field_Id)(pointer)
		if defined[id.class_idx] {
			continue
		}
		name := util.rz_str_dup(dex_borrow_string(dex, id.name_idx))
		if !add_import(imports, dex, name, BIN_TYPE_FIELD_STR, id.class_idx) {
			break
		}
	}
	for pointer in util.pointers(dex.method_ids) {
		id := (^Dex_Method_Id)(pointer)
		if defined[id.class_idx] {
			continue
		}
		name := dex_prototype(dex, dex_borrow_string(dex, id.name_idx), u32(id.proto_idx), false)
		if !add_import(imports, dex, name, BIN_TYPE_FUNC_STR, id.class_idx) {
			break
		}
	}
	return imports
}

// Returns the length of the text up to its second slash, or -1.
@(private = "file")
second_slash :: proc "contextless" (text: cstring) -> int {
	slashes := 0
	for character, i in transmute([]u8)string(text) {
		if character == '/' {
			slashes += 1
			if slashes == 2 {
				return i
			}
		}
	}
	return -1
}

// Returns a vector of strings for the caller to free, or nil. Classes are
// combined to the first two parts of their packages.
@(export)
rz_bin_dex_libraries :: proc "c" (dex: ^Bin_Dex) -> ^util.Pointer_Vector {
	if !util.precondition(dex != nil) {
		return nil
	}
	if vector_length(dex.class_defs) == 0 {
		return util.rz_pvector_new(util.free)
	}
	defined := defined_classes(dex)
	defer util.free(defined)
	if defined == nil {
		return nil
	}
	libraries := util.rz_pvector_new(util.free)
	known := util.rz_set_s_new(.Constant)
	defer util.rz_set_s_free(known)
	if libraries == nil || known == nil {
		util.rz_pvector_free(libraries)
		return nil
	}
	for pointer in util.pointers(dex.method_ids) {
		class_idx := (^Dex_Method_Id)(pointer).class_idx
		if defined[class_idx] {
			continue
		}
		class := dex_borrow_type(dex, u32(class_idx))
		if util.str_is_empty(class) || ([^]u8)(class)[0] != 'L' || util.rz_str_startswith(class, "Ljava/") {
			continue
		}
		library: cstring
		if length := second_slash(class); length >= 0 {
			library = util.rz_str_newf("%.*s/*;", c.int(length), class)
		} else {
			library = util.rz_str_dup(class)
		}
		if util.rz_set_s_contains(known, library) {
			util.free(rawptr(library))
			continue
		}
		if !append_pointer(libraries, rawptr(library)) {
			util.free(rawptr(library))
			break
		}
		util.rz_set_s_add(known, library)
	}
	return libraries
}

// Returns a vector of ^Bin_String for the caller to free, or nil.
@(export)
rz_bin_dex_strings :: proc "c" (dex: ^Bin_Dex) -> ^util.Pointer_Vector {
	if !util.precondition(dex != nil) {
		return nil
	}
	free_string :: proc "c" (value: rawptr) {
		rz_bin_string_free((^Bin_String)(value))
	}
	strings := util.rz_pvector_new(free_string)
	if strings == nil {
		return nil
	}
	for pointer in util.pointers(dex.strings) {
		source := (^Dex_String)(pointer)
		entry := new_zeroed(Bin_String)
		if entry == nil {
			continue
		}
		entry.paddr = source.offset
		entry.vaddr = DEX_VIRT_ADDRESS + source.offset
		entry.length = u32(source.size)
		entry.size = u32(source.size)
		entry.string = util.rz_str_ndup(source.data, int(source.size))
		entry.type = .Utf8
		if !append_pointer(strings, entry) {
			rz_bin_string_free(entry)
		}
	}
	return strings
}

@(private = "file")
add_section :: proc "contextless" (sections: ^util.Pointer_Vector, name: cstring, permissions, size: u32, paddr, vaddr: u64) {
	section := new_zeroed(Bin_Section)
	if section == nil {
		return
	}
	section.name = util.rz_str_dup(name)
	section.paddr = paddr
	section.vaddr = vaddr
	section.size = u64(size)
	section.vsize = u64(size)
	section.perm = permissions
	if !append_pointer(sections, section) {
		rz_bin_section_free(section)
	}
}

// Returns a vector of ^Bin_Section for the caller to free, or nil.
@(export)
rz_bin_dex_sections :: proc "c" (dex: ^Bin_Dex) -> ^util.Pointer_Vector {
	if !util.precondition(dex != nil) {
		return nil
	}
	free_section :: proc "c" (value: rawptr) {
		rz_bin_section_free((^Bin_Section)(value))
	}
	sections := util.rz_pvector_new(free_section)
	if sections == nil {
		return nil
	}
	ALL :: io.PERM_R | io.PERM_W | io.PERM_X
	data := u64(dex.data_offset)
	add_section(sections, "data", ALL, dex.data_size, data, DEX_VIRT_ADDRESS + data)
	add_section(sections, "file", io.PERM_R, dex.file_size, dex.header_offset, 0)
	if dex.relocs_code != nil {
		add_section(sections, DEX_RELOC_TARGETS, ALL, dex.relocs_size, 0, dex.relocs_offset)
	}
	return sections
}

@(private = "file")
is_constructor :: #force_inline proc "contextless" (name: string) -> bool {
	return name == "<init>" || name == "<clinit>"
}

// Set the address of the first method of a class with a name which symbol
// accepts. All other special symbols are the first method.
@(private = "file")
find_symbol :: proc "contextless" (dex: ^Bin_Dex, class: ^Dex_Class_Def, symbol: Bin_Special_Symbol, address: ^Bin_Addr) -> bool {
	ids := util.pointers(dex.method_ids)
	lists := method_lists(class)
	for list in lists {
		for node := list.methods.head; node != nil; node = node.next {
			method := (^Dex_Encoded_Method)(node.val)
			if method.method_idx >= u64(len(ids)) {
				log_member(list.message, method.method_idx, "dex_resolve_symbol_in_class_methods")
				continue
			}
			id := (^Dex_Method_Id)(ids[method.method_idx])
			name := dex_borrow_string(dex, id.name_idx)
			if name == nil {
				continue
			}
			#partial switch symbol {
			case .Entry, .Init:
				is_constructor(string(name)) or_continue
			case .Main:
				if string(name) != "main" {
					continue
				}
			}
			// The encoded method can have another code than the identifier if
			// classes repeat it.
			if id.code_offset < DEX_RELOC_ADDRESS {
				address.vaddr = DEX_VIRT_ADDRESS + method.code_offset
				address.paddr = id.code_offset
			} else {
				address.vaddr = method.code_offset
				address.paddr = 0
			}
			return true
		}
	}
	return false
}

// Returns an address for the caller to free, whose members are max(u64) if there
// is no such symbol, or nil on failure.
@(export)
rz_bin_dex_resolve_symbol :: proc "c" (dex: ^Bin_Dex, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	if !util.precondition(dex != nil) {
		return nil
	}
	address := new_zeroed(Bin_Addr)
	if address == nil {
		return nil
	}
	address.paddr = max(u64)
	address.vaddr = max(u64)
	for pointer in util.pointers(dex.class_defs) {
		if find_symbol(dex, (^Dex_Class_Def)(pointer), symbol, address) {
			break
		}
	}
	return address
}

// Returns a vector of ^Bin_Addr with the static constructors and main functions
// for the caller to free, or nil.
@(export)
rz_bin_dex_entrypoints :: proc "c" (dex: ^Bin_Dex) -> ^util.Pointer_Vector {
	if !util.precondition(dex != nil) {
		return nil
	}
	entrypoints := util.rz_pvector_new(util.free)
	if entrypoints == nil {
		return nil
	}
	ids := util.pointers(dex.method_ids)
	for pointer in util.pointers(dex.class_defs) {
		class := (^Dex_Class_Def)(pointer)
		lists := method_lists(class)
		for list in lists {
			for node := list.methods.head; node != nil; node = node.next {
				method := (^Dex_Encoded_Method)(node.val)
				if method.access_flags & ACCESS_FLAG_STATIC == 0 {
					continue
				}
				if method.method_idx >= u64(len(ids)) {
					log_member(list.message, method.method_idx, "dex_resolve_entrypoints_in_class")
					continue
				}
				id := (^Dex_Method_Id)(ids[method.method_idx])
				if list.methods == class.virtual_methods && id.code_offset == 0 {
					continue
				}
				name := dex_borrow_string(dex, id.name_idx)
				if name == nil || string(name) != "main" && !is_constructor(string(name)) {
					continue
				}
				entrypoint := new_zeroed(Bin_Addr)
				if entrypoint == nil {
					break
				}
				entrypoint.vaddr, entrypoint.paddr = dex_code_address(method.code_offset)
				if !append_pointer(entrypoints, entrypoint) {
					util.free(entrypoint)
				}
			}
		}
	}
	return entrypoints
}

// Returns the borrowed buffer with the code of all relocations, or nil.
@(export)
rz_bin_dex_relocations :: proc "c" (dex: ^Bin_Dex) -> ^util.Buffer {
	return dex.relocs_buffer if util.precondition(dex != nil) else nil
}
