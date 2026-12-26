// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the classes of a binary as source code of the language they were
// written in, and defines them as types.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import demangler "rz:demangler/odin"
import util "rz:util/odin"

@(private = "file")
Encoded_Type :: struct {
	encoding: cstring,
	name:     cstring,
}

// Types of fields of Objective-C, see "Type Encodings" in its runtime guide.
@(rodata, private = "file")
objc_field_types := []Encoded_Type {
	{"f", "float"},
	{"d", "double"},
	{"i", "int"},
	{"s", "short"},
	{"l", "long"},
	{"L", "unsigned long"},
	{"*", "char*"},
	{"c", "bool"},
	{"v", "void"},
	{"#", "class"},
	{"B", "cxxbool"},
	{"Q", "uint64_t"},
	{"q", "long long"},
	{"C", "uint8_t"},
}

@(private)
bin_first_node :: #force_inline proc "contextless" (list: ^util.List) -> ^util.List_Node {
	return list.head if list != nil else nil
}

@(private = "file")
method_name :: #force_inline proc "contextless" (method: ^binary.Bin_Symbol) -> cstring {
	return method.dname if method.dname != nil else method.name
}

@(private = "file")
objc_return_type :: proc "contextless" (encoding: cstring) -> cstring {
	switch ([^]u8)(encoding)[0] {
	case 'v':
		return "void"
	case 'c':
		return "char"
	case 'i':
		return "int"
	case 's':
		return "short"
	case 'l':
		return "long"
	case 'q':
		return "long long"
	case 'C':
		return "unsigned char"
	case 'I':
		return "unsigned int"
	case 'S':
		return "unsigned short"
	case 'L':
		return "unsigned long"
	case 'Q':
		return "unsigned long long"
	case 'f':
		return "float"
	case 'd':
		return "double"
	case 'D':
		return "long double"
	case 'B':
		return "bool"
	case '#':
		return "CLASS"
	}
	return "unknown"
}

// The caller owns the result.
@(private = "file")
copy_before :: proc "contextless" (text: []u8, end: u8, without_last: bool) -> cstring {
	length := len(text)
	for character, index in text {
		if character == end {
			length = index
			break
		}
	}
	if without_last && length > 0 {
		length -= 1
	}
	return util.rz_str_ndup(raw_data(text), length)
}

// Returns the type of a field as C code, which is owned by the caller.
@(private = "file")
objc_type_as_c :: proc "contextless" (encoding: cstring) -> cstring {
	if encoding == nil {
		return util.rz_str_dup("void*")
	}
	text := util.str_slice(encoding)
	if util.rz_str_startswith(encoding, "^{") {
		return copy_before(text[2:], '>', true)
	}
	if util.rz_str_startswith(encoding, "<") {
		return copy_before(text[1:], '>', false)
	}
	for type in objc_field_types {
		if type.encoding == encoding {
			return util.rz_str_dup(type.name)
		}
	}
	if len(text) == 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown objc type '%s'\n", encoding)
	}
	if util.rz_str_startswith(encoding, "@\"") {
		// @"Name" is a pointer to an instance of a class.
		name := util.rz_str_newf("struct %s", cstring(raw_data(text[2:])))
		([^]u8)(name)[len(name) - 1] = '*'
		return name
	}
	return util.rz_str_dup(encoding)
}

// Removes comments of the plugins like "(ivar)" from the name of a field. The
// caller owns the result.
@(private = "file")
objc_plain_name :: proc "contextless" (name: cstring) -> cstring {
	text := util.str_slice(name)
	if last := util.rz_str_lchr(name, ')'); last != nil {
		text = util.str_slice(last)[1:]
	}
	return copy_before(text, '(', false)
}

@(private = "file")
print_as_c :: proc "contextless" (console: ^cons.Cons, class: ^binary.Bin_Class) {
	cons.rz_cons_printf(console, "typedef struct class_%s {\n", class.name)
	for node := bin_first_node(class.fields); node != nil; node = node.next {
		field := (^binary.Bin_Class_Field)(node.val)
		if field.type == nil || field.name == nil {
			continue
		}
		name := objc_plain_name(field.name)
		defer util.free(rawptr(name))
		type := objc_type_as_c(field.type)
		defer util.free(rawptr(type))
		cons.rz_cons_printf(console, "    %s %s;\n", type, name)
	}
	cons.rz_cons_printf(console, "} %s;\n", class.name)
}

@(private = "file")
print_as_objc :: proc "contextless" (console: ^cons.Cons, class: ^binary.Bin_Class) {
	if class.super != nil {
		cons.rz_cons_printf(console, "@interface %s : %s\n{\n", class.name, class.super)
	} else {
		cons.rz_cons_printf(console, "@interface %s\n{\n", class.name)
	}
	for node := bin_first_node(class.fields); node != nil; node = node.next {
		field := (^binary.Bin_Class_Field)(node.val)
		if field.name != nil && util.strstr(field.name, "(ivar)") != nil {
			cons.rz_cons_printf(console, "  %s %s\n", text_or_empty(field.type), field.name)
		}
	}
	cons.rz_cons_strcat(console, "}\n")
	for node := bin_first_node(class.methods); node != nil; node = node.next {
		method := (^binary.Bin_Symbol)(node.val)
		type: cstring
		switch {
		case method.rtype != nil && ([^]u8)(method.rtype)[0] != '@':
			type = objc_return_type(method.rtype)
		case method.type != nil:
			type = "id"
		case:
			continue
		}
		is_instance := bool(util.rz_str_startswith(text_or_empty(method.type), binary.BIN_TYPE_METH_STR))
		cons.rz_cons_printf(
			console,
			"%s (%s) %s\n",
			cstring("-" if is_instance else "+"),
			type,
			method_name(method),
		)
	}
	cons.rz_cons_strcat(console, "@end\n")
}

@(private = "file")
CXX_VISIBILITY :: u64(binary.BIN_METH_PUBLIC | binary.BIN_METH_PRIVATE | binary.BIN_METH_PROTECTED)

@(private = "file")
Cxx_Printer :: struct {
	console:         ^cons.Cons,
	class_name:      cstring,
	is_namespace:    bool,
	has_visibility:  bool,
	// Of the last member
	visibility:      u64,
}

// Whether a member needs a new label, for example "public:".
@(private = "file")
changes_visibility :: proc "contextless" (printer: ^Cxx_Printer, flags: u64) -> bool {
	visibility := flags & CXX_VISIBILITY
	if printer.is_namespace || printer.has_visibility && printer.visibility == visibility {
		return false
	}
	printer.has_visibility = true
	printer.visibility = visibility
	return true
}

@(private = "file")
print_cxx_method :: proc "contextless" (printer: ^Cxx_Printer, method: ^binary.Bin_Symbol) {
	console, flags := printer.console, method.method_flags
	if changes_visibility(printer, flags) {
		switch {
		case flags & binary.BIN_METH_PRIVATE != 0:
			cons.rz_cons_strcat(console, "  private:\n")
		case flags & binary.BIN_METH_PROTECTED != 0:
			cons.rz_cons_strcat(console, "  protected:\n")
		case:
			cons.rz_cons_strcat(console, "  public:\n")
		}
	}
	name := text_or_empty(method_name(method))
	cons.rz_cons_strcat(console, "    static " if flags & binary.BIN_METH_STATIC != 0 else "    ")
	// Constructors and destructors have no type.
	if !util.rz_str_startswith(name, "~") && !util.rz_str_startswith(name, printer.class_name) {
		cons.rz_cons_printf(console, "%s ", method.type if method.type != nil else "void")
	}
	cons.rz_cons_strcat(console, name)
	if flags & binary.BIN_METH_CONST != 0 {
		cons.rz_cons_strcat(console, " const")
	}
	cons.rz_cons_strcat(console, " = 0;\n" if flags & binary.BIN_METH_VIRTUAL != 0 else ";\n")
}

@(private = "file")
print_cxx_field :: proc "contextless" (printer: ^Cxx_Printer, field: ^binary.Bin_Class_Field) {
	console, flags := printer.console, u64(field.visibility)
	if changes_visibility(printer, flags) {
		switch {
		case flags & binary.BIN_METH_PRIVATE != 0:
			cons.rz_cons_strcat(console, "    private:\n")
		case flags & binary.BIN_METH_PUBLIC != 0:
			cons.rz_cons_strcat(console, "    public:\n")
		case flags & binary.BIN_METH_PROTECTED != 0:
			cons.rz_cons_strcat(console, "    protected:\n")
		}
	}
	cons.rz_cons_printf(
		console,
		"    %s%s%s %s;\n",
		cstring("static " if flags & binary.BIN_METH_STATIC != 0 else ""),
		cstring("const " if flags & binary.BIN_METH_CONST != 0 else ""),
		field.type if field.type != nil else "unknown_t",
		field.name,
	)
}

@(private = "file")
print_as_cxx :: proc "contextless" (console: ^cons.Cons, class: ^binary.Bin_Class) {
	printer := Cxx_Printer {
		console    = console,
		class_name = text_or_empty(class.name),
	}
	kind: cstring = "class"
	if class.visibility_str != nil {
		kind = class.visibility_str
		printer.is_namespace = util.strstr(kind, "namespace") != nil
	} else if printer.class_name == "std" {
		kind = "namespace"
		printer.is_namespace = true
	}
	if class.super != nil {
		cons.rz_cons_printf(console, "%s %s : public %s {\n", kind, class.name, class.super)
	} else {
		cons.rz_cons_printf(console, "%s %s {\n", kind, class.name)
	}
	last: ^binary.Bin_Symbol
	for node := bin_first_node(class.methods); node != nil; node = node.next {
		method := (^binary.Bin_Symbol)(node.val)
		// The same method can be there several times with other addresses.
		if last != nil && text_or_empty(last.name) == text_or_empty(method.name) && last.method_flags == method.method_flags {
			continue
		}
		last = method
		print_cxx_method(&printer, method)
	}
	if last != nil && bin_first_node(class.fields) != nil {
		cons.rz_cons_newline(console)
	}
	printer.has_visibility = false
	for node := bin_first_node(class.fields); node != nil; node = node.next {
		print_cxx_field(&printer, (^binary.Bin_Class_Field)(node.val))
	}
	cons.rz_cons_strcat(console, "}\n")
}

// Returns the type of a descriptor, which is owned by the caller, or nil if the
// name of a class is malformed.
@(private = "file")
java_type :: proc "contextless" (descriptor: cstring) -> cstring {
	name: cstring = "unknown"
	switch ([^]u8)(text_or_empty(descriptor))[0] {
	case 'L':
		return demangler.rz_demangler_java(descriptor, .Simplify)
	case 'B':
		name = "byte"
	case 'C':
		name = "char"
	case 'D':
		name = "double"
	case 'F':
		name = "float"
	case 'I':
		name = "int"
	case 'J':
		name = "long"
	case 'S':
		name = "short"
	case 'V':
		name = "void"
	case 'Z':
		name = "boolean"
	}
	return util.rz_str_dup(name)
}

@(private = "file")
java_visibility :: #force_inline proc "contextless" (visibility: cstring) -> cstring {
	return visibility if visibility != nil else "public"
}

@(private = "file")
Java_Class :: struct {
	package_name: cstring,
	name:         cstring,
	// Whether to hide the name of the package in types
	is_packaged:  bool,
}

// Returns the demangled text without the package of the class, or the original
// one if there is no demangled text. Takes the ownership of the former.
@(private = "file")
simplify_java :: proc "contextless" (class: ^Java_Class, demangled, original: cstring) -> [^]u8 {
	if demangled == nil {
		return ([^]u8)(util.rz_str_dup(original))
	}
	text := ([^]u8)(demangled)
	return util.rz_str_replace(text, class.package_name, class.name, 1) if class.is_packaged else text
}

@(private = "file")
print_as_java :: proc "contextless" (console: ^cons.Cons, class: ^binary.Bin_Class) {
	full_name := text_or_empty(class.name)
	names := Java_Class{"defpackage", full_name, false}
	short_name: cstring
	defer util.free(rawptr(short_name))
	if dot := util.rz_str_rchr(full_name, nil, '.'); dot != nil {
		text := util.str_slice(dot)[1:]
		// The last character is the semicolon of the descriptor.
		short_name = util.rz_str_ndup(raw_data(text), max(len(text) - 1, 0))
		names = {full_name, short_name, true}
	}
	cons.rz_cons_printf(console, "package %s;\n\n", names.package_name)
	cons.rz_cons_printf(console, "%s class %s {\n", java_visibility(class.visibility_str), names.name)
	for node := bin_first_node(class.fields); node != nil; node = node.next {
		field := (^binary.Bin_Class_Field)(node.val)
		type := simplify_java(&names, java_type(field.type), field.type)
		defer util.free(type)
		visibility := java_visibility(field.visibility_str)
		cons.rz_cons_printf(console, "  %s %s %s;\n", visibility, cstring(type), field.name)
	}
	if bin_first_node(class.fields) != nil {
		cons.rz_cons_newline(console)
	}
	for node := bin_first_node(class.methods); node != nil; node = node.next {
		method := (^binary.Bin_Symbol)(node.val)
		name := method_name(method)
		signature := simplify_java(&names, demangler.rz_demangler_java(name, .Simplify), name)
		signature = util.rz_str_replace(signature, "<init>", names.name, 1)
		defer util.free(signature)
		cons.rz_cons_printf(console, "  %s %s;\n", java_visibility(method.visibility_str), cstring(signature))
	}
	cons.rz_cons_strcat(console, "}\n\n")
}

// Prints the classes whose name contains the given one, or all of them. Returns
// false if there is none, or for a language without classes.
@(export)
rz_core_bin_class_as_source_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	name: cstring,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil) {
		return false
	}
	is_found := false
	for class in binary.elements(binary.rz_bin_object_get_classes(file.o), binary.Bin_Class) {
		if name != nil && (class.name == nil || util.strstr(class.name, name) == nil) {
			continue
		}
		is_found = true
		#partial switch binary.language_without_blocks(file.o.lang) {
		case .Kotlin, .Groovy, .Dart, .Java:
			print_as_java(core.cons, class)
		case .Swift, .Objc:
			print_as_objc(core.cons, class)
		case .Cxx:
			print_as_cxx(core.cons, class)
		case .C:
			print_as_c(core.cons, class)
		case:
			return false
		}
	}
	return c.bool(is_found)
}

// Defines a structure for each class with fields.
@(export)
rz_core_bin_classes_to_struct :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil) {
		return false
	}
	classes := binary.rz_bin_object_get_classes(file.o)
	if classes == nil {
		return false
	}
	for class in binary.elements(classes, binary.Bin_Class) {
		if class == nil || util.str_is_empty(class.name) {
			continue
		}
		definition: util.String_Buffer
		util.rz_strbuf_init(&definition)
		defer util.rz_strbuf_fini(&definition)
		util.rz_strbuf_appendf(&definition, "struct %s {", class.name)
		has_fields := false
		for node := bin_first_node(class.fields); node != nil; node = node.next {
			field := (^binary.Bin_Class_Field)(node.val)
			if field.name == nil {
				continue
			}
			type := objc_type_as_c(field.type)
			defer util.free(rawptr(type))
			name := objc_plain_name(field.name)
			defer util.free(rawptr(name))
			util.rz_strbuf_appendf(&definition, " %s %s;", type, name)
			has_fields = true
		}
		if has_fields {
			util.rz_strbuf_append(&definition, " }")
			rz_types_define(core, cstring(util.rz_strbuf_get(&definition)))
		}
	}
	return true
}
