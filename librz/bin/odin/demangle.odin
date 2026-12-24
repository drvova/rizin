// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c/libc"
import demangler "rz:demangler/odin"
import util "rz:util/odin"

@(private = "file")
starts_with :: #force_inline proc "contextless" (text: cstring, prefix: string) -> bool {
	bytes := ([^]u8)(text)
	for character, i in transmute([]u8)prefix {
		if bytes[i] != character {
			return false
		}
	}
	return true
}

// Returns the part of a name which can be mangled, or nil.
@(private = "file")
mangled_part :: proc "contextless" (name: cstring) -> cstring {
	if name == nil || starts_with(name, "__OBJC_$") {
		return nil
	}
	name := name
	bytes := ([^]u8)(name)
	if starts_with(name, "__OBJC_") || (starts_with(name, "__D") && bytes[3] - '0' < 10) {
		name = cstring(bytes[1:])
	}
	return name if !util.str_is_empty(name) else nil
}

// Returns whether there is a new demangled name. An existing one is only
// replaced with force, also by nil.
demangle_symbol :: proc "contextless" (
	symbol: ^Bin_Symbol,
	plugin: ^demangler.Demangler_Plugin,
	flags: demangler.Demangler_Flags,
	force: bool,
) -> bool {
	if plugin == nil || (symbol.dname != nil && !force) {
		return false
	}
	mangled := mangled_part(symbol.name)
	if mangled == nil {
		return false
	}
	util.free(rawptr(symbol.dname))
	symbol.dname = plugin.demangle(mangled, flags)
	return symbol.dname != nil
}

// Returns whether there is a new demangled name. An existing one is only
// replaced with force.
demangle_import :: proc "contextless" (
	import_: ^Bin_Import,
	plugin: ^demangler.Demangler_Plugin,
	flags: demangler.Demangler_Flags,
	force: bool,
) -> bool {
	if plugin == nil || (import_.dname != nil && !force) {
		return false
	}
	mangled := mangled_part(import_.name)
	if mangled == nil {
		return false
	}
	demangled := plugin.demangle(mangled, flags)
	if demangled == nil {
		return false
	}
	util.free(rawptr(import_.dname))
	import_.dname = demangled
	return true
}

demangle_object_again :: proc "contextless" (
	object: ^Bin_Object,
	plugin: ^demangler.Demangler_Plugin,
	flags: demangler.Demangler_Flags,
) {
	if storage := object.relocs; storage != nil {
		for reloc in storage.relocs[:storage.relocs_count] {
			if reloc.import_ != nil {
				demangle_import(reloc.import_, plugin, flags, true)
			}
			if reloc.symbol != nil {
				demangle_symbol(reloc.symbol, plugin, flags, true)
			}
		}
	}
	for import_ in elements(object.imports, Bin_Import) {
		demangle_import(import_, plugin, flags, true)
	}
	for symbol in elements(object.symbols, Bin_Symbol) {
		demangle_symbol(symbol, plugin, flags, true)
	}
}

demangler_of_language :: proc "contextless" (bin: ^Bin, language: Bin_Language) -> ^demangler.Demangler_Plugin {
	name := rz_bin_language_to_string(language_without_blocks(language))
	return demangler.rz_demangler_plugin_get(bin.demangler, name) if name != nil else nil
}

// Returns the demangled text for the caller to free. Without bin, only the
// built-in languages are known.
@(export)
rz_bin_demangle :: proc "c" (bin: ^Bin, language, mangled: cstring) -> cstring {
	if util.str_is_empty(mangled) {
		return nil
	}
	flags := demangler.rz_demangler_get_flags(bin.demangler) if bin != nil else demangler.Demangler_Flags.Simplify
	#partial switch language_without_blocks(rz_bin_language_to_id(language)) {
	case .Kotlin, .Groovy, .Dart, .Java:
		return demangler.rz_demangler_java(mangled, flags)
	case .Objc:
		return demangler.rz_demangler_objc(mangled, flags)
	case .Msvc:
		return demangler.rz_demangler_msvc(mangled, flags)
	case .Pascal:
		return demangler.rz_demangler_pascal(mangled, flags)
	case .Rust:
		return demangler.rz_demangler_rust(mangled, flags)
	case .Cxx:
		return demangler.rz_demangler_cxx(mangled, flags)
	case .Dlang:
		return demangler.rz_demangler_dlang(mangled, flags)
	case .Swift:
		return demangler.rz_demangler_swift(mangled, flags)
	}
	if bin == nil || util.str_is_empty(language) {
		return nil
	}
	demangled: cstring
	found := demangler.rz_demangler_resolve(bin.demangler, mangled, language, &demangled)
	return demangled if found else nil
}

@(private = "file")
is_upper :: #force_inline proc "contextless" (character: u8) -> bool {
	return character - 'A' < 26
}

// Adds what follows the separator at the index in the name to the class in
// front of it. The name is unchanged after that.
@(private = "file")
add_member :: proc "contextless" (object: ^Bin_Object, name: cstring, separator: int, paddr, vaddr: u64, is_method: bool) {
	bytes := ([^]u8)(name)
	// A name in the global namespace is in no class.
	if separator <= 0 || bytes[separator + 2] == 0 {
		return
	}
	member := cstring(bytes[separator + 2:])
	bytes[separator] = 0
	if is_method {
		rz_bin_object_add_method(object, name, member, paddr, vaddr)
	} else {
		rz_bin_object_add_field(object, name, member, paddr, vaddr)
	}
	bytes[separator] = ':'
}

@(private = "file")
add_rust_name :: proc "contextless" (object: ^Bin_Object, name, type: cstring, paddr, vaddr: u64) {
	if type == nil {
		return
	}
	text := string(name)
	separator := -1
	for i := 0; i + 1 < len(text); i += 1 {
		if text[i] == ':' && text[i + 1] == ':' {
			separator = i
			i += 1
		}
	}
	type := string(type)
	is_method := type == BIN_TYPE_FUNC_STR || type == BIN_TYPE_IFACE_STR || type == BIN_TYPE_METH_STR
	add_member(object, name, separator, paddr, vaddr, is_method)
}

@(private = "file")
ANONYMOUS_NAMESPACE :: "(anonymous namespace)::"

// Returns the index of the last `::` which is not in the arguments of a
// template, or -1.
@(private = "file")
find_cxx_separator :: proc "contextless" (text: string) -> int {
	separator := -1
	depth := 0
	for character, i in transmute([]u8)text {
		switch character {
		case '<':
			depth += 1
		case '>':
			depth = max(depth - 1, 0)
		case ':':
			// The caller has at least one more character.
			if depth == 0 && raw_data(text)[i + 1] == ':' {
				separator = i
			}
		}
	}
	return separator
}

@(private = "file")
add_cxx_name :: proc "contextless" (object: ^Bin_Object, name: cstring, paddr, vaddr: u64) {
	// Such a symbol has no name of its own, like `vtable for Class`.
	if util.strstr(name, " for ") != nil || util.strstr(name, " to ") != nil {
		return
	}
	bytes := ([^]u8)(name)
	arguments := libc.strchr(
		cstring(bytes[len(ANONYMOUS_NAMESPACE):]) if starts_with(name, ANONYMOUS_NAMESPACE) else name,
		'(',
	)
	is_method := arguments != nil
	length := int(uintptr(arguments) - uintptr(rawptr(name))) if is_method else max(len(name) - 1, 0)
	add_member(object, name, find_cxx_separator(string(bytes[:length])), paddr, vaddr, is_method)
}

@(private = "file")
METACLASS :: "type metadata for "

@(private = "file")
add_swift_symbol :: proc "contextless" (object: ^Bin_Object, symbol: ^Bin_Symbol) {
	if util.str_is_empty(symbol.dname) {
		return
	}
	if class := util.strstr(symbol.dname, METACLASS); class != nil && util.strstr(symbol.dname, "full " + METACLASS) == nil {
		name := cstring(([^]u8)(class)[len(METACLASS):])
		if !util.str_is_empty(name) {
			rz_bin_object_add_field(object, name, symbol.dname, symbol.paddr, symbol.vaddr)
		}
	}

	// A method is e.g. `main.Class.init()`.
	module_end := libc.strchr(symbol.dname, '.')
	class_end := libc.strchr(cstring(module_end[1:]), '.') if module_end != nil else nil
	if class_end == nil || class_end[1] == 0 {
		return
	}
	bytes := ([^]u8)(symbol.dname)
	length := int(uintptr(class_end) - uintptr(bytes))
	for character in bytes[:length] {
		if character == ' ' || character == '(' || character == ')' {
			return
		}
	}
	class_name := util.rz_str_ndup(bytes, length)
	if class_name == nil {
		return
	}
	util.free(rawptr(symbol.classname))
	symbol.classname = class_name
	rz_bin_object_add_class(object, class_name, nil, max(u64))
	rz_bin_object_add_method(object, class_name, cstring(class_end[1:]), symbol.paddr, symbol.vaddr)
}

@(private = "file")
add_objc_symbol :: proc "contextless" (object: ^Bin_Object, symbol: ^Bin_Symbol) {
	if symbol.classname == nil {
		bytes := ([^]u8)(symbol.dname)
		dot := libc.strchr(symbol.dname, '.')
		if dot == nil {
			return
		}
		if is_upper(bytes[0]) {
			symbol.classname = util.rz_str_ndup(bytes, int(uintptr(dot) - uintptr(bytes)))
		} else if is_upper(dot[1]) {
			class := dot[1:]
			end := libc.strchr(cstring(class), '.')
			if end != nil {
				symbol.classname = util.rz_str_ndup(class, int(uintptr(end) - uintptr(class)))
			}
		}
	}
	if symbol.classname != nil {
		rz_bin_object_add_class(object, symbol.classname, nil, max(u64))
	}
}

// Adds the class in the demangled name of the symbol. Languages with blocks
// are left out.
add_symbol_to_class :: proc "contextless" (object: ^Bin_Object, symbol: ^Bin_Symbol) {
	#partial switch object.lang {
	case .Rust:
		add_rust_name(object, symbol.dname, symbol.type, symbol.paddr, symbol.vaddr)
	case .Cxx:
		add_cxx_name(object, symbol.dname, symbol.paddr, symbol.vaddr)
	case .Objc:
		add_objc_symbol(object, symbol)
	case .Swift:
		add_swift_symbol(object, symbol)
	}
}

// Adds the class in the demangled name of the import, whose address is unknown.
add_import_to_class :: proc "contextless" (object: ^Bin_Object, import_: ^Bin_Import) {
	#partial switch object.lang {
	case .Rust:
		add_rust_name(object, import_.dname, import_.type, max(u64), max(u64))
	case .Cxx:
		add_cxx_name(object, import_.dname, max(u64), max(u64))
	}
}
