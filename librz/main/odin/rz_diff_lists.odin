// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: how the entries of the lists of a file are compared and printed.
package rz_main

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import diff "rz:diff/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Used to sort a list, and to compare it with that of another file.
Diff_List_Methods :: struct {
	hash:      diff.Element_Hash,
	compare:   diff.Compare,
	stringify: diff.Stringify,
}

Diff_List_Kind :: struct {
	// For the error messages.
	name:           cstring,
	methods:        Diff_List_Methods,
	// For the option -A. The members are nil if it changes nothing.
	addressed:      Diff_List_Methods,
	// Whether addressed also gives the order, which otherwise ignores the addresses.
	sort_addressed: bool,
}

// Constant, but the relocations of the procedures forbid rodata. The types which are not a
// list of a file have no name.
DIFF_LIST_KINDS := #partial [Diff_Type]Diff_List_Kind {
	.Classes = {
		name = "classes",
		methods = {class_hash, class_compare, class_stringify},
		addressed = {class_hash_address, class_compare_address, class_stringify_address},
	},
	.Entries = {name = "entries", methods = {entry_hash, entry_compare, entry_stringify}},
	.Fields = {
		name = "fields",
		methods = {field_hash, field_compare, field_stringify},
		addressed = {field_hash_address, field_compare_address, field_stringify_address},
		sort_addressed = true,
	},
	.Imports = {name = "imports", methods = {import_hash, import_compare, import_stringify}},
	.Libraries = {name = "libraries", methods = {library_hash, library_compare, library_stringify}},
	.Sections = {
		name = "sections",
		methods = {section_hash, section_compare, section_stringify},
		addressed = {section_hash_address, section_compare_address, section_stringify_address},
	},
	.Strings = {
		name = "strings",
		methods = {string_hash, string_compare, string_stringify},
		addressed = {string_hash_address, string_compare_address, string_stringify_address},
	},
	.Symbols = {
		name = "symbols",
		methods = {symbol_hash, symbol_compare, symbol_stringify},
		addressed = {symbol_hash_address, symbol_compare_address, symbol_stringify_address},
	},
}

@(private = "file")
hash_text :: proc "contextless" (text: cstring) -> u32 {
	return diff.rz_diff_hash_data(([^]u8)(text), u32(len(text)))
}

@(private = "file")
hash_number :: proc "contextless" (number: u64) -> u32 {
	return u32(number >> 32) ~ u32(number)
}

// nil comes first.
@(private = "file")
compare_texts :: proc "contextless" (a, b: cstring) -> c.int {
	switch {
	case rawptr(a) == rawptr(b):
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	return libc.strcmp(a, b)
}

// The largest number comes first. Addresses are signed here.
@(private = "file")
compare_numbers :: proc "contextless" (a, b: u64) -> c.int {
	return c.int(i64(b) > i64(a)) - c.int(i64(b) < i64(a))
}

@(private = "file")
text_or :: proc "contextless" (text, default: cstring) -> cstring {
	return text if text != nil else default
}

@(private = "file")
import_hash :: proc "c" (element: rawptr) -> u32 {
	entry := (^binary.Bin_Import)(element)
	return hash_text(entry.name) ~ hash_text(entry.bind) ~ hash_text(entry.type)
}

@(private = "file")
import_compare :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_Import)(element), (^binary.Bin_Import)(other)
	if order := compare_texts(a.name, b.name); order != 0 {
		return order
	}
	if order := compare_texts(a.bind, b.bind); order != 0 {
		return order
	}
	return compare_texts(a.type, b.type)
}

@(private = "file")
import_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	entry := (^binary.Bin_Import)(element)
	util.rz_strbuf_setf(
		text,
		"%-7s %-7s %s\n",
		text_or(entry.bind, binary.BIN_BIND_UNKNOWN_STR),
		text_or(entry.type, binary.BIN_TYPE_UNKNOWN_STR),
		entry.name,
	)
}

@(private = "file")
symbol_hash :: proc "c" (element: rawptr) -> u32 {
	return hash_text((^binary.Bin_Symbol)(element).name)
}

@(private = "file")
symbol_hash_address :: proc "c" (element: rawptr) -> u32 {
	symbol := (^binary.Bin_Symbol)(element)
	return(
		hash_text(symbol.name) ~
		hash_text(symbol.dname) ~
		hash_text(symbol.libname) ~
		hash_text(symbol.classname) ~
		hash_number(symbol.vaddr) ~
		hash_number(symbol.paddr) \
	)
}

@(private = "file")
symbol_compare :: proc "c" (element, other: rawptr) -> c.int {
	return compare_texts((^binary.Bin_Symbol)(element).name, (^binary.Bin_Symbol)(other).name)
}

@(private = "file")
symbol_compare_address :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_Symbol)(element), (^binary.Bin_Symbol)(other)
	if order := compare_texts(a.classname, b.classname); order != 0 {
		return order
	}
	if order := compare_texts(a.libname, b.libname); order != 0 {
		return order
	}
	if order := compare_texts(a.dname, b.dname); order != 0 {
		return order
	}
	if order := compare_texts(a.name, b.name); order != 0 {
		return order
	}
	if order := compare_numbers(a.paddr, b.paddr); order != 0 {
		return order
	}
	return compare_numbers(a.vaddr, b.vaddr)
}

@(private = "file")
symbol_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	symbol := (^binary.Bin_Symbol)(element)
	util.rz_strbuf_setf(text, "%s %s %s\n", symbol.libname, symbol.classname, symbol.name)
}

@(private = "file")
symbol_stringify_address :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	symbol := (^binary.Bin_Symbol)(element)
	util.rz_strbuf_setf(
		text,
		"virt: 0x%016llx phys: 0x%016llx %s %s %s\n",
		symbol.vaddr,
		symbol.paddr,
		symbol.libname,
		symbol.classname,
		symbol.name,
	)
}

@(private = "file")
string_hash :: proc "c" (element: rawptr) -> u32 {
	return hash_text((^binary.Bin_String)(element).string)
}

@(private = "file")
string_hash_address :: proc "c" (element: rawptr) -> u32 {
	entry := (^binary.Bin_String)(element)
	return hash_text(entry.string) ~ hash_number(entry.vaddr) ~ hash_number(entry.paddr)
}

@(private = "file")
string_compare :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_String)(element), (^binary.Bin_String)(other)
	if order := compare_numbers(u64(a.size), u64(b.size)); order != 0 {
		return order
	}
	return compare_texts(a.string, b.string)
}

@(private = "file")
string_compare_address :: proc "c" (element, other: rawptr) -> c.int {
	if order := string_compare(element, other); order != 0 {
		return order
	}
	a, b := (^binary.Bin_String)(element), (^binary.Bin_String)(other)
	if order := compare_numbers(a.paddr, b.paddr); order != 0 {
		return order
	}
	return compare_numbers(a.vaddr, b.vaddr)
}

@(private = "file")
string_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	util.rz_strbuf_setf(text, "%s\n", (^binary.Bin_String)(element).string)
}

@(private = "file")
string_stringify_address :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	entry := (^binary.Bin_String)(element)
	util.rz_strbuf_setf(
		text,
		"virt: 0x%016llx phys: 0x%016llx %s\n",
		entry.vaddr,
		entry.paddr,
		entry.string,
	)
}

@(private = "file")
class_hash :: proc "c" (element: rawptr) -> u32 {
	class := (^binary.Bin_Class)(element)
	return hash_text(class.name) ~ hash_text(class.super)
}

@(private = "file")
class_hash_address :: proc "c" (element: rawptr) -> u32 {
	return class_hash(element) ~ hash_number((^binary.Bin_Class)(element).addr)
}

@(private = "file")
class_compare :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_Class)(element), (^binary.Bin_Class)(other)
	if order := compare_texts(a.super, b.super); order != 0 {
		return order
	}
	return compare_texts(a.name, b.name)
}

@(private = "file")
class_compare_address :: proc "c" (element, other: rawptr) -> c.int {
	if order := class_compare(element, other); order != 0 {
		return order
	}
	return compare_numbers((^binary.Bin_Class)(element).addr, (^binary.Bin_Class)(other).addr)
}

@(private = "file")
class_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	class := (^binary.Bin_Class)(element)
	util.rz_strbuf_setf(text, "%s %s\n", text_or(class.super, ""), class.name)
}

@(private = "file")
class_stringify_address :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	class := (^binary.Bin_Class)(element)
	util.rz_strbuf_setf(text, "0x%016llx %s %s\n", class.addr, text_or(class.super, ""), class.name)
}

@(private = "file")
entry_hash :: proc "c" (element: rawptr) -> u32 {
	entry := (^binary.Bin_Addr)(element)
	return(
		hash_text("entry") ~
		hash_number(entry.vaddr) ~
		hash_number(entry.paddr) ~
		u32(entry.type) \
	)
}

@(private = "file")
entry_compare :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_Addr)(element), (^binary.Bin_Addr)(other)
	if order := compare_numbers(a.paddr, b.paddr); order != 0 {
		return order
	}
	if order := compare_numbers(a.vaddr, b.vaddr); order != 0 {
		return order
	}
	return compare_numbers(u64(a.type), u64(b.type))
}

@(private = "file")
entry_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	entry := (^binary.Bin_Addr)(element)
	name: cstring
	switch binary.Bin_Entry_Type(entry.type) {
	case .Program:
		name = "program"
	case .Main:
		name = "main"
	case .Init:
		name = "init"
	case .Fini:
		name = "fini"
	case .Tls:
		name = "tls"
	case .Preinit:
		name = "preinit"
	case:
		name = "unknown"
	}
	util.rz_strbuf_setf(
		text,
		"virt: 0x%016llx phys: 0x%016llx entry %s\n",
		entry.vaddr,
		entry.paddr,
		name,
	)
}

@(private = "file")
library_hash :: proc "c" (element: rawptr) -> u32 {
	return hash_text(cstring(element))
}

@(private = "file")
library_compare :: proc "c" (element, other: rawptr) -> c.int {
	return compare_texts(cstring(element), cstring(other))
}

@(private = "file")
library_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	util.rz_strbuf_setf(text, "%s\n", text_or(cstring(element), ""))
}

@(private = "file")
section_hash :: proc "c" (element: rawptr) -> u32 {
	section := (^binary.Bin_Section)(element)
	return hash_text(section.name) ~ section.perm ~ hash_number(section.align)
}

@(private = "file")
section_hash_address :: proc "c" (element: rawptr) -> u32 {
	section := (^binary.Bin_Section)(element)
	return(
		section_hash(element) ~
		hash_number(section.vsize) ~
		hash_number(section.size) ~
		hash_number(section.vaddr) ~
		hash_number(section.paddr) \
	)
}

@(private = "file")
section_compare :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_Section)(element), (^binary.Bin_Section)(other)
	if order := compare_texts(a.name, b.name); order != 0 {
		return order
	}
	if order := compare_numbers(u64(a.perm), u64(b.perm)); order != 0 {
		return order
	}
	return compare_numbers(a.align, b.align)
}

@(private = "file")
section_compare_address :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_Section)(element), (^binary.Bin_Section)(other)
	if order := compare_texts(a.name, b.name); order != 0 {
		return order
	}
	if order := compare_numbers(a.size, b.size); order != 0 {
		return order
	}
	if order := compare_numbers(a.vsize, b.vsize); order != 0 {
		return order
	}
	if order := compare_numbers(a.paddr, b.paddr); order != 0 {
		return order
	}
	if order := compare_numbers(a.vaddr, b.vaddr); order != 0 {
		return order
	}
	return section_compare(element, other)
}

@(private = "file")
permissions_text :: proc "contextless" (permissions: u32) -> [5]u8 {
	return {
		's' if permissions & io.PERM_SHAR != 0 else '-',
		'r' if permissions & io.PERM_R != 0 else '-',
		'w' if permissions & io.PERM_W != 0 else '-',
		'x' if permissions & io.PERM_X != 0 else '-',
		0,
	}
}

@(private = "file")
section_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	section := (^binary.Bin_Section)(element)
	permissions := permissions_text(section.perm)
	util.rz_strbuf_setf(
		text,
		"align: 0x%08llx %s %s\n",
		section.align,
		cstring(&permissions[0]),
		section.name,
	)
}

@(private = "file")
section_stringify_address :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	section := (^binary.Bin_Section)(element)
	permissions := permissions_text(section.perm)
	util.rz_strbuf_setf(
		text,
		"virt: 0x%016llx:0x%04llx phys: 0x%016llx:0x%04llx align: 0x%08llx %s %s\n",
		section.vaddr,
		section.vsize,
		section.paddr,
		section.size,
		section.align,
		cstring(&permissions[0]),
		section.name,
	)
}

@(private = "file")
field_hash :: proc "c" (element: rawptr) -> u32 {
	field := (^binary.Bin_Field)(element)
	return hash_text(field.name) ~ hash_text(field.type)
}

@(private = "file")
field_hash_address :: proc "c" (element: rawptr) -> u32 {
	field := (^binary.Bin_Field)(element)
	return field_hash(element) ~ hash_number(field.paddr) ~ hash_number(field.vaddr)
}

@(private = "file")
field_compare :: proc "c" (element, other: rawptr) -> c.int {
	a, b := (^binary.Bin_Field)(element), (^binary.Bin_Field)(other)
	if order := compare_texts(a.name, b.name); order != 0 {
		return order
	}
	return compare_texts(a.type, b.type)
}

@(private = "file")
field_compare_address :: proc "c" (element, other: rawptr) -> c.int {
	if order := field_compare(element, other); order != 0 {
		return order
	}
	a, b := (^binary.Bin_Field)(element), (^binary.Bin_Field)(other)
	if order := compare_numbers(u64(a.size), u64(b.size)); order != 0 {
		return order
	}
	if order := compare_numbers(a.paddr, b.paddr); order != 0 {
		return order
	}
	return compare_numbers(a.vaddr, b.vaddr)
}

@(private = "file")
field_stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	field := (^binary.Bin_Field)(element)
	util.rz_strbuf_setf(text, "%s %s\n", text_or(field.type, ""), field.name)
}

@(private = "file")
field_stringify_address :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	field := (^binary.Bin_Field)(element)
	util.rz_strbuf_setf(
		text,
		"virt: 0x%016llx phys: 0x%016llx %-8s %s\n",
		field.vaddr,
		field.paddr,
		text_or(field.type, ""),
		field.name,
	)
}
