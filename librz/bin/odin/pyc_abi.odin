// SPDX-FileCopyrightText: 2016 c0riolis
// SPDX-FileCopyrightText: 2016 Tardy
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The disassembler and the analysis of rz_arch read these records through
// Bin_Object.bin_obj, so they mirror format/pyc/marshal.h.

// Mirrors pyc_marshal_type, the characters in front of the objects.
Pyc_Type :: enum c.int {
	Ascii                = 'a',
	Ascii_Interned       = 'A',
	Binary_Complex       = 'y',
	Binary_Float         = 'g',
	// The code objects of Python 0.9.
	Code_V0              = 'C',
	Code                 = 'c',
	Complex              = 'x',
	Dict                 = '{',
	Ellipsis             = '.',
	False                = 'F',
	Float                = 'f',
	Frozenset            = '>',
	Int64                = 'I',
	Interned             = 't',
	Int                  = 'i',
	List                 = '[',
	Long                 = 'l',
	None                 = 'N',
	Null                 = '0',
	Ref                  = 'r',
	Set                  = '<',
	Short_Ascii_Interned = 'Z',
	Short_Ascii          = 'z',
	Small_Tuple          = ')',
	Stop_Iteration       = 'S',
	String_Ref           = 'R',
	String               = 's',
	True                 = 'T',
	Tuple                = '(',
	Unicode              = 'u',
	Unknown              = '?',
	Slice                = ':',
}

// Set in the byte of the type if other objects can refer to this one.
PYC_FLAG_REF :: 0x80

// Mirrors pyc_object.
Pyc_Object :: struct {
	type: Pyc_Type,
	// Bytes of a string, 0 for other types.
	size: u32,
	// Depends on the type: a Pointer_Vector of ^Pyc_Object, a ^Pyc_Code_Object, or text. A
	// Slice is a vector too, and so is a Dict with alternating keys and values.
	data: rawptr,
}

// Mirrors pyc_code_object. The lists of names are never nil and only have strings.
Pyc_Code_Object :: struct {
	argcount:        u32,
	posonlyargcount: u32,
	kwonlyargcount:  u32,
	nlocals:         u32,
	stacksize:       u32,
	flags:           u32,
	code:            ^Pyc_Object,
	consts:          ^Pyc_Object,
	names:           ^Pyc_Object,
	varnames:        ^Pyc_Object,
	freevars:        ^Pyc_Object,
	cellvars:        ^Pyc_Object,
	filename:        ^Pyc_Object,
	name:            ^Pyc_Object,
	firstlineno:     u32,
	lnotab:          ^Pyc_Object,
	// The range of the instructions.
	start_offset:    i64,
	end_offset:      i64,
	// The next four exist since Python 3.11.
	localsplusnames: ^Pyc_Object,
	localspluskinds: ^Pyc_Object,
	qualname:        ^Pyc_Object,
	exceptiontable:  ^Pyc_Object,
	// It has a section and a symbol.
	is_listed:       c.bool,
}

// Mirrors struct pyc_version.
Pyc_Version :: struct {
	magic:    u32,
	version:  cstring,
	revision: cstring,
}

// Mirrors RzBinPycObj. All objects belong to objects, the other lists and the
// objects only refer to them.
Pyc_Context :: struct {
	// Offset of the first code object with its type.
	code_start_offset: u64,
	version:           Pyc_Version,
	// Elements are ^Pyc_Object.
	interned_table:    ^util.Pointer_Vector,
	// Elements are ^Bin_Section.
	sections_cache:    ^util.Pointer_Vector,
	// Elements are ^Bin_String.
	strings_cache:     ^util.Pointer_Vector,
	// Elements are ^Bin_Symbol.
	symbols_cache:     ^util.Pointer_Vector,
	// Lists, the first one has all ^Pyc_Code_Object which are listed.
	shared:            ^util.List,
	// The objects which can be referred to by their index, elements are ^Pyc_Object.
	refs:              ^util.Pointer_Vector,
	magic_int:         u32,
	symbols_ordinal:   u32,
	// Elements are ^Pyc_Object.
	objects:           ^util.Pointer_Vector,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Pyc_Type) == 4)
	#assert(offset_of(Pyc_Object, size) == 4)
	#assert(offset_of(Pyc_Object, data) == 8)
	#assert(size_of(Pyc_Object) == 16)
	#assert(offset_of(Pyc_Code_Object, code) == 24)
	#assert(offset_of(Pyc_Code_Object, name) == 80)
	#assert(offset_of(Pyc_Code_Object, firstlineno) == 88)
	#assert(offset_of(Pyc_Code_Object, lnotab) == 96)
	#assert(offset_of(Pyc_Code_Object, start_offset) == 104)
	#assert(offset_of(Pyc_Code_Object, end_offset) == 112)
	#assert(offset_of(Pyc_Code_Object, localsplusnames) == 120)
	#assert(offset_of(Pyc_Code_Object, exceptiontable) == 144)
	#assert(offset_of(Pyc_Code_Object, is_listed) == 152)
	#assert(size_of(Pyc_Code_Object) == 160)
	#assert(offset_of(Pyc_Version, version) == 8)
	#assert(offset_of(Pyc_Version, revision) == 16)
	#assert(size_of(Pyc_Version) == 24)
	#assert(offset_of(Pyc_Context, version) == 8)
	#assert(offset_of(Pyc_Context, interned_table) == 32)
	#assert(offset_of(Pyc_Context, shared) == 64)
	#assert(offset_of(Pyc_Context, refs) == 72)
	#assert(offset_of(Pyc_Context, magic_int) == 80)
	#assert(offset_of(Pyc_Context, symbols_ordinal) == 84)
	#assert(offset_of(Pyc_Context, objects) == 88)
	#assert(size_of(Pyc_Context) == 96)
}

pyc_is_list :: proc "contextless" (type: Pyc_Type) -> bool {
	#partial switch type {
	case .Small_Tuple, .Tuple, .List, .Set, .Frozenset, .Dict, .Slice:
		return true
	}
	return false
}

pyc_is_code :: proc "contextless" (type: Pyc_Type) -> bool {
	return type == .Code_V0 || type == .Code
}

pyc_is_string :: proc "contextless" (type: Pyc_Type) -> bool {
	#partial switch type {
	case .Ascii, .String, .Interned, .String_Ref, .Unicode:
		return true
	}
	return false
}

// The elements of an object with a type of pyc_is_list().
pyc_elements :: proc "contextless" (object: ^Pyc_Object) -> []^Pyc_Object {
	return elements((^util.Pointer_Vector)(object.data), Pyc_Object)
}

pyc_free_data :: proc "contextless" (type: Pyc_Type, data: rawptr) {
	if pyc_is_list(type) {
		util.rz_pvector_free((^util.Pointer_Vector)(data))
	} else if type != .String_Ref {
		// Such an object shares the text of the interned string.
		util.free(data)
	}
}

// Free an object, but not the ones which it refers to.
pyc_free_object :: proc "c" (pointer: rawptr) {
	object := (^Pyc_Object)(pointer)
	if object != nil {
		pyc_free_data(object.type, object.data)
		util.free(object)
	}
}
