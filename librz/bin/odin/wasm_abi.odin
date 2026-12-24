// SPDX-FileCopyrightText: 2017-2018 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Mirrors wasm.h. test_bin_wasm.c checks the C side of the layouts. The offsets are
// relative to the start of the file and have 32 bits.
// See https://webassembly.github.io/spec/core/binary/modules.html

WASM_END_OF_CODE :: 0x0b

// Mirrors RZ_BIN_WASM_SECTION_*.
Wasm_Section_Id :: enum u8 {
	Custom   = 0,
	Type     = 1,
	Import   = 2,
	Function = 3,
	Table    = 4,
	Memory   = 5,
	Global   = 6,
	Export   = 7,
	Start    = 8,
	Element  = 9,
	Code     = 10,
	Data     = 11,
}

// Mirrors RzBinWasmExternalKind.
Wasm_External_Kind :: enum u8 {
	Function = 0,
	Table    = 1,
	Memory   = 2,
	Global   = 3,
}

// Mirrors RzBinWasmCustomNameType.
Wasm_Name_Kind :: enum u8 {
	Module   = 0,
	Function = 1,
	Local    = 2,
}

// Mirrors RzBinWasmResizableLimits.
Wasm_Limits :: struct {
	// The maximum is present if this is not 0.
	flags:   u8,
	initial: u32,
	maximum: u32,
}

// Mirrors RzBinWasmName.
Wasm_Name :: struct {
	length: u32,
	name:   cstring,
}

// Mirrors RzBinWasmSection.
Wasm_Section :: struct {
	id:             Wasm_Section_Id,
	size:           u32,
	name_length:    u32,
	name:           cstring,
	offset:         u32,
	// The part behind the name and the number of elements.
	payload:        u32,
	payload_length: u32,
	count:          u32,
}

// Mirrors RzBinWasmTypeEntry. The types of values have 7 bits.
Wasm_Type :: struct {
	form:            u8,
	parameter_count: u32,
	parameters:      [^]i8,
	return_count:    u8,
	// Of the first result.
	return_type:     i8,
}

// Mirrors RzBinWasmImportEntry.
Wasm_Import :: struct {
	module_length: u32,
	module:        cstring,
	field_length:  u32,
	field:         cstring,
	kind:          Wasm_External_Kind,
	using _:       struct #raw_union {
		// Index of the type.
		function: u32,
		global:   struct {
			type:    i8,
			mutable: u8,
		},
		table:    struct {
			type:   i8,
			limits: Wasm_Limits,
		},
		memory:   Wasm_Limits,
	},
}

// Mirrors RzBinWasmTableEntry.
Wasm_Table :: struct {
	type:   i8,
	limits: Wasm_Limits,
}

// Mirrors RzBinWasmMemoryEntry.
Wasm_Memory :: struct {
	limits: Wasm_Limits,
}

// Mirrors RzBinWasmGlobalEntry.
Wasm_Global :: struct {
	type:        u8,
	mutable:     u8,
	// Not set.
	init_length: c.size_t,
}

// Mirrors RzBinWasmExportEntry.
Wasm_Export :: struct {
	field_length: u32,
	field:        cstring,
	kind:         Wasm_External_Kind,
	index:        u32,
}

// Mirrors RzBinWasmStartEntry.
Wasm_Start :: struct {
	index: u32,
}

// Mirrors RzBinWasmLocalEntry.
Wasm_Local :: struct {
	count: u32,
	type:  i8,
}

// Mirrors RzBinWasmCodeEntry.
Wasm_Code :: struct {
	body_size:   u32,
	local_count: u32,
	locals:      [^]Wasm_Local,
	// Offset and size of the instructions.
	code:        u32,
	length:      u32,
	last_byte:   u8,
}

// Mirrors RzBinWasmDataEntry.
Wasm_Data :: struct {
	// Index of the memory.
	index:         u32,
	// Size of the expression with the address.
	offset_length: c.size_t,
	size:          u32,
	data:          u32,
}

// Mirrors RzBinWasmCustomNameFunctionNames.
Wasm_Function_Names :: struct {
	count: u32,
	// ^Wasm_Name by the index of the function.
	names: ^util.HtUP,
}

// Mirrors RzBinWasmCustomNameLocalName.
Wasm_Local_Names :: struct {
	// Index of the function.
	index: u32,
	count: u32,
	// ^Wasm_Name by the index of the local.
	names: ^util.HtUP,
}

// Mirrors RzBinWasmCustomNameLocalNames.
Wasm_All_Local_Names :: struct {
	count:     u32,
	// Elements are ^Wasm_Local_Names.
	functions: ^util.List,
}

// Mirrors RzBinWasmCustomNameEntry.
Wasm_Names :: struct {
	kind:    Wasm_Name_Kind,
	size:    u32,
	// Not set.
	payload: u8,
	using _: struct #raw_union {
		module:   ^Wasm_Name,
		function: ^Wasm_Function_Names,
		local:    ^Wasm_All_Local_Names,
	},
}

// Mirrors RzBinWasmObj. The elements of the lists are pointers.
Wasm_File :: struct {
	buffer:     ^util.Buffer,
	size:       c.size_t,
	// Offset of the start function, or 0.
	entrypoint: u32,
	sections:   ^util.List,
	types:      ^util.List,
	imports:    ^util.List,
	exports:    ^util.List,
	tables:     ^util.List,
	memories:   ^util.List,
	globals:    ^util.List,
	// Always nil, element segments are not decoded.
	elements:   ^util.List,
	codes:      ^util.List,
	datas:      ^util.List,
	start:      ^Wasm_Start,
	// Parts of the name section, nil if it is malformed.
	names:      ^util.List,
}

#assert(size_of(Wasm_Limits) == 12)
#assert(size_of(Wasm_Table) == 16)
#assert(size_of(Wasm_Local) == 8)

when size_of(rawptr) == 8 {
	#assert(size_of(Wasm_Name) == 16)
	#assert(offset_of(Wasm_Section, name_length) == 8)
	#assert(offset_of(Wasm_Section, offset) == 24)
	#assert(size_of(Wasm_Section) == 40)
	#assert(offset_of(Wasm_Type, return_type) == 17)
	#assert(size_of(Wasm_Type) == 24)
	#assert(offset_of(Wasm_Import, kind) == 32)
	#assert(offset_of(Wasm_Import, function) == 36)
	#assert(size_of(Wasm_Import) == 56)
	#assert(size_of(Wasm_Global) == 16)
	#assert(offset_of(Wasm_Export, index) == 20)
	#assert(size_of(Wasm_Export) == 24)
	#assert(offset_of(Wasm_Code, code) == 16)
	#assert(size_of(Wasm_Code) == 32)
	#assert(size_of(Wasm_Data) == 24)
	#assert(size_of(Wasm_Names) == 24)
	#assert(offset_of(Wasm_Names, module) == 16)
	#assert(offset_of(Wasm_File, elements) == 80)
	#assert(offset_of(Wasm_File, names) == 112)
	#assert(size_of(Wasm_File) == 120)
}
