// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

// Records of STABS, the debug information of old toolchains, which is described
// in rz_bin_stabs.h. The section .stab has records of 12 bytes in the byte order
// of the file:
//
//     | strx (4) | type (1) | other (1) | desc (2) | value (4) |
//
// strx is an offset into the strings of the compilation unit in .stabstr. Each
// unit starts with a header, whose value is the size of its strings, and they
// follow behind those of the unit before it.

// Mirrors RzBinStabsType. The type of a record can have any other value, too.
Stabs_Type :: enum c.uint {
	Undefined     = 0x00,
	Global        = 0x20,
	Function_Name = 0x22,
	Function      = 0x24,
	Static_Data   = 0x26,
	Static_Bss    = 0x28,
	Main          = 0x2a,
	Options       = 0x3c,
	Register      = 0x40,
	Line          = 0x44,
	Data_Line     = 0x46,
	Bss_Line      = 0x48,
	Source        = 0x64,
	Local         = 0x80,
	Include_Begin = 0x82,
	Included      = 0x84,
	Parameter     = 0xa0,
	Include_End   = 0xa2,
	Scope_Begin   = 0xc0,
	Excluded      = 0xc2,
	Scope_End     = 0xe0,
}

// Mirrors RzBinStabsEntry.
Stabs_Entry :: struct {
	strx:   u32,
	type:   Stabs_Type,
	other:  u8,
	desc:   u16,
	value:  u64,
	// Borrowed from Stabs.str, nil if there is none.
	string: cstring,
}

// Mirrors RzBinStabs.
Stabs :: struct {
	// Elements are of type Stabs_Entry.
	entries:    util.Vector,
	// Nil if it can't be read, otherwise there is a NUL byte behind it.
	str:        [^]u8,
	str_size:   u64,
	big_endian: c.bool,
}

// Mirrors RzBinStabsSymbolKind.
Stabs_Symbol_Kind :: enum c.uint {
	Function,
	Global,
	Static,
	Parameter,
	Local,
}

// Mirrors RzBinStabsSymbol, which owns its name and type.
Stabs_Symbol :: struct {
	name:     cstring,
	kind:     Stabs_Symbol_Kind,
	type:     ^types.Type,
	// The address, or the offset in the frame of parameters and local variables.
	value:    u64,
	// The address of the function of parameters and local variables.
	function: u64,
}

// Mirrors RzBinStabsDebugInfo.
Stabs_Debug_Info :: struct {
	// Elements are ^Stabs_Symbol.
	symbols: util.Pointer_Vector,
}

// test_bin_stabs_layout checks the C side.
#assert(offset_of(Stabs_Entry, type) == 4)
#assert(offset_of(Stabs_Entry, other) == 8)
#assert(offset_of(Stabs_Entry, desc) == 10)
#assert(offset_of(Stabs, str) == size_of(util.Vector))
#assert(offset_of(Stabs_Symbol, kind) == size_of(rawptr))
#assert(offset_of(Stabs_Debug_Info, symbols) == 0)
#assert(size_of(Stabs_Debug_Info) == size_of(util.Pointer_Vector))
when size_of(rawptr) == 8 {
	#assert(offset_of(Stabs_Entry, value) == 16)
	#assert(offset_of(Stabs_Entry, string) == 24)
	#assert(size_of(Stabs_Entry) == 32)
	#assert(offset_of(Stabs, str_size) == size_of(util.Vector) + 8)
	#assert(offset_of(Stabs, big_endian) == size_of(util.Vector) + 16)
	#assert(size_of(Stabs) == size_of(util.Vector) + 24)
	#assert(offset_of(Stabs_Symbol, type) == 16)
	#assert(offset_of(Stabs_Symbol, value) == 24)
	#assert(offset_of(Stabs_Symbol, function) == 32)
	#assert(size_of(Stabs_Symbol) == 40)
}

// The layout of a record in the file.
@(private = "file")
Record :: struct($U32, $U16: typeid) #packed {
	strx:  U32,
	type:  u8,
	other: u8,
	desc:  U16,
	value: U32,
}

@(private = "file")
RECORD_SIZE :: 12
#assert(size_of(Record(u32le, u16le)) == RECORD_SIZE)

// The records which are reserved at once. The number in the file is not trusted.
@(private = "file")
MAX_RESERVED_RECORDS :: 0x1000

@(private = "file")
decode_record :: #force_inline proc "contextless" (data: [^]u8, $U32, $U16: typeid) -> Stabs_Entry {
	record := (^Record(U32, U16))(data)
	return {
		strx = u32(record.strx),
		type = Stabs_Type(record.type),
		other = record.other,
		desc = u16(record.desc),
		value = u64(record.value),
	}
}

// Returns the section with this name, otherwise one whose name ends with it,
// because some toolchains add a prefix.
@(private = "file")
find_section :: proc "contextless" (file: ^Bin_File, name: cstring) -> ^Bin_Section {
	if file.o == nil {
		return nil
	}
	sections := elements(file.o.sections, Bin_Section)
	for section in sections {
		if section != nil && section.name != nil && util.strcmp(section.name, name) == 0 {
			return section
		}
	}
	for section in sections {
		if section != nil && !util.str_is_empty(section.name) && util.rz_str_endswith(section.name, name) {
			return section
		}
	}
	return nil
}

// Returns the part of the section which is in the file, with a NUL byte behind
// it, or nil if it is empty or can't be read.
@(private = "file")
read_section :: proc "contextless" (file: ^Bin_File, section: ^Bin_Section) -> (data: [^]u8, size: u64) {
	file_size := u64(file.size)
	if section.paddr >= file_size {
		return nil, 0
	}
	size = min(section.size, file_size - section.paddr)
	if size == 0 {
		return nil, 0
	}
	data = ([^]u8)(util.calloc(c.size_t(size) + 1, 1))
	if data == nil {
		return nil, 0
	}
	if util.rz_buf_read_at(file.buf, section.paddr, data, size) != i64(size) {
		util.free(data)
		return nil, 0
	}
	return data, size
}

// Decodes all records of the file. A partial one at the end is ignored. Returns
// nil if there are none.
@(export)
rz_bin_stabs_parse :: proc "c" (file: ^Bin_File) -> ^Stabs {
	if !util.precondition(file != nil) {
		return nil
	}
	records_section := find_section(file, ".stab")
	strings_section := find_section(file, ".stabstr")
	if records_section == nil || strings_section == nil {
		return nil
	}
	data, size := read_section(file, records_section)
	defer util.free(data)
	if data == nil || size < RECORD_SIZE {
		return nil
	}
	stabs := (^Stabs)(util.calloc(1, size_of(Stabs)))
	if stabs == nil {
		return nil
	}
	stabs.big_endian = file.o.info != nil && file.o.info.big_endian
	stabs.str, stabs.str_size = read_section(file, strings_section)
	util.rz_vector_init(&stabs.entries, size_of(Stabs_Entry), nil, nil)

	if size % RECORD_SIZE != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"stabs: .stab size %llu is not a multiple of %d, ignoring trailing bytes\n",
			size,
			c.int(RECORD_SIZE),
		)
	}
	count := size / RECORD_SIZE
	util.rz_vector_reserve(&stabs.entries, c.size_t(min(count, MAX_RESERVED_RECORDS)))
	unit_start, unit_size: u64
	for i in 0 ..< count {
		record := data[i * RECORD_SIZE:]
		entry := decode_record(record, u32be, u16be) if stabs.big_endian else decode_record(record, u32le, u16le)
		if entry.type == .Undefined {
			unit_start += unit_size
			unit_size = entry.value
		}
		offset := unit_start + u64(entry.strx)
		if entry.strx != 0 && stabs.str != nil && offset < stabs.str_size {
			entry.string = cstring(stabs.str[offset:])
		}
		util.rz_vector_push(&stabs.entries, &entry)
	}
	return stabs
}

@(export)
rz_bin_stabs_free :: proc "c" (stabs: ^Stabs) {
	if stabs == nil {
		return
	}
	util.rz_vector_fini(&stabs.entries)
	util.free(stabs.str)
	util.free(stabs)
}

stabs_entries :: #force_inline proc "contextless" (stabs: ^Stabs) -> []Stabs_Entry {
	return ([^]Stabs_Entry)(stabs.entries.a)[:stabs.entries.len]
}

// Returns the new line information of the records, or nil if there is no memory.
@(export)
rz_bin_stabs_source_line_info :: proc "c" (stabs: ^Stabs) -> ^Bin_Source_Line_Info {
	if !util.precondition(stabs != nil) {
		return nil
	}
	builder: Bin_Source_Line_Info_Builder
	rz_bin_source_line_info_builder_init(&builder)

	// Both are owned. The directory is given by a source which ends with '/'.
	directory, path: cstring
	// Lines are relative to the function, if there is one.
	function: u64
	for &entry in stabs_entries(stabs) {
		#partial switch entry.type {
		case .Source:
			if util.str_is_empty(entry.string) {
				// The value is the first address behind the unit.
				rz_bin_source_line_info_builder_push_sample(&builder, entry.value, 0, 0, nil)
				util.free(rawptr(path))
				util.free(rawptr(directory))
				path, directory = nil, nil
				function = 0
			} else if util.rz_str_endswith(entry.string, "/") {
				util.free(rawptr(directory))
				directory = util.rz_str_dup(entry.string)
			} else {
				util.free(rawptr(path))
				if directory != nil {
					path = util.rz_str_newf("%s%s", directory, entry.string)
				} else {
					path = util.rz_str_dup(entry.string)
				}
			}
		case .Function:
			if !util.str_is_empty(entry.string) {
				function = entry.value
			}
		case .Line:
			address := function + entry.value
			rz_bin_source_line_info_builder_push_sample(&builder, address, u32(entry.desc), 0, path)
		}
	}
	util.free(rawptr(path))
	util.free(rawptr(directory))
	return rz_bin_source_line_info_builder_build_and_fini(&builder)
}
