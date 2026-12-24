// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2023 svr <svr.work@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Mirrors le.h and le_specs.h. test_bin_le.c checks the C side of the layouts.
//
// LE and LX are two similar formats of linear executables, LC is handled like LX:
// - LE is used by DOS software with an extender like DOS/4GW and by VxD drivers.
// - LX is the main format of OS/2.
//
// The numbers in brackets in the files of this format refer to
// [1] IBM OS/2 16/32-bit object module format (OMF) and linear executable module format (LX) rev10
//     http://www.edm2.com/index.php/IBM_OS/2_16/32-bit_Object_Module_Format_%28OMF%29_and_Linear_eXecutable_Module_Format_%28LX%29
// [2] lxLite, a packer of LX files
//     https://github.com/bitwiseworks/lxlite/blob/master/src/os2exe.pas
// [3] unbind utility of the extender DOS/32 Advanced
//     https://github.com/abbec/dos32a/blob/master/src/sb/sbind.asm

// Mirrors LE_header. Offsets are relative to the header if there is no comment.
Le_Header :: struct {
	magic:       [2]u8,
	// Both are 0 for little endian.
	border:      u8,
	worder:      u8,
	level:       u32,
	cpu:         u16,
	os:          u16,
	ver:         u32,
	// LE_MODULE_*
	mflags:      u32,
	mpages:      u32,
	// Numbers of objects start at 1.
	startobj:    u32,
	eip:         u32,
	stackobj:    u32,
	esp:         u32,
	pagesize:    u32,
	// LE has the size of the last page here.
	pageshift:   u32,
	fixupsize:   u32,
	fixupsum:    u32,
	ldrsize:     u32,
	ldrsum:      u32,
	objtab:      u32,
	objcnt:      u32,
	objmap:      u32,
	// Relative to the MZ header, like datapage and nrestab.
	itermap:     u32,
	rsrctab:     u32,
	rsrccnt:     u32,
	restab:      u32,
	enttab:      u32,
	dirtab:      u32,
	dircnt:      u32,
	fpagetab:    u32,
	frectab:     u32,
	impmod:      u32,
	impmodcnt:   u32,
	impproc:     u32,
	pagesum:     u32,
	datapage:    u32,
	preload:     u32,
	nrestab:     u32,
	cbnrestab:   u32,
	nressum:     u32,
	autodata:    u32,
	debuginfo:   u32,
	debuglen:    u32,
	instpreload: u32,
	instdemand:  u32,
	heapsize:    u32,
	stacksize:   u32,
}

LE_MODULE_SINGLE_DATA :: 0x1
LE_MODULE_LIBRARY_INIT :: 0x4
LE_MODULE_INTERNAL_FIXUP :: 0x10
LE_MODULE_EXTERNAL_FIXUP :: 0x20
LE_MODULE_USES_WINDOWING :: 0x300
LE_MODULE_TYPE_MASK :: 0x38000
LE_MODULE_TYPE_EXE :: 0
LE_MODULE_TYPE_DLL :: 0x08000
LE_MODULE_TYPE_PM_DLL :: 0x10000
LE_MODULE_TYPE_PDD :: 0x20000
LE_MODULE_TYPE_VDD :: 0x28000
LE_MODULE_MP_UNSAFE :: 0x80000
LE_MODULE_LIBRARY_TERM :: 0x40000000

LE_OBJECT_READABLE :: 1 << 0
LE_OBJECT_WRITABLE :: 1 << 1
LE_OBJECT_EXECUTABLE :: 1 << 2
LE_OBJECT_RESOURCE :: 1 << 3
LE_OBJECT_BIG_BIT :: 1 << 13

// Mirrors LE_object.
Le_Object_Entry :: struct {
	virtual_size:     u32,
	reloc_base_addr:  u32,
	// LE_OBJECT_*
	flags:            u32,
	// Number of the first page, starts at 1.
	page_tbl_idx:     u32,
	page_tbl_entries: u32,
	reserved:         u32,
}

// Mirrors LE_page_type.
Le_Page_Type :: enum u16 {
	Legal      = 0,
	Iterated   = 1,
	Invalid    = 2,
	Zeroed     = 3,
	Range      = 4,
	Compressed = 5,
}

// Mirrors LE_page.
Le_Page :: struct {
	paddr:            u64,
	vaddr:            u32,
	// Size in the file and in the memory.
	psize:            u32,
	vsize:            u32,
	type:             Le_Page_Type,
	// Number of the object, or 0.
	obj_num:          u32,
	// Number of the first map with a part of this page, or 0.
	le_map_num:       u32,
	fixup_page_start: u32,
	fixup_page_end:   u32,
}

// Mirrors LE_map, consecutive pages of an object with the same kind of data.
Le_Map :: struct {
	// Both are nil if the data is in the file or if there is none.
	vfile_buf_data: [^]u8,
	vfile_buf:      ^util.Buffer,
	vfile_name:     cstring,
	paddr:          u64,
	vaddr:          u32,
	// The bytes after size are 0.
	size:           u32,
	vsize:          u32,
	obj_num:        u32,
	first_page_num: u32,
	using flags:    bit_field u8 {
		is_physical: bool | 1,
		is_obj_last: bool | 1,
	},
}

// Mirrors LE_entry_type. The highest bit is LE_ENTRY_TYPING_PRESENT.
Le_Entry_Type :: enum u8 {
	Empty     = 0,
	Bits_16   = 1,
	Callgate  = 2,
	Bits_32   = 3,
	Forwarder = 4,
}

LE_ENTRY_TYPING_PRESENT :: 0x80
LE_ENTRY_EXPORTED :: 1
LE_ENTRY_SHARED :: 2
LE_ENTRY_PARAM_COUNT_SHIFT :: 3
LE_ENTRY_IMPORT_BY_ORDINAL :: 1

// Mirrors LE_entry. The index is the ordinal minus 1.
Le_Entry :: struct {
	using flags: bit_field u8 {
		is_empty:                   bool | 1,
		is_exported:                bool | 1,
		is_shared:                  bool | 1,
		is_forwarder:               bool | 1,
		is_forwarder_import_by_ord: bool | 1,
		is_param_dword:             bool | 1,
	},
	param_count: u8,
	obj_num:     u32,
	// Borrowed, can be nil.
	symbol:      ^Bin_Symbol,
}

// Mirrors LE_import.
Le_Import :: struct {
	mod_ord:   u16,
	proc_ord:  u32,
	// nil if it is imported by the ordinal.
	proc_name: cstring,
	// Borrowed.
	import_:   ^Bin_Import,
	symbol:    ^Bin_Symbol,
}

// Mirrors LE_fixup_type.
Le_Fixup_Type :: enum c.uint {
	Byte           = 0,
	Selector       = 2,
	Selector_Off16 = 3,
	Offset_16      = 5,
	Selector_Off32 = 6,
	Offset_32      = 7,
	Relative_32    = 8,
}

LE_FIXUP_TYPE_MASK :: 0xf
LE_FIXUP_LIST :: 0x20

// Mirrors LE_fixup_target_type.
Le_Fixup_Target :: enum u8 {
	Internal       = 0,
	Import_Ordinal = 1,
	Import_Name    = 2,
	Internal_Entry = 3,
}

LE_TARGET_TYPE_MASK :: 0x3
LE_TARGET_ADDITIVE :: 0x4
LE_TARGET_CHAIN :: 0x8
LE_TARGET_OFFSET_32 :: 0x10
LE_TARGET_ADDEND_32 :: 0x20
LE_TARGET_ORDINAL_16 :: 0x40
LE_TARGET_ORDINAL_8 :: 0x80

// Mirrors LE_reloc.
Le_Reloc :: struct {
	type:         Le_Fixup_Type,
	// Borrowed, at most one of them is not nil.
	symbol:       ^Bin_Symbol,
	import_:      ^Bin_Import,
	addend:       u32,
	// Index of the page with the source.
	src_page:     u32,
	// Offset in the page.
	src_off:      i16,
	trg_obj_num:  u32,
	target_vaddr: u32,
}

// Mirrors rz_bin_le_obj_t.
Le_File :: struct {
	// Offsets of the headers in the file. mz_off is 0 if there is no MZ header.
	mz_off:                u64,
	le_off:                u64,
	header:                ^Le_Header,
	modname:               cstring,
	is_le:                 c.bool,
	type:                  cstring,
	cpu:                   cstring,
	os:                    cstring,
	arch:                  cstring,
	// Borrowed.
	buf:                   ^util.Buffer,
	// The file with the applied fixups, nil if there is no object.
	buf_patched:           ^util.Buffer,
	// header.objcnt elements
	objects:               [^]Le_Object_Entry,
	// header.mpages elements
	le_pages:              [^]Le_Page,
	// Elements are of type Le_Map, in the order of the objects.
	le_maps:               ^util.Vector,
	// Elements are strings, nil if a name is empty.
	imp_mod_names:         ^util.Pointer_Vector,
	// Elements are ^Bin_Symbol.
	symbols:               ^util.List,
	// Elements are of type Le_Entry.
	le_entries:            ^util.Vector,
	// Elements are ^Bin_Import.
	imports:               ^util.Pointer_Vector,
	// Set of ^Le_Import, or nil.
	le_import_ht:          ^util.HtPP,
	// Elements are ^Le_Reloc.
	le_relocs:             ^util.List,
	// Address of a map behind the objects with 4 bytes per import.
	reloc_target_map_base: u32,
	reloc_targets_count:   u32,
}

#assert(offset_of(Le_Header, pagesize) == 0x28)
#assert(size_of(Le_Header) == 0xb0)
#assert(size_of(Le_Object_Entry) == 24)

when size_of(rawptr) == 8 {
	#assert(offset_of(Le_Page, type) == 20)
	#assert(offset_of(Le_Page, obj_num) == 24)
	#assert(offset_of(Le_Page, fixup_page_end) == 36)
	#assert(size_of(Le_Page) == 40)
	#assert(offset_of(Le_Map, paddr) == 24)
	#assert(offset_of(Le_Map, first_page_num) == 48)
	#assert(size_of(Le_Map) == 56)
	#assert(offset_of(Le_Entry, param_count) == 1)
	#assert(offset_of(Le_Entry, obj_num) == 4)
	#assert(offset_of(Le_Entry, symbol) == 8)
	#assert(size_of(Le_Entry) == 16)
	#assert(offset_of(Le_Import, proc_name) == 8)
	#assert(size_of(Le_Import) == 32)
	#assert(offset_of(Le_Reloc, addend) == 24)
	#assert(offset_of(Le_Reloc, src_off) == 32)
	#assert(offset_of(Le_Reloc, target_vaddr) == 40)
	#assert(size_of(Le_Reloc) == 48)
	#assert(offset_of(Le_File, header) == 16)
	#assert(offset_of(Le_File, type) == 40)
	#assert(offset_of(Le_File, buf) == 72)
	#assert(offset_of(Le_File, le_maps) == 104)
	#assert(offset_of(Le_File, le_relocs) == 152)
	#assert(offset_of(Le_File, reloc_target_map_base) == 160)
	#assert(size_of(Le_File) == 168)
}
