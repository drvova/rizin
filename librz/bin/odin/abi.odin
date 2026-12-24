// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_bin, exported through the C ABI declared in
// librz/include/rz_bin.h and its headers. See doc/odin.md for the porting rules.
//
// This file mirrors rz_bin.h, rz_bin_source_line.h and the string database of
// librz/bin/i/private.h. The file formats and rz_core access the members
// directly. test_bin_layout.c checks the C side of the same layouts.
package rz_bin

import "core:c"
import demangler "rz:demangler/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_bin is only ported for Linux")
}

// Mirrors RZ_BIN_REQ_*, a set of flags of type u64.
BIN_REQ_ALL :: max(u64)
BIN_REQ_UNK :: 0x000000
BIN_REQ_ENTRIES :: 0x000001
BIN_REQ_IMPORTS :: 0x000002
BIN_REQ_SYMBOLS :: 0x000004
BIN_REQ_SECTIONS :: 0x000008
BIN_REQ_INFO :: 0x000010
BIN_REQ_OPERATION :: 0x000020
BIN_REQ_HELP :: 0x000040
BIN_REQ_STRINGS :: 0x000080
BIN_REQ_FIELDS :: 0x000100
BIN_REQ_LIBS :: 0x000200
BIN_REQ_SRCLINE :: 0x000400
BIN_REQ_MAIN :: 0x000800
BIN_REQ_EXTRACT :: 0x001000
BIN_REQ_RELOCS :: 0x002000
BIN_REQ_LISTARCHS :: 0x004000
BIN_REQ_CREATE :: 0x008000
BIN_REQ_CLASSES :: 0x010000
BIN_REQ_DWARF :: 0x020000
BIN_REQ_SIZE :: 0x040000
BIN_REQ_PDB :: 0x080000
BIN_REQ_PDB_DWNLD :: 0x100000
BIN_REQ_DLOPEN :: 0x200000
BIN_REQ_EXPORTS :: 0x400000
BIN_REQ_VERSIONINFO :: 0x800000
BIN_REQ_PACKAGE :: 0x1000000
BIN_REQ_HEADER :: 0x2000000
BIN_REQ_LISTPLUGINS :: 0x4000000
BIN_REQ_RESOURCES :: 0x8000000
BIN_REQ_INITFINI :: 0x10000000
BIN_REQ_SEGMENTS :: 0x20000000
BIN_REQ_HASHES :: 0x40000000
BIN_REQ_SIGNATURE :: 0x80000000
BIN_REQ_TRYCATCH :: 0x100000000
BIN_REQ_SECTIONS_MAPPING :: 0x200000000
BIN_REQ_CLASSES_SOURCES :: 0x400000000
BIN_REQ_BASEFIND :: 0x800000000
BIN_REQ_DEBUGINFOD :: 0x1000000000

// Mirrors RZ_BIN_DBG_*, a set of flags in Bin_Info.dbg_info.
BIN_DBG_STRIPPED :: 0x01
BIN_DBG_STATIC :: 0x02
BIN_DBG_LINENUMS :: 0x04
BIN_DBG_SYMS :: 0x08
BIN_DBG_RELOCS :: 0x10

// Mirrors RZ_BIN_ENTRY_TYPE_*, which is the type of an entry point.
Bin_Entry_Type :: enum c.int {
	Program = 0,
	Main    = 1,
	Init    = 2,
	Fini    = 3,
	Tls     = 4,
	Preinit = 5,
}

BIN_SIZEOF_STRINGS :: 512
BIN_MAX_ARCH :: 1024

// Mirrors RZ_BIN_METH_*, a set of flags in Bin_Symbol.method_flags.
BIN_METH_CLASS :: 0x0000000000000001
BIN_METH_STATIC :: 0x0000000000000002
BIN_METH_PUBLIC :: 0x0000000000000004
BIN_METH_PRIVATE :: 0x0000000000000008
BIN_METH_PROTECTED :: 0x0000000000000010
BIN_METH_INTERNAL :: 0x0000000000000020
BIN_METH_OPEN :: 0x0000000000000040
BIN_METH_FILEPRIVATE :: 0x0000000000000080
BIN_METH_FINAL :: 0x0000000000000100
BIN_METH_VIRTUAL :: 0x0000000000000200
BIN_METH_CONST :: 0x0000000000000400
BIN_METH_MUTATING :: 0x0000000000000800
BIN_METH_ABSTRACT :: 0x0000000000001000
BIN_METH_SYNCHRONIZED :: 0x0000000000002000
BIN_METH_NATIVE :: 0x0000000000004000
BIN_METH_BRIDGE :: 0x0000000000008000
BIN_METH_VARARGS :: 0x0000000000010000
BIN_METH_SYNTHETIC :: 0x0000000000020000
BIN_METH_STRICT :: 0x0000000000040000
BIN_METH_MIRANDA :: 0x0000000000080000
BIN_METH_CONSTRUCTOR :: 0x0000000000100000
BIN_METH_DECLARED_SYNCHRONIZED :: 0x0000000000200000

// Mirrors RZ_BIN_BIND_*_STR, the values of Bin_Symbol.bind and Bin_Import.bind.
BIN_BIND_LOCAL_STR :: "LOCAL"
BIN_BIND_GLOBAL_STR :: "GLOBAL"
BIN_BIND_WEAK_STR :: "WEAK"
BIN_BIND_NUM_STR :: "NUM"
BIN_BIND_LOOS_STR :: "LOOS"
BIN_BIND_HIOS_STR :: "HIOS"
BIN_BIND_LOPROC_STR :: "LOPROC"
BIN_BIND_HIPROC_STR :: "HIPROC"
BIN_BIND_IMPORT_STR :: "IMPORT"
BIN_BIND_UNKNOWN_STR :: "UNKNOWN"

// Mirrors RZ_BIN_TYPE_*_STR, the values of Bin_Symbol.type and Bin_Import.type.
BIN_TYPE_NOTYPE_STR :: "NOTYPE"
BIN_TYPE_OBJECT_STR :: "OBJ"
BIN_TYPE_FUNC_STR :: "FUNC"
BIN_TYPE_FIELD_STR :: "FIELD"
BIN_TYPE_IFACE_STR :: "IFACE"
BIN_TYPE_METH_STR :: "METH"
BIN_TYPE_STATIC_STR :: "STATIC"
BIN_TYPE_SECTION_STR :: "SECT"
BIN_TYPE_FILE_STR :: "FILE"
BIN_TYPE_COMMON_STR :: "COMMON"
BIN_TYPE_TLS_STR :: "TLS"
BIN_TYPE_NUM_STR :: "NUM"
BIN_TYPE_LOOS_STR :: "LOOS"
BIN_TYPE_HIOS_STR :: "HIOS"
BIN_TYPE_LOPROC_STR :: "LOPROC"
BIN_TYPE_HIPROC_STR :: "HIPROC"
BIN_TYPE_SPECIAL_SYM_STR :: "SPCL"
BIN_TYPE_UNKNOWN_STR :: "UNK"

// Mirrors RzBinSpecialSymbol.
Bin_Special_Symbol :: enum c.uint {
	Entry,
	Init,
	Main,
	Fini,
}

BIN_SPECIAL_SYMBOL_COUNT :: len(Bin_Special_Symbol)

// Mirrors RzBinLanguage. Swift, C, C++ and Objective-C can be combined with Blocks.
Bin_Language :: enum c.int {
	Unknown = 0,
	Java    = 1,
	C       = 1 << 1,
	Go      = 1 << 2,
	Cxx     = 1 << 3,
	Objc    = 1 << 4,
	Swift   = 1 << 5,
	Dlang   = 1 << 6,
	Msvc    = 1 << 7,
	Rust    = 1 << 8,
	Kotlin  = 1 << 9,
	Groovy  = 1 << 10,
	Dart    = 1 << 11,
	Pascal  = 1 << 12,
	Nim     = 1 << 13,
	Blocks  = min(c.int),
}

// Counterpart of RZ_BIN_LANGUAGE_MASK().
language_without_blocks :: #force_inline proc "contextless" (language: Bin_Language) -> Bin_Language {
	return Bin_Language(c.int(language) &~ c.int(Bin_Language.Blocks))
}

// Counterpart of RZ_BIN_LANGUAGE_HAS_BLOCKS().
language_has_blocks :: #force_inline proc "contextless" (language: Bin_Language) -> bool {
	return c.int(language) & c.int(Bin_Language.Blocks) != 0
}

// Mirrors RZ_BIN_CLASS_*, which is the visibility of a class.
Bin_Class_Visibility :: enum c.int {
	Private,
	Public,
	Friendly,
	Protected,
}

// Mirrors RzBinRelocType, the size of a relocation in bits. Plugins can have
// other values as well.
Bin_Reloc_Type :: enum c.uint {
	None    = 0,
	Bits_8  = 8,
	Bits_16 = 16,
	Bits_24 = 24,
	Bits_32 = 32,
	Bits_64 = 64,
}

// Mirrors RZ_BIN_TYPE_*, which Bin_Plugin.file_type returns.
Bin_File_Type :: enum c.int {
	Default = 0,
	Core    = 1,
	Rel     = 2,
}

// Mirrors RZ_BIN_STRING_SEARCH_*.
BIN_STRING_SEARCH_MIN_STRING :: 4
BIN_STRING_SEARCH_BUFFER_SIZE :: 2048
BIN_STRING_SEARCH_MAX_REGION_SIZE :: 1024 * 1024 * 10
BIN_STRING_SEARCH_RAW_FILE_ALIGNMENT :: 0x10000
BIN_STRING_SEARCH_CHECK_ASCII_FREQ :: true

// Mirrors RzBinStringSearchMode.
Bin_String_Search_Mode :: enum c.uint {
	Auto = 0,
	Read_Only_Sections,
	Raw_Binary,
}

// Mirrors RzBinStringSearchOpt.
Bin_String_Search_Options :: struct {
	max_threads:      util.Thread_Count,
	min_length:       c.size_t,
	// Size of the buffer, which limits the length of a string.
	max_length:       c.size_t,
	max_region_size:  c.size_t,
	// Alignment of the searched intervals, not of the strings.
	raw_alignment:    c.size_t,
	check_ascii_freq: c.bool,
	// Elements are of type util.Code_Point.
	user_unprintable: ^util.Vector,
	string_encoding:  util.String_Encoding,
	mode:             Bin_String_Search_Mode,
}

// Mirrors RzBinAddr.
Bin_Addr :: struct {
	vaddr:  u64,
	// All members called paddr are offsets into the file.
	paddr:  u64,
	hvaddr: u64,
	// The offset of the header.
	hpaddr: u64,
	type:   c.int,
	bits:   c.int,
}

// Mirrors RzBinHash.
Bin_Hash :: struct {
	type: cstring,
	addr: u64,
	len:  c.int,
	from: u64,
	to:   u64,
	buf:  [32]u8,
	cmd:  cstring,
}

// Mirrors RzBinFileHash.
Bin_File_Hash :: struct {
	type: cstring,
	hex:  cstring,
}

// Mirrors RzBinSanitizer, a set of flags in Bin_Info.sanitizers.
BIN_SANITIZER_NONE :: 0
BIN_SANITIZER_GENERIC :: 1 << 0
BIN_SANITIZER_UBSAN :: 1 << 1
BIN_SANITIZER_ASAN :: 1 << 2
BIN_SANITIZER_MSAN :: 1 << 3
BIN_SANITIZER_TSAN :: 1 << 4

// Mirrors RzBinInfo.
Bin_Info :: struct {
	file:               cstring,
	type:               cstring,
	bclass:             cstring,
	rclass:             cstring,
	arch:               cstring,
	cpu:                cstring,
	machine:            cstring,
	head_flag:          cstring,
	features:           cstring,
	os:                 cstring,
	subsystem:          cstring,
	rpath:              cstring,
	guid:               cstring,
	debug_file_name:    cstring,
	// Borrowed.
	lang:               cstring,
	default_cc:         cstring,
	// Elements are ^Bin_File_Hash.
	file_hashes:        ^util.Pointer_Vector,
	bits:               c.int,
	has_va:             c.bool,
	has_pie:            c.bool,
	has_canary:         c.bool,
	is_encrypted:       c.bool,
	is_signed:          c.bool,
	has_nx:             c.bool,
	has_objc_arc:       c.bool,
	has_ptr_auth:       c.bool,
	has_fortify_source: c.bool,
	has_retguard:       c.bool,
	has_nobtcfi:        c.bool,
	// BIN_SANITIZER_*
	sanitizers:         u32,
	big_endian:         c.bool,
	actual_checksum:    cstring,
	claimed_checksum:   cstring,
	pe_overlay:         c.bool,
	// BIN_DBG_*
	dbg_info:           u64,
	sum:                [3]Bin_Hash,
	baddr:              u64,
	intrp:              cstring,
	compiler:           cstring,
	extra_dict:         ^util.HtSS,
}

// Mirrors RzBinObjectLoadOptions.
Bin_Object_Load_Options :: struct {
	force_elf_to_use_baddr: c.bool,
	// Where the linker maps the file, max(u64) if unknown.
	baseaddr:               u64,
	// First offset to read from the file.
	loadaddr:               u64,
	patch_relocs:           c.bool,
	// Only used for formats which do not specify it.
	big_endian:             c.bool,
	elf_load_sections:      c.bool,
	elf_checks_sections:    c.bool,
	elf_checks_segments:    c.bool,
}

// Mirrors RzBinStrDb, which is private to rz_bin.
Bin_String_Database :: struct {
	// Owns the elements, which are ^Bin_String.
	pvec: ^util.Pointer_Vector,
	// ^Bin_String by paddr and by vaddr
	phys: ^util.HtUP,
	virt: ^util.HtUP,
}

// Mirrors RzBinObject.
Bin_Object :: struct {
	opts:                  Bin_Object_Load_Options,
	baddr_shift:           i64,
	boffset:               u64,
	size:                  u64,
	obj_size:              u64,
	// The elements of the vectors are pointers to the type in the comment.
	vfiles:                ^util.Pointer_Vector, // Bin_Virtual_File
	maps:                  ^util.Pointer_Vector, // Bin_Map
	sections:              ^util.Pointer_Vector, // Bin_Section, includes the segments
	imports:               ^util.Pointer_Vector, // Bin_Import
	symbols:               ^util.Pointer_Vector, // Bin_Symbol
	trycatch:              ^util.Pointer_Vector, // Bin_Trycatch
	resources:             ^util.Pointer_Vector, // Bin_Resource
	// Name to ^Bin_Symbol of all symbols with is_imported.
	import_name_symbols:   ^util.HtSP,
	entries:               ^util.Pointer_Vector, // Bin_Addr
	fields:                ^util.Pointer_Vector, // Bin_Field
	libs:                  ^util.Pointer_Vector, // char
	relocs:                ^Bin_Reloc_Storage,
	strings:               ^Bin_String_Database,
	classes:               ^util.Pointer_Vector, // Bin_Class
	// Name to ^Bin_Class
	name_to_class_object:  ^util.HtSP,
	// "class#method" to ^Bin_Symbol
	glue_to_class_method:  ^util.HtSP,
	// "class#field" to ^Bin_Class_Field
	glue_to_class_field:   ^util.HtSP,
	// vaddr to ^Bin_Symbol
	vaddr_to_class_method: ^util.HtUP,
	lines:                 ^Bin_Source_Line_Info,
	mem:                   ^util.Pointer_Vector, // Bin_Mem
	regstate:              cstring,
	info:                  ^Bin_Info,
	structured_data:       ^util.Structured_Data,
	binsym:                [Bin_Special_Symbol]^Bin_Addr,
	plugin:                ^Bin_Plugin,
	lang:                  Bin_Language,
	kv:                    ^util.Sdb,
	// Belongs to the plugin.
	bin_obj:               rawptr,
}

// Mirrors RzBinFile.
Bin_File :: struct {
	file:     cstring,
	fd:       c.int,
	size:     c.int,
	id:       u32,
	buf:      ^util.Buffer,
	offset:   u64,
	// Can be nil.
	o:        ^Bin_Object,
	xtr_obj:  rawptr,
	loadaddr: u64,
	narch:    c.int,
	curxtr:   ^Bin_Xtr_Plugin,
	// Elements are ^Bin_Xtr_Data.
	xtr_data: ^util.List,
	sdb:      ^util.Sdb,
	rbin:     ^Bin,
}

// Mirrors RzBinFileOptions.
Bin_File_Options :: struct {
	rawstr:   c.int,
	baddr:    u64,
	laddr:    u64,
	paddr:    u64,
	plugname: cstring,
}

// Mirrors RzBin.
Bin :: struct {
	// Borrowed.
	file:             cstring,
	cur:              ^Bin_File,
	narch:            c.int,
	user:             rawptr,
	event:            ^util.Event,
	maxstrbuf:        u64,
	rawstr:           c.int,
	sdb:              ^util.Sdb,
	ids:              ^util.ID_Storage,
	// Name to ^Bin_Plugin
	plugins:          ^util.HtSP,
	// Name to ^Bin_Xtr_Plugin
	binxtrs:          ^util.HtSP,
	// Elements are ^Bin_File.
	binfiles:         ^util.List,
	cb_printf_user:   rawptr,
	cb_printf:        util.Printf_Callback,
	loadany:          c.int,
	iob:              io.Io_Bind,
	consb:            util.Cons_Bind,
	// Name of a plugin, or nil.
	force:            cstring,
	is_debugger:      c.int,
	want_dbginfo:     c.bool,
	// Whether to give each section a unique name.
	filter:           c.int,
	// The kind of the strings to keep, or 0.
	strfilter:        i8,
	strpurge:         cstring,
	srcdir:           cstring,
	prefix:           cstring,
	// BIN_REQ_*
	filter_rules:     u64,
	verbose:          c.bool,
	demangle:         c.bool,
	use_xtr:          c.bool,
	constpool:        util.String_Const_Pool,
	is_reloc_patched: c.bool,
	demangler:        ^demangler.Demangler,
	hash:             ^hash.Hash,
	// Names of hash algorithms.
	default_hashes:   ^util.List,
	str_search_cfg:   Bin_String_Search_Options,
}

// Mirrors RzBinXtrMetadata.
Bin_Xtr_Metadata :: struct {
	arch:       cstring,
	bits:       c.int,
	libname:    cstring,
	machine:    cstring,
	type:       cstring,
	big_endian: c.bool,
	// Borrowed.
	xtr_type:   cstring,
}

// Mirrors RzBinXtrData.
Bin_Xtr_Data :: struct {
	file:       cstring,
	buf:        ^util.Buffer,
	size:       u64,
	offset:     u64,
	obj_opts:   Bin_Object_Load_Options,
	file_count: c.int,
	loaded:     c.int,
	metadata:   ^Bin_Xtr_Metadata,
}

// Mirrors RzBinXtrPlugin.
Bin_Xtr_Plugin :: struct {
	name:                   cstring,
	desc:                   cstring,
	license:                cstring,
	init:                   proc "c" (user: rawptr) -> c.int,
	fini:                   proc "c" (user: rawptr) -> c.int,
	check_buffer:           proc "c" (buffer: ^util.Buffer) -> c.bool,
	extract_from_bytes:     proc "c" (bin: ^Bin, data: [^]u8, size: u64, index: c.int) -> ^Bin_Xtr_Data,
	extract_from_buffer:    proc "c" (bin: ^Bin, buffer: ^util.Buffer, index: c.int) -> ^Bin_Xtr_Data,
	extractall_from_bytes:  proc "c" (bin: ^Bin, data: [^]u8, size: u64) -> ^util.List,
	extractall_from_buffer: proc "c" (bin: ^Bin, buffer: ^util.Buffer) -> ^util.List,
	extract:                proc "c" (bin: ^Bin, index: c.int) -> ^Bin_Xtr_Data,
	extractall:             proc "c" (bin: ^Bin) -> ^util.List,
	load:                   proc "c" (bin: ^Bin) -> c.bool,
	size:                   proc "c" (bin: ^Bin) -> c.int,
	destroy:                proc "c" (bin: ^Bin),
	free_xtr:               proc "c" (xtr_obj: rawptr),
}

// Mirrors RzBinArchOptions.
Bin_Arch_Options :: struct {
	arch: cstring,
	bits: c.int,
}

// Mirrors RzBinTrycatch.
Bin_Trycatch :: struct {
	source:  u64,
	from:    u64,
	to:      u64,
	handler: u64,
	filter:  u64,
}

Bin_Get_Vector :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector

// Mirrors RzBinPlugin. All callbacks are optional except load_buffer, and can
// return nil. The caller owns what they return if there is no comment.
Bin_Plugin :: struct {
	name:                   cstring,
	desc:                   cstring,
	author:                 cstring,
	version:                cstring,
	license:                cstring,
	// Borrowed.
	get_sdb:                proc "c" (file: ^Bin_File) -> ^util.Sdb,
	load_buffer:            proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool,
	size:                   proc "c" (file: ^Bin_File) -> u64,
	destroy:                proc "c" (file: ^Bin_File),
	check_bytes:            proc "c" (data: [^]u8, length: u64) -> c.bool,
	check_buffer:           proc "c" (buffer: ^util.Buffer) -> c.bool,
	check_filename:         proc "c" (filename: cstring) -> c.bool,
	baddr:                  proc "c" (file: ^Bin_File) -> u64,
	boffset:                proc "c" (file: ^Bin_File) -> u64,
	virtual_files:          Bin_Get_Vector,
	maps:                   Bin_Get_Vector,
	binsym:                 proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr,
	entries:                Bin_Get_Vector,
	sections:               Bin_Get_Vector,
	lines:                  proc "c" (file: ^Bin_File) -> ^Bin_Source_Line_Info,
	symbols:                Bin_Get_Vector,
	imports:                Bin_Get_Vector,
	strings:                Bin_Get_Vector,
	info:                   proc "c" (file: ^Bin_File) -> ^Bin_Info,
	bin_structure:          proc "c" (file: ^Bin_File) -> ^util.Structured_Data,
	fields:                 Bin_Get_Vector,
	libs:                   Bin_Get_Vector,
	relocs:                 Bin_Get_Vector,
	trycatch:               Bin_Get_Vector,
	classes:                Bin_Get_Vector,
	mem:                    Bin_Get_Vector,
	patch_relocs:           Bin_Get_Vector,
	hashes:                 Bin_Get_Vector,
	resources:              Bin_Get_Vector,
	signature:              proc "c" (file: ^Bin_File, json: c.bool) -> cstring,
	demangle_type:          proc "c" (text: cstring) -> c.int,
	enrich_asm:             proc "c" (file: ^Bin_File, assembly: cstring, length: c.int) -> cstring,
	get_offset:             proc "c" (file: ^Bin_File, type, index: c.int) -> u64,
	get_name:               proc "c" (file: ^Bin_File, type, index: c.int) -> cstring,
	get_vaddr:              proc "c" (file: ^Bin_File, baddr, paddr, vaddr: u64) -> u64,
	section_type_to_string: proc "c" (type: u64) -> cstring,
	section_flag_to_rzlist: proc "c" (flag: u64) -> ^util.List,
	create:                 proc "c" (
		bin: ^Bin,
		code: [^]u8,
		code_length: c.int,
		data: [^]u8,
		data_length: c.int,
		options: ^Bin_Arch_Options,
	) -> ^util.Buffer,
	demangle:               proc "c" (text: cstring) -> cstring,
	regstate:               proc "c" (file: ^Bin_File) -> cstring,
	file_type:              proc "c" (file: ^Bin_File) -> Bin_File_Type,
	strfilter:              i8,
	user:                   rawptr,
}

// Mirrors RzBinVirtualFile, a buffer which maps refer to by its name.
Bin_Virtual_File :: struct {
	name:      cstring,
	buf:       ^util.Buffer,
	buf_owned: c.bool,
}

// Mirrors RzBinMap.
Bin_Map :: struct {
	paddr:      u64,
	psize:      u64,
	vaddr:      u64,
	// The bytes after psize are 0.
	vsize:      u64,
	// Can be nil.
	name:       cstring,
	perm:       u32,
	// The virtual file with the data, or nil for the file itself.
	vfile_name: cstring,
}

BIN_MAX_HANDLED_LAYOUT_SIZE :: 1024 * 1024 * 2

// Mirrors RzBinSectionLayout.
Bin_Section_Layout :: struct {
	// An RzAnalysisMetaType.
	type:         c.int,
	element_size: u64,
	count:        c.size_t,
}

// Mirrors RzBinSection.
Bin_Section :: struct {
	name:        cstring,
	size:        u64,
	vsize:       u64,
	vaddr:       u64,
	paddr:       u64,
	perm:        u32,
	align:       u64,
	// Borrowed.
	arch:        cstring,
	type:        u64,
	flags:       u64,
	layout:      Bin_Section_Layout,
	bits:        c.int,
	has_strings: c.bool,
	is_data:     c.bool,
	is_segment:  c.bool,
}

// Mirrors RzBinSectionMap.
Bin_Section_Map :: struct {
	segment:  ^Bin_Section,
	// Borrowed ^Bin_Section
	sections: util.Pointer_Vector,
}

// Mirrors RzBinClass.
Bin_Class :: struct {
	name:           cstring,
	super:          cstring,
	visibility:     c.int,
	visibility_str: cstring,
	// Address of the metadata, max(u64) if unknown.
	addr:           u64,
	// Elements are ^Bin_Symbol.
	methods:        ^util.List,
	// Elements are ^Bin_Class_Field.
	fields:         ^util.List,
}

// Mirrors RzBinSymbol.
Bin_Symbol :: struct {
	name:           cstring,
	// The demangled name, or nil.
	dname:          cstring,
	libname:        cstring,
	classname:      cstring,
	// The next four are borrowed.
	forwarder:      cstring,
	bind:           cstring,
	type:           cstring,
	rtype:          cstring,
	is_imported:    c.bool,
	visibility_str: cstring,
	vaddr:          u64,
	paddr:          u64,
	size:           u32,
	ordinal:        u32,
	visibility:     u32,
	bits:           c.int,
	// BIN_METH_*
	method_flags:   u64,
	dup_count:      c.int,
}

// Mirrors RzBinImport.
Bin_Import :: struct {
	name:       cstring,
	// The demangled name, or nil.
	dname:      cstring,
	libname:    cstring,
	// The next two are borrowed.
	bind:       cstring,
	type:       cstring,
	classname:  cstring,
	descriptor: cstring,
	ordinal:    u32,
	visibility: u32,
}

// Mirrors RzRelocBase, the base of the formula which calculates a relocation.
Bin_Reloc_Base :: enum c.int {
	Unknown     = -1,
	Symbol      = 0,
	Got_Symbol,
	Got,
	Base,
	Plt_Symbol,
	Symbol_Size,
}

// Mirrors RzBinReloc.
Bin_Reloc :: struct {
	type:          Bin_Reloc_Type,
	// Both are owned and can be nil.
	symbol:        ^Bin_Symbol,
	import_:       ^Bin_Import,
	addend:        i64,
	vaddr:         u64,
	paddr:         u64,
	// 0 or max(u64) if unknown.
	target_vaddr:  u64,
	section_vaddr: u64,
	visibility:    u32,
	additive:      c.bool,
	// Borrowed, can be nil.
	print_name:    cstring,
	is_ifunc:      c.bool,
	reloc_base:    Bin_Reloc_Base,
}

// Mirrors RzBinRelocStorage.
Bin_Reloc_Storage :: struct {
	// Ordered by vaddr.
	relocs:              [^]^Bin_Reloc,
	relocs_count:        c.size_t,
	relocs_free:         util.Pointer_Free,
	// Only those with a target, ordered by target_vaddr.
	target_relocs:       [^]^Bin_Reloc,
	target_relocs_count: c.size_t,
}

// Counterpart of rz_bin_reloc_has_target(), which is inline in C.
reloc_has_target :: #force_inline proc "contextless" (reloc: ^Bin_Reloc) -> bool {
	return reloc.target_vaddr != 0 && reloc.target_vaddr != max(u64)
}

// Mirrors RzBinString.
Bin_String :: struct {
	string: cstring,
	vaddr:  u64,
	paddr:  u64,
	// Size in the file in bytes, with the NUL byte.
	size:   u32,
	// Number of characters.
	length: u32,
	type:   util.String_Encoding,
}

// Mirrors RzBinField.
Bin_Field :: struct {
	vaddr:        u64,
	paddr:        u64,
	size:         c.int,
	offset:       c.int,
	name:         cstring,
	type:         cstring,
	comment:      cstring,
	format:       cstring,
	// Whether format is the name of a format.
	format_named: c.bool,
	flags:        u64,
}

// Mirrors RzBinClassField.
Bin_Class_Field :: struct {
	vaddr:          u64,
	paddr:          u64,
	name:           cstring,
	classname:      cstring,
	libname:        cstring,
	type:           cstring,
	visibility:     u32,
	visibility_str: cstring,
	flags:          u64,
}

// Mirrors RzBinMem.
Bin_Mem :: struct {
	name:    cstring,
	addr:    u64,
	size:    c.int,
	perms:   c.int,
	// Elements are ^Bin_Mem.
	mirrors: ^util.Pointer_Vector,
}

// Mirrors RzBinResource.
Bin_Resource :: struct {
	index:    c.size_t,
	name:     cstring,
	time:     cstring,
	vaddr:    u64,
	paddr:    u64,
	size:     u64,
	type:     cstring,
	language: cstring,
}

// Mirrors RzBinBind.
Bin_Bind :: struct {
	bin:            ^Bin,
	get_offset:     proc "c" (bin: ^Bin, type, index: c.int) -> u64,
	get_name:       proc "c" (bin: ^Bin, type, index: c.int) -> cstring,
	get_sections:   proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector,
	get_vsect_at:   proc "c" (bin: ^Bin, addr: u64) -> ^Bin_Section,
	demangle:       proc "c" (bin: ^Bin, language, mangled: cstring) -> cstring,
	get_bin_object: proc "c" (bin: ^Bin) -> ^Bin_Object,
	get_trycatch:   proc "c" (bin: ^Bin) -> ^util.Pointer_Vector,
	visibility:     u32,
}

// Mirrors RzBinOptions.
Bin_Options :: struct {
	pluginname: cstring,
	obj_opts:   Bin_Object_Load_Options,
	sz:         u64,
	// Index of the file to load from an archive.
	xtr_idx:    c.int,
	fd:         c.int,
	filename:   cstring,
}

// Mirrors RZ_EVENT_BIN_FILE_DEL and RZ_EVENT_BIN_OBJECT_REPLACED in rz_event.h.
EVENT_BIN_FILE_DEL :: 14
EVENT_BIN_OBJECT_REPLACED :: 15

// Mirrors RzEventBinFileDel and RzEventBinObjectReplaced.
Event_Bin_File :: struct {
	bf: ^Bin_File,
}

// Mirrors RzBinSourceLineSample. It is valid up to the address of the next one.
Bin_Source_Line_Sample :: struct {
	address: u64,
	// Both are 0 if unknown.
	line:    u32,
	column:  u32,
	// From the pool of the owner, or nil.
	file:    cstring,
}

// Counterpart of rz_bin_source_line_sample_is_closing(), which is inline in C.
// Such a sample ends the previous one.
source_line_sample_is_closing :: #force_inline proc "contextless" (sample: ^Bin_Source_Line_Sample) -> bool {
	return sample.line == 0 && sample.column == 0 && sample.file == nil
}

// Mirrors RzBinSourceLineInfo.
Bin_Source_Line_Info :: struct {
	// Ordered by address, without duplicates.
	samples:       [^]Bin_Source_Line_Sample,
	samples_count: c.size_t,
	filename_pool: util.String_Const_Pool,
}

// Mirrors RzBinSourceLineInfoBuilder.
Bin_Source_Line_Info_Builder :: struct {
	// Elements are of type Bin_Source_Line_Sample, in any order.
	samples:       util.Vector,
	filename_pool: util.String_Const_Pool,
}

// Mirrors RzBinSourceLineCacheItem.
Bin_Source_Line_Cache_Item :: struct {
	file_content: cstring,
	file_size:    u64,
	// Elements are borrowed strings.
	line_by_ln:   ^util.Pointer_Vector,
}

// Mirrors RzBinSourceLineCache.
Bin_Source_Line_Cache :: struct {
	// Path to ^Bin_Source_Line_Cache_Item
	items: ^util.HtSP,
}

// Mirrors RzDebugInfoOption.
Debug_Info_Option :: struct {
	cache:       Bin_Source_Line_Cache,
	using flags: bit_field u8 {
		enable:  bool | 1,
		file:    bool | 1,
		abspath: bool | 1,
		lines:   bool | 1,
	},
}

// test_bin_layout.c checks the C side.
when size_of(rawptr) == 8 {
	#assert(offset_of(Bin_String_Search_Options, min_length) == 8)
	#assert(offset_of(Bin_String_Search_Options, check_ascii_freq) == 40)
	#assert(offset_of(Bin_String_Search_Options, user_unprintable) == 48)
	#assert(offset_of(Bin_String_Search_Options, string_encoding) == 56)
	#assert(offset_of(Bin_String_Search_Options, mode) == 60)
	#assert(size_of(Bin_String_Search_Options) == 64)
	#assert(offset_of(Bin_Addr, type) == 32)
	#assert(offset_of(Bin_Addr, bits) == 36)
	#assert(size_of(Bin_Addr) == 40)
	#assert(offset_of(Bin_Hash, from) == 24)
	#assert(offset_of(Bin_Hash, buf) == 40)
	#assert(offset_of(Bin_Hash, cmd) == 72)
	#assert(size_of(Bin_Hash) == 80)
	#assert(offset_of(Bin_File_Hash, hex) == 8)
	#assert(size_of(Bin_File_Hash) == 16)
	#assert(offset_of(Bin_Info, lang) == 112)
	#assert(offset_of(Bin_Info, file_hashes) == 128)
	#assert(offset_of(Bin_Info, bits) == 136)
	#assert(offset_of(Bin_Info, has_va) == 140)
	#assert(offset_of(Bin_Info, has_nobtcfi) == 150)
	#assert(offset_of(Bin_Info, sanitizers) == 152)
	#assert(offset_of(Bin_Info, big_endian) == 156)
	#assert(offset_of(Bin_Info, actual_checksum) == 160)
	#assert(offset_of(Bin_Info, pe_overlay) == 176)
	#assert(offset_of(Bin_Info, dbg_info) == 184)
	#assert(offset_of(Bin_Info, sum) == 192)
	#assert(offset_of(Bin_Info, baddr) == 432)
	#assert(offset_of(Bin_Info, extra_dict) == 456)
	#assert(size_of(Bin_Info) == 464)
	#assert(offset_of(Bin_Object_Load_Options, baseaddr) == 8)
	#assert(offset_of(Bin_Object_Load_Options, loadaddr) == 16)
	#assert(offset_of(Bin_Object_Load_Options, patch_relocs) == 24)
	#assert(offset_of(Bin_Object_Load_Options, elf_checks_segments) == 28)
	#assert(size_of(Bin_Object_Load_Options) == 32)
	#assert(offset_of(Bin_String_Database, virt) == 16)
	#assert(size_of(Bin_String_Database) == 24)
	#assert(offset_of(Bin_Object, baddr_shift) == 32)
	#assert(offset_of(Bin_Object, vfiles) == 64)
	#assert(offset_of(Bin_Object, sections) == 80)
	#assert(offset_of(Bin_Object, import_name_symbols) == 120)
	#assert(offset_of(Bin_Object, relocs) == 152)
	#assert(offset_of(Bin_Object, classes) == 168)
	#assert(offset_of(Bin_Object, vaddr_to_class_method) == 200)
	#assert(offset_of(Bin_Object, lines) == 208)
	#assert(offset_of(Bin_Object, regstate) == 224)
	#assert(offset_of(Bin_Object, info) == 232)
	#assert(offset_of(Bin_Object, binsym) == 248)
	#assert(offset_of(Bin_Object, plugin) == 280)
	#assert(offset_of(Bin_Object, lang) == 288)
	#assert(offset_of(Bin_Object, kv) == 296)
	#assert(offset_of(Bin_Object, bin_obj) == 304)
	#assert(size_of(Bin_Object) == 312)
	#assert(offset_of(Bin_File, fd) == 8)
	#assert(offset_of(Bin_File, size) == 12)
	#assert(offset_of(Bin_File, id) == 16)
	#assert(offset_of(Bin_File, buf) == 24)
	#assert(offset_of(Bin_File, o) == 40)
	#assert(offset_of(Bin_File, loadaddr) == 56)
	#assert(offset_of(Bin_File, curxtr) == 72)
	#assert(offset_of(Bin_File, xtr_data) == 80)
	#assert(offset_of(Bin_File, sdb) == 88)
	#assert(offset_of(Bin_File, rbin) == 96)
	#assert(size_of(Bin_File) == 104)
	#assert(offset_of(Bin_File_Options, baddr) == 8)
	#assert(offset_of(Bin_File_Options, plugname) == 32)
	#assert(size_of(Bin_File_Options) == 40)
	// Io_Bind has two members less in a build without ptrace().
	WITHOUT_PTRACE :: 0 when io.HAVE_PTRACE else 16

	#assert(offset_of(Bin, cur) == 8)
	#assert(offset_of(Bin, user) == 24)
	#assert(offset_of(Bin, event) == 32)
	#assert(offset_of(Bin, sdb) == 56)
	#assert(offset_of(Bin, plugins) == 72)
	#assert(offset_of(Bin, binfiles) == 88)
	#assert(offset_of(Bin, cb_printf) == 104)
	#assert(offset_of(Bin, iob) == 120)
	#assert(offset_of(Bin, consb) == 408 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, force) == 456 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, want_dbginfo) == 468 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, filter) == 472 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, strfilter) == 476 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, strpurge) == 480 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, filter_rules) == 504 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, verbose) == 512 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, constpool) == 520 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, is_reloc_patched) == 528 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, demangler) == 536 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, hash) == 544 - WITHOUT_PTRACE)
	#assert(offset_of(Bin, str_search_cfg) == 560 - WITHOUT_PTRACE)
	#assert(size_of(Bin) == 624 - WITHOUT_PTRACE)
	#assert(offset_of(Bin_Xtr_Metadata, libname) == 16)
	#assert(offset_of(Bin_Xtr_Metadata, big_endian) == 40)
	#assert(offset_of(Bin_Xtr_Metadata, xtr_type) == 48)
	#assert(size_of(Bin_Xtr_Metadata) == 56)
	#assert(offset_of(Bin_Xtr_Data, size) == 16)
	#assert(offset_of(Bin_Xtr_Data, obj_opts) == 32)
	#assert(offset_of(Bin_Xtr_Data, file_count) == 64)
	#assert(offset_of(Bin_Xtr_Data, loaded) == 68)
	#assert(offset_of(Bin_Xtr_Data, metadata) == 72)
	#assert(size_of(Bin_Xtr_Data) == 80)
	#assert(offset_of(Bin_Xtr_Plugin, check_buffer) == 40)
	#assert(offset_of(Bin_Xtr_Plugin, extractall_from_buffer) == 72)
	#assert(offset_of(Bin_Xtr_Plugin, load) == 96)
	#assert(offset_of(Bin_Xtr_Plugin, free_xtr) == 120)
	#assert(size_of(Bin_Xtr_Plugin) == 128)
	#assert(offset_of(Bin_Arch_Options, bits) == 8)
	#assert(size_of(Bin_Arch_Options) == 16)
	#assert(offset_of(Bin_Trycatch, filter) == 32)
	#assert(size_of(Bin_Trycatch) == 40)
	#assert(offset_of(Bin_Plugin, get_sdb) == 40)
	#assert(offset_of(Bin_Plugin, load_buffer) == 48)
	#assert(offset_of(Bin_Plugin, check_buffer) == 80)
	#assert(offset_of(Bin_Plugin, baddr) == 96)
	#assert(offset_of(Bin_Plugin, virtual_files) == 112)
	#assert(offset_of(Bin_Plugin, binsym) == 128)
	#assert(offset_of(Bin_Plugin, sections) == 144)
	#assert(offset_of(Bin_Plugin, lines) == 152)
	#assert(offset_of(Bin_Plugin, symbols) == 160)
	#assert(offset_of(Bin_Plugin, strings) == 176)
	#assert(offset_of(Bin_Plugin, info) == 184)
	#assert(offset_of(Bin_Plugin, relocs) == 216)
	#assert(offset_of(Bin_Plugin, classes) == 232)
	#assert(offset_of(Bin_Plugin, patch_relocs) == 248)
	#assert(offset_of(Bin_Plugin, resources) == 264)
	#assert(offset_of(Bin_Plugin, signature) == 272)
	#assert(offset_of(Bin_Plugin, get_offset) == 296)
	#assert(offset_of(Bin_Plugin, section_type_to_string) == 320)
	#assert(offset_of(Bin_Plugin, create) == 336)
	#assert(offset_of(Bin_Plugin, demangle) == 344)
	#assert(offset_of(Bin_Plugin, regstate) == 352)
	#assert(offset_of(Bin_Plugin, file_type) == 360)
	#assert(offset_of(Bin_Plugin, strfilter) == 368)
	#assert(offset_of(Bin_Plugin, user) == 376)
	#assert(size_of(Bin_Plugin) == 384)
	#assert(offset_of(Bin_Virtual_File, buf) == 8)
	#assert(offset_of(Bin_Virtual_File, buf_owned) == 16)
	#assert(size_of(Bin_Virtual_File) == 24)
	#assert(offset_of(Bin_Map, vaddr) == 16)
	#assert(offset_of(Bin_Map, name) == 32)
	#assert(offset_of(Bin_Map, perm) == 40)
	#assert(offset_of(Bin_Map, vfile_name) == 48)
	#assert(size_of(Bin_Map) == 56)
	#assert(offset_of(Bin_Section_Layout, count) == 16)
	#assert(size_of(Bin_Section_Layout) == 24)
	#assert(offset_of(Bin_Section, vaddr) == 24)
	#assert(offset_of(Bin_Section, perm) == 40)
	#assert(offset_of(Bin_Section, align) == 48)
	#assert(offset_of(Bin_Section, arch) == 56)
	#assert(offset_of(Bin_Section, flags) == 72)
	#assert(offset_of(Bin_Section, layout) == 80)
	#assert(offset_of(Bin_Section, bits) == 104)
	#assert(offset_of(Bin_Section, has_strings) == 108)
	#assert(offset_of(Bin_Section, is_segment) == 110)
	#assert(size_of(Bin_Section) == 112)
	#assert(offset_of(Bin_Section_Map, sections) == 8)
	#assert(size_of(Bin_Section_Map) == 64)
	#assert(offset_of(Bin_Class, visibility) == 16)
	#assert(offset_of(Bin_Class, addr) == 32)
	#assert(offset_of(Bin_Class, methods) == 40)
	#assert(offset_of(Bin_Class, fields) == 48)
	#assert(size_of(Bin_Class) == 56)
	#assert(offset_of(Bin_Symbol, classname) == 24)
	#assert(offset_of(Bin_Symbol, type) == 48)
	#assert(offset_of(Bin_Symbol, is_imported) == 64)
	#assert(offset_of(Bin_Symbol, visibility_str) == 72)
	#assert(offset_of(Bin_Symbol, vaddr) == 80)
	#assert(offset_of(Bin_Symbol, paddr) == 88)
	#assert(offset_of(Bin_Symbol, size) == 96)
	#assert(offset_of(Bin_Symbol, bits) == 108)
	#assert(offset_of(Bin_Symbol, method_flags) == 112)
	#assert(offset_of(Bin_Symbol, dup_count) == 120)
	#assert(size_of(Bin_Symbol) == 128)
	#assert(offset_of(Bin_Import, libname) == 16)
	#assert(offset_of(Bin_Import, type) == 32)
	#assert(offset_of(Bin_Import, classname) == 40)
	#assert(offset_of(Bin_Import, ordinal) == 56)
	#assert(offset_of(Bin_Import, visibility) == 60)
	#assert(size_of(Bin_Import) == 64)
	#assert(offset_of(Bin_Reloc, symbol) == 8)
	#assert(offset_of(Bin_Reloc, addend) == 24)
	#assert(offset_of(Bin_Reloc, vaddr) == 32)
	#assert(offset_of(Bin_Reloc, target_vaddr) == 48)
	#assert(offset_of(Bin_Reloc, visibility) == 64)
	#assert(offset_of(Bin_Reloc, additive) == 68)
	#assert(offset_of(Bin_Reloc, print_name) == 72)
	#assert(offset_of(Bin_Reloc, is_ifunc) == 80)
	#assert(offset_of(Bin_Reloc, reloc_base) == 84)
	#assert(size_of(Bin_Reloc) == 88)
	#assert(offset_of(Bin_Reloc_Storage, relocs_free) == 16)
	#assert(offset_of(Bin_Reloc_Storage, target_relocs) == 24)
	#assert(offset_of(Bin_Reloc_Storage, target_relocs_count) == 32)
	#assert(size_of(Bin_Reloc_Storage) == 40)
	#assert(offset_of(Bin_String, paddr) == 16)
	#assert(offset_of(Bin_String, size) == 24)
	#assert(offset_of(Bin_String, length) == 28)
	#assert(offset_of(Bin_String, type) == 32)
	#assert(size_of(Bin_String) == 40)
	#assert(offset_of(Bin_Field, size) == 16)
	#assert(offset_of(Bin_Field, name) == 24)
	#assert(offset_of(Bin_Field, format) == 48)
	#assert(offset_of(Bin_Field, format_named) == 56)
	#assert(offset_of(Bin_Field, flags) == 64)
	#assert(size_of(Bin_Field) == 72)
	#assert(offset_of(Bin_Class_Field, name) == 16)
	#assert(offset_of(Bin_Class_Field, visibility) == 48)
	#assert(offset_of(Bin_Class_Field, visibility_str) == 56)
	#assert(offset_of(Bin_Class_Field, flags) == 64)
	#assert(size_of(Bin_Class_Field) == 72)
	#assert(offset_of(Bin_Mem, addr) == 8)
	#assert(offset_of(Bin_Mem, size) == 16)
	#assert(offset_of(Bin_Mem, perms) == 20)
	#assert(offset_of(Bin_Mem, mirrors) == 24)
	#assert(size_of(Bin_Mem) == 32)
	#assert(offset_of(Bin_Resource, time) == 16)
	#assert(offset_of(Bin_Resource, size) == 40)
	#assert(offset_of(Bin_Resource, language) == 56)
	#assert(size_of(Bin_Resource) == 64)
	#assert(offset_of(Bin_Bind, get_sections) == 24)
	#assert(offset_of(Bin_Bind, demangle) == 40)
	#assert(offset_of(Bin_Bind, visibility) == 64)
	#assert(size_of(Bin_Bind) == 72)
	#assert(offset_of(Bin_Options, obj_opts) == 8)
	#assert(offset_of(Bin_Options, sz) == 40)
	#assert(offset_of(Bin_Options, fd) == 52)
	#assert(offset_of(Bin_Options, filename) == 56)
	#assert(size_of(Bin_Options) == 64)
	#assert(size_of(Event_Bin_File) == 8)
	#assert(offset_of(Bin_Source_Line_Sample, line) == 8)
	#assert(offset_of(Bin_Source_Line_Sample, column) == 12)
	#assert(offset_of(Bin_Source_Line_Sample, file) == 16)
	#assert(size_of(Bin_Source_Line_Sample) == 24)
	#assert(offset_of(Bin_Source_Line_Info, filename_pool) == 16)
	#assert(size_of(Bin_Source_Line_Info) == 24)
	#assert(offset_of(Bin_Source_Line_Info_Builder, filename_pool) == 56)
	#assert(size_of(Bin_Source_Line_Info_Builder) == 64)
	#assert(offset_of(Bin_Source_Line_Cache_Item, line_by_ln) == 16)
	#assert(size_of(Bin_Source_Line_Cache_Item) == 24)
	#assert(size_of(Bin_Source_Line_Cache) == 8)
	#assert(offset_of(Debug_Info_Option, flags) == 8)
	#assert(size_of(Debug_Info_Option) == 16)
}

// The configured plugins in bin_plugins.c, declared as the first element.
@(default_calling_convention = "c")
foreign {
	rz_bin_static_plugins: ^Bin_Plugin
	rz_bin_static_plugins_count: c.size_t
	rz_bin_xtr_static_plugins: ^Bin_Xtr_Plugin
	rz_bin_xtr_static_plugins_count: c.size_t
}

// Returns the value of the node and moves on to the next one:
//     node := list.head
//     for value in next_value(&node) {}
// The current element can be deleted from the list in the loop.
next_value :: #force_inline proc "contextless" (node: ^^util.List_Node) -> (value: rawptr, ok: bool) {
	current := node^
	if current == nil {
		return nil, false
	}
	node^ = current.next
	return current.val, true
}

// The elements of the vector, none if it is nil. Do not add or remove elements
// while the slice is in use.
elements :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, $T: typeid) -> []^T {
	return ([^]^T)(vector.v.a)[:vector.v.len] if vector != nil else nil
}

// Counterpart of rz_pvector_len(), which is inline in C and accepts nil.
vector_length :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector) -> int {
	return int(vector.v.len) if vector != nil else 0
}

log_error :: #force_no_inline proc "contextless" (message, procedure: cstring, location := #caller_location) {
	util.rz_log(procedure, #file, u32(location.line), .Error, nil, "%s", message)
}
