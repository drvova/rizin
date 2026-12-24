// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvarofe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RZ_SYS_BITS_16 in rz_types.h.
@(private = "file")
SECTION_BITS_16 :: 2

@(private = "file")
file_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Ne_File {
	return (^Ne_File)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	size := util.rz_buf_size(buffer)
	offset: u16
	if size <= 0x3d || !buffer_read(buffer, 0x3c, &offset) || u64(offset) + 26 >= size {
		return false
	}
	magic: [2]u8
	util.rz_buf_read_at(buffer, 0, raw_data(&magic), size_of(magic))
	if magic != {'M', 'Z'} {
		return false
	}
	util.rz_buf_read_at(buffer, u64(offset), raw_data(&magic), size_of(magic))
	return magic == {'N', 'E'}
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil) {
		return false
	}
	loaded := ne_new(buffer)
	if loaded == nil {
		return false
	}
	object.bin_obj = loaded
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	ne_free(file_of(file))
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	source := file_of(file)
	header := source.header
	result := util.rz_structured_data_new_map()
	if result == nil {
		return nil
	}
	data := util.rz_structured_data_map_add_map(result, "ne")
	if data == nil {
		util.rz_structured_data_free(result)
		return nil
	}
	add_number :: proc "contextless" (data: ^util.Structured_Data, key: cstring, number: $T, hex: bool) {
		util.rz_structured_data_map_add_unsigned(data, key, u64(number), hex)
	}
	add_number(data, "MajLinkerVersion", header.major_linker_version, false)
	add_number(data, "MinLinkerVersion", header.minor_linker_version, false)
	add_number(data, "EntryTableOffset", header.entry_table, true)
	add_number(data, "EntryTableLength", header.entry_table_size, false)
	add_number(data, "FileLoadCRC", header.crc, true)
	add_number(data, "FlagWord", header.flags, true)
	add_number(data, "AutoDataSegIndex", header.auto_data_segment, false)
	add_number(data, "InitHeapSize", header.heap_size, false)
	add_number(data, "InitStackSize", header.stack_size, false)
	add_number(data, "EntryPoint CS", header.cs, true)
	add_number(data, "EntryPoint IP", header.ip, true)
	add_number(data, "InitStack", header.stack, true)
	add_number(data, "SegCount", header.segment_count, false)
	add_number(data, "ModuleRefsCount", header.module_count, false)
	add_number(data, "NonResNamesTblSiz", header.non_resident_size, true)
	add_number(data, "SegTableOffset", header.segment_table, true)
	add_number(data, "ResourceTblOff", header.resource_table, true)
	add_number(data, "ResidentNameTblOff", header.resident_names, true)
	add_number(data, "ModuleRefTblOff", header.module_table, true)
	add_number(data, "ImportNameTblOff", header.import_names, true)
	add_number(data, "OffStartNonResTab", header.non_resident_names, false)
	add_number(data, "MovEntryCount", header.movable_entry_count, false)
	add_number(data, "FileAlnSzShftCnt", header.alignment_shift, false)
	add_number(data, "nResTabEntries", header.resource_entry_count, false)
	util.rz_structured_data_map_add_string(data, "OS", source.os)
	add_number(data, "OS2EXEFlags", header.os2_flags, true)
	add_number(data, "retThunkOffset", header.return_thunks, true)
	add_number(data, "segRefThunksOff", header.segment_thunks, true)
	add_number(data, "mincodeswap", header.min_code_swap, false)
	version: [8]u8
	util.snprintf(
		raw_data(&version),
		len(version),
		"%d.%d",
		c.int(header.windows_version[1]),
		c.int(header.windows_version[0]),
	)
	util.rz_structured_data_map_add_string(data, "winver", cstring(raw_data(&version)))
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	source := file_of(file)
	result.bits = 16
	result.arch = util.rz_str_dup("x86")
	result.os = util.rz_str_dup(source.os)
	result.claimed_checksum = util.rz_str_newf("%08x", source.header.crc)
	return result
}

@(private = "file")
add_entry :: proc "contextless" (result: ^util.Pointer_Vector, address: u64) -> bool {
	entry := new_zeroed(Bin_Addr)
	if entry == nil {
		return false
	}
	entry.vaddr = address
	entry.paddr = address
	entry.type = c.int(Bin_Entry_Type.Program)
	entry.bits = 16
	if !append_pointer(result, entry) {
		util.free(entry)
		return false
	}
	return true
}

// The start of the program and all elements of the entry table.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	header := source.header
	if segment := ne_element(source.segments, Ne_Segment, header.cs); segment != nil {
		add_entry(result, ne_segment_offset(source, segment) + u64(header.ip))
	}
	for &entry in vector_elements(source.entries, Ne_Entry) {
		if !add_entry(result, ne_entry_offset(source, &entry)) {
			break
		}
	}
	return result
}

@(private = "file")
permissions :: proc "contextless" (segment: ^Ne_Segment) -> u32 {
	if segment.flags & NE_SEGMENT_TYPE_MASK != NE_SEGMENT_DATA {
		return io.PERM_RWX
	}
	return io.PERM_R if segment.flags & NE_SEGMENT_PRELOAD != 0 else io.PERM_RW
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	for &segment in vector_elements(source.segments, Ne_Segment) {
		section := new_zeroed(Bin_Section)
		if section == nil || !append_pointer(result, section) {
			util.free(section)
			break
		}
		section.size = ne_segment_size(&segment)
		section.vsize = u64(segment.min_alloc) if segment.min_alloc != 0 else 64 * 1024
		section.bits = SECTION_BITS_16
		section.type = u64(segment.flags & NE_SEGMENT_TYPE_MASK)
		section.is_data = section.type == NE_SEGMENT_DATA
		section.perm = permissions(&segment)
		section.paddr = ne_segment_offset(source, &segment)
		section.vaddr = section.paddr
		section.align = u64(source.alignment)
		section.name = util.rz_str_newf(
			"%s_seg_%02u",
			cstring("data") if section.is_data else cstring("code"),
			c.uint(segment.sector),
		)
		section.is_segment = true
		section.flags = u64(segment.flags &~ NE_SEGMENT_TYPE_MASK)
	}
	return result
}

@(private = "file")
add_symbols :: proc "contextless" (
	result: ^util.Pointer_Vector,
	source: ^Ne_File,
	names: ^util.Vector,
	type, prefix: cstring,
) {
	for &name in vector_elements(names, Ne_Name) {
		symbol := new_zeroed(Bin_Symbol)
		if symbol == nil || !append_pointer(result, symbol) {
			util.free(symbol)
			break
		}
		symbol.name = util.rz_str_dup(name.name)
		if symbol.name == nil {
			symbol.name = util.rz_str_newf("ne_%sresident_%u", prefix, c.uint(name.ordinal))
		}
		symbol.bind = BIN_BIND_UNKNOWN_STR
		entry := ne_element(source.entries, Ne_Entry, name.ordinal)
		if entry != nil {
			switch entry.fixed.flags {
			case NE_ENTRY_EXPORTED:
				symbol.bind = "EXPORT"
			case NE_ENTRY_GLOBAL_DATA:
				symbol.bind = BIN_BIND_GLOBAL_STR
			}
		}
		symbol.paddr = ne_entry_offset(source, entry)
		symbol.vaddr = symbol.paddr
		symbol.type = type
		symbol.ordinal = u32(name.ordinal)
	}
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result != nil {
		add_symbols(result, source, source.resident_names, "RESIDENT", "")
		add_symbols(result, source, source.non_resident_names, "NON-RESIDENT", "non")
	}
	return result
}

// Returns the import of a relocation, or nil on failure. The caller owns it.
@(private = "file")
new_import :: proc "contextless" (source: ^Ne_File, reloc: ^Ne_Reloc, by_ordinal: bool) -> ^Bin_Import {
	result := new_zeroed(Bin_Import)
	if result == nil {
		return nil
	}
	procedure := c.uint(reloc.imported.procedure)
	if reloc.procedure != nil {
		result.name = util.rz_str_dup(reloc.procedure)
	} else {
		result.name = util.rz_str_newf("ordinal_%u" if by_ordinal else "offset_0x%08x", procedure)
	}
	if by_ordinal {
		result.ordinal = procedure
	}
	result.libname = util.rz_str_dup(ne_module(source, reloc.imported.module))
	result.bind = BIN_BIND_IMPORT_STR
	return result
}

@(private = "file")
imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_import_free)))
	seen := util.ht_su_new(.Duplicate)
	if result == nil || seen == nil {
		util.rz_pvector_free(result)
		util.ht_su_free(seen)
		return nil
	}
	defer util.ht_su_free(seen)
	for &reloc in vector_elements(source.relocs, Ne_Reloc) {
		target := Ne_Reloc_Target(reloc.flags_and_target & NE_RELOC_TARGET_MASK)
		if target != .Import_Ordinal && target != .Import_Name {
			continue
		}
		import_ := new_import(source, &reloc, target == .Import_Ordinal)
		if import_ == nil {
			break
		}
		// Different modules can have the same ordinals and names.
		library := import_.libname if import_.libname != nil else cstring("")
		key := util.rz_str_newf("%s\n%s", library, import_.name)
		is_new := key != nil && util.ht_su_insert(seen, key, 1)
		util.free(rawptr(key))
		if !is_new || !append_pointer(result, import_) {
			rz_bin_import_free(import_)
			continue
		}
		import_.type = BIN_TYPE_FUNC_STR
	}
	return result
}

@(private = "file")
target_name :: proc "contextless" ($SOURCE: string, entry: ^Ne_Reloc_Entry) -> cstring {
	switch Ne_Reloc_Target(entry.flags_and_target & NE_RELOC_TARGET_MASK) {
	case .Internal:
		if entry.internal.segment == NE_RELOC_MOVABLE {
			return cstring(SOURCE + " INTERNAL_REF MOVABLE")
		}
		return cstring(SOURCE + " INTERNAL_REF FIXED")
	case .Import_Ordinal:
		return cstring(SOURCE + " IMPORTED_ORDINAL")
	case .Import_Name:
		return cstring(SOURCE + " IMPORTED_NAME")
	case .Os_Fixup:
		// Instructions of the floating point unit.
		switch entry.os_fixup.type {
		case 1:
			return cstring(SOURCE + " OS_FIXUP FIARQQ_FJARQQ")
		case 2:
			return cstring(SOURCE + " OS_FIXUP FISRQQ_FJSRQQ")
		case 3:
			return cstring(SOURCE + " OS_FIXUP FICRQQ_FJCRQQ")
		case 4:
			return cstring(SOURCE + " OS_FIXUP FIERQQ")
		case 5:
			return cstring(SOURCE + " OS_FIXUP FIDRQQ")
		case 6:
			return cstring(SOURCE + " OS_FIXUP FIWRQQ")
		}
		return cstring(SOURCE + " OS_FIXUP")
	}
	return nil
}

// Returns the number of bits and the name, which is nil for an unknown source.
@(private = "file")
describe_reloc :: proc "contextless" (entry: ^Ne_Reloc_Entry) -> (bits: u32, name: cstring) {
	switch entry.source {
	case .Low_Byte:
		return 8, target_name("LOW_BYTE", entry)
	case .Segment:
		return 16, target_name("SEGMENT", entry)
	case .Far_Addr_32:
		return 32, target_name("FAR_ADDR_32", entry)
	case .Offset_16:
		return 16, target_name("OFFSET_16", entry)
	case .Far_Addr_48:
		return 48, target_name("FAR_ADDR_48", entry)
	case .Offset_32:
		return 32, target_name("OFFSET_32", entry)
	}
	return 0, nil
}

// Stops at a relocation with an unknown source.
@(private = "file")
relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_reloc_free)))
	if result == nil {
		return nil
	}
	for &entry in vector_elements(source.relocs, Ne_Reloc) {
		bits, name := describe_reloc(&entry)
		if name == nil {
			util.rz_log(
				"ne",
				#file,
				#line,
				.Error,
				nil,
				"Unknown NE relocation source type %d\n",
				c.int(entry.source),
			)
			break
		}
		reloc := new_zeroed(Bin_Reloc)
		if reloc == nil || !append_pointer(result, reloc) {
			util.free(reloc)
			break
		}
		reloc.type = Bin_Reloc_Type(bits)
		reloc.print_name = name
		reloc.paddr = CACHE_UNMAPPED
		switch Ne_Reloc_Target(entry.flags_and_target & NE_RELOC_TARGET_MASK) {
		case .Internal:
			if entry.internal.segment == NE_RELOC_MOVABLE {
				reloc.paddr = ne_entry_offset(source, ne_element(source.entries, Ne_Entry, entry.internal.index))
			} else {
				reloc.paddr = ne_segment_offset(source, entry.segment) + u64(entry.internal.index)
			}
		case .Import_Ordinal:
			reloc.import_ = new_import(source, &entry, true)
		case .Import_Name:
			reloc.import_ = new_import(source, &entry, false)
		case .Os_Fixup:
		}
		reloc.vaddr = reloc.paddr
		if reloc.paddr != CACHE_UNMAPPED && entry.flags_and_target & NE_RELOC_ADDITIVE != 0 {
			reloc.additive = true
			reloc.addend = i64(entry.chain)
		}
	}
	return result
}

@(private = "file")
resources :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return ne_resources(file_of(file))
}

@(private = "file")
libraries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	for module in elements(file_of(file).modules, u8) {
		// It can be empty.
		if name := util.rz_str_dup(cstring(module)); name != nil && !append_pointer(result, rawptr(name)) {
			util.free(rawptr(name))
		}
	}
	return result
}

// Returns a list with borrowed names.
@(private = "file")
section_flags :: proc "c" (flags: u64) -> ^util.List {
	result := util.rz_list_new()
	if result == nil {
		return nil
	}
	add :: proc "contextless" (list: ^util.List, name: cstring) {
		util.rz_list_append(list, rawptr(name))
	}
	if flags & NE_SEGMENT_MOVABLE != 0 {
		add(result, "MOVABLE")
	}
	if flags & NE_SEGMENT_PRELOAD != 0 {
		add(result, "PRELOAD")
	}
	if flags & NE_SEGMENT_HAS_RELOCS != 0 {
		add(result, "HAS_RELOCS")
	}
	return result
}

@(private = "file")
section_type :: proc "c" (type: u64) -> cstring {
	switch type {
	case NE_SEGMENT_CODE:
		return util.rz_str_dup("CODE")
	case NE_SEGMENT_DATA:
		return util.rz_str_dup("DATA")
	}
	return nil
}

@(export)
rz_bin_plugin_ne: Bin_Plugin = {
	name                   = "ne",
	desc                   = "NE (New Executable)",
	author                 = "GustavoLCR",
	license                = "LGPL3",
	check_buffer           = check_buffer,
	load_buffer            = load_buffer,
	destroy                = destroy,
	bin_structure          = structure,
	info                   = info,
	entries                = entries,
	sections               = sections,
	symbols                = symbols,
	imports                = imports,
	relocs                 = relocs,
	resources              = resources,
	libs                   = libraries,
	section_flag_to_rzlist = section_flags,
	section_type_to_string = section_type,
	maps                   = rz_bin_maps_of_file_sections,
}
