// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2023 svr <svr.work@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
VFILE_PATCHED: cstring : "patched"
@(private = "file")
VFILE_TARGETS: cstring : "reloc-targets"

// Mirrors RZ_SYS_BITS_16 and RZ_SYS_BITS_32 in rz_types.h.
@(private = "file")
SECTION_BITS_16 :: 2
@(private = "file")
SECTION_BITS_32 :: 4

@(private = "file")
file_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Le_File {
	return (^Le_File)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return le_is_file(buffer)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil) {
		return false
	}
	loaded := le_new(buffer)
	if loaded == nil {
		return false
	}
	object.bin_obj = loaded
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	le_free(file_of(file))
}

@(private = "file")
permissions :: proc "contextless" (flags: u32) -> (result: u32) {
	if flags & LE_OBJECT_READABLE != 0 {
		result |= io.PERM_R
	}
	if flags & LE_OBJECT_WRITABLE != 0 {
		result |= io.PERM_W
	}
	if flags & LE_OBJECT_EXECUTABLE != 0 {
		result |= io.PERM_X
	}
	return
}

// Numbers the maps of each object. The first one has the number 1.
@(private = "file")
Map_Counter :: struct {
	object: u32,
	number: u32,
}

@(private = "file")
count_map :: proc "contextless" (counter: ^Map_Counter, m: ^Le_Map) -> u32 {
	if counter.object != m.obj_num {
		counter^ = {
			object = m.obj_num,
		}
	}
	counter.number += 1
	return counter.number
}

// The elements belong to the plugin, but a vector which is not empty needs a
// callback in some places.
@(private = "file")
keep_import :: proc "c" (import_: rawptr) {}

@(private = "file")
imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file).imports
	if source.v.len == 0 {
		return nil
	}
	result := (^util.Pointer_Vector)(util.rz_vector_clone(&source.v))
	if result != nil {
		result.v.free_user = rawptr(keep_import)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file).symbols
	if source.length == 0 {
		return nil
	}
	result := util.rz_pvector_new(nil)
	if result == nil {
		return nil
	}
	node := source.head
	for symbol in next_value(&node) {
		append_pointer(result, symbol)
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	objects := le_objects(source)
	counter: Map_Counter
	for &m in le_maps(source) {
		section := new_zeroed(Bin_Section)
		if section == nil || !append_pointer(result, section) {
			util.free(section)
			util.rz_pvector_free(result)
			return nil
		}
		flags := objects[m.obj_num - 1].flags
		section.name = util.rz_str_newf("obj%u_%u", m.obj_num, count_map(&counter, &m))
		section.size = u64(m.size)
		section.vsize = u64(m.vsize)
		section.vaddr = u64(m.vaddr)
		section.paddr = m.paddr
		section.perm = permissions(flags)
		section.bits = SECTION_BITS_32 if flags & LE_OBJECT_BIG_BIT != 0 else SECTION_BITS_16
		section.is_data = flags & LE_OBJECT_RESOURCE != 0 || flags & LE_OBJECT_EXECUTABLE == 0
	}
	return result
}

@(private = "file")
add_entry :: proc "contextless" (result: ^util.Pointer_Vector, source: ^Le_File, address: u32) {
	entry := new_zeroed(Bin_Addr)
	if entry == nil {
		return
	}
	entry.vaddr = u64(address)
	entry.paddr = le_file_offset(source, address)
	if !append_pointer(result, entry) {
		util.free(entry)
	}
}

// The start of a program, or the optional initialization of a library, and the
// exported functions of a library.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	header, objects := source.header, le_objects(source)
	if le_is_number(header.startobj, u64(len(objects))) {
		add_entry(result, source, objects[header.startobj - 1].reloc_base_addr + header.eip)
	}
	for &entry in vector_elements(source.le_entries, Le_Entry) {
		if !entry.is_empty && !entry.is_forwarder && entry.is_exported && entry.symbol != nil {
			add_entry(result, source, u32(entry.symbol.vaddr))
		}
	}
	return result
}

@(private = "file")
libraries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	names := elements(file_of(file).imp_mod_names, u8)
	if len(names) == 0 {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	for name in names {
		// It can be empty.
		if copy := util.rz_str_dup(cstring(name)); copy != nil {
			append_pointer(result, rawptr(copy))
		}
	}
	return result
}

@(private = "file")
add_virtual_file :: proc "contextless" (
	result: ^util.Pointer_Vector,
	name: cstring,
	buffer: ^util.Buffer,
	owned: bool,
) -> bool {
	virtual_file := new_zeroed(Bin_Virtual_File)
	if virtual_file == nil {
		return false
	}
	virtual_file.name = util.rz_str_dup(name)
	if virtual_file.name == nil || !append_pointer(result, virtual_file) {
		rz_bin_virtual_file_free(virtual_file)
		return false
	}
	virtual_file.buf = buffer
	virtual_file.buf_owned = owned
	return true
}

@(private = "file")
fill_virtual_files :: proc "contextless" (result: ^util.Pointer_Vector, source: ^Le_File) -> bool {
	if source.buf_patched != nil {
		add_virtual_file(result, VFILE_PATCHED, source.buf_patched, false) or_return
	}
	for &m in le_maps(source) {
		if !m.is_physical {
			add_virtual_file(result, m.vfile_name, m.vfile_buf, false) or_return
		}
	}
	if source.reloc_targets_count != 0 {
		targets := util.rz_buf_new_empty(u64(source.reloc_targets_count) * LE_TARGET_SIZE)
		if targets == nil {
			return false
		}
		if !add_virtual_file(result, VFILE_TARGETS, targets, true) {
			util.rz_buf_free(targets)
			return false
		}
	}
	return true
}

@(private = "file")
virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_virtual_file_free)))
	if result != nil && !fill_virtual_files(result, file_of(file)) {
		util.rz_pvector_free(result)
		return nil
	}
	return result
}

@(private = "file")
add_reloc :: proc "contextless" (result: ^util.Pointer_Vector, reloc: Bin_Reloc) -> bool {
	added := new_zeroed(Bin_Reloc)
	if added == nil {
		return false
	}
	added^ = reloc
	if !append_pointer(result, added) {
		util.free(added)
		return false
	}
	return true
}

@(private = "file")
relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	// The imports and symbols are borrowed.
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	node := source.le_relocs.head
	for value in next_value(&node) {
		fixup := (^Le_Reloc)(value)
		address := le_fixup_address(source, fixup)
		reloc := Bin_Reloc {
			symbol       = fixup.symbol,
			import_      = fixup.import_,
			addend       = i64(fixup.addend),
			vaddr        = u64(address),
			paddr        = le_file_offset(source, address),
			target_vaddr = u64(fixup.target_vaddr),
		}
		switch fixup.type {
		case .Byte:
			reloc.type = .Bits_8
		case .Selector, .Offset_16:
			reloc.type = .Bits_16
		case .Offset_32, .Selector_Off16, .Relative_32, .Selector_Off32:
			reloc.type = .Bits_32
		}
		ok := add_reloc(result, reloc)
		if ok && fixup.type == .Selector_Off32 {
			// The selector has its own relocation.
			reloc.vaddr += 4
			reloc.paddr += 4
			reloc.type = .Bits_16
			ok = add_reloc(result, reloc)
		}
		if !ok {
			util.rz_pvector_free(result)
			return nil
		}
	}
	return result
}

@(private = "file")
fill_maps :: proc "contextless" (result: ^util.Pointer_Vector, source: ^Le_File) -> bool {
	objects := le_objects(source)
	counter: Map_Counter
	for &m in le_maps(source) {
		added := new_zeroed(Bin_Map)
		if added == nil || !append_pointer(result, added) {
			util.free(added)
			return false
		}
		added.perm = permissions(objects[m.obj_num - 1].flags)
		added.vaddr = u64(m.vaddr)
		added.psize = u64(m.size)
		added.vsize = u64(m.vsize)
		added.name = util.rz_str_newf("obj%u_map%u", m.obj_num, count_map(&counter, &m))
		if m.is_physical {
			added.paddr = m.paddr
			added.vfile_name = util.rz_str_dup(VFILE_PATCHED)
		} else if m.size != 0 {
			added.vfile_name = util.rz_str_dup(m.vfile_name)
		}
	}
	size := u64(source.reloc_targets_count) * LE_TARGET_SIZE
	targets := new_zeroed(Bin_Map)
	if targets == nil || !append_pointer(result, targets) {
		util.free(targets)
		return false
	}
	targets.perm = io.PERM_RX
	targets.vaddr = u64(source.reloc_target_map_base)
	targets.psize = size
	targets.vsize = size
	targets.name = util.rz_str_dup(VFILE_TARGETS)
	targets.vfile_name = util.rz_str_dup(VFILE_TARGETS)
	return true
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result != nil && !fill_maps(result, file_of(file)) {
		util.rz_pvector_free(result)
		return nil
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	source := file_of(file)
	header := source.header
	result.bits = 32
	result.type = util.rz_str_dup(source.type)
	result.cpu = util.rz_str_dup(source.cpu)
	result.os = util.rz_str_dup(source.os)
	result.arch = util.rz_str_dup(source.arch)
	result.file = util.rz_str_dup(text_or_empty(source.modname))
	result.big_endian = header.border != 0 || header.worder != 0
	result.has_va = true
	return result
}

@(private = "file")
text_or_empty :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else ""
}

@(private = "file")
byte_order :: proc "contextless" (order: u8) -> cstring {
	return "big endian" if order != 0 else "little endian"
}

@(private = "file")
Flag_Name :: struct {
	mask:  u32,
	value: u32,
	name:  cstring,
}

@(private = "file", rodata)
FLAG_NAMES := [?]Flag_Name {
	{LE_MODULE_SINGLE_DATA, 0, "SINGLEDATA"},
	{LE_MODULE_LIBRARY_INIT, 0, "INITINSTANCE"},
	{LE_MODULE_LIBRARY_TERM, 0, "TERMINSTANCE"},
	{LE_MODULE_INTERNAL_FIXUP, 0, "NOINTFIXUPS"},
	{LE_MODULE_EXTERNAL_FIXUP, 0, "NOEXTFIXUPS"},
	// Either of both bits.
	{LE_MODULE_USES_WINDOWING, 0, "PMWINAPI"},
	{LE_MODULE_TYPE_PM_DLL, 0, "PROTDLL"},
	{LE_MODULE_TYPE_MASK, LE_MODULE_TYPE_EXE, "EXE"},
	{LE_MODULE_TYPE_MASK, LE_MODULE_TYPE_DLL, "DLL"},
	{LE_MODULE_TYPE_MASK, LE_MODULE_TYPE_PDD, "PDD"},
	{LE_MODULE_TYPE_MASK, LE_MODULE_TYPE_VDD, "VDD"},
	{LE_MODULE_MP_UNSAFE, 0, "MPUNSAFE"},
}

// Whether a flag is set. The type of the module is a number in several bits.
@(private = "file")
has_flag :: #force_inline proc "contextless" (flags: u32, name: ^Flag_Name) -> bool {
	if name.mask == LE_MODULE_TYPE_MASK {
		return flags & name.mask == name.value
	}
	return flags & name.mask != 0
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.rbin != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	source := file_of(file)
	header := source.header
	result := util.rz_structured_data_new_map()
	if result == nil {
		return nil
	}
	data := util.rz_structured_data_map_add_map(result, "le")
	if data == nil {
		util.rz_structured_data_free(result)
		return nil
	}
	add_text :: util.rz_structured_data_map_add_string
	add_number :: proc "contextless" (data: ^util.Structured_Data, key: cstring, number: $T, hex: bool) {
		util.rz_structured_data_map_add_unsigned(data, key, u64(number), hex)
	}
	magic := [4]u8{header.magic.x, header.magic.y, 0, 0}
	add_text(data, "signature", cstring(&magic[0]))
	add_number(data, "le_offset", source.le_off, true)
	if source.mz_off != 0 && source.mz_off != source.le_off {
		add_number(data, "mz_offset", source.mz_off, true)
	}
	add_text(data, "byte_order", byte_order(header.border))
	add_text(data, "word_order", byte_order(header.worder))
	add_number(data, "format_level", header.level, false)
	add_text(data, "module_name", text_or_empty(source.modname))
	add_text(data, "type", source.type)
	add_text(data, "cpu", source.cpu)
	add_text(data, "os", source.os)
	add_text(data, "arch", source.arch)
	add_number(data, "version", header.ver, false)
	add_number(data, "mflags", header.mflags, true)
	flags := util.rz_structured_data_map_add_array(data, "flags")
	if flags == nil {
		util.rz_structured_data_free(result)
		return nil
	}
	if header.mflags != 0 {
		for i in 0 ..< len(FLAG_NAMES) {
			if has_flag(header.mflags, &FLAG_NAMES[i]) {
				util.rz_structured_data_array_add_string(flags, FLAG_NAMES[i].name)
			}
		}
	}
	add_number(data, "mpages", header.mpages, false)
	add_number(data, "initial_eip_obj", header.startobj, false)
	add_number(data, "initial_eip", header.eip, true)
	add_number(data, "initial_stack_obj", header.stackobj, false)
	add_number(data, "initial_esp", header.esp, true)
	add_number(data, "page_size", header.pagesize, true)
	if source.is_le {
		add_number(data, "last_page_size", header.pageshift, true)
	} else {
		add_number(data, "page_shift", header.pageshift, true)
	}
	add_number(data, "fixup_size", header.fixupsize, true)
	add_number(data, "fixup_checksum", header.fixupsum, true)
	add_number(data, "loader_size", header.ldrsize, true)
	add_number(data, "loader_checksum", header.ldrsum, true)
	add_number(data, "obj_table", header.objtab, true)
	add_number(data, "obj_count", header.objcnt, false)
	add_number(data, "obj_page_map", header.objmap, true)
	add_number(data, "obj_iter_data_map", header.itermap, true)
	add_number(data, "resource_table", header.rsrctab, true)
	add_number(data, "resource_count", header.rsrccnt, false)
	add_number(data, "resident_name_table", header.restab, true)
	add_number(data, "entry_table", header.enttab, true)
	add_number(data, "directives_table", header.dirtab, true)
	add_number(data, "directives_count", header.dircnt, false)
	add_number(data, "fixup_page_table", header.fpagetab, true)
	add_number(data, "fixup_record_table", header.frectab, true)
	add_number(data, "import_module_name_table", header.impmod, true)
	add_number(data, "import_module_name_count", header.impmodcnt, false)
	add_number(data, "import_procedure_name_table", header.impproc, true)
	add_number(data, "per_page_checksum_table", header.pagesum, true)
	add_number(data, "enumerated_data_pages", header.datapage, true)
	add_number(data, "number_of_preload_pages", header.preload, false)
	add_number(data, "non_resident_names_table", header.nrestab, true)
	add_number(data, "size_non_resident_names", header.cbnrestab, false)
	add_number(data, "checksum_non_resident_names", header.nressum, true)
	add_number(data, "autodata_obj", header.autodata, false)
	add_number(data, "debug_info", header.debuginfo, true)
	add_number(data, "debug_length", header.debuglen, true)
	add_number(data, "preload_pages", header.instpreload, false)
	add_number(data, "demand_pages", header.instdemand, false)
	add_number(data, "heap_size", header.heapsize, true)
	add_number(data, "stack_size", header.stacksize, true)
	return result
}

@(export)
rz_bin_plugin_le: Bin_Plugin = {
	name          = "le",
	desc          = "LE/LX",
	author        = "GustavoLCR",
	license       = "LGPL3",
	check_buffer  = check_buffer,
	load_buffer   = load_buffer,
	destroy       = destroy,
	info          = info,
	bin_structure = structure,
	virtual_files = virtual_files,
	maps          = maps,
	sections      = sections,
	entries       = entries,
	symbols       = symbols,
	imports       = imports,
	libs          = libraries,
	relocs        = relocs,
}
