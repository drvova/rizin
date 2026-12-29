// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The callbacks of the plugins mach0 and mach064, which only differ in the type
// of the object. The tables are in mach0_plugin_tables.odin.

@(private = "file")
object_of :: #force_inline proc "contextless" ($W: typeid, file: ^Bin_File) -> ^Mach0_Object(W) {
	if file == nil || file.o == nil {
		return nil
	}
	return (^Mach0_Object(W))(file.o.bin_obj)
}

// Like object_of(), it is an error if there is no object.
@(private = "file")
required_object :: #force_inline proc "contextless" ($W: typeid, file: ^Bin_File) -> (^Mach0_Object(W), bool) {
	object := object_of(W, file)
	return object, util.precondition(object != nil)
}

mach0_plugin_database :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Sdb {
	object := object_of(W, file)
	return object.kv if object != nil else nil
}

mach0_plugin_signature :: proc "contextless" ($W: typeid, file: ^Bin_File, json: c.bool) -> cstring {
	object, ok := required_object(W, file)
	if !ok || object.signature == nil {
		return nil
	}
	if !json {
		return util.rz_str_dup(object.signature)
	}
	pj := util.pj_new()
	util.pj_s(pj, object.signature)
	return cstring(util.pj_drain(pj))
}

mach0_plugin_load :: proc "contextless" (
	$W: typeid,
	file: ^Bin_File,
	object: ^Bin_Object,
	buffer: ^util.Buffer,
	sdb: ^util.Sdb,
) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil) {
		return false
	}
	options := MACH0_DEFAULT_OPTIONS
	parsed := mach0_new(W, buffer, &options)
	if parsed == nil {
		return false
	}
	util.sdb_ns_set(sdb, "info", parsed.kv)
	object.bin_obj = parsed
	return true
}

mach0_plugin_base :: proc "contextless" ($W: typeid, file: ^Bin_File) -> u64 {
	object, ok := required_object(W, file)
	return mach0_base_address(object) if ok else max(u64)
}

@(private = "file")
add_virtual_file :: proc "contextless" (files: ^util.Pointer_Vector, buffer: ^util.Buffer, name: cstring) {
	file := (^Bin_Virtual_File)(util.calloc(1, size_of(Bin_Virtual_File)))
	if file == nil {
		util.rz_buf_free(buffer)
		return
	}
	file.buf = buffer
	file.buf_owned = true
	file.name = util.rz_str_dup(name)
	append_pointer(files, file)
}

mach0_plugin_virtual_files :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	object, ok := required_object(W, file)
	if !ok {
		return nil
	}
	files := util.rz_pvector_new(util.Pointer_Free(rz_bin_virtual_file_free))
	if files == nil {
		return nil
	}
	// What the relocations point to.
	if size := mach0_reloc_targets_vfile_size(object); size != 0 {
		buffer := util.rz_buf_new_empty(size)
		if buffer == nil {
			return files
		}
		add_virtual_file(files, buffer, MACH0_VFILE_NAME_RELOC_TARGETS)
	}
	// The file with patched pointers. What is written later goes to the file.
	if mach0_needs_patched_vfile(object) {
		buffer := util.rz_buf_new_sparse_overlay(file.buf, .Sparse)
		if buffer == nil {
			return files
		}
		mach0_apply_patches(object, buffer)
		util.rz_buf_sparse_set_write_mode(buffer, .Through)
		add_virtual_file(files, buffer, MACH0_VFILE_NAME_PATCHED)
	}
	return files
}

mach0_plugin_maps :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	object, ok := required_object(W, file)
	return mach0_maps(object, file.o.boffset) if ok else nil
}

mach0_plugin_sections :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	object, ok := required_object(W, file)
	return mach0_get_segments(object, file.o.boffset) if ok else nil
}

mach0_plugin_structure :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Structured_Data {
	object, ok := required_object(W, file)
	return mach0_structure(object) if ok else nil
}

mach0_plugin_fields :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(W, file)
	if !util.precondition(object != nil && file.rbin != nil) {
		return nil
	}
	io := file.rbin.iob.io
	base := mach0_find_vaddr(object, 0) if io != nil && io.va != 0 else 0
	return mach0_fields(object, base)
}

// The paddr in the opened file, max(u64) if it is not known.
@(private = "file")
add_file_offset :: #force_inline proc "contextless" (paddr, file_offset: u64) -> u64 {
	if paddr == max(u64) {
		return max(u64)
	}
	result, overflow := intrinsics.overflow_add(paddr, file_offset)
	return max(u64) if overflow else result
}

// The paddr in the opened file, max(u64) if the address is not mapped.
@(private = "file")
file_paddr :: #force_inline proc "contextless" (
	object: ^Mach0_Object($W),
	file_offset, address: u64,
) -> u64 {
	paddr, ok := mach0_find_paddr(object, address)
	return paddr + file_offset if ok else max(u64)
}

// Clears the lowest bit of the address of a Thumb function. Returns false if it
// is not set.
@(private = "file")
align_thumb :: #force_inline proc "contextless" (paddr, vaddr: ^u64) -> bool {
	if vaddr^ == max(u64) || vaddr^ & 1 == 0 {
		return false
	}
	vaddr^ -= 1
	if paddr^ != 0 && paddr^ != max(u64) {
		paddr^ -= 1
	}
	return true
}

// Adds an entry for each pointer of the section.
@(private = "file")
add_section_entries :: proc "contextless" (
	object: ^Mach0_Object($W),
	file: ^Bin_File,
	section: ^Bin_Section,
	type: Bin_Entry_Type,
	bits: c.int,
	entries: ^util.Pointer_Vector,
) {
	report :: proc "contextless" (name: cstring) {
		log_text(
			.Error,
			"process_constructors: cannot process section %s\n",
			name,
			"process_constructors",
		)
	}
	// The buffer has only the Mach-O file, which can be a slice of a fat file.
	file_offset := file.o.boffset
	buffer_size := util.rz_buf_size(file.buf)
	offset := section.paddr - file_offset
	if section.size == 0 ||
	   section.paddr < file_offset ||
	   offset > buffer_size ||
	   section.size > buffer_size - offset {
		report(section.name)
		return
	}
	content := ([^]u8)(util.calloc(uint(section.size), 1))
	if content == nil {
		return
	}
	if !mach0_read_bytes(file.buf, offset, content, section.size) {
		report(section.name)
		util.free(content)
		return
	}
	// Thumb code has pointers with 32 bits.
	pointer_size := u64(8) if bits == 64 else 4
	for i := u64(0); i + pointer_size <= section.size; i += pointer_size {
		address: u64
		if pointer_size == 8 {
			value := intrinsics.unaligned_load((^u64)(content[i:]))
			address = intrinsics.byte_swap(value) if object.big_endian else value
		} else {
			value := intrinsics.unaligned_load((^u32)(content[i:]))
			address = u64(intrinsics.byte_swap(value) if object.big_endian else value)
		}
		entry_bits := bits
		if object.hdr.cputype == .Arm {
			// The pointer itself tells ARM from Thumb code
			unmapped: u64
			entry_bits = 16 if align_thumb(&unmapped, &address) else mach0_header_bits(&object.hdr)
		}
		entry := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
		if entry == nil {
			continue
		}
		entry.vaddr = address
		entry.paddr = file_paddr(object, file_offset, address)
		entry.hpaddr = section.paddr + i
		entry.bits = entry_bits
		entry.type = c.int(type)
		append_pointer(entries, entry)
	}
	util.free(content)
}

@(private = "file")
add_constructors :: proc "contextless" (
	object: ^Mach0_Object($W),
	file: ^Bin_File,
	bits: c.int,
	entries: ^util.Pointer_Vector,
) {
	sections := mach0_get_segments(object, file.o.boffset)
	for section in elements(sections, Bin_Section) {
		if util.strstr(section.name, "_mod_fini_func") != nil {
			add_section_entries(object, file, section, .Fini, bits, entries)
		} else if util.strstr(section.name, "_mod_init_func") != nil {
			add_section_entries(object, file, section, .Init, bits, entries)
		}
	}
	util.rz_pvector_free(sections)
}

// Returns the entrypoint, the constructors and the destructors.
mach0_plugin_entries :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	entries := util.rz_pvector_new(util.free)
	if entries == nil {
		return nil
	}
	object := object_of(W, file)
	if !util.precondition(object != nil) || !object.has_entrypoint {
		return entries
	}
	bits := mach0_bits(object)
	entry := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if entry != nil {
		source := &object.entrypoint
		entry.paddr = add_file_offset(source.offset, file.o.boffset)
		entry.vaddr = source.addr
		entry.hpaddr = source.haddr + file.o.boffset if source.haddr != 0 else 0
		entry.bits = bits
		if bits == 16 {
			align_thumb(&entry.paddr, &entry.vaddr)
		}
		append_pointer(entries, entry)
	}
	add_constructors(object, file, bits, entries)
	return entries
}

@(private = "file")
new_symbol :: #force_inline proc "contextless" () -> ^Bin_Symbol {
	symbol := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
	if symbol != nil {
		symbol.forwarder = "NONE"
		symbol.type = BIN_TYPE_FUNC_STR
	}
	return symbol
}

// Adds a symbol for each function start. Returns whether one of the functions
// has no symbol.
@(private = "file")
add_function_starts :: proc "contextless" (
	object: ^Mach0_Object($W),
	file_offset: u64,
	first_ordinal: u32,
	is_arm32: bool,
	addresses: ^util.Integer_Set,
	symbols: ^util.Pointer_Vector,
) -> (
	is_stripped: bool,
) {
	if object.func_start == nil {
		return
	}
	ordinal := first_ordinal
	starts := object.func_start[:object.func_size]
	address := object.baddr
	for len(starts) > 3 && starts[0] != 0 {
		distance: u64
		next := util.rz_uleb128(raw_data(starts), c.int(min(len(starts), int(max(i32)) - 1)), &distance, nil)
		length := uintptr(next) - uintptr(raw_data(starts))
		if next == nil || length == 0 {
			break
		}
		starts = starts[length:]
		address += distance
		symbol := new_symbol()
		if symbol == nil {
			break
		}
		symbol.vaddr = address
		symbol.paddr = file_paddr(object, file_offset, address)
		symbol.name = util.rz_str_newf("func.%08llx", address)
		symbol.bind = BIN_BIND_LOCAL_STR
		symbol.ordinal = ordinal
		ordinal += 1
		if is_arm32 {
			// The lowest bit tells ARM from Thumb, the entrypoint can have the other mode
			is_thumb := align_thumb(&symbol.paddr, &symbol.vaddr)
			symbol.bits = 16 if is_thumb else mach0_header_bits(&object.hdr)
		}
		append_pointer(symbols, symbol)
		is_stripped = is_stripped || !util.rz_set_u_contains(addresses, symbol.vaddr)
	}
	return
}

mach0_plugin_symbols :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	// Smaller addresses are not those of code or data.
	MIN_ADDRESS :: 100
	object := object_of(W, file)
	if object == nil {
		return nil
	}
	symbols := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free))
	if symbols == nil {
		return nil
	}
	parsed := mach0_get_symbols(object)
	if parsed == nil {
		return symbols
	}
	file_offset := file.o.boffset
	is_thumb := object.hdr.cputype == .Arm && mach0_bits(object) < 64
	addresses := util.rz_set_u_new()
	count := u32(0)
	for ; !parsed[count].last; count += 1 {
		source := &parsed[count]
		if util.str_is_empty(source.name) || source.addr < MIN_ADDRESS {
			continue
		}
		symbol := new_symbol()
		if symbol == nil {
			break
		}
		symbol.name = util.rz_str_dup(source.name)
		symbol.is_imported = source.is_imported
		symbol.bind = BIN_BIND_LOCAL_STR if source.type == MACH0_SYMBOL_TYPE_LOCAL else BIN_BIND_GLOBAL_STR
		symbol.vaddr = source.addr
		symbol.paddr = add_file_offset(source.offset, file_offset)
		symbol.size = u32(source.size)
		symbol.bits = source.bits
		if is_thumb && align_thumb(&symbol.paddr, &symbol.vaddr) {
			symbol.bits = 16
		}
		symbol.ordinal = count
		object.dbg_info = 1 if has_prefix(symbol.name, "radr://") else 0
		util.rz_set_u_add(addresses, symbol.vaddr)
		append_pointer(symbols, symbol)
	}
	if add_function_starts(object, file_offset, count, is_thumb, addresses, symbols) {
		object.dbg_info |= BIN_DBG_STRIPPED
	}
	util.rz_set_u_free(addresses)
	return symbols
}

@(private = "file")
has_prefix :: proc "contextless" (text: cstring, prefix: string) -> bool {
	bytes := ([^]u8)(text)
	for i in 0 ..< len(prefix) {
		if bytes[i] != prefix[i] {
			return false
		}
	}
	return true
}

@(private = "file")
new_import :: proc "contextless" (bin: ^Bin, name: cstring) -> ^Bin_Import {
	CLASS_PREFIX :: "_OBJC_CLASS_$"
	METACLASS_PREFIX :: "_OBJC_METACLASS_$"
	result := (^Bin_Import)(util.calloc(1, size_of(Bin_Import)))
	if result == nil {
		return nil
	}
	text := ([^]u8)(name)
	type := cstring("FUNC")
	if has_prefix(name, CLASS_PREFIX) {
		text = text[len(CLASS_PREFIX):]
		type = "OBJC_CLASS"
	} else if has_prefix(name, METACLASS_PREFIX) {
		text = text[len(METACLASS_PREFIX):]
		type = "OBJC_METACLASS"
	}
	// Every name has an additional underscore.
	if text[0] == '_' {
		text = text[1:]
	}
	result.name = util.rz_str_dup(cstring(text))
	result.bind = "NONE"
	result.type = util.rz_str_constpool_get(&bin.constpool, type)
	return result
}

@(private = "file")
Import_Context :: struct {
	bin:            ^Bin,
	imports:        ^util.Pointer_Vector,
	by_ordinal:     ^util.Pointer_Vector,
	has_blocks_ext: bool,
}

// Takes the name.
@(private = "file")
add_import :: proc "c" (name: cstring, ordinal: c.int, user: rawptr) {
	found := (^Import_Context)(user)
	result := new_import(found.bin, name)
	if result != nil {
		result.ordinal = u32(ordinal)
		by_ordinal := elements(found.by_ordinal, Bin_Import)
		if uint(result.ordinal) < len(by_ordinal) {
			by_ordinal[result.ordinal] = result
		}
		if util.strcmp(name, "_NSConcreteGlobalBlock") == 0 {
			found.has_blocks_ext = true
		}
		append_pointer(found.imports, result)
	}
	util.free(rawptr(name))
}

mach0_plugin_imports :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(W, file)
	if object == nil {
		return nil
	}
	object.has_blocks_ext = false
	imports := util.rz_pvector_new(util.Pointer_Free(rz_bin_import_free))
	if imports == nil {
		return nil
	}
	by_ordinal := &object.imports_by_ord
	if vector_length(by_ordinal) == 0 {
		count := mach0_import_count(object)
		if count != 0 {
			slots := util.rz_vector_insert_range(&by_ordinal.v, 0, nil, count)
			if slots != nil {
				util.memset(slots, 0, count * size_of(rawptr))
			}
		}
	}
	found := Import_Context {
		bin        = file.rbin,
		imports    = imports,
		by_ordinal = by_ordinal,
	}
	mach0_visit_imports(object, add_import, &found)
	object.has_blocks_ext = c.bool(found.has_blocks_ext)
	return imports
}

@(private = "file")
release_import :: proc "c" (pair: ^util.HtPPKv, user: rawptr) {
	rz_bin_import_free((^Bin_Import)(pair.value))
}

// The import for the name of a relocation, which is the key in the table.
@(private = "file")
import_of_reloc :: proc "contextless" (bin: ^Bin, table: ^util.HtPP, name: cstring) -> ^Bin_Import {
	found: c.bool
	result := (^Bin_Import)(util.ht_pp_find(table, rawptr(name), &found))
	if found {
		return result
	}
	result = new_import(bin, name)
	if result != nil {
		util.ht_pp_insert(table, rawptr(name), result)
	}
	return result
}

mach0_plugin_relocs :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(W, file)
	if object == nil {
		return nil
	}
	relocs := util.rz_pvector_new(util.free)
	if relocs == nil {
		return nil
	}
	if object.imports_by_name == nil {
		options := util.HtPPOptions {
			finalize = release_import,
		}
		object.imports_by_name = util.ht_pp_new_opt(&options)
		if object.imports_by_name == nil {
			util.rz_pvector_free(relocs)
			return nil
		}
	}
	if object.relocs == nil {
		return relocs
	}
	by_ordinal := elements(&object.imports_by_ord, Bin_Import)
	head := object.relocs.head
	for node := head.forward[0]; node != head; node = node.forward[0] {
		source := (^Mach0_Reloc)(node.data)
		reloc := (^Bin_Reloc)(util.calloc(1, size_of(Bin_Reloc)))
		if reloc == nil {
			break
		}
		if source.name[0] != 0 {
			name := cstring(raw_data(source.name[:]))
			reloc.import_ = import_of_reloc(file.rbin, object.imports_by_name, name)
			if reloc.import_ == nil {
				util.free(reloc)
				break
			}
		} else if source.ord >= 0 && int(source.ord) < len(by_ordinal) {
			reloc.import_ = by_ordinal[source.ord]
		}
		reloc.type = Bin_Reloc_Type(source.type)
		reloc.addend = source.addend
		reloc.vaddr = source.addr
		reloc.paddr = add_file_offset(source.offset, file.o.boffset)
		reloc.target_vaddr = source.target
		append_pointer(relocs, reloc)
	}
	return relocs
}

mach0_plugin_libraries :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(W, file)
	if object == nil {
		return nil
	}
	names := util.rz_pvector_new(util.free)
	if names == nil {
		return nil
	}
	for &name in object.libs[:object.nlibs] {
		copied := util.rz_str_ndup(raw_data(name[:]), len(name) - 1)
		append_pointer(names, rawptr(copied))
	}
	return names
}

mach0_plugin_info :: proc "contextless" ($W: typeid, file: ^Bin_File) -> ^Bin_Info {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	info := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if info == nil {
		return nil
	}
	object := object_of(W, file)
	if file.file != nil {
		info.file = util.rz_str_dup(file.file)
	}
	info.bclass = util.rz_str_dup("MACH064" if W == u64 else "MACH0")
	info.dbg_info = u64(i64(object.dbg_info))
	info.lang = object.lang
	info.is_encrypted = object.is_encrypted
	info.intrp = util.rz_str_dup(object.intrp)
	info.compiler = util.rz_str_dup("")
	info.rclass = util.rz_str_dup("mach0")
	info.os = util.rz_str_dup("darwin")
	info.subsystem = util.rz_str_dup(rz_mach0_platform_to_string(object.platform))
	header := &object.hdr
	info.arch = util.rz_str_dup(rz_mach0_cputype_to_string(header.cputype))
	info.cpu = mach0_copy_subtype_name(header)
	info.machine = mach0_copy_subtype_name(header)
	info.type = util.rz_str_dup(mach0_file_type_name(header.filetype))
	info.big_endian = object.big_endian
	info.bits = mach0_bits(object)
	info.has_va = true
	info.has_pie = c.bool(mach0_has_header_flag(object, .Pie))
	info.has_nx = c.bool(mach0_has_header_flag(object, .No_Heap_Execution))
	info.has_ptr_auth = c.bool(mach0_has_pointer_authentication(object))
	info.extra_dict = mach0_get_security(object)
	return info
}

mach0_plugin_main :: proc "contextless" (
	$W: typeid,
	file: ^Bin_File,
	symbol: Bin_Special_Symbol,
) -> ^Bin_Addr {
	if symbol != .Main {
		return nil
	}
	object, ok := required_object(W, file)
	address := mach0_get_main(object) if ok else max(u64)
	if address == max(u64) || W == u64 && address == 0 {
		return nil
	}
	result := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if result == nil {
		return nil
	}
	when W == u32 {
		// The lowest bit can mark Thumb code.
		address &~= 1
	}
	result.vaddr = address
	result.paddr = file_paddr(object, file.o.boffset, address)
	return result
}
