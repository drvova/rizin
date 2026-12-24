// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvarofe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
object :: #force_inline proc "contextless" (file: ^Bin_File, $A: typeid) -> ^Pe_Object(A) {
	return (^Pe_Object(A))(file.o.bin_obj) if file != nil && file.o != nil else nil
}

@(private = "file")
load :: proc "contextless" (
	file: ^Bin_File,
	bin_object: ^Bin_Object,
	buffer: ^util.Buffer,
	sdb: ^util.Sdb,
	$A: typeid,
) -> bool {
	if !util.precondition(file != nil && bin_object != nil && buffer != nil) {
		return false
	}
	bin := pe_new(buffer, bool(file.rbin.verbose), A)
	if bin == nil {
		return false
	}
	util.sdb_ns_set(sdb, "info", bin.kv)
	bin_object.bin_obj = bin
	return true
}

// Returns whether the file has the signatures, and the number for the class in its
// optional header.
@(private = "file")
has_magic :: proc "contextless" (buffer: ^util.Buffer, magic: u16) -> bool {
	OFFSET_ADDRESS :: u64(offset_of(Pe_Dos_Header, e_lfanew))
	MAGIC_OFFSET :: u64(offset_of(Pe_Nt_Headers(u32), optional_header))
	size := util.rz_buf_size(buffer)
	// Files with a larger offset are not detected.
	offset: u16
	if size <= OFFSET_ADDRESS + 1 || !pe_read(buffer, OFFSET_ADDRESS, &offset) {
		return false
	}
	address := u64(offset)
	if address + MAGIC_OFFSET + size_of(magic) >= size {
		return false
	}
	signature, found_magic: u16
	pe_read_partly(buffer, 0, &signature)
	if signature != PE_DOS_SIGNATURE {
		return false
	}
	pe_read_partly(buffer, address, &signature)
	switch signature {
	case PE_PHAR_LAP_SIGNATURE:
		return magic == PE_MAGIC_PE32
	case PE_NT_SIGNATURE:
		pe_read_partly(buffer, address + MAGIC_OFFSET, &found_magic)
		return found_magic == magic
	}
	return false
}

@(private = "file")
special_symbol :: proc "contextless" (bin: ^Pe_Object($A), symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	if bin == nil || symbol != .Main {
		return nil
	}
	address := pe_new_main(bin)
	if address == nil {
		return nil
	}
	defer util.free(address)
	result := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if result != nil {
		result.paddr = address.paddr
		result.vaddr = address.vaddr
	}
	return result
}

@(private = "file")
append_entry :: proc "contextless" (entries: ^util.Pointer_Vector, address: Pe_Address, type: Bin_Entry_Type) {
	entry := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if entry != nil {
		entry.vaddr = address.vaddr
		entry.paddr = address.paddr
		entry.hpaddr = address.haddr
		entry.type = c.int(type)
		append_pointer(entries, entry)
	}
}

@(private = "file")
callback_address :: proc "contextless" (bin: ^Pe_Object($A), format: cstring, index: c.int) -> u64 {
	key: [64]u8 = ---
	util.snprintf(raw_data(&key), len(key), format, index)
	return u64(A(util.sdb_num_get(bin.kv, cstring(raw_data(&key)))))
}

// Returns the entry point and the callbacks for threads.
@(private = "file")
new_entries :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	if entries == nil {
		return nil
	}
	entry := pe_new_entry(bin)
	if entry == nil {
		return entries
	}
	append_entry(entries, entry^, .Program)
	util.free(entry)
	for i: c.int = 0; true; i += 1 {
		address := Pe_Address {
			paddr = callback_address(bin, "pe.tls_callback%d_paddr", i),
			vaddr = callback_address(bin, "pe.tls_callback%d_vaddr", i),
			haddr = callback_address(bin, "pe.tls_callback%d_haddr", i),
		}
		if address.paddr == 0 || address.vaddr == 0 || address.haddr == 0 {
			break
		}
		append_entry(entries, address, .Tls)
	}
	return entries
}

// Rounds up unless the alignment is 0.
@(private = "file")
round_up :: proc "contextless" (value, alignment: $T) -> T {
	remainder := value % alignment
	return value + (alignment - remainder) if remainder != 0 else value
}

@(private = "file")
section_permissions :: proc "contextless" (flags: u64) -> u32 {
	PERM_SHARED :: 8
	permissions: u32
	if flags & PE_SECTION_EXECUTE != 0 {
		// The processor can read executable pages.
		permissions |= io.PERM_X | io.PERM_R
	}
	if flags & PE_SECTION_WRITE != 0 {
		permissions |= io.PERM_W
	}
	if flags & PE_SECTION_READ != 0 {
		permissions |= io.PERM_R
	}
	if flags & PE_SECTION_SHARED != 0 {
		permissions |= PERM_SHARED
	}
	return permissions
}

@(private = "file")
new_maps :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	PAGE_SIZE :: 4096
	if bin == nil || bin.sections == nil {
		return nil
	}
	maps := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free))
	if maps == nil {
		return nil
	}
	base := pe_image_base(bin)
	headers := (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
	if headers == nil {
		return maps
	}
	optional_header := &bin.nt_headers.optional_header
	headers_size := max(u32)
	if optional_header.file_alignment != 0 {
		headers_size = round_up(optional_header.size_of_headers, optional_header.file_alignment)
	}
	headers.name = util.rz_str_dup("header")
	headers.psize = min(bin.size, u64(headers_size))
	headers.vaddr = base
	headers.vsize = round_up(headers.psize, PAGE_SIZE)
	headers.perm = io.PERM_R
	append_pointer(maps, headers)

	sections := bin.sections
	pe_check_sections(bin, &sections)
	for i := 0; sections[i].last == 0; i += 1 {
		section := &sections[i]
		file_map := (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
		if file_map == nil {
			break
		}
		file_map.name = util.rz_str_dup(cstring(&section.name[0]))
		file_map.paddr = section.paddr
		file_map.psize = section.size
		if file_map.psize > bin.size {
			file_map.psize = section.vsize if section.vsize < bin.size else PAGE_SIZE
		}
		file_map.vsize = section.vsize if section.vsize != 0 else file_map.psize
		file_map.vaddr = section.vaddr + base
		file_map.perm = section_permissions(section.perm)
		append_pointer(maps, file_map)
	}
	return maps
}

@(private = "file")
new_bin_sections :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	if bin == nil || bin.sections == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if result == nil {
		return nil
	}
	base := pe_image_base(bin)
	sections := bin.sections
	pe_check_sections(bin, &sections)
	used_count := 0
	last: ^Bin_Section
	for i := 0; sections[i].last == 0; i += 1 {
		pe_section := &sections[i]
		section := (^Bin_Section)(util.calloc(1, size_of(Bin_Section)))
		if section == nil {
			break
		}
		section.name = util.rz_str_dup(cstring(&pe_section.name[0]))
		section.size = pe_section.size
		section.vsize = pe_section.vsize
		section.flags = pe_section.flags
		section.paddr = pe_section.paddr
		section.vaddr = pe_section.vaddr + base
		section.perm = section_permissions(pe_section.perm)
		is_readable := section.perm & io.PERM_R != 0
		is_executable := section.perm & io.PERM_X != 0
		section.is_data = c.bool(is_readable && !is_executable && section.size > 0)
		if section.size != 0 {
			used_count += 1
		}
		append_pointer(result, section)
		last = section
	}
	if used_count == 1 && last != nil && last.perm & io.PERM_R != 0 {
		// The data must be in the only section.
		last.is_data = true
	}
	return result
}

@(private = "file")
new_resources :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	if bin == nil {
		return nil
	}
	resources := util.rz_pvector_new(util.Pointer_Free(rz_bin_resource_free))
	if resources == nil {
		return nil
	}
	index: uint
	node := bin.resources.head if bin.resources != nil else nil
	for data in next_value(&node) {
		pe_resource := (^Pe_Resource)(data)
		resource := (^Bin_Resource)(util.calloc(1, size_of(Bin_Resource)))
		if resource == nil {
			util.rz_pvector_free(resources)
			return nil
		}
		rva := pe_resource.data.offset_to_data
		resource^ = {
			index    = index,
			name     = util.rz_str_dup(pe_resource.name),
			time     = util.rz_str_dup(pe_resource.timestr),
			vaddr    = pe_image_base(bin) + u64(rva),
			paddr    = u64(pe_rva_to_paddr(bin, A(rva))),
			size     = u64(pe_resource.data.size),
			type     = util.rz_str_dup(pe_resource.type),
			language = util.rz_str_dup(pe_resource.language),
		}
		append_pointer(resources, resource)
		if resource.name == nil || resource.time == nil || resource.type == nil || resource.language == nil {
			util.rz_pvector_free(resources)
			return nil
		}
		index += 1
	}
	pe_append_clr_resources(bin, resources, index)
	return resources
}

@(private = "file")
has_library :: proc "contextless" (libraries: ^util.Pointer_Vector, name: cstring) -> bool {
	for library in elements(libraries, u8) {
		if util.strcmp(cstring(library), name) == 0 {
			return true
		}
	}
	return false
}

// Stores what the DllCharacteristics and the certificate say about protections.
@(private = "file")
store_protections :: proc "contextless" (sdb: ^util.Sdb, bin: ^Pe_Object($A), info: ^Bin_Info) {
	flags := bin.nt_headers.optional_header.dll_characteristics
	util.sdb_bool_set(sdb, "canary", info.has_canary)
	util.sdb_bool_set(sdb, "highva", flags & PE_DLL_HIGH_ENTROPY_VA != 0)
	util.sdb_bool_set(sdb, "aslr", flags & PE_DLL_DYNAMIC_BASE != 0)
	util.sdb_bool_set(sdb, "forceintegrity", flags & PE_DLL_FORCE_INTEGRITY != 0)
	util.sdb_bool_set(sdb, "nx", flags & PE_DLL_NX_COMPAT != 0)
	util.sdb_bool_set(sdb, "isolation", flags & PE_DLL_NO_ISOLATION == 0)
	util.sdb_bool_set(sdb, "seh", flags & PE_DLL_NO_SEH == 0)
	util.sdb_bool_set(sdb, "bind", flags & PE_DLL_NO_BIND == 0)
	util.sdb_bool_set(sdb, "appcontainer", flags & PE_DLL_APPCONTAINER != 0)
	util.sdb_bool_set(sdb, "wdmdriver", flags & PE_DLL_WDM_DRIVER != 0)
	util.sdb_bool_set(sdb, "guardcf", flags & PE_DLL_GUARD_CF != 0)
	util.sdb_bool_set(sdb, "terminalserveraware", flags & PE_DLL_TERMINAL_SERVER_AWARE != 0)
	util.sdb_num_set(sdb, "bits", u64(info.bits))
	util.sdb_set(sdb, "claimed_checksum", info.claimed_checksum)
	util.sdb_set(sdb, "actual_checksum", info.actual_checksum)
	util.sdb_bool_set(sdb, "is_authhash_valid", bin.is_authhash_valid)
}

@(private = "file")
new_info :: proc "contextless" (bin: ^Pe_Object($A), file: ^Bin_File) -> ^Bin_Info {
	info := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if info == nil {
		return nil
	}
	optional_header := &bin.nt_headers.optional_header
	info.file = util.rz_str_dup(file.file)
	info.bclass = util.rz_str_dup(pe_class_name(bin))
	info.rclass = util.rz_str_dup("pe")
	info.os = util.rz_str_dup(pe_operating_system(bin))
	info.arch = util.rz_str_dup(pe_arch(bin))
	info.cpu = util.rz_str_dup(pe_cpu(bin))
	info.machine = util.rz_str_dup(pe_machine_name(bin))
	info.subsystem = util.rz_str_dup(pe_subsystem_name(bin))
	info.default_cc = util.rz_str_dup(pe_calling_convention(bin))
	major := c.int(optional_header.major_linker_version)
	minor := c.int(optional_header.minor_linker_version)
	if major != 0 || minor != 0 {
		info.compiler = util.rz_str_newf("Linker %02d.%02d", major, minor)
	}

	libraries := pe_new_libraries(bin)
	if has_library(libraries, "msvbvm60.dll") {
		info.lang = "vb"
	} else if has_library(libraries, "mscoree.dll") {
		info.lang = "cil"
	}
	util.rz_pvector_free(libraries)

	flags := bin.nt_headers.file_header.characteristics
	is_library := flags & PE_FILE_DLL != 0
	info.type = util.rz_str_dup("DLL (Dynamic Link Library)" if is_library else "EXEC (Executable file)")
	info.bits = pe_bits(bin)
	info.big_endian = pe_big_endian_flag(bin) != 0
	info.has_va = true
	info.has_canary = c.bool(pe_has_canary(bin))
	info.has_nx = optional_header.dll_characteristics & PE_DLL_NX_COMPAT != 0
	info.has_pie = optional_header.dll_characteristics & PE_DLL_DYNAMIC_BASE != 0
	info.claimed_checksum = util.rz_str_newf("0x%08x", optional_header.check_sum)
	info.actual_checksum = util.rz_str_newf("0x%08x", pe_actual_checksum(bin))
	info.pe_overlay = util.sdb_num_get(bin.kv, "pe_overlay.size") > 0
	info.is_signed = bin.is_signed
	store_protections(util.sdb_ns(file.sdb, "pe", 1), bin, info)

	if flags & PE_FILE_DEBUG_STRIPPED != 0 {
		info.dbg_info |= BIN_DBG_STRIPPED
	}
	if flags & PE_FILE_LINE_NUMS_STRIPPED != 0 {
		info.dbg_info |= BIN_DBG_LINENUMS
	}
	if flags & PE_FILE_LOCAL_SYMS_STRIPPED != 0 {
		info.dbg_info |= BIN_DBG_SYMS
	}
	if flags & PE_FILE_RELOCS_STRIPPED != 0 {
		info.dbg_info |= BIN_DBG_RELOCS
	}
	if debug, ok := pe_debug_info(bin); ok {
		info.guid = util.rz_str_ndup(raw_data(&debug.guid), len(debug.guid))
		info.debug_file_name = util.rz_str_ndup(raw_data(&debug.file_name), len(debug.file_name))
	}
	return info
}

@(private = "file")
new_hashes :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	hashes := util.rz_pvector_new(util.Pointer_Free(rz_bin_file_hash_free))
	if hashes == nil || bin == nil {
		return hashes
	}
	if bin.authentihash == nil {
		bin.authentihash = pe_new_authentihash(bin)
	}
	if bin.authentihash != nil {
		hash := (^Bin_File_Hash)(util.calloc(1, size_of(Bin_File_Hash)))
		if hash != nil {
			hash^ = {util.rz_str_dup("authentihash"), util.rz_str_dup(bin.authentihash)}
			append_pointer(hashes, hash)
		}
	}
	return hashes
}

// Only the CIL plugin uses this, to find the targets of calls. The type is that of
// the index of a table.
@(private = "file")
offset_of_index :: proc "contextless" (bin: ^Pe_Object($A), type, index: c.int) -> u64 {
	METHOD_DEF :: 'd'
	if bin == nil || type != METHOD_DEF {
		return max(u64)
	}
	return pe_method_address(bin, int(index))
}

@(private = "file")
new_strings :: proc "contextless" (bin: ^Pe_Object($A), file: ^Bin_File) -> ^util.Pointer_Vector {
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	// Names are usually UTF-8, but the strings of Windows are UTF-16.
	options.string_encoding = .Guess
	strings := rz_bin_file_strings(file, &options)
	if strings == nil {
		pe_log(.Error, "Failed to search for strings. Abort.\n")
		return nil
	}
	pe_append_clr_strings(bin, strings)
	return strings
}

// Returns a file with one section, which is in the optional header and has no
// name. See http://www.phreedom.org/solar/code/tinype/tiny.97/tiny.asm
@(private = "file")
create :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	Headers :: struct {
		dos_signature: u32,
		nt_headers:    Pe_Nt_Headers(u32),
	}
	// Without the directories.
	HEADERS_SIZE :: u32(offset_of(Headers, nt_headers) + offset_of(Pe_Nt_Headers(u32), optional_header)) +
		u32(offset_of(Pe_Optional_Header(u32), data_directory))
	SECTION_ALIGNMENT :: 4
	size := u32(round_up(code_length, SECTION_ALIGNMENT))
	headers: Headers
	headers.dos_signature = PE_DOS_SIGNATURE
	headers.nt_headers.signature = PE_NT_SIGNATURE
	headers.nt_headers.file_header = {
		machine                 = PE_MACHINE_I386,
		number_of_sections      = 1,
		// Only the magic number and the version of the linker, then the section starts.
		size_of_optional_header = 4,
		// Executable for 32 bit machines without relocations.
		characteristics         = 0x103,
	}
	// The section header is at size_of_code.
	headers.nt_headers.optional_header = {
		magic                          = PE_MAGIC_PE32,
		major_linker_version           = 8,
		size_of_code                   = size,
		size_of_uninitialized_data     = u32(code_length),
		address_of_entry_point         = HEADERS_SIZE,
		base_of_code                   = u32(code_length),
		base_of_data                   = HEADERS_SIZE,
		image_base                     = 0x400000,
		section_alignment              = SECTION_ALIGNMENT,
		file_alignment                 = SECTION_ALIGNMENT,
		major_operating_system_version = 4,
		major_subsystem_version        = 4,
		size_of_image                  = HEADERS_SIZE + size,
		size_of_headers                = HEADERS_SIZE,
		// The graphical user interface of Windows.
		subsystem                      = 2,
		dll_characteristics            = PE_DLL_NO_SEH,
		size_of_stack_reserve          = 0x100000,
		size_of_stack_commit           = 0x1000,
		size_of_heap_reserve           = 0x100000,
		size_of_heap_commit            = 0x1000,
	}
	buffer := util.rz_buf_new_with_bytes(nil, 0)
	util.rz_buf_append_bytes(buffer, ([^]u8)(&headers), u64(HEADERS_SIZE))
	util.rz_buf_append_bytes(buffer, code, u64(i64(code_length)))
	if data != nil && data_length > 0 {
		pe_log(.Warn, "DATA section not support for PE yet\n")
		util.rz_buf_append_bytes(buffer, data, u64(data_length))
	}
	return buffer
}

// Returns the certificate as text.
@(private = "file")
new_signature :: proc "contextless" (bin: ^Pe_Object($A), json: bool) -> cstring {
	if bin == nil {
		return nil
	}
	message := util.rz_pkcs7_cms_to_structure(bin.cms)
	if message == nil {
		return util.rz_str_dup("{}" if json else "")
	}
	defer util.rz_structured_data_free(message)
	if json {
		return cstring(util.rz_structured_data_to_json(message))
	}
	return cstring(util.rz_structured_data_to_yaml(message))
}

@(private = "file")
virtual_address :: proc "c" (file: ^Bin_File, baddr, paddr, vaddr: u64) -> u64 {
	return baddr + vaddr
}

@(private = "file")
structure :: proc "contextless" (file: ^Bin_File, $A: typeid) -> ^util.Structured_Data {
	bin := object(file, A)
	return pe_new_structure(bin) if util.precondition(bin != nil) else nil
}

@(private = "file")
relocs :: proc "contextless" (file: ^Bin_File, $A: typeid) -> ^util.Pointer_Vector {
	bin := object(file, A)
	return pe_new_bin_relocs(bin) if util.precondition(bin != nil) else nil
}

@(private = "file")
imports :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	return pe_new_bin_imports(bin) if bin != nil else nil
}

@(private = "file")
database :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Sdb {
	return bin.kv if bin != nil else nil
}

// The procedures for both classes.

@(private = "file")
pe32_get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return database(object(file, u32))
}

@(private = "file")
pe64_get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return database(object(file, u64))
}

@(private = "file")
pe32_load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return c.bool(load(file, bin_object, buffer, sdb, u32))
}

@(private = "file")
pe64_load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return c.bool(load(file, bin_object, buffer, sdb, u64))
}

@(private = "file")
pe32_destroy :: proc "c" (file: ^Bin_File) {
	pe_free(object(file, u32))
}

@(private = "file")
pe64_destroy :: proc "c" (file: ^Bin_File) {
	pe_free(object(file, u64))
}

@(private = "file")
pe32_check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return c.bool(has_magic(buffer, PE_MAGIC_PE32))
}

@(private = "file")
pe64_check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return c.bool(has_magic(buffer, PE_MAGIC_PE32_PLUS))
}

@(private = "file")
pe32_baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return pe_image_base(object(file, u32))
}

@(private = "file")
pe64_baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return pe_image_base(object(file, u64))
}

@(private = "file")
pe32_binsym :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return special_symbol(object(file, u32), symbol)
}

@(private = "file")
pe64_binsym :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return special_symbol(object(file, u64), symbol)
}

@(private = "file")
pe32_entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_entries(object(file, u32))
}

@(private = "file")
pe64_entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_entries(object(file, u64))
}

@(private = "file")
pe32_maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_maps(object(file, u32))
}

@(private = "file")
pe64_maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_maps(object(file, u64))
}

@(private = "file")
pe32_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_bin_sections(object(file, u32))
}

@(private = "file")
pe64_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_bin_sections(object(file, u64))
}

@(private = "file")
pe32_signature :: proc "c" (file: ^Bin_File, json: c.bool) -> cstring {
	return new_signature(object(file, u32), bool(json))
}

@(private = "file")
pe32_symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return pe_new_symbols(object(file, u32), file)
}

@(private = "file")
pe64_symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return pe_new_symbols(object(file, u64), file)
}

@(private = "file")
pe32_imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return imports(object(file, u32))
}

@(private = "file")
pe64_imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return imports(object(file, u64))
}

@(private = "file")
pe32_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return new_info(object(file, u32), file)
}

@(private = "file")
pe64_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return new_info(object(file, u64), file)
}

@(private = "file")
pe32_structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	return structure(file, u32)
}

@(private = "file")
pe64_structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	return structure(file, u64)
}

@(private = "file")
pe32_fields :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return pe_new_fields(object(file, u32))
}

@(private = "file")
pe64_fields :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return pe_new_fields(object(file, u64))
}

@(private = "file")
pe32_libs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return pe_new_libraries(object(file, u32))
}

@(private = "file")
pe64_libs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return pe_new_libraries(object(file, u64))
}

@(private = "file")
pe32_relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return relocs(file, u32)
}

@(private = "file")
pe64_relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return relocs(file, u64)
}

@(private = "file")
pe64_trycatch :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return pe_new_trycatch(object(file, u64), file.o.opts.baseaddr)
}

@(private = "file")
pe32_hashes :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_hashes(object(file, u32))
}

@(private = "file")
pe64_hashes :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_hashes(object(file, u64))
}

@(private = "file")
pe32_resources :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_resources(object(file, u32))
}

@(private = "file")
pe64_resources :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_resources(object(file, u64))
}

@(private = "file")
pe32_strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_strings(object(file, u32), file)
}

@(private = "file")
pe64_strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_strings(object(file, u64), file)
}

@(private = "file")
pe32_get_offset :: proc "c" (file: ^Bin_File, type, index: c.int) -> u64 {
	return offset_of_index(object(file, u32), type, index)
}

@(private = "file")
pe64_get_offset :: proc "c" (file: ^Bin_File, type, index: c.int) -> u64 {
	return offset_of_index(object(file, u64), type, index)
}

@(export)
rz_bin_plugin_pe: Bin_Plugin = {
	name                   = "pe",
	desc                   = "PE (Portable Executable)",
	license                = "LGPL3",
	author                 = "nibble",
	get_sdb                = pe32_get_sdb,
	load_buffer            = pe32_load_buffer,
	destroy                = pe32_destroy,
	check_buffer           = pe32_check_buffer,
	baddr                  = pe32_baddr,
	binsym                 = pe32_binsym,
	entries                = pe32_entries,
	maps                   = pe32_maps,
	sections               = pe32_sections,
	symbols                = pe32_symbols,
	imports                = pe32_imports,
	info                   = pe32_info,
	bin_structure          = pe32_structure,
	fields                 = pe32_fields,
	libs                   = pe32_libs,
	relocs                 = pe32_relocs,
	get_offset             = pe32_get_offset,
	get_vaddr              = virtual_address,
	hashes                 = pe32_hashes,
	resources              = pe32_resources,
	section_flag_to_rzlist = pe_section_flag_names,
	strings                = pe32_strings,
	signature              = pe32_signature,
	create                 = create,
}

@(export)
rz_bin_plugin_pe64: Bin_Plugin = {
	name                   = "pe64",
	desc                   = "PE64 (PE32+) binary",
	license                = "LGPL3",
	author                 = "nibble",
	get_sdb                = pe64_get_sdb,
	load_buffer            = pe64_load_buffer,
	destroy                = pe64_destroy,
	check_buffer           = pe64_check_buffer,
	baddr                  = pe64_baddr,
	binsym                 = pe64_binsym,
	entries                = pe64_entries,
	maps                   = pe64_maps,
	sections               = pe64_sections,
	symbols                = pe64_symbols,
	imports                = pe64_imports,
	info                   = pe64_info,
	bin_structure          = pe64_structure,
	fields                 = pe64_fields,
	libs                   = pe64_libs,
	relocs                 = pe64_relocs,
	get_offset             = pe64_get_offset,
	get_vaddr              = virtual_address,
	hashes                 = pe64_hashes,
	resources              = pe64_resources,
	section_flag_to_rzlist = pe_section_flag_names,
	strings                = pe64_strings,
	trycatch               = pe64_trycatch,
}
