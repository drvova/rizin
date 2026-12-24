// SPDX-FileCopyrightText: 2016-2018 Davis
// SPDX-FileCopyrightText: 2016-2018 Alex Kornitzer <alex.kornitzer@countercept.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Mdmp_Object {
	return (^Mdmp_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [len(MDMP_MAGIC)]u8
	return c.bool(dump_read(buffer, 0, &magic)) && string(magic[:]) == MDMP_MAGIC
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	result := mdmp_new(buffer)
	if result == nil {
		return false
	}
	util.sdb_ns_set(sdb, "mdmp_info", result.kv)
	object.bin_obj = result
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	mdmp_free(object_of(file))
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	object := object_of(file)
	return object.kv if object != nil else nil
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	object := object_of(file)
	for image in elements(object.images32.list, Mdmp_Image(u32)) {
		mdmp_add_entries(image, result)
	}
	for image in elements(object.images64.list, Mdmp_Image(u64)) {
		mdmp_add_entries(image, result)
	}
	return result
}

@(private = "file")
imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_import_free))
	if result == nil {
		return nil
	}
	object := object_of(file)
	for image in elements(object.images32.list, Mdmp_Image(u32)) {
		mdmp_add_imports(image, result)
	}
	for image in elements(object.images64.list, Mdmp_Image(u64)) {
		mdmp_add_imports(image, result)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free))
	if result == nil {
		return nil
	}
	object := object_of(file)
	pool := &file.rbin.constpool
	for image in elements(object.images32.list, Mdmp_Image(u32)) {
		mdmp_add_symbols(image, pool, result)
	}
	for image in elements(object.images64.list, Mdmp_Image(u64)) {
		mdmp_add_symbols(image, pool, result)
	}
	return result
}

@(private = "file")
libs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if file == nil || file.o == nil || file.o.bin_obj == nil {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	object := object_of(file)
	for image in elements(object.images32.list, Mdmp_Image(u32)) {
		mdmp_add_libraries(image, result)
	}
	for image in elements(object.images64.list, Mdmp_Image(u64)) {
		mdmp_add_libraries(image, result)
	}
	return result
}

@(private = "file")
add_map :: proc "contextless" (
	object: ^Mdmp_Object,
	maps: ^util.Pointer_Vector,
	name_format: cstring,
	paddr, vaddr, size: u64,
) {
	dump_append(
		maps,
		Bin_Map {
			paddr = paddr,
			psize = size,
			vaddr = vaddr,
			vsize = size,
			perm = mdmp_permissions(object, vaddr),
			name = util.rz_str_newf(name_format, vaddr),
		},
	)
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free))
	if result == nil {
		return nil
	}
	object := object_of(file)
	for &memory in vector_elements(&object.memories, Mdmp_Memory) {
		location := &memory.location
		add_map(object, result, "memory.0x%llx", u64(location.rva), memory.address, u64(location.data_size))
	}
	paddr := object.base_rva
	for &memory in vector_elements(&object.memories64, Mdmp_Memory64) {
		add_map(object, result, "memory64.0x%llx", paddr, memory.address, memory.data_size)
		paddr += memory.data_size
	}
	return result
}

// The name has the values for which there is no other place.
@(private = "file")
add_memory :: proc "contextless" (object: ^Mdmp_Object, memories: ^util.Pointer_Vector, paddr, vaddr, size: u64) {
	none: Mdmp_Memory_Info
	info := mdmp_memory_info(object, vaddr)
	if info == nil {
		info = &none
	}
	dump_append(
		memories,
		Bin_Mem {
			name = util.rz_str_newf(
				"paddr=0x%08llx state=0x%08x type=0x%08x allocation_protect=0x%08x Memory_Section",
				paddr,
				info.state,
				info.type,
				info.allocation_protect,
			),
			addr = vaddr,
			size = c.int(size),
			perms = c.int(mdmp_permissions(object, vaddr)),
		},
	)
}

@(private = "file")
mem :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(rz_bin_mem_free)
	if result == nil {
		return nil
	}
	object := object_of(file)
	for &memory in vector_elements(&object.memories, Mdmp_Memory) {
		location := &memory.location
		add_memory(object, result, u64(location.rva), memory.address, u64(location.data_size))
	}
	paddr := object.base_rva
	for &memory in vector_elements(&object.memories64, Mdmp_Memory64) {
		add_memory(object, result, paddr, memory.address, memory.data_size)
		paddr += memory.data_size
	}
	return result
}

@(private = "file")
Name_Result :: enum {
	Ok,
	// Only this module has no usable name.
	Skip,
	// The file ends here, so the rest of the list is not useful.
	Stop,
}

@(private = "file")
new_module_name :: proc "contextless" (object: ^Mdmp_Object, module: ^Mdmp_Module) -> (cstring, Name_Result) {
	// In bytes, longer names are not supported.
	MAX_LENGTH :: 127
	offset := u64(module.module_name_rva)
	length: u32
	if !dump_read(object.b, offset, &length) {
		log_error("bin: mdmp: failed to read utf16 string length\n", #procedure)
		return nil, .Stop
	}
	if length > MAX_LENGTH {
		return nil, .Skip
	}
	offset += size_of(length)
	if offset + u64(length) > object.size {
		return nil, .Stop
	}
	// There must be at least one character, even if the name is empty.
	data: [MAX_LENGTH]u8
	if util.rz_buf_read_at(object.b, offset, &data[0], max(u64(length), 2)) < 2 {
		log_error("bin: mdmp: failed to read utf16 string\n", #procedure)
		return nil, .Stop
	}
	name := cstring(util.rz_str_utf16_to_utf8(&data[0], c.size_t(length), false))
	return name, .Ok if name != nil else .Skip
}

// Adds a section for each module, and after it the ones of its image. An image is added
// only once if its module is repeated.
@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	done := util.rz_set_u_new() if result != nil else nil
	if done == nil {
		return result
	}
	object := object_of(file)
	loop: for &module in vector_elements(&object.modules, Mdmp_Module) {
		name, status := new_module_name(object, &module)
		switch status {
		case .Ok:
		case .Skip:
			continue
		case .Stop:
			break loop
		}
		vaddr := module.base_of_image
		dump_append(
			result,
			Bin_Section {
				name = name,
				vaddr = vaddr,
				vsize = u64(module.size_of_image),
				paddr = mdmp_offset_of(object, vaddr),
				size = u64(module.size_of_image),
			},
		)
		if !util.rz_set_u_contains(done, vaddr) {
			util.rz_set_u_add(done, vaddr)
			mdmp_add_sections(mdmp_find_image(&object.images32, vaddr), result)
			mdmp_add_sections(mdmp_find_image(&object.images64, vaddr), result)
		}
	}
	util.rz_set_u_free(done)
	log_text(
		.Warn,
		"%s",
		"Parsing data sections for large dumps can take time, " +
		"please be patient (if strings are not needed, try with -z)!\n",
		#procedure,
	)
	return result
}

@(private = "file")
add_system_info :: proc "contextless" (info: ^Bin_Info, system: ^Mdmp_System_Info) {
	machine, arch, os: cstring
	switch system.processor_architecture {
	case MDMP_ARCHITECTURE_INTEL:
		machine, arch, info.bits = "i386", "x86", 32
	case MDMP_ARCHITECTURE_ARM:
		machine = "ARM"
	case MDMP_ARCHITECTURE_IA64:
		machine, arch, info.bits = "IA64", "IA64", 64
	case MDMP_ARCHITECTURE_AMD64:
		machine, arch, info.bits = "AMD64", "x86", 64
	case:
		machine = "Unknown"
	}
	info.machine = util.rz_str_dup(machine)
	info.arch = util.rz_str_dup(arch)
	switch system.product_type {
	case MDMP_PRODUCT_WORKSTATION:
		os = "Windows NT Workstation %d.%d.%d"
	case MDMP_PRODUCT_DOMAIN_CONTROLLER:
		os = "Windows NT Server Domain Controller %d.%d.%d"
	case MDMP_PRODUCT_SERVER:
		os = "Windows NT Server %d.%d.%d"
	case:
		info.os = util.rz_str_dup("Unknown")
		return
	}
	info.os = util.rz_str_newf(os, system.major_version, system.minor_version, system.build_number)
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if result == nil {
		return nil
	}
	object := object_of(file)
	result.claimed_checksum = util.rz_str_newf("0x%08x", object.header.check_sum)
	result.file = util.rz_str_dup(file.file)
	result.has_va = true
	result.rclass = util.rz_str_dup("mdmp")
	result.rpath = util.rz_str_dup("NONE")
	result.type = util.rz_str_dup("MDMP (MiniDump crash report data)")

	// The command iH shows them.
	flags: [32]u8
	util.snprintf(&flags[0], len(flags), "0x%08llx", object.header.flags)
	util.sdb_set(file.sdb, "mdmp.flags", cstring(&flags[0]))
	util.sdb_num_set(file.sdb, "mdmp.streams", u64(object.header.number_of_streams))

	if object.has_system_info {
		add_system_info(result, &object.system_info)
	}
	return result
}

@(export)
rz_bin_plugin_mdmp: Bin_Plugin = {
	name         = "mdmp",
	desc         = "Windows MiniDump",
	license      = "LGPL3",
	author       = "Davis",
	destroy      = destroy,
	entries      = entries,
	get_sdb      = get_sdb,
	imports      = imports,
	info         = info,
	libs         = libs,
	load_buffer  = load_buffer,
	check_buffer = check_buffer,
	mem          = mem,
	maps         = maps,
	sections     = sections,
	symbols      = symbols,
}
