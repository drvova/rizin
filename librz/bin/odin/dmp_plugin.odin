// SPDX-FileCopyrightText: 2020 abcSup <zifan.tan@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

@(rodata, private = "file")
header_members := [?]Dump_Member {
	{"MajorVersion", offset_of(Dmp_Header, major_version), 4, true},
	{"MinorVersion", offset_of(Dmp_Header, minor_version), 4, true},
	{"DirectoryTableBase", offset_of(Dmp_Header, directory_table_base), 8, true},
	{"PfnDataBase", offset_of(Dmp_Header, pfn_data_base), 8, true},
	{"PsLoadedModuleList", offset_of(Dmp_Header, ps_loaded_module_list), 8, true},
	{"PsActiveProcessHead", offset_of(Dmp_Header, ps_active_process_head), 8, true},
	{"MachineImageType", offset_of(Dmp_Header, machine_image_type), 4, true},
	{"NumberProcessors", offset_of(Dmp_Header, number_processors), 4, true},
	{"BugCheckCode", offset_of(Dmp_Header, bugcheck_code), 4, true},
	{"BugCheckParameter1", offset_of(Dmp_Header, bugcheck_parameter_1), 8, true},
	{"BugCheckParameter2", offset_of(Dmp_Header, bugcheck_parameter_2), 8, true},
	{"BugCheckParameter3", offset_of(Dmp_Header, bugcheck_parameter_3), 8, true},
	{"BugCheckParameter4", offset_of(Dmp_Header, bugcheck_parameter_4), 8, true},
	{"KdDebuggerDataBlock", offset_of(Dmp_Header, kd_debugger_data_block), 8, true},
	{"DumpType", offset_of(Dmp_Header, dump_type), 4, true},
	{"SecondaryDataState", offset_of(Dmp_Header, secondary_data_state), 4, true},
	{"ProductType", offset_of(Dmp_Header, product_type), 4, true},
	{"SuiteMask", offset_of(Dmp_Header, suite_mask), 4, true},
}

// The names in the structure are not the ones of the members.
@(rodata, private = "file")
bitmap_members := [?]Dump_Member {
	{"HeaderSize", offset_of(Dmp_Bitmap_Header, first_page), 8, true},
	{"BitmapSize", offset_of(Dmp_Bitmap_Header, pages), 8, true},
	{"Pages", offset_of(Dmp_Bitmap_Header, total_present_pages), 8, true},
}

@(rodata, private = "file")
bitmap_fields := [?]Dump_Member {
	{"FirstPage", offset_of(Dmp_Bitmap_Header, first_page), 8, true},
	{"Pages", offset_of(Dmp_Bitmap_Header, pages), 8, true},
	{"TotalPresentPages", offset_of(Dmp_Bitmap_Header, total_present_pages), 8, true},
}

@(rodata, private = "file")
triage_members := [?]Dump_Member {
	{"ServicePackBuild", offset_of(Dmp_Triage, service_pack_build), 4, true},
	{"SizeOfDump", offset_of(Dmp_Triage, size_of_dump), 4, true},
	{"ValidOffset", offset_of(Dmp_Triage, valid_offset), 4, true},
	{"ContextOffset", offset_of(Dmp_Triage, context_offset), 4, true},
	{"ExceptionOffset", offset_of(Dmp_Triage, exception_offset), 4, true},
	{"MmOffset", offset_of(Dmp_Triage, mm_offset), 4, true},
	{"UnloadedDriversOffset", offset_of(Dmp_Triage, unloaded_drivers_offset), 4, true},
	{"PrcbOffset", offset_of(Dmp_Triage, prcb_offset), 4, true},
	{"ProcessOffset", offset_of(Dmp_Triage, process_offset), 4, true},
	{"ThreadOffset", offset_of(Dmp_Triage, thread_offset), 4, true},
	{"CallStackOffset", offset_of(Dmp_Triage, call_stack_offset), 4, true},
	{"SizeOfCallStack", offset_of(Dmp_Triage, size_of_call_stack), 4, true},
	{"DriverListOffset", offset_of(Dmp_Triage, driver_list_offset), 4, true},
	{"DriverCount", offset_of(Dmp_Triage, driver_count), 4, true},
	{"StringPoolOffset", offset_of(Dmp_Triage, string_pool_offset), 4, true},
	{"StringPoolSize", offset_of(Dmp_Triage, string_pool_size), 4, true},
	{"BrokenDriverOffset", offset_of(Dmp_Triage, broken_driver_offset), 4, true},
	{"TriageOptions", offset_of(Dmp_Triage, triage_options), 4, true},
	{"TopOfStack", offset_of(Dmp_Triage, top_of_stack), 8, true},
	{"BStoreOffset", offset_of(Dmp_Triage, bstore_offset), 4, true},
	{"SizeOfBStore", offset_of(Dmp_Triage, size_of_bstore), 4, true},
	{"LimitOfBStore", offset_of(Dmp_Triage, limit_of_bstore), 8, true},
	{"DataPageAddress", offset_of(Dmp_Triage, data_page_address), 8, true},
	{"DataPageOffset", offset_of(Dmp_Triage, data_page_offset), 4, true},
	{"DataPageSize", offset_of(Dmp_Triage, data_page_size), 4, true},
	{"DebuggerDataOffset", offset_of(Dmp_Triage, debugger_data_offset), 4, true},
	{"DebuggerDataSize", offset_of(Dmp_Triage, debugger_data_size), 4, true},
	{"DataBlocksOffset", offset_of(Dmp_Triage, data_blocks_offset), 4, true},
	{"DataBlocksCount", offset_of(Dmp_Triage, data_blocks_count), 4, true},
}

// The names of the fields have the path to these members.
@(rodata, private = "file")
itanium_fields := [?]Dump_Member {
	{"ArchitectureSpecific.Ia64.BStoreOffset", offset_of(Dmp_Triage, bstore_offset), 4, true},
	{"ArchitectureSpecific.Ia64.SizeOfBStore", offset_of(Dmp_Triage, size_of_bstore), 4, true},
	{"ArchitectureSpecific.Ia64.LimitOfBStore", offset_of(Dmp_Triage, limit_of_bstore), 8, true},
}

@(private = "file")
FIRST_ITANIUM_MEMBER :: 19

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Dmp_Object {
	return (^Dmp_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [len(DMP_MAGIC)]u8
	return c.bool(buffer_read_record(buffer, 0, &magic)) && string(magic[:]) == DMP_MAGIC
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	result := dmp_new(buffer)
	if result == nil {
		return false
	}
	util.sdb_ns_set(sdb, "info", result.kv)
	object.bin_obj = result
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	dmp_free(object_of(file))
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
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.rbin != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	result := util.rz_structured_data_new_map()
	if result == nil {
		return nil
	}
	if !add_structure(result, object_of(file)) {
		util.rz_structured_data_free(result)
		return nil
	}
	return result
}

@(private = "file")
add_structure :: proc "contextless" (output: ^util.Structured_Data, object: ^Dmp_Object) -> bool {
	header := object.header
	dump := util.rz_structured_data_map_add_map(output, "dmp64")
	if dump == nil {
		return false
	}
	for &member in header_members {
		switch member.offset {
		case offset_of(Dmp_Header, bugcheck_code):
			bugcheck := util.rz_structured_data_map_add_map(dump, member.name)
			if bugcheck == nil {
				return false
			}
			code := header.bugcheck_code
			util.rz_structured_data_map_add_unsigned(bugcheck, "Value", u64(code), true)
			util.rz_structured_data_map_add_string(bugcheck, "Meaning", dmp_name_of_bugcheck(code))
		case offset_of(Dmp_Header, dump_type):
		// Only one of the fields.
		case:
			dump_add_members(dump, header, ([^]Dump_Member)(&member)[:1])
		}
	}
	if object.bitmap_header != nil {
		bitmap := util.rz_structured_data_map_add_map(dump, "Bitmap")
		if bitmap == nil {
			return false
		}
		dump_add_members(bitmap, object.bitmap_header, bitmap_members[:])
	}
	if object.triage != nil {
		triage := util.rz_structured_data_map_add_map(dump, "TriageDump64")
		if triage == nil {
			return false
		}
		dump_add_members(triage, object.triage, triage_members[:])
	}
	return true
}

// The offsets are the ones in the record.
@(private = "file")
add_fields :: proc "contextless" (fields: ^util.Pointer_Vector, members: []Dump_Member) {
	for &member in members {
		format: cstring = "x" if member.size == size_of(u32) else "q"
		offset := u64(member.offset)
		append_pointer(fields, rz_bin_field_new(offset, offset, c.int(member.size), member.name, nil, format, false))
	}
}

@(private = "file")
fields :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_field_free))
	if result == nil {
		return nil
	}
	object := object_of(file)
	add_fields(result, header_members[:])
	for field in elements(result, Bin_Field) {
		if field.paddr == u64(offset_of(Dmp_Header, bugcheck_code)) {
			field.comment = util.rz_str_dup(dmp_name_of_bugcheck(object.header.bugcheck_code))
		}
	}
	if object.bitmap_header != nil {
		add_fields(result, bitmap_fields[:])
	} else if object.triage != nil {
		add_fields(result, triage_members[:FIRST_ITANIUM_MEMBER])
		add_fields(result, itanium_fields[:])
		add_fields(result, triage_members[FIRST_ITANIUM_MEMBER + len(itanium_fields):])
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if result == nil {
		return nil
	}
	header := object_of(file).header
	is_arm := header.machine_image_type == DMP_MACHINE_ARM64
	result.arch = util.rz_str_dup("arm" if is_arm else "x86")
	result.bits = 64
	result.machine = util.rz_str_dup("ARM64" if is_arm else "AMD64")
	result.rclass = util.rz_str_dup("dmp64")
	result.type = util.rz_str_dup("Windows Crash Dump")
	result.has_va = true
	os: cstring
	switch header.product_type {
	case MDMP_PRODUCT_WORKSTATION:
		os = "Windows NT Workstation %d.%d"
	case MDMP_PRODUCT_DOMAIN_CONTROLLER:
		os = "Windows NT Server Domain Controller %d.%d"
	case MDMP_PRODUCT_SERVER:
		os = "Windows NT Server %d.%d"
	case:
		result.os = util.rz_str_dup("Unknown")
		return result
	}
	result.os = util.rz_str_newf(os, header.major_version, header.minor_version)
	return result
}

@(private = "file")
add_map :: proc "contextless" (maps: ^util.Pointer_Vector, name_format: cstring, paddr, vaddr, size: u64) -> bool {
	return dump_append(
		maps,
		Bin_Map {
			name = util.rz_str_newf(name_format, vaddr),
			paddr = paddr,
			psize = size,
			vaddr = vaddr,
			vsize = size,
			perm = io.PERM_R,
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
	// Physical addresses.
	if object.pages != nil {
		node := object.pages.head
		for element in next_value(&node) {
			pages := (^Dmp_Pages)(element)
			add_map(result, "page.0x%llx", pages.file_offset, pages.start, pages.size)
		}
	}
	// Virtual addresses.
	if object.data_blocks != nil {
		node := object.data_blocks.head
		for element in next_value(&node) {
			block := (^Dmp_Data_Block)(element)
			add_map(result, "kernel.0x%llx", u64(block.offset), block.virtual_address, u64(block.size))
		}
	}
	return result
}

@(private = "file")
libs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object.drivers == nil {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	node := object.drivers.head
	for element in next_value(&node) {
		name := util.rz_str_dup((^Dmp_Driver)(element).file)
		if name == nil {
			break
		}
		append_pointer(result, rawptr(name))
	}
	return result
}

@(private = "file")
file_type :: proc "c" (file: ^Bin_File) -> Bin_File_Type {
	return .Core
}

@(private = "file")
regstate :: proc "c" (file: ^Bin_File) -> cstring {
	header := object_of(file).header
	return cstring(util.rz_hex_bin2strdup(raw_data(&header.context_record), len(header.context_record)))
}

@(export)
rz_bin_plugin_dmp64: Bin_Plugin = {
	name          = "dmp64",
	desc          = "Windows x64 Crash Dump",
	license       = "LGPL3",
	author        = "abcSup",
	destroy       = destroy,
	get_sdb       = get_sdb,
	bin_structure = structure,
	info          = info,
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	maps          = maps,
	libs          = libs,
	regstate      = regstate,
	file_type     = file_type,
	fields        = fields,
}
