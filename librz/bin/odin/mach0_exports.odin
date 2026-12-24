// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The C interface of the parser, see mach0.h. C compiles the same source for
// files with 32 and 64 bits, here both use the same generic procedures.

@(export)
vaddr_to_paddr :: proc "c" (object: ^Mach0_Object(u32), address: u64) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	result, _ := mach0_find_paddr(object, address)
	return result
}

@(export)
vaddr_to_paddr_64 :: proc "c" (object: ^Mach0_Object(u64), address: u64) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	result, _ := mach0_find_paddr(object, address)
	return result
}

@(export)
vaddr_to_paddr_checked :: proc "c" (object: ^Mach0_Object(u32), address: u64, paddr: ^u64) -> c.bool {
	if !util.precondition(object != nil && paddr != nil) {
		return false
	}
	result, ok := mach0_find_paddr(object, address)
	if ok {
		paddr^ = result
	}
	return c.bool(ok)
}

@(export)
vaddr_to_paddr_checked_64 :: proc "c" (object: ^Mach0_Object(u64), address: u64, paddr: ^u64) -> c.bool {
	if !util.precondition(object != nil && paddr != nil) {
		return false
	}
	result, ok := mach0_find_paddr(object, address)
	if ok {
		paddr^ = result
	}
	return c.bool(ok)
}

@(export)
paddr_to_vaddr :: proc "c" (object: ^Mach0_Object(u32), paddr: u64) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_find_vaddr(object, paddr)
}

@(export)
paddr_to_vaddr_64 :: proc "c" (object: ^Mach0_Object(u64), paddr: u64) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_find_vaddr(object, paddr)
}

@(export)
new_buf :: proc "c" (buffer: ^util.Buffer, options: ^Mach0_Options) -> ^Mach0_Object(u32) {
	if !util.precondition(buffer != nil) {
		return nil
	}
	return mach0_new(u32, buffer, options)
}

@(export)
new_buf_64 :: proc "c" (buffer: ^util.Buffer, options: ^Mach0_Options) -> ^Mach0_Object(u64) {
	if !util.precondition(buffer != nil) {
		return nil
	}
	return mach0_new(u64, buffer, options)
}

@(export)
mach0_free :: proc "c" (object: ^Mach0_Object(u32)) {
	mach0_release(object)
}

@(export)
mach0_free_64 :: proc "c" (object: ^Mach0_Object(u64)) {
	mach0_release(object)
}

@(export)
opts_set_default :: proc "c" (options: ^Mach0_Options) {
	if !util.precondition(options != nil) {
		return
	}
	options^ = MACH0_DEFAULT_OPTIONS
}

@(export)
opts_set_default_64 :: proc "c" (options: ^Mach0_Options) {
	if !util.precondition(options != nil) {
		return
	}
	options^ = MACH0_DEFAULT_OPTIONS
}

@(export)
get_maps_unpatched :: proc "c" (object: ^Mach0_Object(u32), file_offset: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_maps_unpatched(object, file_offset)
}

@(export)
get_maps_unpatched_64 :: proc "c" (object: ^Mach0_Object(u64), file_offset: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_maps_unpatched(object, file_offset)
}

@(export)
get_maps :: proc "c" (object: ^Mach0_Object(u32), file_offset: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_maps(object, file_offset)
}

@(export)
get_maps_64 :: proc "c" (object: ^Mach0_Object(u64), file_offset: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_maps(object, file_offset)
}

@(export)
get_segments :: proc "c" (object: ^Mach0_Object(u32), file_offset: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_segments(object, file_offset)
}

@(export)
get_segments_64 :: proc "c" (object: ^Mach0_Object(u64), file_offset: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_segments(object, file_offset)
}

@(export)
section_type_to_string :: proc "c" (type: u64) -> cstring {
	return mach0_section_type_to_string(type)
}

@(export)
section_type_to_string_64 :: proc "c" (type: u64) -> cstring {
	return mach0_section_type_to_string(type)
}

@(export)
section_flag_to_rzlist :: proc "c" (flags: u64) -> ^util.List {
	return mach0_section_flags_to_list(flags)
}

@(export)
section_flag_to_rzlist_64 :: proc "c" (flags: u64) -> ^util.List {
	return mach0_section_flags_to_list(flags)
}

@(export)
get_sections :: proc "c" (object: ^Mach0_Object(u32)) -> [^]Mach0_Section {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_sections(object)
}

@(export)
get_sections_64 :: proc "c" (object: ^Mach0_Object(u64)) -> [^]Mach0_Section {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_sections(object)
}

@(export)
get_name :: proc "c" (object: ^Mach0_Object(u32), index: u32, filter: c.bool) -> cstring {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_name(object, index, bool(filter))
}

@(export)
get_name_64 :: proc "c" (object: ^Mach0_Object(u64), index: u32, filter: c.bool) -> cstring {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_name(object, index, bool(filter))
}

@(export)
get_symbols :: proc "c" (object: ^Mach0_Object(u32)) -> [^]Mach0_Symbol {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_symbols(object)
}

@(export)
get_symbols_64 :: proc "c" (object: ^Mach0_Object(u64)) -> [^]Mach0_Symbol {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_symbols(object)
}

@(export)
imports_foreach :: proc "c" (object: ^Mach0_Object(u32), callback: Mach0_Import_Callback, user: rawptr) {
	if !util.precondition(object != nil && callback != nil) {
		return
	}
	mach0_visit_imports(object, callback, user)
}

@(export)
imports_foreach_64 :: proc "c" (object: ^Mach0_Object(u64), callback: Mach0_Import_Callback, user: rawptr) {
	if !util.precondition(object != nil && callback != nil) {
		return
	}
	mach0_visit_imports(object, callback, user)
}

@(export)
imports_count :: proc "c" (object: ^Mach0_Object(u32)) -> c.size_t {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_import_count(object)
}

@(export)
imports_count_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.size_t {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_import_count(object)
}

@(export)
get_entrypoint :: proc "c" (object: ^Mach0_Object(u32)) -> ^Mach0_Address {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_copy_entrypoint(object)
}

@(export)
get_entrypoint_64 :: proc "c" (object: ^Mach0_Object(u64)) -> ^Mach0_Address {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_copy_entrypoint(object)
}

@(export)
get_libs :: proc "c" (object: ^Mach0_Object(u32)) -> [^]Mach0_Library {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_libraries(object)
}

@(export)
get_libs_64 :: proc "c" (object: ^Mach0_Object(u64)) -> [^]Mach0_Library {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_libraries(object)
}

@(export)
get_baddr :: proc "c" (object: ^Mach0_Object(u32)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_base_address(object)
}

@(export)
get_baddr_64 :: proc "c" (object: ^Mach0_Object(u64)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_base_address(object)
}

@(export)
get_class :: proc "c" (object: ^Mach0_Object(u32)) -> cstring {
	return util.rz_str_dup("MACH0")
}

@(export)
get_class_64 :: proc "c" (object: ^Mach0_Object(u64)) -> cstring {
	return util.rz_str_dup("MACH064")
}

@(export)
get_bits :: proc "c" (object: ^Mach0_Object(u32)) -> c.int {
	return mach0_bits(object)
}

@(export)
get_bits_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.int {
	return mach0_bits(object)
}

@(export)
get_bits_from_hdr :: proc "c" (header: ^Mach0_Header(u32)) -> c.int {
	if !util.precondition(header != nil) {
		return 32
	}
	return mach0_header_bits(header)
}

@(export)
get_bits_from_hdr_64 :: proc "c" (header: ^Mach0_Header(u64)) -> c.int {
	if !util.precondition(header != nil) {
		return 32
	}
	return mach0_header_bits(header)
}

@(export)
get_intrp :: proc "c" (object: ^Mach0_Object(u32)) -> cstring {
	return object.intrp if object != nil else nil
}

@(export)
get_intrp_64 :: proc "c" (object: ^Mach0_Object(u64)) -> cstring {
	return object.intrp if object != nil else nil
}

@(export)
get_platform :: proc "c" (object: ^Mach0_Object(u32)) -> cstring {
	if !util.precondition(object != nil) {
		return "unknown"
	}
	return rz_mach0_platform_to_string(object.platform)
}

@(export)
get_platform_64 :: proc "c" (object: ^Mach0_Object(u64)) -> cstring {
	if !util.precondition(object != nil) {
		return "unknown"
	}
	return rz_mach0_platform_to_string(object.platform)
}

@(export)
get_cputype_from_hdr :: proc "c" (header: ^Mach0_Header(u32)) -> cstring {
	if !util.precondition(header != nil) {
		return "unknown"
	}
	return rz_mach0_cputype_to_string(header.cputype)
}

@(export)
get_cputype_from_hdr_64 :: proc "c" (header: ^Mach0_Header(u64)) -> cstring {
	if !util.precondition(header != nil) {
		return "unknown"
	}
	return rz_mach0_cputype_to_string(header.cputype)
}

@(export)
get_cputype :: proc "c" (object: ^Mach0_Object(u32)) -> cstring {
	return rz_mach0_cputype_to_string(object.hdr.cputype) if object != nil else "unknown"
}

@(export)
get_cputype_64 :: proc "c" (object: ^Mach0_Object(u64)) -> cstring {
	return rz_mach0_cputype_to_string(object.hdr.cputype) if object != nil else "unknown"
}

@(export)
get_cpusubtype_from_hdr :: proc "c" (header: ^Mach0_Header(u32)) -> cstring {
	if !util.precondition(header != nil) {
		return nil
	}
	return mach0_copy_subtype_name(header)
}

@(export)
get_cpusubtype_from_hdr_64 :: proc "c" (header: ^Mach0_Header(u64)) -> cstring {
	if !util.precondition(header != nil) {
		return nil
	}
	return mach0_copy_subtype_name(header)
}

@(export)
get_cpusubtype :: proc "c" (object: ^Mach0_Object(u32)) -> cstring {
	return mach0_copy_subtype_name(&object.hdr if object != nil else nil)
}

@(export)
get_cpusubtype_64 :: proc "c" (object: ^Mach0_Object(u64)) -> cstring {
	return mach0_copy_subtype_name(&object.hdr if object != nil else nil)
}

@(export)
is_pie :: proc "c" (object: ^Mach0_Object(u32)) -> c.bool {
	return c.bool(mach0_has_header_flag(object, .Pie))
}

@(export)
is_pie_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.bool {
	return c.bool(mach0_has_header_flag(object, .Pie))
}

@(export)
has_nx :: proc "c" (object: ^Mach0_Object(u32)) -> c.bool {
	return c.bool(mach0_has_header_flag(object, .No_Heap_Execution))
}

@(export)
has_nx_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.bool {
	return c.bool(mach0_has_header_flag(object, .No_Heap_Execution))
}

@(export)
has_ptr_auth :: proc "c" (object: ^Mach0_Object(u32)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_has_pointer_authentication(object))
}

@(export)
has_ptr_auth_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_has_pointer_authentication(object))
}

@(export)
get_security :: proc "c" (object: ^Mach0_Object(u32)) -> ^util.HtSS {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_security(object)
}

@(export)
get_security_64 :: proc "c" (object: ^Mach0_Object(u64)) -> ^util.HtSS {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_get_security(object)
}

@(export)
get_filetype_from_hdr :: proc "c" (header: ^Mach0_Header(u32)) -> cstring {
	if !util.precondition(header != nil) {
		return nil
	}
	return util.rz_str_dup(mach0_file_type_name(header.filetype))
}

@(export)
get_filetype_from_hdr_64 :: proc "c" (header: ^Mach0_Header(u64)) -> cstring {
	if !util.precondition(header != nil) {
		return nil
	}
	return util.rz_str_dup(mach0_file_type_name(header.filetype))
}

@(export)
get_filetype :: proc "c" (object: ^Mach0_Object(u32)) -> cstring {
	return util.rz_str_dup(mach0_file_type_name(object.hdr.filetype) if object != nil else "Unknown")
}

@(export)
get_filetype_64 :: proc "c" (object: ^Mach0_Object(u64)) -> cstring {
	return util.rz_str_dup(mach0_file_type_name(object.hdr.filetype) if object != nil else "Unknown")
}

@(export)
get_main :: proc "c" (object: ^Mach0_Object(u32)) -> u64 {
	if !util.precondition(object != nil) {
		return max(u64)
	}
	return mach0_get_main(object)
}

@(export)
get_main_64 :: proc "c" (object: ^Mach0_Object(u64)) -> u64 {
	if !util.precondition(object != nil) {
		return max(u64)
	}
	return mach0_get_main(object)
}

@(export)
mach_structure :: proc "c" (object: ^Mach0_Object(u32)) -> ^util.Structured_Data {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_structure(object)
}

@(export)
mach_structure_64 :: proc "c" (object: ^Mach0_Object(u64)) -> ^util.Structured_Data {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_structure(object)
}

@(export)
mach_fields :: proc "c" (object: ^Mach0_Object(u32), base: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_fields(object, base)
}

@(export)
mach_fields_64 :: proc "c" (object: ^Mach0_Object(u64), base: u64) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_fields(object, base)
}

@(export)
get_hdr :: proc "c" (buffer: ^util.Buffer, big_endian: ^bool) -> ^Mach0_Header(u32) {
	if !util.precondition(buffer != nil) {
		return nil
	}
	return mach0_header_new(u32, buffer, big_endian)
}

@(export)
get_hdr_64 :: proc "c" (buffer: ^util.Buffer, big_endian: ^bool) -> ^Mach0_Header(u64) {
	if !util.precondition(buffer != nil) {
		return nil
	}
	return mach0_header_new(u64, buffer, big_endian)
}

@(export)
bind_opcodes_foreach :: proc "c" (
	object: ^Mach0_Object(u32),
	buffer: ^util.Buffer,
	table_size: Mach0_Table_Size_Callback,
	bind: Mach0_Bind_Callback,
	apply: Mach0_Threaded_Apply_Callback,
	user: rawptr,
) {
	if !util.precondition(object != nil && buffer != nil && table_size != nil && apply != nil) {
		return
	}
	mach0_visit_binds(object, buffer, table_size, bind, apply, user)
}

@(export)
bind_opcodes_foreach_64 :: proc "c" (
	object: ^Mach0_Object(u64),
	buffer: ^util.Buffer,
	table_size: Mach0_Table_Size_Callback,
	bind: Mach0_Bind_Callback,
	apply: Mach0_Threaded_Apply_Callback,
	user: rawptr,
) {
	if !util.precondition(object != nil && buffer != nil && table_size != nil && apply != nil) {
		return
	}
	mach0_visit_binds(object, buffer, table_size, bind, apply, user)
}

@(export)
parse_relocs :: proc "c" (object: ^Mach0_Object(u32), buffer: ^util.Buffer) {
	if !util.precondition(object != nil && buffer != nil) {
		return
	}
	mach0_parse_relocs(object, buffer)
}

@(export)
parse_relocs_64 :: proc "c" (object: ^Mach0_Object(u64), buffer: ^util.Buffer) {
	if !util.precondition(object != nil && buffer != nil) {
		return
	}
	mach0_parse_relocs(object, buffer)
}

@(export)
get_relocs :: proc "c" (object: ^Mach0_Object(u32)) -> ^util.Skip_List {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.relocs
}

@(export)
get_relocs_64 :: proc "c" (object: ^Mach0_Object(u64)) -> ^util.Skip_List {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.relocs
}

@(export)
needs_reloc_patching :: proc "c" (object: ^Mach0_Object(u32)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_needs_reloc_patching(object))
}

@(export)
needs_reloc_patching_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_needs_reloc_patching(object))
}

@(export)
reloc_target_size :: proc "c" (object: ^Mach0_Object(u32)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return MACH0_RELOC_TARGET_SIZE
}

@(export)
reloc_target_size_64 :: proc "c" (object: ^Mach0_Object(u64)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return MACH0_RELOC_TARGET_SIZE
}

@(export)
reloc_targets_vfile_size :: proc "c" (object: ^Mach0_Object(u32)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_reloc_targets_vfile_size(object)
}

@(export)
reloc_targets_vfile_size_64 :: proc "c" (object: ^Mach0_Object(u64)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_reloc_targets_vfile_size(object)
}

@(export)
reloc_targets_map_base :: proc "c" (object: ^Mach0_Object(u32)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_reloc_targets_map_base(object)
}

@(export)
reloc_targets_map_base_64 :: proc "c" (object: ^Mach0_Object(u64)) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_reloc_targets_map_base(object)
}

@(export)
parse_patches :: proc "c" (object: ^Mach0_Object(u32)) {
	if !util.precondition(object != nil) {
		return
	}
	mach0_parse_patches(object)
}

@(export)
parse_patches_64 :: proc "c" (object: ^Mach0_Object(u64)) {
	if !util.precondition(object != nil) {
		return
	}
	mach0_parse_patches(object)
}

@(export)
needs_patched_vfile :: proc "c" (object: ^Mach0_Object(u32)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_needs_patched_vfile(object))
}

@(export)
needs_patched_vfile_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_needs_patched_vfile(object))
}

@(export)
apply_patches :: proc "c" (object: ^Mach0_Object(u32), output: ^util.Buffer) {
	if !util.precondition(object != nil && output != nil) {
		return
	}
	mach0_apply_patches(object, output)
}

@(export)
apply_patches_64 :: proc "c" (object: ^Mach0_Object(u64), output: ^util.Buffer) {
	if !util.precondition(object != nil && output != nil) {
		return
	}
	mach0_apply_patches(object, output)
}

@(export)
parse_chained_fixups :: proc "c" (
	object: ^Mach0_Object(u32),
	buffer: ^util.Buffer,
	offset, size: u32,
) -> c.bool {
	if !util.precondition(object != nil && buffer != nil) {
		return false
	}
	return c.bool(mach0_parse_chained_fixups(object, buffer, offset, size))
}

@(export)
parse_chained_fixups_64 :: proc "c" (
	object: ^Mach0_Object(u64),
	buffer: ^util.Buffer,
	offset, size: u32,
) -> c.bool {
	if !util.precondition(object != nil && buffer != nil) {
		return false
	}
	return c.bool(mach0_parse_chained_fixups(object, buffer, offset, size))
}

@(export)
reconstruct_chained_fixups_from_threaded :: proc "c" (object: ^Mach0_Object(u32), buffer: ^util.Buffer) {
	if !util.precondition(object != nil && buffer != nil) {
		return
	}
	mach0_reconstruct_threaded_fixups(object, buffer)
}

@(export)
reconstruct_chained_fixups_from_threaded_64 :: proc "c" (object: ^Mach0_Object(u64), buffer: ^util.Buffer) {
	if !util.precondition(object != nil && buffer != nil) {
		return
	}
	mach0_reconstruct_threaded_fixups(object, buffer)
}

@(export)
parse_chained_fixups_pointers :: proc "c" (object: ^Mach0_Object(u32), buffer: ^util.Buffer) {
	if !util.precondition(object != nil && buffer != nil) {
		return
	}
	mach0_parse_chained_pointers(object, buffer)
}

@(export)
parse_chained_fixups_pointers_64 :: proc "c" (object: ^Mach0_Object(u64), buffer: ^util.Buffer) {
	if !util.precondition(object != nil && buffer != nil) {
		return
	}
	mach0_parse_chained_pointers(object, buffer)
}

@(export)
has_chained_fixups :: proc "c" (object: ^Mach0_Object(u32)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_has_chained_fixups(object))
}

@(export)
has_chained_fixups_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_has_chained_fixups(object))
}

@(export)
segment_has_chained_fixups :: proc "c" (object: ^Mach0_Object(u32), index: c.size_t) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_segment_has_chained_fixups(object, index))
}

@(export)
segment_has_chained_fixups_64 :: proc "c" (object: ^Mach0_Object(u64), index: c.size_t) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return c.bool(mach0_segment_has_chained_fixups(object, index))
}

@(export)
patch_chained_fixups :: proc "c" (object: ^Mach0_Object(u32), output: ^util.Buffer) {
	if !util.precondition(object != nil && output != nil) {
		return
	}
	mach0_patch_chained_fixups(object, output)
}

@(export)
patch_chained_fixups_64 :: proc "c" (object: ^Mach0_Object(u64), output: ^util.Buffer) {
	if !util.precondition(object != nil && output != nil) {
		return
	}
	mach0_patch_chained_fixups(object, output)
}

@(export)
chained_fixups_foreach :: proc "c" (object: ^Mach0_Object(u32), callback: Mach0_Fixup_Callback, user: rawptr) {
	if !util.precondition(object != nil && callback != nil) {
		return
	}
	for &fixup in vector_elements(&object.chained_fixups.fixups, Mach0_Chained_Fixup) {
		callback(&fixup, user)
	}
}

@(export)
chained_fixups_foreach_64 :: proc "c" (
	object: ^Mach0_Object(u64),
	callback: Mach0_Fixup_Callback,
	user: rawptr,
) {
	if !util.precondition(object != nil && callback != nil) {
		return
	}
	for &fixup in vector_elements(&object.chained_fixups.fixups, Mach0_Chained_Fixup) {
		callback(&fixup, user)
	}
}

@(export)
chained_imports_count :: proc "c" (object: ^Mach0_Object(u32)) -> c.size_t {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_chained_import_count(object)
}

@(export)
chained_imports_count_64 :: proc "c" (object: ^Mach0_Object(u64)) -> c.size_t {
	if !util.precondition(object != nil) {
		return 0
	}
	return mach0_chained_import_count(object)
}

@(export)
get_chained_import :: proc "c" (
	object: ^Mach0_Object(u32),
	ordinal: u32,
	result: ^Mach0_Chained_Import,
) -> c.bool {
	if !util.precondition(object != nil && result != nil) {
		return false
	}
	entry, ok := mach0_get_chained_import(object, ordinal)
	if ok {
		result^ = entry
	}
	return c.bool(ok)
}

@(export)
get_chained_import_64 :: proc "c" (
	object: ^Mach0_Object(u64),
	ordinal: u32,
	result: ^Mach0_Chained_Import,
) -> c.bool {
	if !util.precondition(object != nil && result != nil) {
		return false
	}
	entry, ok := mach0_get_chained_import(object, ordinal)
	if ok {
		result^ = entry
	}
	return c.bool(ok)
}

@(export)
chained_import_read_symbol_name :: proc "c" (
	object: ^Mach0_Object(u32),
	entry: ^Mach0_Chained_Import,
) -> cstring {
	if !util.precondition(object != nil && entry != nil) {
		return nil
	}
	return mach0_chained_import_name(object, entry)
}

@(export)
chained_import_read_symbol_name_64 :: proc "c" (
	object: ^Mach0_Object(u64),
	entry: ^Mach0_Chained_Import,
) -> cstring {
	if !util.precondition(object != nil && entry != nil) {
		return nil
	}
	return mach0_chained_import_name(object, entry)
}

@(export)
read_chained_symbol :: proc "c" (object: ^Mach0_Object(u32), offset: u32) -> cstring {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_read_chained_symbol(object, offset)
}

@(export)
read_chained_symbol_64 :: proc "c" (object: ^Mach0_Object(u64), offset: u32) -> cstring {
	if !util.precondition(object != nil) {
		return nil
	}
	return mach0_read_chained_symbol(object, offset)
}
