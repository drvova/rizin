// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import hash "rz:hash/odin"
import util "rz:util/odin"

// Logs a message without a format, use rz_log() for others.
pe_log :: #force_no_inline proc "contextless" (level: util.Log_Level, message: cstring, location := #caller_location) {
	util.rz_log("pe", #file, u32(location.line), level, nil, "%s", message)
}

// Reads a little endian integer or a structure without padding. It fails if not
// all bytes can be read, then the value can be changed.
pe_read :: #force_inline proc "contextless" (buffer: ^util.Buffer, address: u64, value: ^$T) -> bool {
	return util.rz_buf_read_at(buffer, address, ([^]u8)(value), size_of(T)) == size_of(T)
}

// Reads a structure whose end can be after the end of the file, where the bytes
// are 0xff.
pe_read_partly :: #force_inline proc "contextless" (buffer: ^util.Buffer, address: u64, value: ^$T) -> bool {
	return util.rz_buf_read_at(buffer, address, ([^]u8)(value), size_of(T)) >= 0
}

pe_byte_order :: #force_inline proc "contextless" (value: $T, big_endian: bool) -> T {
	return intrinsics.byte_swap(value) if big_endian else value
}

// Returns the offset in the file of an address relative to the image. If no
// section contains the address, it is the offset.
pe_rva_to_paddr :: proc "contextless" (bin: ^Pe_Object($A), rva: A) -> A {
	address := u64(rva)
	for i in 0 ..< bin.num_sections {
		section := &bin.sections[i]
		// The end of the section can be the end of the address space.
		if address >= section.vaddr && address - section.vaddr < section.vsize {
			return A(section.paddr + (address - section.vaddr))
		}
	}
	return rva
}

pe_image_base :: proc "contextless" (bin: ^Pe_Object($A)) -> u64 {
	// Only malformed files have no address.
	DEFAULT_IMAGE_BASE :: 0x10000
	if bin == nil || bin.nt_headers == nil {
		return 0
	}
	base := u64(bin.nt_headers.optional_header.image_base)
	return base if base != 0 else DEFAULT_IMAGE_BASE
}

pe_rva_to_va :: #force_inline proc "contextless" (bin: ^Pe_Object($A), rva: A) -> A {
	return A(pe_image_base(bin)) + rva
}

// Addresses before the image are not changed.
pe_va_to_rva :: proc "contextless" (bin: ^Pe_Object($A), va: A) -> A {
	base := pe_image_base(bin)
	return va if u64(va) < base else A(u64(va) - base)
}

@(private = "file")
init :: proc "contextless" (bin: ^Pe_Object($A)) -> bool {
	if !pe_init_headers(bin) {
		pe_log(.Error, "File is not PE\n")
		return false
	}
	if !pe_init_section_headers(bin) {
		pe_log(.Error, "Cannot initialize sections\n")
		return false
	}
	bin.sections = pe_new_sections(bin)
	if bin.sections == nil {
		return false
	}
	pe_init_imports(bin)
	pe_init_exports(bin)
	pe_init_resource_directory(bin)
	pe_init_security(bin)
	// The relocations are read as little endian for all machines.
	pe_init_relocs(bin)
	bin.big_endian = pe_big_endian_flag(bin)
	pe_init_rich_entries(bin)
	pe_init_tls(bin)
	pe_init_clr(bin)
	pe_init_overlay(bin)
	pe_parse_resources(bin)
	return true
}

// Returns nil if this is not a PE file. The buffer gets another reference.
pe_new :: proc "contextless" (buffer: ^util.Buffer, verbose: bool, $A: typeid) -> ^Pe_Object(A) {
	bin := (^Pe_Object(A))(util.calloc(1, size_of(Pe_Object(A))))
	if bin == nil {
		return nil
	}
	bin.kv = util.sdb_new0()
	bin.b = util.rz_buf_ref(buffer)
	bin.verbose = c.bool(verbose)
	bin.size = util.rz_buf_size(buffer)
	bin.hash = hash.rz_hash_new()
	if !init(bin) {
		pe_free(bin)
		return nil
	}
	return bin
}

pe_free :: proc "contextless" (bin: ^Pe_Object($A)) {
	if bin == nil {
		return
	}
	util.free(bin.dos_header)
	util.free(bin.nt_headers)
	util.free(bin.section_header)
	util.free(bin.export_directory)
	util.free(bin.import_directory)
	util.free(bin.resource_directory)
	pe_free_security_directory(bin.security_directory)
	util.free(bin.delay_import_directory)
	pe_free_clr(bin.clr)
	util.free(bin.tls_directory)
	util.free(bin.sections)
	util.free(rawptr(bin.authentihash))
	util.rz_list_free(bin.rich_entries)
	util.rz_list_free(bin.resources)
	util.rz_vector_free(bin.relocs)
	util.rz_pkcs7_cms_free(bin.cms)
	util.rz_pkcs7_spcinfo_free(bin.spcinfo)
	hash.rz_hash_free(bin.hash)
	util.rz_buf_free(bin.b)
	util.sdb_free(bin.kv)
	util.free(bin)
}

// The functions which C code outside of the PE modules calls, for example that
// of minidumps. C declares them with the prefix Pe32_ or Pe64_ in pe.h and
// pe_specs.h.

@(export)
Pe32_rz_bin_pe_new_buf :: proc "c" (buffer: ^util.Buffer, verbose: c.bool) -> ^Pe_Object(u32) {
	return pe_new(buffer, bool(verbose), u32)
}

@(export)
Pe64_rz_bin_pe_new_buf :: proc "c" (buffer: ^util.Buffer, verbose: c.bool) -> ^Pe_Object(u64) {
	return pe_new(buffer, bool(verbose), u64)
}

// Always returns nil.
@(export)
Pe32_rz_bin_pe_free :: proc "c" (bin: ^Pe_Object(u32)) -> rawptr {
	pe_free(bin)
	return nil
}

@(export)
Pe64_rz_bin_pe_free :: proc "c" (bin: ^Pe_Object(u64)) -> rawptr {
	pe_free(bin)
	return nil
}

@(export)
Pe64_read_dos_header :: proc "c" (buffer: ^util.Buffer, header: ^Pe_Dos_Header) -> c.bool {
	return c.bool(pe_read(buffer, 0, header))
}

@(export)
Pe64_read_nt_headers :: proc "c" (buffer: ^util.Buffer, address: u64, headers: ^Pe_Nt_Headers(u64)) -> c.bool {
	return c.bool(pe_read(buffer, address, headers))
}

@(export)
Pe64_read_image_section_header :: proc "c" (
	buffer: ^util.Buffer,
	address: u64,
	header: ^Pe_Section_Header,
) -> c.bool {
	return c.bool(pe_read(buffer, address, header))
}

@(export)
Pe64_write_image_section_header :: proc "c" (buffer: ^util.Buffer, address: u64, header: ^Pe_Section_Header) {
	util.rz_buf_write_at(buffer, address, ([^]u8)(header), size_of(Pe_Section_Header))
}

// The result is owned by the caller.
@(export)
Pe32_rz_bin_pe_get_entrypoint :: proc "c" (bin: ^Pe_Object(u32)) -> ^Pe_Address {
	return pe_new_entry(bin)
}

@(export)
Pe64_rz_bin_pe_get_entrypoint :: proc "c" (bin: ^Pe_Object(u64)) -> ^Pe_Address {
	return pe_new_entry(bin)
}

// The sections can be moved to another address.
@(export)
Pe32_rz_bin_pe_check_sections :: proc "c" (bin: ^Pe_Object(u32), sections: ^[^]Pe_Section) {
	pe_check_sections(bin, sections)
}

@(export)
Pe64_rz_bin_pe_check_sections :: proc "c" (bin: ^Pe_Object(u64), sections: ^[^]Pe_Section) {
	pe_check_sections(bin, sections)
}

// The result is owned by the caller and nil if there are no imports.
@(export)
Pe32_rz_bin_pe_get_imports :: proc "c" (bin: ^Pe_Object(u32)) -> [^]Pe_Import {
	return pe_new_imports(bin)
}

@(export)
Pe64_rz_bin_pe_get_imports :: proc "c" (bin: ^Pe_Object(u64)) -> [^]Pe_Import {
	return pe_new_imports(bin)
}

// The result is owned by the caller and nil if there are no exports.
@(export)
Pe32_rz_bin_pe_get_exports :: proc "c" (bin: ^Pe_Object(u32)) -> [^]Pe_Export {
	return pe_new_exports(bin)
}

@(export)
Pe64_rz_bin_pe_get_exports :: proc "c" (bin: ^Pe_Object(u64)) -> [^]Pe_Export {
	return pe_new_exports(bin)
}

// Returns a vector of strings which the caller owns.
@(export)
Pe32_rz_bin_pe_get_libs :: proc "c" (bin: ^Pe_Object(u32)) -> ^util.Pointer_Vector {
	return pe_new_libraries(bin)
}

@(export)
Pe64_rz_bin_pe_get_libs :: proc "c" (bin: ^Pe_Object(u64)) -> ^util.Pointer_Vector {
	return pe_new_libraries(bin)
}

@(export)
Pe32_bin_pe_parse_resource :: proc "c" (bin: ^Pe_Object(u32)) {
	pe_parse_resources(bin)
}

@(export)
Pe64_bin_pe_parse_resource :: proc "c" (bin: ^Pe_Object(u64)) {
	pe_parse_resources(bin)
}
