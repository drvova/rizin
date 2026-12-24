// SPDX-FileCopyrightText: 2015-2019 nodepad <nod3pad@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The smallest header takes two paragraphs.
@(private = "file")
MIN_ENTRY_OFFSET :: 0x20

@(private = "file")
NEW_HEADER_OFFSET :: 0x3c

// Counterparts of the signatures in the file, which is little endian.
@(private = "file")
SIGNATURE_PE :: 0x4550
@(private = "file")
SIGNATURE_NE :: 0x454e
@(private = "file")
SIGNATURE_LE :: 0x454c
@(private = "file")
SIGNATURE_LX :: 0x584c
@(private = "file")
SIGNATURE_PL :: 0x4c50

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Mz_Object {
	return (^Mz_Object)(file.o.bin_obj) if file != nil && file.o != nil else nil
}

// Returns whether another plugin opens the file with this second header.
@(private = "file")
is_new_format :: proc "contextless" (buffer: ^util.Buffer, offset, size: u64) -> bool {
	OPTIONAL_HEADER_OFFSET :: u64(offset_of(Pe_Nt_Headers(u32), optional_header))
	signature: u16
	if !buffer_read(buffer, offset, &signature) {
		return false
	}
	switch signature {
	case SIGNATURE_NE, SIGNATURE_LE, SIGNATURE_LX, SIGNATURE_PL:
		return true
	case SIGNATURE_PE:
		magic: u16
		return(
			offset + MIN_ENTRY_OFFSET < size &&
			buffer_read(buffer, offset + OPTIONAL_HEADER_OFFSET, &magic) &&
			magic == PE_MAGIC_PE32 \
		)
	}
	return false
}

@(private = "file")
has_entry :: proc "contextless" (buffer: ^util.Buffer, new_header, size: u64) -> bool {
	// Smaller files with a PE header are not detected as PE.
	MIN_PE_SIZE :: 0x104
	header_paragraphs, ip, cs: u16
	buffer_read(buffer, u64(offset_of(Mz_Header, cs)), &cs) or_return
	buffer_read(buffer, u64(offset_of(Mz_Header, ip)), &ip) or_return
	buffer_read(buffer, u64(offset_of(Mz_Header, header_paragraphs)), &header_paragraphs) or_return
	// The address in the image wraps, also if the segment starts before the image.
	entry := u64(header_paragraphs) * 16 + (u64(cs) * 16 + u64(ip)) & MZ_ADDRESS_MASK
	if entry < MIN_ENTRY_OFFSET || entry + 1 >= size {
		return false
	}
	signature: u16
	is_pe :=
		new_header + size_of(signature) < size &&
		size > MIN_PE_SIZE &&
		buffer_read(buffer, new_header, &signature) &&
		signature == SIGNATURE_PE
	return !is_pe
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	size := util.rz_buf_size(buffer)
	if size <= NEW_HEADER_OFFSET + 1 {
		return false
	}
	signature, new_header: u16
	if !buffer_read(buffer, 0, &signature) || signature != MZ_SIGNATURE {
		return false
	}
	buffer_read(buffer, NEW_HEADER_OFFSET, &new_header) or_return
	offset := u64(new_header)
	if size > offset + size_of(signature) && is_new_format(buffer, offset, size) {
		return false
	}
	return c.bool(has_entry(buffer, offset, size))
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	object := mz_new(buffer)
	if object == nil {
		return false
	}
	util.sdb_ns_set(sdb, "info", object.kv)
	bin_object.bin_obj = object
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	mz_free(object_of(file))
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	object := object_of(file)
	return object.kv if object != nil else nil
}

@(private = "file")
special_symbol :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return mz_main(object_of(file)) if symbol == .Main else nil
}

@(private = "file")
new_entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	if entries == nil {
		return nil
	}
	if entry := mz_entry(object_of(file)); entry != nil {
		append_pointer(entries, entry)
	}
	return entries
}

@(private = "file")
new_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mz_new_sections(object_of(file))
}

@(private = "file")
new_relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mz_new_relocs(object_of(file))
}

@(private = "file")
new_structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	object := object_of(file)
	if !util.precondition(object != nil) {
		return nil
	}
	return mz_new_structure(&object.header)
}

@(private = "file")
new_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	info := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if info == nil {
		return nil
	}
	info.file = util.rz_str_dup(file.file)
	info.bclass = util.rz_str_dup("MZ")
	info.rclass = util.rz_str_dup("mz")
	info.os = util.rz_str_dup("DOS")
	info.arch = util.rz_str_dup("x86")
	info.machine = util.rz_str_dup("i386")
	info.type = util.rz_str_dup("EXEC (Executable file)")
	info.subsystem = util.rz_str_dup("DOS")
	info.bits = 16
	info.has_retguard = true
	info.has_va = true
	return info
}

@(export)
rz_bin_plugin_mz: Bin_Plugin = {
	name          = "mz",
	desc          = "MZ (DOS MZ Executable)",
	license       = "MIT",
	author        = "nodepad",
	get_sdb       = get_sdb,
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	binsym        = special_symbol,
	entries       = new_entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = new_sections,
	info          = new_info,
	bin_structure = new_structure,
	relocs        = new_relocs,
}
