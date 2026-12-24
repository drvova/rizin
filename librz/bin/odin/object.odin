// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Procedures of files which are still in C.
@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_file_set_obj :: proc(file: ^Bin_File, object: ^Bin_Object) -> c.bool ---
	rz_bin_set_cur_binfile :: proc(bin: ^Bin, file: ^Bin_File) -> c.bool ---
	rz_bin_source_line_info_free :: proc(info: ^Bin_Source_Line_Info) ---
}

@(export)
rz_bin_object_free :: proc "c" (object: ^Bin_Object) {
	if object == nil {
		return
	}
	util.free(rawptr(object.regstate))
	util.ht_sp_free(object.glue_to_class_field)
	util.ht_sp_free(object.glue_to_class_method)
	util.ht_sp_free(object.name_to_class_object)
	util.ht_sp_free(object.import_name_symbols)
	util.ht_up_free(object.vaddr_to_class_method)
	rz_bin_info_free(object.info)
	util.rz_structured_data_free(object.structured_data)
	rz_bin_reloc_storage_free(object.relocs)
	rz_bin_source_line_info_free(object.lines)
	rz_bin_string_database_free(object.strings)
	util.rz_pvector_free(object.classes)
	util.rz_pvector_free(object.entries)
	util.rz_pvector_free(object.fields)
	util.rz_pvector_free(object.imports)
	util.rz_pvector_free(object.libs)
	util.rz_pvector_free(object.maps)
	util.rz_pvector_free(object.mem)
	util.rz_pvector_free(object.sections)
	util.rz_pvector_free(object.symbols)
	util.rz_pvector_free(object.trycatch)
	util.rz_pvector_free(object.vfiles)
	util.rz_pvector_free(object.resources)
	for address in object.binsym {
		util.free(address)
	}
	util.sdb_free(object.kv)
	util.free(object)
}

// Makes the data in the namespaces of the file and of bin available.
@(private = "file")
publish_object :: proc "contextless" (file: ^Bin_File, object: ^Bin_Object) {
	bin := file.rbin
	if bin.sdb == nil {
		return
	}
	util.sdb_ns_set(file.sdb, "info", object.kv)
	util.sdb_ns_set(bin.sdb, "cur", file.sdb)
	name := util.rz_str_newf("fd.%d", file.fd)
	if name != nil {
		util.sdb_ns_set(bin.sdb, name, file.sdb)
		util.free(rawptr(name))
	}
}

// Loads the object at the offset in the buffer of the file with the plugin and
// makes both the current ones.
@(export)
rz_bin_object_new :: proc "c" (
	file: ^Bin_File,
	plugin: ^Bin_Plugin,
	options: ^Bin_Object_Load_Options,
	offset, size: u64,
) -> ^Bin_Object {
	if !util.precondition(file != nil && plugin != nil) {
		return nil
	}
	buffer_size := util.rz_buf_size(file.buf)
	object := (^Bin_Object)(util.calloc(1, size_of(Bin_Object)))
	if object == nil {
		return nil
	}
	object.opts = options^
	if object.opts.loadaddr == max(u64) {
		object.opts.loadaddr = 0
	}
	object.obj_size = size if offset <= buffer_size && size <= buffer_size - offset else 0
	object.boffset = offset
	object.plugin = plugin

	if plugin.load_buffer == nil {
		log_text(.Warn, "Plugin %s should implement load_buffer method.\n", plugin.name, "rz_bin_object_new")
		rz_bin_object_free(object)
		return nil
	}
	if !plugin.load_buffer(file, object, file.buf, file.sdb) {
		if file.rbin.verbose {
			log_text(
				.Error,
				"rz_bin_object_new: load_buffer failed for %s plugin\n",
				plugin.name,
				"rz_bin_object_new",
			)
		}
		rz_bin_object_free(object)
		return nil
	}

	rz_bin_file_set_obj(file, object)
	rz_bin_set_cur_binfile(file.rbin, file)
	rz_bin_set_baddr(file.rbin, object.opts.baseaddr)
	load_plugin_data(file, object)
	publish_object(file, object)
	return object
}

// Returns the object of the file if it is of the architecture. The machine and
// the filename are optional.
object_with_arch :: proc "contextless" (
	file: ^Bin_File,
	arch: cstring,
	bits: c.int,
	machine, filename: cstring,
) -> ^Bin_Object {
	if file.o == nil {
		return nil
	}
	info := file.o.info
	if info == nil || info.arch == nil || info.file == nil {
		return nil
	}
	if bits != info.bits || util.strcmp(info.arch, arch) != 0 {
		return nil
	}
	if filename != nil && util.strcmp(info.file, filename) != 0 {
		return nil
	}
	if machine != nil && (info.machine == nil || util.strcmp(info.machine, machine) != 0) {
		return nil
	}
	return file.o
}

@(export)
rz_bin_object_addr_with_base :: proc "c" (object: ^Bin_Object, address: u64) -> u64 {
	return address + u64(object.baddr_shift) if object != nil else address
}

// The lowest bit of the address of a function in thumb code is not part of it.
@(private = "file")
is_thumb :: proc "contextless" (object: ^Bin_Object, paddr: u64) -> bool {
	info := object.info
	if info == nil || info.arch == nil || info.bits != 16 || util.strcmp(info.arch, "arm") != 0 {
		return false
	}
	section := rz_bin_get_section_at(object, paddr, false)
	return section != nil &&
		section.perm & io.PERM_X != 0 &&
		section.name != nil &&
		util.strstr(section.name, "text") != nil
}

// Returns the virtual address in the moved object, or paddr if the format has
// no virtual addresses.
@(export)
rz_bin_object_get_vaddr :: proc "c" (object: ^Bin_Object, paddr, vaddr: u64) -> u64 {
	if !util.precondition(object != nil) {
		return max(u64)
	}
	if paddr == max(u64) {
		return vaddr
	}
	if object.info == nil || !object.info.has_va {
		return paddr
	}
	if vaddr & 1 != 0 && is_thumb(object, paddr) {
		return rz_bin_object_addr_with_base(object, vaddr - 1)
	}
	return rz_bin_object_addr_with_base(object, vaddr)
}

// Returns the address of the first entry point, or else of the first
// executable section or 0.
@(export)
rz_bin_get_first_entrypoint :: proc "c" (object: ^Bin_Object) -> u64 {
	if object == nil {
		return 0
	}
	if entries := elements(object.entries, Bin_Addr); len(entries) > 0 {
		return entries[0].vaddr if entries[0].vaddr != 0 else entries[0].paddr
	}
	for section in elements(object.sections, Bin_Section) {
		if section.perm & io.PERM_X != 0 {
			return section.vaddr if section.vaddr != 0 else section.paddr
		}
	}
	return 0
}

@(export)
rz_bin_object_get_symbol_at :: proc "c" (object: ^Bin_Object, address: u64, virtual: c.bool) -> ^Bin_Symbol {
	if !util.precondition(object != nil) {
		return nil
	}
	for symbol in elements(object.symbols, Bin_Symbol) {
		if address == (symbol.vaddr if virtual else symbol.paddr) {
			return symbol
		}
	}
	return nil
}

// Returns the symbol with the address of the import.
@(export)
rz_bin_object_get_symbol_of_import :: proc "c" (object: ^Bin_Object, import_: ^Bin_Import) -> ^Bin_Symbol {
	if !util.precondition(object != nil && import_ != nil && import_.name != nil) {
		return nil
	}
	if object.import_name_symbols == nil {
		return nil
	}
	return (^Bin_Symbol)(util.ht_sp_find(object.import_name_symbols, import_.name, nil))
}

@(export)
rz_bin_object_get_virtual_file :: proc "c" (object: ^Bin_Object, name: cstring) -> ^Bin_Virtual_File {
	if !util.precondition(object != nil && name != nil) {
		return nil
	}
	for file in elements(object.vfiles, Bin_Virtual_File) {
		if util.strcmp(file.name, name) == 0 {
			return file
		}
	}
	return nil
}

@(export)
rz_bin_object_get_special_symbol :: proc "c" (object: ^Bin_Object, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	if c.uint(symbol) >= BIN_SPECIAL_SYMBOL_COUNT || object == nil {
		return nil
	}
	return object.binsym[symbol]
}

@(export)
rz_bin_object_get_entries :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.entries
}

@(export)
rz_bin_object_get_fields :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.fields
}

@(export)
rz_bin_object_get_imports :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.imports
}

@(export)
rz_bin_object_get_info :: proc "c" (object: ^Bin_Object) -> ^Bin_Info {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.info
}

@(export)
rz_bin_object_get_structured_data :: proc "c" (object: ^Bin_Object) -> ^util.Structured_Data {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.structured_data
}

@(export)
rz_bin_object_get_libs :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.libs
}

// The result includes the segments.
@(export)
rz_bin_object_get_sections_all :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.sections
}

@(private = "file")
select_sections :: proc "contextless" (object: ^Bin_Object, segments: bool) -> ^util.Pointer_Vector {
	selected := util.rz_pvector_new(nil)
	if selected == nil {
		return nil
	}
	for section in elements(object.sections, Bin_Section) {
		if section.is_segment == segments {
			append_pointer(selected, section)
		}
	}
	return selected
}

// Returns a vector without the segments for the caller to free.
@(export)
rz_bin_object_get_sections :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return select_sections(object, false)
}

// Returns a vector of the segments for the caller to free.
@(export)
rz_bin_object_get_segments :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return select_sections(object, true)
}

@(export)
rz_bin_object_get_maps :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.maps
}

@(export)
rz_bin_object_get_classes :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.classes
}

@(export)
rz_bin_object_get_strings :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.strings.pvec if object.strings != nil else nil
}

@(export)
rz_bin_object_get_mem :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.mem
}

@(export)
rz_bin_object_get_symbols :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.symbols
}

@(export)
rz_bin_object_get_resources :: proc "c" (object: ^Bin_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	return object.resources
}

@(export)
rz_bin_object_is_big_endian :: proc "c" (object: ^Bin_Object) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	return object.info != nil && object.info.big_endian
}

// Whether the object uses no library or is marked as static.
@(export)
rz_bin_object_is_static :: proc "c" (object: ^Bin_Object) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	if vector_length(object.libs) == 0 {
		return true
	}
	return object.info != nil && object.info.dbg_info & BIN_DBG_STATIC != 0
}
