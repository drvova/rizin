// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
allocate :: #force_inline proc "contextless" ($T: typeid) -> ^T {
	return (^T)(util.calloc(1, size_of(T)))
}

@(private = "file")
free_text :: #force_inline proc "contextless" (text: cstring) {
	util.free(rawptr(text))
}

@(export)
rz_bin_xtrdata_new :: proc "c" (
	buffer: ^util.Buffer,
	offset, size: u64,
	file_count: u32,
	metadata: ^Bin_Xtr_Metadata,
) -> ^Bin_Xtr_Data {
	data := allocate(Bin_Xtr_Data)
	if data == nil {
		return nil
	}
	data.offset = offset
	data.size = size
	data.file_count = c.int(file_count)
	data.metadata = metadata
	data.buf = util.rz_buf_ref(buffer)
	return data
}

@(export)
rz_bin_xtrdata_free :: proc "c" (pointer: rawptr) {
	data := (^Bin_Xtr_Data)(pointer)
	if data == nil {
		return
	}
	if metadata := data.metadata; metadata != nil {
		free_text(metadata.libname)
		free_text(metadata.arch)
		free_text(metadata.machine)
		free_text(metadata.type)
		util.free(metadata)
	}
	free_text(data.file)
	util.rz_buf_free(data.buf)
	util.free(data)
}

@(export)
rz_bin_file_hash_free :: proc "c" (file_hash: ^Bin_File_Hash) {
	if file_hash == nil {
		return
	}
	free_text(file_hash.type)
	free_text(file_hash.hex)
	util.free(file_hash)
}

@(export)
rz_bin_info_free :: proc "c" (info: ^Bin_Info) {
	if info == nil {
		return
	}
	util.rz_pvector_free(info.file_hashes)
	free_text(info.intrp)
	free_text(info.file)
	free_text(info.type)
	free_text(info.bclass)
	free_text(info.rclass)
	free_text(info.arch)
	free_text(info.cpu)
	free_text(info.machine)
	free_text(info.os)
	free_text(info.features)
	free_text(info.subsystem)
	free_text(info.default_cc)
	free_text(info.rpath)
	free_text(info.guid)
	free_text(info.debug_file_name)
	free_text(info.actual_checksum)
	free_text(info.claimed_checksum)
	free_text(info.compiler)
	free_text(info.head_flag)
	util.ht_ss_free(info.extra_dict)
	util.free(info)
}

@(export)
rz_bin_import_clone :: proc "c" (import_: ^Bin_Import) -> ^Bin_Import {
	if !util.precondition(import_ != nil) {
		return nil
	}
	clone := allocate(Bin_Import)
	if clone == nil {
		return nil
	}
	clone^ = import_^
	clone.name = util.rz_str_dup(import_.name)
	clone.dname = util.rz_str_dup(import_.dname)
	clone.libname = util.rz_str_dup(import_.libname)
	clone.classname = util.rz_str_dup(import_.classname)
	clone.descriptor = util.rz_str_dup(import_.descriptor)
	return clone
}

@(export)
rz_bin_import_free :: proc "c" (import_: ^Bin_Import) {
	if import_ == nil {
		return
	}
	free_text(import_.name)
	free_text(import_.dname)
	free_text(import_.libname)
	free_text(import_.classname)
	free_text(import_.descriptor)
	util.free(import_)
}

@(export)
rz_bin_resource_free :: proc "c" (resource: ^Bin_Resource) {
	if resource == nil {
		return
	}
	free_text(resource.name)
	free_text(resource.time)
	free_text(resource.type)
	free_text(resource.language)
	util.free(resource)
}

// Returns the name for the caller to free, with a number if there are several
// symbols with the same one.
@(export)
rz_bin_symbol_name :: proc "c" (symbol: ^Bin_Symbol) -> cstring {
	if !util.precondition(symbol != nil) {
		return nil
	}
	if symbol.dup_count != 0 {
		return util.rz_str_newf("%s_%d", symbol.name, symbol.dup_count)
	}
	return util.rz_str_dup(symbol.name)
}

@(export)
rz_bin_symbol_new :: proc "c" (name: cstring, paddr, vaddr: u64) -> ^Bin_Symbol {
	symbol := allocate(Bin_Symbol)
	if symbol == nil {
		return nil
	}
	symbol.name = util.rz_str_dup(name)
	symbol.paddr = paddr
	symbol.vaddr = vaddr
	return symbol
}

@(export)
rz_bin_symbol_free :: proc "c" (symbol: ^Bin_Symbol) {
	if symbol == nil {
		return
	}
	free_text(symbol.name)
	free_text(symbol.dname)
	free_text(symbol.libname)
	free_text(symbol.classname)
	free_text(symbol.visibility_str)
	util.free(symbol)
}

@(export)
rz_bin_reloc_free :: proc "c" (reloc: ^Bin_Reloc) {
	if reloc == nil {
		return
	}
	rz_bin_import_free(reloc.import_)
	rz_bin_symbol_free(reloc.symbol)
	util.free(reloc)
}

@(export)
rz_bin_string_free :: proc "c" (pointer: rawptr) {
	text := (^Bin_String)(pointer)
	if text == nil {
		return
	}
	free_text(text.string)
	util.free(text)
}

@(export)
rz_bin_mem_free :: proc "c" (pointer: rawptr) {
	memory := (^Bin_Mem)(pointer)
	if memory == nil {
		return
	}
	free_text(memory.name)
	if memory.mirrors != nil {
		memory.mirrors.v.free_user = rawptr(rz_bin_mem_free)
		util.rz_pvector_free(memory.mirrors)
	}
	util.free(memory)
}

@(export)
rz_bin_field_new :: proc "c" (
	paddr, vaddr: u64,
	size: c.int,
	name, comment, format: cstring,
	format_named: c.bool,
) -> ^Bin_Field {
	field := allocate(Bin_Field)
	if field == nil {
		return nil
	}
	field.name = util.rz_str_dup(name)
	field.comment = util.rz_str_dup(comment)
	field.format = util.rz_str_dup(format)
	field.format_named = format_named
	field.paddr = paddr
	field.size = size
	field.vaddr = vaddr
	return field
}

@(export)
rz_bin_field_free :: proc "c" (field: ^Bin_Field) {
	if field == nil {
		return
	}
	free_text(field.name)
	free_text(field.type)
	free_text(field.comment)
	free_text(field.format)
	util.free(field)
}

// An address of 0 is unknown.
@(export)
rz_bin_class_field_new :: proc "c" (
	vaddr, paddr: u64,
	name, classname, libname, type: cstring,
) -> ^Bin_Class_Field {
	field := allocate(Bin_Class_Field)
	if field == nil {
		return nil
	}
	field.vaddr = vaddr if vaddr != 0 else max(u64)
	field.paddr = paddr
	field.name = util.rz_str_dup(name)
	field.classname = util.rz_str_dup(classname)
	field.libname = util.rz_str_dup(libname)
	field.type = util.rz_str_dup(type)
	return field
}

@(export)
rz_bin_class_field_free :: proc "c" (field: ^Bin_Class_Field) {
	if field == nil {
		return
	}
	free_text(field.name)
	free_text(field.classname)
	free_text(field.libname)
	free_text(field.type)
	free_text(field.visibility_str)
	util.free(field)
}

@(export)
rz_bin_virtual_file_free :: proc "c" (file: ^Bin_Virtual_File) {
	if file == nil {
		return
	}
	if file.buf_owned {
		util.rz_buf_free(file.buf)
	}
	free_text(file.name)
	util.free(file)
}

// Copies the buffer, too, if the file owns it.
@(export)
rz_bin_virtual_file_clone :: proc "c" (file: ^Bin_Virtual_File) -> ^Bin_Virtual_File {
	if !util.precondition(file != nil) {
		return nil
	}
	clone := allocate(Bin_Virtual_File)
	if clone == nil {
		return nil
	}
	clone.buf_owned = file.buf_owned
	clone.buf = util.rz_buf_new_with_buf(file.buf) if file.buf_owned else file.buf
	clone.name = util.rz_str_dup(file.name)
	if clone.buf == nil || clone.name == nil {
		rz_bin_virtual_file_free(clone)
		return nil
	}
	return clone
}

@(export)
rz_bin_map_free :: proc "c" (mapping: ^Bin_Map) {
	if mapping == nil {
		return
	}
	free_text(mapping.vfile_name)
	free_text(mapping.name)
	util.free(mapping)
}

@(export)
rz_bin_map_clone :: proc "c" (mapping: ^Bin_Map) -> ^Bin_Map {
	if !util.precondition(mapping != nil) {
		return nil
	}
	clone := allocate(Bin_Map)
	if clone == nil {
		return nil
	}
	clone^ = mapping^
	clone.name = util.rz_str_dup(mapping.name)
	clone.vfile_name = util.rz_str_dup(mapping.vfile_name)
	return clone
}

@(export)
rz_bin_section_new :: proc "c" (name: cstring) -> ^Bin_Section {
	section := allocate(Bin_Section)
	if section != nil {
		section.name = util.rz_str_dup(name)
	}
	return section
}

@(export)
rz_bin_section_free :: proc "c" (section: ^Bin_Section) {
	if section == nil {
		return
	}
	free_text(section.name)
	util.free(section)
}

@(export)
rz_bin_trycatch_new :: proc "c" (source, from, to, handler, filter: u64) -> ^Bin_Trycatch {
	trycatch := allocate(Bin_Trycatch)
	if trycatch != nil {
		trycatch^ = {source, from, to, handler, filter}
	}
	return trycatch
}

@(export)
rz_bin_trycatch_free :: proc "c" (trycatch: ^Bin_Trycatch) {
	util.free(trycatch)
}

@(export)
rz_bin_entry_type_string :: proc "c" (type: c.int) -> cstring {
	switch Bin_Entry_Type(type) {
	case .Program:
		return "program"
	case .Main:
		return "main"
	case .Init:
		return "init"
	case .Fini:
		return "fini"
	case .Tls:
		return "tls"
	case .Preinit:
		return "preinit"
	}
	return nil
}

// Returns the name of a single flag, or its letter.
@(export)
rz_bin_get_meth_flag_string :: proc "c" (flag: u64, compact: c.bool) -> cstring {
	switch flag {
	case BIN_METH_CLASS:
		return "c" if compact else "class"
	case BIN_METH_STATIC:
		return "s" if compact else "static"
	case BIN_METH_PUBLIC:
		return "p" if compact else "public"
	case BIN_METH_PRIVATE:
		return "P" if compact else "private"
	case BIN_METH_PROTECTED:
		return "r" if compact else "protected"
	case BIN_METH_INTERNAL:
		return "i" if compact else "internal"
	case BIN_METH_OPEN:
		return "o" if compact else "open"
	case BIN_METH_FILEPRIVATE:
		return "e" if compact else "fileprivate"
	case BIN_METH_FINAL:
		return "f" if compact else "final"
	case BIN_METH_VIRTUAL:
		return "v" if compact else "virtual"
	case BIN_METH_CONST:
		return "k" if compact else "const"
	case BIN_METH_MUTATING:
		return "m" if compact else "mutating"
	case BIN_METH_ABSTRACT:
		return "a" if compact else "abstract"
	case BIN_METH_SYNCHRONIZED:
		return "y" if compact else "synchronized"
	case BIN_METH_NATIVE:
		return "n" if compact else "native"
	case BIN_METH_BRIDGE:
		return "b" if compact else "bridge"
	case BIN_METH_VARARGS:
		return "g" if compact else "varargs"
	case BIN_METH_SYNTHETIC:
		return "h" if compact else "synthetic"
	case BIN_METH_STRICT:
		return "t" if compact else "strict"
	case BIN_METH_MIRANDA:
		return "A" if compact else "miranda"
	case BIN_METH_CONSTRUCTOR:
		return "C" if compact else "constructor"
	case BIN_METH_DECLARED_SYNCHRONIZED:
		return "Y" if compact else "declared_synchronized"
	}
	return nil
}
