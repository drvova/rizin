// SPDX-FileCopyrightText: 2015-2019 deepakchethan <deepakchethan@outlook.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Qnx_Object {
	return (^Qnx_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [6]u8
	return c.bool(buffer_read(buffer, 0, &magic) && magic == QNX_MAGIC)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	object := qnx_new(buffer)
	if object == nil {
		return false
	}
	util.sdb_ns_set(sdb, "info", object.kv)
	bin_object.bin_obj = object
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	qnx_free(object_of(file))
	file.o.bin_obj = nil
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("QNX Executable")
	result.bclass = util.rz_str_dup("qnx")
	result.machine = util.rz_str_dup("i386")
	result.rclass = util.rz_str_dup("QNX")
	result.arch = util.rz_str_dup("x86")
	result.os = util.rz_str_dup("any")
	result.subsystem = util.rz_str_dup("any")
	result.lang = "C/C++"
	result.bits = 32
	result.is_signed = true
	return result
}

@(private = "file")
relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_reloc_free)))
	if result == nil {
		return nil
	}
	for fixup in vector_elements(&object_of(file).fixups, Qnx_Fixup) {
		reloc := new_zeroed(Bin_Reloc)
		if reloc == nil {
			break
		}
		reloc.type = fixup.type
		reloc.vaddr = u64(fixup.offset)
		reloc.paddr = u64(fixup.offset)
		append_pointer(result, reloc)
	}
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	header := &object_of(file).header
	result, root := loader_new_structure("qnx_lmf")
	if result == nil {
		return nil
	}
	loader_add_number(root, "version", u64(header.version), .Decimal)
	loader_add_number(root, "cflags", u64(header.cflags), .Hexadecimal)
	loader_add_number(root, "cpu", u64(header.cpu), .Decimal)
	loader_add_number(root, "fpu", u64(header.fpu), .Decimal)
	loader_add_number(root, "code_index", u64(header.code_index), .Decimal)
	loader_add_number(root, "stack_index", u64(header.stack_index), .Decimal)
	loader_add_number(root, "heap_index", u64(header.heap_index), .Decimal)
	loader_add_number(root, "argv_index", u64(header.argv_index), .Decimal)
	has_spare2 := loader_add_numbers(root, "spare2", header.spare2[:])
	loader_add_number(root, "code_offset", u64(header.code_offset), .Hexadecimal)
	loader_add_number(root, "stack_nbytes", u64(header.stack_nbytes), .Hexadecimal)
	loader_add_number(root, "heap_nbytes", u64(header.heap_nbytes), .Hexadecimal)
	loader_add_number(root, "image_base", u64(header.image_base), .Hexadecimal)
	if !loader_add_numbers(root, "spare3", header.spare3[:]) || !has_spare2 {
		util.rz_structured_data_free(result)
		return nil
	}
	return result
}

// The object keeps the elements.
@(private = "file")
borrow_elements :: proc "contextless" (vector: ^util.Pointer_Vector) -> ^util.Pointer_Vector {
	return (^util.Pointer_Vector)(util.rz_vector_clone(&vector.v))
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	return borrow_elements(object_of(file).maps)
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	return borrow_elements(object_of(file).sections)
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	if file.o == nil || file.o.bin_obj == nil {
		return nil
	}
	return object_of(file).kv
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	object := object_of(file)
	return u64(object.header.image_base) if object != nil else 0
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	entry := u64(object_of(file).header.code_offset)
	return loader_new_entry(entry, entry + baddr(file))
}

// The signature is a number, which has the same form in JSON.
@(private = "file")
signature :: proc "c" (file: ^Bin_File, json: c.bool) -> cstring {
	object := object_of(file)
	if object == nil {
		return nil
	}
	return util.rz_str_newf("%u", object.signature)
}

@(private = "file")
get_vaddr :: proc "c" (file: ^Bin_File, baddr, paddr, vaddr: u64) -> u64 {
	return vaddr
}

@(export)
rz_bin_plugin_qnx: Bin_Plugin = {
	name          = "qnx",
	desc          = "QNX executable",
	license       = "LGPL3",
	author        = "deepakchethan",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	relocs        = relocs,
	baddr         = baddr,
	bin_structure = structure,
	get_sdb       = get_sdb,
	entries       = entries,
	maps          = maps,
	sections      = sections,
	signature     = signature,
	get_vaddr     = get_vaddr,
	info          = info,
}
