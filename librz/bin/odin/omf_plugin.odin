// SPDX-FileCopyrightText: 2015 ampotos <mercie_i@epitech.eu>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The object of the file, or nil if there is none.
@(private = "file")
object_of :: proc "contextless" (file: ^Bin_File) -> ^Omf_Object {
	return (^Omf_Object)(file.o.bin_obj) if file != nil && file.o != nil else nil
}

@(private = "file")
free_object :: proc "contextless" (object: ^Omf_Object) {
	object.free_all_omf_obj(object.target_obj)
	util.free(object)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if bin_object == nil {
		return false
	}
	size: u64
	data := util.rz_buf_data(buffer, &size)
	if data == nil {
		return false
	}
	dialect: ^Omf_Object
	target_size: c.size_t
	switch omf_dialect_of(buffer) {
	case .Omf166:
		dialect, target_size = &omf166_dialect, size_of(Omf166_Object)
	case .Omf51:
		dialect, target_size = &omf51_dialect, size_of(Omf51_Storage)
	case .Omf96:
		dialect, target_size = &omf96_dialect, size_of(Omf96_Storage)
	case .None:
		util.warn_if_reached()
		return false
	}
	object := new_zeroed(Omf_Object)
	if object == nil {
		return false
	}
	object^ = dialect^
	object.target_obj = util.calloc(1, target_size)
	if object.target_obj == nil {
		util.free(object)
		return false
	}
	if !omf_load_all_records(object, data[:size]) {
		when BUILD_DEBUG {
			log_text(.Debug, "%s", "rz_bin_internal_omf_load error\n", "load_buffer")
		}
		free_object(object)
		return false
	}
	bin_object.bin_obj = object
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	object := object_of(file)
	if object == nil {
		return
	}
	// The lines are added by rz_arch, with names which are not in a pool.
	if lines := file.o.lines; lines != nil {
		for sample in lines.samples[:lines.samples_count] {
			util.free(rawptr(sample.file))
		}
		util.free(lines.samples)
		lines.samples = nil
	}
	free_object(object)
	file.o.bin_obj = nil
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return omf_dialect_of(buffer) != .None
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	address := object.get_entry(object.target_obj)
	if address == nil {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		util.free(address)
		return nil
	}
	append_pointer(result, address)
	return result
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	return object.maps(object.target_obj) if object != nil else nil
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	return object.sections(object.target_obj) if object != nil else nil
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	return object.symbols(object.target_obj) if object != nil else nil
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	object := object_of(file)
	if object == nil {
		return nil
	}
	result := object.info(object.target_obj)
	if result != nil {
		result.file = util.rz_str_dup(file.file)
	}
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	object := object_of(file)
	if object == nil || object.omf_structure == nil {
		return nil
	}
	return object.omf_structure(object.target_obj)
}

@(private = "file")
get_vaddr :: proc "c" (file: ^Bin_File, baddr, paddr, vaddr: u64) -> u64 {
	return vaddr
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	object := object_of(file)
	return object.baddr(object.target_obj)
}

@(private = "file")
binsym :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	address: ^Bin_Addr
	#partial switch symbol {
	case .Entry:
		// Without an address.
		address = new_zeroed(Bin_Addr)
	case .Main:
		object := object_of(file)
		address = object.get_entry(object.target_obj)
	}
	if address != nil {
		address.type = c.int(symbol)
	}
	return address
}

@(export)
rz_bin_plugin_omf: Bin_Plugin = {
	name          = "omf",
	desc          = "OMF (Object Module Format)",
	license       = "LGPL3",
	author        = "ampotos",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	entries       = entries,
	maps          = maps,
	sections      = sections,
	binsym        = binsym,
	symbols       = symbols,
	info          = info,
	bin_structure = structure,
	get_vaddr     = get_vaddr,
	baddr         = baddr,
}
