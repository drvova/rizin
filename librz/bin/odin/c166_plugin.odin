// SPDX-FileCopyrightText: 2023 Jairus Martin <frmdstryr@protonmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Raw dumps of the flash memory, which start with the vector table.

@(private = "file", default_calling_convention = "c")
foreign _ {
	// Replace this by a direct call when the Game Boy plugin is part of the package.
	@(link_name = "gb_check_buffer")
	c166_gb_check_buffer :: proc(buffer: ^util.Buffer) -> c.bool ---
}

// JMPS, a jump into the segment of the next byte.
@(private = "file")
OPCODE_JMPS :: 0xfa
@(private = "file")
RAM_ADDRESS :: 0xf000
@(private = "file")
RAM_SIZE :: 0xfff

@(private = "file")
object_of :: proc "contextless" (file: ^Bin_File) -> ^C166_Object {
	return (^C166_Object)(file.o.bin_obj) if file != nil && file.o != nil else nil
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	opcode: u8
	return util.rz_buf_read8_at(buffer, 0, &opcode) && opcode == OPCODE_JMPS && !c166_gb_check_buffer(buffer)
}

// Find the used vectors. The table can have single unused vectors.
@(private = "file")
load_vectors :: proc "contextless" (object: ^C166_Object, data: []u8) {
	MAX_OFFSET :: 0x200
	at := 0
	for at <= MAX_OFFSET && at < len(data) {
		if data[at] == OPCODE_JMPS {
			address := object.base_addr | u64(at)
			util.rz_vector_push(object.interrupts, &address)
			at += C166_VECTOR_SIZE
			continue
		}
		at += C166_VECTOR_SIZE
		if at >= len(data) {
			return
		}
		switch data[at] {
		case OPCODE_JMPS, 0x00, 0xff:
		case:
			return
		}
	}
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	size: u64
	data := util.rz_buf_data(buffer, &size)
	if data == nil || size < C166_VECTOR_SIZE || data[0] != OPCODE_JMPS {
		return false
	}
	object := cache_new(C166_Object)
	if object == nil {
		return false
	}
	object.base_addr = u64(data[1]) << 16
	object.interrupts = util.rz_vector_new(size_of(u64), nil, nil)
	if object.interrupts == nil {
		util.free(object)
		return false
	}
	load_vectors(object, data[:size])
	bin_object.bin_obj = object
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	object := object_of(file)
	if object != nil {
		util.rz_vector_free(object.interrupts)
		util.free(object)
	}
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	object := object_of(file)
	if object == nil || file.buf == nil {
		return nil
	}
	result := cache_new(Bin_Info)
	if result == nil {
		return nil
	}
	result.type = util.rz_str_dup("ROM")
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("C16x Raw Dump")
	result.rclass = util.rz_str_dup("C16x Raw")
	c166_describe_machine(result, object.cpu)
	return result
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	if code := omf_add_new(result, Bin_Map); code != nil {
		code.name = util.rz_str_dup("code")
		code.vaddr = object.base_addr
		code.psize = u64(file.size)
		code.vsize = u64(file.size)
		code.perm = io.PERM_RX
	}
	if ram := omf_add_new(result, Bin_Map); ram != nil {
		ram.name = util.rz_str_dup("ram_sfr")
		ram.vaddr = RAM_ADDRESS
		ram.vsize = RAM_SIZE
		ram.perm = io.PERM_RW
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	if code := omf_add_new(result, Bin_Section); code != nil {
		code.name = util.rz_str_dup("code")
		code.vaddr = object.base_addr
		code.size = u64(file.size)
		code.vsize = u64(file.size)
		code.perm = io.PERM_RX
		code.is_data = true
	}
	if ram := omf_add_new(result, Bin_Section); ram != nil {
		ram.name = util.rz_str_dup("ram_sfr")
		ram.vaddr = RAM_ADDRESS
		ram.vsize = RAM_SIZE
		ram.perm = io.PERM_RW
		ram.is_data = true
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	if address := omf_add_new(result, Bin_Addr); address != nil {
		address.type = c.int(Bin_Special_Symbol.Entry)
		address.vaddr = object.base_addr
	}
	return result
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	options.mode = .Read_Only_Sections
	options.string_encoding = .Utf8
	return rz_bin_file_strings(file, &options)
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result != nil {
		c166_add_interrupts(result, object.interrupts, object.base_addr)
	}
	return result
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return object_of(file).base_addr
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	object := object_of(file)
	if object == nil {
		return nil
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	util.rz_structured_data_map_add_string(root, "cpu", c166_cpu_name(object.cpu))
	output := util.rz_structured_data_map_add_map(root, "c166-bininfo")
	if output == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	add(output, "isr_count", u64(object.interrupts.len), false)
	add(output, "base_addr", object.base_addr, true)
	return root
}

@(export)
rz_bin_plugin_c166: Bin_Plugin = {
	name          = "c166",
	desc          = "Siemens/Infineon C166 family microcontroller binary",
	author        = "SSharshunov",
	license       = "LGPL3",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	entries       = entries,
	maps          = maps,
	sections      = sections,
	bin_structure = structure,
	info          = info,
	symbols       = symbols,
	strings       = strings,
	baddr         = baddr,
}
