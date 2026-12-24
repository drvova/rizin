// SPDX-FileCopyrightText: 2017-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Loader for the relocatable executables (NRO) of the Nintendo Switch.

@(private = "file")
Header :: struct {
	using start:    Nxo_Start,
	magic:          [4]u8,
	unknown:        u32le,
	// Offset of the signature.
	signature:      u32le,
	unknown2:       u32le,
	text:           Segment,
	read_only_data: Segment,
	data:           Segment,
	bss_size:       u32le,
	unknown3:       u32le,
}
#assert(size_of(Header) == 64)

@(private = "file")
Segment :: struct {
	offset: u32le,
	size:   u32le,
}

@(private = "file")
HEADER_SIZE :: 0x80

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	base: u32le
	if file == nil || !buffer_read(file.buf, u64(offset_of(Header, module_offset)), &base) {
		return 0
	}
	return u64(base)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [4]u8
	return buffer_read(buffer, u64(offset_of(Header, magic)), &magic) && nxo_format_name(magic) != nil
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	module_offset: u32le
	if !buffer_read(buffer, u64(offset_of(Header, module_offset)), &module_offset) {
		return false
	}
	result := new_zeroed(Nxo_Symbols)
	if result == nil {
		return false
	}
	result^ = nxo_new_symbols()
	nxo_parse_module(result^, buffer, u32(module_offset), baddr(file))
	object.bin_obj = result
	return true
}

// The object of the file already owns the vectors.
@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(file.o.bin_obj)
	file.o.bin_obj = nil
}

@(private = "file")
binsym :: proc "c" (file: ^Bin_File, type: Bin_Special_Symbol) -> ^Bin_Addr {
	return nil
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return console_new_entry({paddr = HEADER_SIZE, vaddr = HEADER_SIZE + baddr(file)})
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return nxo_set_sdb(file, proc "contextless" (sdb: ^util.Sdb) {
		util.sdb_num_set(sdb, "nro_start.offset", 0)
		util.sdb_num_set(sdb, "nro_start.size", 16)
		util.sdb_set(sdb, "nro_start.format", "xxq unused mod_memoffset padding")
		util.sdb_num_set(sdb, "nro_header.offset", 16)
		util.sdb_num_set(sdb, "nro_header.size", 0x70)
		util.sdb_set(
			sdb,
			"nro_header.format",
			"xxxxxxxxxxxx magic unk size unk2 text_offset text_size ro_offset ro_size data_offset data_size bss_size unk3",
		)
	})
}

// Read the offset of a part from the start of the file and the size from the
// second word of the part. Its name is reported if it is not in the file.
@(private = "file")
find_part :: proc "contextless" (
	file: ^Bin_File,
	offset_field: u64,
	message, procedure: cstring,
) -> (
	part: Segment,
	found, ok: bool,
) {
	buffer_read(file.buf, offset_field, &part.offset) or_return
	offset := u64(part.offset)
	if offset == 0 || offset + 8 >= util.rz_buf_size(file.buf) {
		log_error(message, procedure)
		return part, false, true
	}
	buffer_read(file.buf, offset + 4, &part.size) or_return
	return part, true, true
}

@(private = "file")
add_map :: proc "contextless" (maps: ^util.Pointer_Vector, name: cstring, segment: Segment, base: u64, permissions: u32) {
	console_append(
		maps,
		Bin_Map {
			name = util.rz_str_dup(name),
			paddr = u64(segment.offset),
			psize = u64(segment.size),
			vsize = u64(segment.size),
			vaddr = u64(segment.offset) + base,
			perm = permissions,
		},
	)
}

// The maps in front of a segment that can't be read are kept.
@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	base := baddr(file)
	signature, found, ok := find_part(file, u64(offset_of(Header, signature)), "Invalid SIG0 address\n", "maps")
	if !ok {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	if found {
		add_map(result, "sig0", signature, base, io.PERM_R)
	}
	Part :: struct {
		name:        cstring,
		offset:      uintptr,
		permissions: u32,
	}
	parts := [?]Part {
		{"text", offset_of(Header, text), CONSOLE_PERM_RX},
		{"ro", offset_of(Header, read_only_data), io.PERM_R},
		{"data", offset_of(Header, data), CONSOLE_PERM_RW},
	}
	for part in parts {
		segment: Segment
		if !buffer_read_record(file.buf, u64(part.offset), &segment) {
			break
		}
		add_map(result, part.name, segment, base, part.permissions)
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	module, found, ok := find_part(file, u64(offset_of(Header, module_offset)), "Invalid MOD0 address\n", "sections")
	if !ok {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	console_add_section(result, "header", 0, HEADER_SIZE, 0, HEADER_SIZE, io.PERM_R)
	if found {
		address := u64(module.offset) + baddr(file)
		console_add_section(result, "mod0", module.offset, module.size, address, module.size, io.PERM_R)
	}
	console_add_sections_of_maps(result, maps(file))
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := console_object(file, Nxo_Symbols)
	return object.methods if object != nil else nil
}

@(private = "file")
imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := console_object(file, Nxo_Symbols)
	return object.imports if object != nil else nil
}

@(private = "file")
libs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return nil
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	magic: [4]u8
	util.rz_buf_read_at(file.buf, u64(offset_of(Header, magic)), &magic[0], len(magic))
	switch magic {
	case {'N', 'R', 'R', '0'}:
		return nxo_new_info(file, "nrr0", "program", "EXEC (executable file)")
	case {'M', 'O', 'D', '0'}, {'N', 'S', 'O', '0'}:
		return nxo_new_info(file, nxo_format_name(magic), "library", "MOD (executable library)")
	}
	format := nxo_format_name(magic)
	return nxo_new_info(file, format if format != nil else "nro", "object", "OBJECT (executable code)")
}

@(export)
rz_bin_plugin_nro: Bin_Plugin = {
	name         = "nro",
	desc         = "Nintendo Switch NRO",
	license      = "MIT",
	author       = "pancake",
	load_buffer  = load_buffer,
	destroy      = destroy,
	check_buffer = check_buffer,
	baddr        = baddr,
	binsym       = binsym,
	entries      = entries,
	maps         = maps,
	sections     = sections,
	get_sdb      = get_sdb,
	symbols      = symbols,
	imports      = imports,
	info         = info,
	libs         = libs,
}
