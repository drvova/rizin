// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Loader for the ROMs of the SEGA Genesis or Mega Drive.

@(private = "file")
RESET_VECTOR :: 1

@(private = "file", rodata)
vector_names := [64]cstring {
	"SSP", "Reset", "BusErr", "AdrErr", "InvOpCode", "DivBy0", "Check", "TrapV", "GPF", "Trace",
	"Reserv0", "Reserv1", "Reserv2", "Reserv3", "Reserv4", "BadInt", "Reserv10", "Reserv11",
	"Reserv12", "Reserv13", "Reserv14", "Reserv15", "Reserv16", "Reserv17", "BadIRQ", "IRQ1",
	"EXT", "IRQ3", "HBLANK", "IRQ5", "VBLANK", "IRQ7", "Trap0", "Trap1", "Trap2", "Trap3",
	"Trap4", "Trap5", "Trap6", "Trap7", "Trap8", "Trap9", "Trap10", "Trap11", "Trap12", "Trap13",
	"Trap14", "Trap15", "Reserv30", "Reserv31", "Reserv32", "Reserv33", "Reserv34", "Reserv35",
	"Reserv36", "Reserv37", "Reserv38", "Reserv39", "Reserv3A", "Reserv3B", "Reserv3C",
	"Reserv3D", "Reserv3E", "Reserv3F",
}

@(private = "file")
Header :: struct {
	vectors:        [64]u32be,
	system:         [16]u8,
	publisher:      [16]u8,
	domestic_title: [48]u8,
	export_title:   [48]u8,
	serial_number:  [14]u8,
	checksum:       u16be,
	peripherals:    [16]u8,
	// The ends are included.
	rom_start:      u32be,
	rom_end:        u32be,
	ram_start:      u32be,
	ram_end:        u32be,
	sram_code:      [12]u8,
	modem_code:     [12]u8,
	reserved:       [40]u8,
	country_code:   [16]u8,
}
#assert(size_of(Header) == 0x200)

@(private = "file")
VECTORS_SIZE :: 0x100
@(private = "file")
INFORMATION_SIZE :: 0x100

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return util.rz_buf_size(buffer) > 0x190 && console_has_magic(buffer, VECTORS_SIZE, [4]u8{'S', 'E', 'G', 'A'})
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	header := console_new_header(Header, buffer, 0)
	if header == nil {
		return false
	}
	object.bin_obj = header
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	header := console_object(file, Header)
	if header != nil {
		util.free(header)
		file.o.bin_obj = nil
	}
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	header := console_object(file, Header)
	if header == nil {
		return nil
	}
	result := console_new_file_info(file, {"ROM", "Sega Megadrive", "smd", "m68k", 32})
	if result != nil {
		result.bclass = console_text(header.system[:])
		result.big_endian = true
	}
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := console_object(file, Header)
	if header == nil {
		return nil
	}
	result := console_new_symbols()
	if result == nil {
		return nil
	}
	for address, i in header.vectors {
		if address != 0 {
			console_add_symbol(result, vector_names[i], u64(address), size_of(address), i)
		}
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := console_object(file, Header)
	if header == nil {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	rom_size := header.rom_end - header.rom_start
	ram_size := header.ram_end - header.ram_start - size_of(Header)
	rom_address := header.rom_start + size_of(Header)
	console_add_section(result, ".vectors", 0, VECTORS_SIZE, 0, VECTORS_SIZE, io.PERM_R)
	console_add_section(result, ".header", VECTORS_SIZE, INFORMATION_SIZE, VECTORS_SIZE, INFORMATION_SIZE, io.PERM_R)
	console_add_section(result, ".text", size_of(Header), rom_size, rom_address, rom_size, CONSOLE_PERM_RX)
	console_add_section(result, ".ram", max(u64), 0, header.ram_start, ram_size, CONSOLE_PERM_RWX)
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := console_object(file, Header)
	if header == nil {
		return nil
	}
	address := u64(header.vectors[RESET_VECTOR])
	return console_new_entry({paddr = address, vaddr = address})
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	options.mode = .Read_Only_Sections
	options.min_length = 10
	return rz_bin_file_strings(file, &options)
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	header := (^Header)(file.o.bin_obj)
	root, fields := console_new_structure("smd")
	if root == nil {
		return nil
	}
	vectors := util.rz_structured_data_map_add_map(fields, "vectors")
	for address, i in header.vectors {
		if address != 0 {
			console_add_hex(vectors, vector_names[i], address)
		}
	}
	information := util.rz_structured_data_map_add_map(fields, "header")
	console_add_text(information, "System", header.system[:])
	console_add_text(information, "Publisher", header.publisher[:])
	console_add_text(information, "DomesticTitle", header.domestic_title[:])
	console_add_text(information, "ExportTitle", header.export_title[:])
	console_add_text(information, "SerialNumber", header.serial_number[:])
	console_add_hex(information, "CheckSum", header.checksum)
	console_add_text(information, "Peripherials", header.peripherals[:])
	console_add_hex(information, "RomStart", header.rom_start)
	console_add_hex(information, "RomEnd", header.rom_end)
	console_add_hex(information, "RamStart", header.ram_start)
	console_add_hex(information, "RamEnd", header.ram_end)
	console_add_hexdump(information, "SramCode", header.sram_code[:])
	console_add_hexdump(information, "ModemCode", header.modem_code[:])
	console_add_hexdump(information, "Reserved", header.reserved[:])
	console_add_text(information, "CountryCode", header.country_code[:])
	return root
}

@(export)
rz_bin_plugin_smd: Bin_Plugin = {
	name          = "smd",
	desc          = "SEGA Genesis / MegaDrive ROM",
	license       = "LGPL3",
	author        = "pancake",
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	baddr         = baddr,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	symbols       = symbols,
	strings       = strings,
	info          = info,
	destroy       = destroy,
	bin_structure = structure,
	strfilter     = 'U',
}
