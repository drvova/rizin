// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2018-2019 lowlyw <cutlassc91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Loader for the ROMs of the Nintendo 64, also for the extensions of the header
// which homebrew uses. The first word is the same in all official ROMs, so it
// serves as the magic. See https://n64brew.dev/wiki/ROM_Header

@(private = "file")
MAGIC_BIG_ENDIAN :: [4]u8{0x80, 0x37, 0x12, 0x40}
@(private = "file")
MAGIC_LITTLE_ENDIAN :: [4]u8{0x40, 0x12, 0x37, 0x80}

// The fields are followed by the boot code (IPL3).
@(private = "file")
HEADER_SIZE :: 0x1000

@(private = "file")
IPL3_ADDRESS :: 0x04000000
@(private = "file")
IPL3_ENTRY :: 0x40

@(private = "file")
CLOCK_RATE_MASK :: 0xfffffff0
@(private = "file")
CLOCK_RATE_DEFAULT :: 0x03b9aca0

@(private = "file")
Homebrew_Flags :: bit_field u8 {
	enable_rtc:  bool | 1,
	region_free: bool | 1,
	reserved:    u8   | 2,
	save_size:   u8   | 4,
}

@(private = "file")
Rom :: struct #packed {
	reserved0:        u8,
	// PI_BSD_DOM1_PGS in bits 0-3, PI_BSD_DOM1_RLS in bits 4-5.
	rls_pgs:          u8,
	pulse_width:      u8,
	latency:          u8,
	clock_rate:       u32be,
	boot_address:     u32be,
	libultra_version: [4]u8,
	check_code:       u64be,
	reserved1:        [8]u8,
	game_title:       [20]u8,
	// Homebrew has the 4 controllers here.
	reserved2:        [7]u8,
	// Category, unique code of 2 characters, destination.
	game_code:        [4]u8,
	// Homebrew_Flags for homebrew
	version:          u8,
}
#assert(size_of(Rom) == 64)

@(private = "file")
is_homebrew :: proc "contextless" (rom: ^Rom) -> bool {
	return rom.game_code[1] == 'E' && rom.game_code[2] == 'D'
}

@(private = "file")
find_byte_order :: proc "contextless" (buffer: ^util.Buffer) -> (big_endian, ok: bool) {
	magic: [4]u8
	if util.rz_buf_size(buffer) < HEADER_SIZE || !buffer_read(buffer, 0, &magic) {
		return false, false
	}
	return magic == MAGIC_BIG_ENDIAN, magic == MAGIC_BIG_ENDIAN || magic == MAGIC_LITTLE_ENDIAN
}

// Little endian images have the bytes of every 32-bit word in reverse order,
// also those of the text and of the single bytes.
@(private = "file")
read_rom :: proc "contextless" (rom: ^Rom, buffer: ^util.Buffer) -> bool {
	big_endian := find_byte_order(buffer) or_return
	buffer_read(buffer, 0, rom) or_return
	if !big_endian {
		words := (^[size_of(Rom) / 4]u32)(rom)
		for &word in words {
			word = intrinsics.byte_swap(word)
		}
	}
	for &character in rom.game_code[1:3] {
		if character == 0 {
			character = '.'
		}
	}
	return true
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	_, ok := find_byte_order(buffer)
	return ok
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	rom := new_zeroed(Rom)
	if rom == nil {
		return false
	}
	if !read_rom(rom, buffer) {
		util.free(rom)
		return false
	}
	object.bin_obj = rom
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(console_object(file, Rom))
}

@(private = "file")
entry_at :: proc "contextless" (type: Bin_Special_Symbol, offset, address: u64) -> Bin_Addr {
	return {type = c.int(type), paddr = offset, hpaddr = offset, vaddr = address, hvaddr = address}
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	// IPL2 jumps behind the header, and IPL3 to the boot address.
	result := console_new_entry(entry_at(.Entry, IPL3_ENTRY, IPL3_ADDRESS + IPL3_ENTRY))
	if result != nil {
		console_append(result, entry_at(.Main, HEADER_SIZE, u64(rom.boot_address)))
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	size := util.rz_buf_size(file.buf) - HEADER_SIZE
	console_add_section(result, "ipl3", 0, HEADER_SIZE, IPL3_ADDRESS, HEADER_SIZE, CONSOLE_PERM_RX)
	console_add_section(result, "text", HEADER_SIZE, size, rom.boot_address, size, CONSOLE_PERM_RX)
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if !util.precondition(file != nil) {
		return nil
	}
	result := console_new_file_info(file, {"ROM", "Nintendo 64", "n64", "mips", 64})
	if result != nil {
		result.big_endian, _ = find_byte_order(file.buf)
	}
	return result
}

@(private = "file")
boffset :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	rom := console_object(file, Rom)
	return u64(rom.boot_address) if util.precondition(rom != nil) else max(u64)
}

@(private = "file")
controller_name :: proc "contextless" (controller: u8) -> cstring {
	switch controller {
	case 0x01:
		return "Rumble Pak"
	case 0x02:
		return "Controller Pak"
	case 0x03:
		return "Transfer Pak"
	case 0x80:
		return "Mouse"
	case 0x81:
		return "Vru"
	case 0x82:
		return "Gamecube Controller"
	case 0x83:
		return "Randnet Keyboard"
	case 0x84:
		return "Gamecube Keyboard"
	case 0xff:
		return "Empty"
	}
	return "Not Used"
}

@(private = "file")
save_type_name :: proc "contextless" (size: u8) -> cstring {
	switch size {
	case 1:
		return "4K EEPROM"
	case 2:
		return "16K EEPROM"
	case 3:
		return "256K SRAM"
	case 4:
		return "768K SRAM (banked)"
	case 5:
		return "Flash RAM"
	case 6:
		return "1M SRAM"
	}
	return ""
}

@(private = "file")
category_name :: proc "contextless" (rom: ^Rom) -> cstring {
	switch rom.game_code[0] {
	case 'N':
		return "Game Pak"
	case 'D':
		return "64DD Disk"
	case 'C':
		return "Expandable Game: Game Pak Part"
	case 'E':
		return "Expandable Game: 64DD Disk Part"
	case 'Z':
		return "Aleck64 Game Pak"
	}
	return "Homebrew" if is_homebrew(rom) else "Unset"
}

@(private = "file")
destination_name :: proc "contextless" (rom: ^Rom) -> cstring {
	switch rom.game_code[3] {
	case 'A':
		return "All"
	case 'B':
		return "Brazil"
	case 'C':
		return "China"
	case 'D':
		return "Germany"
	case 'E':
		return "North America"
	case 'F':
		return "France"
	case 'G':
		return "Gateway 64 (NTSC)"
	case 'H':
		return "Netherlands"
	case 'I':
		return "Italy"
	case 'J':
		return "Japan"
	case 'K':
		return "Korea"
	case 'L':
		return "Gateway 64 (PAL)"
	case 'N':
		return "Canada"
	case 'P', 'X', 'Y', 'Z':
		return "Europe"
	case 'S':
		return "Spain"
	case 'U':
		return "Australia"
	case 'W':
		return "Scandinavia"
	}
	return "Region Free" if is_homebrew(rom) else "Unset"
}

@(private = "file")
add_homebrew :: proc "contextless" (fields: ^util.Structured_Data, rom: ^Rom) {
	homebrew := util.rz_structured_data_map_add_map(fields, "homebrew")
	controllers := util.rz_structured_data_map_add_array(homebrew, "controllers")
	for value in rom.reserved2[:4] {
		controller := util.rz_structured_data_array_add_map(controllers)
		console_add_string(controller, "description", controller_name(value))
		console_add_hex(controller, "value", value)
	}
	flags := Homebrew_Flags(rom.version)
	console_add_boolean(homebrew, "enable_rtc", flags.enable_rtc)
	console_add_boolean(homebrew, "region_free", flags.region_free)
	console_add_string(homebrew, "savetype_size", save_type_name(flags.save_size))
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	root, fields := console_new_structure("n64_rom")
	if root == nil {
		return nil
	}
	clock_rate := u32(rom.clock_rate) & CLOCK_RATE_MASK
	version := util.rz_str_newf(
		"%u.%u%c",
		c.uint(rom.libultra_version[2] / 10),
		c.uint(rom.libultra_version[2] % 10),
		c.int(rom.libultra_version[3]),
	)
	unique_code := [?]u8{rom.game_code[1], rom.game_code[2]}
	console_add_hex(fields, "reserved_0", rom.reserved0)
	console_add_hex(fields, "PI_BSD_DOM1_RLS", rom.rls_pgs >> 4 & 3)
	console_add_hex(fields, "PI_BSD_DOM1_PGS", rom.rls_pgs & 0xf)
	console_add_hex(fields, "PI_BSD_DOM1_PWD", rom.pulse_width)
	console_add_hex(fields, "PI_BSD_DOM1_LAT", rom.latency)
	console_add_hex(fields, "clock_rate", clock_rate if clock_rate != 0 else CLOCK_RATE_DEFAULT)
	console_add_hex(fields, "boot_address", rom.boot_address)
	console_add_owned_string(fields, "libultra_version", version)
	console_add_hex(fields, "check_code", rom.check_code)
	console_add_owned_string(
		fields,
		"reserved_1",
		cstring(util.rz_hex_bin2strdup(&rom.reserved1[0], len(rom.reserved1))),
	)
	console_add_text(fields, "game_title", rom.game_title[:])
	console_add_owned_string(
		fields,
		"reserved_2",
		cstring(util.rz_hex_bin2strdup(&rom.reserved2[0], len(rom.reserved2))),
	)
	console_add_string(fields, "game_category", category_name(rom))
	console_add_text(fields, "game_unique_code", unique_code[:])
	console_add_string(fields, "game_destination", destination_name(rom))
	console_add_number(fields, "version", rom.version)
	if is_homebrew(rom) {
		add_homebrew(fields, rom)
	}
	return root
}

@(export)
rz_bin_plugin_z64: Bin_Plugin = {
	name          = "z64",
	desc          = "Nintendo 64 Big-Endian binary",
	license       = "LGPL3",
	author        = "lowlyw",
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	destroy       = destroy,
	bin_structure = structure,
	baddr         = baddr,
	boffset       = boffset,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	info          = info,
}
