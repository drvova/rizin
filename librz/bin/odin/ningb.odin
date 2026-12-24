// SPDX-FileCopyrightText: 2024-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2024 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2013-2017 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the ROMs of the Game Boy and the Game Boy Color.
// See https://gbdev.gg8.se/wiki/articles/The_Cartridge_Header

@(private = "file")
HEADER_OFFSET :: 0x100
@(private = "file")
LOGO_OFFSET :: 0x104

@(private = "file")
LOGO :: [48]u8 {
	0xce, 0xed, 0x66, 0x66, 0xcc, 0x0d, 0x00, 0x0b, 0x03, 0x73, 0x00, 0x83, 0x00, 0x0c, 0x00, 0x0d,
	0x00, 0x08, 0x11, 0x1f, 0x88, 0x89, 0x00, 0x0e, 0xdc, 0xcc, 0x6e, 0xe6, 0xdd, 0xdd, 0xd9, 0x99,
	0xbb, 0xbb, 0x67, 0x63, 0x6e, 0x0e, 0xec, 0xcc, 0xdd, 0xdc, 0x99, 0x9f, 0xbb, 0xb9, 0x33, 0x3e,
}

@(private = "file")
SGB_SUPPORTED :: 3
@(private = "file")
COLOR_COMPATIBLE :: 0x80
@(private = "file")
COLOR_ONLY :: 0xc0
// The value of the old licensee code if the new one is used.
@(private = "file")
NEW_LICENSEE :: 0x33

@(private = "file")
JUMP_OPCODE :: 0xc3
@(private = "file")
NO_ADDRESS :: max(u32)

@(private = "file")
ROM_BANK_SIZE :: 16 * KIBIBYTE

@(private = "file")
Header :: struct {
	// Usually nop, jp main.
	entry_code:        [4]u8,
	logo:              [48]u8,
	title:             [16]u8,
	new_licensee_code: [2]u8,
	sgb_flag:          u8,
	cartridge_type:    u8,
	rom_size:          u8,
	ram_size:          u8,
	destination_code:  u8,
	licensee_code:     u8,
	version:           u8,
	header_checksum:   u8,
	global_checksum:   u16be,
}
#assert(size_of(Header) == 0x50)

@(private = "file")
Cartridge :: struct {
	using header: Header,
	// Target of the jump in the entry code, or NO_ADDRESS.
	main_address: u32,
	// The last byte of the title in the file.
	color_flag:   u8,
	// The part of the title in the file which contains this in games only for
	// the Game Boy Color.
	manufacturer: [4]u8,
}

@(private = "file")
Memory :: struct {
	name:        cstring,
	address:     u64,
	size:        int,
	permissions: c.int,
}

@(private = "file", rodata)
memory_table := [?]Memory {
	{"fastram", 0xff80, 0x80, CONSOLE_PERM_RWX},
	{"ioports", 0xff00, 0x4c, CONSOLE_PERM_RWX},
	{"oam", 0xfe00, 0xa0, CONSOLE_PERM_RWX},
	{"videoram", 0x8000, 0x2000, CONSOLE_PERM_RWX},
	{"iram", 0xc000, 0x2000, CONSOLE_PERM_RWX},
}

@(private = "file", rodata)
symbol_table := [?]Console_Symbol {
	{"rst_0", 0x00, 1},
	{"rst_8", 0x08, 1},
	{"rst_16", 0x10, 1},
	{"rst_24", 0x18, 1},
	{"rst_32", 0x20, 1},
	{"rst_40", 0x28, 1},
	{"rst_48", 0x30, 1},
	{"rst_56", 0x38, 1},
	{"Interrupt_Vblank", 0x40, 1},
	{"Interrupt_LCDC-Status", 0x48, 1},
	{"Interrupt_Timer-Overflow", 0x50, 1},
	{"Interrupt_Serial-Transfere", 0x58, 1},
	{"Interrupt_Joypad", 0x60, 1},
}

@(private = "file")
Licensee :: struct {
	code: [2]u8,
	name: cstring,
}

@(private = "file", rodata)
new_licensees := [?]Licensee {
	{{'0', '0'}, "none"},
	{{'0', '1'}, "nintendo"},
	{{'0', '8'}, "capcom"},
	{{'1', '3'}, "electronic arts"},
	{{'1', '8'}, "hudsonsoft"},
	{{'1', '9'}, "b-ai"},
	{{'2', '0'}, "kss"},
	{{'2', '2'}, "pow"},
	{{'2', '4'}, "pcm complete"},
	{{'2', '5'}, "san-x"},
	{{'2', '8'}, "kemco japan"},
	{{'2', '9'}, "seta"},
	{{'3', '0'}, "viacom"},
	{{'3', '1'}, "nintendo"},
	{{'3', '2'}, "bandia"},
	{{'3', '3'}, "ocean/acclaim"},
	{{'3', '4'}, "konami"},
	{{'3', '5'}, "hector"},
	{{'3', '7'}, "taito"},
	{{'3', '8'}, "hudson"},
	{{'3', '9'}, "banpresto"},
	{{'4', '1'}, "ubi soft"},
	{{'4', '2'}, "atlus"},
	{{'4', '4'}, "malibu"},
	{{'4', '6'}, "angel"},
	{{'4', '7'}, "pullet-proof"},
	{{'4', '9'}, "irem"},
	{{'5', '0'}, "absolute"},
	{{'5', '1'}, "acclaim"},
	{{'5', '2'}, "activision"},
	{{'5', '3'}, "american sammy"},
	{{'5', '4'}, "konami"},
	{{'5', '5'}, "hi tech entertainment"},
	{{'5', '6'}, "ljn"},
	{{'5', '7'}, "matchbox"},
	{{'5', '8'}, "mattel"},
	{{'5', '9'}, "milton bradley"},
	{{'6', '0'}, "titus"},
	{{'6', '1'}, "virgin"},
	{{'6', '4'}, "lucasarts"},
	{{'6', '7'}, "ocean"},
	{{'6', '9'}, "electronic arts"},
	{{'7', '0'}, "infogrames"},
	{{'7', '1'}, "interplay"},
	{{'7', '2'}, "broderbund"},
	{{'7', '3'}, "sculptured"},
	{{'7', '5'}, "sci"},
	{{'7', '8'}, "t*hq"},
	{{'7', '9'}, "accolade"},
	{{'8', '0'}, "misawa"},
	{{'8', '3'}, "lozc"},
	{{'8', '6'}, "tokuma shoten i*"},
	{{'8', '7'}, "tsukuda ori*"},
	{{'9', '1'}, "chun soft"},
	{{'9', '2'}, "video system"},
	{{'9', '3'}, "ocean/acclaim"},
	{{'9', '5'}, "varie"},
	{{'9', '6'}, "yonezawa/s'pal"},
	{{'9', '7'}, "kaneko"},
	{{'9', '9'}, "pack in soft"},
}

// The unknown ones are nil, also in the next table.
@(private = "file", rodata)
old_licensees := [256]cstring {
	0x00 = "none",
	0x01 = "nintendo",
	0x08 = "capcom",
	0x09 = "hot-b",
	0x0a = "jaleco",
	0x0b = "coconuts",
	0x0c = "elite systems",
	0x13 = "electronic arts",
	0x18 = "hudsonsoft",
	0x19 = "itc entertainment",
	0x1a = "yanoman",
	0x1d = "clary",
	0x1f = "virgin",
	0x20 = "KSS",
	0x24 = "pcm complete",
	0x25 = "san-x",
	0x28 = "kotobuki systems",
	0x29 = "seta",
	0x30 = "infogrames",
	0x31 = "nintendo",
	0x32 = "bandai",
	0x34 = "konami",
	0x35 = "hector",
	0x38 = "Capcom",
	0x39 = "Banpresto",
	0x3c = "*entertainment i",
	0x3e = "gremlin",
	0x41 = "Ubisoft",
	0x42 = "Atlus",
	0x44 = "Malibu",
	0x46 = "angel",
	0x47 = "spectrum holoby",
	0x49 = "irem",
	0x4a = "virgin",
	0x4d = "malibu",
	0x4f = "u.s. gold",
	0x50 = "absolute",
	0x51 = "acclaim",
	0x52 = "activision",
	0x53 = "american sammy",
	0x54 = "gametek",
	0x55 = "park place",
	0x56 = "ljn",
	0x57 = "matchbox",
	0x59 = "milton bradley",
	0x5a = "mindscape",
	0x5b = "romstar",
	0x5c = "naxat soft",
	0x5d = "tradewest",
	0x60 = "titus",
	0x61 = "virgin",
	0x67 = "ocean",
	0x69 = "electronic arts",
	0x6e = "elite systems",
	0x6f = "electro brain",
	0x70 = "Infogrammes",
	0x71 = "Interplay",
	0x72 = "broderbund",
	0x73 = "sculptered soft",
	0x75 = "the sales curve",
	0x78 = "t*hq",
	0x79 = "accolade",
	0x7a = "triffix entertainment",
	0x7c = "microprose",
	0x7f = "kemco",
	0x80 = "misawa entertainment",
	0x83 = "lozc",
	0x86 = "tokuma shoten intermedia",
	0x8b = "bullet-proof software",
	0x8c = "vic tokai",
	0x8e = "ape",
	0x8f = "i'max",
	0x91 = "chun soft",
	0x92 = "video system",
	0x93 = "tsuburava",
	0x95 = "varie",
	0x96 = "yonezawa/s'pal",
	0x97 = "kaneko",
	0x99 = "arc",
	0x9a = "nihon bussan",
	0x9b = "Tecmo",
	0x9c = "imagineer",
	0x9d = "Banpresto",
	0x9f = "nova",
	0xa1 = "Hori electric",
	0xa2 = "Bandai",
	0xa4 = "Konami",
	0xa6 = "kawada",
	0xa7 = "takara",
	0xa9 = "technos japan",
	0xaa = "broderbund",
	0xac = "Toei animation",
	0xad = "toho",
	0xaf = "Namco",
	0xb0 = "Acclaim",
	0xb1 = "ascii or nexoft",
	0xb2 = "Bandai",
	0xb4 = "Enix",
	0xb6 = "HAL",
	0xb7 = "SNK",
	0xb9 = "pony canyon",
	0xba = "culture brain o",
	0xbb = "Sunsoft",
	0xbd = "Sony imagesoft",
	0xbf = "sammy",
	0xc0 = "Taito",
	0xc2 = "Kemco",
	0xc3 = "Squaresoft",
	0xc4 = "tokuma shoten intermedia",
	0xc5 = "data east",
	0xc6 = "tonkin house",
	0xc8 = "koei",
	0xc9 = "ufl",
	0xca = "ultra",
	0xcb = "vap",
	0xcc = "use",
	0xcd = "meldac",
	0xce = "*pony canyon or",
	0xcf = "angel",
	0xd0 = "Taito",
	0xd1 = "sofel",
	0xd2 = "quest",
	0xd3 = "sigma enterprises",
	0xd4 = "ask kodansha",
	0xd6 = "naxat soft",
	0xd7 = "copya systems",
	0xd9 = "Banpresto",
	0xda = "tomy",
	0xdb = "ljn",
	0xdd = "ncs",
	0xde = "human",
	0xdf = "altron",
	0xe0 = "jaleco",
	0xe1 = "towachiki",
	0xe2 = "uutaka",
	0xe3 = "varie",
	0xe5 = "epoch",
	0xe7 = "athena",
	0xe8 = "asmik",
	0xe9 = "natsume",
	0xea = "king records",
	0xeb = "atlus",
	0xec = "Epic/Sony records",
	0xee = "igs",
	0xf0 = "a wave",
	0xf3 = "extreme entertainment",
	0xff = "ljn",
}

@(private = "file", rodata)
cartridge_types := [256]cstring {
	0x00 = "ROM",
	0x01 = "ROM+MBC1",
	0x02 = "ROM+MBC1+RAM",
	0x03 = "ROM+MBC1+RAM+BATT",
	0x05 = "ROM+MBC2",
	0x06 = "ROM+MBC2+BATT",
	0x08 = "ROM+RAM",
	0x09 = "ROM+RAM+BATT",
	0x0b = "ROM+MMM01",
	0x0c = "ROM+MMM01+SRAM",
	0x0d = "ROM+MMM01+SRAM+BATT",
	0x0f = "ROM+MBC3+TIMER+BATT",
	0x10 = "ROM+MBC3+TIMER+RAM+BATT",
	0x11 = "ROM+MBC3",
	0x12 = "ROM+MBC3+RAM",
	0x13 = "ROM+MBC3+RAM+BATT",
	0x19 = "ROM+MBC5",
	0x1a = "ROM+MBC5+RAM",
	0x1b = "ROM+MBC5+RAM+BATT",
	0x1c = "ROM+MBC5+RUMBLE",
	0x1d = "ROM+MBC5+RUMBLE+SRAM",
	0x1e = "ROM+MBC5+RUMBLE+SRAM+BATT",
	0x1f = "Pocket Camera",
	0xfd = "Bandai TAMA5",
	0xfe = "Hudson HuC-3",
	0xff = "Hudson HuC-1",
}

@(private = "file")
Rom_Size :: struct {
	banks: u32,
	name:  cstring,
}

@(private = "file")
rom_size_of :: proc "contextless" (cartridge: ^Cartridge) -> Rom_Size {
	switch cartridge.rom_size {
	case 0x00:
		return {2, "32 KBytes (no ROM banking)"}
	case 0x01:
		return {4, "64 KBytes (4 banks)"}
	case 0x02:
		return {8, "128 KBytes (8 banks)"}
	case 0x03:
		return {16, "256 KBytes (16 banks)"}
	case 0x04:
		return {32, "512 KBytes (32 banks)"}
	case 0x05:
		return {64, "1 MBytes (64 banks)"}
	case 0x06:
		return {128, "2 MBytes (128 banks)"}
	case 0x07:
		return {256, "4 MBytes (256 banks)"}
	case 0x08:
		return {512, "8 MBytes (512 banks)"}
	case 0x52:
		return {72, "1.1 MBytes (72 banks)"}
	case 0x53:
		return {80, "1.2 MBytes (80 banks)"}
	case 0x54:
		return {96, "1.5 MBytes (96 banks)"}
	}
	return {2, nil}
}

@(private = "file")
Ram_Size :: struct {
	banks:     u32,
	bank_size: u64,
	name:      cstring,
}

@(private = "file")
ram_size_of :: proc "contextless" (cartridge: ^Cartridge) -> Ram_Size {
	switch cartridge.ram_size {
	case 0:
		return {0, 0, "None"}
	case 1:
		return {1, 2 * KIBIBYTE, "2 KBytes"}
	case 2:
		return {1, 8 * KIBIBYTE, "8 Kbytes"}
	case 3:
		return {4, 8 * KIBIBYTE, "32 KBytes (4 banks)"}
	case 4:
		return {16, 8 * KIBIBYTE, "128 KBytes (16 banks)"}
	case 5:
		return {8, 8 * KIBIBYTE, "64 KBytes (8 banks)"}
	}
	return {}
}

@(private = "file")
machine_name :: proc "contextless" (cartridge: ^Cartridge) -> cstring {
	switch {
	case cartridge.sgb_flag == SGB_SUPPORTED:
		return "Super GameBoy"
	case cartridge.color_flag == COLOR_COMPATIBLE:
		return "GameBoy & GameBoy Color"
	case cartridge.color_flag == COLOR_ONLY:
		return "GameBoy Color"
	}
	return "GameBoy"
}

// Also used by the loader of C166 dumps, whose first instruction is no reliable
// magic, to leave out these ROMs.
@(export)
gb_check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return console_has_magic(buffer, LOGO_OFFSET, LOGO)
}

@(private = "file")
load :: proc "contextless" (cartridge: ^Cartridge, buffer: ^util.Buffer) -> bool {
	console_read(buffer, HEADER_OFFSET, &cartridge.header) or_return
	code := cartridge.entry_code
	cartridge.main_address = u32(code[3]) << 8 | u32(code[2]) if code[1] == JUMP_OPCODE else NO_ADDRESS

	title := &cartridge.title
	cartridge.color_flag = title[15]
	switch cartridge.color_flag {
	case COLOR_COMPATIBLE:
		title[15] = 0
	case COLOR_ONLY:
		copy(cartridge.manufacturer[:], title[11:15])
		for &character in title[11:] {
			character = 0
		}
	}
	return true
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	cartridge := cache_new(Cartridge)
	if cartridge == nil {
		return false
	}
	if !load(cartridge, buffer) {
		util.free(cartridge)
		return false
	}
	object.bin_obj = cartridge
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	cartridge := console_object(file, Cartridge)
	if cartridge != nil {
		util.free(cartridge)
		file.o.bin_obj = nil
	}
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
address_of :: proc "contextless" (address: u32, type: Bin_Special_Symbol) -> Bin_Addr {
	return {paddr = u64(address), vaddr = u64(address), type = c.int(type), bits = 16}
}

@(private = "file")
binsym :: proc "c" (file: ^Bin_File, type: Bin_Special_Symbol) -> ^Bin_Addr {
	cartridge := console_object(file, Cartridge)
	if cartridge == nil {
		return nil
	}
	address: u32
	#partial switch type {
	case .Entry:
		address = HEADER_OFFSET
	case .Main:
		address = cartridge.main_address
	case:
		return nil
	}
	if address == NO_ADDRESS {
		return nil
	}
	result := cache_new(Bin_Addr)
	if result != nil {
		result^ = address_of(address, type)
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cartridge := console_object(file, Cartridge)
	if cartridge == nil {
		return nil
	}
	result := console_new_entry(address_of(HEADER_OFFSET, .Entry))
	if result != nil && cartridge.main_address != NO_ADDRESS {
		console_append(result, address_of(cartridge.main_address, .Main))
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cartridge := console_object(file, Cartridge)
	if cartridge == nil {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	rom_size := rom_size_of(cartridge)
	for bank in 0 ..< rom_size.banks {
		console_append(
			result,
			Bin_Section {
				name = util.rz_str_newf("rom_bank%02x", c.uint(bank)),
				paddr = u64(bank * ROM_BANK_SIZE),
				// All banks except the first are mapped to 0x4000. The upper
				// half of the address is the number of the bank.
				vaddr = u64(bank * 0x10000 - 0xc000) if bank != 0 else 0,
				size = ROM_BANK_SIZE,
				vsize = ROM_BANK_SIZE,
				perm = CONSOLE_PERM_RX,
			},
		)
	}
	ram_size := ram_size_of(cartridge)
	for bank in 0 ..< ram_size.banks {
		console_append(
			result,
			Bin_Section {
				name = util.rz_str_newf("ram_bank%02x", c.uint(bank)),
				vaddr = 0xa000,
				vsize = ram_size.bank_size,
				perm = CONSOLE_PERM_RWX,
			},
		)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := console_new_symbols()
	if result == nil {
		return nil
	}
	for symbol, i in symbol_table {
		console_add_symbol(result, symbol.name, symbol.address, symbol.size, i)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	cartridge := console_object(file, Cartridge)
	if cartridge == nil {
		return nil
	}
	type := cartridge_types[cartridge.cartridge_type]
	result := console_new_info({type, machine_name(cartridge), "any", "gb", 16})
	if result != nil {
		result.file = console_text(cartridge.title[:])
		result.dbg_info = BIN_DBG_STRIPPED
	}
	return result
}

@(private = "file")
mem :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := console_new_memory()
	if result == nil {
		return nil
	}
	last: ^Bin_Mem
	for memory in memory_table {
		last = console_add_memory(result, memory.name, memory.address, memory.size, memory.permissions)
	}
	if last != nil {
		last.mirrors = console_new_memory()
		console_add_memory(last.mirrors, "iram_echo", 0xe000, 0x1e00, CONSOLE_PERM_RX)
	}
	return result
}

// Add a map with the value and its meaning, which is nil if unknown.
@(private = "file")
add_value :: proc "contextless" (
	fields: ^util.Structured_Data,
	name, key: cstring,
	value: u8,
	meaning: cstring,
) {
	parent := util.rz_structured_data_map_add_map(fields, name)
	if parent == nil {
		return
	}
	console_add_hex(parent, key, value)
	if meaning != nil {
		console_add_string(parent, "readable", meaning)
	}
}

@(private = "file")
add_new_licensee :: proc "contextless" (fields: ^util.Structured_Data, cartridge: ^Cartridge) {
	licensee := util.rz_structured_data_map_add_map(fields, "licensee")
	if licensee == nil {
		return
	}
	console_add_hex(licensee, "old_code", cartridge.licensee_code)
	console_add_text(licensee, "new_code", cartridge.new_licensee_code[:])
	for known in new_licensees {
		if known.code == cartridge.new_licensee_code {
			console_add_string(licensee, "readable", known.name)
			break
		}
	}
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	cartridge := console_object(file, Cartridge)
	if cartridge == nil {
		return nil
	}
	root, fields := console_new_structure("gb")
	if root == nil {
		return nil
	}
	console_add_hex(fields, "main_address", cartridge.main_address)
	console_add_hexdump(fields, "nintendo_logo", cartridge.logo[:])
	console_add_text(fields, "title", cartridge.title[:])
	if cartridge.color_flag == COLOR_ONLY {
		console_add_text(fields, "manufacturer", cartridge.manufacturer[:])
	}

	if flag := cartridge.color_flag; flag != 0 {
		meaning: cstring
		switch flag {
		case COLOR_COMPATIBLE:
			meaning = "GameBoy & GameBoy Color Rom"
		case COLOR_ONLY:
			meaning = "GameBoy Color Only Rom"
		}
		add_value(fields, "cgb_flag", "value", flag, meaning)
	}

	if code := cartridge.licensee_code; code == NEW_LICENSEE {
		add_new_licensee(fields, cartridge)
	} else {
		add_value(fields, "licensee", "old_code", code, old_licensees[code])
	}

	sgb_meaning: cstring
	switch cartridge.sgb_flag {
	case 0:
		sgb_meaning = "No SGB support"
	case SGB_SUPPORTED:
		sgb_meaning = "Game supports SGB"
	}
	add_value(fields, "sgb_flag", "value", cartridge.sgb_flag, sgb_meaning)

	type := cartridge.cartridge_type
	add_value(fields, "cartridge", "value", type, cartridge_types[type])
	add_value(fields, "rom", "value", cartridge.rom_size, rom_size_of(cartridge).name)
	add_value(fields, "ram", "value", cartridge.ram_size, ram_size_of(cartridge).name)

	destination: cstring
	switch cartridge.destination_code {
	case 0:
		destination = "Japanese"
	case 1:
		destination = "Non-Japanese"
	}
	add_value(fields, "destination", "value", cartridge.destination_code, destination)

	console_add_hex(fields, "mask_rom_version_number", cartridge.version)
	console_add_hex(fields, "header_checksum", cartridge.header_checksum)
	console_add_hex(fields, "global_checksum", cartridge.global_checksum)
	return root
}

@(export)
rz_bin_plugin_ningb: Bin_Plugin = {
	name          = "ningb",
	desc          = "Nintendo Game Boy",
	license       = "LGPL3",
	author        = "condret",
	load_buffer   = load_buffer,
	check_buffer  = gb_check_buffer,
	baddr         = baddr,
	binsym        = binsym,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	symbols       = symbols,
	info          = info,
	mem           = mem,
	destroy       = destroy,
	bin_structure = structure,
}
