// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2017-2019 usrshare
// SPDX-FileCopyrightText: 2015 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the ROMs of the Super Nintendo (sfc). The offset of the header
// depends on how the ROM is mapped, so all known ones are tried.
// See https://snes.nesdev.org/wiki/ROM_file_formats and
// https://problemkaputt.de/fullsnes.htm

// Some programs which dump a ROM add a header of this size.
@(private = "file")
DUMPER_HEADER_SIZE :: 512

@(private = "file")
MIN_FILE_SIZE :: 512
@(private = "file")
MAX_FILE_SIZE :: 14 * 1024 * 1024

@(private = "file")
LOROM_OFFSET :: 0x007fc0
@(private = "file")
HIROM_OFFSET :: 0x00ffc0
@(private = "file")
EXTENDED_HIROM_OFFSET :: 0x40ffc0

// The sizes in the header are 1 << exponent kilobytes.
@(private = "file")
MAX_SIZE_EXPONENT :: 31

@(private = "file")
Map_Mode :: enum u8 {
	LoROM          = 0,
	HiROM          = 1,
	LoROM_S_DD1    = 2,
	LoROM_SA_1     = 3,
	Extended_HiROM = 5,
	HiROM_SPC7110  = 0xa,
}

@(private = "file")
Mode :: bit_field u8 {
	map_mode: Map_Mode | 4,
	fast:     bool     | 1,
	// Must be 1.
	valid:    u8       | 3,
}

@(private = "file")
Native_Vectors :: struct {
	unused0: u32le,
	cop:     u16le,
	br:      u16le,
	abort:   u16le,
	nmi:     u16le,
	unused1: u16le,
	irq:     u16le,
}

@(private = "file")
Emulator_Vectors :: struct {
	unused2: u32le,
	cop:     u16le,
	unused3: u16le,
	abort:   u16le,
	nmi:     u16le,
	reset:   u16le,
	irq:     u16le,
}

@(private = "file")
Header :: struct #packed {
	// Only valid if the upper half of the type of the cartridge is 0xf.
	coprocessor:         u8,
	// Padded with spaces.
	title:               [21]u8,
	mode:                Mode,
	cartridge_type:      u8,
	rom_size:            u8,
	sram_size:           u8,
	country:             u8,
	developer:           u8,
	version:             u8,
	checksum_complement: u16le,
	checksum:            u16le,
	native:              Native_Vectors,
	emulator:            Emulator_Vectors,
}
#assert(size_of(Header) == 65)

@(private = "file")
Rom :: struct {
	using header: Header,
	// Size of the header of the dumper, or 0.
	skipped:      u32,
}

@(private = "file")
Candidate :: struct {
	mode:   Map_Mode,
	offset: u32,
}

@(private = "file", rodata)
candidates := [?]Candidate {
	{.LoROM, LOROM_OFFSET},
	{.HiROM, HIROM_OFFSET},
	{.LoROM_S_DD1, LOROM_OFFSET},
	{.LoROM_SA_1, LOROM_OFFSET},
	{.Extended_HiROM, EXTENDED_HIROM_OFFSET},
	{.HiROM_SPC7110, EXTENDED_HIROM_OFFSET},
}

// Printable characters, which can be followed by NUL.
@(private = "file")
is_title :: proc "contextless" (title: []u8) -> bool {
	ended := false
	for character in title {
		if character == 0 {
			ended = true
		} else if ended || character < ' ' || character > '~' {
			return false
		}
	}
	return true
}

@(private = "file")
is_valid_header :: proc "contextless" (header: ^Header, mode: Map_Mode, file_size: u64) -> bool {
	if !is_title(header.title[:]) {
		return false
	}
	if header.checksum == ~header.checksum_complement {
		return true
	}
	// Homebrew often has no checksum, so look at the other fields.
	if header.emulator.reset < 0x8000 || header.rom_size == 0 || header.rom_size > MAX_SIZE_EXPONENT {
		return false
	}
	size := file_size / KIBIBYTE
	if size < 1 << (header.rom_size - 1) || size > 1 << (header.rom_size + 1) {
		return false
	}
	return header.mode.valid == 1 && header.mode.map_mode == mode
}

@(private = "file")
find_header :: proc "contextless" (buffer: ^util.Buffer, rom: ^Rom) -> bool {
	size := util.rz_buf_size(buffer)
	if size < MIN_FILE_SIZE || size > MAX_FILE_SIZE {
		return false
	}
	for skipped in ([?]u32{DUMPER_HEADER_SIZE, 0}) {
		for candidate in candidates {
			// The byte with the coprocessor is in front of the header.
			offset := u64(candidate.offset + skipped - 1)
			if buffer_read_record(buffer, offset, &rom.header) &&
			   is_valid_header(&rom.header, candidate.mode, size) {
				rom.skipped = skipped
				return true
			}
		}
	}
	return false
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	rom: Rom
	return find_header(buffer, &rom)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	rom := new_zeroed(Rom)
	if rom == nil {
		return false
	}
	if !find_header(file.buf, rom) {
		util.free(rom)
		return false
	}
	object.bin_obj = rom
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(file.o.bin_obj)
	file.o.bin_obj = nil
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return console_new_file_info(file, {"ROM", "Super NES / Super Famicom", "snes", "snes", 16})
}

// The start of the ROM is always mapped to 0x8000 of bank 0, where the vectors
// point to.
@(private = "file")
offset_in_file :: proc "contextless" (rom: ^Rom, address: u64) -> u64 {
	return u64(rom.skipped) + (address - 0x8000)
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	result := console_new_symbols()
	if result == nil {
		return nil
	}
	native := rom.native
	emulator := rom.emulator
	vectors := [?]Console_Symbol {
		{"cop_vector_native", u64(native.cop), 0},
		{"br_vector_native", u64(native.br), 0},
		{"abort_vector_native", u64(native.abort), 0},
		{"nmi_vector_native", u64(native.nmi), 0},
		{"irq_vector_native", u64(native.irq), 0},
		{"cop_vector_emulator", u64(emulator.cop), 0},
		{"abort_vector_emulator", u64(emulator.abort), 0},
		{"nmi_vector_emulator", u64(emulator.nmi), 0},
		{"reset_vector_emulator", u64(emulator.reset), 0},
		{"irq_vector_emulator", u64(emulator.irq), 0},
	}
	for vector in vectors {
		console_append(
			result,
			Bin_Symbol {
				name = util.rz_str_dup(vector.name),
				vaddr = vector.address,
				paddr = offset_in_file(rom, vector.address),
			},
		)
	}
	return result
}

@(private = "file")
BANK_SIZE :: 0x10000

// A part of every bank from first_bank which contains the ROM.
@(private = "file")
Bank_Window :: struct {
	name_format: cstring,
	first_bank:  u32,
	// Offset in the bank.
	start:       u32,
	size:        u32,
	// Offset of the first window in the ROM, and of the next from the previous.
	rom_offset:  u32,
	stride:      u32,
}

@(private = "file")
LOROM_WINDOWS :: [?]Bank_Window {
	{"rom_%02x", 0x80, 0x8000, 0x8000, 0, 0x8000},
	{"mirror_%02x", 0x00, 0x8000, 0x8000, 0, 0x8000},
}

// The lower banks have a mirror of the first half of each bank of the ROM, and
// those from 0x80 one of the second half.
@(private = "file")
HIROM_WINDOWS :: [?]Bank_Window {
	{"rom_%02x", 0xc0, 0, BANK_SIZE, 0, BANK_SIZE},
	{"mirror_%02x", 0x00, 0x8000, 0x8000, 0, BANK_SIZE},
	{"mirror_%02x", 0x80, 0x8000, 0x8000, 0x8000, BANK_SIZE},
}

@(private = "file")
new_bank_sections :: proc "contextless" (rom: ^Rom, rom_size: u64, windows: $T/[$N]Bank_Window) -> ^util.Pointer_Vector {
	result := console_new_sections()
	if result == nil {
		return nil
	}
	for window in windows {
		bank := window.first_bank
		for offset := u64(window.rom_offset); offset < rom_size; offset += u64(window.stride) {
			console_append(
				result,
				Bin_Section {
					name = util.rz_str_newf(window.name_format, c.uint(bank)),
					paddr = u64(rom.skipped) + offset,
					size = min(u64(window.size), rom_size - offset),
					vaddr = u64(bank) * BANK_SIZE + u64(window.start),
					vsize = u64(window.size),
					perm = CONSOLE_PERM_RX,
				},
			)
			bank += 1
		}
	}
	return result
}

@(private = "file")
Mapping :: enum {
	Unsupported,
	LoROM,
	HiROM,
}

@(private = "file")
mapping_of :: proc "contextless" (rom: ^Rom, procedure: cstring) -> Mapping {
	switch rom.mode.map_mode {
	case .LoROM, .LoROM_S_DD1, .LoROM_SA_1:
		return .LoROM
	case .HiROM, .HiROM_SPC7110:
		return .HiROM
	case .Extended_HiROM:
		log_error("SNES: ExtHiROM 64K not supported\n", procedure)
	case:
		util.warn_if_reached()
	}
	return .Unsupported
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	file_size := util.rz_buf_size(file.buf)
	rom_size := u64(u32(file_size - min(file_size, u64(rom.skipped))))
	switch mapping_of(rom, "snes_sections") {
	case .LoROM:
		return new_bank_sections(rom, rom_size, LOROM_WINDOWS)
	case .HiROM:
		return new_bank_sections(rom, rom_size, HIROM_WINDOWS)
	case .Unsupported:
	}
	return nil
}

@(private = "file")
NO_MIRROR :: max(u64)

@(private = "file")
new_bank_memory :: proc "contextless" (name: cstring, address: u64, size: int) -> Bin_Mem {
	return {
		name  = util.rz_str_newf("%s_%02x", name, c.uint(address / BANK_SIZE)),
		addr  = address,
		size  = c.int(size),
		perms = CONSOLE_PERM_RWX,
	}
}

@(private = "file")
add_bank_memory :: proc "contextless" (memory: ^util.Pointer_Vector, name: cstring, address, mirror: u64, size: int) {
	region := console_append(memory, new_bank_memory(name, address, size))
	if region != nil && mirror != NO_MIRROR {
		region.mirrors = console_new_memory()
		console_append(region.mirrors, new_bank_memory(name, mirror, size))
	}
}

// The regions are ordered by their address afterwards. The mirrors are always in
// the lower banks.
@(private = "file")
add_lorom_memory :: proc "contextless" (memory: ^util.Pointer_Vector) {
	for bank in u64(0) ..< 0x80 {
		mirror := bank * BANK_SIZE
		address := (0x80 + bank) * BANK_SIZE
		switch bank {
		case 0x00 ..< 0x40:
			add_bank_memory(memory, "LowRAM", address, mirror, 0x2000)
			add_bank_memory(memory, "IO", address + 0x2000, mirror + 0x2000, 0x4000)
		case 0x70 ..< 0x7e:
			add_bank_memory(memory, "SRAM", mirror, NO_MIRROR, BANK_SIZE)
		case 0x7e ..< 0x80:
			add_bank_memory(memory, "WRAM", mirror, NO_MIRROR, BANK_SIZE)
			continue
		}
		add_bank_memory(memory, "ROM", address + 0x8000, mirror + 0x8000, 0x8000)
	}
}

@(private = "file")
add_hirom_memory :: proc "contextless" (memory: ^util.Pointer_Vector) {
	for bank in u64(0) ..< 0x40 {
		mirror := bank * BANK_SIZE
		address := (0x80 + bank) * BANK_SIZE
		add_bank_memory(memory, "LowRAM", address, mirror, 0x2000)
		add_bank_memory(memory, "IO", address + 0x2000, mirror + 0x2000, 0x4000)
		if bank >= 0x30 {
			add_bank_memory(memory, "SRAM", address + 0x6000, NO_MIRROR, 0x2000)
		}
		add_bank_memory(memory, "ROM", (0xc0 + bank) * BANK_SIZE, mirror + 0x8000, 0x8000)
	}
	for bank in u64(0x7e) ..< 0x80 {
		add_bank_memory(memory, "WRAM", bank * BANK_SIZE, NO_MIRROR, BANK_SIZE)
	}
	// The second half of each bank of the ROM.
	for bank in u64(0x80) ..< 0xc0 {
		add_bank_memory(memory, "ROM", (0x40 + bank) * BANK_SIZE + 0x8000, bank * BANK_SIZE + 0x8000, 0x8000)
	}
}

@(private = "file")
compare_memory :: proc "c" (a, b, user: rawptr) -> c.int {
	first, second := (^Bin_Mem)(a).addr, (^Bin_Mem)(b).addr
	return c.int(first > second) - c.int(first < second)
}

@(private = "file")
mem :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	mapping := mapping_of(rom, "snes_memory")
	if mapping == .Unsupported {
		return nil
	}
	result := console_new_memory()
	if result == nil {
		return nil
	}
	if mapping == .LoROM {
		add_lorom_memory(result)
	} else {
		add_hirom_memory(result)
	}
	util.rz_pvector_sort(result, compare_memory, nil)
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	address := u64(rom.emulator.reset)
	offset := offset_in_file(rom, address)
	return console_new_entry(
		{type = c.int(Bin_Special_Symbol.Entry), vaddr = address, hvaddr = address, paddr = offset, hpaddr = offset},
	)
}

@(private = "file")
new_map_mode_name :: proc "contextless" (rom: ^Rom) -> cstring {
	mode := rom.mode.map_mode
	switch mode {
	case .LoROM:
		return util.rz_str_dup("LoROM 32K Banks (LoROM)")
	case .HiROM:
		return util.rz_str_dup("HiROM 64K Banks (HiROM)")
	case .LoROM_S_DD1:
		return util.rz_str_dup("LoROM 32K Banks + S-DD1 (LoROM Super MMC)")
	case .LoROM_SA_1:
		return util.rz_str_dup("LoROM 32K Banks + SA-1 (LoROM Emulates Super MMC)")
	case .Extended_HiROM:
		return util.rz_str_dup("HiROM 64K Banks (ExtHiROM)")
	case .HiROM_SPC7110:
		return util.rz_str_dup("HiROM 64K Banks + SPC7110 (HiROM)")
	}
	return util.rz_str_newf("unknown %u", c.uint(mode))
}

// Ignores the case.
@(private = "file")
title_starts_with :: proc "contextless" (rom: ^Rom, start: cstring) -> bool {
	return util.rz_str_ncasecmp(cstring(&rom.title[0]), start, 4) == 0
}

@(private = "file")
cartridge_name :: proc "contextless" (rom: ^Rom) -> cstring {
	switch rom.cartridge_type & 0xf {
	case 0x0:
		return "ROM+SGB2" if title_starts_with(rom, "042J") else "ROM"
	case 0x1, 0x4:
		return "ROM+RAM"
	case 0x2:
		if title_starts_with(rom, "XBAN") {
			return "ROM+RAM+Batt+XBandModem"
		}
		return "ROM+RAM+Batt+NintendoPower" if title_starts_with(rom, "MENU") else "ROM+RAM+Battery"
	case 0x3:
		return "ROM"
	case 0x5:
		return "ROM+RAM+Battery"
	case 0x6:
		return "ROM+Battery"
	case 0x9:
		return "ROM+RAM+Battery+RTC-4513"
	case 0xa:
		return "ROM+RAM+Battery+GSU1"
	}
	util.warn_if_reached()
	return "ROM"
}

// Returns nil if the cartridge has none.
@(private = "file")
coprocessor_name :: proc "contextless" (rom: ^Rom) -> cstring {
	switch rom.cartridge_type >> 4 {
	case 0x0:
		return nil if rom.cartridge_type <= 2 else "DSP"
	case 0x1:
		return "GSU"
	case 0x2:
		return "OBC1"
	case 0x3:
		return "SA-1"
	case 0x4:
		return "S-DD1"
	case 0x5:
		return "S-RTC"
	case 0xe:
		switch rom.cartridge_type {
		case 0xe3:
			return "Super Gameboy"
		case 0xe5:
			return "Satellaview"
		}
		return "Other"
	case 0xf:
		switch rom.coprocessor {
		case 0x00:
			return "SPC7110"
		case 0x01:
			return "ST010/ST011"
		case 0x02:
			return "ST018"
		case 0x10:
			return "CX4"
		}
		util.warn_if_reached()
		return "Unknown"
	}
	util.warn_if_reached()
	return "Coprocessor"
}

@(private = "file")
new_cartridge_name :: proc "contextless" (rom: ^Rom) -> cstring {
	coprocessor := coprocessor_name(rom)
	cartridge := cartridge_name(rom)
	if coprocessor == nil {
		return util.rz_str_dup(cartridge)
	}
	return util.rz_str_newf("%s+%s", cartridge, coprocessor)
}

@(private = "file")
new_size_name :: proc "contextless" (exponent: u8) -> cstring {
	switch {
	case exponent > MAX_SIZE_EXPONENT:
		return util.rz_str_newf("unknown 0x%02x", c.uint(exponent))
	case exponent > 10:
		return util.rz_str_newf("%u MB", c.uint(1) << (exponent - 10))
	}
	return util.rz_str_newf("%u KB", c.uint(1) << exponent)
}

@(private = "file")
country_name :: proc "contextless" (country: u8) -> cstring {
	@(static, rodata)
	countries := [?]cstring {
		"Japan (NTSC)",
		"USA and Canada (NTSC)",
		"Europe, Oceania, Asia (PAL)",
		"Sweden, Scandinavia (PAL)",
		"Finland (PAL)",
		"Denmark (PAL)",
		"France (SECAM, PAL-like 50Hz)",
		"Holland (PAL)",
		"Spain (PAL)",
		"Germany, Austria, Switz (PAL)",
		"Italy (PAL)",
		"China, Hong Kong (PAL)",
		"Indonesia (PAL)",
		"South Korea (NTSC)",
		"Common",
		"Canada (NTSC)",
		"Brazil (PAL-M, NTSC-like 60Hz)",
		"Australia (PAL)",
	}
	return countries[country] if country < len(countries) else "Other"
}

@(private = "file")
new_developer_name :: proc "contextless" (developer: u8) -> cstring {
	switch developer {
	case 0:
		return util.rz_str_dup("None/Homebrew")
	case 1:
		return util.rz_str_dup("Nintendo")
	}
	return util.rz_str_newf("unknown 0x%02x", c.uint(developer))
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	root, fields := console_new_structure("snes_rom")
	if root == nil {
		return nil
	}
	console_add_text(fields, "game_title", rom.title[:])
	console_add_string(fields, "speed", "fast" if rom.mode.fast else "slow")
	console_add_owned_string(fields, "map_mode", new_map_mode_name(rom))
	console_add_owned_string(fields, "cartridge", new_cartridge_name(rom))
	console_add_owned_string(fields, "size", new_size_name(rom.rom_size))
	if rom.sram_size != 0 {
		console_add_owned_string(fields, "sram_size", new_size_name(rom.sram_size))
	}
	console_add_string(fields, "country", country_name(rom.country))
	console_add_owned_string(fields, "developer", new_developer_name(rom.developer))
	console_add_hex(fields, "version", rom.version)
	console_add_hex(fields, "checksum", rom.checksum)
	console_add_hex(fields, "checksum_compl", rom.checksum_complement)

	vectors := util.rz_structured_data_map_add_map(fields, "vectors")
	native := util.rz_structured_data_map_add_map(vectors, "native")
	console_add_hex(native, "unused0", rom.native.unused0)
	console_add_hex(native, "cop", rom.native.cop)
	console_add_hex(native, "br", rom.native.br)
	console_add_hex(native, "abort", rom.native.abort)
	console_add_hex(native, "nmi", rom.native.nmi)
	console_add_hex(native, "unused1", rom.native.unused1)
	console_add_hex(native, "irq", rom.native.irq)

	emulator := util.rz_structured_data_map_add_map(vectors, "emulator")
	console_add_hex(emulator, "unused2", rom.emulator.unused2)
	console_add_hex(emulator, "cop", rom.emulator.cop)
	console_add_hex(emulator, "unused3", rom.emulator.unused3)
	console_add_hex(emulator, "abort", rom.emulator.abort)
	console_add_hex(emulator, "nmi", rom.emulator.nmi)
	console_add_hex(emulator, "reset", rom.emulator.reset)
	console_add_hex(emulator, "irq", rom.emulator.irq)
	return root
}

@(export)
rz_bin_plugin_sfc: Bin_Plugin = {
	name          = "sfc",
	desc          = "Super NES / Super Famicom ROM",
	license       = "LGPL3",
	author        = "usrshare",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	bin_structure = structure,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	symbols       = symbols,
	info          = info,
	mem           = mem,
}
