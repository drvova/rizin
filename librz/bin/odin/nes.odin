// SPDX-FileCopyrightText: 2015-2019 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the ROMs of the Nintendo Entertainment System with an iNES header.

@(private = "file")
MAGIC :: [4]u8{'N', 'E', 'S', 0x1a}

@(private = "file")
Control_0 :: bit_field u8 {
	vertical_mirroring:    bool | 1,
	battery:               bool | 1,
	trainer:               bool | 1,
	alternative_nametable: bool | 1,
	mapper_low:            u8   | 4,
}

// Mirrors ines_hdr in nes_specs.h.
@(private = "file")
Header :: struct {
	id:        [4]u8,
	// In units of PRG_PAGE_SIZE and CHR_PAGE_SIZE.
	prg_pages: u8,
	chr_pages: u8,
	control_0: Control_0,
	// The upper 4 bits are those of the mapper.
	control_1: u8,
	ram_banks: u8,
	reserved:  [7]u8,
}
#assert(size_of(Header) == 16)

@(private = "file")
PRG_PAGE_SIZE :: 0x4000
@(private = "file")
CHR_PAGE_SIZE :: 0x2000
@(private = "file")
TRAINER_SIZE :: 512

@(private = "file")
ROM_ADDRESS :: 0x8000
@(private = "file")
ROM_MIRROR_ADDRESS :: 0xc000
@(private = "file")
ROM_SIZE :: 0x8000

@(private = "file")
PPU_ADDRESS :: 0x2000
@(private = "file")
PPU_SIZE :: 8
@(private = "file")
PPU_COUNT :: 1024

@(private = "file", rodata)
symbol_table := [?]Console_Symbol {
	{"NMI_VECTOR_START_ADDRESS", 0xfffa, 2},
	{"RESET_VECTOR_START_ADDRESS", 0xfffc, 2},
	{"IRQ_VECTOR_START_ADDRESS", 0xfffe, 2},
	{"PPU_CTRL_REG1", 0x2000, 1},
	{"PPU_CTRL_REG2", 0x2001, 1},
	{"PPU_STATUS", 0x2002, 1},
	{"PPU_SPR_ADDR", 0x2003, 1},
	{"PPU_SPR_DATA", 0x2004, 1},
	{"PPU_SCROLL_REG", 0x2005, 1},
	{"PPU_ADDRESS", 0x2006, 1},
	{"PPU_DATA", 0x2007, 1},
	{"SND_REGISTER", 0x4000, 0x15},
	{"SND_SQUARE1_REG", 0x4000, 4},
	{"SND_SQUARE2_REG", 0x4004, 4},
	{"SND_TRIANGLE_REG", 0x4008, 4},
	{"SND_NOISE_REG", 0x400c, 2},
	{"SND_DELTA_REG", 0x4010, 4},
	{"SND_MASTERCTRL_REG", 0x4015, 5},
	{"SPR_DMA", 0x4014, 2},
	{"JOYPAD_PORT", 0x4016, 1},
	{"JOYPAD_PORT1", 0x4016, 1},
	{"JOYPAD_PORT2", 0x4017, 1},
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return util.rz_buf_size(buffer) > len(MAGIC) && console_has_magic(buffer, 0, MAGIC)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	header := new_zeroed(Header)
	if header == nil {
		return false
	}
	if !buffer_read(buffer, 0, header) || header.id != MAGIC {
		util.free(header)
		return false
	}
	object.bin_obj = header
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(console_object(file, Header))
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return console_new_file_info(file, {"ROM", "Nintendo NES", "nes", "6502", 8})
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := console_new_symbols()
	if result == nil {
		return nil
	}
	for symbol in symbol_table {
		console_add_symbol(result, symbol.name, symbol.address, symbol.size)
	}
	return result
}

// Offset of the PRG-ROM, which follows the header and the optional trainer.
@(private = "file")
rom_offset :: proc "contextless" (header: ^Header) -> u64 {
	return size_of(Header) + (TRAINER_SIZE if header.control_0.trainer else 0)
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
	size := u64(header.prg_pages) * PRG_PAGE_SIZE
	has_mirror := ROM_ADDRESS + size <= ROM_MIRROR_ADDRESS
	virtual_size := u64(ROM_MIRROR_ADDRESS - ROM_ADDRESS if has_mirror else ROM_SIZE)
	console_add_section(result, "ROM", rom_offset(header), size, ROM_ADDRESS, virtual_size, CONSOLE_PERM_RX)
	if has_mirror {
		console_add_section(
			result,
			"ROM_MIRROR",
			rom_offset(header),
			size,
			ROM_MIRROR_ADDRESS,
			ROM_SIZE,
			CONSOLE_PERM_RX,
		)
	}
	return result
}

@(private = "file")
mem :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := console_new_memory()
	if result == nil {
		return nil
	}
	if ram := console_add_memory(result, "RAM", 0, 0x800); ram != nil {
		ram.mirrors = console_new_memory()
		console_add_memory(ram.mirrors, "RAM_MIRROR_2", 0x1000, 0x800)
		console_add_memory(ram.mirrors, "RAM_MIRROR_3", 0x1800, 0x800)
	}
	if registers := console_add_memory(result, "PPU_REG", PPU_ADDRESS, PPU_SIZE); registers != nil {
		registers.mirrors = console_new_memory()
		for i in 1 ..< PPU_COUNT {
			console_append(
				registers.mirrors,
				Bin_Mem {
					name = util.rz_str_newf("PPU_REG_MIRROR_%d", c.int(i)),
					addr = u64(PPU_ADDRESS + i * PPU_SIZE),
					size = PPU_SIZE,
					perms = CONSOLE_PERM_RWX,
				},
			)
		}
	}
	console_add_memory(result, "APU_AND_IOREGS", 0x4000, 0x20)
	console_add_memory(result, "SRAM", 0x6000, 0x2000)
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := console_object(file, Header)
	if header == nil {
		return nil
	}
	return console_new_entry({paddr = rom_offset(header), vaddr = ROM_ADDRESS})
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	header := console_object(file, Header)
	if header == nil {
		return nil
	}
	root, fields := console_new_structure("nes")
	if root == nil {
		return nil
	}
	control := header.control_0
	util.rz_structured_data_map_add_bytes(fields, "magic", &header.id[0], len(header.id), .Default)
	console_add_number(fields, "prg_pages", header.prg_pages)
	console_add_number(fields, "chr_pages", header.chr_pages)
	console_add_hex(fields, "prg_size", u64(header.prg_pages) * PRG_PAGE_SIZE)
	console_add_hex(fields, "chr_size", u64(header.chr_pages) * CHR_PAGE_SIZE)
	console_add_hex(fields, "mapper", header.control_1 & 0xf0 | control.mapper_low)
	console_add_string(fields, "mirroring", "vertical" if control.vertical_mirroring else "horizontal")
	console_add_boolean(fields, "battery", control.battery)
	console_add_boolean(fields, "trainer", control.trainer)
	console_add_boolean(fields, "alternative_nametable_layout", control.alternative_nametable)
	console_add_number(fields, "ram_banks", header.ram_banks)
	return root
}

@(export)
rz_bin_plugin_nes: Bin_Plugin = {
	name          = "nes",
	desc          = "Nintendo NES",
	license       = "MIT",
	author        = "maijin",
	load_buffer   = load_buffer,
	baddr         = baddr,
	check_buffer  = check_buffer,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	symbols       = symbols,
	info          = info,
	mem           = mem,
	destroy       = destroy,
	bin_structure = structure,
}
