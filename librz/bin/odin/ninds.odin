// SPDX-FileCopyrightText: 2022-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2015-2019 a0rtega
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the ROMs of the Nintendo DS.
// See https://problemkaputt.de/gbatek-ds-cartridge-nitrorom-and-nitroarc-file-systems.htm

// Start of the compressed Nintendo logo, or the code which homebrew has there.
@(private = "file")
LOGO_OFFSET :: 0xc0
@(private = "file")
LOGO_START :: [6]u8{0x24, 0xff, 0xae, 0x51, 0x69, 0x9a}
@(private = "file")
HOMEBREW_START :: [6]u8{0xc8, 0x60, 0x4f, 0xe2, 0x01, 0x70}

// The program of one of the two processors.
@(private = "file")
Program :: struct {
	offset:  u32le,
	entry:   u32le,
	address: u32le,
	size:    u32le,
}

@(private = "file")
Table :: struct {
	offset: u32le,
	size:   u32le,
}

@(private = "file")
Header :: struct {
	title:           [12]u8,
	game_code:       [4]u8,
	maker_code:      [2]u8,
	unit_code:       u8,
	device_type:     u8,
	device_capacity: u8,
	reserved1:       [9]u8,
	version:         u8,
	reserved2:       u8,
	arm9:            Program,
	arm7:            Program,
	file_names:      Table,
	file_allocation: Table,
	arm9_overlays:   Table,
	arm7_overlays:   Table,
	// The fields from the control information to the checksums are not used.
	remaining:       [0x100]u8,
}
#assert(size_of(Header) == 0x160)

@(private = "file")
Overlay :: struct {
	id:                u32le,
	address:           u32le,
	ram_size:          u32le,
	bss_size:          u32le,
	initializer_start: u32le,
	initializer_end:   u32le,
	file_id:           u32le,
	reserved:          u32le,
}
#assert(size_of(Overlay) == 32)

// Offsets of a file in the ROM.
@(private = "file")
File_Range :: struct {
	start: u32le,
	end:   u32le,
}

@(private = "file")
Rom :: struct {
	using header:  Header,
	files:         ^util.Pointer_Vector,
	overlays9:     ^util.Pointer_Vector,
	overlays7:     ^util.Pointer_Vector,
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	start: [6]u8
	return buffer_read(buffer, LOGO_OFFSET, &start) && (start == LOGO_START || start == HOMEBREW_START)
}

// Append the elements of a table, whose size may end in the last one.
@(private = "file")
read_table :: proc "contextless" (
	elements: ^util.Pointer_Vector,
	$T: typeid,
	buffer: ^util.Buffer,
	table: Table,
) -> bool {
	if elements == nil {
		util.warn_if_reached()
		return false
	}
	if table.offset == 0 || table.size == 0 {
		return true
	}
	end := u64(table.offset) + u64(table.size)
	// Reads after the end of a sparse buffer succeed.
	if end > util.rz_buf_size(buffer) {
		util.warn_if_reached()
		return false
	}
	for offset := u64(table.offset); offset < end; offset += size_of(T) {
		element := console_new_header(T, buffer, offset)
		if element == nil {
			util.warn_if_reached()
			return false
		}
		append_pointer(elements, element)
	}
	return true
}

@(private = "file")
load :: proc "contextless" (rom: ^Rom, buffer: ^util.Buffer) -> bool {
	rom.files = util.rz_pvector_new(util.free)
	rom.overlays9 = util.rz_pvector_new(util.free)
	rom.overlays7 = util.rz_pvector_new(util.free)
	buffer_read_record(buffer, 0, &rom.header) or_return
	read_table(rom.files, File_Range, buffer, rom.file_allocation) or_return
	read_table(rom.overlays9, Overlay, buffer, rom.arm9_overlays) or_return
	return read_table(rom.overlays7, Overlay, buffer, rom.arm7_overlays)
}

@(private = "file")
free_rom :: proc "contextless" (rom: ^Rom) {
	if rom != nil {
		util.rz_pvector_free(rom.files)
		util.rz_pvector_free(rom.overlays7)
		util.rz_pvector_free(rom.overlays9)
		util.free(rom)
	}
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	rom := new_zeroed(Rom)
	if rom == nil {
		return false
	}
	if !load(rom, buffer) {
		free_rom(rom)
		util.warn_if_reached()
		return false
	}
	object.bin_obj = rom
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	free_rom(console_object(file, Rom))
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	rom := console_object(file, Rom)
	return u64(rom.arm9.address) if rom != nil else 0
}

@(private = "file")
boffset :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
add_program :: proc "contextless" (sections: ^util.Pointer_Vector, name: cstring, program: Program) {
	console_add_section(
		sections,
		name,
		program.offset,
		program.size,
		program.address,
		program.size,
		CONSOLE_PERM_RWX,
	)
}

@(private = "file")
add_overlays :: proc "contextless" (
	sections: ^util.Pointer_Vector,
	name_format: cstring,
	rom: ^Rom,
	overlays: ^util.Pointer_Vector,
) {
	files := elements(rom.files, File_Range)
	for overlay in elements(overlays, Overlay) {
		if u64(overlay.file_id) >= u64(len(files)) {
			util.warn_if_reached()
			continue
		}
		range := files[overlay.file_id]
		console_append(
			sections,
			Bin_Section {
				name = util.rz_str_newf(name_format, c.uint(overlay.id)),
				size = u64(range.end - range.start),
				vsize = u64(overlay.ram_size),
				paddr = u64(range.start),
				vaddr = u64(overlay.address),
				perm = CONSOLE_PERM_RWX,
			},
		)
	}
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if rom == nil {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	add_program(result, "arm9", rom.arm9)
	add_program(result, "arm7", rom.arm7)
	add_overlays(result, "arm7_overlay_%u", rom, rom.overlays7)
	add_overlays(result, "arm9_overlay_%u", rom, rom.overlays9)
	return result
}

@(private = "file")
entry_of :: proc "contextless" (program: Program) -> Bin_Addr {
	return {vaddr = u64(program.entry), paddr = u64(program.offset + (program.entry - program.address))}
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	rom := console_object(file, Rom)
	if rom == nil || file.buf == nil {
		return nil
	}
	result := console_new_entry(entry_of(rom.arm9))
	if result != nil {
		console_append(result, entry_of(rom.arm7))
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	rom := console_object(file, Rom)
	if rom == nil || file.buf == nil {
		return nil
	}
	result := console_new_info({"ROM", "Nintendo DS", "nds", "arm", 32})
	if result != nil {
		result.file = util.rz_str_newf("%.12s - %.4s", &rom.title[0], &rom.game_code[0])
	}
	return result
}

@(export)
rz_bin_plugin_ninds: Bin_Plugin = {
	name         = "ninds",
	desc         = "Nintendo DS binary",
	license      = "LGPL3",
	author       = "a0rtega",
	load_buffer  = load_buffer,
	check_buffer = check_buffer,
	destroy      = destroy,
	baddr        = baddr,
	boffset      = boffset,
	entries      = entries,
	maps         = rz_bin_maps_of_file_sections,
	sections     = sections,
	info         = info,
}
