// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2018-2019 a0rtega
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the firmware (FIRM) of the Nintendo 3DS.
// See https://www.3dbrew.org/wiki/FIRM

@(private = "file")
MAGIC :: [4]u8{'F', 'I', 'R', 'M'}

@(private = "file")
Section_Type :: enum {
	Arm9,
	Arm11,
	System_Module,
	Kernel_Extension,
}

@(private = "file")
Section :: struct {
	offset:    u32le,
	address:   u32le,
	// 0 if the section is not used.
	size:      u32le,
	copy_mode: u32le,
	sha256:    [32]u8,
}

@(private = "file")
Header :: struct {
	magic:       [4]u8,
	reserved1:   [4]u8,
	arm11_entry: u32le,
	arm9_entry:  u32le,
	reserved2:   [48]u8,
	sections:    [4]Section,
	rsa2048:     [256]u8,
}
#assert(size_of(Header) == 0x200)

@(private = "file")
Firmware :: struct {
	using header: Header,
	types:        [4]Section_Type,
}

@(private = "file", rodata)
section_names := [Section_Type]cstring {
	.Arm9             = "entry.arm9",
	.Arm11            = "entry.arm11",
	.System_Module    = "sysmodule.arm11",
	.Kernel_Extension = "extensions.arm11",
}

@(private = "file", rodata)
hash_names := [Section_Type]cstring {
	.Arm9             = "sha256:arm9",
	.Arm11            = "sha256:arm11",
	.System_Module    = "sha256:sysmodule",
	.Kernel_Extension = "sha256:k11ext",
}

@(private = "file", rodata)
section_descriptions := [Section_Type]cstring {
	.Arm9             = "Arm9 Kernel",
	.Arm11            = "Arm11 Kernel",
	.System_Module    = "Arm11 SysModule",
	.Kernel_Extension = "Arm11 Kernel Extensions",
}

@(private = "file")
section_has :: proc "contextless" (section: ^Section, address: u32le) -> bool {
	return section.address <= address && address - section.address < section.size
}

// Fails if the content of a section without an entry point is not in the file.
@(private = "file")
find_section_type :: proc "contextless" (
	buffer: ^util.Buffer,
	header: ^Header,
	section: ^Section,
) -> (
	type: Section_Type,
	ok: bool,
) {
	if section_has(section, header.arm9_entry) {
		return .Arm9, true
	}
	if section_has(section, header.arm11_entry) {
		return .Arm11, true
	}
	magic: [4]u8
	buffer_read(buffer, u64(section.offset) + 0x100, &magic) or_return
	return .System_Module if magic == {'N', 'C', 'C', 'H'} else .Kernel_Extension, true
}

@(private = "file")
load :: proc "contextless" (firmware: ^Firmware, buffer: ^util.Buffer) -> bool {
	buffer_read_record(buffer, 0, &firmware.header) or_return
	for &section, i in firmware.sections {
		firmware.types[i] = find_section_type(buffer, &firmware.header, &section) or_return
	}
	return true
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return console_has_magic(buffer, 0, MAGIC)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	firmware := new_zeroed(Firmware)
	if firmware == nil {
		return false
	}
	if !load(firmware, buffer) {
		util.free(firmware)
		return false
	}
	object.bin_obj = firmware
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(console_object(file, Firmware))
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	firmware := console_object(file, Firmware)
	if firmware == nil {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	for section, i in firmware.sections {
		if section.size == 0 {
			continue
		}
		console_append(
			result,
			Bin_Section {
				name = util.rz_str_dup(section_names[firmware.types[i]]),
				size = u64(section.size),
				vsize = u64(section.size),
				paddr = u64(section.offset),
				vaddr = u64(section.address),
				perm = CONSOLE_PERM_RWX,
				type = u64(firmware.types[i]),
				flags = u64(section.copy_mode),
			},
		)
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	firmware := console_object(file, Firmware)
	if firmware == nil {
		return nil
	}
	arm9 := Bin_Addr {
		vaddr = u64(firmware.arm9_entry),
	}
	arm11 := Bin_Addr {
		vaddr = u64(firmware.arm11_entry),
	}
	for &section in firmware.sections {
		if section_has(&section, firmware.arm9_entry) {
			arm9.paddr = u64(section.offset) + u64(firmware.arm9_entry - section.address)
		} else if section_has(&section, firmware.arm11_entry) {
			arm11.paddr = u64(section.offset) + u64(firmware.arm11_entry - section.address)
		}
	}
	result := console_new_entry(arm9)
	if result != nil {
		console_append(result, arm11)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return console_new_info({"FIRM", "Nintendo 3DS", "n3ds", "arm", 32})
}

@(private = "file")
add_hash :: proc "contextless" (hashes: ^util.Pointer_Vector, name: cstring, hash: []u8) {
	hex := util.rz_hex_bin2strdup(raw_data(hash), c.int(len(hash)))
	console_append(hashes, Bin_File_Hash{type = util.rz_str_dup(name), hex = cstring(hex)})
}

@(private = "file")
hashes :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	firmware := console_object(file, Firmware)
	if firmware == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_file_hash_free)))
	if result == nil {
		return nil
	}
	add_hash(result, "rsa2048:firmware", firmware.rsa2048[:])
	for &section, i in firmware.sections {
		if section.size != 0 {
			add_hash(result, hash_names[firmware.types[i]], section.sha256[:])
		}
	}
	return result
}

@(private = "file")
section_type_to_string :: proc "c" (type: u64) -> cstring {
	if type >= len(Section_Type) {
		return nil
	}
	return util.rz_str_dup(section_descriptions[Section_Type(type)])
}

@(private = "file")
section_flag_to_rzlist :: proc "c" (flag: u64) -> ^util.List {
	@(static, rodata)
	copy_modes := [?]cstring{"ndma", "xdma", "memcpy"}
	result := util.rz_list_newf(nil)
	if flag < len(copy_modes) {
		util.rz_list_append(result, rawptr(copy_modes[flag]))
	}
	return result
}

@(export)
rz_bin_plugin_nin3ds: Bin_Plugin = {
	name                   = "nin3ds",
	desc                   = "Nintendo 3DS Firmware",
	license                = "LGPL3",
	author                 = "a0rtega",
	load_buffer            = load_buffer,
	check_buffer           = check_buffer,
	destroy                = destroy,
	entries                = entries,
	maps                   = rz_bin_maps_of_file_sections,
	section_type_to_string = section_type_to_string,
	section_flag_to_rzlist = section_flag_to_rzlist,
	sections               = sections,
	hashes                 = hashes,
	info                   = info,
}
