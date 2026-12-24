// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The loader for Linux kernels which start with code instead of a header: the
// zImage of ARM, see arch/arm/boot/compressed/head.S, and the Image of RISC-V, see
// arch/riscv/kernel/head.S in the sources of Linux.

@(private = "file")
Zimage_Arch :: enum {
	Arm,
	Arm_Big_Endian,
	Riscv,
}

// Follows the first instructions.
@(private = "file")
Arm_Info :: struct {
	magic:            u32,
	kernel_start:     u32,
	kernel_end:       u32,
	// The last three members are only valid if the kernel is new enough. The first
	// two then have fixed values.
	endianness_flag:  u32,
	magic_table_flag: u32,
	magic_table:      u32,
}
@(private = "file")
ARM_INFO_OFFSET :: 0x24
@(private = "file")
ARM_MAGIC :: 0x016f2818
@(private = "file")
ARM_ENDIANNESS_FLAG :: 0x04030201
@(private = "file")
ARM_MAGIC_TABLE_FLAG :: 0x45454545

// Follows the first instructions, which use 8 bytes.
@(private = "file")
Riscv_Info :: struct {
	image_load:       u64,
	kernel_size:      u64,
	head_flags:       u64,
	version_minor:    u16,
	version_major:    u16,
	padding0:         u32,
	padding1:         u64,
	magic1:           [8]u8,
	magic2:           [4]u8,
	pe_header_offset: u32,
}
#assert(size_of(Riscv_Info) == 0x38)
@(private = "file")
RISCV_INFO_OFFSET :: 8
@(private = "file")
RISCV_MAGIC_OFFSET :: 0x30
@(private = "file")
RISCV_HEADER_SIZE :: RISCV_INFO_OFFSET + size_of(Riscv_Info)

@(private = "file")
Zimage :: struct {
	arch:           Zimage_Arch,
	// The versions of Linux with this header.
	kernel_version: cstring,
	info:           struct #raw_union {
		arm:   Arm_Info,
		riscv: Riscv_Info,
	},
}

@(private = "file")
zimage_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Zimage {
	return (^Zimage)(file.o.bin_obj)
}

@(private = "file")
has_bytes :: proc "contextless" (buffer: ^util.Buffer, offset: u64, expected: [$N]u8) -> bool {
	found: [N]u8
	return buffer_read(buffer, offset, &found) && found == expected
}

@(private = "file")
has_word :: proc "contextless" (buffer: ^util.Buffer, offset: u64, expected: u32, big_endian: bool) -> bool {
	bytes := transmute([4]u8)u32be(expected) if big_endian else transmute([4]u8)u32le(expected)
	return has_bytes(buffer, offset, bytes)
}

// Find out the kind of kernel. The marks are read one by one, because a file can end
// after the last one that it needs.
@(private = "file")
recognize :: proc "contextless" (buffer: ^util.Buffer) -> (arch: Zimage_Arch, kernel_version: cstring, ok: bool) {
	arm_versions :: proc "contextless" (buffer: ^util.Buffer, big_endian: bool) -> cstring {
		if !has_word(buffer, ARM_INFO_OFFSET + u64(offset_of(Arm_Info, endianness_flag)), ARM_ENDIANNESS_FLAG, big_endian) {
			return "2.6-3.16"
		}
		if !has_word(buffer, ARM_INFO_OFFSET + u64(offset_of(Arm_Info, magic_table_flag)), ARM_MAGIC_TABLE_FLAG, big_endian) {
			return "3.16-4.14"
		}
		return "4.14+"
	}
	// mov r0, r0
	if has_bytes(buffer, 0, [8]u8{0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1}) {
		ok = has_word(buffer, ARM_INFO_OFFSET, ARM_MAGIC, false)
		return .Arm, arm_versions(buffer, false) if ok else nil, ok
	}
	if has_bytes(buffer, 0, [8]u8{0xe1, 0xa0, 0x00, 0x00, 0xe1, 0xa0, 0x00, 0x00}) {
		ok = has_word(buffer, ARM_INFO_OFFSET, ARM_MAGIC, true)
		return .Arm_Big_Endian, arm_versions(buffer, true) if ok else nil, ok
	}

	has_magic := has_bytes(buffer, RISCV_MAGIC_OFFSET, [12]u8{'R', 'I', 'S', 'C', 'V', 0, 0, 0, 'R', 'S', 'C', 5})
	// li s4, -13, which is also the magic of a PE file. Then j 64
	if has_magic && has_bytes(buffer, 0, [4]u8{0x4d, 0x5a, 0x81, 0xa0}) {
		return .Riscv, "5.9+", true
	}
	// j 64 with and without the compact instructions, then a 0
	if has_bytes(buffer, 0, [6]u8{0x81, 0xa0, 0, 0, 0, 0}) || has_bytes(buffer, 0, [8]u8{0x6f, 0, 0, 4, 0, 0, 0, 0}) {
		return .Riscv, "5.2+" if has_magic else "4.14-5.2", true
	}
	return
}

@(private = "file")
read_arm_info :: proc "contextless" (cursor: ^Loader_Cursor, info: ^Arm_Info) -> bool {
	return loader_read_words(
		cursor,
		&info.magic,
		&info.kernel_start,
		&info.kernel_end,
		&info.endianness_flag,
		&info.magic_table_flag,
		&info.magic_table,
	)
}

@(private = "file")
read_riscv_info :: proc "contextless" (cursor: ^Loader_Cursor, info: ^Riscv_Info) -> bool {
	version: u32
	loader_read(cursor, &info.image_load) or_return
	loader_read(cursor, &info.kernel_size) or_return
	loader_read(cursor, &info.head_flags) or_return
	loader_read(cursor, &version) or_return
	info.version_major = u16(version >> 16)
	info.version_minor = u16(version)
	loader_read(cursor, &info.padding0) or_return
	loader_read(cursor, &info.padding1) or_return
	loader_read(cursor, &info.magic1) or_return
	loader_read(cursor, &info.magic2) or_return
	return loader_read(cursor, &info.pe_header_offset)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	_, _, ok := recognize(buffer)
	return c.bool(ok)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	arch, kernel_version, ok := recognize(buffer)
	if !ok {
		return false
	}
	zimage := new_zeroed(Zimage)
	if zimage == nil {
		return false
	}
	zimage.arch = arch
	zimage.kernel_version = kernel_version
	cursor := Loader_Cursor {
		buffer     = buffer,
		big_endian = arch == .Arm_Big_Endian,
	}
	if arch == .Riscv {
		cursor.offset = RISCV_INFO_OFFSET
		ok = read_riscv_info(&cursor, &zimage.info.riscv)
	} else {
		cursor.offset = ARM_INFO_OFFSET
		ok = read_arm_info(&cursor, &zimage.info.arm)
	}
	if !ok {
		util.free(zimage)
		return false
	}
	object.bin_obj = zimage
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(file.o.bin_obj)
	file.o.bin_obj = nil
}

@(private = "file")
machine_name :: proc "contextless" (zimage: ^Zimage) -> cstring {
	switch zimage.arch {
	case .Arm:
		return "ARM32 LE"
	case .Arm_Big_Endian:
		return "ARM32 BE"
	case .Riscv:
		return "RISC-V"
	}
	return nil
}

// The file does not tell the CPU. The start of the RAM, which the address is relative
// to, depends on it: kernels which run without an MMU are loaded there.
@(private = "file")
cpu_of :: proc "contextless" (zimage: ^Zimage) -> (cpu: cstring, bits: c.int) {
	if zimage.arch != .Riscv {
		return "arm", 32
	}
	switch zimage.info.riscv.image_load {
	case 0x200000:
		return "rv64", 64
	case 0:
		return "rv32+c", 32
	}
	return "rv32", 32
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	zimage := zimage_of(file)
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	cpu, bits := cpu_of(zimage)
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("Linux zImage Kernel")
	result.bclass = util.rz_str_newf("Linux zImage Kernel (%s)", zimage.kernel_version)
	result.rclass = util.rz_str_dup("zimg")
	result.os = util.rz_str_dup("linux")
	result.subsystem = util.rz_str_dup("linux")
	result.machine = util.rz_str_dup(machine_name(zimage))
	result.arch = util.rz_str_dup("riscv" if zimage.arch == .Riscv else "arm")
	result.cpu = util.rz_str_dup(cpu)
	result.lang = "C"
	result.bits = bits
	result.big_endian = zimage.arch == .Arm_Big_Endian
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	zimage := zimage_of(file)
	return zimage.info.riscv.image_load if zimage.arch == .Riscv else 0
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	entry := new_zeroed(Bin_Addr)
	if entry == nil {
		util.rz_pvector_free(result)
		return nil
	}
	entry.type = c.int(Bin_Special_Symbol.Entry)
	entry.vaddr = baddr(file)
	entry.hvaddr = entry.vaddr
	_, entry.bits = cpu_of(zimage_of(file))
	append_pointer(result, entry)
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	zimage := zimage_of(file)
	result := loader_new_sections()
	if result == nil || zimage.arch != .Riscv {
		return result
	}
	Part :: struct {
		name:       cstring,
		start, end: u64,
		perm:       u32,
		is_data:    bool,
	}
	size := util.rz_buf_size(file.buf)
	parts := [?]Part {
		{"riscv.boot", 0, RISCV_INFO_OFFSET, io.PERM_RX, false},
		{"riscv.header", RISCV_INFO_OFFSET, RISCV_HEADER_SIZE, io.PERM_R, true},
		{"kernel", RISCV_HEADER_SIZE, max(u64), io.PERM_RX, false},
	}
	_, bits := cpu_of(zimage)
	for part in parts {
		if size <= part.start {
			break
		}
		part_size := min(size, part.end) - part.start
		section := loader_add_section(result, part.name, part.start, part.start, part_size, part_size, part.perm)
		if section == nil {
			util.rz_pvector_free(result)
			return nil
		}
		section.is_data = c.bool(part.is_data)
		section.bits = bits
	}
	return result
}

@(private = "file")
add_arm_info :: proc "contextless" (root: ^util.Structured_Data, info: ^Arm_Info) {
	loader_add_number(root, "arm32_magic", u64(info.magic), .Hexadecimal)
	loader_add_number(root, "kernel_start", u64(info.kernel_start), .Hexadecimal)
	loader_add_number(root, "kernel_end", u64(info.kernel_end), .Hexadecimal)
	if info.endianness_flag == ARM_ENDIANNESS_FLAG {
		loader_add_number(root, "endianness_flag", u64(info.endianness_flag), .Hexadecimal)
	}
	if info.magic_table_flag == ARM_MAGIC_TABLE_FLAG {
		loader_add_number(root, "magic_table_flag", u64(info.magic_table_flag), .Hexadecimal)
		loader_add_number(root, "magic_table", u64(info.magic_table), .Hexadecimal)
	}
}

@(private = "file")
add_riscv_info :: proc "contextless" (root: ^util.Structured_Data, info: ^Riscv_Info) {
	loader_add_number(root, "image_load", info.image_load, .Hexadecimal)
	loader_add_number(root, "kernel_size", info.kernel_size, .Hexadecimal)
	loader_add_number(root, "head_flags", info.head_flags, .Hexadecimal)
	if version := util.rz_structured_data_map_add_map(root, "version"); version != nil {
		loader_add_number(version, "major", u64(info.version_major), .Decimal)
		loader_add_number(version, "minor", u64(info.version_minor), .Decimal)
	}
	loader_add_number(root, "padding0", u64(info.padding0), .Hexadecimal)
	loader_add_number(root, "padding1", info.padding1, .Hexadecimal)
	loader_add_bytes(root, "riscv_magic1", &info.magic1)
	loader_add_bytes(root, "riscv_magic2", &info.magic2)
	if info.pe_header_offset != 0 {
		loader_add_number(root, "pe_header_offset", u64(info.pe_header_offset), .Hexadecimal)
	}
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	zimage := zimage_of(file)
	result, root := loader_new_structure("zImage")
	if result == nil {
		return nil
	}
	util.rz_structured_data_map_add_string(root, "machine", machine_name(zimage))
	util.rz_structured_data_map_add_string(root, "kernel", zimage.kernel_version)
	if zimage.arch == .Riscv {
		add_riscv_info(root, &zimage.info.riscv)
	} else {
		add_arm_info(root, &zimage.info.arm)
	}
	return result
}

@(export)
rz_bin_plugin_zimg: Bin_Plugin = {
	name          = "zimg",
	desc          = "zImage format binary",
	license       = "LGPL3",
	author        = "deroad",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	baddr         = baddr,
	info          = info,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	entries       = entries,
	bin_structure = structure,
}
