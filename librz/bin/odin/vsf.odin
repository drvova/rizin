// SPDX-FileCopyrightText: 2015-2019 riq <ricardoquesada@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Loader for the snapshots of the emulator VICE (Commodore 64 and 128).

@(private = "file")
MAGIC :: [19]u8 {
	'V', 'I', 'C', 'E', ' ', 'S', 'n', 'a', 'p', 's', 'h', 'o', 't', ' ', 'F', 'i', 'l', 'e', 0x1a,
}

@(private = "file")
Header :: struct {
	id:      [19]u8,
	major:   u8,
	minor:   u8,
	machine: [16]u8,
}
#assert(size_of(Header) == 37)

// A module consists of this header and its data. The length includes both.
@(private = "file")
Module :: struct #packed {
	name:   [16]u8,
	major:  u8,
	minor:  u8,
	length: u32le,
}
#assert(size_of(Module) == 22)

@(private = "file")
Main_Cpu :: struct #packed {
	clock:         u32le,
	a, x, y:       u8,
	stack_pointer: u8,
	pc:            u16le,
	status:        u8,
	last_opcode:   u32le,
	ba_low_flags:  u32le,
}
#assert(size_of(Main_Cpu) == 19)

// A part of the ROM or the RAM in the module.
@(private = "file")
Part :: struct {
	name:    cstring,
	offset:  u64,
	size:    u64,
	address: u64,
}

@(private = "file")
Machine :: struct {
	name:        cstring,
	description: cstring,
	ram_size:    c.int,
	// Offset of the RAM in the module, which has the registers in front of it.
	ram_offset:  u64,
}

@(private = "file")
Machine_Type :: enum {
	C64,
	C128,
}

@(private = "file", rodata)
machines := [Machine_Type]Machine {
	.C64  = {"C64", "Commodore 64", 64 * KIBIBYTE, 4},
	.C128 = {"C128", "Commodore 128", 128 * KIBIBYTE, 12},
}

@(private = "file", rodata)
c64_roms := [?]Part {
	{"BASIC", 8 * KIBIBYTE, 8 * KIBIBYTE, 0xa000},
	{"KERNAL", 0, 8 * KIBIBYTE, 0xe000},
}

@(private = "file", rodata)
c128_roms := [?]Part {
	{"BASIC", 8 * KIBIBYTE, 28 * KIBIBYTE, 0x4000},
	{"MONITOR", 36 * KIBIBYTE, 4 * KIBIBYTE, 0xb000},
	{"EDITOR", 40 * KIBIBYTE, 4 * KIBIBYTE, 0xc000},
	{"KERNAL", 0, 8 * KIBIBYTE, 0xe000},
}

@(private = "file", rodata)
c64_rams := [?]Part{{"RAM", 0, 64 * KIBIBYTE, 0}}

@(private = "file", rodata)
c128_rams := [?]Part {
	{"RAM BANK 0", 0, 64 * KIBIBYTE, 0},
	{"RAM BANK 1", 64 * KIBIBYTE, 64 * KIBIBYTE, 0},
}

@(private = "file")
Snapshot :: struct {
	type:     Machine_Type,
	// Offsets of the data of the modules in the file, or 0.
	rom:      u64,
	ram:      u64,
	// Whether main_cpu is valid.
	has_cpu:  bool,
	main_cpu: Main_Cpu,
	sdb:      ^util.Sdb,
}

@(private = "file")
Register :: struct {
	address: u16,
	name:    cstring,
}

// From c64.inc of cc65.
@(private = "file", rodata)
registers := [?]Register {
	// I/O: VIC
	{0xd000, "VIC_SPR0_X"},
	{0xd001, "VIC_SPR0_Y"},
	{0xd002, "VIC_SPR1_X"},
	{0xd003, "VIC_SPR1_Y"},
	{0xd004, "VIC_SPR2_X"},
	{0xd005, "VIC_SPR2_Y"},
	{0xd006, "VIC_SPR3_X"},
	{0xd007, "VIC_SPR3_Y"},
	{0xd008, "VIC_SPR4_X"},
	{0xd009, "VIC_SPR4_Y"},
	{0xd00a, "VIC_SPR5_X"},
	{0xd00b, "VIC_SPR5_Y"},
	{0xd00c, "VIC_SPR6_X"},
	{0xd00d, "VIC_SPR6_Y"},
	{0xd00e, "VIC_SPR7_X"},
	{0xd00f, "VIC_SPR7_Y"},
	{0xd010, "VIC_SPR_HI_X"},
	{0xd015, "VIC_SPR_ENA"},
	{0xd017, "VIC_SPR_EXP_Y"},
	{0xd01d, "VIC_SPR_EXP_X"},
	{0xd01c, "VIC_SPR_MCOLOR"},
	{0xd01b, "VIC_SPR_BG_PRzIO"},
	{0xd025, "VIC_SPR_MCOLOR0"},
	{0xd026, "VIC_SPR_MCOLOR1"},
	{0xd027, "VIC_SPR0_COLOR"},
	{0xd028, "VIC_SPR1_COLOR"},
	{0xd029, "VIC_SPR2_COLOR"},
	{0xd02a, "VIC_SPR3_COLOR"},
	{0xd02b, "VIC_SPR4_COLOR"},
	{0xd02c, "VIC_SPR5_COLOR"},
	{0xd02d, "VIC_SPR6_COLOR"},
	{0xd02e, "VIC_SPR7_COLOR"},
	{0xd011, "VIC_CTRL1"},
	{0xd016, "VIC_CTRL2"},
	{0xd012, "VIC_HLINE"},
	{0xd013, "VIC_LPEN_X"},
	{0xd014, "VIC_LPEN_Y"},
	{0xd018, "VIC_VIDEO_ADR"},
	{0xd019, "VIC_IRR"},
	{0xd01a, "VIC_IMR"},
	{0xd020, "VIC_BORDERCOLOR"},
	{0xd021, "VIC_BG_COLOR0"},
	{0xd022, "VIC_BG_COLOR1"},
	{0xd023, "VIC_BG_COLOR2"},
	{0xd024, "VIC_BG_COLOR3"},
	// 128 stuff
	{0xd02f, "VIC_KBD_128"},
	{0xd030, "VIC_CLK_128"},
	// I/O: SID
	{0xd400, "SID_S1Lo"},
	{0xd401, "SID_S1Hi"},
	{0xd402, "SID_PB1Lo"},
	{0xd403, "SID_PB1Hi"},
	{0xd404, "SID_Ctl1"},
	{0xd405, "SID_AD1"},
	{0xd406, "SID_SUR1"},
	{0xd407, "SID_S2Lo"},
	{0xd408, "SID_S2Hi"},
	{0xd409, "SID_PB2Lo"},
	{0xd40a, "SID_PB2Hi"},
	{0xd40b, "SID_Ctl2"},
	{0xd40c, "SID_AD2"},
	{0xd40d, "SID_SUR2"},
	{0xd40e, "SID_S3Lo"},
	{0xd40f, "SID_S3Hi"},
	{0xd410, "SID_PB3Lo"},
	{0xd411, "SID_PB3Hi"},
	{0xd412, "SID_Ctl3"},
	{0xd413, "SID_AD3"},
	{0xd414, "SID_SUR3"},
	{0xd415, "SID_FltLo"},
	{0xd416, "SID_FltHi"},
	{0xd417, "SID_FltCtl"},
	{0xd418, "SID_Amp"},
	{0xd419, "SID_ADConv1"},
	{0xd41a, "SID_ADConv2"},
	{0xd41b, "SID_Noise"},
	{0xd41c, "SID_Read3"},
	// I/O: VDC (128 only)
	{0xd600, "VDC_INDEX"},
	{0xd601, "VDC_DATA"},
	// I/O: CIAs
	{0xdc00, "CIA1_PRA"},
	{0xdc01, "CIA1_PRB"},
	{0xdc02, "CIA1_DDRA"},
	{0xdc03, "CIA1_DDRB"},
	{0xdc08, "CIA1_TOD10"},
	{0xdc09, "CIA1_TODSEC"},
	{0xdc0a, "CIA1_TODMIN"},
	{0xdc0b, "CIA1_TODHR"},
	{0xdc0d, "CIA1_ICR"},
	{0xdc0e, "CIA1_CRA"},
	{0xdc0f, "CIA1_CRB"},
	{0xdd00, "CIA2_PRA"},
	{0xdd01, "CIA2_PRB"},
	{0xdd02, "CIA2_DDRA"},
	{0xdd03, "CIA2_DDRB"},
	{0xdd08, "CIA2_TOD10"},
	{0xdd09, "CIA2_TODSEC"},
	{0xdd0a, "CIA2_TODMIN"},
	{0xdd0b, "CIA2_TODHR"},
	{0xdd0d, "CIA2_ICR"},
	{0xdd0e, "CIA2_CRA"},
	{0xdd0f, "CIA2_CRB"},
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	snapshot := console_object(file, Snapshot)
	return snapshot.sdb if util.precondition(snapshot != nil) else nil
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return console_has_magic(buffer, 0, MAGIC)
}

@(private = "file")
find_machine :: proc "contextless" (file: ^Bin_File) -> (type: Machine_Type, ok: bool) {
	OFFSET :: u64(offset_of(Header, machine))
	// Without a terminator if the name uses all bytes.
	name: [20]u8
	file_size := u64(file.size)
	if OFFSET > file_size || util.rz_buf_read_at(file.buf, OFFSET, &name[0], len(name)) < 0 {
		return
	}
	for candidate in Machine_Type {
		length := len(machines[candidate].name)
		if OFFSET + u64(length) > file_size {
			return
		}
		if libc.strncmp(cstring(&name[0]), machines[candidate].name, c.size_t(length)) == 0 {
			return candidate, true
		}
	}
	libc.fprintf(libc.stderr, "Unsupported machine type\n")
	return
}

@(private = "file")
module_has_name :: proc "contextless" (module: ^Module, name: string) -> bool {
	return string(module.name[:len(name)]) == name
}

@(private = "file")
load :: proc "contextless" (snapshot: ^Snapshot, file: ^Bin_File) -> bool {
	snapshot.type = find_machine(file) or_return
	size := util.rz_buf_size(file.buf)
	for offset := u64(size_of(Header)); offset < size; {
		module: Module
		if !buffer_read_record(file.buf, offset, &module) {
			libc.fprintf(libc.stderr, "Truncated Header\n")
			return false
		}
		data := offset + size_of(Module)
		switch module.major {
		case 0:
			if module_has_name(&module, "C64MEM") || module_has_name(&module, "C128MEM") {
				snapshot.ram = data
			} else if module_has_name(&module, "C64ROM") || module_has_name(&module, "C128ROM") {
				snapshot.rom = data
			}
		case 1:
			if module_has_name(&module, "MAINCPU") {
				snapshot.has_cpu = buffer_read(file.buf, data, &snapshot.main_cpu)
			}
		}
		if module.length == 0 {
			libc.fprintf(libc.stderr, "Malformed VSF module with length 0\n")
			break
		}
		offset += u64(module.length)
	}
	return true
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !check_buffer(file.buf) {
		return false
	}
	snapshot := new_zeroed(Snapshot)
	if snapshot == nil {
		return false
	}
	if !load(snapshot, file) {
		util.free(snapshot)
		return false
	}
	snapshot.sdb = util.sdb_new0()
	util.sdb_ns_set(sdb, "info", snapshot.sdb)
	object.bin_obj = snapshot
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	snapshot := console_object(file, Snapshot)
	if snapshot != nil {
		util.sdb_free(snapshot.sdb)
		util.free(snapshot)
	}
}

@(private = "file")
mem :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	snapshot := console_object(file, Snapshot)
	if snapshot == nil {
		return nil
	}
	result := console_new_memory()
	if result != nil {
		console_add_memory(result, "RAM", 0, int(machines[snapshot.type].ram_size))
	}
	return result
}

@(private = "file")
add_parts :: proc "contextless" (sections: ^util.Pointer_Vector, parts: []Part, offset: u64, permissions: u32) {
	for part in parts {
		console_add_section(
			sections,
			part.name,
			offset + part.offset,
			part.size,
			part.address,
			part.size,
			permissions,
		)
	}
}

// Banks can't be switched, so the ROM comes first to hide the RAM at the same
// addresses. The ROM with the characters is left out.
@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	snapshot := console_object(file, Snapshot)
	if snapshot == nil {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	is_c64 := snapshot.type == .C64
	if snapshot.rom != 0 {
		add_parts(result, c64_roms[:] if is_c64 else c128_roms[:], snapshot.rom, CONSOLE_PERM_RX)
	}
	if snapshot.ram != 0 {
		offset := snapshot.ram + machines[snapshot.type].ram_offset
		add_parts(result, c64_rams[:] if is_c64 else c128_rams[:], offset, CONSOLE_PERM_RWX)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	snapshot := console_object(file, Snapshot)
	if snapshot == nil {
		return nil
	}
	header: Header
	if !buffer_read(file.buf, 0, &header) {
		libc.fprintf(libc.stderr, "Truncated Header\n")
		return nil
	}
	machine := machines[snapshot.type]
	result := console_new_file_info(file, {"Snapshot", machine.description, machine.name, "6502", 8})
	if result == nil || !snapshot.has_cpu {
		return result
	}
	cpu := &snapshot.main_cpu
	util.sdb_num_set(snapshot.sdb, "vsf.reg_a", u64(cpu.a))
	util.sdb_num_set(snapshot.sdb, "vsf.reg_x", u64(cpu.x))
	util.sdb_num_set(snapshot.sdb, "vsf.reg_y", u64(cpu.y))
	util.sdb_num_set(snapshot.sdb, "vsf.reg_sp", u64(cpu.stack_pointer))
	util.sdb_num_set(snapshot.sdb, "vsf.reg_pc", u64(cpu.pc))
	util.sdb_num_set(snapshot.sdb, "vsf.reg_st", u64(cpu.status))
	util.sdb_num_set(snapshot.sdb, "vsf.clock", u64(cpu.clock))
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	snapshot := console_object(file, Snapshot)
	if snapshot == nil {
		return nil
	}
	result := console_new_symbols()
	if result == nil {
		return nil
	}
	offset := snapshot.ram + machines[snapshot.type].ram_offset
	for register, i in registers {
		console_append(
			result,
			Bin_Symbol {
				name = util.rz_str_dup(register.name),
				vaddr = u64(register.address),
				paddr = offset + u64(register.address),
				size = 2,
				ordinal = u32(i),
			},
		)
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	snapshot := console_object(file, Snapshot)
	if snapshot == nil {
		return nil
	}
	return console_new_entry(
		{
			paddr = snapshot.ram + machines[snapshot.type].ram_offset,
			vaddr = u64(snapshot.main_cpu.pc) if snapshot.has_cpu else 0,
		},
	)
}

@(export)
rz_bin_plugin_vsf: Bin_Plugin = {
	name         = "vsf",
	desc         = "VICE snapshot file",
	license      = "LGPL3",
	author       = "riq",
	get_sdb      = get_sdb,
	load_buffer  = load_buffer,
	check_buffer = check_buffer,
	entries      = entries,
	maps         = rz_bin_maps_of_file_sections,
	sections     = sections,
	symbols      = symbols,
	info         = info,
	destroy      = destroy,
	mem          = mem,
}
