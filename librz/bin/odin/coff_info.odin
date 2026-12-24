// SPDX-FileCopyrightText: 2019-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2014-2019 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
Platform :: struct {
	// COFF_FILE_MACHINE_* or COFF_FILE_TARGET_TI_* in coff_specs.h.
	id:      u16,
	bits:    u8,
	// The next three are nil if they are unknown.
	machine: cstring,
	arch:    cstring,
	cpu:     cstring,
}

// The magic numbers of the files which are supported, except those of TI.
@(rodata, private = "file")
machines := [?]Platform {
	{COFF_MACHINE_I386, 32, "i386", "x86", nil},
	{COFF_MACHINE_AMD64, 64, "amd64", "x86", nil},
	{0x0184, 32, "alpha", nil, "alpha"},
	{0x0284, 64, "alpha", nil, "alpha"},
	// Matsushita AM33
	{0x01d3, 32, "am33", nil, "am33"},
	{0x01c0, 32, "arm", "arm", nil},
	// Thumb
	{0x01c2, 16, "arm", "arm", nil},
	{COFF_MACHINE_ARMNT, 32, "arm", "arm", nil},
	{COFF_MACHINE_ARM64, 64, "arm", "arm", nil},
	{0x0ebc, 32, "ebc", "ebc", nil},
	// i386 of PTX and AIX
	{0x0154, 32, "i386", "x86", nil},
	{0x0175, 32, "i386", "x86", nil},
	{0x0200, 64, "ia64", "x86", nil},
	{0x9041, 32, "m32r", "m32r", nil},
	{0x0266, 32, "mips", "mips", "mips16"},
	{0x0366, 32, "mips", "mips", "mips32"},
	{0x0466, 32, "mips", "mips", "mips16"},
	{0x0169, 32, "mips", "mips", "mips32"},
	{0x0162, 32, "MIPS R3000", "mips", "r3000"},
	{0x0166, 32, "MIPS R4000", "mips", "r4000"},
	{0x0168, 32, "MIPS R10000", "mips", "r10000"},
	{0x017a, 32, "amd29k", "amd29k", "29000"},
	{0x017b, 32, "amd29k", "amd29k", "29000"},
	{0x01f0, 32, "ppc", "ppc", nil},
	{0x01f1, 32, "ppc", "ppc", nil},
	{0x01a2, 32, "sh", "sh", nil},
	{0x01a3, 32, "sh", "sh", nil},
	{0x01a6, 32, "sh", "sh", nil},
	{0x01a8, 32, "sh", "sh", nil},
	{COFF_MACHINE_H8300, 16, "H8300", "h8300", nil},
	{COFF_MACHINE_H8500, 16, "H8500", "h8500", nil},
	{0x0268, 32, "m68k", "m68k", nil},
	// Apple A/UX
	{0x0150, 32, "m68k", "m68k", nil},
	{0x1236, 32, "pic30", "pic", nil},
	// i960 with text that is only readable, and with text that is also writable
	{0x0160, 32, "i960", "x86", nil},
	{0x0161, 32, "i960", "x86", nil},
	{0x00db, 8, "MIL-STD-1750A", "milstd1750", nil},
	// RISC-V with 32, 64 and 128 bits
	{0x5032, 0, nil, nil, nil},
	{0x5064, 0, nil, nil, nil},
	{0x5128, 0, nil, nil, nil},
}

@(rodata, private = "file")
ti_targets := [?]Platform {
	// Has the disassembler of the C2x because the assemblers share the identifier.
	{COFF_TARGET_C1X_C2X_C5X, 16, "TMS320C1x/C2x/C5x", "tms320", "c2x"},
	// There is no disassembler for this family, the C64x is the closest one.
	{0x0093, 32, "TMS320C3x/4x", "tms320", "c64x"},
	// This has the core of an ARM7TDMI.
	{0x0097, 32, "TMS470", "arm", "arm"},
	{COFF_TARGET_C5400, 32, "TMS320C5400", "tms320", "c54x"},
	{COFF_TARGET_C6000, 32, "TMS320C6000", "tms320", "c64x"},
	{0x009c, 32, "TMS320C5500", "tms320", "c55x"},
	{COFF_TARGET_C2800, 32, "TMS320C2800", "tms320", "c28x"},
	{0x00a0, 16, "MSP430", "msp430", "msp430"},
	{0x00a1, 32, "TMS320C5500+", "tms320", "c55x+"},
}

@(private = "file")
find_platform :: proc "contextless" (platforms: []Platform, id: u16) -> ^Platform {
	for &platform in platforms {
		if platform.id == id {
			return &platform
		}
	}
	return nil
}

@(private = "file")
is_ti_magic :: #force_inline proc "contextless" (magic: u16) -> bool {
	return magic == COFF_MACHINE_TI_1 || magic == COFF_MACHINE_TI_2 || magic == COFF_TARGET_C1X_C2X_C5X
}

coff_is_known_magic :: proc "contextless" (magic: u16) -> bool {
	return is_ti_magic(magic) || find_platform(machines[:], magic) != nil
}

@(private = "file")
debug_info :: proc "contextless" (flags: u16) -> (info: u64) {
	if flags & (COFF_FLAG_RELOCS_STRIPPED | COFF_FLAG_LINES_STRIPPED | COFF_FLAG_LOCAL_SYMBOLS_STRIPPED) != 0 {
		return BIN_DBG_STRIPPED
	}
	info = BIN_DBG_RELOCS | BIN_DBG_LINENUMS
	if flags & COFF_FLAG_EXECUTABLE == 0 {
		info |= BIN_DBG_SYMS
	}
	return
}

coff_new_info :: proc "contextless" (object: ^Coff_Object, file_name: cstring) -> ^Bin_Info {
	info := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if info == nil {
		return nil
	}
	info.file = util.rz_str_dup(file_name)
	info.rclass = util.rz_str_dup("coff")
	info.bclass = util.rz_str_dup("coff")
	info.type = util.rz_str_dup("COFF (Executable file)")
	info.os = util.rz_str_dup("any")
	info.subsystem = util.rz_str_dup("any")
	info.big_endian = object.big_endian
	info.has_va = true
	info.dbg_info = debug_info(object.header.flags)

	is_ti := is_ti_magic(object.header.magic)
	id := object.target if is_ti else object.header.magic
	platform := find_platform(ti_targets[:] if is_ti else machines[:], id)
	if platform == nil || platform.machine == nil {
		info.machine = util.rz_str_newf("unknown TI 0x%08x" if is_ti else "unknown 0x%08x", c.uint(id))
		return info
	}
	info.machine = util.rz_str_dup(platform.machine)
	info.arch = util.rz_str_dup(platform.arch)
	info.cpu = util.rz_str_dup(platform.cpu)
	info.bits = c.int(platform.bits)
	return info
}

@(private = "file")
Flag :: struct {
	value: u32,
	mask:  u32,
	name:  cstring,
}

@(private = "file")
ALIGNMENT_MASK :: 0x00f00000

// COFF_SCN_* in coff_specs.h.
@(rodata, private = "file")
section_flags := [?]Flag {
	{0x00000008, 0x00000008, "TYPE_NO_PAD"},
	{0x00000020, 0x00000020, "CNT_CODE"},
	{0x00000040, 0x00000040, "CNT_INIT_DATA"},
	{0x00000080, 0x00000080, "CNT_UNIN_DATA"},
	{0x00000100, 0x00000100, "LNK_OTHER"},
	{0x00000200, 0x00000200, "LNK_INFO"},
	{0x00000800, 0x00000800, "LNK_REMOVE"},
	{0x00001000, 0x00001000, "LNK_COMDAT"},
	{0x00008000, 0x00008000, "GPREL"},
	{0x00010000, 0x00010000, "MEM_PURGEABLE"},
	{0x00020000, 0x00020000, "MEM_16BIT"},
	{0x00040000, 0x00040000, "MEM_LOCKED"},
	{0x00080000, 0x00080000, "MEM_PRELOAD"},
	{0x00100000, ALIGNMENT_MASK, "ALIGN_1BYTES"},
	{0x00200000, ALIGNMENT_MASK, "ALIGN_2BYTES"},
	{0x00300000, ALIGNMENT_MASK, "ALIGN_4BYTES"},
	{0x00400000, ALIGNMENT_MASK, "ALIGN_8BYTES"},
	{0x00500000, ALIGNMENT_MASK, "ALIGN_16BYTES"},
	{0x00600000, ALIGNMENT_MASK, "ALIGN_32BYTES"},
	{0x00700000, ALIGNMENT_MASK, "ALIGN_64BYTES"},
	{0x00800000, ALIGNMENT_MASK, "ALIGN_128BYTES"},
	{0x00900000, ALIGNMENT_MASK, "ALIGN_256BYTES"},
	{0x00a00000, ALIGNMENT_MASK, "ALIGN_512BYTES"},
	{0x00b00000, ALIGNMENT_MASK, "ALIGN_1024BYTES"},
	{0x00c00000, ALIGNMENT_MASK, "ALIGN_2048BYTES"},
	{0x00d00000, ALIGNMENT_MASK, "ALIGN_4096BYTES"},
	{0x00e00000, ALIGNMENT_MASK, "ALIGN_8192BYTES"},
	{0x01000000, 0x01000000, "LNK_NRELOC_OVFL"},
	{0x02000000, 0x02000000, "MEM_DISCARDABLE"},
	{0x04000000, 0x04000000, "MEM_NOT_CACHED"},
	{0x08000000, 0x08000000, "MEM_NOT_PAGED"},
}

// Returns a list of borrowed names.
coff_new_flag_names :: proc "contextless" (flags: u64) -> ^util.List {
	names := util.rz_list_new()
	if names == nil {
		return nil
	}
	for &flag in section_flags {
		if u32(flags) & flag.mask == flag.value {
			util.rz_list_append(names, rawptr(flag.name))
		}
	}
	if flags & COFF_SECTION_READ == 0 {
		name: cstring = "MEM_NO_READ"
		util.rz_list_append(names, rawptr(name))
	}
	return names
}
