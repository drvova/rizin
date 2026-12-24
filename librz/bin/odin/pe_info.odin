// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

PE_MAGIC_PE32 :: 0x10b
PE_MAGIC_PE32_PLUS :: 0x20b

@(private = "file")
SUBSYSTEM_NATIVE :: 1
@(private = "file")
SUBSYSTEM_WINDOWS_GUI :: 2
@(private = "file")
SUBSYSTEM_WINDOWS_CUI :: 3
@(private = "file")
SUBSYSTEM_POSIX_CUI :: 7
@(private = "file")
SUBSYSTEM_WINDOWS_CE_GUI :: 9
@(private = "file")
SUBSYSTEM_EFI_APPLICATION :: 10
@(private = "file")
SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER :: 11
@(private = "file")
SUBSYSTEM_EFI_RUNTIME_DRIVER :: 12
@(private = "file")
SUBSYSTEM_EFI_ROM :: 13
@(private = "file")
SUBSYSTEM_XBOX :: 14

// The procedures below which return a cstring return static text or nil, which can
// be passed to rz_str_dup(). All need an object with headers.

pe_machine_name :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	switch bin.nt_headers.file_header.machine {
	case PE_MACHINE_ALPHA:
		return "Alpha"
	case PE_MACHINE_ALPHA64:
		return "Alpha 64"
	case PE_MACHINE_AM33:
		return "AM33"
	case PE_MACHINE_AMD64:
		return "AMD 64"
	case PE_MACHINE_ARM:
		return "ARM"
	case PE_MACHINE_ARMNT:
		return "ARM Thumb-2"
	case PE_MACHINE_ARM64:
		return "ARM64"
	case PE_MACHINE_CEE:
		return "CEE"
	case PE_MACHINE_CEF:
		return "CEF"
	case PE_MACHINE_EBC:
		return "EBC"
	case PE_MACHINE_I386:
		return "i386"
	case PE_MACHINE_IA64:
		return "ia64"
	case PE_MACHINE_M32R:
		return "M32R"
	case PE_MACHINE_M68K:
		return "M68K"
	case PE_MACHINE_MIPS16:
		return "Mips 16"
	case PE_MACHINE_MIPSFPU:
		return "Mips FPU"
	case PE_MACHINE_MIPSFPU16:
		return "Mips FPU 16"
	case PE_MACHINE_POWERPC:
		return "PowerPC"
	case PE_MACHINE_POWERPCFP:
		return "PowerPC FP"
	case PE_MACHINE_POWERPCBE:
		return "PowerPC BE"
	case PE_MACHINE_R10000:
		return "R10000"
	case PE_MACHINE_R3000:
		return "R3000"
	case PE_MACHINE_R4000:
		return "R4000"
	case PE_MACHINE_SH3:
		return "SH3"
	case PE_MACHINE_SH3DSP:
		return "SH3DSP"
	case PE_MACHINE_SH3E:
		return "SH3E"
	case PE_MACHINE_SH4:
		return "SH4"
	case PE_MACHINE_SH5:
		return "SH5"
	case PE_MACHINE_THUMB:
		return "Thumb"
	case PE_MACHINE_TRICORE:
		return "Tricore"
	case PE_MACHINE_WCEMIPSV2:
		return "WCE Mips V2"
	case PE_MACHINE_RISCV32:
		return "RISC-V 32-bit"
	case PE_MACHINE_RISCV64:
		return "RISC-V 64-bit"
	case PE_MACHINE_RISCV128:
		return "RISC-V 128-bit"
	}
	return "unknown"
}

// Nil if the architecture alone is enough.
pe_cpu :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	switch bin.nt_headers.file_header.machine {
	case PE_MACHINE_MIPS16, PE_MACHINE_MIPSFPU16:
		return "mips16"
	case PE_MACHINE_MIPSFPU, PE_MACHINE_WCEMIPSV2:
		return "mips2"
	case PE_MACHINE_R10000:
		return "r10000"
	case PE_MACHINE_R3000:
		return "r3000"
	case PE_MACHINE_R4000:
		return "r4000"
	}
	return nil
}

pe_arch :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	switch bin.nt_headers.file_header.machine {
	case PE_MACHINE_ALPHA, PE_MACHINE_ALPHA64:
		return "alpha"
	case PE_MACHINE_ARM, PE_MACHINE_ARMNT, PE_MACHINE_THUMB, PE_MACHINE_ARM64:
		return "arm"
	case PE_MACHINE_M68K:
		return "m68k"
	case PE_MACHINE_MIPS16,
	     PE_MACHINE_MIPSFPU,
	     PE_MACHINE_MIPSFPU16,
	     PE_MACHINE_WCEMIPSV2,
	     PE_MACHINE_R10000,
	     PE_MACHINE_R3000,
	     PE_MACHINE_R4000:
		return "mips"
	case PE_MACHINE_POWERPC, PE_MACHINE_POWERPCFP, PE_MACHINE_POWERPCBE:
		return "ppc"
	case PE_MACHINE_EBC:
		return "ebc"
	case PE_MACHINE_RISCV32, PE_MACHINE_RISCV64, PE_MACHINE_RISCV128:
		return "riscv"
	}
	return "x86"
}

pe_operating_system :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	switch bin.nt_headers.optional_header.subsystem {
	case SUBSYSTEM_NATIVE:
		return "native"
	case SUBSYSTEM_POSIX_CUI:
		return "posix"
	case SUBSYSTEM_EFI_APPLICATION,
	     SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
	     SUBSYSTEM_EFI_RUNTIME_DRIVER,
	     SUBSYSTEM_EFI_ROM:
		return "efi"
	case SUBSYSTEM_XBOX:
		return "xbox"
	}
	return "windows"
}

pe_subsystem_name :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	switch bin.nt_headers.optional_header.subsystem {
	case SUBSYSTEM_NATIVE:
		return "Native"
	case SUBSYSTEM_WINDOWS_GUI:
		return "Windows GUI"
	case SUBSYSTEM_WINDOWS_CUI:
		return "Windows CUI"
	case SUBSYSTEM_POSIX_CUI:
		return "POSIX CUI"
	case SUBSYSTEM_WINDOWS_CE_GUI:
		return "Windows CE GUI"
	case SUBSYSTEM_EFI_APPLICATION:
		return "EFI Application"
	case SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:
		return "EFI Boot Service Driver"
	case SUBSYSTEM_EFI_RUNTIME_DRIVER:
		return "EFI Runtime Driver"
	case SUBSYSTEM_EFI_ROM:
		return "EFI ROM"
	case SUBSYSTEM_XBOX:
		return "XBOX"
	}
	return "Unknown"
}

pe_class_name :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	switch bin.nt_headers.optional_header.magic {
	case PE_MAGIC_PE32:
		return "PE32"
	case PE_MAGIC_PE32_PLUS:
		return "PE32+"
	}
	return "Unknown"
}

pe_is_arm :: proc "contextless" (bin: ^Pe_Object($A)) -> bool {
	switch bin.nt_headers.file_header.machine {
	case PE_MACHINE_ARM, PE_MACHINE_ARM64, PE_MACHINE_ARMNT, PE_MACHINE_THUMB:
		return true
	}
	return false
}

@(private = "file")
starts_with_thumb :: proc "contextless" (bin: ^Pe_Object($A)) -> bool {
	return bin.nt_headers.optional_header.address_of_entry_point & 1 != 0
}

pe_calling_convention :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	is_arm := pe_is_arm(bin)
	if is_arm && starts_with_thumb(bin) {
		return "arm16"
	}
	switch bin.nt_headers.optional_header.magic {
	case PE_MAGIC_PE32:
		return "arm32" if is_arm else "cdecl"
	case PE_MAGIC_PE32_PLUS:
		return "arm64" if is_arm else "ms"
	}
	return nil
}

pe_bits :: proc "contextless" (bin: ^Pe_Object($A)) -> c.int {
	switch bin.nt_headers.file_header.machine {
	case PE_MACHINE_ARM:
		return 16 if starts_with_thumb(bin) else 32
	case PE_MACHINE_ARMNT, PE_MACHINE_THUMB:
		return 16
	case PE_MACHINE_ARM64, PE_MACHINE_R10000, PE_MACHINE_R4000:
		return 64
	case PE_MACHINE_MIPS16, PE_MACHINE_MIPSFPU, PE_MACHINE_MIPSFPU16, PE_MACHINE_WCEMIPSV2, PE_MACHINE_R3000:
		return 32
	}
	return 64 if bin.nt_headers.optional_header.magic == PE_MAGIC_PE32_PLUS else 32
}

// Not 0 for big endian files, the value of the flag in the header or 1.
pe_big_endian_flag :: proc "contextless" (bin: ^Pe_Object($A)) -> c.int {
	switch bin.nt_headers.file_header.machine {
	case PE_MACHINE_I386, PE_MACHINE_AMD64:
		return 0
	case PE_MACHINE_POWERPCBE:
		return 1
	}
	return c.int(bin.nt_headers.file_header.characteristics & PE_FILE_BYTES_REVERSED_HI)
}

// Files without a complete directory of the newest version have no canary.
pe_has_canary :: proc "contextless" (bin: ^Pe_Object($A)) -> bool {
	address := bin.data_directory[.Load_Config].virtual_address
	config: Pe_Load_Config_Directory(A)
	return(
		address != 0 &&
		buffer_read_record(bin.b, u64(pe_rva_to_paddr(bin, A(address))), &config) &&
		config.security_cookie != 0 \
	)
}

@(private = "file")
Checksum :: struct {
	sum:        u64,
	big_endian: bool,
}

// Hot path: the whole file is added when its information is loaded. The sum of all
// words can not overflow 64 bits.
@(private = "file")
add_to_checksum :: proc "c" (data: [^]u8, length: u64, user: rawptr) -> u64 {
	checksum := (^Checksum)(user)
	words := ([^]u32)(data)[:length / size_of(u32)]
	sum: u64
	if checksum.big_endian {
		for &word in words {
			sum += u64(pe_byte_order(intrinsics.unaligned_load(&word), true))
		}
	} else {
		for &word in words {
			sum += u64(intrinsics.unaligned_load(&word))
		}
	}
	for i in u64(len(words)) * size_of(u32) ..< length {
		sum += u64(data[i]) << (i % size_of(u32) * 8)
	}
	checksum.sum += sum
	return length
}

// Returns the checksum which the optional header should have, 0 if it is not
// completely in the file.
pe_actual_checksum :: proc "contextless" (bin: ^Pe_Object($A)) -> c.int {
	FIELD_OFFSET :: u64(offset_of(Pe_Nt_Headers(A), optional_header)) + u64(offset_of(Pe_Optional_Header(A), check_sum))
	field := bin.nt_header_offset + FIELD_OFFSET
	field_end := field + size_of(u32)
	if bin.nt_header_offset == 0 || field_end > bin.size {
		return 0
	}
	checksum := Checksum {
		big_endian = bin.big_endian != 0,
	}
	util.rz_buf_fwd_scan(bin.b, 0, field, add_to_checksum, &checksum)
	util.rz_buf_fwd_scan(bin.b, field_end, bin.size - field_end, add_to_checksum, &checksum)
	// The sum of the 16 bit words with the carries added again
	sum := checksum.sum
	for sum > 0xffff {
		sum = sum & 0xffff + sum >> 16
	}
	return c.int(sum + bin.size)
}
