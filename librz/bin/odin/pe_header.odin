// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// Formats for the commands of rz_type, they are stored in the database of the file.

@(private = "file")
DOS_HEADER_FORMAT :: "[2]zx2x2x2x2x2x2x2x2x2x2x2x2x2[4]x2x2x2[10]x2x e_magic e_cblp e_cp e_crlc e_cparhdr e_minalloc " +
	"e_maxalloc e_ss e_sp e_csum e_ip e_cs e_lfarlc e_ovno e_res e_oemid e_oeminfo e_res2 e_lfanew"

@(private = "file")
MAGIC_ENUM :: "enum pe_magic { IMAGE_NT_OPTIONAL_HDR32_MAGIC=0x10b, IMAGE_NT_OPTIONAL_HDR64_MAGIC=0x20b, " +
	"IMAGE_ROM_OPTIONAL_HDR_MAGIC=0x107 };"

@(private = "file")
SUBSYSTEM_ENUM :: "enum pe_subsystem { IMAGE_SUBSYSTEM_UNKNOWN=0, IMAGE_SUBSYSTEM_NATIVE=1, " +
	"IMAGE_SUBSYSTEM_WINDOWS_GUI=2,  IMAGE_SUBSYSTEM_WINDOWS_CUI=3, IMAGE_SUBSYSTEM_OS2_CUI=5, " +
	"IMAGE_SUBSYSTEM_POSIX_CUI=7, IMAGE_SUBSYSTEM_WINDOWS_CE_GUI=9,  " +
	"IMAGE_SUBSYSTEM_EFI_APPLICATION=10, IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER=11, " +
	"IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER=12,  IMAGE_SUBSYSTEM_EFI_ROM=13, IMAGE_SUBSYSTEM_XBOX=14, " +
	"IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION=16 };"

@(private = "file")
DLL_CHARACTERISTICS_ENUM :: "enum pe_dllcharacteristics { IMAGE_LIBRARY_PROCESS_INIT=0x0001, " +
	"IMAGE_LIBRARY_PROCESS_TERM=0x0002,  IMAGE_LIBRARY_THREAD_INIT=0x0004, " +
	"IMAGE_LIBRARY_THREAD_TERM=0x0008, IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA=0x0020,  " +
	"IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE=0x0040, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY=0x0080,  " +
	"IMAGE_DLLCHARACTERISTICS_NX_COMPAT=0x0100, " +
	"IMAGE_DLLCHARACTERISTICS_NO_ISOLATION=0x0200,IMAGE_DLLCHARACTERISTICS_NO_SEH=0x0400,  " +
	"IMAGE_DLLCHARACTERISTICS_NO_BIND=0x0800, IMAGE_DLLCHARACTERISTICS_APPCONTAINER=0x1000, " +
	"IMAGE_DLLCHARACTERISTICS_WDM_DRIVER=0x2000,  IMAGE_DLLCHARACTERISTICS_GUARD_CF=0x4000, " +
	"IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE=0x8000};"

@(private = "file")
OPTIONAL_HEADER32_FORMAT :: "[2]Ex1x1x4x4x4x4x4x4x4x4x4x2x2x2x2x2x2x4x4x4x4[2]E[2]Bx4x4x4x4x4x4[16]? (pe_magic)magic " +
	"majorLinkerVersion minorLinkerVersion sizeOfCode sizeOfInitializedData sizeOfUninitializedData " +
	"addressOfEntryPoint baseOfCode baseOfData imageBase sectionAlignment fileAlignment " +
	"majorOperatingSystemVersion minorOperatingSystemVersion majorImageVersion minorImageVersion " +
	"majorSubsystemVersion minorSubsystemVersion win32VersionValue sizeOfImage sizeOfHeaders " +
	"checkSum (pe_subsystem)subsystem (pe_dllcharacteristics)dllCharacteristics sizeOfStackReserve " +
	"sizeOfStackCommit sizeOfHeapReserve sizeOfHeapCommit loaderFlags numberOfRvaAndSizes " +
	"(pe_image_data_directory)dataDirectory"

@(private = "file")
OPTIONAL_HEADER64_FORMAT :: "[2]Ex1x1x4x4x4x4x4x8x4x4x2x2x2x2x2x2x4x4x4x4[2]E[2]Bx8x8x8x8x4x4[16]? (pe_magic)magic " +
	"majorLinkerVersion minorLinkerVersion sizeOfCode sizeOfInitializedData sizeOfUninitializedData " +
	"addressOfEntryPoint baseOfCode imageBase sectionAlignment fileAlignment " +
	"majorOperatingSystemVersion minorOperatingSystemVersion majorImageVersion minorImageVersion " +
	"majorSubsystemVersion minorSubsystemVersion win32VersionValue sizeOfImage sizeOfHeaders " +
	"checkSum (pe_subsystem)subsystem (pe_dllcharacteristics)dllCharacteristics sizeOfStackReserve " +
	"sizeOfStackCommit sizeOfHeapReserve sizeOfHeapCommit loaderFlags numberOfRvaAndSizes " +
	"(pe_image_data_directory)dataDirectory"

@(private = "file")
MACHINE_ENUM :: "enum pe_machine { IMAGE_FILE_MACHINE_I386=0x014c, IMAGE_FILE_MACHINE_IA64=0x0200, " +
	"IMAGE_FILE_MACHINE_AMD64=0x8664 };"

@(private = "file")
CHARACTERISTICS_ENUM :: "enum pe_characteristics {  IMAGE_FILE_RELOCS_STRIPPED=0x0001, " +
	"IMAGE_FILE_EXECUTABLE_IMAGE=0x0002, IMAGE_FILE_LINE_NUMS_STRIPPED=0x0004,  " +
	"IMAGE_FILE_LOCAL_SYMS_STRIPPED=0x0008, IMAGE_FILE_AGGRESIVE_WS_TRIM=0x0010, " +
	"IMAGE_FILE_LARGE_ADDRESS_AWARE=0x0020,  IMAGE_FILE_BYTES_REVERSED_LO=0x0080, " +
	"IMAGE_FILE_32BIT_MACHINE=0x0100, IMAGE_FILE_DEBUG_STRIPPED=0x0200,  " +
	"IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP=0x0400, IMAGE_FILE_NET_RUN_FROM_SWAP=0x0800, " +
	"IMAGE_FILE_SYSTEM=0x1000,  IMAGE_FILE_DLL=0x2000, IMAGE_FILE_UP_SYSTEM_ONLY=0x4000, " +
	"IMAGE_FILE_BYTES_REVERSED_HI=0x8000 };"

@(private = "file")
FILE_HEADER_FORMAT :: "[2]Ex2tx4x4x2[2]B (pe_machine)machine numberOfSections timeDateStamp pointerToSymbolTable " +
	"numberOfSymbols sizeOfOptionalHeader (pe_characteristics)characteristics"

@(private = "file")
store_header_formats :: proc "contextless" (bin: ^Pe_Object($A)) {
	util.sdb_num_set(bin.kv, "pe_dos_header.offset", 0)
	util.sdb_set(bin.kv, "pe_dos_header.format", DOS_HEADER_FORMAT)
	util.sdb_set(bin.kv, "pe_magic.cparse", MAGIC_ENUM)
	util.sdb_set(bin.kv, "pe_subsystem.cparse", SUBSYSTEM_ENUM)
	util.sdb_set(bin.kv, "pe_dllcharacteristics.cparse", DLL_CHARACTERISTICS_ENUM)
	when A == u64 {
		util.sdb_num_set(bin.kv, "pe_nt_image_headers64.offset", bin.nt_header_offset)
		util.sdb_set(
			bin.kv,
			"pe_nt_image_headers64.format",
			"[4]z?? signature (pe_image_file_header)fileHeader (pe_image_optional_header64)optionalHeader",
		)
		util.sdb_set(bin.kv, "pe_image_optional_header64.format", OPTIONAL_HEADER64_FORMAT)
	} else {
		util.sdb_num_set(bin.kv, "pe_nt_image_headers32.offset", bin.nt_header_offset)
		util.sdb_set(
			bin.kv,
			"pe_nt_image_headers32.format",
			"[4]z?? signature (pe_image_file_header)fileHeader (pe_image_optional_header32)optionalHeader",
		)
		util.sdb_set(bin.kv, "pe_image_optional_header32.format", OPTIONAL_HEADER32_FORMAT)
	}
	util.sdb_set(bin.kv, "pe_machine.cparse", MACHINE_ENUM)
	util.sdb_set(bin.kv, "pe_characteristics.cparse", CHARACTERISTICS_ENUM)
	util.sdb_set(bin.kv, "pe_image_file_header.format", FILE_HEADER_FORMAT)
	util.sdb_set(bin.kv, "pe_image_data_directory.format", "x4x4 virtualAddress size")

	timestamp := bin.nt_headers.file_header.time_date_stamp
	util.sdb_num_set(bin.kv, "image_file_header.TimeDateStamp", u64(timestamp))
	util.sdb_set_owned(
		bin.kv,
		"image_file_header.TimeDateStamp_string",
		([^]u8)(util.rz_time_stamp_to_str(timestamp)),
	)
}

pe_init_headers :: proc "contextless" (bin: ^Pe_Object($A)) -> bool {
	bin.dos_header = (^Pe_Dos_Header)(util.calloc(1, size_of(Pe_Dos_Header)))
	if bin.dos_header == nil || !buffer_read_record(bin.b, 0, bin.dos_header) {
		pe_log(.Info, "read (dos header)\n")
		return false
	}
	if bin.dos_header.e_lfanew > u32(bin.size) {
		pe_log(.Info, "Invalid e_lfanew field\n")
		return false
	}
	bin.nt_header_offset = u64(bin.dos_header.e_lfanew)
	bin.nt_headers = (^Pe_Nt_Headers(A))(util.calloc(1, size_of(Pe_Nt_Headers(A))))
	if bin.nt_headers == nil || !buffer_read_record(bin.b, bin.nt_header_offset, bin.nt_headers) {
		pe_log(.Info, "read (nt header)\n")
		return false
	}
	bin.optional_header = &bin.nt_headers.optional_header
	bin.data_directory = &bin.optional_header.data_directory
	if bin.dos_header.e_magic != PE_DOS_SIGNATURE {
		return false
	}
	if bin.nt_headers.signature != PE_NT_SIGNATURE && bin.nt_headers.signature != PE_PHAR_LAP_SIGNATURE {
		return false
	}
	store_header_formats(bin)
	return true
}
