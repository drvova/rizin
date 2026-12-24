// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Boot loaders of Qualcomm, and the signature segments of their firmware (MDT). There are
// several versions of MBN, only the bundle for secure boot is known here:
// https://www.qualcomm.com/content/dam/qcomm-martech/dm-assets/documents/secure-boot-and-image-authentication-version_final.pdf
// https://github.com/openpst/libopenpst/blob/master/include/qualcomm/mbn.h
package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

// The bundle for secure boot.
@(private = "file")
SUPPORTED_VERSION :: 3
@(private = "file")
LOWEST_ADDRESS :: 0x100
// Signatures and certificates are smaller.
@(private = "file")
SIGNATURE_SIZE_LIMIT :: 0xf0000

Mbn_Header :: struct {
	image_id:            u32,
	version:             u32,
	// Offset of the image from the end of the header.
	paddr:               u32,
	vaddr:               u32,
	// Size of the complete image.
	psize:               u32,
	code_size:           u32,
	signature_address:   u32,
	signature_size:      u32,
	certificate_address: u32,
	certificate_size:    u32,
}
#assert(size_of(Mbn_Header) == 40)

// Indexed by image_id.
@(rodata, private = "file")
image_names := [?]cstring {
	"kMbnImageNone",
	"kMbnImageOemSbl",
	"kMbnImageAmss",
	"kMbnImageOcbl",
	"kMbnImageHash",
	"kMbnImageAppbl",
	"kMbnImageApps",
	"kMbnImageHostDl",
	"kMbnImageDsp1",
	"kMbnImageFsbl",
	"kMbnImageDbl",
	"kMbnImageOsbl",
	"kMbnImageDsp2",
	"kMbnImageEhostdl",
	"kMbnImageNandprg",
	"kMbnImageNorprg",
	"kMbnImageRamfs1",
	"kMbnImageRamfs2",
	"kMbnImageAdspQ5",
	"kMbnImageAppsKernel",
	"kMbnImageBackupRamfs",
	"kMbnImageSbl1",
	"kMbnImageSbl2",
	"kMbnImageRpm",
	"kMbnImageSbl3",
	"kMbnImageTz",
	"kMbnImageSsdKeys",
	"kMbnImageGen",
	"kMbnImageDsp3",
	"kMbnImageAcdb",
	"kMbnImageWdt",
	"kMbnImageMba",
}

@(rodata, private = "file")
members := [?]Dump_Member {
	{"version", offset_of(Mbn_Header, version), 4, true},
	{"paddr", offset_of(Mbn_Header, paddr), 4, true},
	{"vaddr", offset_of(Mbn_Header, vaddr), 4, true},
	{"psize", offset_of(Mbn_Header, psize), 4, true},
	{"code_pa", offset_of(Mbn_Header, code_size), 4, true},
	{"sign_va", offset_of(Mbn_Header, signature_address), 4, true},
	{"sign_sz", offset_of(Mbn_Header, signature_size), 4, true},
	{"cert_va", offset_of(Mbn_Header, certificate_address), 4, true},
	{"cert_sz", offset_of(Mbn_Header, certificate_size), 4, true},
}

// Returns nil if the buffer is too short. The result is released with free().
mbn_new_header :: proc "contextless" (buffer: ^util.Buffer) -> ^Mbn_Header {
	header := (^Mbn_Header)(util.calloc(1, size_of(Mbn_Header)))
	if header == nil || !buffer_read_record(buffer, 0, header) {
		util.free(header)
		return nil
	}
	return header
}

mbn_new_structure :: proc "contextless" (header: ^Mbn_Header) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	output := util.rz_structured_data_map_add_map(root, "mbn")
	image := util.rz_structured_data_map_add_map(output, "image") if output != nil else nil
	if image == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	name: cstring = image_names[header.image_id] if header.image_id < len(image_names) else "unknown"
	util.rz_structured_data_map_add_string(image, "name", name)
	util.rz_structured_data_map_add_unsigned(image, "id", u64(header.image_id), true)
	dump_add_members(output, header, members[:])
	return root
}

@(private = "file")
header_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Mbn_Header {
	return (^Mbn_Header)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	header: Mbn_Header
	if !util.precondition(buffer != nil) || !buffer_read_record(buffer, 0, &header) {
		return false
	}
	// The other values belong to images for NAND memory.
	return(
		header.version == SUPPORTED_VERSION &&
		header.paddr == 0 &&
		header.vaddr >= LOWEST_ADDRESS &&
		header.psize <= size_of(Mbn_Header) &&
		header.certificate_address >= header.vaddr &&
		header.certificate_size < SIGNATURE_SIZE_LIMIT &&
		header.signature_address >= header.vaddr &&
		header.signature_size < SIGNATURE_SIZE_LIMIT &&
		header.image_id != 0 &&
		header.image_id < len(image_names) \
	)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	header := mbn_new_header(buffer)
	if header == nil {
		return false
	}
	object.bin_obj = header
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	util.free(file.o.bin_obj)
}

@(private = "file")
size :: proc "c" (file: ^Bin_File) -> u64 {
	return size_of(Mbn_Header) + u64(header_of(file).psize)
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return u64(header_of(file).vaddr)
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := header_of(file)
	result := util.rz_pvector_new(util.free)
	if result != nil {
		// The addresses have 32 bits.
		offset := size_of(Mbn_Header) + header.code_size
		dump_append(result, Bin_Addr{paddr = u64(offset), vaddr = u64(offset + header.vaddr)})
	}
	return result
}

@(private = "file")
add_section :: proc "contextless" (sections: ^util.Pointer_Vector, name: cstring, paddr, vaddr, size, permissions: u32) {
	dump_append(
		sections,
		Bin_Section {
			name = util.rz_str_dup(name),
			size = u64(size),
			vsize = u64(size),
			paddr = u64(paddr),
			vaddr = u64(vaddr),
			perm = permissions,
			has_strings = true,
		},
	)
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header := header_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if result == nil {
		return nil
	}
	base := header.vaddr
	add_section(result, "text", header.paddr + size_of(Mbn_Header), base, header.psize, io.PERM_R | io.PERM_X)
	add_section(
		result,
		"sign",
		header.signature_address - base,
		header.signature_address,
		header.signature_size,
		io.PERM_R,
	)
	if header.certificate_size != 0 && header.certificate_address > base {
		add_section(
			result,
			"cert",
			header.certificate_address - base,
			header.certificate_address,
			header.certificate_size,
			io.PERM_R,
		)
	}
	return result
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	// Code gives many short strings.
	MIN_LENGTH :: 10
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	options.mode = .Read_Only_Sections
	options.min_length = MIN_LENGTH
	return rz_bin_file_strings(file, &options)
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("bootloader")
	result.rclass = util.rz_str_dup("mbn")
	result.os = util.rz_str_dup("MBN")
	result.arch = util.rz_str_dup("arm")
	result.machine = util.rz_str_dup("arm")
	result.subsystem = util.rz_str_dup("mbn")
	result.type = util.rz_str_dup("sbl")
	result.bits = 16
	result.has_va = true
	result.is_encrypted = true
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	return mbn_new_structure(header_of(file))
}

@(export)
rz_bin_plugin_mbn: Bin_Plugin = {
	name          = "mbn",
	desc          = "MBN/SBL bootloader binary",
	license       = "LGPL3",
	author        = "pancake",
	load_buffer   = load_buffer,
	destroy       = destroy,
	bin_structure = structure,
	size          = size,
	check_buffer  = check_buffer,
	baddr         = baddr,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	strings       = strings,
	info          = info,
}
