// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Bootimg_Object {
	return (^Bootimg_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [8]u8
	return c.bool(buffer_read(buffer, 0, &magic) && magic == BOOTIMG_MAGIC)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	object := bootimg_new(buffer)
	if object == nil {
		return false
	}
	util.sdb_ns_set(sdb, "info", object.kv)
	bin_object.bin_obj = object
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if file == nil || file.o == nil {
		return
	}
	bootimg_free(object_of(file))
	file.o.bin_obj = nil
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	if file.o == nil || file.o.bin_obj == nil {
		return nil
	}
	return object_of(file).kv
}

@(private = "file")
kernel_address :: proc "contextless" (object: ^Bootimg_Object) -> u64 {
	// Of the tool mkbootimg.
	DEFAULT_ADDRESS :: 0x8000
	if bootimg_is_addressed(object) {
		return u64(object.header.addressed.kernel_addr)
	}
	// The address is in the header of the vendor boot image.
	util.warn_if_reached()
	return DEFAULT_ADDRESS
}

@(private = "file")
ramdisk_address :: proc "contextless" (object: ^Bootimg_Object) -> u64 {
	DEFAULT_ADDRESS :: 0x1000000
	if bootimg_is_addressed(object) {
		return u64(object.header.addressed.ramdisk_addr)
	}
	// The address is in the header of the vendor boot image.
	util.warn_if_reached()
	return DEFAULT_ADDRESS
}

@(private = "file")
page_size :: proc "contextless" (object: ^Bootimg_Object) -> u64 {
	return u64(object.header.addressed.page_size) if bootimg_is_addressed(object) else LOADER_PAGE_SIZE
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return kernel_address(object_of(file))
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if file == nil || file.o == nil || file.o.bin_obj == nil {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("Android Boot Image)")
	result.bclass = util.rz_str_newf("Android Boot Image (v%u)", object_of(file).version)
	result.rclass = util.rz_str_dup("bootimg")
	result.os = util.rz_str_dup("android")
	result.subsystem = util.rz_str_dup("unknown")
	result.machine = util.rz_str_dup("arm")
	result.arch = util.rz_str_dup("arm")
	result.bits = 32
	result.has_va = true
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	return loader_new_entry(page_size(object), kernel_address(object))
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	// Each part starts at a page of its own. The header has the first one.
	Layout :: struct {
		sections:  ^util.Pointer_Vector,
		page_size: u64,
		start:     u64,
	}
	add_part :: proc "contextless" (layout: ^Layout, name: cstring, size: u32, address: u64, perm: u32) {
		page_size := layout.page_size
		size := u64(size)
		vsize := loader_padded_size(size, page_size)
		loader_add_section(layout.sections, name, layout.start, address, size, vsize, perm)
		layout.start += (size + page_size - 1) / page_size * page_size if page_size != 0 else size
	}

	object := object_of(file)
	if object == nil {
		return nil
	}
	layout := Layout {
		sections  = loader_new_sections(),
		page_size = page_size(object),
	}
	if layout.sections == nil {
		return nil
	}
	loader_add_section(layout.sections, "header", 0, 0, u64(object.header_size), layout.page_size, io.PERM_R)
	layout.start = layout.page_size
	if bootimg_is_addressed(object) {
		header := &object.header.addressed
		add_part(&layout, "kernel", header.kernel_size, kernel_address(object), io.PERM_R)
		address := ramdisk_address(object)
		if header.ramdisk_size != 0 {
			add_part(&layout, "ramdisk", header.ramdisk_size, address, io.PERM_RX)
		}
		if header.second_size != 0 {
			add_part(&layout, "second", header.second_size, u64(header.second_addr), io.PERM_RX)
		}
	} else {
		header := &object.header.generic
		add_part(&layout, "kernel", header.kernel_size, kernel_address(object), io.PERM_R)
		address := ramdisk_address(object)
		if header.ramdisk_size != 0 {
			add_part(&layout, "ramdisk", header.ramdisk_size, address, io.PERM_RX)
		}
	}
	return layout.sections
}

@(private = "file")
add_header :: proc "contextless" (root: ^util.Structured_Data, header: ^Bootimg_Header, version: u32) {
	loader_add_bytes(root, "magic", &header.magic)
	loader_add_number(root, "kernel_size", u64(header.kernel_size), .Decimal)
	loader_add_number(root, "kernel_addr", u64(header.kernel_addr), .Hexadecimal)
	loader_add_number(root, "ramdisk_size", u64(header.ramdisk_size), .Decimal)
	loader_add_number(root, "ramdisk_addr", u64(header.ramdisk_addr), .Hexadecimal)
	loader_add_number(root, "second_size", u64(header.second_size), .Decimal)
	loader_add_number(root, "second_addr", u64(header.second_addr), .Hexadecimal)
	loader_add_number(root, "tags_addr", u64(header.tags_addr), .Hexadecimal)
	loader_add_number(root, "page_size", u64(header.page_size), .Decimal)
	loader_add_number(
		root,
		"unused" if version == 0 else "header_version",
		u64(header.header_version),
		.Hexadecimal,
	)
	loader_add_number(root, "os_version", u64(header.os_version), .Hexadecimal)
	loader_add_text(root, "name", &header.name)
	loader_add_text(root, "cmdline", &header.cmdline)
	loader_add_numbers(root, "id", header.id[:])
	loader_add_text(root, "extra_cmdline", &header.extra_cmdline)
	if version >= 1 {
		loader_add_number(root, "recovery_dtbo_acpio_size", u64(header.recovery_dtbo_acpio_size), .Decimal)
		loader_add_number(root, "recovery_dtbo_acpio_offset", header.recovery_dtbo_acpio_offset, .Hexadecimal)
		loader_add_number(root, "header_size", u64(header.header_size), .Decimal)
	}
	if version >= 2 {
		loader_add_number(root, "dtb_size", u64(header.dtb_size), .Decimal)
		loader_add_number(root, "dtb_addr", header.dtb_addr, .Hexadecimal)
	}
}

@(private = "file")
add_generic_header :: proc "contextless" (
	root: ^util.Structured_Data,
	header: ^Bootimg_Generic_Header,
	version: u32,
) {
	loader_add_bytes(root, "magic", &header.magic)
	loader_add_number(root, "kernel_size", u64(header.kernel_size), .Decimal)
	loader_add_number(root, "ramdisk_size", u64(header.ramdisk_size), .Decimal)
	loader_add_number(root, "os_version", u64(header.os_version), .Hexadecimal)
	loader_add_number(root, "header_size", u64(header.header_size), .Decimal)
	loader_add_numbers(root, "reserved", header.reserved[:])
	loader_add_number(root, "header_version", u64(header.header_version), .Decimal)
	loader_add_text(root, "cmdline", &header.cmdline)
	if version >= 4 {
		loader_add_number(root, "signature_size", u64(header.signature_size), .Decimal)
	}
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	object := object_of(file)
	result, root := loader_new_structure("bootimg")
	if result == nil {
		return nil
	}
	if bootimg_is_addressed(object) {
		add_header(root, &object.header.addressed, object.version)
	} else {
		add_generic_header(root, &object.header.generic, object.version)
	}
	return result
}

@(export)
rz_bin_plugin_bootimg: Bin_Plugin = {
	name          = "bootimg",
	desc          = "Android Boot Image",
	license       = "LGPL3",
	author        = "pancake",
	get_sdb       = get_sdb,
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	baddr         = baddr,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	entries       = entries,
	info          = info,
	bin_structure = structure,
}
