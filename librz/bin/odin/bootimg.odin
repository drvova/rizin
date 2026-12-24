// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// Boot images of Android, see
// https://source.android.com/docs/core/architecture/bootloader/boot-image-header
// All numbers are little endian.

BOOTIMG_MAGIC :: [8]u8{'A', 'N', 'D', 'R', 'O', 'I', 'D', '!'}

@(private = "file")
BOOTIMG_LAST_VERSION :: 4

// The header of versions 0 to 2. The members after extra_cmdline were added later and
// are not packed here.
Bootimg_Header :: struct {
	magic:                      [8]u8,
	kernel_size:                u32,
	kernel_addr:                u32,
	ramdisk_size:               u32,
	ramdisk_addr:               u32,
	second_size:                u32,
	second_addr:                u32,
	tags_addr:                  u32,
	page_size:                  u32,
	header_version:             u32, // Unused in version 0, where it has to be 0 too
	os_version:                 u32,
	// The texts are not terminated if they use all bytes.
	name:                       [16]u8,
	cmdline:                    [512]u8,
	id:                         [8]u32,
	extra_cmdline:              [1024]u8,
	// Since version 1
	recovery_dtbo_acpio_size:   u32,
	recovery_dtbo_acpio_offset: u64,
	header_size:                u32,
	// Since version 2
	dtb_size:                   u32,
	dtb_addr:                   u64,
}

// The header of versions 3 and 4. The addresses are in the header of the vendor boot
// image, which is another file.
Bootimg_Generic_Header :: struct {
	magic:          [8]u8,
	kernel_size:    u32,
	ramdisk_size:   u32,
	os_version:     u32,
	header_size:    u32,
	reserved:       [4]u32,
	header_version: u32,
	cmdline:        [1536]u8,
	// Since version 4
	signature_size: u32,
}

// Both headers have the version at the same place.
@(private = "file")
VERSION_OFFSET :: 0x28
#assert(offset_of(Bootimg_Header, header_version) == VERSION_OFFSET)
#assert(offset_of(Bootimg_Generic_Header, header_version) == VERSION_OFFSET)

Bootimg_Object :: struct {
	// The texts of the header and its version.
	kv:          ^util.Sdb,
	version:     u32,
	// The size of the header in the file.
	header_size: u32,
	header:      struct #raw_union {
		addressed: Bootimg_Header,
		generic:   Bootimg_Generic_Header,
	},
}

// Whether the image has addresses and a second boot loader.
bootimg_is_addressed :: #force_inline proc "contextless" (object: ^Bootimg_Object) -> bool {
	return object.version <= 2
}

@(private = "file")
store_text :: proc "contextless" (kv: ^util.Sdb, key: cstring, text: ^[$N]u8) -> bool {
	if text[0] == 0 {
		util.sdb_set(kv, key, "(empty)")
		return true
	}
	terminated := util.rz_str_ndup(&text[0], N)
	if terminated == nil {
		return false
	}
	util.sdb_set(kv, key, terminated)
	util.free(rawptr(terminated))
	return true
}

@(private = "file")
read_header :: proc "contextless" (object: ^Bootimg_Object, cursor: ^Loader_Cursor) -> bool {
	header := &object.header.addressed
	loader_read(cursor, &header.magic) or_return
	loader_read_words(
		cursor,
		&header.kernel_size,
		&header.kernel_addr,
		&header.ramdisk_size,
		&header.ramdisk_addr,
		&header.second_size,
		&header.second_addr,
		&header.tags_addr,
		&header.page_size,
		&header.header_version,
		&header.os_version,
	) or_return
	loader_read(cursor, &header.name) or_return
	loader_read(cursor, &header.cmdline) or_return
	for &number in header.id {
		loader_read(cursor, &number) or_return
	}
	loader_read(cursor, &header.extra_cmdline) or_return
	if object.version >= 1 {
		loader_read(cursor, &header.recovery_dtbo_acpio_size) or_return
		loader_read(cursor, &header.recovery_dtbo_acpio_offset) or_return
		loader_read(cursor, &header.header_size) or_return
	}
	if object.version >= 2 {
		loader_read(cursor, &header.dtb_size) or_return
		loader_read(cursor, &header.dtb_addr) or_return
	}

	store_text(object.kv, "name", &header.name) or_return
	store_text(object.kv, "cmdline", &header.cmdline) or_return
	for number, i in header.id {
		util.sdb_array_insert_num(object.kv, "id", i32(i), u64(number))
	}
	return store_text(object.kv, "extra_cmdline", &header.extra_cmdline)
}

@(private = "file")
read_generic_header :: proc "contextless" (object: ^Bootimg_Object, cursor: ^Loader_Cursor) -> bool {
	header := &object.header.generic
	loader_read(cursor, &header.magic) or_return
	loader_read_words(
		cursor,
		&header.kernel_size,
		&header.ramdisk_size,
		&header.os_version,
		&header.header_size,
		&header.reserved[0],
		&header.reserved[1],
		&header.reserved[2],
		&header.reserved[3],
		&header.header_version,
	) or_return
	loader_read(cursor, &header.cmdline) or_return
	if object.version >= 4 {
		loader_read(cursor, &header.signature_size) or_return
	}
	return store_text(object.kv, "cmdline", &header.cmdline)
}

@(private = "file")
read_image :: proc "contextless" (buffer: ^util.Buffer, object: ^Bootimg_Object) -> bool {
	cursor := Loader_Cursor {
		buffer = buffer,
		offset = VERSION_OFFSET,
	}
	loader_read(&cursor, &object.version) or_return
	object.kv = util.sdb_new0()
	if object.kv == nil {
		return false
	}
	util.sdb_num_set(object.kv, "header_version", u64(object.version))
	if object.version > BOOTIMG_LAST_VERSION {
		util.rz_log(
			"bootimg_parse",
			#file,
			#line,
			.Error,
			nil,
			"bootimg: unsupported version v%u\n",
			object.version,
		)
		return false
	}
	cursor.offset = 0
	if bootimg_is_addressed(object) {
		read_header(object, &cursor) or_return
	} else {
		read_generic_header(object, &cursor) or_return
	}
	object.header_size = u32(cursor.offset)
	return true
}

// Load an image. The result has to be released with bootimg_free(). Returns nil if the
// header is truncated or has an unknown version.
bootimg_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Bootimg_Object {
	object := new_zeroed(Bootimg_Object)
	if object == nil {
		return nil
	}
	if !read_image(buffer, object) {
		bootimg_free(object)
		return nil
	}
	return object
}

bootimg_free :: proc "contextless" (object: ^Bootimg_Object) {
	if object == nil {
		return
	}
	util.sdb_free(object.kv)
	util.free(object)
}
