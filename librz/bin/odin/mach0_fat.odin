// SPDX-FileCopyrightText: 2010-2013 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Fat files have a Mach-O file, called slice, for each architecture. The header
// is always big endian.

@(private = "file")
parse_archs :: proc "contextless" (object: ^Mach0_Fat_Object) -> bool {
	source := Mach0_Source{object.b, true}
	offset := u64(0)
	if !mach0_read_words(source, &offset, &object.hdr) {
		log_error("fatmach0: cannot read fat_header\n", "bin_fatmach0_init")
		return false
	}
	object.nfat_arch = object.hdr.nfat_arch
	if offset + u64(object.nfat_arch) * size_of(Mach0_Fat_Arch) > object.size {
		return false
	}
	if object.hdr.magic != u32(Mach0_Magic.Fat) || object.nfat_arch == 0 {
		log_error("fatmach0: invalid FAT_MAGIC\n", "bin_fatmach0_init")
		return false
	}
	object.archs = ([^]Mach0_Fat_Arch)(util.calloc(uint(object.nfat_arch), size_of(Mach0_Fat_Arch)))
	if object.archs == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"fatmach0: cannot allocate %u fat_arch entries\n",
			object.nfat_arch,
		)
		return false
	}
	for &arch in object.archs[:object.nfat_arch] {
		if !mach0_read_words(source, &offset, &arch) {
			log_error("fatmach0: cannot read fat_arch\n", "bin_fatmach0_init")
			util.free(object.archs)
			object.archs = nil
			return false
		}
		arch.align = max(arch.align, 1)
	}
	return true
}

// Parses the headers of the object, whose buffer and size are set. Frees it on
// error.
@(private = "file")
parse_or_free :: proc "contextless" (object: ^Mach0_Fat_Object) -> ^Mach0_Fat_Object {
	if object.b == nil || !parse_archs(object) {
		fatmach0_free(object)
		return nil
	}
	return object
}

@(private = "file")
new_object :: #force_inline proc "contextless" () -> ^Mach0_Fat_Object {
	return (^Mach0_Fat_Object)(util.calloc(1, size_of(Mach0_Fat_Object)))
}

// Returns the slice with the index, nil if it is empty or not in the file.
// count is optional and gets the number of slices.
@(export)
fatmach0_extract :: proc "c" (object: ^Mach0_Fat_Object, index: c.int, count: ^c.int) -> ^Mach0_Fat_Slice {
	if object == nil || object.archs == nil || index < 0 || u32(index) >= object.nfat_arch {
		return nil
	}
	arch := &object.archs[index]
	if u64(arch.offset) > object.size || u64(arch.size) > object.size - u64(arch.offset) {
		return nil
	}
	if count != nil {
		count^ = c.int(min(object.nfat_arch, u32(max(c.int))))
	}
	if arch.size == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"fatmach0: skipping corrupted sub-bin %d (size %u)\n",
			index,
			arch.size,
		)
		return nil
	}
	slice := (^Mach0_Fat_Slice)(util.calloc(1, size_of(Mach0_Fat_Slice)))
	if slice == nil {
		return nil
	}
	slice.size = arch.size
	slice.offset = arch.offset
	slice.b = util.rz_buf_new_slice(object.b, u64(slice.offset), u64(slice.size))
	if slice.b == nil {
		util.free(slice)
		return nil
	}
	return slice
}

@(export)
fatmach0_free :: proc "c" (object: ^Mach0_Fat_Object) {
	if object == nil {
		return
	}
	util.free(object.archs)
	util.rz_buf_free(object.b)
	util.free(object)
}

// The object borrows the path.
@(export)
fatmach0_new :: proc "c" (file: cstring) -> ^Mach0_Fat_Object {
	if !util.precondition(file != nil) {
		return nil
	}
	object := new_object()
	if object == nil {
		return nil
	}
	object.file = file
	size: c.size_t
	content := util.rz_file_slurp(file, &size)
	if content == nil {
		fatmach0_free(object)
		return nil
	}
	object.size = u64(size)
	object.b = util.rz_buf_new_with_pointers(content, object.size, true)
	if object.b == nil {
		util.free(content)
	}
	return parse_or_free(object)
}

@(export)
fatmach0_from_buffer_new :: proc "c" (buffer: ^util.Buffer) -> ^Mach0_Fat_Object {
	if !util.precondition(buffer != nil) {
		return nil
	}
	object := new_object()
	if object == nil {
		return nil
	}
	object.b = util.rz_buf_ref(buffer)
	object.size = util.rz_buf_size(object.b)
	return parse_or_free(object)
}

// The object has a copy of the data.
@(export)
fatmach0_from_bytes_new :: proc "c" (data: [^]u8, size: u64) -> ^Mach0_Fat_Object {
	if data == nil {
		return nil
	}
	object := new_object()
	if object == nil {
		return nil
	}
	object.b = util.rz_buf_new_with_bytes(data, size)
	object.size = size
	return parse_or_free(object)
}
