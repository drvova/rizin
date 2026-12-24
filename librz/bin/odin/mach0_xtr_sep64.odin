// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The plugin for the firmware of the Secure Enclave Processor. It consists of a
// boot code, the kernel, the init process and the apps. All but the boot code
// are Mach-O files whose text and data are not next to each other.

// The word at this offset is the offset of the header.
@(private = "file")
HEADER_POINTER :: 1029 * 4
// Real images have a few dozens.
@(private = "file")
MAX_APPS :: 0xffff
// Each file needs this many bytes from its address to the end of the image.
@(private = "file")
MIN_FILE_SIZE :: 1024
// The number of slices before those of the apps.
@(private = "file")
FIRST_APP :: 3

@(private = "file")
Header :: struct {
	kernel_uuid:           [16]u8,
	_:                     u64,
	kernel_base_paddr:     u64,
	kernel_max_paddr:      u64,
	app_images_base_paddr: u64,
	app_images_max_paddr:  u64,
	// The size of the image.
	paddr_max:             u64,
	_:                     [3]u64,
	init_base_paddr:       u64,
	_:                     [6]u64,
	init_name:             [16]u8,
	init_uuid:             [16]u8,
	_:                     [2]u64,
	n_apps:                u64,
}

// These are after the header.
@(private = "file")
App :: struct {
	phys_text: u64,
	size_text: u64,
	phys_data: u64,
	size_data: u64,
	virt:      u64,
	entry:     u64,
	_:         [3]u64,
	minus_one: u32,
	_:         u32,
	app_name:  [16]u8,
	app_uuid:  [16]u8,
	_:         u64,
}

#assert(offset_of(Header, n_apps) == 192)
#assert(size_of(Header) == 200)
#assert(offset_of(App, app_name) == 80)
#assert(size_of(App) == 120)

// The object of the plugin in xtr_obj.
@(private = "file")
Image :: struct {
	header: Header,
	apps:   [^]App,
}

// What is needed to assemble a file.
@(private = "file")
File :: struct {
	header:      Mach0_Header(u64),
	total_size:  u64,
	text_size:   u64,
	// In the assembled file.
	data_offset: u64,
	data_size:   u64,
}

@(private = "file")
Word :: struct {
	offset, value: u32,
}

@(rodata, private = "file")
signature := [?]Word {
	{2 * 4, 0xd518c002}, // msr vbar_el1, x2
	{1 * 4, 0x10003fe2}, // adr x2, 0x800
	{512 * 4, 0x14000000}, // The exception vectors.
	{1023 * 4, 0x14000000},
	{1028 * 4, 0x326e6f69}, // The end of "legion2".
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	MIN_SIZE :: 0x11c0
	if !util.precondition(buffer != nil) {
		return false
	}
	image_size := util.rz_buf_size(buffer)
	if image_size < MIN_SIZE {
		return false
	}
	for word in signature {
		value: u32le
		if !mach0_read_bytes(buffer, u64(word.offset), ([^]u8)(&value), size_of(value)) ||
		   u32(value) != word.value {
			return false
		}
	}
	header_offset: u32le
	if !mach0_read_bytes(buffer, HEADER_POINTER, ([^]u8)(&header_offset), size_of(header_offset)) ||
	   u64(header_offset) >= image_size {
		return false
	}
	paddr_max: u64le
	return c.bool(
		mach0_read_bytes(
			buffer,
			u64(header_offset) + u64(offset_of(Header, paddr_max)),
			([^]u8)(&paddr_max),
			size_of(paddr_max),
		) &&
		u64(paddr_max) == image_size,
	)
}

@(private = "file")
image_free :: proc "c" (object: rawptr) {
	image := (^Image)(object)
	if image != nil {
		util.free(image.apps)
		util.free(image)
	}
}

@(private = "file")
parse_image :: proc "contextless" (image: ^Image, buffer: ^util.Buffer) -> bool {
	offset: u64
	mach0_read_bytes(buffer, HEADER_POINTER, ([^]u8)(&offset), size_of(offset)) or_return
	if offset == max(u64) {
		return false
	}
	header := &image.header
	HEADER_WORDS :: size_of(Header) / size_of(u64)
	if mach0_read_pieces(buffer, offset, ([^]u8)(header), size_of(u64), HEADER_WORDS) != HEADER_WORDS {
		return false
	}
	offset += size_of(Header)
	limit := (util.rz_buf_size(buffer) - offset) / size_of(App)
	if header.n_apps == 0 || header.n_apps > min(limit, MAX_APPS) {
		return false
	}
	image.apps = ([^]App)(util.calloc(uint(header.n_apps), size_of(App)))
	if image.apps == nil {
		return false
	}
	words := header.n_apps * (size_of(App) / size_of(u64))
	return mach0_read_pieces(buffer, offset, ([^]u8)(image.apps), size_of(u64), words) == words
}

@(private = "file")
image_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Image {
	image := (^Image)(util.calloc(1, size_of(Image)))
	if image != nil && !parse_image(image, buffer) {
		image_free(image)
		return nil
	}
	return image
}

@(private = "file")
load :: proc "c" (bin: ^Bin) -> c.bool {
	bin.cur.xtr_obj = image_new(bin.cur.buf)
	return bin.cur.xtr_obj != nil
}

@(private = "file")
destroy :: proc "c" (bin: ^Bin) {
	image_free(bin.cur.xtr_obj)
}

@(private = "file")
size :: proc "c" (bin: ^Bin) -> c.int {
	return 0
}

// Finds the text and data in the load commands of the file.
@(private = "file")
parse_segments :: proc "contextless" (file: ^File, commands: []u8, image_size: u64) -> bool {
	rest := commands
	for _ in 0 ..< file.header.ncmds {
		if len(rest) < size_of(Mach0_Command_Header) {
			return false
		}
		command := intrinsics.unaligned_load((^Mach0_Command_Header)(raw_data(rest)))
		if command.cmdsize < size_of(command) || u64(command.cmdsize) > u64(len(rest)) {
			return false
		}
		if command.cmd == .Segment_64 {
			if command.cmdsize < size_of(Mach0_Segment_Command(u64)) {
				return false
			}
			segment := intrinsics.unaligned_load((^Mach0_Segment_Command(u64))(raw_data(rest)))
			// The file is assembled in memory, it cannot be larger than the image.
			if segment.fileoff > image_size || segment.filesize > image_size - segment.fileoff {
				return false
			}
			file.total_size = max(file.total_size, segment.fileoff + segment.filesize)
			switch mach0_fixed_text(&segment.segname) {
			case "__TEXT":
				file.text_size = segment.filesize
			case "__DATA":
				file.data_offset = segment.fileoff
				file.data_size = segment.filesize
			}
		}
		rest = rest[command.cmdsize:]
	}
	return file.total_size != 0 && file.text_size != 0 && file.data_offset != 0 && file.data_size != 0
}

// Reads the header and segments of the file at the address in the image.
@(private = "file")
parse_file :: proc "contextless" (buffer: ^util.Buffer, address: u64) -> (file: File, ok: bool) {
	image_size := util.rz_buf_size(buffer)
	if address > image_size || image_size - address < MIN_FILE_SIZE {
		return
	}
	header := &file.header
	mach0_read_bytes(buffer, address, ([^]u8)(header), size_of(File{}.header)) or_return
	commands_size := u64(header.sizeofcmds)
	if header.magic != .Mach_64 || commands_size == 0 || commands_size >= image_size - address {
		return
	}
	commands := ([^]u8)(util.malloc(uint(commands_size)))
	if commands == nil {
		return
	}
	ok =
		mach0_read_bytes(buffer, address + size_of(File{}.header), commands, commands_size) &&
		parse_segments(&file, commands[:commands_size], image_size)
	util.free(commands)
	return
}

// Copies the text and data to a new buffer. What is between them is 0.
@(private = "file")
assemble :: proc "contextless" (image: ^util.Buffer, file: ^File, text, data: u64) -> ^util.Buffer {
	content := ([^]u8)(util.calloc(uint(file.total_size), 1))
	if content == nil {
		return nil
	}
	if !mach0_read_bytes(image, text, content, file.text_size) ||
	   !mach0_read_bytes(image, data, content[file.data_offset:], file.data_size) {
		util.free(content)
		return nil
	}
	return util.rz_buf_new_with_pointers(content, file.total_size, true)
}

// Names are padded with spaces or zeros.
@(private = "file")
copy_name :: proc "contextless" (name: ^[16]u8) -> cstring {
	length := 0
	for length < len(name) && name[length] != 0 && name[length] != ' ' {
		length += 1
	}
	return util.rz_str_ndup(raw_data(name[:]), length)
}

@(private = "file")
extract_slice :: proc "contextless" (object: rawptr, buffer: ^util.Buffer, index: c.int) -> ^Bin_Xtr_Data {
	image := (^Image)(object)
	header := &image.header
	if index < 0 || u64(index) >= header.n_apps + FIRST_APP {
		return nil
	}
	metadata := Bin_Xtr_Metadata {
		xtr_type = "SEP",
	}
	slice: ^util.Buffer
	offset, slice_size: u64
	if index == 0 {
		slice_size = header.kernel_base_paddr
		slice = util.rz_buf_new_slice(buffer, 0, slice_size)
	} else {
		data: u64
		switch index {
		case 1:
			offset = header.kernel_base_paddr
		case 2:
			offset = header.init_base_paddr
		case:
			offset = image.apps[index - FIRST_APP].phys_text
			data = image.apps[index - FIRST_APP].phys_data
		}
		file, ok := parse_file(buffer, offset)
		if !ok {
			return nil
		}
		slice_size = file.total_size
		if index == 1 {
			slice = util.rz_buf_new_slice(buffer, offset, slice_size)
		} else {
			slice = assemble(buffer, &file, offset, data if data != 0 else offset + file.data_offset)
		}
		if slice != nil {
			mach0_xtr_metadata(&metadata, &file.header)
		}
	}
	result := (^Bin_Xtr_Metadata)(util.malloc(size_of(Bin_Xtr_Metadata))) if slice != nil else nil
	if result == nil {
		util.free(rawptr(metadata.arch))
		util.free(rawptr(metadata.machine))
		util.free(rawptr(metadata.type))
		util.rz_buf_free(slice)
		return nil
	}
	switch index {
	case 0:
		metadata.arch = util.rz_str_dup("arm")
		metadata.bits = 64
		metadata.machine = util.rz_str_dup("arm64e")
		metadata.type = util.rz_str_dup("Executable file")
		metadata.libname = util.rz_str_dup("boot")
	case 1:
		metadata.libname = util.rz_str_dup("kernel")
	case 2:
		metadata.libname = copy_name(&header.init_name)
	case:
		metadata.libname = copy_name(&image.apps[index - FIRST_APP].app_name)
	}
	result^ = metadata
	extracted := rz_bin_xtrdata_new(slice, offset, slice_size, u32(FIRST_APP + header.n_apps), result)
	util.rz_buf_free(slice)
	return extracted
}

// The current file can be another one than that of the buffer or nil, so its
// object is not used.
@(private = "file")
extract_from_buffer :: proc "c" (bin: ^Bin, buffer: ^util.Buffer, index: c.int) -> ^Bin_Xtr_Data {
	if !util.precondition(buffer != nil) {
		return nil
	}
	image := image_new(buffer)
	if image == nil {
		return nil
	}
	defer image_free(image)
	return extract_slice(image, buffer, index)
}

@(private = "file")
extract_all_from_buffer :: proc "c" (bin: ^Bin, buffer: ^util.Buffer) -> ^util.List {
	if !util.precondition(buffer != nil) {
		return nil
	}
	image := image_new(buffer)
	if image == nil {
		return nil
	}
	defer image_free(image)
	return mach0_xtr_extract_all(image, buffer, extract_slice, true)
}

@(export)
rz_bin_xtr_plugin_sep64: Bin_Xtr_Plugin = {
	name                   = "xtr.sep64",
	desc                   = "64-bit SEP binary extractor",
	license                = "LGPL3",
	check_buffer           = check_buffer,
	load                   = load,
	destroy                = destroy,
	size                   = size,
	extract_from_buffer    = extract_from_buffer,
	extractall_from_buffer = extract_all_from_buffer,
	free_xtr               = image_free,
}
