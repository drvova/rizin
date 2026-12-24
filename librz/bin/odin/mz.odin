// SPDX-FileCopyrightText: 2015-2018 nodepad <nod3pad@gmail.com>
// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
PARAGRAPH_SIZE :: 16

@(private = "file")
BLOCK_SIZE :: 512

// Linear addresses of the real mode wrap here.
MZ_ADDRESS_MASK :: 0xfffff

MZ_SIGNATURE :: 0x5a4d

// Mirrors MZ_image_dos_header in mz_specs.h.
Mz_Header :: struct {
	signature:            u16,
	bytes_in_last_block:  u16,
	blocks_in_file:       u16,
	num_relocs:           u16,
	header_paragraphs:    u16,
	min_extra_paragraphs: u16,
	max_extra_paragraphs: u16,
	ss:                   u16,
	sp:                   u16,
	checksum:             u16,
	ip:                   u16,
	cs:                   u16,
	reloc_table_offset:   u16,
	overlay_number:       u16,
}

// Mirrors MZ_image_relocation_entry in mz_specs.h.
Mz_Relocation :: struct {
	offset:  u16,
	segment: u16,
}

#assert(size_of(Mz_Header) == 28)
#assert(size_of(Mz_Relocation) == 4)

// An opened file. The sizes are not negative.
Mz_Object :: struct {
	header:           Mz_Header,
	// The number is in the header.
	relocations:      [^]Mz_Relocation,
	size:             i32,
	// The size according to the header. Data after it is not loaded.
	dos_file_size:    i32,
	// The size without the header.
	load_module_size: i32,
	buffer:           ^util.Buffer,
	kv:               ^util.Sdb,
}

@(private = "file")
linear_address :: #force_inline proc "contextless" (segment, offset: u16) -> u64 {
	return u64(segment) * PARAGRAPH_SIZE + u64(offset)
}

// Returns the offset in the file of an address relative to the image.
@(private = "file")
mz_paddr :: #force_inline proc "contextless" (object: ^Mz_Object, address: u64) -> u64 {
	return address + u64(object.header.header_paragraphs) * PARAGRAPH_SIZE
}

mz_free :: proc "contextless" (object: ^Mz_Object) {
	if object == nil {
		return
	}
	util.free(object.relocations)
	util.rz_buf_free(object.buffer)
	util.sdb_free(object.kv)
	util.free(object)
}

@(private = "file")
store_header :: proc "contextless" (kv: ^util.Sdb, header: ^Mz_Header) {
	FORMAT ::
		"[2]zx2x2x2x2x2x2x2x2x2x2x2x2x2" +
		" signature bytes_in_last_block blocks_in_file num_relocs " +
		" header_paragraphs min_extra_paragraphs max_extra_paragraphs " +
		" ss sp checksum ip cs reloc_table_offset overlay_number "
	util.sdb_num_set(kv, "mz.initial.cs", u64(header.cs))
	util.sdb_num_set(kv, "mz.initial.ip", u64(header.ip))
	util.sdb_num_set(kv, "mz.initial.ss", u64(header.ss))
	util.sdb_num_set(kv, "mz.initial.sp", u64(header.sp))
	util.sdb_num_set(kv, "mz.overlay_number", u64(header.overlay_number))
	util.sdb_num_set(kv, "mz.dos_header.offset", 0)
	util.sdb_set(kv, "mz.dos_header.format", FORMAT)
}

// Reads the header and the relocations, and checks the sizes.
@(private = "file")
read_object :: proc "contextless" (object: ^Mz_Object) -> bool {
	header := &object.header
	source := Mach0_Source{object.buffer, false}
	offset: u64
	if !mach0_read(source, &offset, header, Mach0_Run{size_of(u16), size_of(Mz_Header) / size_of(u16)}) {
		log_error("Cannot read MZ_image_dos_header\n", "rz_bin_mz_init_hdr")
		return false
	}
	if header.blocks_in_file == 0 {
		return false
	}
	object.dos_file_size = i32(header.blocks_in_file) * BLOCK_SIZE
	if header.bytes_in_last_block != 0 {
		object.dos_file_size += i32(header.bytes_in_last_block) - BLOCK_SIZE
	}
	object.load_module_size = object.dos_file_size - i32(header.header_paragraphs) * PARAGRAPH_SIZE
	relocations_size := i32(header.num_relocs) * size_of(Mz_Relocation)
	if object.dos_file_size > object.size ||
	   object.load_module_size < 0 ||
	   i32(header.reloc_table_offset) + relocations_size > object.size {
		return false
	}
	store_header(object.kv, header)

	if header.num_relocs == 0 {
		return true
	}
	object.relocations = ([^]Mz_Relocation)(util.calloc(uint(header.num_relocs), size_of(Mz_Relocation)))
	if object.relocations == nil {
		return false
	}
	return mach0_read_elements(
		source,
		u64(header.reloc_table_offset),
		object.relocations[:header.num_relocs],
		Mach0_Run{size_of(u16), 2},
	)
}

// Returns nil if the file is malformed.
mz_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Mz_Object {
	object := (^Mz_Object)(util.calloc(1, size_of(Mz_Object)))
	if object == nil {
		return nil
	}
	object.buffer = util.rz_buf_new_with_buf(buffer)
	if object.buffer == nil {
		mz_free(object)
		return nil
	}
	object.size = i32(util.rz_buf_size(buffer))
	object.kv = util.sdb_new0()
	if !read_object(object) {
		log_text(.Warn, "%s", "File is not MZ\n", "rz_bin_mz_init")
		mz_free(object)
		return nil
	}
	return object
}

mz_entry :: proc "contextless" (object: ^Mz_Object) -> ^Bin_Addr {
	if object == nil {
		return nil
	}
	address := linear_address(object.header.cs, object.header.ip) & MZ_ADDRESS_MASK
	if address >= u64(object.load_module_size) {
		log_error("The entry point is outside the load module size\n", "rz_bin_mz_get_entrypoint")
		return nil
	}
	entry := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if entry != nil {
		entry.vaddr = address
		entry.paddr = mz_paddr(object, address)
	}
	return entry
}

// Finds the main function which the start code of the Microsoft compiler calls:
//     ff 36 XX XX      push XXXX
//     ff 36 XX XX      push argv
//     ff 36 XX XX      push argc
//     9a XX XX XX XX   lcall _main
//     50               push ax
mz_main :: proc "contextless" (object: ^Mz_Object) -> ^Bin_Addr {
	CALL :: 12
	SEQUENCE_SIZE :: 18
	address := mz_entry(object)
	if address == nil {
		return nil
	}
	code: [512]u8
	if util.rz_buf_read_at(object.buffer, address.paddr, raw_data(code[:]), len(code)) < 0 {
		util.rz_log(
			"rz_bin_mz_get_main_vaddr",
			#file,
			#line,
			.Error,
			nil,
			"Cannot read entry at 0x%16llx\n",
			address.paddr,
		)
		util.free(address)
		return nil
	}
	if code[0] == 0xb4 && code[1] == 0x30 {
		for i in 0 ..< len(code) - SEQUENCE_SIZE {
			at := code[i:]
			if at[0] == 0xff && at[4] == 0xff && at[8] == 0xff && at[CALL] == 0x9a && at[17] == 0x50 {
				offset := u16(at[CALL + 1]) | u16(at[CALL + 2]) << 8
				segment := u16(at[CALL + 3]) | u16(at[CALL + 4]) << 8
				address.vaddr = linear_address(segment, offset)
				address.paddr = mz_paddr(object, address.vaddr)
				return address
			}
		}
	}
	util.free(address)
	return nil
}

// Marks the first segment and those to which relocations in the image refer.
@(private = "file")
mark_segments :: proc "contextless" (object: ^Mz_Object, segments: []bool) {
	segments[0] = true
	module_size := u64(object.load_module_size)
	for relocation in object.relocations[:object.header.num_relocs] {
		address := linear_address(relocation.segment, relocation.offset)
		if address + size_of(u16) > module_size {
			continue
		}
		segment: u16
		if buffer_read(object.buffer, mz_paddr(object, address), &segment) && linear_address(segment, 0) <= module_size {
			segments[segment] = true
		}
	}
}

@(private = "file")
append_section :: proc "contextless" (
	sections: ^util.Pointer_Vector,
	name: cstring,
	vaddr, paddr, size, vsize: u64,
	perm: u32,
) -> ^Bin_Section {
	section := (^Bin_Section)(util.calloc(1, size_of(Bin_Section)))
	if section == nil {
		util.free(rawptr(name))
		return nil
	}
	section.name = name
	section.vaddr = vaddr
	section.paddr = paddr
	section.size = size
	section.vsize = vsize
	section.perm = perm
	if !append_pointer(sections, section) {
		rz_bin_section_free(section)
		return nil
	}
	return section
}

// A segment ends where the next one starts, since the file has no sizes.
@(private = "file")
append_segments :: proc "contextless" (sections: ^util.Pointer_Vector, object: ^Mz_Object, segments: []bool) -> bool {
	module_size := u64(object.load_module_size)
	// The stack has its own segment if it is in the image, also at the start of
	// another segment, which is empty then.
	stack := int(object.header.ss) if linear_address(object.header.ss, 0) < module_size else -1
	previous: ^Bin_Section
	index: u64
	for is_start, segment in segments {
		count := int(is_start) + int(segment == stack)
		for _ in 0 ..< count {
			vaddr := linear_address(u16(segment), 0)
			if previous != nil {
				previous.size = vaddr - previous.vaddr
				previous.vsize = previous.size
			}
			name := util.rz_str_newf("seg_%03llu", index)
			previous = append_section(sections, name, vaddr, mz_paddr(object, vaddr), 0, 0, io.PERM_RWX)
			if previous == nil {
				return false
			}
			index += 1
		}
	}
	previous.size = module_size - previous.vaddr
	previous.vsize = previous.size
	return true
}

// The memory after the image, for uninitialized data and the stack.
@(private = "file")
extra_size :: proc "contextless" (object: ^Mz_Object) -> u64 {
	round_up :: #force_inline proc "contextless" (value: u64) -> u64 {
		return (value + PARAGRAPH_SIZE - 1) &~ (PARAGRAPH_SIZE - 1)
	}
	header := &object.header
	module_size := u64(object.load_module_size)
	stack_end := linear_address(header.ss, header.sp) + size_of(u16)
	size := max(
		u64(header.min_extra_paragraphs) * PARAGRAPH_SIZE,
		stack_end - module_size if stack_end > module_size else 0,
	)
	if size == 0 {
		return 0
	}
	// The paragraphs start after the last one of the image.
	return round_up(size + round_up(module_size) - module_size)
}

@(private = "file")
append_sections :: proc "contextless" (sections: ^util.Pointer_Vector, object: ^Mz_Object) -> bool {
	SEGMENT_COUNT :: 1 << 16
	// The end of the memory of the real mode.
	OVERLAY_ADDRESS :: 0x100000
	// No segment starts after the end of the image.
	count := min(int(object.load_module_size) / PARAGRAPH_SIZE + 1, SEGMENT_COUNT)
	segments := ([^]bool)(util.calloc(uint(count), size_of(bool)))
	if segments == nil {
		return false
	}
	defer util.free(segments)
	mark_segments(object, segments[:count])
	append_segments(sections, object, segments[:count]) or_return

	end := u64(object.load_module_size)
	if size := extra_size(object); size != 0 {
		extra := append_section(sections, util.rz_str_dup("extra"), end, 0, 0, size, io.PERM_RW)
		if extra == nil {
			return false
		}
		extra.is_data = true
		end += size
	}
	if object.size > object.dos_file_size {
		paddr := u64(object.dos_file_size)
		size := u64(object.size) - paddr
		vaddr := max(end, OVERLAY_ADDRESS)
		return append_section(sections, util.rz_str_dup("overlay"), vaddr, paddr, size, size, io.PERM_RWX) != nil
	}
	return true
}

mz_new_sections :: proc "contextless" (object: ^Mz_Object) -> ^util.Pointer_Vector {
	if object == nil {
		return nil
	}
	sections := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if sections == nil || !append_sections(sections, object) {
		log_error("Failed to get segment list\n", "rz_bin_mz_get_segments")
		util.rz_pvector_free(sections)
		return nil
	}
	return sections
}

mz_new_relocs :: proc "contextless" (object: ^Mz_Object) -> ^util.Pointer_Vector {
	if object == nil {
		return nil
	}
	relocs := util.rz_pvector_new(util.Pointer_Free(rz_bin_reloc_free))
	if relocs == nil {
		return nil
	}
	for relocation in object.relocations[:object.header.num_relocs] {
		address := linear_address(relocation.segment, relocation.offset)
		if address >= u64(object.load_module_size) {
			continue
		}
		reloc := (^Bin_Reloc)(util.calloc(1, size_of(Bin_Reloc)))
		if reloc == nil {
			util.rz_pvector_free(relocs)
			return nil
		}
		// The value is a segment to which the segment where the image is loaded is
		// added.
		reloc.print_name = "SET_16"
		reloc.vaddr = address
		reloc.paddr = mz_paddr(object, address)
		append_pointer(relocs, reloc)
	}
	return relocs
}

mz_new_structure :: proc "contextless" (header: ^Mz_Header) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	info := util.rz_structured_data_new_map()
	if info == nil {
		return nil
	}
	mz := util.rz_structured_data_map_add_map(info, "mz")
	if mz == nil {
		util.rz_structured_data_free(info)
		return nil
	}
	signature := [3]u8{u8(header.signature), u8(header.signature >> 8), 0}
	util.rz_structured_data_map_add_string(mz, "Signature", cstring(raw_data(signature[:])))
	add(mz, "BytesInLastBlock", u64(header.bytes_in_last_block), true)
	add(mz, "BlocksInFile", u64(header.blocks_in_file), true)
	add(mz, "NumRelocs", u64(header.num_relocs), false)
	add(mz, "HeaderParagraphs", u64(header.header_paragraphs), true)
	add(mz, "MinExtraParagraphs", u64(header.min_extra_paragraphs), true)
	add(mz, "MaxExtraParagraphs", u64(header.max_extra_paragraphs), true)
	add(mz, "InitialSs", u64(header.ss), true)
	add(mz, "InitialSp", u64(header.sp), true)
	add(mz, "Checksum", u64(header.checksum), true)
	add(mz, "InitialIp", u64(header.ip), true)
	add(mz, "InitialCs", u64(header.cs), true)
	add(mz, "RelocTableOffset", u64(header.reloc_table_offset), true)
	add(mz, "OverlayNumber", u64(header.overlay_number), false)
	return info
}
