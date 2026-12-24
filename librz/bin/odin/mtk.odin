// SPDX-FileCopyrightText: 2025 godcodehunter
// SPDX-License-Identifier: LGPL-3.0-only

// Boot loaders and modem firmware (md1rom) of MediaTek. A file starts with a chain of
// blocks with a "generic file header" (GFH), the code is behind them:
// https://github.com/nccgroup/mtk_bp/blob/main/mtk_structs/mtk_img.ksy
// https://github.com/u-boot/u-boot/blob/master/tools/mtk_image.h
package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

// The address of the code of a modem.
MTK_CODE_ADDRESS :: 0x90000000
// The smallest file has only the block with the file info.
MTK_MIN_SIZE :: size_of(Mtk_Block_Header) + size_of(Mtk_File_Info)

// The upper byte of the magic number is the version.
@(private = "file")
MAGIC_MASK :: 0x00ffffff
// "MMM"
@(private = "file")
MAGIC :: 0x004d4d4d
// The file info can be behind other data, but not further away than this.
@(private = "file")
SCAN_LIMIT :: 0x1000
// Real files have about 10 blocks.
@(private = "file")
MAX_BLOCKS :: 100

Mtk_Block_Type :: enum u16 {
	File_Info            = 0x000,
	Boot_Loader_Info     = 0x001,
	Anti_Clone           = 0x002,
	Boot_Loader_Key      = 0x003,
	Boot_Rom_Config      = 0x007,
	Boot_Rom_Secure_Config = 0x008,
	Type_0x200           = 0x200,
	Rsa                  = 0x202,
}

Mtk_Block_Header :: struct {
	magic: u32,
	// Including this header.
	size:  u16,
	// Can have other values.
	type:  Mtk_Block_Type,
}
#assert(size_of(Mtk_Block_Header) == 8)

Mtk_File_Info :: struct {
	name:         [12]u8,
	unused:       u32,
	file_type:    u16,
	flash_type:   u8,
	sig_type:     u8,
	load_address: u32,
	total_size:   u32,
	max_size:     u32,
	// Offset of the code from the first block.
	header_size:  u32,
	sig_size:     u32,
	// Offset of the entry point from the first block.
	jump_offset:  u32,
	processed:    u32,
}
#assert(size_of(Mtk_File_Info) == 48)

Mtk_Block :: struct {
	header: Mtk_Block_Header,
	offset: u64,
}

Mtk_Object :: struct {
	header:         Mtk_Block_Header,
	info:           Mtk_File_Info,
	// The blocks after the file info.
	blocks:         [MAX_BLOCKS]Mtk_Block,
	block_count:    int,
	// Offset of the block with the file info.
	gfh_offset:     u64,
	code_offset:    u32,
	code_size:      u32,
	entry_address:  u32,
}

@(rodata, private = "file")
header_members := [?]Dump_Member {
	{"magic_version", offset_of(Mtk_Block_Header, magic), 4, true},
	{"header_block_size", offset_of(Mtk_Block_Header, size), 2, false},
}

@(rodata, private = "file")
info_members := [?]Dump_Member {
	{"file_type", offset_of(Mtk_File_Info, file_type), 2, true},
	{"flash_type", offset_of(Mtk_File_Info, flash_type), 1, true},
	{"sig_type", offset_of(Mtk_File_Info, sig_type), 1, true},
	{"load_addr", offset_of(Mtk_File_Info, load_address), 4, true},
	{"total_size", offset_of(Mtk_File_Info, total_size), 4, true},
	{"max_size", offset_of(Mtk_File_Info, max_size), 4, true},
	{"hdr_size", offset_of(Mtk_File_Info, header_size), 4, true},
	{"sig_size", offset_of(Mtk_File_Info, sig_size), 4, true},
	{"jump_offset", offset_of(Mtk_File_Info, jump_offset), 4, true},
}

mtk_is_magic :: #force_inline proc "contextless" (value: u32) -> bool {
	return value & MAGIC_MASK == MAGIC
}

@(private = "file")
type_name :: proc "contextless" (type: Mtk_Block_Type) -> cstring {
	switch type {
	case .File_Info:
		return "file_info"
	case .Boot_Loader_Info:
		return "bl_info"
	case .Anti_Clone:
		return "anti_clone"
	case .Boot_Loader_Key:
		return "bl_sec_key"
	case .Boot_Rom_Config:
		return "brom_cfg"
	case .Boot_Rom_Secure_Config:
		return "brom_sec_cfg"
	case .Type_0x200:
		return "type_0x200"
	case .Rsa:
		return "rsa_maybe"
	}
	return "unknown"
}

// Returns the offset of the block with the file info. Blocks are aligned.
@(private = "file")
find_file_info :: proc "contextless" (buffer: ^util.Buffer) -> (offset: u64, found: bool) {
	limit := min(util.rz_buf_size(buffer), SCAN_LIMIT)
	for ; offset + MTK_MIN_SIZE <= limit; offset += 4 {
		header: Mtk_Block_Header
		if buffer_read_record(buffer, offset, &header) &&
		   mtk_is_magic(header.magic) &&
		   header.type == .File_Info &&
		   header.size >= MTK_MIN_SIZE {
			return offset, true
		}
	}
	return
}

@(private = "file")
read_file_info :: proc "contextless" (buffer: ^util.Buffer, offset: u64, info: ^Mtk_File_Info) -> bool {
	if !buffer_read_record(buffer, offset + size_of(Mtk_Block_Header), info) {
		return false
	}
	info.name[len(info.name) - 1] = 0
	return true
}

@(private = "file")
fill_object :: proc "contextless" (object: ^Mtk_Object, buffer: ^util.Buffer) -> bool {
	start, found := find_file_info(buffer)
	if !found || !buffer_read_record(buffer, start, &object.header) || !read_file_info(buffer, start, &object.info) {
		return false
	}
	object.gfh_offset = start
	info := &object.info
	size := util.rz_buf_size(buffer)
	if start + u64(info.header_size) > size {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"MTK: header size (0x%x) exceeds file size\n",
			info.header_size,
		)
		return false
	}
	object.code_offset = u32(start) + info.header_size
	if size > u64(object.code_offset) {
		object.code_size = u32(size - u64(object.code_offset))
	}
	object.entry_address = MTK_CODE_ADDRESS + (info.jump_offset - info.header_size)

	offset := start + u64(object.header.size)
	for object.block_count < len(object.blocks) && offset + size_of(Mtk_Block_Header) <= u64(object.code_offset) {
		block := Mtk_Block {
			offset = offset,
		}
		if !buffer_read_record(buffer, offset, &block.header) ||
		   !mtk_is_magic(block.header.magic) ||
		   block.header.size < size_of(Mtk_Block_Header) {
			break
		}
		object.blocks[object.block_count] = block
		object.block_count += 1
		offset += u64(block.header.size)
	}
	return true
}

// Returns nil if this is no such file. The result is released with free().
mtk_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Mtk_Object {
	object := (^Mtk_Object)(util.calloc(1, size_of(Mtk_Object)))
	if object == nil {
		return nil
	}
	if !fill_object(object, buffer) {
		util.free(object)
		return nil
	}
	return object
}

// Adds two maps of the code with the offset paddr: one for the address where it runs, and
// one for the physical address which it uses until the memory management is on. name is
// the name of the virtual file, or nil for the file itself.
mtk_add_maps :: proc "contextless" (object: ^Mtk_Object, paddr: u64, name: cstring, maps: ^util.Pointer_Vector) {
	if object.code_size == 0 {
		return
	}
	mapping := Bin_Map {
		name       = util.rz_str_dup(name if name != nil else "code"),
		vfile_name = util.rz_str_dup(name),
		paddr      = paddr,
		psize      = u64(object.code_size),
		vaddr      = MTK_CODE_ADDRESS,
		vsize      = u64(object.code_size),
		perm       = io.PERM_R | io.PERM_X,
	}
	dump_append(maps, mapping)
	mapping.name = util.rz_str_newf("%s.kuseg", name if name != nil else cstring("code"))
	mapping.vfile_name = util.rz_str_dup(name)
	mapping.vaddr = mtk_physical_address(object)
	dump_append(maps, mapping)
}

// The physical address of the code.
mtk_physical_address :: #force_inline proc "contextless" (object: ^Mtk_Object) -> u64 {
	return u64(object.info.load_address) + u64(object.info.header_size)
}

// Adds the file info and the blocks after it.
mtk_add_structure :: proc "contextless" (object: ^Mtk_Object, root: ^util.Structured_Data) {
	add :: util.rz_structured_data_map_add_unsigned
	if output := util.rz_structured_data_map_add_map(root, "gfh_file_info"); output != nil {
		dump_add_members(output, &object.header, header_members[:])
		util.rz_structured_data_map_add_string(output, "header_type", type_name(object.header.type))
		util.rz_structured_data_map_add_string(output, "name", cstring(&object.info.name[0]))
		dump_add_members(output, &object.info, info_members[:])
		add(output, "entry_point", u64(object.entry_address), true)
	}
	if object.block_count == 0 {
		return
	}
	blocks := util.rz_structured_data_map_add_array(root, "gfh_headers")
	if blocks == nil {
		return
	}
	for &block in object.blocks[:object.block_count] {
		output := util.rz_structured_data_array_add_map(blocks)
		if output == nil {
			continue
		}
		add(output, "file_offset", block.offset, true)
		util.rz_structured_data_map_add_string(output, "type", type_name(block.header.type))
		add(output, "type_id", u64(block.header.type), true)
		add(output, "size", u64(block.header.size), false)
	}
}

// The information about a file with the given type, for all firmware of MediaTek modems.
mtk_new_info :: proc "contextless" (file: ^Bin_File, type: cstring) -> ^Bin_Info {
	result := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup(type)
	result.machine = util.rz_str_dup("MediaTek Modem")
	result.arch = util.rz_str_dup("mips")
	result.cpu = util.rz_str_dup("nanomips")
	result.rclass = util.rz_str_dup("firmware")
	result.subsystem = util.rz_str_dup("modem")
	result.has_va = true
	result.bits = 32
	return result
}

mtk_code_address :: proc "c" (file: ^Bin_File) -> u64 {
	return MTK_CODE_ADDRESS
}

@(private = "file")
is_loaded :: #force_no_inline proc "contextless" (file: ^Bin_File) -> bool {
	return util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil)
}

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Mtk_Object {
	return (^Mtk_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	size := util.rz_buf_size(buffer)
	if size < MTK_MIN_SIZE || md1img_has_magic(buffer) {
		return false
	}
	offset, found := find_file_info(buffer)
	info: Mtk_File_Info
	return(
		found &&
		read_file_info(buffer, offset, &info) &&
		info.header_size >= MTK_MIN_SIZE &&
		offset + u64(info.header_size) <= size &&
		info.load_address != 0 \
	)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil) {
		return false
	}
	mtk := mtk_new(buffer)
	if mtk == nil {
		return false
	}
	object.bin_obj = mtk
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if file != nil && file.o != nil {
		util.free(file.o.bin_obj)
	}
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free) if is_loaded(file) else nil
	if result != nil {
		object := object_of(file)
		dump_append(
			result,
			Bin_Addr {
				paddr = object.gfh_offset + u64(object.info.jump_offset),
				vaddr = u64(object.entry_address),
			},
		)
	}
	return result
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free)) if is_loaded(file) else nil
	if result != nil {
		object := object_of(file)
		mtk_add_maps(object, u64(object.code_offset), nil, result)
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free)) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	object := object_of(file)
	dump_append(
		result,
		Bin_Section {
			name = util.rz_str_dup("header"),
			size = u64(object.code_offset),
			vsize = u64(object.code_offset),
			perm = io.PERM_R,
		},
	)
	if object.code_size != 0 {
		dump_append(
			result,
			Bin_Section {
				name = util.rz_str_dup("code"),
				paddr = u64(object.code_offset),
				size = u64(object.code_size),
				vsize = u64(object.code_size),
				vaddr = MTK_CODE_ADDRESS,
				perm = io.PERM_R | io.PERM_X,
			},
		)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return mtk_new_info(file, "MediaTek GFH")
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map() if is_loaded(file) else nil
	if root != nil {
		object := object_of(file)
		mtk_add_structure(object, root)
		util.rz_structured_data_map_add_unsigned(root, "code_offset", u64(object.code_offset), true)
		util.rz_structured_data_map_add_unsigned(root, "code_size", u64(object.code_size), true)
	}
	return root
}

@(export)
rz_bin_plugin_mtk: Bin_Plugin = {
	name          = "mtk",
	desc          = "MediaTek GFH firmware image (md1rom)",
	license       = "LGPL3",
	author        = "godcodehunter",
	check_buffer  = check_buffer,
	load_buffer   = load_buffer,
	destroy       = destroy,
	baddr         = mtk_code_address,
	entries       = entries,
	sections      = sections,
	maps          = maps,
	info          = info,
	bin_structure = structure,
}
