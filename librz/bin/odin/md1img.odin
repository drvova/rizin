// SPDX-FileCopyrightText: 2025 godcodehunter
// SPDX-License-Identifier: LGPL-3.0-only

// Containers for the firmware of MediaTek modems. Each section has a header, a name and
// data, for example the modem code (md1rom, see mtk.odin), debug symbols or images for
// other processors:
// https://github.com/nccgroup/mtk_bp/blob/main/mtk_structs/mtk_img.ksy
package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

@(private = "file")
MAGIC :: "\x88\x16\x88\x58"
@(private = "file")
SECOND_MAGIC :: "\x89\x16\x89\x58"
// The size of the header is at least this, the end of it is unknown.
@(private = "file")
MIN_HEADER_SIZE :: 0x50
// Real files have about 20 sections.
@(private = "file")
MAX_SECTIONS :: 256
// Debug information starts with a magic number.
@(private = "file")
MIN_DEBUG_SIZE :: 5

Md1img_Header :: struct {
	magic:            [len(MAGIC)]u8,
	data_size:        u32,
	name:             [32]u8,
	memory_address:   u32,
	mode:             u32,
	second_magic:     [len(SECOND_MAGIC)]u8,
	// Offset of the data.
	header_size:      u32,
	header_version:   u32,
	image_type:       u32,
	image_list_end:   u32,
	// The next section starts at a multiple of this after the data.
	alignment:        u32,
	data_size_high:   u32,
	memory_high:      u32,
}
#assert(size_of(Md1img_Header) == MIN_HEADER_SIZE)

Md1img_Section :: struct {
	// data_size is not larger than the rest of the file.
	header:      Md1img_Header,
	data_offset: u64,
}

Md1img_Object :: struct {
	sections:      util.Vector, // Md1img_Section
	virtual_files: ^util.Pointer_Vector, // Bin_Virtual_File
	// Can be nil.
	symbols:       ^util.Pointer_Vector, // Md1img_Symbol
	// The modem code, nil if it is unknown.
	mtk:           ^Mtk_Object,
	// Offset of the buffer of mtk in the section.
	mtk_offset:    u64,
	// Index of the section with the modem code, or -1.
	code_section:  int,
}

@(rodata, private = "file")
members := [?]Dump_Member {
	{"maddr", offset_of(Md1img_Header, memory_address), 4, true},
	{"mode", offset_of(Md1img_Header, mode), 4, true},
	{"hdr_size", offset_of(Md1img_Header, header_size), 4, true},
	{"hdr_version", offset_of(Md1img_Header, header_version), 4, true},
	{"img_type", offset_of(Md1img_Header, image_type), 4, true},
	{"img_list_end", offset_of(Md1img_Header, image_list_end), 4, true},
	{"align_size", offset_of(Md1img_Header, alignment), 4, true},
}

md1img_has_magic :: proc "contextless" (buffer: ^util.Buffer) -> bool {
	magic: [len(MAGIC)]u8
	return buffer_read_record(buffer, 0, &magic) && string(magic[:]) == MAGIC
}

@(private = "file")
read_section :: proc "contextless" (buffer: ^util.Buffer, offset: u64, section: ^Md1img_Section) -> bool {
	header := &section.header
	if !buffer_read_record(buffer, offset, header) ||
	   string(header.magic[:]) != MAGIC ||
	   string(header.second_magic[:]) != SECOND_MAGIC ||
	   header.header_size < MIN_HEADER_SIZE {
		return false
	}
	header.name[len(header.name) - 1] = 0
	section.data_offset = offset + u64(header.header_size)
	return true
}

@(private = "file")
name_of :: #force_inline proc "contextless" (section: ^Md1img_Section) -> cstring {
	return cstring(&section.header.name[0])
}

// The code is behind the first magic number of the section. Hot loop.
@(private = "file")
load_code :: proc "contextless" (object: ^Md1img_Object, section: ^Md1img_Section, buffer: ^util.Buffer) {
	size := u64(section.header.data_size)
	offset: u64
	for ; offset + MTK_MIN_SIZE <= size; offset += size_of(u32) {
		magic: u32
		if !buffer_read_record(buffer, offset, &magic) || mtk_is_magic(magic) {
			break
		}
	}
	if offset + MTK_MIN_SIZE > size {
		return
	}
	slice := util.rz_buf_new_slice(buffer, offset, size - offset)
	if slice == nil {
		return
	}
	object.mtk = mtk_new(slice)
	util.rz_buf_free(slice)
	if object.mtk == nil {
		return
	}
	object.mtk_offset = offset
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Info,
		nil,
		"md1img: parsed GFH from '%s' at offset 0x%llx (load_addr=0x%x, entry=0x%x)\n",
		name_of(section),
		offset,
		object.mtk.info.load_address,
		object.mtk.entry_address,
	)
}

@(private = "file")
load_symbols :: proc "contextless" (object: ^Md1img_Object, section: ^Md1img_Section, buffer: ^util.Buffer) {
	symbols := md1img_new_packed_symbols(buffer)
	if symbols == nil {
		return
	}
	if object.symbols == nil {
		object.symbols = symbols
	} else {
		md1img_join_symbols(object.symbols, symbols)
	}
	log_text(.Info, "md1img: loaded debug symbols from '%s'\n", name_of(section), #procedure)
}

// Adds a virtual file for the section and reads the known kinds of data.
@(private = "file")
load_section :: proc "contextless" (object: ^Md1img_Object, index: int, section: ^Md1img_Section, buffer: ^util.Buffer) {
	content := util.rz_buf_new_slice(buffer, section.data_offset, u64(section.header.data_size))
	if content == nil {
		return
	}
	name := name_of(section)
	if !dump_append(
		object.virtual_files,
		Bin_Virtual_File{name = util.rz_str_dup(name), buf = content, buf_owned = true},
	) {
		util.rz_buf_free(content)
		return
	}
	if object.code_section < 0 && util.rz_str_casestr(name, "md1rom") != nil {
		object.code_section = index
		load_code(object, section, content)
	}
	if section.header.data_size >= MIN_DEBUG_SIZE && util.rz_str_casestr(name, "dbginfo") != nil {
		load_symbols(object, section, content)
	}
}

@(private = "file")
load_sections :: proc "contextless" (object: ^Md1img_Object, buffer: ^util.Buffer) {
	size := util.rz_buf_size(buffer)
	offset: u64
	for index in 0 ..< MAX_SECTIONS {
		if offset + MIN_HEADER_SIZE > size {
			break
		}
		section: Md1img_Section
		if !read_section(buffer, offset, &section) {
			break
		}
		if section.data_offset + u64(section.header.data_size) > size {
			log_text(
				.Warn,
				"md1img: section '%s' data exceeds file size, truncating\n",
				name_of(&section),
				#procedure,
			)
			section.header.data_size = u32(size - section.data_offset) if size > section.data_offset else 0
		}
		util.rz_vector_push(&object.sections, &section)
		load_section(object, index, &section, buffer)

		data_size, alignment := section.header.data_size, section.header.alignment
		offset = section.data_offset + u64(data_size)
		if alignment != 0 && data_size % alignment != 0 {
			offset += u64(alignment - data_size % alignment)
		}
	}
	if offset < size {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"md1img: %llu trailing bytes after last section header\n",
			size - offset,
		)
	}
}

@(private = "file")
free_object :: proc "contextless" (object: ^Md1img_Object) {
	util.rz_vector_fini(&object.sections)
	util.rz_pvector_free(object.virtual_files)
	util.rz_pvector_free(object.symbols)
	util.free(object.mtk)
	util.free(object)
}

@(private = "file")
is_loaded :: #force_no_inline proc "contextless" (file: ^Bin_File) -> bool {
	return util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil)
}

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Md1img_Object {
	return (^Md1img_Object)(file.o.bin_obj)
}

@(private = "file")
code_section_of :: #force_inline proc "contextless" (object: ^Md1img_Object) -> ^Md1img_Section {
	return &vector_elements(&object.sections, Md1img_Section)[object.code_section]
}

// The offset of the code in the virtual file of its section.
@(private = "file")
code_offset :: #force_inline proc "contextless" (object: ^Md1img_Object) -> u64 {
	return object.mtk_offset + u64(object.mtk.code_offset)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return(
		util.precondition(buffer != nil) &&
		util.rz_buf_size(buffer) >= MIN_HEADER_SIZE &&
		c.bool(md1img_has_magic(buffer)) \
	)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil) {
		return false
	}
	result := (^Md1img_Object)(util.calloc(1, size_of(Md1img_Object)))
	if result == nil {
		return false
	}
	result.code_section = -1
	util.rz_vector_init(&result.sections, size_of(Md1img_Section), nil, nil)
	result.virtual_files = util.rz_pvector_new(util.Pointer_Free(rz_bin_virtual_file_free))
	if result.virtual_files != nil {
		load_sections(result, buffer)
	}
	if result.sections.len == 0 {
		free_object(result)
		return false
	}
	object.bin_obj = result
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if file != nil && file.o != nil && file.o.bin_obj != nil {
		free_object(object_of(file))
	}
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	object := object_of(file)
	if mtk := object.mtk; mtk != nil {
		dump_append(
			result,
			Bin_Addr {
				paddr = object.mtk_offset + mtk.gfh_offset + u64(mtk.info.jump_offset),
				vaddr = u64(mtk.entry_address),
			},
		)
	}
	return result
}

@(private = "file")
virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_virtual_file_free)) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	for virtual_file in elements(object_of(file).virtual_files, Bin_Virtual_File) {
		if clone := rz_bin_virtual_file_clone(virtual_file); clone != nil {
			append_pointer(result, clone)
		}
	}
	return result
}

// The other sections belong to other processors or address spaces and would overlap with
// the code of the modem.
@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free)) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	object := object_of(file)
	if object.code_section < 0 {
		return result
	}
	section := code_section_of(object)
	name := name_of(section)
	if object.mtk != nil {
		mtk_add_maps(object.mtk, code_offset(object), name, result)
		return result
	}
	dump_append(
		result,
		Bin_Map {
			name = util.rz_str_dup(name),
			vfile_name = util.rz_str_dup(name),
			psize = u64(section.header.data_size),
			vaddr = u64(section.header.memory_address),
			vsize = u64(section.header.data_size),
			perm = io.PERM_R | io.PERM_X,
		},
	)
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free)) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	object := object_of(file)
	if object.mtk != nil && object.mtk.code_size != 0 {
		dump_append(
			result,
			Bin_Section {
				name = util.rz_str_newf("%s.code", name_of(code_section_of(object))),
				paddr = code_offset(object),
				size = u64(object.mtk.code_size),
				vsize = u64(object.mtk.code_size),
				vaddr = MTK_CODE_ADDRESS,
				perm = io.PERM_R | io.PERM_X,
			},
		)
	}
	return result
}

// The offset of an address which one of the two maps of the code contains, or 0.
@(private = "file")
offset_of_address :: #force_inline proc "contextless" (object: ^Md1img_Object, address: u64) -> u64 {
	size := u64(object.mtk.code_size)
	physical := mtk_physical_address(object.mtk)
	if address >= MTK_CODE_ADDRESS && address - MTK_CODE_ADDRESS < size {
		return code_offset(object) + (address - MTK_CODE_ADDRESS)
	}
	if address >= physical && address - physical < size {
		return code_offset(object) + (address - physical)
	}
	return 0
}

// Hot loop, there can be more than 100000 symbols.
@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free)) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	object := object_of(file)
	for symbol in elements(object.symbols, Md1img_Symbol) {
		address := u64(symbol.address)
		dump_append(
			result,
			Bin_Symbol {
				name = util.rz_str_dup(symbol.name),
				vaddr = address,
				paddr = offset_of_address(object, address) if object.mtk != nil else 0,
				size = symbol.size,
				type = BIN_TYPE_FUNC_STR,
			},
		)
	}
	return result
}

// The strings of the container are not useful, the ones of the code are found in its map.
@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return util.rz_pvector_new(nil)
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return mtk_new_info(file, "MediaTek md1img container")
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	root := util.rz_structured_data_new_map() if is_loaded(file) else nil
	if root == nil {
		return nil
	}
	object := object_of(file)
	add(root, "num_sections", u64(object.sections.len), false)
	if list := util.rz_structured_data_map_add_array(root, "sections"); list != nil {
		for &section in vector_elements(&object.sections, Md1img_Section) {
			output := util.rz_structured_data_array_add_map(list)
			if output == nil {
				continue
			}
			util.rz_structured_data_map_add_string(output, "name", name_of(&section))
			add(output, "data_size", u64(section.header.data_size), true)
			add(output, "data_offset", section.data_offset, true)
			dump_add_members(output, &section.header, members[:])
		}
	}
	if object.mtk != nil {
		mtk_add_structure(object.mtk, root)
	}
	if object.symbols != nil {
		add(root, "debug_symbols_count", u64(vector_length(object.symbols)), false)
	}
	return root
}

@(export)
rz_bin_plugin_md1img: Bin_Plugin = {
	name          = "md1img",
	desc          = "MediaTek md1img firmware container",
	license       = "LGPL3",
	author        = "godcodehunter",
	check_buffer  = check_buffer,
	load_buffer   = load_buffer,
	destroy       = destroy,
	baddr         = mtk_code_address,
	entries       = entries,
	virtual_files = virtual_files,
	maps          = maps,
	sections      = sections,
	symbols       = symbols,
	strings       = strings,
	info          = info,
	bin_structure = structure,
}
