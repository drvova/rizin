// SPDX-FileCopyrightText: 2014-2020 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

@(private = "file")
free_module :: proc "c" (data: rawptr) {
	module := (^Pdb_Dbi_Module)(data)
	if module != nil {
		util.free(module.module_name)
		util.free(module.object_file_name)
		util.free(module)
	}
}

pdb_free_dbi_stream :: proc "contextless" (stream: ^Pdb_Dbi_Stream) {
	if stream != nil {
		util.rz_pvector_free(stream.modules)
		util.free(stream)
	}
}

@(private = "file")
parse_header :: proc "contextless" (r: ^Pdb_Reader, header: ^Pdb_Dbi_Header) -> bool {
	return(
		pdb_read(r, &header.version_signature) &&
		pdb_read(r, &header.version_header) &&
		pdb_read(r, &header.age) &&
		pdb_read(r, &header.global_stream_index) &&
		pdb_read(r, &header.build_number) &&
		pdb_read(r, &header.public_stream_index) &&
		pdb_read(r, &header.pdb_dll_version) &&
		pdb_read(r, &header.sym_record_stream) &&
		pdb_read(r, &header.pdb_dll_rbld) &&
		pdb_read(r, &header.mod_info_size) &&
		pdb_read(r, &header.section_contribution_size) &&
		pdb_read(r, &header.section_map_size) &&
		pdb_read(r, &header.source_info_size) &&
		pdb_read(r, &header.type_server_map_size) &&
		pdb_read(r, &header.mfc_type_server_index) &&
		pdb_read(r, &header.optional_dbg_header_size) &&
		pdb_read(r, &header.ec_substream_size) &&
		pdb_read(r, &header.flags) &&
		pdb_read(r, &header.machine) &&
		pdb_read(r, &header.padding) \
	)
}

@(private = "file")
parse_debug_header :: proc "contextless" (r: ^Pdb_Reader, header: ^Pdb_Dbi_Debug_Header) -> bool {
	return(
		pdb_read(r, &header.fpo) &&
		pdb_read(r, &header.exception) &&
		pdb_read(r, &header.fixup) &&
		pdb_read(r, &header.omap_to_src) &&
		pdb_read(r, &header.omap_from_src) &&
		pdb_read(r, &header.section_hdr) &&
		pdb_read(r, &header.token_rid_map) &&
		pdb_read(r, &header.xdata) &&
		pdb_read(r, &header.pdata) &&
		pdb_read(r, &header.new_fpo) &&
		pdb_read(r, &header.section_hdr_orig) \
	)
}

@(private = "file")
parse_section_contribution :: proc "contextless" (r: ^Pdb_Reader, section: ^Pdb_Section_Contribution) -> bool {
	padding: u16
	return(
		pdb_read(r, &section.offset.section_index) &&
		pdb_read(r, &padding) &&
		pdb_read(r, &section.offset.offset) &&
		pdb_read(r, &section.size) &&
		pdb_read(r, &section.characteristics) &&
		pdb_read(r, &section.module) &&
		pdb_read(r, &section.pad) &&
		pdb_read(r, &section.data_crc) &&
		pdb_read(r, &section.reloc_crc) \
	)
}

@(private = "file")
parse_module :: proc "contextless" (r: ^Pdb_Reader, module: ^Pdb_Dbi_Module) -> bool {
	return(
		pdb_read(r, &module.opened) &&
		parse_section_contribution(r, &module.section) &&
		pdb_read(r, &module.flags) &&
		pdb_read(r, &module.stream) &&
		pdb_read(r, &module.symbols_size) &&
		pdb_read(r, &module.line_size) &&
		pdb_read(r, &module.c13_line_size) &&
		pdb_read(r, &module.files) &&
		pdb_read(r, &module.pad) &&
		pdb_read(r, &module.filename_offsets) &&
		pdb_read(r, &module.source) &&
		pdb_read(r, &module.compiler) &&
		pdb_read_string(r, &module.module_name) &&
		pdb_read_string(r, &module.object_file_name) &&
		pdb_align(r, 4) \
	)
}

@(private = "file")
parse_modules :: proc "contextless" (r: Pdb_Reader, dbi: ^Pdb_Dbi_Stream) -> bool {
	dbi.modules = util.rz_pvector_new(free_module)
	if dbi.modules == nil {
		return false
	}
	r := r
	for !pdb_at_end(&r) {
		module := (^Pdb_Dbi_Module)(util.calloc(1, size_of(Pdb_Dbi_Module)))
		if module == nil {
			return false
		}
		if !parse_module(&r, module) {
			free_module(module)
			return false
		}
		util.rz_vector_push(&dbi.modules.v, &module)
	}
	return true
}

pdb_parse_dbi_stream :: proc "contextless" (pdb: ^Pdb, stream: ^Pdb_Stream) -> bool {
	dbi := (^Pdb_Dbi_Stream)(util.calloc(1, size_of(Pdb_Dbi_Stream)))
	if dbi == nil {
		log_error("Error allocating memory.\n", #procedure)
		return false
	}
	pdb.dbi = dbi
	r := pdb_open_stream(stream)
	header := &dbi.header
	parse_header(&r, header) or_return
	dbi.header_size = u64(r.offset)
	parse_modules(pdb_take(&r, int(header.mod_info_size)), dbi) or_return

	// The debug header comes behind the other substreams, which are not parsed.
	r.offset += int(header.section_contribution_size)
	r.offset += int(header.section_map_size)
	r.offset += int(header.source_info_size)
	r.offset += int(header.type_server_map_size)
	r.offset += int(header.ec_substream_size)
	parse_debug_header(&r, &dbi.debug_header) or_return
	pdb_close_stream(stream, r)
	return true
}
