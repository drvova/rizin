// SPDX-FileCopyrightText: 2018 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Shared libraries with extensions of an ESIL VM. Their number of users is counted,
// and the last one unloads them.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(export)
rz_analysis_esil_sources_init :: proc "c" (esil: ^Esil) {
	if esil != nil && esil.sources == nil {
		// 0 stands for what the analysis plugins define.
		esil.sources = util.rz_id_storage_new(1, max(u32))
	}
}

// Returns the id of the library, or 0 on failure.
@(export)
rz_analysis_esil_load_source :: proc "c" (esil: ^Esil, path: cstring) -> u32 {
	if !util.precondition(esil != nil && !util.str_is_empty(path)) {
		return 0
	}
	source := (^Esil_Source)(util.calloc(1, size_of(Esil_Source)))
	if source == nil {
		return 0
	}
	source.content = util.rz_sys_dlopen(path)
	if source.content == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "esil: cannot load library (no content)\n")
		util.free(source)
		return 0
	}
	rz_analysis_esil_sources_init(esil)
	if !util.rz_id_storage_add(esil.sources, source, &source.id) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "esil: cannot add to id storage\n")
		util.rz_sys_dlclose(source.content)
		util.free(source)
		return 0
	}
	return source.id
}

@(private = "file")
find_source :: proc "contextless" (esil: ^Esil, src_id: u32) -> ^Esil_Source {
	if esil == nil || esil.sources == nil {
		return nil
	}
	return (^Esil_Source)(util.rz_id_storage_get(esil.sources, src_id))
}

// Returns the handle of the library.
@(export)
rz_analysis_esil_get_source :: proc "c" (esil: ^Esil, src_id: u32) -> rawptr {
	source := find_source(esil, src_id)
	return source.content if source != nil else nil
}

@(export)
rz_analysis_esil_claim_source :: proc "c" (esil: ^Esil, src_id: u32) -> c.bool {
	source := find_source(esil, src_id)
	if source == nil {
		return false
	}
	source.claimed += 1
	return true
}

@(export)
rz_analysis_esil_release_source :: proc "c" (esil: ^Esil, src_id: u32) {
	source := find_source(esil, src_id)
	if source == nil {
		return
	}
	if source.claimed > 1 {
		source.claimed -= 1
		return
	}
	util.rz_id_storage_delete(esil.sources, src_id)
	util.rz_sys_dlclose(source.content)
	util.free(source)
}

@(private = "file")
unload_source :: proc "c" (user, data: rawptr, id: u32) -> c.bool {
	source := (^Esil_Source)(data)
	if source != nil {
		util.rz_sys_dlclose(source.content)
	}
	util.free(source)
	return true
}

@(export)
rz_analysis_esil_sources_fini :: proc "c" (esil: ^Esil) {
	if esil != nil && esil.sources != nil {
		util.rz_id_storage_foreach(esil.sources, unload_source, nil)
		util.rz_id_storage_free(esil.sources)
		esil.sources = nil
	}
}
