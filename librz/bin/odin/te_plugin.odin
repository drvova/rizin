// SPDX-FileCopyrightText: 2013-2019 xvilka <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Te_Object {
	return (^Te_Object)(file.o.bin_obj) if file.o != nil else nil
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	signature: u16
	return buffer_read(buffer, 0, &signature) && signature == TE_SIGNATURE
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && bin_object != nil && buffer != nil) {
		return false
	}
	size := util.rz_buf_size(buffer)
	if size == 0 || size == max(u64) {
		return false
	}
	object := te_new(buffer)
	if object == nil {
		return false
	}
	util.sdb_ns_set(sdb, "info", object.kv)
	bin_object.bin_obj = object
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	te_free(object_of(file))
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	object := object_of(file)
	return object.kv if object != nil else nil
}

@(private = "file")
base_address :: proc "c" (file: ^Bin_File) -> u64 {
	return te_image_base(object_of(file))
}

@(private = "file")
special_symbol :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return te_main(object_of(file)) if symbol == .Main else nil
}

@(private = "file")
new_entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	if entries == nil {
		return nil
	}
	if entry := te_entry(object_of(file)); entry != nil {
		append_pointer(entries, entry)
	}
	return entries
}

@(private = "file")
new_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return te_new_sections(object_of(file))
}

@(private = "file")
new_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	info := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if info == nil {
		return nil
	}
	info.file = util.rz_str_dup(file.file)
	info.bclass = util.rz_str_dup("TE")
	info.rclass = util.rz_str_dup("te")
	info.type = util.rz_str_dup("EXEC (Executable file)")
	te_set_platform(object_of(file), info)
	info.bits = 32
	info.dbg_info = BIN_DBG_STRIPPED
	info.has_va = true
	util.sdb_num_set(file.sdb, "te.bits", u64(info.bits))
	return info
}

@(export)
rz_bin_plugin_te: Bin_Plugin = {
	name         = "te",
	desc         = "TE (Terse Executable)",
	license      = "LGPL3",
	author       = "xvilka",
	get_sdb      = get_sdb,
	load_buffer  = load_buffer,
	destroy      = destroy,
	check_buffer = check_buffer,
	baddr        = base_address,
	binsym       = special_symbol,
	entries      = new_entries,
	maps         = rz_bin_maps_of_file_sections,
	sections     = new_sections,
	info         = new_info,
}
