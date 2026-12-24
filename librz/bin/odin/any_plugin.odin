// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import magic "rz:magic/odin"
import util "rz:util/odin"

// The loader for files which no other one knows.

// Returns the description of the content by the magic database, or nil.
@(private = "file")
new_file_type :: proc "contextless" (buffer: ^util.Buffer) -> cstring {
	database := magic.rz_magic_new()
	if database == nil {
		return nil
	}
	defer magic.rz_magic_free(database)
	path := util.rz_path_new()
	if path == nil {
		return nil
	}
	defer util.rz_path_free(path)
	directory := util.rz_path_system(path, RZ_SDB + "/magic")
	if directory == nil {
		return nil
	}
	defer util.free(directory)
	magic.rz_magic_load(database, cstring(directory))
	// The bytes after the end of a smaller file are 0.
	start: [4096]u8
	util.rz_buf_read_at(buffer, 0, &start[0], size_of(start))
	return magic.rz_magic_buffer(database, &start[0], size_of(start))
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return true
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.lang = ""
	result.file = util.rz_str_dup(file.file)
	result.type = new_file_type(file.buf)
	result.big_endian = ODIN_ENDIAN == .Big
	return result
}

@(export)
rz_bin_plugin_any: Bin_Plugin = {
	name        = "any",
	desc        = "Dummy format binary",
	license     = "LGPL3",
	author      = "nibble",
	load_buffer = load_buffer,
	baddr       = baddr,
	info        = info,
}
