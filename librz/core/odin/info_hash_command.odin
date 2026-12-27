// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The command it for the hashes of the current file.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Hashes of the same type are compared.
@(private = "file")
has_changed :: proc "contextless" (old, new: []rawptr) -> bool {
	for a in old {
		a := (^binary.Bin_File_Hash)(a)
		for b in new {
			b := (^binary.Bin_File_Hash)(b)
			if a.type == b.type && a.hex != b.hex {
				return true
			}
		}
	}
	return false
}

// Shows the differences in the style of a diff.
@(private = "file")
print_changes :: proc "contextless" (old, new: []rawptr) {
	for i in 0 ..< max(len(old), len(new)) {
		before := (^binary.Bin_File_Hash)(old[i]) if i < len(old) else nil
		after := (^binary.Bin_File_Hash)(new[i]) if i < len(new) else nil
		if before != nil && after != nil {
			if before.type != after.type {
				util.rz_log(#procedure, #file, #line, .Error, nil, "core: Wrong file hashes structure\n")
			}
			if before.hex == after.hex {
				libc.fprintf(libc.stderr, "= %s %s\n", after.type, after.hex)
				continue
			}
		}
		if before != nil {
			libc.fprintf(libc.stderr, "- %s %s\n", before.type, before.hex)
		}
		if after != nil {
			libc.fprintf(libc.stderr, "+ %s %s\n", after.type, after.hex)
		}
	}
}

// The names of old hashes start with 'o' in JSON.
@(private = "file")
print_json :: proc "contextless" (pj: ^util.Pj, old, new: []rawptr) {
	util.pj_o(pj)
	for value in new {
		hash := (^binary.Bin_File_Hash)(value)
		util.pj_ks(pj, hash.type, hash.hex)
	}
	for value in old {
		hash := (^binary.Bin_File_Hash)(value)
		key := util.rz_str_newf("o%s", hash.type)
		util.pj_ks(pj, key, hash.hex)
		util.free(rawptr(key))
	}
	util.pj_end(pj)
}

// Computes the hashes and compares them with those of the last time.
@(export)
rz_cmd_info_hashes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil || binary.rz_bin_object_get_info(object) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot get bin info\n")
		return .Error
	}
	file := info_current_file(core)
	if file == nil {
		return .Error
	}
	limit := config.rz_config_get_i(core.config, "bin.hashlimit")
	hashes := binary.rz_bin_file_compute_hashes(core.bin, file, limit)
	if hashes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Computing file hashes failed\n")
		return .Error
	}
	// from now on the file owns the new hashes
	old_hashes := binary.rz_bin_file_set_hashes(core.bin, hashes)
	defer util.rz_pvector_free(old_hashes)
	new := util.pointers(hashes)
	old := util.pointers(old_hashes) if old_hashes != nil else nil
	is_changed := has_changed(old, new)
	#partial switch state.mode {
	case .Json:
		print_json(state.d.pj, old if is_changed else nil, new)
	case .Standard:
		if is_changed {
			print_changes(old, new)
			break
		}
		for value in new {
			hash := (^binary.Bin_File_Hash)(value)
			cons.rz_cons_printf(core.cons, "%s %s\n", hash.type, hash.hex)
		}
	case:
		util.warn_if_reached()
	}
	return .Ok
}
