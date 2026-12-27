// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands r and rb.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
opened_file_size :: proc "contextless" (core: ^Core) -> (size: u64, ok: bool) {
	if core.file == nil {
		return 0, false
	}
	size = io.rz_io_fd_size(core.io, core.file.fd)
	return size, size != max(u64)
}

@(private = "file")
resize_by :: proc "contextless" (core: ^Core, delta: i64) -> Command_Status {
	size, ok := opened_file_size(core)
	if !ok {
		return .Error
	}
	if delta < 0 && u64(-delta) > size {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot remove more than the %lld bytes of the file\n",
			size,
		)
		return .Error
	}
	return data_status(bool(rz_core_file_resize_delta(core, delta)))
}

// The current offset becomes the new base address.
@(export)
rz_rebase_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	old_base := data_number(core, argv[1])
	debug.rz_debug_bp_rebase(core.dbg, old_base, core.offset)
	binary.rz_bin_set_baddr(core.bin, core.offset)
	flag.rz_flag_move(core.flags, old_base, core.offset)
	if file := binary.rz_bin_cur(core.bin); file != nil {
		rz_core_bin_apply_all_info(core, file)
	}
	return .Ok
}

@(export)
rz_resize_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	old_size, ok := opened_file_size(core)
	if !ok {
		return .Error
	}
	if argc > 1 {
		new_size := data_number(core, argv[1])
		if new_size == 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid new file size\n")
			return .Error
		}
		return data_status(bool(rz_core_file_resize(core, new_size)))
	}
	#partial switch state.mode {
	case .Json:
		util.pj_o(state.d.pj)
		util.pj_kn(state.d.pj, "size", old_size)
		util.pj_end(state.d.pj)
	case .Standard:
		cons.rz_cons_printf(core.cons, "%lld\n", i64(old_size))
	case:
		util.warn_if_reached()
	}
	return .Ok
}

@(export)
rz_resize_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return resize_by(core, -i64(data_number(core, argv[1])))
}

@(export)
rz_resize_insert_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return resize_by(core, i64(data_number(core, argv[1])))
}

@(export)
rz_resize_human_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size, ok := opened_file_size(core)
	if !ok {
		return .Error
	}
	text: [8]u8
	util.rz_num_units(raw_data(&text), len(text), size)
	cons.rz_cons_println(core.cons, cstring(raw_data(&text)))
	return .Ok
}
