// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of `b`, which change the size of the block at the seek.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(export)
rz_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc > 1 {
		rz_core_block_size(core, u32(util.rz_num_math_ut64(core.num, argv[1])))
		return .Ok
	}
	#partial switch state.mode {
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ki(pj, "blocksize", c.int(core.blocksize))
		util.pj_ki(pj, "blocksize_limit", c.int(core.blocksize_max))
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(core.cons, "0x%x\n", core.blocksize)
	case:
		util.warn_if_reached()
	}
	return .Ok
}

@(export)
rz_block_decrease_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_block_size(core, core.blocksize - u32(util.rz_num_math_ut64(core.num, argv[1])))
	return .Ok
}

@(export)
rz_block_increase_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_block_size(core, core.blocksize + u32(util.rz_num_math_ut64(core.num, argv[1])))
	return .Ok
}

@(export)
rz_block_flag_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := flag.rz_flag_get(core.flags, argv[1])
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find flag named \"%s\"\n", argv[1])
		return .Error
	}
	rz_core_block_size(core, u32(item.size))
	return .Ok
}

@(export)
rz_block_max_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc > 1 {
		core.blocksize_max = u32(util.rz_num_math_ut64(core.num, argv[1]))
	} else {
		cons.rz_cons_printf(core.cons, "0x%x\n", core.blocksize_max)
	}
	return .Ok
}
