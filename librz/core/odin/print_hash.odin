// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The hash of the block and pictures of it.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import hash "rz:hash/odin"
import util "rz:util/odin"

// The size of a picture with the space around it
@(private = "file")
PICTURE_WIDTH :: 20
@(private = "file")
PICTURE_HEIGHT :: 11

rz_cmd_print_hash_cfg_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	plugin := hash.rz_hash_plugin_by_name(core.hash, argv[1])
	if plugin == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "algorithm '%s' does not exist\n", argv[1])
		return .Error
	}
	digest := hash.rz_hash_cfg_calculate_small_block_string(
		core.hash,
		plugin.name,
		loaded_block(core),
		u64(core.blocksize),
		nil,
		false,
	)
	return print_owned_line(core, ([^]u8)(digest))
}

rz_cmd_print_hash_cfg_algo_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_hash_plugins_print(core.hash, state, core.cons)
}

rz_print_key_randomart_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := u32(min(evaluate_argument(core, argc, argv, 1, u64(core.blocksize)), u64(core.blocksize)))
	if length == 0 {
		return .Error
	}
	picture := hash.rz_hash_cfg_randomart(loaded_block(core), length, core.offset)
	print_owned_line(core, picture)
	return .Ok
}

// Pictures of the blocks after the seek
rz_print_key_mosaic_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := u32(min(evaluate_argument(core, argc, argv, 1, u64(core.blocksize)), u64(core.blocksize)))
	if length == 0 {
		return .Error
	}
	height: c.int
	width := cons.rz_cons_get_size(core.cons, &height)
	columns := width / PICTURE_WIDTH
	rows := max(height / (PICTURE_HEIGHT + 1), 1)
	canvas := cons.rz_cons_canvas_new(width, rows * PICTURE_HEIGHT, core.cons)
	if canvas == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot create a canvas of %d columns and %d rows\n",
			width,
			rows * PICTURE_HEIGHT,
		)
		return .Error
	}
	defer cons.rz_cons_canvas_free(canvas)
	start := core.offset
	for row in 0 ..< rows {
		for column in 0 ..< columns {
			cons.rz_cons_canvas_gotoxy(canvas, column * PICTURE_WIDTH, row * PICTURE_HEIGHT)
			core.offset += u64(length)
			rz_core_block_read(core)
			picture := hash.rz_hash_cfg_randomart(loaded_block(core), length, core.offset)
			defer util.free(picture)
			cons.rz_cons_canvas_write(canvas, cstring(picture))
		}
	}
	cons.rz_cons_canvas_print(core.cons, canvas)
	core.offset = start
	rz_core_block_read(core)
	cons.rz_cons_newline(core.cons)
	return .Ok
}
