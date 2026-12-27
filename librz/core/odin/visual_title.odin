// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The line at the top of the visual mode.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Commands are cut to this length
@(private = "file")
COMMAND_LENGTH :: 10

// Fits the block to the screen. In the disassembly the last printed instructions tell how many bytes
// that needs.
@(private = "file")
fit_block_size :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	rows := core.cons.rows
	hexdump_size := rows * c.int(config.rz_config_get_i(core.config, "hex.cols"))
	size: c.int
	switch visual.print_mode {
	case .Hexdump:
		switch {
		case visual.current_format == 3 || visual.current_format == 5 || visual.current_format == 9:
			size = hexdump_size * 4
		case abs(visual.hexdump_mode) % 3 == 0:
			size = hexdump_size
		case:
			size = hexdump_size * 2
		}
	case .Overview, .Strings:
		size = hexdump_size * 2
	case .Disassembly, .Debug:
		size = rows * 5
		if core.print.screen_bounds > 1 {
			size = max(size, min(c.int(core.print.screen_bounds - core.offset + 32), 16 * 1024))
		}
	case:
		return
	}
	rz_core_block_size(core, u32(size))
}

// Seeks to the program counter if it has changed and is not in the next dbg.follow bytes.
@(private = "file")
follow_pc :: proc "contextless" (core: ^Core) {
	if !config.rz_config_get_b(core.config, "cfg.debug") {
		return
	}
	old_pc := &visual_of(core).util.old_pc
	pc := debug.rz_debug_reg_get(core.dbg, "PC")
	if pc == 0 || pc == max(u64) || pc == old_pc^ {
		return
	}
	old_pc^ = pc
	distance := c.int(config.rz_config_get_i(core.config, "dbg.follow"))
	if distance < 0 {
		rz_core_seek(core, pc + u64(distance), true)
	} else if distance > 0 && (pc < core.offset || pc >= core.offset + u64(distance)) {
		rz_core_seek(core, pc, true)
	}
}

@(private = "file")
current_file_name :: proc "contextless" (core: ^Core) -> cstring {
	fd: c.int
	if file_map := io.rz_io_map_get(core.io, core.offset); file_map != nil {
		fd = file_map.fd
	} else if core.file != nil {
		fd = core.file.fd
	} else {
		return ""
	}
	descriptor := io.rz_io_desc_get(core.io, fd)
	return descriptor.name if descriptor != nil else ""
}

// How far the start of the current map is in the file.
@(private = "file")
append_file_position :: proc "contextless" (core: ^Core, title: ^util.String_Buffer) {
	size := io.rz_io_size(core.io)
	if size == max(u64) {
		return
	}
	position := core.offset
	if file_map := io.rz_io_map_get(core.io, core.offset); file_map != nil {
		position = file_map.delta
	}
	percentage := c.int(position * 100 / size) if size != 0 && position <= size else 0
	util.rz_strbuf_appendf(title, "%d%% ", percentage)
}

// Appends a letter for every print mode, in upper case for the current one, and the format.
@(private = "file")
append_print_mode :: proc "contextless" (core: ^Core, title: ^util.String_Buffer) {
	letters := [len(Visual_Mode)]u8{'x', 'a', 'd', 'v', 'c'}
	visual := visual_of(core)
	if int(visual.print_mode) < len(letters) {
		letters[visual.print_mode] -= 'a' - 'A'
	}
	util.rz_strbuf_appendf(
		title,
		"[%.*s]%d",
		c.int(len(letters)),
		cstring(&letters[0]),
		visual.current_format,
	)
}

@(private = "file")
append_position :: proc "contextless" (core: ^Core, title: ^util.String_Buffer) {
	p := core.print
	if !p.cur_enabled {
		util.rz_strbuf_append(title, " ")
		append_print_mode(core, title)
		util.rz_strbuf_append(title, " ")
		append_file_position(core, title)
		util.rz_strbuf_appendf(title, "%d %s", core.blocksize, current_file_name(core))
		return
	}
	util.rz_strbuf_append(title, " *" if p.ocur == -1 else " ")
	util.rz_strbuf_appendf(title, "0x%08llx ", core.offset + u64(p.cur))
	append_print_mode(core, title)
	if p.ocur == -1 {
		util.rz_strbuf_appendf(title, " ($$+0x%x)", p.cur)
	} else {
		_, count := visual_selection(p)
		util.rz_strbuf_appendf(title, " [0x%x..0x%x] %d", p.ocur, p.cur, count)
	}
}

@(private = "file")
append_command :: proc "contextless" (core: ^Core, title: ^util.String_Buffer, flag_name: cstring) {
	command := config.rz_config_get(core.config, "cmd.visual")
	if util.str_is_empty(command) {
		command = visual_print_command(core)
	}
	is_cut := len(command) >= COMMAND_LENGTH
	util.rz_strbuf_appendf(
		title,
		"]> %.*s%s ",
		c.int(COMMAND_LENGTH),
		command,
		cstring(".." if is_cut else ""),
	)
	if flag_name != nil {
		util.rz_strbuf_appendf(title, "@ %s", flag_name)
	}
	util.rz_strbuf_append(title, "\n")
}

// Prints the title with the position and the command, and the tabs. Before that it changes the block
// size and follows the program counter.
@(private)
print_visual_title :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	if visual.util.old_pc == 0 {
		visual.util.old_pc = debug.rz_debug_reg_get(core.dbg, "PC")
	}
	if visual.auto_block_size {
		fit_block_size(core)
	}
	print_flag_zones(core)
	follow_pc(core)

	flag_name := rz_core_addr_get_flag_offset(core.flags, visual_address(core))
	defer util.free(rawptr(flag_name))
	core.print.cur = max(core.print.cur, 0)

	title: util.String_Buffer
	util.rz_strbuf_init(&title)
	defer util.rz_strbuf_fini(&title)
	color := core.cons.current.pal.prompt
	if visual.color != 0 {
		util.rz_strbuf_append(&title, text_or_empty(color))
	}
	is_wide := bool(core.print.wide_offsets) && core.dbg.bits & debug.BITS_64 != 0
	util.rz_strbuf_appendf(&title, "[0x%0*llx", c.int(16 if is_wide else 8), core.offset)
	if visual.insert_mode {
		util.rz_strbuf_appendf(&title, " + %d> * INSERT MODE *\n", core.print.cur)
	} else {
		append_position(core, &title)
		append_command(core, &title, flag_name)
	}
	append_visual_tab_line(core, &title, color)
	if visual.color != 0 {
		util.rz_strbuf_append(&title, cons.ANSI_RESET)
	}
	cons.rz_cons_strcat(core.cons, cstring(util.rz_strbuf_get(&title)))
}
