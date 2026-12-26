// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Memory maps of the debugged program, and bars which show where address ranges are.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cmd/cmd_api.c
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

// Mirrors RZ_FLAGS_FS_DEBUG_MAPS.
FLAGS_SPACE_DEBUG_MAPS :: "maps"

@(private = "file")
COLOR_RESET :: "\x1b[0m"

// Mirrors UTF_BLOCK, RUNE_LINE_HORIZ and RUNE_LONG_LINE_HORIZ.
@(private = "file")
BLOCK :: "\u2588"
@(private = "file")
LINE :: "\u2500"
@(private = "file")
LONG_LINE :: "\u2015"

// The columns of the console which are not available for the bars.
@(private = "file")
MAP_TEXT_WIDTH :: 90
@(private = "file")
TABLE_TEXT_WIDTH :: 80
@(private = "file")
DEFAULT_BAR_WIDTH :: 30

// The names of maps can be used as names of flags. The result is owned.
@(private = "file")
map_name :: proc "contextless" (area: ^debug.Debug_Map) -> cstring {
	permissions := util.rz_str_rwx_i(area.perm)
	name: cstring
	if util.str_is_empty(area.name) {
		name = util.rz_str_newf("%08llx.%s", area.addr, permissions)
	} else {
		name = util.rz_str_newf("%s.%s", area.name, permissions)
	}
	util.rz_name_filter(([^]u8)(name), 0, true)
	return name
}

@(private = "file")
contains :: proc "contextless" (area: ^debug.Debug_Map, addr: u64) -> bool {
	return addr >= area.addr && addr < area.addr_end
}

@(private = "file")
print_map_json :: proc "contextless" (pj: ^util.Pj, area: ^debug.Debug_Map) {
	util.pj_o(pj)
	if !util.str_is_empty(area.name) {
		util.pj_ks(pj, "name", area.name)
	}
	if !util.str_is_empty(area.file) {
		util.pj_ks(pj, "file", area.file)
	}
	util.pj_kn(pj, "addr", area.addr)
	util.pj_kn(pj, "addr_end", area.addr_end)
	util.pj_ks(pj, "type", "u" if area.user != 0 else "s")
	util.pj_ks(pj, "perm", util.rz_str_rwx_i(area.perm))
	util.pj_end(pj)
}

@(private = "file")
text_or_unknown :: proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else "?"
}

// Returns the borrowed name of the flag at the map, or "" if it says the same as the name of the map.
@(private = "file")
flag_name_of_map :: proc "contextless" (dbg: ^debug.Debug, area: ^debug.Debug_Map) -> cstring {
	if dbg.corebind.getName == nil {
		return ""
	}
	name := dbg.corebind.getName(dbg.corebind.core, area.addr)
	if name == nil || area.name == nil {
		return text_or_empty(name)
	}
	filtered := util.rz_str_newf("map.%s", area.name)
	util.rz_name_filter(([^]u8)(filtered)[len("map."):], 0, true)
	is_same := name == filtered
	util.free(rawptr(filtered))
	return "" if is_same else name
}

@(private = "file")
print_map :: proc "contextless" (
	dbg: ^debug.Debug,
	area: ^debug.Debug_Map,
	addr: u64,
	state: ^Command_Output,
) {
	size: [8]u8
	permissions := util.rz_str_rwx_i(area.perm)
	type: cstring = "sys" if area.shared else "usr"
	#partial switch state.mode {
	case .Quiet:
		name := map_name(area)
		util.rz_num_units(&size[0], len(size), area.addr_end - area.addr)
		cons.rz_cons_printf(
			dbg.cons,
			"0x%016llx - 0x%016llx %6s %5s %s\n",
			area.addr,
			area.addr_end,
			cstring(&size[0]),
			permissions,
			name,
		)
		util.free(rawptr(name))
	case .Table:
		util.rz_num_units(&size[0], len(size), area.size)
		util.rz_table_add_rowf(
			state.d.t,
			"xxssbsss",
			area.addr,
			area.addr_end,
			type,
			cstring(&size[0]),
			area.user,
			permissions,
			text_or_unknown(area.file),
			text_or_unknown(area.name),
		)
	case:
		is_64_bit := dbg.bits & debug.BITS_64 != 0
		flag_name := flag_name_of_map(dbg, area)
		util.rz_num_units(&size[0], len(size), area.size)
		cons.rz_cons_printf(
			dbg.cons,
			"0x%016llx - 0x%016llx %c %s %6s %c %s %s %s%s%s\n" if is_64_bit else "0x%08llx - 0x%08llx %c %s %6s %c %s %s %s%s%s\n",
			area.addr,
			area.addr_end,
			c.int('*') if contains(area, addr) else c.int('-'),
			type,
			cstring(&size[0]),
			c.int('u') if area.user != 0 else c.int('s'),
			permissions,
			text_or_unknown(area.name),
			text_or_unknown(area.file),
			cstring("") if util.str_is_empty(flag_name) else cstring(" ; "),
			flag_name,
		)
	}
}

// Replaces the flags of the space "maps" by the current maps.
@(export)
rz_core_debug_map_update_flags :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil) {
		return
	}
	flag.rz_flag_unset_all_in_space(core.flags, FLAGS_SPACE_DEBUG_MAPS)
	if debug.rz_debug_is_dead(core.dbg) {
		return
	}
	debug.rz_debug_map_sync(core.dbg)
	util.rz_spaces_push(&core.flags.spaces, FLAGS_SPACE_DEBUG_MAPS)
	for is_user in ([2]c.bool{false, true}) {
		maps := debug.rz_debug_map_list(core.dbg, is_user)
		for node := maps.head if maps != nil else nil; node != nil; node = node.next {
			area := (^debug.Debug_Map)(node.val)
			name := map_name(area)
			if name != nil {
				flag.rz_flag_set_next(core.flags, name, area.addr, u32(area.addr_end - area.addr))
				util.free(rawptr(name))
			}
		}
	}
	util.rz_spaces_pop(&core.flags.spaces)
}

// The mode Long only prints the map which contains the address.
@(export)
rz_core_debug_map_print :: proc "c" (core: ^Core, addr: u64, state: ^Command_Output) {
	if !util.precondition(core != nil) || core.dbg == nil {
		return
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"xxssbsss",
		cstring("begin"),
		cstring("end"),
		cstring("type"),
		cstring("size"),
		cstring("user"),
		cstring("perms"),
		cstring("file"),
		cstring("name"),
	)
	for is_user in ([2]c.bool{false, true}) {
		maps := debug.rz_debug_map_list(core.dbg, is_user)
		for node := maps.head if maps != nil else nil; node != nil; node = node.next {
			area := (^debug.Debug_Map)(node.val)
			if state.mode == .Json {
				print_map_json(state.d.pj, area)
			} else if state.mode != .Long || contains(area, addr) {
				print_map(core.dbg, area, addr, state)
			}
		}
	}
	rz_cmd_state_output_array_end(state)
}

@(private = "file")
compare_maps :: proc "c" (a, b, user: rawptr) -> c.int {
	first, second := (^debug.Debug_Map)(a).addr, (^debug.Debug_Map)(b).addr
	return c.int(first > second) - c.int(first < second)
}

// The addresses which a bar shows.
@(private = "file")
Bar_Scale :: struct {
	start:  u64,
	// Number of bytes for each column. The bar is not usable if it is 0.
	column: u64,
	width:  int,
}

@(private = "file")
bar_width :: proc "contextless" (available, used: c.int) -> int {
	return int(available - used) if available - used >= 1 else DEFAULT_BAR_WIDTH
}

// The scale of the maps from the node to the end of the list.
@(private = "file")
scale_of_maps :: proc "contextless" (first: ^util.List_Node, width: int) -> Bar_Scale {
	start, end := max(u64), u64(0)
	for node := first; node != nil; node = node.next {
		area := (^debug.Debug_Map)(node.val)
		start = min(start, area.addr)
		end = max(end, area.addr_end)
	}
	return Bar_Scale{start, (end - start) / u64(width) if end > start else 0, width}
}

@(private = "file")
append_bar :: proc "contextless" (
	buffer: ^util.String_Buffer,
	scale: Bar_Scale,
	addr, end: u64,
	block, line, prefix, suffix: cstring,
) {
	for i in 0 ..< scale.width {
		first := scale.start + u64(i) * scale.column
		next := scale.start + u64(i + 1) * scale.column
		util.rz_strbuf_append(buffer, prefix)
		util.rz_strbuf_append(buffer, block if addr < next && end > first else line)
		util.rz_strbuf_append(buffer, suffix)
	}
}

@(private = "file")
map_color :: proc "contextless" (palette: ^cons.Printable_Palette, permissions: c.int) -> cstring {
	switch {
	case permissions & io.PERM_W != 0 && permissions & io.PERM_X != 0:
		return palette.widget_sel
	case permissions & io.PERM_X != 0:
		return palette.ai_exec
	case permissions & io.PERM_W != 0:
		return palette.ai_write
	case permissions & io.PERM_R != 0:
		return palette.ai_read
	}
	return ""
}

@(private = "file")
print_map_bars :: proc "contextless" (dbg: ^debug.Debug, maps: ^util.List, addr: u64, use_colors: bool) {
	console := (^Core)(dbg.corebind.core).cons
	block: cstring = BLOCK if console.use_utf8 else "#"
	line: cstring = LINE if console.use_utf8 else "-"
	width := bar_width(cons.rz_cons_get_size(dbg.cons, nil), MAP_TEXT_WIDTH)
	util.rz_list_sort(maps, compare_maps, nil)
	scale := scale_of_maps(maps.head, width)
	if scale.column == 0 {
		return
	}
	is_64_bit := dbg.bits & debug.BITS_64 != 0
	last := scale.start
	for node := maps.head; node != nil; node = node.next {
		area := (^debug.Debug_Map)(node.val)
		if area.addr - last > u64(max(u32)) {
			// Do not waste the bar with the hole in front of this map
			scale = scale_of_maps(node, width)
		}
		last = area.addr
		color := map_color(&console.current.pal, area.perm) if use_colors else ""
		reset: cstring = COLOR_RESET if use_colors else ""
		// The bar has no color for maps without permissions
		bar_reset: cstring = "" if util.str_is_empty(color) else COLOR_RESET
		size: [8]u8
		util.rz_num_units(&size[0], len(size), area.size)
		cons.rz_cons_printf(
			dbg.cons,
			"map %5s %c %s0x%016llx%s %s|%s" if is_64_bit else "map %5s %c %s0x%08llx%s %s|%s",
			cstring(&size[0]),
			c.int('*') if contains(area, addr) else c.int('-'),
			color,
			area.addr,
			reset,
			color,
			bar_reset,
		)
		bar: util.String_Buffer
		util.rz_strbuf_init(&bar)
		append_bar(&bar, scale, area.addr, area.addr_end, block, line, color, bar_reset)
		cons.rz_cons_strcat(dbg.cons, cstring(util.rz_strbuf_get(&bar)))
		util.rz_strbuf_fini(&bar)
		cons.rz_cons_printf(
			dbg.cons,
			"%s|%s %s0x%016llx%s %s%s%s %s\n" if is_64_bit else "%s|%s %s0x%08llx%s %s%s%s %s\n",
			color,
			bar_reset,
			color,
			area.addr_end,
			reset,
			color,
			util.rz_str_rwx_i(area.perm),
			bar_reset,
			area.name,
		)
	}
}

@(export)
rz_debug_map_list_visual :: proc "c" (dbg: ^debug.Debug, addr: u64, input: cstring, colors: c.int) {
	if dbg == nil {
		return
	}
	for is_user in ([2]c.bool{false, true}) {
		maps := debug.rz_debug_map_list(dbg, is_user)
		if maps != nil {
			print_map_bars(dbg, maps, addr, colors != 0)
		}
	}
}

@(export)
rz_debug_traces_ascii :: proc "c" (dbg: ^debug.Debug, offset: u64) {
	if !util.precondition(dbg != nil) {
		return
	}
	list := debug.rz_debug_traces_info(dbg, offset)
	table := util.rz_table_new()
	console := (^Core)(dbg.corebind.core).cons
	if console != nil {
		if console.use_utf8_curvy {
			util.rz_table_set_char_mode(table, .UTF8_Curvy)
		} else if console.use_utf8 {
			util.rz_table_set_char_mode(table, .UTF8)
		}
	}
	width := cons.rz_cons_get_size(dbg.cons, nil)
	rz_core_debug_listinfo_to_table(table, list, offset, 1, width, dbg.iob.io.va != 0)
	text := util.rz_table_tostring(table)
	cons.rz_cons_printf(dbg.cons, "\n%s\n", text)
	util.free(text)
	util.rz_table_free(table)
	util.rz_list_free(list)
}

@(private = "file")
interval_contains :: proc "contextless" (interval: util.Address_Interval, addr: u64) -> bool {
	end := interval.addr + interval.size
	// 0 is the end of the address space
	return interval.addr <= addr && (end == 0 || addr < end)
}

// Adds a row with a bar for each ^Debug_List_Info of the list, which can be nil. The last row marks
// length bytes from the address seek, which is a virtual one if va is set.
@(export)
rz_core_debug_listinfo_to_table :: proc "c" (
	table: ^util.Table,
	list: ^util.List,
	seek, length: u64,
	width: c.int,
	va: c.bool,
) {
	if !util.precondition(table != nil) {
		return
	}
	table.show_header = false
	is_ascii := table.character_mode == .ASCII
	block: cstring = "#" if is_ascii else BLOCK
	line: cstring = "-" if is_ascii else LONG_LINE
	util.rz_table_set_columnsf(
		table,
		"sxsxsss",
		cstring("No."),
		cstring("start"),
		cstring("blocks"),
		cstring("end"),
		cstring("perms"),
		cstring("extra"),
		cstring("name"),
	)
	// max(u64) means unknown
	start, end := max(u64), max(u64)
	first := list.head if list != nil else nil
	for node := first; node != nil; node = node.next {
		area := (^debug.Debug_List_Info)(node.val).pitv
		start = min(start, area.addr)
		if end == max(u64) || area.addr + area.size > end {
			end = area.addr + area.size
		}
	}
	scale := Bar_Scale {
		start = start,
		width = bar_width(width, TABLE_TEXT_WIDTH),
	}
	scale.column = (end - start) / u64(scale.width)
	if start == max(u64) || scale.column == 0 {
		return
	}
	index: c.int
	for node := first; node != nil; node = node.next {
		info := (^debug.Debug_List_Info)(node.val)
		shown := info.vitv if va else info.pitv
		bar: util.String_Buffer
		util.rz_strbuf_init(&bar)
		append_bar(&bar, scale, info.pitv.addr, info.pitv.addr + info.pitv.size, block, line, "", "")
		number: [16]u8
		marker := c.int('*') if interval_contains(shown, seek) else c.int(' ')
		util.snprintf(&number[0], len(number), "%d%c", index, marker)
		util.rz_table_add_rowf(
			table,
			"sxsxsss",
			cstring(&number[0]),
			shown.addr,
			util.rz_strbuf_get(&bar),
			shown.addr + shown.size,
			util.rz_str_rwx_i(info.perm) if info.perm != -1 else cstring(""),
			text_or_empty(info.extra),
			text_or_empty(info.name),
		)
		util.rz_strbuf_fini(&bar)
		index += 1
	}
	if length == 0 {
		return
	}
	marked := seek if seek != max(u64) else 0
	bar: util.String_Buffer
	util.rz_strbuf_init(&bar)
	for i in 0 ..< scale.width {
		addr := scale.start + u64(i) * scale.column
		is_marked := addr >= marked && addr <= marked + length
		util.rz_strbuf_append(&bar, "^" if is_marked else line)
	}
	texts: [2][32]u8
	util.snprintf(&texts[0][0], len(texts[0]), "0x%08llx", marked)
	util.snprintf(&texts[1][0], len(texts[1]), "0x%08llx", marked + length)
	util.rz_table_add_rowf(
		table,
		"sssssss",
		cstring("=>"),
		cstring(&texts[0][0]),
		util.rz_strbuf_get(&bar),
		cstring(&texts[1][0]),
		cstring(""),
		cstring(""),
		cstring(""),
	)
	util.rz_strbuf_fini(&bar)
}
