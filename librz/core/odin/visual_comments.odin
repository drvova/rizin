// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode for comments.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
HELP ::
	"\nVT: Visual Comments/Analysis help:\n\n" +
	" q     - quit menu\n" +
	" j/k   - down/up keys\n" +
	" h/b   - go back\n" +
	" l/' ' - accept current selection\n" +
	" a/d/e - add/delete/edit comment/analysis symbol\n" +
	" p/P   - rotate print format\n"

@(private = "file")
Preview :: struct {
	command: cstring,
	mode:    Visual_Mode,
}

@(private = "file", rodata)
previews := [?]Preview {
	{"px @ 0x%llx:64", .Hexdump},
	{"pd 12 @ 0x%llx:64", .Disassembly},
	{"ps @ 0x%llx:64", MENU_TEXT_PREVIEW},
}

@(private = "file")
Comment_List :: struct {
	count:        int,
	// Whether the selected index is one of a comment. If it is not, addr is that of the last selected one.
	has_selected: bool,
	addr:         u64,
}

@(private = "file")
print_comments :: proc "contextless" (core: ^Core, list: ^Comment_List, selected: int) {
	list.count = 0
	list.has_selected = false
	iterator := util.rz_rbtree_first(arch.rz_analysis_get_meta(core.analysis).root)
	for iterator.length > 0 {
		node := (^util.Interval_Node)(iterator.path[iterator.length - 1])
		util.rz_rbtree_iter_next(&iterator)
		item := (^arch.Analysis_Meta_Item)(node.data)
		if item.type != .Comment {
			continue
		}
		is_selected := list.count == selected
		if is_selected {
			list.has_selected = true
			list.addr = node.start
		}
		cons.rz_cons_printf(core.cons, "  %c  %s\n", c.int('>' if is_selected else ' '), item.str)
		list.count += 1
	}
}

rz_core_visual_comments :: proc "contextless" (core: ^Core) -> c.int {
	list: Comment_List
	selected, format := 0, 0
	for {
		cons.rz_cons_clear00(core.cons)
		print_text(core, "Comments:\n")
		print_comments(core, &list, selected)
		if list.count == 0 {
			cons.rz_cons_any_key(core.cons, "No comments")
			break
		}
		cons.rz_cons_newline(core.cons)
		visual_of(core).print_mode = previews[format].mode
		rz_core_cmdf(core, previews[format].command, list.addr)
		cons.rz_cons_visual_flush(core.cons)

		key := read_menu_key(core) or_break
		switch key {
		case 'd':
			if list.has_selected {
				arch.rz_meta_del(core.analysis, .Any, list.addr, 1)
			}
		case 'P':
			format = (format + len(previews) - 1) % len(previews)
		case 'p':
			format = (format + 1) % len(previews)
		case 'l', ' ', '\r', '\n':
			rz_core_seek_and_save(core, list.addr, true)
			return 1
		case 'Q', 'q':
			return 1
		case '?', 'h':
			show_menu_help(core, HELP)
		case:
			move_menu_selection(&selected, key, 10)
		}
	}
	return 1
}
