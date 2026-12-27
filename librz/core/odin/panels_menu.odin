// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The tree of the menus and the keys which move in it. Its entries are in panels_menu_entries.odin.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
MENU_DEPTH_LIMIT :: 8
@(private = "file")
MENU_TITLE_WIDTH :: 6

@(private)
Panels_Menu_Action :: proc "contextless" (core: ^Core)

@(private)
Panels_Menu_Item :: struct {
	name:     cstring,
	action:   Panels_Menu_Action,
	// Of ^Panels_Menu_Item
	items:     util.Pointer_Vector,
	// Adds the items, if they change while the panels run
	add_items: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item),
	// The index of the selected item
	selected: int,
	// The items as they are drawn when the menu is open
	text:     cstring,
	position: Panel_Position,
}

@(private)
Panels_Menu :: struct {
	root:  ^Panels_Menu_Item,
	// The root and the open menus
	open:  [MENU_DEPTH_LIMIT]^Panels_Menu_Item,
	depth: int,
}

@(private)
menu_items :: proc "contextless" (menu: ^Panels_Menu_Item) -> []^Panels_Menu_Item {
	return ([^]^Panels_Menu_Item)(menu.items.v.a)[:menu.items.v.len]
}

@(private)
open_menus :: proc "contextless" (tab: ^Panels_Tab) -> []^Panels_Menu_Item {
	return tab.menu.open[1:tab.menu.depth]
}

@(private)
innermost_menu :: proc "contextless" (tab: ^Panels_Tab) -> ^Panels_Menu_Item {
	return tab.menu.open[tab.menu.depth - 1]
}

// Nil if the menu is empty.
@(private = "file")
selected_item :: proc "contextless" (menu: ^Panels_Menu_Item) -> ^Panels_Menu_Item {
	items := menu_items(menu)
	return items[menu.selected] if menu.selected < len(items) else nil
}

// The item of the innermost menu whose action runs.
@(private)
selected_menu_item :: proc "contextless" (core: ^Core) -> ^Panels_Menu_Item {
	return selected_item(innermost_menu(panels_tab(core)))
}

@(private = "file")
free_menu_item :: proc "c" (data: rawptr) {
	item := (^Panels_Menu_Item)(data)
	util.free(rawptr(item.name))
	util.free(rawptr(item.text))
	util.rz_pvector_fini(&item.items)
	util.free(item)
}

@(private = "file")
create_menu_item :: proc "contextless" (name: cstring, action: Panels_Menu_Action) -> ^Panels_Menu_Item {
	item := new_zeroed(Panels_Menu_Item)
	if item != nil {
		item.name = util.rz_str_dup(name)
		item.action = action
		util.rz_pvector_init(&item.items, free_menu_item)
	}
	return item
}

// The names of a menu are unique, another item with the same name is ignored.
@(private)
add_menu_item :: proc "contextless" (menu: ^Panels_Menu_Item, name: cstring, action: Panels_Menu_Action) -> ^Panels_Menu_Item {
	if find_menu_item(menu, name) != nil {
		return nil
	}
	item := create_menu_item(name, action)
	if item != nil {
		push_pointer(&menu.items, item)
	}
	return item
}

@(private)
find_menu_item :: proc "contextless" (menu: ^Panels_Menu_Item, name: cstring) -> ^Panels_Menu_Item {
	for item in menu_items(menu) {
		if item.name == name {
			return item
		}
	}
	return nil
}

@(private)
init_panels_menu :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) -> bool {
	root := create_menu_item(nil, nil)
	if root == nil {
		return false
	}
	tab.menu.root = root
	add_all_menu_items(core, root)
	close_all_menus(tab)
	return true
}

@(private)
free_panels_menu :: proc "contextless" (tab: ^Panels_Tab) {
	if tab.menu.root != nil {
		free_menu_item(tab.menu.root)
	}
}

@(private = "file")
reset_selections :: proc "contextless" (menu: ^Panels_Menu_Item) {
	menu.selected = 0
	for item in menu_items(menu) {
		reset_selections(item)
	}
}

@(private)
close_all_menus :: proc "contextless" (tab: ^Panels_Tab) {
	menu := &tab.menu
	reset_selections(menu.root)
	menu.open[0] = menu.root
	menu.depth = 1
}

@(private)
close_innermost_menu :: proc "contextless" (tab: ^Panels_Tab) {
	tab.menu.depth -= 1
}

// Closes the menus, the items stay selected.
@(private)
hide_menus :: proc "contextless" (tab: ^Panels_Tab) {
	tab.menu.depth = 1
}

// The text only changes here: the colors of the theme are part of it.
@(private)
update_menu_text :: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item) {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	for item, i in menu_items(menu) {
		if i == menu.selected {
			util.rz_strbuf_appendf(&text, "%s> %s" + cons.ANSI_RESET, core.cons.current.pal.graph_box2, item.name)
		} else {
			util.rz_strbuf_appendf(&text, "  %s", item.name)
		}
		util.rz_strbuf_append(&text, "          \n")
	}
	util.free(rawptr(menu.text))
	menu.text = cstring(util.rz_strbuf_drain_nofree(&text))
	rows: c.int
	menu.position.w = util.rz_str_bounds(menu.text, &rows)
	menu.position.h = rows + 4
}

// Replaces the items by the ones of the current settings.
@(private)
renew_menu_items :: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item) {
	if menu.add_items == nil {
		return
	}
	util.rz_pvector_clear(&menu.items)
	menu.add_items(core, menu)
	update_menu_text(core, menu)
}

// Opens the selected menu below or beside the innermost one.
@(private)
open_selected_menu :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	parent := innermost_menu(tab)
	menu := selected_item(parent)
	if tab.menu.depth == 1 {
		menu.position.x = c.int(parent.selected * MENU_TITLE_WIDTH)
		menu.position.y = 1
	} else {
		menu.position.x = parent.position.x + parent.position.w - 1
		menu.position.y = parent.position.y
		if tab.menu.depth == 2 {
			menu.position.y += c.int(parent.selected)
		}
	}
	update_menu_text(core, menu)
	tab.menu.open[tab.menu.depth] = menu
	tab.menu.depth += 1
}

@(private = "file")
select_next_item :: proc "contextless" (menu: ^Panels_Menu_Item) {
	menu.selected += 1
	if menu.selected >= len(menu_items(menu)) {
		menu.selected = 0
	}
}

@(private = "file")
select_previous_item :: proc "contextless" (menu: ^Panels_Menu_Item) {
	menu.selected -= 1
	if menu.selected < 0 {
		menu.selected = len(menu_items(menu)) - 1
	}
}

// Opens the menu of the main menu which the change selects.
@(private = "file")
open_other_menu :: proc "contextless" (
	core: ^Core,
	tab: ^Panels_Tab,
	select: proc "contextless" (menu: ^Panels_Menu_Item),
) {
	select(tab.menu.root)
	hide_menus(tab)
	open_selected_menu(core)
}

@(private = "file")
leave_menu :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) {
	if tab.menu.depth > 1 {
		close_innermost_menu(tab)
	} else {
		set_panels_mode(core, .Default)
	}
}

@(private)
handle_menu_key :: proc "contextless" (core: ^Core, key: c.int) {
	tab := panels_tab(core)
	menu := innermost_menu(tab)
	item := selected_item(menu)
	is_main_menu := tab.menu.depth == 1
	cons.rz_cons_switchbuf(core.cons, false)
	switch key {
	case 'h':
		if is_main_menu {
			select_previous_item(menu)
		} else if tab.menu.depth == 2 {
			open_other_menu(core, tab, select_previous_item)
		} else {
			close_innermost_menu(tab)
		}
	case 'j':
		if is_main_menu {
			item.action(core)
			return
		}
		if menu.selected != len(menu_items(menu)) - 1 {
			select_next_item(menu)
		}
		update_menu_text(core, menu)
	case 'k':
		if is_main_menu {
			return
		}
		if menu.selected > 0 {
			select_previous_item(menu)
			update_menu_text(core, menu)
		} else if tab.menu.depth == 2 {
			close_innermost_menu(tab)
		}
	case 'l':
		if is_main_menu {
			select_next_item(menu)
		} else if item != nil {
			item.action(core)
		} else {
			open_other_menu(core, tab, select_next_item)
		}
	case 'm', 'q', 'Q', KEY_END_OF_INPUT:
		leave_menu(core, tab)
	case '$':
		rz_core_reg_set_by_role_or_name(core, "PC", core.offset)
	case ' ', '\r', '\n':
		if item != nil {
			item.action(core)
		}
	case '\t':
		select_panel_in_order(core, false)
	case 'Z':
		select_panel_in_order(core, true)
	case ':':
		hide_menus(tab)
		rz_core_visual_prompt_input(core)
		update_first_disassembly(core)
	case '?':
		toggle_panels_help(core)
	case '"':
		hide_menus(tab)
		show_panel_list(core, tab.panels[0])
		set_panels_mode(core, .Default)
	}
}
