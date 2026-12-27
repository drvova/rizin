// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The entries of the menus. Some menus depend on the settings and on files.
package rz_core

import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
Menu_Name :: enum {
	Main,
	File,
	Settings,
	Edit,
	View,
	Tools,
	Search,
	Emulate,
	Debug,
	Analyze,
	Help,
	Reopen,
	Load_Layout,
	Saved_Layouts,
	Colors,
	Disassembly,
	Screen,
	Io_Cache,
}

// An entry opens another menu, runs an action, or inserts the panel with its name.
@(private = "file")
Menu_Entry :: struct {
	menu:   Menu_Name,
	name:   cstring,
	action: Panels_Menu_Action,
	// .Main if it opens no menu
	opens:  Menu_Name,
}

@(private = "file", rodata)
MENU_ENTRIES := [?]Menu_Entry {
	{menu = .Main, name = "File", opens = .File},
	{menu = .Main, name = "Settings", opens = .Settings},
	{menu = .Main, name = "Edit", opens = .Edit},
	{menu = .Main, name = "View", opens = .View},
	{menu = .Main, name = "Tools", opens = .Tools},
	{menu = .Main, name = "Search", opens = .Search},
	{menu = .Main, name = "Emulate", opens = .Emulate},
	{menu = .Main, name = "Debug", opens = .Debug},
	{menu = .Main, name = "Analyze", opens = .Analyze},
	{menu = .Main, name = "Help", opens = .Help},
	{menu = .File, name = "New"},
	{menu = .File, name = "Open", action = open_file_in_panel},
	{menu = .File, name = "ReOpen", opens = .Reopen},
	{menu = .File, name = "Close", action = close_files},
	{menu = .File, name = "Save Layout", action = save_layout},
	{menu = .File, name = "Load Layout", opens = .Load_Layout},
	{menu = .File, name = "Clear Saved Layouts", action = delete_saved_layouts},
	{menu = .File, name = "Quit", action = quit_panels},
	{menu = .Settings, name = "Colors", opens = .Colors},
	{menu = .Settings, name = "Disassembly", opens = .Disassembly},
	{menu = .Settings, name = "Screen", opens = .Screen},
	{menu = .Edit, name = "Copy", action = insert_panel_with_answer},
	{menu = .Edit, name = "Paste", action = paste_bytes},
	{menu = .Edit, name = "Clipboard"},
	{menu = .Edit, name = "Write String", action = insert_panel_with_answer},
	{menu = .Edit, name = "Write Hex", action = insert_panel_with_answer},
	{menu = .Edit, name = "Write Value", action = write_value},
	{menu = .Edit, name = "Assemble", action = assemble},
	{menu = .Edit, name = "Fill", action = insert_panel_with_answer},
	{menu = .Edit, name = "io.cache", opens = .Io_Cache},
	{menu = .View, name = "Breakpoints"},
	{menu = .View, name = "Classes"},
	{menu = .View, name = "Comments"},
	{menu = .View, name = "Console"},
	{menu = .View, name = "Database"},
	{menu = .View, name = "Disassemble Summary"},
	{menu = .View, name = PANEL_DISASSEMBLY_TITLE},
	{menu = .View, name = "Entropy"},
	{menu = .View, name = "Entropy Fire"},
	{menu = .View, name = "File Hashes"},
	{menu = .View, name = "Function Calls"},
	{menu = .View, name = "Functions"},
	{menu = .View, name = "Graph"},
	{menu = .View, name = "Headers"},
	{menu = .View, name = "Hexdump"},
	{menu = .View, name = "Imports"},
	{menu = .View, name = "Info"},
	{menu = .View, name = "Methods"},
	{menu = .View, name = "Relocs"},
	{menu = .View, name = "Sections"},
	{menu = .View, name = "Segments"},
	{menu = .View, name = "Stack"},
	{menu = .View, name = PANEL_DATA_STRINGS_TITLE},
	{menu = .View, name = PANEL_ALL_STRINGS_TITLE},
	{menu = .View, name = "Summary"},
	{menu = .View, name = "Symbols"},
	{menu = .View, name = "Tiny Graph"},
	{menu = .View, name = "Var READ address"},
	{menu = .View, name = "Var WRITE address"},
	{menu = .View, name = "Xrefs Here"},
	{menu = .Tools, name = "Calculator", action = calculate},
	{menu = .Tools, name = "Rizin Shell", action = run_prompt},
	{menu = .Tools, name = "System Shell", action = run_system_shell},
	{menu = .Search, name = "String (Whole Bin)", action = insert_panel_with_answer},
	{menu = .Search, name = "String (Data Sections)", action = insert_panel_with_answer},
	{menu = .Search, name = "ROP", action = insert_panel_with_answer},
	{menu = .Search, name = "COP", action = insert_panel_with_answer},
	{menu = .Search, name = "JOP", action = insert_panel_with_answer},
	{menu = .Search, name = "Code", action = insert_panel_with_answer},
	{menu = .Search, name = "Hexpairs", action = insert_panel_with_answer},
	{menu = .Emulate, name = "Step From", action = init_emulation},
	{menu = .Emulate, name = "Step To", action = emulate_to_address},
	{menu = .Emulate, name = "Step Range", action = emulate_range},
	{menu = .Debug, name = "Backtrace"},
	{menu = .Debug, name = "Breakpoints", action = toggle_breakpoint},
	{menu = .Debug, name = "Continue", action = continue_execution},
	{menu = .Debug, name = "DRX"},
	{menu = .Debug, name = "Locals"},
	{menu = .Debug, name = "Maps"},
	{menu = .Debug, name = "Modules"},
	{menu = .Debug, name = "RegisterRefs"},
	{menu = .Debug, name = "Registers"},
	{menu = .Debug, name = "Reload", action = reload_file},
	{menu = .Debug, name = "Step", action = step_in},
	{menu = .Debug, name = "Step Over", action = step_over},
	{menu = .Debug, name = "Watchpoints", action = add_watchpoint},
	{menu = .Analyze, name = "Function", action = analyze_function},
	{menu = .Analyze, name = "Symbols", action = analyze_symbols},
	{menu = .Analyze, name = "Program", action = analyze_program},
	{menu = .Analyze, name = "Calls", action = analyze_calls},
	{menu = .Analyze, name = "References", action = analyze_references},
	{menu = .Help, name = "Toggle Help", action = toggle_panels_help},
	{menu = .Help, name = "Version", action = show_version},
	{menu = .Help, name = "Fortune", action = show_fortune},
	{menu = .Reopen, name = "In RW", action = reopen_writable},
	{menu = .Reopen, name = "In Debugger", action = reopen_in_debugger},
	{menu = .Load_Layout, name = "Saved", opens = .Saved_Layouts},
	{menu = .Load_Layout, name = "Default", action = load_default_layout},
	{menu = .Io_Cache, name = "On", action = enable_io_cache_option},
	{menu = .Io_Cache, name = "Off", action = disable_io_cache_option},
}

// An option which is shown with its value. An action changes it.
@(private = "file")
Menu_Option :: struct {
	name:     cstring,
	is_asked: bool,
}

@(private = "file", rodata)
DISASSEMBLY_OPTIONS := [?]Menu_Option {
	{name = "emu.str"},
	{name = "hex.pairs"},
	{name = "hex.section"},
	{name = "io.cache"},
}

@(private = "file", rodata)
ASM_OPTIONS := [?]Menu_Option {
	{name = "asm.arch", is_asked = true},
	{name = "asm.bits", is_asked = true},
	{name = "asm.bytes"},
	{name = "asm.cmt.right"},
	{name = "asm.cpu", is_asked = true},
	{name = "asm.emu"},
	{name = "asm.flags.inbytes"},
	{name = "asm.pseudo"},
	{name = "asm.section"},
	{name = "asm.var.summary", is_asked = true},
}

@(private = "file", rodata)
SCREEN_OPTIONS := [?]Menu_Option {
	{name = "scr.bgfill"},
	{name = "scr.color", is_asked = true},
	{name = "scr.utf8"},
	{name = "scr.utf8.curvy"},
	{name = "scr.wheel"},
}

@(private = "file")
add_options :: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item, options: []Menu_Option) {
	for option in options {
		value := config.rz_config_get_as_string(core.config, option.name)
		defer util.free(rawptr(value))
		name := util.rz_str_newf("%s: %s", option.name, text_or_empty(value))
		defer util.free(rawptr(name))
		add_menu_item(menu, name, change_option if option.is_asked else toggle_option)
	}
}

@(private = "file")
add_asm_options :: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item) {
	add_options(core, menu, ASM_OPTIONS[:])
}

@(private = "file")
add_disassembly_options :: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item) {
	if submenu := add_menu_item(menu, "asm", open_selected_menu); submenu != nil {
		submenu.add_items = add_asm_options
		add_asm_options(core, submenu)
	}
	add_options(core, menu, DISASSEMBLY_OPTIONS[:])
}

@(private = "file")
add_screen_options :: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item) {
	add_options(core, menu, SCREEN_OPTIONS[:])
}

// The current theme has the color of the selection.
@(private = "file")
add_themes :: proc "contextless" (core: ^Core, menu: ^Panels_Menu_Item) {
	current := rz_core_theme_get(core)
	for theme in vector_pointers(visual_of(core).panels_root.themes) {
		name := cstring(theme)
		if current == nil || current != name {
			add_menu_item(menu, name, load_selected_theme)
			continue
		}
		colored := util.rz_str_newf("%s%s", core.cons.current.pal.graph_box2, name)
		add_menu_item(menu, colored, load_selected_theme)
		util.free(rawptr(colored))
	}
}

@(private = "file")
add_saved_layouts :: proc "contextless" (_: ^Core, menu: ^Panels_Menu_Item) {
	files := panels_layout_files()
	if files == nil {
		return
	}
	defer util.rz_list_free(files)
	for node := files.head; node != nil; node = node.next {
		name := cstring(node.val)
		if name != "." && name != ".." {
			add_menu_item(menu, name, load_selected_layout)
		}
	}
}

@(private)
add_all_menu_items :: proc "contextless" (core: ^Core, root: ^Panels_Menu_Item) {
	menus: [Menu_Name]^Panels_Menu_Item
	menus[.Main] = root
	for entry in MENU_ENTRIES {
		action := entry.action
		if action == nil {
			action = open_selected_menu if entry.opens != .Main else insert_selected_panel
		}
		item := add_menu_item(menus[entry.menu], entry.name, action)
		if item == nil {
			return
		}
		if entry.opens != .Main {
			menus[entry.opens] = item
		}
	}
	menus[.Saved_Layouts].add_items = add_saved_layouts
	menus[.Colors].add_items = add_themes
	menus[.Disassembly].add_items = add_disassembly_options
	menus[.Screen].add_items = add_screen_options
	for menu in menus {
		if menu.add_items != nil {
			menu.add_items(core, menu)
		}
	}
}

// Shows the layouts which exist now.
@(private)
renew_saved_layouts :: proc "contextless" (core: ^Core) {
	menu := panels_tab(core).menu.root
	for name in ([?]cstring{"File", "Load Layout", "Saved"}) {
		menu = find_menu_item(menu, name)
		if menu == nil {
			return
		}
	}
	renew_menu_items(core, menu)
}
