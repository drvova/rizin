// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The panels of a tab and what they show. No C code accesses these types.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

PANEL_LIMIT :: 9
// The width of the panel which the menu and the help insert at the left side
PANEL_SIDE_WIDTH :: 60

PANEL_DISASSEMBLY :: "pd"
PANEL_DISASSEMBLY_SUMMARY :: "pdsf"
PANEL_STACK :: "px 256@r:SP"
PANEL_HEXDUMP :: "px"
PANEL_REGISTERS :: "%== true `e cfg.debug`; %! dr; %% ar"
PANEL_GRAPH :: "agf"
PANEL_FUNCTIONS :: "afl"
PANEL_SYMBOLS :: "isq"
PANEL_CONSOLE :: "$console"
PANEL_BREAKPOINTS :: "dbl"
PANEL_HELP :: "Help"

PANEL_DISASSEMBLY_TITLE :: "Disassembly"
PANEL_DATA_STRINGS_TITLE :: "Strings in data sections"
PANEL_ALL_STRINGS_TITLE :: "Strings in the whole bin"

Panel_Set :: bit_set[0 ..< PANEL_LIMIT]

// Where a new panel goes: into a part of the panel, or in its place.
Panel_Split :: enum {
	Vertical,
	Horizontal,
	Replace,
}

Panel_Direction :: enum {
	Left,
	Right,
	Up,
	Down,
}

// What the arrow keys do.
Panel_Scrolling :: enum {
	None,
	Text,
	Graph,
	Stack,
	Disassembly,
	Registers,
	Hexdump,
	// The cursor is a line of the text
	Lines,
}

Panel_Printer :: enum {
	Default,
	// Keeps the position when the command runs again
	List,
	Summary,
	Disassembly,
	Stack,
	Hexdump,
	Graph,
}

// The command which the keys i and I change.
Panel_Rotation :: enum {
	None,
	Disassembly,
	Hexdump,
	Registers,
	Functions,
	Entropy,
	Entropy_Fire,
}

Panel_Position :: struct {
	x, y, w, h: c.int,
}

// The content, which moves between the panels.
Panel_Model :: struct {
	title:         cstring,
	command:       cstring,
	scrolling:     Panel_Scrolling,
	printer:       Panel_Printer,
	rotation:      Panel_Rotation,
	// The number of rotations
	rotate:        c.int,
	// The stack pointer for which the address was calculated
	stack_base:    u64,
	address:       u64,
	is_cached:     bool,
	// The last output. It is only shown again if is_cached is set.
	output:        cstring,
	// Text which is shown instead of the output of the command
	read_only:     cstring,
	// The function of the output
	function_name: cstring,
	// Of cstring
	filters:       util.Pointer_Vector,
}

// A side of the screen.
Panel_Edge :: enum {
	Bottom,
	Right,
}

Panel :: struct {
	model:          ^Panel_Model,
	position:       Panel_Position,
	// The position before the zoom
	saved_position: Panel_Position,
	scroll_x:       c.int,
	scroll_y:       c.int,
	cursor:         c.int,
	edges:          bit_set[Panel_Edge],
}

Panels_Mode :: enum {
	Default,
	Menu,
	Zoom,
	Window,
}

// The panels stay at their place in memory, only the pointers are reordered. The ones behind the
// visible panels are free.
Panels_Tab :: struct {
	canvas:          ^cons.Canvas,
	models:          [PANEL_LIMIT]Panel_Model,
	storage:         [PANEL_LIMIT]Panel,
	panels:          [PANEL_LIMIT]^Panel,
	count:           int,
	current:         int,
	column_width:    c.int,
	mode:            Panels_Mode,
	previous_mode:   Panels_Mode,
	// Whether the panels follow the function at the current address
	updates_itself:  bool,
	is_debugging:    bool,
	is_first_run:    bool,
	mouse_x:         c.int,
	mouse_y:         c.int,
	// The edges which the mouse drags
	is_dragging_x:   bool,
	is_dragging_y:   bool,
	menu:            Panels_Menu,
	// The entries of the list of panels which the user removed
	removed_entries: Panel_List_Set,
	name:            cstring,
}

@(private)
panels_tab :: #force_inline proc "contextless" (core: ^Core) -> ^Panels_Tab {
	return (^Panels_Tab)(visual_of(core).panels_root.active_tab)
}

@(private)
visible_panels :: #force_inline proc "contextless" (tab: ^Panels_Tab) -> []^Panel {
	return tab.panels[:tab.count]
}

@(private)
current_panel :: #force_inline proc "contextless" (tab: ^Panels_Tab) -> ^Panel {
	return tab.panels[tab.current]
}

// An index behind the last panel selects the first one, and the other way round.
@(private)
select_panel :: proc "contextless" (tab: ^Panels_Tab, index: int) {
	index := index
	if index >= tab.count {
		index = 0
	}
	if index < 0 {
		index = tab.count - 1
	}
	tab.current = index
	panel := current_panel(tab)
	panel.cursor = panel.scroll_y
}

// The lists in which the cursor is a line.
@(private = "file", rodata)
LINE_COMMANDS := [?]string {
	PANEL_SYMBOLS,
	PANEL_FUNCTIONS,
	PANEL_DISASSEMBLY_SUMMARY,
	"izq",
	"izzq",
	PANEL_BREAKPOINTS,
	"iSq",
	"iSSq",
	"CC",
}

// Whether the command is a plain hexdump at the stack pointer, as in PANEL_STACK, but of any length.
@(private = "file")
is_stack_command :: proc "contextless" (command: string) -> bool {
	END :: "@r:SP"
	return begins_with(command, "px ") && len(command) >= len(END) && command[len(command) - len(END):] == END
}

// The index of the command in VISUAL_HEXDUMP_FORMATS, or -1.
@(private)
hexdump_format_index :: proc "contextless" (name: string) -> int {
	for format, i in VISUAL_HEXDUMP_FORMATS {
		if name == string(format) {
			return i
		}
	}
	return -1
}

// What follows the first word, with the space.
@(private)
panel_command_arguments :: proc "contextless" (panel: ^Panel) -> cstring {
	command := panel.model.command
	space := find_byte(string(command), ' ')
	return cstring(([^]u8)(command)[len(command) if space < 0 else space:])
}

@(private = "file")
begins_with :: #force_inline proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

// Whether the panel shows the output of command. The types have several commands.
@(private)
panel_shows :: proc "contextless" (panel: ^Panel, command: string) -> bool {
	text := string(panel.model.command)
	space := find_byte(text, ' ')
	word := text if space < 0 else text[:space]
	if word == "" {
		return false
	}
	switch command {
	case PANEL_DISASSEMBLY:
		return begins_with(word, command) && text != PANEL_DISASSEMBLY_SUMMARY
	case PANEL_STACK:
		return is_stack_command(text)
	case PANEL_HEXDUMP:
		return !is_stack_command(text) && (hexdump_format_index(word) >= 0 || word == "xc")
	}
	return begins_with(text, command)
}

@(private)
panel_has_line_cursor :: proc "contextless" (panel: ^Panel) -> bool {
	for command in LINE_COMMANDS {
		if panel_shows(panel, command) {
			return true
		}
	}
	return false
}

@(private)
panel_has_address_cursor :: proc "contextless" (panel: ^Panel) -> bool {
	return(
		panel_shows(panel, PANEL_STACK) ||
		panel_shows(panel, PANEL_REGISTERS) ||
		panel_shows(panel, PANEL_DISASSEMBLY) ||
		panel_shows(panel, PANEL_HEXDUMP) \
	)
}

@(private = "file")
scrolling_of :: proc "contextless" (panel: ^Panel) -> Panel_Scrolling {
	model := panel.model
	switch {
	case panel_has_line_cursor(panel):
		return .Lines
	case model.is_cached && model.output != nil, model.read_only != nil:
		return .Text
	case model.command == nil:
		return model.scrolling
	case panel_shows(panel, PANEL_GRAPH):
		return .Graph
	case panel_shows(panel, PANEL_STACK):
		return .Stack
	case panel_shows(panel, PANEL_DISASSEMBLY):
		return .Disassembly
	case panel_shows(panel, PANEL_REGISTERS):
		return .Registers
	case panel_shows(panel, PANEL_HEXDUMP):
		return .Hexdump
	}
	return .Text
}

@(private = "file")
printer_of :: proc "contextless" (panel: ^Panel) -> Panel_Printer {
	switch {
	case panel_shows(panel, PANEL_DISASSEMBLY):
		return .Disassembly
	case panel_shows(panel, PANEL_STACK):
		return .Stack
	case panel_shows(panel, PANEL_HEXDUMP):
		return .Hexdump
	case panel_shows(panel, PANEL_GRAPH):
		return .Graph
	case panel_shows(panel, PANEL_DISASSEMBLY_SUMMARY):
		return .Summary
	case panel_shows(panel, PANEL_FUNCTIONS), panel_shows(panel, PANEL_SYMBOLS):
		return .List
	}
	return .Default
}

@(private = "file")
rotation_of :: proc "contextless" (panel: ^Panel) -> Panel_Rotation {
	switch {
	case panel_shows(panel, PANEL_DISASSEMBLY):
		return .Disassembly
	case panel_shows(panel, PANEL_HEXDUMP):
		return .Hexdump
	case panel_shows(panel, PANEL_REGISTERS):
		return .Registers
	case panel_shows(panel, "af"):
		return .Functions
	case panel_shows(panel, "p=="):
		return .Entropy_Fire
	case panel_shows(panel, "p="):
		return .Entropy
	}
	return .None
}

@(private = "file")
update_scrolling :: proc "contextless" (panel: ^Panel) {
	panel.model.scrolling = scrolling_of(panel)
	if panel.model.scrolling == .Lines {
		panel.model.is_cached = true
	}
}

// Takes over the output, which can be nil.
@(private)
set_panel_output :: proc "contextless" (panel: ^Panel, output: cstring) {
	util.free(rawptr(panel.model.output))
	panel.model.output = output
	update_scrolling(panel)
	panel.model.printer = printer_of(panel)
}

@(private)
set_panel_read_only :: proc "contextless" (panel: ^Panel, text: cstring) {
	replace_text(&panel.model.read_only, text)
	update_scrolling(panel)
	panel.model.printer = printer_of(panel)
}

@(private)
reset_panel_scrolling :: proc "contextless" (panel: ^Panel) {
	panel.scroll_x = 0
	panel.scroll_y = 0
}

// These commands take long or do not change.
@(private = "file")
is_cached_command :: proc "contextless" (command: string) -> bool {
	switch command {
	case "pddo", PANEL_GRAPH, PANEL_HELP:
		return true
	}
	return false
}

@(private = "file")
free_panel_model :: proc "contextless" (model: ^Panel_Model) {
	util.free(rawptr(model.title))
	util.free(rawptr(model.command))
	util.free(rawptr(model.output))
	util.free(rawptr(model.read_only))
	util.free(rawptr(model.function_name))
	util.rz_pvector_fini(&model.filters)
}

@(private)
init_panels :: proc "contextless" (tab: ^Panels_Tab) {
	for &model, i in tab.models {
		util.rz_pvector_init(&model.filters, util.free)
		tab.storage[i].model = &model
		tab.panels[i] = &tab.storage[i]
	}
}

@(private)
free_panels :: proc "contextless" (tab: ^Panels_Tab) {
	for &model in tab.models {
		free_panel_model(&model)
	}
}

// Shows another command at the current address in the current panel.
@(private)
replace_panel_command :: proc "contextless" (core: ^Core, title, command: cstring) {
	title, command := title, command
	panel := current_panel(panels_tab(core))
	model := panel.model
	// They can belong to the model
	title, command = util.rz_str_dup(title), util.rz_str_dup(command)
	free_panel_model(model)
	model^ = {
		title   = title,
		command = command,
		address = core.offset,
	}
	util.rz_pvector_init(&model.filters, util.free)
	set_panel_output(panel, nil)
	model.rotation = rotation_of(panel)
	set_stack_address(core, panel)
	model.is_cached = is_cached_command(string(command))
}

// Where the panels of the stack start.
@(private)
stack_address :: proc "contextless" (core: ^Core) -> u64 {
	return rz_core_reg_getv_by_role_or_name(core, "SP") - config.rz_config_get_i(core.config, "stack.delta")
}

@(private = "file")
set_stack_address :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if panel_shows(panel, PANEL_STACK) {
		panel.model.stack_base = rz_core_reg_getv_by_role_or_name(core, "SP")
		panel.model.address = stack_address(core)
	}
}

// Prepares the first free panel, which the caller has put at its index, and makes it visible.
@(private)
init_panel :: proc "contextless" (core: ^Core, panel: ^Panel, title, command: cstring) {
	model := panel.model
	model.rotate = 0
	model.rotation = .None
	model.address = core.offset
	// The panel can have been used before
	util.rz_pvector_clear(&model.filters)
	reset_panel_scrolling(panel)
	panel.cursor = 0
	set_panel_output(panel, nil)
	set_panel_read_only(panel, nil)
	util.free(rawptr(model.function_name))
	model.function_name = nil
	panel.edges = {}
	replace_text(&model.title, title)
	replace_text(&model.command, text_or_empty(command))
	model.printer = printer_of(panel)
	if !util.str_is_empty(model.command) {
		update_scrolling(panel)
		model.rotation = rotation_of(panel)
		set_stack_address(core, panel)
	}
	panels_tab(core).count += 1
	model.is_cached = is_cached_command(string(model.command))
}

// Lets the commands run again. The text of the console is all it has: no command prints it again.
@(private)
clear_panel_outputs :: proc "contextless" (tab: ^Panels_Tab, keeps_console: bool) {
	for panel in visible_panels(tab) {
		if !(keeps_console && panel_shows(panel, PANEL_CONSOLE)) {
			set_panel_output(panel, nil)
		}
	}
}

@(private)
set_disassembly_address :: proc "contextless" (core: ^Core, address: u64) {
	for panel in visible_panels(panels_tab(core)) {
		if panel_shows(panel, PANEL_DISASSEMBLY) {
			panel.model.address = address
		}
	}
}

// Moves only the first disassembly to the current address.
@(private)
update_first_disassembly :: proc "contextless" (core: ^Core) {
	for panel in visible_panels(panels_tab(core)) {
		if panel_shows(panel, PANEL_DISASSEMBLY) {
			panel.model.address = core.offset
			return
		}
	}
}

// Moves the panel to the current address if it is a disassembly.
@(private)
follow_current_address :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if panel_shows(panel, PANEL_DISASSEMBLY) {
		panel.model.address = core.offset
	}
}
