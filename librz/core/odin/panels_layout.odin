// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The places of the panels: neighbours share the line of their border.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import regs "rz:reg/odin"

@(private)
Panel_Axis :: enum {
	X,
	Y,
}

// A panel along an axis, which can be changed.
@(private)
Panel_Span :: struct {
	start:  ^c.int,
	length: ^c.int,
}

@(private)
panel_span :: proc "contextless" (panel: ^Panel, axis: Panel_Axis) -> Panel_Span {
	position := &panel.position
	return {&position.x, &position.w} if axis == .X else {&position.y, &position.h}
}

@(private)
span_end :: #force_inline proc "contextless" (span: Panel_Span) -> c.int {
	return span.start^ + span.length^ - 1
}

// Moves the start, the end stays.
@(private)
move_span_start :: #force_inline proc "contextless" (span: Panel_Span, distance: c.int) {
	span.start^ += distance
	span.length^ -= distance
}

@(private)
other_axis :: #force_inline proc "contextless" (axis: Panel_Axis) -> Panel_Axis {
	return .Y if axis == .X else .X
}

@(private)
has_room_for_panel :: proc "contextless" (core: ^Core) -> bool {
	if panels_tab(core).count < PANEL_LIMIT {
		return true
	}
	show_panels_status(core, "panel limit exceeded.")
	return false
}

@(private)
insert_panel :: proc "contextless" (core: ^Core, index: int, title, command: cstring) -> ^Panel {
	tab := panels_tab(core)
	panel := tab.panels[tab.count]
	for i := tab.count; i > index; i -= 1 {
		tab.panels[i] = tab.panels[i - 1]
	}
	tab.panels[index] = panel
	init_panel(core, panel, title, command)
	return panel
}

// Makes room at the left side for a new panel.
@(private)
insert_side_panel :: proc "contextless" (core: ^Core, title, command: cstring) -> ^Panel {
	tab := panels_tab(core)
	for panel in visible_panels(tab) {
		if panel.position.x == 0 && panel.position.w >= PANEL_SIDE_WIDTH {
			move_span_start(panel_span(panel, .X), PANEL_SIDE_WIDTH - 1)
		}
	}
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	panel := insert_panel(core, 0, title, command)
	panel.position = {0, 1, PANEL_SIDE_WIDTH, rows - 1}
	return panel
}

@(private)
split_panel :: proc "contextless" (core: ^Core, panel: ^Panel, axis: Panel_Axis, title, command: cstring) {
	if !has_room_for_panel(core) {
		return
	}
	new_panel := insert_panel(core, panels_tab(core).current + 1, title, command)
	if axis == .Y {
		panel.cursor = 0
	}
	new_panel.position = panel.position
	span := panel_span(panel, axis)
	length := span.length^
	span.length^ = length / 2 + 1
	move_span_start(panel_span(new_panel, axis), span.length^ - 1)
	close_layout_gaps(core)
}

// Changes the split into the panel or its replacement by a new one.
@(private)
place_new_panel :: proc "contextless" (
	core: ^Core,
	panel: ^Panel,
	split: Panel_Split,
	title, command: cstring,
) {
	if !has_room_for_panel(core) {
		return
	}
	switch split {
	case .Vertical:
		split_panel(core, panel, .X, title, command)
	case .Horizontal:
		split_panel(core, panel, .Y, title, command)
	case .Replace:
		replace_panel_command(core, title, command)
	}
}

// Shows the current address in a disassembly. Without one, the first panel is split.
@(private)
show_in_disassembly :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	is_shown := false
	for panel in visible_panels(tab) {
		if panel_shows(panel, PANEL_DISASSEMBLY) {
			panel.model.address = core.offset
			is_shown = true
		}
	}
	if is_shown || !has_room_for_panel(core) {
		return
	}
	old := tab.panels[0]
	left := old.position
	left.w /= 2
	panel := insert_panel(core, 0, PANEL_DISASSEMBLY_TITLE, PANEL_DISASSEMBLY)
	panel.position = left
	move_span_start(panel_span(old, .X), left.w - 1)
	set_panel_cursor(core, false)
	select_panel(tab, 0)
}

// Hides a panel, the space which it had stays empty.
@(private = "file")
hide_panel :: proc "contextless" (tab: ^Panels_Tab, index: int) {
	panel := tab.panels[index]
	for i in index ..< tab.count - 1 {
		tab.panels[i] = tab.panels[i + 1]
	}
	tab.panels[tab.count - 1] = panel
	tab.count -= 1
	select_panel(tab, tab.current)
}

@(private)
delete_panel :: proc "contextless" (tab: ^Panels_Tab, index: int) {
	if tab.count > 1 {
		give_space_to_neighbours(tab, tab.panels[index])
		hide_panel(tab, index)
	}
}

// Hides the panels which became too small for their border, but never the first one.
@(private)
hide_invalid_panels :: proc "contextless" (tab: ^Panels_Tab) {
	for i := 1; i < tab.count; {
		position := tab.panels[i].position
		if position.w < 2 || position.h < 2 {
			hide_panel(tab, i)
		} else {
			i += 1
		}
	}
}

// The panels at one side of a panel.
@(private = "file")
Neighbours :: struct {
	panels:       Panel_Set,
	// One which has the same length
	single:       ^Panel,
	covers_start: bool,
	covers_end:   bool,
}

@(private = "file")
add_neighbour :: proc "contextless" (neighbours: ^Neighbours, index: int, panel: ^Panel, side, other: Panel_Span) {
	neighbours.panels += {index}
	if side.start^ == other.start^ {
		neighbours.covers_start = true
		if side.length^ == other.length^ {
			neighbours.single = panel
			neighbours.covers_end = true
		}
	}
	if span_end(side) == span_end(other) {
		neighbours.covers_end = true
	}
}

@(private = "file")
find_neighbours :: proc "contextless" (tab: ^Panels_Tab, panel: ^Panel) -> (found: [Panel_Direction]Neighbours) {
	for axis in Panel_Axis {
		before, behind: Panel_Direction = .Left, .Right
		if axis == .Y {
			before, behind = .Up, .Down
		}
		span := panel_span(panel, axis)
		side := panel_span(panel, other_axis(axis))
		for other, i in visible_panels(tab) {
			other_span := panel_span(other, axis)
			other_side := panel_span(other, other_axis(axis))
			if span_end(other_span) == span.start^ && (before != .Left || found[before].single == nil) {
				add_neighbour(&found[before], i, other, side, other_side)
			}
			if other_span.start^ == span_end(span) {
				add_neighbour(&found[behind], i, other, side, other_side)
			}
		}
	}
	return
}

@(private = "file")
grow_over :: proc "contextless" (panel, removed: ^Panel, side: Panel_Direction) {
	axis: Panel_Axis = .X if side == .Left || side == .Right else .Y
	span, space := panel_span(panel, axis), panel_span(removed, axis)
	switch side {
	case .Left, .Up:
		span.length^ += span_end(space) - span_end(span)
	case .Right, .Down:
		move_span_start(span, space.start^ - span.start^)
	}
}

// The panels at the first side which they cover completely grow into the space of the panel.
@(private)
give_space_to_neighbours :: proc "contextless" (tab: ^Panels_Tab, panel: ^Panel) {
	found := find_neighbours(tab, panel)
	for neighbours, side in found {
		if neighbours.single != nil {
			grow_over(neighbours.single, panel, side)
			return
		}
	}
	for neighbours, side in found {
		if neighbours.covers_start && neighbours.covers_end {
			for i in neighbours.panels {
				grow_over(tab.panels[i], panel, side)
			}
			return
		}
	}
}

// The first panel is large, the others are below each other in a column at its right side.
@(private)
apply_default_layout :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) {
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	first := tab.panels[0]
	if tab.count <= 1 {
		first.position = {0, 1, w, h - 1}
		return
	}
	column := w - tab.column_width
	first.position = {0, 1, column + 1, h - 1}
	others := tab.panels[1:tab.count]
	row_height := (h - 1) / c.int(len(others))
	used: c.int = 0
	for panel, i in others {
		y := 1 + row_height * c.int(i)
		height := row_height if i + 1 < len(others) else h - used
		panel.position = {column, y, max(w - column, 0), height + 1}
		used += y + height + 1
	}
}

@(private = "file", rodata)
STATIC_PANELS := [?]cstring{PANEL_DISASSEMBLY_TITLE, "Functions", "Symbols"}
@(private = "file", rodata)
DEBUG_PANELS := [?]cstring{PANEL_DISASSEMBLY_TITLE, "Stack", "Registers"}

@(private)
create_default_panels :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	tab.count = 0
	select_panel(tab, 0)
	titles := DEBUG_PANELS if tab.is_debugging else STATIC_PANELS
	for title in titles {
		init_panel(core, tab.panels[tab.count], title, panel_command(title))
	}
	apply_default_layout(core, tab)
}

// Follows changes of the stack pointer.
@(private)
update_stack_addresses :: proc "contextless" (core: ^Core) {
	name := stack_pointer_name(core)
	if name == nil {
		return
	}
	base := regs.rz_reg_getv(arch.rz_analysis_get_reg(core.analysis), name)
	for panel in visible_panels(panels_tab(core))[1:] {
		if panel_shows(panel, PANEL_STACK) && panel.model.stack_base != base {
			panel.model.stack_base = base
			panel.model.address = base - config.rz_config_get_i(core.config, "stack.delta") + u64(core.print.cur)
		}
	}
}

@(private)
update_panel_edges :: proc "contextless" (tab: ^Panels_Tab) {
	for panel in visible_panels(tab) {
		position := panel.position
		panel.edges = {}
		if position.x + position.w == tab.canvas.w {
			panel.edges += {.Right}
		}
		if position.y + position.h == tab.canvas.h {
			panel.edges += {.Bottom}
		}
	}
}

// Panels at the sides of the screen grow with it.
@(private)
extend_panels_to_edges :: proc "contextless" (tab: ^Panels_Tab, w, h: c.int) {
	for panel in visible_panels(tab) {
		position := &panel.position
		if .Bottom in panel.edges {
			position.h = max(position.h, h - position.y)
		}
		if .Right in panel.edges {
			position.w = max(position.w, w - position.x)
		}
	}
}

// Moves the start of the panels to the end of the nearest panel, if it is at the end of none.
@(private = "file")
close_gaps :: proc "contextless" (tab: ^Panels_Tab, axis: Panel_Axis, screen_rows: c.int) {
	panels := visible_panels(tab)
	ends: [PANEL_LIMIT]c.int
	count := len(panels) - 1
	for panel, i in panels[:count] {
		ends[i] = span_end(panel_span(panel, axis))
	}
	next_panel: for panel in panels {
		span := panel_span(panel, axis)
		if axis == .X && span.start^ == 0 ||
		   axis == .Y && (span.start^ == 1 || span.length^ == screen_rows - 1) {
			continue
		}
		nearest, distance := ends[0], max(c.int)
		for end in ends[:count] {
			if end == span.start^ {
				continue next_panel
			}
			if d := abs(end + 1 - span.start^); d < distance {
				nearest, distance = end, d
			}
		}
		move_span_start(span, nearest - span.start^)
	}
}

@(private = "file")
close_layout_gaps :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	close_gaps(tab, .X, rows)
	close_gaps(tab, .Y, rows)
}

// Scales a position or length of a screen of old_size. The offset is part of the rounding.
@(private = "file")
scale :: proc "contextless" (value, old_size, new_size, offset: c.int) -> c.int {
	return c.int(f64(value) / f64(old_size) * f64(new_size) + f64(offset))
}

@(private = "file")
place_at_left_or_right :: proc "contextless" (core: ^Core, panel: ^Panel, others: []^Panel, is_left: bool) {
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	width := (w - panels_tab(core).column_width) / 2
	rest := w - width
	panel.position = {0 if is_left else rest - 1, 1, width + 1, h - 1}
	for other in others {
		position := &other.position
		position.x = scale(position.x, w, rest, width if is_left else 0)
		position.w = scale(position.w, w, rest, 1)
	}
}

@(private = "file")
place_at_top :: proc "contextless" (core: ^Core, panel: ^Panel, others: []^Panel) {
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	height := h / 2
	panel.position = {0, 1, w, height - 1}
	for other in others {
		position := &other.position
		position.y = scale(position.y, h, h - height, height)
		position.h = scale(position.h, h, h - height, 1)
	}
}

@(private = "file")
place_at_bottom :: proc "contextless" (core: ^Core, panel: ^Panel, others: []^Panel) {
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	height := h / 2
	rest := h - height
	panel.position = {0, rest, w, height}
	for other in others {
		position := &other.position
		position.y = position.y * rest / h + 1
		position.h = rest - position.y if .Bottom in other.edges else position.h * rest / h
	}
}

// Asks for a side of the screen, along which the current panel is placed.
@(private)
move_panel_to_side :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	key := show_panels_status(core, "Move the current panel to direction (h/j/k/l): ")
	key = cons.rz_cons_arrow_to_hjkl(core.cons, key)
	side: Panel_Direction
	is_valid := tab.count > 1
	switch key {
	case 'h':
		side = .Left
	case 'l':
		side = .Right
	case 'k':
		side = .Up
	case 'j':
		side = .Down
	case:
		is_valid = false
	}
	panel, index := current_panel(tab), tab.current
	if is_valid {
		give_space_to_neighbours(tab, panel)
	}
	if !is_valid {
		return
	}
	last := tab.count - 1
	target := 0
	others := tab.panels[1:tab.count]
	if side == .Left || side == .Up {
		for i := index; i > 0; i -= 1 {
			tab.panels[i] = tab.panels[i - 1]
		}
	} else {
		target = last
		others = tab.panels[:last]
		for i in index ..< last {
			tab.panels[i] = tab.panels[i + 1]
		}
	}
	tab.panels[target] = panel
	switch side {
	case .Left, .Right:
		place_at_left_or_right(core, panel, others, side == .Left)
	case .Up:
		place_at_top(core, panel, others)
	case .Down:
		place_at_bottom(core, panel, others)
	}
	close_layout_gaps(core)
	select_panel(tab, target)
}

// Selects the first panel at the side of the current one.
@(private)
select_neighbour :: proc "contextless" (tab: ^Panels_Tab, direction: Panel_Direction) {
	axis: Panel_Axis = .X if direction == .Left || direction == .Right else .Y
	panel := current_panel(tab)
	span, side := panel_span(panel, axis), panel_span(panel, other_axis(axis))
	for other, i in visible_panels(tab) {
		other_span, other_side := panel_span(other, axis), panel_span(other, other_axis(axis))
		is_adjacent: bool
		switch direction {
		case .Left, .Up:
			is_adjacent = span_end(other_span) == span.start^
		case .Right, .Down:
			is_adjacent = other_span.start^ == span_end(span)
		}
		if is_adjacent && span_end(other_side) > side.start^ && span_end(side) > other_side.start^ {
			select_panel(tab, i)
			return
		}
	}
}
