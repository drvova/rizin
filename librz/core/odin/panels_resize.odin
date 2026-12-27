// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// Moving the borders of the panels, with the keys of the window mode or with the mouse.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"

@(private = "file")
RESIZE_STEP :: 4

// The panels which touch the borders of a panel, as far as they have room for the change.
@(private = "file")
Touching_Panels :: struct {
	// They end at the start of the panel
	before:     Panel_Set,
	// They start at its end
	behind:     Panel_Set,
	// They start or end at the same line
	same_start: Panel_Set,
	same_end:   Panel_Set,
}

@(private = "file")
is_beside :: proc "contextless" (side, other: Panel_Span) -> bool {
	start, end := side.start^, span_end(side)
	other_start, other_end := other.start^, span_end(other)
	return start <= other_end && other_end <= end || start <= other_start && other_start <= end
}

@(private = "file")
find_touching_panels :: proc "contextless" (
	tab: ^Panels_Tab,
	direction: Panel_Direction,
	axis: Panel_Axis,
) -> (
	found: Touching_Panels,
) {
	panel := current_panel(tab)
	span, side := panel_span(panel, axis), panel_span(panel, other_axis(axis))
	start, end := span.start^, span_end(span)
	screen := tab.canvas.w if axis == .X else tab.canvas.h
	is_backward := direction == .Left || direction == .Up
	for other, i in visible_panels(tab) {
		if i == tab.current {
			continue
		}
		other_span, other_side := panel_span(other, axis), panel_span(other, other_axis(axis))
		other_start, other_end := other_span.start^, span_end(other_span)
		can_shrink := other_end - other_start > RESIZE_STEP
		// A single panel at the border which moves
		if side.start^ == other_side.start^ && span_end(side) == span_end(other_side) && can_shrink {
			if is_backward && other_end == start {
				return {before = {i}}
			}
			if !is_backward && other_start == end {
				return {behind = {i}}
			}
		}
		is_neighbour := is_beside(side, other_side)
		if other_end == start && is_neighbour && (can_shrink if is_backward else other_end + RESIZE_STEP < end) {
			found.before += {i}
		}
		if other_start == end && is_neighbour && (other_start - RESIZE_STEP > start if is_backward else can_shrink) {
			found.behind += {i}
		}
		if other_start == start && (other_start - RESIZE_STEP > 0 if is_backward else can_shrink) {
			found.same_start += {i}
		}
		// Upwards, other limits apply than to the left
		if other_end == end && (can_shrink if direction == .Up else other_end + RESIZE_STEP < screen) {
			found.same_end += {i}
		}
	}
	return
}

@(private = "file")
move_start_border :: proc "contextless" (tab: ^Panels_Tab, touching: Touching_Panels, axis: Panel_Axis, distance: c.int) {
	for i in touching.before {
		panel_span(tab.panels[i], axis).length^ += distance
	}
	for i in touching.same_start + {tab.current} {
		move_span_start(panel_span(tab.panels[i], axis), distance)
	}
}

@(private = "file")
move_end_border :: proc "contextless" (tab: ^Panels_Tab, touching: Touching_Panels, axis: Panel_Axis, distance: c.int) {
	for i in touching.behind {
		move_span_start(panel_span(tab.panels[i], axis), distance)
	}
	for i in touching.same_end + {tab.current} {
		panel_span(tab.panels[i], axis).length^ += distance
	}
}

// Moves a border of the current panel in the direction: the one at this side if a panel is
// there, otherwise the opposite one.
@(private)
resize_current_panel :: proc "contextless" (tab: ^Panels_Tab, direction: Panel_Direction) {
	axis: Panel_Axis = .X if direction == .Left || direction == .Right else .Y
	touching := find_touching_panels(tab, direction, axis)
	switch direction {
	case .Left, .Up:
		if touching.before != {} {
			move_start_border(tab, touching, axis, -RESIZE_STEP)
		} else if touching.behind != {} {
			move_end_border(tab, touching, axis, -RESIZE_STEP)
		}
	case .Right, .Down:
		if touching.behind != {} {
			move_end_border(tab, touching, axis, RESIZE_STEP)
		} else if touching.before != {} {
			move_start_border(tab, touching, axis, RESIZE_STEP)
		}
	}
}

// Moves the borders which are near the place where the mouse was pressed.
@(private = "file")
drag_borders :: proc "contextless" (tab: ^Panels_Tab, axis: Panel_Axis, from, to: c.int) {
	distance := to - from
	for panel in visible_panels(tab) {
		span := panel_span(panel, axis)
		border := span.start^
		if abs(i64(border) - i64(from)) > 2 {
			continue
		}
		move_span_start(span, distance)
		for other in visible_panels(tab) {
			other_span := panel_span(other, axis)
			if span_end(other_span) == border {
				other_span.length^ += distance
			}
		}
	}
}

// Ends the dragging of a border. Returns whether there was one.
@(private)
finish_border_drag :: proc "contextless" (core: ^Core) -> bool {
	tab := panels_tab(core)
	if !tab.is_dragging_x && !tab.is_dragging_y {
		return false
	}
	x, y: c.int
	if cons.rz_cons_get_click(core.cons, &x, &y) {
		if tab.is_dragging_x {
			drag_borders(tab, .X, tab.mouse_x, x)
		}
		if tab.is_dragging_y {
			drag_borders(tab, .Y, tab.mouse_y, y)
		}
	}
	tab.is_dragging_x = false
	tab.is_dragging_y = false
	return true
}

// Starts to drag the borders at the position, if there are any.
@(private)
start_border_drag :: proc "contextless" (core: ^Core, x, y: c.int) -> bool {
	tab := panels_tab(core)
	tab.is_dragging_x = false
	tab.is_dragging_y = false
	margin: c.int = 3 if config.rz_config_get_i(core.config, "scr.panelborder") != 0 else 1
	for panel in visible_panels(tab) {
		position := panel.position
		if !tab.is_dragging_x && position.x - margin + 1 < x && x <= position.x + margin {
			tab.is_dragging_x = true
			tab.mouse_x = x
		}
		if !tab.is_dragging_y &&
		   position.x < x &&
		   x <= position.x + position.w + margin &&
		   y > 2 &&
		   position.y <= y &&
		   y <= position.y + margin {
			tab.is_dragging_y = true
			tab.mouse_y = y
		}
	}
	return tab.is_dragging_x || tab.is_dragging_y
}
