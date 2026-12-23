// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cons_strcat :: proc(cons: ^Cons, str: cstring) ---
}

// Text with one of the codes RUNECODE_*, which take a single byte in a line.
CODE_LINE_VERT :: "\xc8"
CODE_CORNER_BR :: "\xca"
CODE_CORNER_BL :: "\xcb"
CODE_LINE_HORIZ :: "\xce"
CODE_CORNER_TL :: "\xcf"
CODE_CORNER_TR :: "\xd0"
CODE_CURVE_CORNER_TL :: "\xd2"
CODE_CURVE_CORNER_TR :: "\xd3"
CODE_CURVE_CORNER_BR :: "\xd4"
CODE_CURVE_CORNER_BL :: "\xd5"

@(private = "file")
duplicate_attribute :: proc "c" (attribute: rawptr) -> rawptr {
	return rawptr(util.rz_str_dup(cstring(attribute)))
}

@(export)
rz_cons_canvas_new :: proc "c" (w, h: c.int, cons: ^Cons) -> ^Canvas {
	if w < 1 || h < 1 {
		return nil
	}
	canvas := (^Canvas)(util.calloc(1, size_of(Canvas)))
	if canvas == nil {
		return nil
	}
	canvas.cons = cons
	canvas.attr = ANSI_RESET
	canvas.attrs = util.ht_up_new(duplicate_attribute, util.free)
	if canvas.attrs == nil || !util.rz_str_constpool_init(&canvas.constpool) || !resize_lines(canvas, w, h) {
		rz_cons_canvas_free(canvas)
		return nil
	}
	rz_cons_canvas_clear(canvas)
	return canvas
}

@(export)
rz_cons_canvas_free :: proc "c" (canvas: ^Canvas) {
	if canvas == nil {
		return
	}
	if canvas.b != nil {
		for line in canvas.b[:canvas.h] {
			util.free(line)
		}
		util.free(canvas.b)
	}
	util.free(canvas.bsize)
	util.free(canvas.blen)
	util.ht_up_free(canvas.attrs)
	util.rz_str_constpool_fini(&canvas.constpool)
	util.free(canvas)
}

@(private = "file")
reallocate :: proc "contextless" (array: ^[^]$T, count: c.int) -> bool {
	grown := ([^]T)(util.realloc(array^, c.size_t(count) * size_of(T)))
	if grown == nil {
		return false
	}
	array^ = grown
	return true
}

// Change the size without initializing the lines. The canvas can only be freed
// if this fails.
@(private = "file")
resize_lines :: proc "contextless" (canvas: ^Canvas, w, h: c.int) -> bool {
	for y in h ..< canvas.h {
		util.free(canvas.b[y])
	}
	canvas.h = min(canvas.h, h)
	if !reallocate(&canvas.blen, h) || !reallocate(&canvas.bsize, h) || !reallocate(&canvas.b, h) {
		return false
	}
	for y in canvas.h ..< h {
		canvas.b[y] = nil
	}
	canvas.h = h
	for y in 0 ..< h {
		line := ([^]u8)(util.realloc(canvas.b[y], c.size_t(w) + 1))
		if line == nil {
			return false
		}
		canvas.b[y] = line
		canvas.bsize[y] = w + 1
	}
	canvas.w = w
	return true
}

// Change the size and clear the canvas. If there is not enough memory, the
// canvas is freed. Returns 0 on failure.
@(export)
rz_cons_canvas_resize :: proc "c" (canvas: ^Canvas, w, h: c.int) -> c.int {
	if canvas == nil || w < 0 || h <= 0 {
		return 0
	}
	if !resize_lines(canvas, w, h) {
		rz_cons_canvas_free(canvas)
		return 0
	}
	canvas.x = 0
	canvas.y = 0
	rz_cons_canvas_clear(canvas)
	return 1
}

@(private = "file")
delete_attribute :: proc "c" (user: rawptr, key: u64, _: rawptr) -> c.bool {
	util.ht_up_delete((^util.HtUP)(user), key)
	return true
}

@(export)
rz_cons_canvas_clear :: proc "c" (canvas: ^Canvas) {
	if !util.precondition(canvas != nil && canvas.b != nil) {
		return
	}
	for y in 0 ..< canvas.h {
		util.memset(canvas.b[y], '\n', c.size_t(canvas.bsize[y]))
		// Multibyte characters may have made the line longer.
		canvas.blen[y] = canvas.w
	}
	util.ht_up_foreach(canvas.attrs, delete_attribute, canvas.attrs)
}

// Move the cursor to a position relative to the scroll position. Returns false
// if it is outside: the cursor moves to the nearest position then, but stays if
// that is far away.
@(export)
rz_cons_canvas_gotoxy :: proc "c" (canvas: ^Canvas, x, y: c.int) -> c.bool {
	if canvas == nil {
		return false
	}
	column := x + canvas.sx
	line := y + canvas.sy
	if line > canvas.h * 2 {
		return false
	}
	row := clamp(line, 0, canvas.h - 1)
	length := canvas.blen[row]
	if column > length * 2 {
		return false
	}
	if column >= 0 {
		canvas.x = min(column, length)
	}
	canvas.y = row
	return column >= 0 && column < length && row == line
}

// Write to a position if it is inside of the canvas.
canvas_write_at :: proc "contextless" (canvas: ^Canvas, x, y: c.int, text: cstring) {
	if rz_cons_canvas_gotoxy(canvas, x, y) {
		rz_cons_canvas_write(canvas, text)
	}
}

// Print the canvas without spaces and empty lines at the end.
@(export)
rz_cons_canvas_print_region :: proc "c" (cons: ^Cons, canvas: ^Canvas) {
	if !util.precondition(cons != nil && canvas != nil) {
		return
	}
	text := rz_cons_canvas_to_string(canvas)
	defer util.free(text)
	if text == nil || text[0] == 0 {
		return
	}
	util.rz_str_trim_tail(text)
	if text[0] != 0 {
		rz_cons_strcat(cons, cstring(text))
	}
}

@(export)
rz_cons_canvas_print :: proc "c" (cons: ^Cons, canvas: ^Canvas) {
	if !util.precondition(cons != nil && canvas != nil) {
		return
	}
	text := rz_cons_canvas_to_string(canvas)
	if text != nil {
		rz_cons_strcat(cons, cstring(text))
		util.free(text)
	}
}

@(private = "file")
Box_Glyphs :: struct {
	horizontal, vertical:                             cstring,
	top_left, top_right, bottom_left, bottom_right: u8,
}

@(private = "file")
box_glyphs :: proc "contextless" (cons: ^Cons) -> Box_Glyphs {
	if !cons.use_utf8 {
		return {"-", "|", '.', '.', '`', '\''}
	}
	if cons.use_utf8_curvy {
		return {
			CODE_LINE_HORIZ,
			CODE_LINE_VERT,
			RUNECODE_CURVE_CORNER_TL,
			RUNECODE_CURVE_CORNER_TR,
			RUNECODE_CURVE_CORNER_BL,
			RUNECODE_CURVE_CORNER_BR,
		}
	}
	return {
		CODE_LINE_HORIZ,
		CODE_LINE_VERT,
		RUNECODE_CORNER_TL,
		RUNECODE_CORNER_TR,
		RUNECODE_CORNER_BL,
		RUNECODE_CORNER_BR,
	}
}

// Draw the border of a rectangle. The color may be nil.
@(export)
rz_cons_canvas_box :: proc "c" (canvas: ^Canvas, x, y, w, h: c.int, color: cstring) {
	if !util.precondition(canvas != nil && w != 0 && h != 0) {
		return
	}
	if w < 0 {
		return
	}
	if color != nil {
		canvas.attr = color
	}
	if canvas.color == 0 {
		canvas.attr = ANSI_RESET
	}
	row := ([^]u8)(util.malloc(c.size_t(w) + 1))
	if row == nil {
		return
	}
	defer util.free(row)
	glyphs := box_glyphs(canvas.cons)
	util.memset(row, c.int(([^]u8)(glyphs.horizontal)[0]), c.size_t(w))
	row[0] = glyphs.top_left
	if w > 1 {
		row[w - 1] = glyphs.top_right
	}
	row[w] = 0

	// Clip the left part, because nothing is written at a negative position.
	visible_x := x
	if x < -canvas.sx {
		visible_x = min(-canvas.sx, x + w)
	}
	visible := cstring(row[visible_x - x:])
	canvas_write_at(canvas, visible_x, y, visible)
	row[0] = glyphs.bottom_left
	row[w - 1] = glyphs.bottom_right
	canvas_write_at(canvas, visible_x, y + h - 1, visible)

	side := cstring(util.rz_str_newf(ANSI_RESET + "%s%s", color if color != nil else "", glyphs.vertical))
	defer util.free(rawptr(side))
	for i in 1 ..< h - 1 {
		canvas_write_at(canvas, x, y + i, side)
		canvas_write_at(canvas, x + w - 1, y + i, side)
	}
	if color != nil {
		canvas.attr = ANSI_RESET
	}
}

@(export)
rz_cons_canvas_fill :: proc "c" (canvas: ^Canvas, x, y, w, h: c.int, character: i8) {
	if w < 0 {
		return
	}
	row := ([^]u8)(util.malloc(c.size_t(w) + 1))
	if row == nil {
		return
	}
	defer util.free(row)
	util.memset(row, c.int(character), c.size_t(w))
	row[w] = 0
	for i in 0 ..< h {
		canvas_write_at(canvas, x, y + i, cstring(row))
	}
}
