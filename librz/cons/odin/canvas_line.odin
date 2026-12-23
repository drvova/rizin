// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import util "rz:util/odin"

// How the pieces of an edge look like.
@(private = "file")
Pen :: struct {
	horizontal, vertical: cstring,
}

@(private = "file")
make_pen :: proc "contextless" (cons: ^Cons, use_utf8: bool, dot_style: c.int) -> Pen {
	if !use_utf8 {
		return {"-", "|"}
	}
	if cons.dotted_lines {
		switch dot_style {
		case DOT_STYLE_CONDITIONAL:
			return {"┄", "┊"}
		case DOT_STYLE_BACKEDGE:
			return {"╴", "╵"}
		}
	}
	return {CODE_LINE_HORIZ, CODE_LINE_VERT}
}

// The end of a horizontal line. Apex is a corner to the line above, dot one to
// the line below, and normal continues the line.
@(private = "file")
End :: enum {
	Normal,
	Apex_Left,
	Apex_Right,
	Dot_Left,
	Dot_Right,
	// Same as Apex_Left, but drawn as a backtick without UTF-8.
	Reverse_Apex_Left,
}

@(private = "file")
end_text :: proc "contextless" (canvas: ^Canvas, end: End, pen: Pen) -> cstring {
	if end == .Normal {
		return pen.horizontal
	}
	cons := canvas.cons
	if !cons.use_utf8 {
		#partial switch end {
		case .Dot_Left, .Dot_Right:
			return "."
		case .Reverse_Apex_Left:
			return "`"
		}
		return "'"
	}
	is_curvy := bool(cons.use_utf8_curvy)
	#partial switch end {
	case .Apex_Right:
		return CODE_CURVE_CORNER_BR if is_curvy else CODE_CORNER_BR
	case .Dot_Left:
		return CODE_CURVE_CORNER_TL if is_curvy else CODE_CORNER_TL
	case .Dot_Right:
		return CODE_CURVE_CORNER_TR if is_curvy else CODE_CORNER_TR
	}
	return CODE_CURVE_CORNER_BL if is_curvy else CODE_CORNER_BL
}

@(private = "file")
draw_horizontal :: proc "contextless" (canvas: ^Canvas, x, y, width: c.int, left, right: End, pen: Pen) {
	// Do not visit the columns of lines which are not visible.
	if width < 1 || y + canvas.sy < 0 || y + canvas.sy > canvas.h {
		return
	}
	canvas_write_at(canvas, x, y, end_text(canvas, left, pen))
	interrupt := canvas.cons.intr
	util.rz_interrupt_break_push(interrupt, nil, nil)
	for column in x + 1 ..< x + width - 1 {
		if util.rz_interrupt_is_breaked(interrupt) {
			break
		}
		canvas_write_at(canvas, column, y, pen.horizontal)
	}
	util.rz_interrupt_break_pop(interrupt)
	canvas_write_at(canvas, x + width - 1, y, end_text(canvas, right, pen))
}

@(private = "file")
draw_vertical :: proc "contextless" (canvas: ^Canvas, x, y, height: c.int, pen: Pen) {
	if x + canvas.sx < 0 || x + canvas.sx > canvas.w {
		return
	}
	interrupt := canvas.cons.intr
	util.rz_interrupt_break_push(interrupt, nil, nil)
	for row in y ..< y + height {
		if util.rz_interrupt_is_breaked(interrupt) {
			break
		}
		canvas_write_at(canvas, x, row, pen.vertical)
	}
	util.rz_interrupt_break_pop(interrupt)
}

// Set the color of an edge and draw the symbol at its beginning.
@(private = "file")
begin_edge :: proc "contextless" (cons: ^Cons, canvas: ^Canvas, x, y: c.int, style: ^Canvas_Line_Style, is_vertical: bool) -> Pen {
	palette := &cons.current.pal
	switch style.color {
	case LINE_TRUE:
		canvas.attr = palette.graph_true
	case LINE_FALSE:
		canvas.attr = palette.graph_false
	case:
		canvas.attr = palette.graph_ujump
	}
	if canvas.color == 0 {
		canvas.attr = ANSI_RESET
	}
	pen := make_pen(cons, bool(canvas.cons.use_utf8), style.dot_style)
	switch style.symbol {
	case LINE_UNCJMP:
		canvas_write_at(canvas, x, y, "v" if is_vertical else ">")
	case LINE_TRUE:
		canvas_write_at(canvas, x, y, "t")
	case LINE_FALSE:
		canvas_write_at(canvas, x, y, "f")
	case LINE_NOSYM_VERT:
		canvas_write_at(canvas, x, y, pen.vertical)
	case LINE_NOSYM_HORIZ:
		canvas_write_at(canvas, x, y, pen.horizontal)
	}
	return pen
}

// The width of a line between two columns, which is 0 if they are the same.
@(private = "file")
distance_width :: proc "contextless" (distance: c.int) -> c.int {
	return 0 if distance == 0 else distance + 1
}

// Draw a line with the mode of the canvas.
@(export)
rz_cons_canvas_line :: proc "c" (cons: ^Cons, canvas: ^Canvas, x, y, x2, y2: c.int, style: ^Canvas_Line_Style) {
	if !util.precondition(cons != nil && canvas != nil) {
		return
	}
	if canvas.linemode != 0 {
		rz_cons_canvas_line_square(cons, canvas, x, y, x2, y2, style)
	} else {
		rz_cons_canvas_line_diagonal(cons, canvas, x, y, x2, y2, style)
	}
}

// Draw a diagonal line, or a square one if the points are above or next to each
// other. The latter changes style to a normal line.
@(export)
rz_cons_canvas_line_diagonal :: proc "c" (cons: ^Cons, canvas: ^Canvas, x, y, x2, y2: c.int, style: ^Canvas_Line_Style) {
	if x == x2 || y == y2 {
		style.dot_style = DOT_STYLE_NORMAL
		rz_cons_canvas_line_square(cons, canvas, x, y + 1, x2, y2, style)
		return
	}
	begin_edge(cons, canvas, x, y, style, true)
	// Always draw downwards.
	x, y, x2, y2 := x, y, x2, y2
	if y2 < y {
		x, y, x2, y2 = x2, y2, x, y
	}
	dx := abs(x2 - x)
	dy := y2 - y
	step: c.int = 1 if x < x2 else -1
	use_utf8 := bool(canvas.cons.use_utf8)

	error: c.int
	for {
		previous := error
		is_sideways := previous > -dx
		is_down := previous < dy
		if is_sideways {
			error -= dy
			x += step
		}
		if is_down {
			error += dx
			y += 1
		}
		if x == x2 && y == y2 {
			break
		}
		piece: cstring
		switch {
		case is_sideways && is_down && step > 0:
			piece = "└" if use_utf8 else "\\"
		case is_sideways && is_down:
			piece = "╯" if use_utf8 else "/"
		case is_down:
			piece = "│" if use_utf8 else "|"
		case:
			piece = "─" if use_utf8 else "_"
		}
		canvas_write_at(canvas, x, y, piece)
	}
	if dx < dy {
		canvas_write_at(canvas, x, y, "|")
	}
	canvas_write_at(canvas, x, y + 1, "|")
	canvas.attr = ANSI_RESET
}

@(export)
rz_cons_canvas_line_square :: proc "c" (cons: ^Cons, canvas: ^Canvas, x, y, x2, y2: c.int, style: ^Canvas_Line_Style) {
	left := min(x, x2)
	dx := abs(x - x2)
	dy := abs(y - y2)
	pen := begin_edge(cons, canvas, x, y, style, true)
	switch {
	case y2 - y > 1:
		height := dy / 2 - 1
		draw_vertical(canvas, x, y + 1, height, pen)
		draw_vertical(canvas, x2, y + height + 1, dy - height, pen)
		draw_turn(canvas, left, y + height + 1, dx, left == x, pen)
	case y2 == y:
		draw_horizontal(canvas, left, y, dx + 1, .Dot_Left, .Dot_Right, pen)
	case:
		if x != x2 {
			draw_horizontal(canvas, left, y, dx + 1, .Reverse_Apex_Left, .Apex_Right, pen)
		}
		draw_vertical(canvas, x2, y2, dy, pen)
	}
	canvas.attr = ANSI_RESET
}

// Draw the horizontal part of an edge which goes down, to the right or left.
@(private = "file")
draw_turn :: proc "contextless" (canvas: ^Canvas, x, y, distance: c.int, is_to_right: bool, pen: Pen) {
	if is_to_right {
		draw_horizontal(canvas, x, y, distance_width(distance), .Apex_Left, .Dot_Right, pen)
	} else {
		draw_horizontal(canvas, x, y, distance_width(distance), .Dot_Left, .Apex_Right, pen)
	}
}

// Draw a square line which turns bend_point behind the beginning.
@(export)
rz_cons_canvas_line_square_defined :: proc "c" (
	cons: ^Cons,
	canvas: ^Canvas,
	x, y, x2, y2: c.int,
	style: ^Canvas_Line_Style,
	bend_point, is_vertical: c.int,
) {
	if canvas.linemode == 0 {
		rz_cons_canvas_line(cons, canvas, x, y, x2, y2, style)
		return
	}
	left := min(x, x2)
	dx := abs(x - x2)
	dy := abs(y - y2)
	pen := begin_edge(cons, canvas, x, y, style, is_vertical != 0)
	switch {
	case is_vertical != 0 && x2 == x:
		draw_vertical(canvas, x, y + 1, dy + 1, pen)
	case is_vertical != 0 && y2 - y > 1:
		height := 1 + bend_point
		draw_vertical(canvas, x, y + 1, height, pen)
		draw_turn(canvas, left, y + height + 1, dx, left == x, pen)
		draw_vertical(canvas, x2, y + height + 2, dy - height, pen)
	case is_vertical != 0 && y2 == y:
		draw_horizontal(canvas, left, y, dx + 1, .Dot_Left, .Dot_Right, pen)
	case is_vertical != 0:
		draw_horizontal(canvas, left, y, dx + 1, .Reverse_Apex_Left, .Apex_Right, pen)
		draw_vertical(canvas, x2, y2, dy - 2, pen)
	case y2 == y:
		draw_horizontal(canvas, left + 1, y, dx, .Normal, .Normal, pen)
	case x2 - x > 1:
		width := 1 + bend_point
		draw_horizontal(canvas, x + 1, y, width + 1, .Normal, .Dot_Right if y2 > y else .Apex_Right, pen)
		draw_vertical(canvas, x + 1 + width, min(y, y2) + 1, dy - 1, pen)
		draw_horizontal(
			canvas,
			x + 1 + width,
			y2,
			dx - width,
			.Dot_Left if y2 < y else .Reverse_Apex_Left,
			.Normal,
			pen,
		)
	}
	canvas.attr = ANSI_RESET
}

// Draw an edge which goes back to a previous node. It passes the nodes in the
// column bend, or in this row if the edge is not vertical. The current attribute
// remains the one of the edge.
@(export)
rz_cons_canvas_line_back_edge :: proc "c" (
	cons: ^Cons,
	canvas: ^Canvas,
	x, y, x2, y2: c.int,
	style: ^Canvas_Line_Style,
	bend_point1, bend, bend_point2, is_vertical: c.int,
) {
	if canvas.linemode == 0 {
		rz_cons_canvas_line(cons, canvas, x, y, x2, y2, style)
		return
	}
	pen := begin_edge(cons, canvas, x, y, style, is_vertical != 0)
	if is_vertical != 0 {
		bottom := y + bend_point1 + 2
		top := y2 - bend_point2
		draw_vertical(canvas, x, y + 1, bend_point1 + 1, pen)
		draw_horizontal(canvas, min(x, bend), bottom, distance_width(abs(x - bend)), .Reverse_Apex_Left, .Apex_Right, pen)
		draw_vertical(canvas, bend, top + 1, abs(bottom - top) - 1, pen)
		draw_horizontal(canvas, min(x2, bend), top, distance_width(abs(x2 - bend)), .Dot_Left, .Dot_Right, pen)
		draw_vertical(canvas, x2, top + 1, bend_point2 + 1, pen)
		return
	}
	right := x + bend_point1 + 2
	left := x2 - bend_point2
	is_below := bend > y
	draw_horizontal(canvas, x + 1, y, bend_point1 + 2, .Normal, .Dot_Right if is_below else .Apex_Right, pen)
	draw_vertical(canvas, right, min(y, bend) + 1, abs(y - bend) - 1, pen)
	draw_horizontal(
		canvas,
		left,
		bend,
		right - left + 1,
		.Reverse_Apex_Left if is_below else .Dot_Left,
		.Apex_Right if is_below else .Dot_Right,
		pen,
	)
	draw_vertical(canvas, left, min(y2, bend) + 1, abs(y2 - bend) - 1, pen)
	draw_horizontal(canvas, left, y2, bend_point2 + 1, .Dot_Left if is_below else .Reverse_Apex_Left, .Normal, pen)
}
