// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The lines of a canvas contain UTF-8 text and the codes RUNECODE_*. Positions
// are columns, so a line with multibyte characters has more bytes than the canvas
// is wide. The attributes are in a table, and apply until the next one.

// Size of the longest string which rz_cons_get_rune() returns.
@(private = "file")
RUNE_MAX_SIZE :: 3

@(private = "file")
is_continuation :: #force_inline proc "contextless" (value: u8) -> bool {
	return value & 0xc0 == 0x80
}

// Returns the number of columns of the character at the beginning of text. A
// malformed one takes one column.
@(private = "file")
character_columns :: #force_inline proc "contextless" (text: []u8) -> c.int {
	// Lead bytes below 0xe1 start characters before U+1100, which are narrow.
	if text[0] < 0xe1 {
		return 1
	}
	return 2 if util.rz_str_char_fullwidth(cstring(raw_data(text)), c.size_t(len(text) - 1)) else 1
}

// Check if text begins with 8 bytes which are characters of one column each: no
// continuation bytes and no lead bytes of longer characters.
@(private = "file")
has_narrow_block :: #force_inline proc "contextless" (text: []u8) -> bool #no_bounds_check {
	HIGH_BITS :: 0x8080808080808080
	if len(text) < 8 {
		return false
	}
	block := intrinsics.unaligned_load((^u64)(raw_data(text)))
	second, third := block << 1, block << 2
	return block & (~second | third) & HIGH_BITS == 0
}

// Returns the size of the characters which start in the first columns. The
// second result is the number of columns which text does not have, or -1 if the
// last character is a fullwidth one that starts in the last column.
@(private = "file")
skip_columns :: proc "contextless" (text: []u8, columns: c.int) -> (size: int, missing: c.int) #no_bounds_check {
	missing = columns
	for size < len(text) && is_continuation(text[size]) {
		size += 1
	}
	for size < len(text) && missing > 0 {
		if missing >= 8 && has_narrow_block(text[size:]) {
			missing -= 8
			size += 8
		} else {
			missing -= character_columns(text[size:])
			size += 1
		}
		for size < len(text) && is_continuation(text[size]) {
			size += 1
		}
	}
	return
}

// Returns the size of the characters which fit completely into the limit, and
// their number of columns.
@(private = "file")
fit_columns :: proc "contextless" (text: []u8, limit: c.int) -> (size: int, columns: c.int) #no_bounds_check {
	for size < len(text) {
		if columns + 8 <= limit && has_narrow_block(text[size:]) {
			columns += 8
			size += 8
			continue
		}
		if !is_continuation(text[size]) {
			width := character_columns(text[size:])
			if columns + width > limit {
				break
			}
			columns += width
		}
		size += 1
	}
	return
}

// Replace size bytes at offset in the current line. The line does not change if
// there is not enough memory.
@(private = "file")
replace_bytes :: proc "contextless" (canvas: ^Canvas, offset, size: int, text: []u8) -> bool {
	y := canvas.y
	length := int(canvas.blen[y])
	new_length := length - size + len(text)
	if new_length > int(canvas.bsize[y]) {
		capacity := max(int(canvas.bsize[y]) + int(canvas.bsize[y]) / 2, new_length)
		line := ([^]u8)(util.realloc(canvas.b[y], c.size_t(capacity)))
		if line == nil {
			return false
		}
		canvas.b[y] = line
		canvas.bsize[y] = c.int(capacity)
	}
	start := canvas.b[y][offset:]
	if len(text) != size {
		intrinsics.mem_copy(start[len(text):], start[size:], length - offset - size)
	}
	intrinsics.mem_copy_non_overlapping(start, raw_data(text), len(text))
	canvas.blen[y] = c.int(new_length)
	return true
}

// Returns the offset in the current line which is columns after from. If that is
// the second half of a fullwidth character, spaces replace the character. This
// fails if there is not enough memory.
@(private = "file")
seek_column :: proc "contextless" (canvas: ^Canvas, from: int, columns: c.int) -> (offset: int, ok: bool) {
	// The characters of a line always take at least as many columns as the canvas has, and only those with
	// several bytes have more bytes than columns. So without them, each byte is one column.
	if canvas.blen[canvas.y] == canvas.w {
		return min(from + int(columns), int(canvas.w)), true
	}
	line := canvas.b[canvas.y][:canvas.blen[canvas.y]]
	size, missing := skip_columns(line[from:], columns)
	offset = from + size
	if missing >= 0 {
		return offset, true
	}
	start := offset - 1
	for is_continuation(line[start]) {
		start -= 1
	}
	spaces := [2]u8{' ', ' '}
	return start + 1, replace_bytes(canvas, start, offset - start, spaces[:])
}

@(private = "file")
attribute_at :: #force_inline proc "contextless" (canvas: ^Canvas, location: c.int) -> cstring {
	return cstring(util.ht_up_find(canvas.attrs, u64(location), nil))
}

// Set the current attribute for length columns.
@(private = "file")
stamp_attribute :: proc "contextless" (canvas: ^Canvas, location, length: c.int) {
	if canvas.color == 0 {
		return
	}
	util.ht_up_update(canvas.attrs, u64(location), rawptr(canvas.attr))
	for i in 1 ..< length {
		util.ht_up_delete(canvas.attrs, u64(location + i))
	}
}

@(private = "file")
is_sequence :: #force_inline proc "contextless" (text: [^]u8) -> bool {
	return text[0] == 0x1b && text[1] == '['
}

// Use the ANSI sequences at the beginning of text as the current attribute.
// Returns the size of them, which may be incomplete.
@(private = "file")
take_sequences :: proc "contextless" (canvas: ^Canvas, text: [^]u8) -> int {
	size := 0
	for is_sequence(text[size:]) {
		size += 2
		for text[size] != 0 && text[size] != 'J' && text[size] != 'm' && text[size] != 'H' {
			size += 1
		}
		if text[size] != 0 {
			size += 1
		}
	}
	if size > 0 {
		sequences: util.String_Buffer
		// The buffer does not escape.
		buffer := (^util.String_Buffer)(rawptr(&sequences))
		util.rz_strbuf_append_n(buffer, text, c.size_t(size))
		canvas.attr = util.rz_str_constpool_get(&canvas.constpool, cstring(util.rz_strbuf_get(buffer)))
		util.rz_strbuf_fini(buffer)
	}
	return size
}

// Returns the text before the next newline, ANSI sequence or the end.
@(private = "file")
plain_text :: proc "contextless" (text: [^]u8) -> []u8 {
	size := 0
	for text[size] != 0 && text[size] != '\n' && !is_sequence(text[size:]) {
		size += 1
	}
	return text[:size]
}

// Write text at the cursor. Its lines all begin in the column of the cursor and
// are cut at the width of the canvas. The cursor is moved to the last line.
@(export)
rz_cons_canvas_write :: proc "c" (canvas: ^Canvas, text: cstring) #no_bounds_check {
	if canvas == nil || text == nil || canvas.y < 0 || canvas.y >= canvas.h || canvas.x < 0 || canvas.x >= canvas.w {
		return
	}
	rest := ([^]u8)(text)
	if rest[0] == 0 {
		return
	}
	first_column := canvas.x
	column := first_column
	offset, ok := seek_column(canvas, 0, column)

	interrupt := canvas.cons.intr
	util.rz_interrupt_break_push(interrupt, nil, nil)
	defer util.rz_interrupt_break_pop(interrupt)
	for ok {
		sequences_size := take_sequences(canvas, rest)
		piece := plain_text(rest[sequences_size:])
		room := canvas.w - column
		size, columns := fit_columns(piece, room)
		// The first half of a fullwidth character in the last column becomes a space.
		is_split := size < len(piece) && columns < room
		if size > 0 || is_split {
			end: int
			end, ok = seek_column(canvas, offset, room if is_split else columns)
			if !ok || !replace_bytes(canvas, offset, end - offset, piece[:size]) {
				break
			}
			offset += size
		}
		if is_split {
			space := [1]u8{' '}
			if !replace_bytes(canvas, offset, 0, space[:]) {
				break
			}
			offset += 1
			columns = room
		}

		attribute_length := 1 if size == 0 && sequences_size > 0 else columns
		if attribute_length > 0 && column < canvas.w {
			stamp_attribute(canvas, canvas.y * canvas.w + column, attribute_length)
		}
		column += columns

		rest = rest[sequences_size + len(piece):]
		if rest[0] == '\n' {
			canvas.attr = ANSI_RESET
			// The text behind the written one, which may be the next line, keeps its attribute.
			location := canvas.y * canvas.w + column
			if columns == 0 && column < canvas.w || canvas.color == 0 || attribute_at(canvas, location) == nil {
				stamp_attribute(canvas, location, 0)
			}
			canvas.y += 1
			rest = rest[1:]
			if rest[0] == 0 || canvas.y >= canvas.h {
				break
			}
			column = first_column
			offset, ok = seek_column(canvas, 0, column)
		}
		if rest[0] == 0 || util.rz_interrupt_is_breaked(interrupt) {
			break
		}
	}
}

@(private = "file")
append_text :: #force_inline proc "contextless" (output: [^]u8, used: ^int, text: cstring) -> int {
	length := int(util.strlen(text))
	intrinsics.mem_copy_non_overlapping(output[used^:], rawptr(text), length)
	used^ += length
	return length
}

// Returns the content with the attributes and without spaces at the ends of the
// lines, which the caller frees, or nil if there is not enough memory.
@(export)
rz_cons_canvas_to_string :: proc "c" (canvas: ^Canvas) -> [^]u8 #no_bounds_check {
	if !util.precondition(canvas != nil) {
		return nil
	}
	cells := 0
	for y in 0 ..< canvas.h {
		cells += int(canvas.blen[y]) + 1
	}
	// The space for attributes, whose length is not limited, is added on demand.
	attribute_room := cells
	capacity := cells * RUNE_MAX_SIZE + attribute_room + 1
	output := ([^]u8)(util.malloc(c.size_t(capacity)))
	if output == nil {
		return nil
	}

	has_attributes := canvas.color != 0 && util.ht_up_size(canvas.attrs) > 0
	used := 0
	for y in 0 ..< canvas.h {
		if y > 0 {
			output[used] = '\n'
			used += 1
		}
		line := canvas.b[y][:canvas.blen[y]]
		location := y * canvas.w
		for value, x in line {
			if has_attributes && !is_continuation(value) {
				if attribute := attribute_at(canvas, location); attribute != nil {
					length := int(util.strlen(attribute))
					if length > attribute_room {
						extra := max(capacity, length)
						grown := ([^]u8)(util.realloc(output, c.size_t(capacity + extra)))
						if grown == nil {
							util.free(output)
							return nil
						}
						output = grown
						capacity += extra
						attribute_room += extra
					}
					attribute_room -= append_text(output, &used, attribute)
				}
				location += character_columns(line[x:])
			}
			output[used] = ' ' if value == 0 || value == '\n' else value
			if value >= RUNECODE_MIN && value < RUNECODE_MAX {
				// The codes of the runes are also lead bytes of UTF-8 characters.
				is_lead := x + 1 < len(line) && is_continuation(line[x + 1])
				if rune_text := rz_cons_get_rune(value); !is_lead && rune_text != nil {
					append_text(output, &used, rune_text)
					continue
				}
			}
			used += 1
		}
		for used > 0 && output[used - 1] == ' ' {
			used -= 1
		}
	}
	output[used] = 0
	return output
}
