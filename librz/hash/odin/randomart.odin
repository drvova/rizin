// SPDX-FileCopyrightText: 1995 Tatu Ylonen <ylo@cs.hut.fi>
// SPDX-FileCopyrightText: 2000, 2001 Markus Friedl
// SPDX-License-Identifier: BSD-2-Clause

// This code is originally taken from OpenSSH:
// http://cvsweb.openbsd.org/cgi-bin/cvsweb/src/usr.bin/ssh/key.c?rev=1.75&content-type=text/x-cvsweb-markup
package rz_hash

import "core:c"
import util "rz:util/odin"

// The sizes have to be odd, so that the start is exactly in the middle.
@(private = "file")
FIELD_WIDTH :: 17
@(private = "file")
FIELD_HEIGHT :: 9

@(private = "file")
BORDER :: "-----------------"
#assert(len(BORDER) == FIELD_WIDTH)

// Characters for the number of visits, followed by those for the start and the
// end of the path.
@(private = "file")
SYMBOLS :: " .o+=*BOX@%&#/^SE"
@(private = "file")
START_SYMBOL :: len(SYMBOLS) - 2
@(private = "file")
END_SYMBOL :: len(SYMBOLS) - 1
@(private = "file")
MAX_VISITS :: START_SYMBOL - 1

// The upper border "+--[0x%08x]-" is longer than the others if the address has
// more than 8 digits.
@(private = "file")
HEADER_CAPACITY :: 32

@(private = "file")
append_line :: proc "contextless" (output: []u8, length: int, line: string) -> int {
	return length + copy(output[length:], line)
}

// Draws the fingerprint of the buffer as described in "Hash Visualization: a New
// Technique to improve Real-World Security" (Perrig and Song, 1999). A worm moves
// diagonally over the field, two bits of the buffer give the direction. It
// cannot cross the borders. The caller frees the result.
@(export)
rz_hash_cfg_randomart :: proc "c" (buffer: [^]u8, length: u32, address: u64) -> [^]u8 {
	if !util.precondition(buffer != nil && length > 0) {
		return nil
	}
	SIZE :: HEADER_CAPACITY + (FIELD_HEIGHT + 1) * (FIELD_WIDTH + 3)
	result := ([^]u8)(util.calloc(1, SIZE))
	if result == nil {
		return nil
	}

	field: [FIELD_HEIGHT][FIELD_WIDTH]u8
	x, y := FIELD_WIDTH / 2, FIELD_HEIGHT / 2
	for i in 0 ..< c.size_t(length) {
		moves := buffer[i]
		for _ in 0 ..< 4 {
			x = clamp(x + (moves & 1 != 0 ? 1 : -1), 0, FIELD_WIDTH - 1)
			y = clamp(y + (moves & 2 != 0 ? 1 : -1), 0, FIELD_HEIGHT - 1)
			field[y][x] = min(field[y][x] + 1, MAX_VISITS)
			moves >>= 2
		}
	}
	field[FIELD_HEIGHT / 2][FIELD_WIDTH / 2] = START_SYMBOL
	field[y][x] = END_SYMBOL

	symbols := SYMBOLS
	border := BORDER
	output := result[:SIZE]
	position := int(util.snprintf(result, HEADER_CAPACITY, "+--[0x%08llx]-", c.ulonglong(address)))
	position = append_line(output, position, border[min(position - 1, FIELD_WIDTH):])
	position = append_line(output, position, "+\n")
	for &row in field {
		for &cell in row {
			cell = symbols[cell]
		}
		position = append_line(output, position, "|")
		position = append_line(output, position, string(row[:]))
		position = append_line(output, position, "|\n")
	}
	position = append_line(output, position, "+")
	position = append_line(output, position, border)
	append_line(output, position, "+")
	return result
}
