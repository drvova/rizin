// SPDX-FileCopyrightText: 2021 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// See https://www.compart.com/en/unicode/search?q=EBCDIC#char-sets for the
// character sets.
//
// Every conversion returns the number of characters written, which is 1, or 0 if
// the character is not mapped. The destination is 0 in that case. NUL is the
// same character in all of them.

// The tables in ebcdic_tables.c. An entry is 0 if the character is not mapped.
@(private = "file")
foreign _ {
	rz_ebcdic_ibm037_to_uni: [256]Code_Point
	rz_ebcdic_ibm037_from_uni: [256]u8
	rz_ebcdic_ibm290_to_uni: [256]Code_Point
	rz_ebcdic_ibm290_page00: [256]u8
	rz_ebcdic_ibm290_page30: [256]u8
	rz_ebcdic_uk_to_uni: [256]Code_Point
	rz_ebcdic_uk_from_uni: [256]u8
	rz_ebcdic_us_to_uni: [256]Code_Point
	rz_ebcdic_us_from_uni: [256]u8
	rz_ebcdic_es_to_uni: [256]Code_Point
	rz_ebcdic_es_page00: [256]u8
	rz_ebcdic_es_page20: [256]u8
}

@(private = "file")
is_mapped :: #force_inline proc "contextless" (source, result: Code_Point) -> c.int {
	return c.int(source == 0 || result != 0)
}

@(private = "file")
to_unicode :: #force_inline proc "contextless" (
	table: ^[256]Code_Point,
	source: u8,
	destination: ^Code_Point,
) -> c.int {
	destination^ = table[source]
	return is_mapped(Code_Point(source), destination^)
}

@(private = "file")
to_ascii :: #force_inline proc "contextless" (table: ^[256]Code_Point, source: u8, destination: ^u8) -> c.int {
	code_point := table[source]
	destination^ = u8(code_point) if code_point < 0x80 else 0
	return is_mapped(Code_Point(source), Code_Point(destination^))
}

// Convert a code point whose low byte is an index of table.
@(private = "file")
from_page :: #force_inline proc "contextless" (table: ^[256]u8, destination: ^u8, source: Code_Point) -> c.int {
	destination^ = table[source & 0xff]
	return is_mapped(source, Code_Point(destination^))
}

@(export)
rz_str_ibm037_to_unicode :: proc "c" (source: u8, destination: ^Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_unicode(&rz_ebcdic_ibm037_to_uni, source, destination)
}

@(export)
rz_str_ibm037_from_unicode :: proc "c" (destination: ^u8, source: Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	if source >> 8 == 0 {
		return from_page(&rz_ebcdic_ibm037_from_uni, destination, source)
	}
	destination^ = 0
	return 0
}

@(export)
rz_str_ibm037_to_ascii :: proc "c" (source: u8, destination: ^u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_ascii(&rz_ebcdic_ibm037_to_uni, source, destination)
}

@(export)
rz_str_ibm037_from_ascii :: proc "c" (destination: ^u8, source: u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return from_page(&rz_ebcdic_ibm037_from_uni, destination, Code_Point(source))
}

@(export)
rz_str_ibm290_to_unicode :: proc "c" (source: u8, destination: ^Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_unicode(&rz_ebcdic_ibm290_to_uni, source, destination)
}

@(export)
rz_str_ibm290_from_unicode :: proc "c" (destination: ^u8, source: Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	switch source >> 8 {
	case 0x00:
		return from_page(&rz_ebcdic_ibm290_page00, destination, source)
	case 0x30:
		return from_page(&rz_ebcdic_ibm290_page30, destination, source)
	}
	destination^ = 0
	return 0
}

@(export)
rz_str_ibm290_to_ascii :: proc "c" (source: u8, destination: ^u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_ascii(&rz_ebcdic_ibm290_to_uni, source, destination)
}

@(export)
rz_str_ibm290_from_ascii :: proc "c" (destination: ^u8, source: u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return from_page(&rz_ebcdic_ibm290_page00, destination, Code_Point(source))
}

@(export)
rz_str_ebcdic_uk_to_unicode :: proc "c" (source: u8, destination: ^Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_unicode(&rz_ebcdic_uk_to_uni, source, destination)
}

@(export)
rz_str_ebcdic_uk_from_unicode :: proc "c" (destination: ^u8, source: Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	if source >> 8 == 0 {
		return from_page(&rz_ebcdic_uk_from_uni, destination, source)
	}
	destination^ = 0
	return 0
}

@(export)
rz_str_ebcdic_uk_to_ascii :: proc "c" (source: u8, destination: ^u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_ascii(&rz_ebcdic_uk_to_uni, source, destination)
}

@(export)
rz_str_ebcdic_uk_from_ascii :: proc "c" (destination: ^u8, source: u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return from_page(&rz_ebcdic_uk_from_uni, destination, Code_Point(source))
}

@(export)
rz_str_ebcdic_us_to_unicode :: proc "c" (source: u8, destination: ^Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_unicode(&rz_ebcdic_us_to_uni, source, destination)
}

@(export)
rz_str_ebcdic_us_from_unicode :: proc "c" (destination: ^u8, source: Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	if source >> 8 == 0 {
		return from_page(&rz_ebcdic_us_from_uni, destination, source)
	}
	destination^ = 0
	return 0
}

@(export)
rz_str_ebcdic_us_to_ascii :: proc "c" (source: u8, destination: ^u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_ascii(&rz_ebcdic_us_to_uni, source, destination)
}

@(export)
rz_str_ebcdic_us_from_ascii :: proc "c" (destination: ^u8, source: u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return from_page(&rz_ebcdic_us_from_uni, destination, Code_Point(source))
}

@(export)
rz_str_ebcdic_es_to_unicode :: proc "c" (source: u8, destination: ^Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_unicode(&rz_ebcdic_es_to_uni, source, destination)
}

@(export)
rz_str_ebcdic_es_from_unicode :: proc "c" (destination: ^u8, source: Code_Point) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	switch source >> 8 {
	case 0x00:
		return from_page(&rz_ebcdic_es_page00, destination, source)
	case 0x20:
		return from_page(&rz_ebcdic_es_page20, destination, source)
	}
	destination^ = 0
	return 0
}

@(export)
rz_str_ebcdic_es_to_ascii :: proc "c" (source: u8, destination: ^u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return to_ascii(&rz_ebcdic_es_to_uni, source, destination)
}

@(export)
rz_str_ebcdic_es_from_ascii :: proc "c" (destination: ^u8, source: u8) -> c.int {
	if !precondition(destination != nil) {
		return 0
	}
	return from_page(&rz_ebcdic_es_page00, destination, Code_Point(source))
}

// Returns whether code_point can be converted to any of the character sets.
@(export)
rz_str_ebcdic_valid_code_point :: proc "c" (code_point: Code_Point) -> c.bool {
	encoded: u8
	return(
		rz_str_ibm037_from_unicode(&encoded, code_point) != 0 ||
		rz_str_ebcdic_us_from_unicode(&encoded, code_point) != 0 ||
		rz_str_ebcdic_uk_from_unicode(&encoded, code_point) != 0 ||
		rz_str_ibm290_from_unicode(&encoded, code_point) != 0 ||
		rz_str_ebcdic_es_from_unicode(&encoded, code_point) != 0 \
	)
}
