// SPDX-FileCopyrightText: 2014-2016 crowell <crowell@bu.edu>
// SPDX-FileCopyrightText: 2014-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Every substring of this length is unique within the sequence.
DEBRUIJN_ORDER :: 3

DEBRUIJN_DEFAULT_CHARSET :: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz1234567890"

// Pattern lengths to search in turn, so that common small offsets are fast.
@(private = "file", rodata)
debruijn_search_lengths := [?]c.int{0x1000, 0x10000, 0x100000}

@(private = "file")
Debruijn_Generator :: struct {
	charset:     []u8,
	prenecklace: [DEBRUIJN_ORDER + 1]int,
	sequence:    []u8,
	length:      int,
}

// Append Lyndon words until the sequence is full or exhausted. See Sawada and
// Ruskey, "An Efficient Algorithm for Generating Necklaces with Fixed Density".
@(private = "file")
debruijn_generate :: proc "contextless" (g: ^Debruijn_Generator, position, prefix: int) {
	if g.length == len(g.sequence) {
		return
	}
	if position > DEBRUIJN_ORDER {
		if DEBRUIJN_ORDER % prefix != 0 {
			return
		}
		for index in g.prenecklace[1:][:prefix] {
			g.sequence[g.length] = g.charset[index]
			g.length += 1
			if g.length == len(g.sequence) {
				return
			}
		}
		return
	}
	first := g.prenecklace[position - prefix]
	g.prenecklace[position] = first
	debruijn_generate(g, position + 1, prefix)
	for index in first + 1 ..< len(g.charset) {
		g.prenecklace[position] = index
		debruijn_generate(g, position + 1, position)
	}
}

// Generate size bytes of the De Bruijn sequence over charset, beginning at
// offset start. A nil charset selects the default one. The result is shorter
// than size if the sequence is exhausted.
// Returns a NUL-terminated string that the caller releases with free(), or nil
// if size or start is negative or an allocation fails.
@(export)
rz_debruijn_pattern :: proc "c" (size, start: c.int, charset: cstring) -> [^]u8 {
	if !precondition(size >= 0) || !precondition(start >= 0) {
		return nil
	}
	symbols: string = DEBRUIJN_DEFAULT_CHARSET if charset == nil else string(charset)
	total := int(size) + int(start)

	// calloc() provides the terminator, wherever the sequence ends.
	sequence := cast([^]u8)calloc(c.size_t(total + 1), 1)
	if sequence == nil {
		return nil
	}
	if len(symbols) > 0 {
		generator := Debruijn_Generator {
			charset  = transmute([]u8)symbols,
			sequence = sequence[:total],
		}
		debruijn_generate(&generator, 1, 1)
	}
	if start == 0 {
		return sequence
	}

	pattern := cast([^]u8)calloc(c.size_t(size) + 1, 1)
	if pattern != nil {
		copy(pattern[:size], sequence[start:total])
	}
	free(sequence)
	return pattern
}

// Find the offset of value, as stored in memory with the given endianness, in
// the pattern that rz_debruijn_pattern() generates for start and charset.
// Leading zero bytes are skipped and a later zero byte ends the searched value.
// Returns -1 if value is 0 or not found.
@(export)
rz_debruijn_offset :: proc "c" (start: c.int, charset: cstring, value: u64, is_big_endian: c.bool) -> c.int {
	if value == 0 {
		return -1
	}
	bytes := transmute([8]u8)u64be(value) if is_big_endian else transmute([8]u8)u64le(value)
	needle: [len(bytes) + 1]u8
	copy(needle[:], bytes[:])
	first := 0
	for needle[first] == 0 {
		first += 1
	}

	for length in debruijn_search_lengths {
		pattern := rz_debruijn_pattern(length, start, charset)
		if pattern == nil {
			return -1
		}
		defer free(pattern)
		if match := strstr(cstring(pattern), cstring(&needle[first])); match != nil {
			return c.int(uintptr(rawptr(match)) - uintptr(pattern))
		}
	}
	return -1
}
