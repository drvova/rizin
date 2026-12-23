// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_diff, exported through the C ABI declared in
// librz/include/rz_diff.h. See doc/odin.md for the porting rules.
//
// Two arrays are compared by finding their longest common run of elements, and
// then those of the parts in front of and behind it, as in the pattern
// recognition by Ratcliff and Obershelp. What is not part of a match is
// deleted, inserted or replaced.
package rz_diff

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

Element_At :: proc "c" (array: rawptr, index: u32) -> rawptr
Element_Hash :: proc "c" (element: rawptr) -> u32
// Returns 0 if the elements are equal.
Compare :: proc "c" (a, b: rawptr) -> c.int
Stringify :: proc "c" (element: rawptr, text: ^util.String_Buffer)
Ignore :: proc "c" (element: rawptr) -> c.bool

// Mirrors RzDiffMethods. test_rz_diff_layout checks the C side of the layouts.
Methods :: struct {
	elem_at:   Element_At,
	elem_hash: Element_Hash,
	compare:   Compare,
	stringify: Stringify,
	// Optional.
	ignore:    Ignore,
}

#assert(offset_of(Methods, compare) == 2 * size_of(rawptr))
#assert(offset_of(Methods, stringify) == 3 * size_of(rawptr))
#assert(size_of(Methods) == 5 * size_of(rawptr))

// Mirrors RzDiffOpType.
Operation_Type :: enum c.int {
	Invalid = 0,
	Delete,
	Equal,
	Insert,
	Replace,
}

// Mirrors RzDiffOp.
Operation :: struct {
	type:         Operation_Type,
	a_beg, a_end: i32,
	b_beg, b_end: i32,
}

#assert(size_of(Operation) == 20)

// Mirrors RzDiffMatch.
Match :: struct {
	a, b: u32,
	size: u32,
}

#assert(size_of(Match) == 12)

Kind :: enum {
	// Arrays which belong to the caller, accessed with the methods.
	Generic,
	// ^util.Pointer_Vector of cstring. All but the last one end with a newline.
	Lines,
	// [^]u8 without methods.
	Bytes,
}

// The content of RzDiff, which is opaque for C.
Diff :: struct {
	kind:           Kind,
	a, b:           rawptr,
	a_size, b_size: u32,
	methods:        Methods,
	// Not used for bytes.
	occurrences:    Occurrences,
}

@(export)
rz_diff_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_diff_hash_data :: proc "c" (buffer: [^]u8, size: u32) -> u32 {
	hash: u32 = 5381
	if buffer == nil {
		return hash
	}
	for byte in buffer[:size] {
		hash = (hash + (hash << 5)) ~ u32(byte)
	}
	return hash
}

@(export)
rz_diff_bytes_new :: proc "c" (a: [^]u8, a_size: u32, b: [^]u8, b_size: u32) -> ^Diff {
	if !util.precondition(a != nil && b != nil) {
		return nil
	}
	diff := (^Diff)(util.calloc(1, size_of(Diff)))
	if diff == nil {
		return nil
	}
	diff.kind = .Bytes
	diff.a, diff.a_size = a, a_size
	diff.b, diff.b_size = b, b_size
	return diff
}

@(private = "file")
line_at :: proc "c" (array: rawptr, index: u32) -> rawptr {
	return util.pointers((^util.Pointer_Vector)(array))[index]
}

@(private = "file")
hash_line :: proc "c" (element: rawptr) -> u32 {
	return rz_diff_hash_data(([^]u8)(element), u32(util.strlen(cstring(element))))
}

@(private = "file")
compare_lines :: proc "c" (a, b: rawptr) -> c.int {
	return util.strcmp(cstring(a), cstring(b))
}

@(private = "file")
stringify_line :: proc "c" (element: rawptr, text: ^util.String_Buffer) {
	util.rz_strbuf_set(text, cstring(element))
}

// Splits the text behind each newline.
@(private = "file")
split_lines :: proc "contextless" (text: cstring) -> ^util.Pointer_Vector {
	lines := util.rz_pvector_new(util.free)
	if lines == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_line_new: cannot allocate vector of lines\n")
		return nil
	}
	rest := string(text)
	for len(rest) > 0 {
		length := len(rest)
		if newline := libc.memchr(raw_data(rest), '\n', c.size_t(len(rest))); newline != nil {
			length = int(uintptr(newline) - uintptr(raw_data(rest))) + 1
		}
		line := util.rz_str_ndup(raw_data(rest), length)
		if line == nil || util.rz_vector_push(&lines.v, &line) == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"rz_diff_line_new: cannot allocate line or add it to the vector\n",
			)
			util.free(rawptr(line))
			util.rz_pvector_free(lines)
			return nil
		}
		rest = rest[length:]
	}
	return lines
}

@(export)
rz_diff_lines_new :: proc "c" (a, b: cstring, ignore: Ignore) -> ^Diff {
	if !util.precondition(a != nil && b != nil) {
		return nil
	}
	diff := (^Diff)(util.calloc(1, size_of(Diff)))
	if diff == nil {
		return nil
	}
	diff.kind = .Lines
	diff.methods = {
		elem_at   = line_at,
		elem_hash = hash_line,
		compare   = compare_lines,
		stringify = stringify_line,
		ignore    = ignore,
	}
	a_lines := split_lines(a)
	b_lines := split_lines(b)
	diff.a, diff.b = a_lines, b_lines
	if a_lines != nil && b_lines != nil {
		diff.a_size, diff.b_size = u32(a_lines.v.len), u32(b_lines.v.len)
		if occurrences_init(&diff.occurrences, diff) {
			return diff
		}
	}
	rz_diff_free(diff)
	return nil
}

@(export)
rz_diff_generic_new :: proc "c" (a: rawptr, a_size: u32, b: rawptr, b_size: u32, methods: ^Methods) -> ^Diff {
	if !util.precondition(
		a != nil &&
		b != nil &&
		methods != nil &&
		methods.elem_at != nil &&
		methods.elem_hash != nil &&
		methods.compare != nil &&
		methods.stringify != nil,
	) {
		return nil
	}
	diff := (^Diff)(util.calloc(1, size_of(Diff)))
	if diff == nil {
		return nil
	}
	diff.kind = .Generic
	diff.a, diff.a_size = a, a_size
	diff.b, diff.b_size = b, b_size
	diff.methods = methods^
	if !occurrences_init(&diff.occurrences, diff) {
		rz_diff_free(diff)
		return nil
	}
	return diff
}

@(export)
rz_diff_free :: proc "c" (diff: ^Diff) {
	if diff == nil {
		return
	}
	if diff.kind == .Lines {
		util.rz_pvector_free((^util.Pointer_Vector)(diff.a))
		util.rz_pvector_free((^util.Pointer_Vector)(diff.b))
	}
	occurrences_fini(&diff.occurrences)
	util.free(diff)
}

@(export)
rz_diff_get_a :: proc "c" (diff: ^Diff) -> rawptr {
	if !util.precondition(diff != nil) {
		return nil
	}
	return diff.a
}

@(export)
rz_diff_get_b :: proc "c" (diff: ^Diff) -> rawptr {
	if !util.precondition(diff != nil) {
		return nil
	}
	return diff.b
}

@(private = "file")
ratio :: proc "contextless" (diff: ^Diff, hits: u32) -> f64 {
	size := u64(diff.a_size) + u64(diff.b_size)
	return 2 * f64(hits) / f64(size) if size > 0 else 1
}

@(export)
rz_diff_ratio :: proc "c" (diff: ^Diff, result: ^f64) -> c.bool {
	if !util.precondition(diff != nil && result != nil) {
		return false
	}
	matches: Matches
	defer util.free(matches.items)
	if !find_matches(diff, &matches) {
		return false
	}
	hits: u32
	for match in matches.items[:matches.length] {
		hits += match.size
	}
	result^ = ratio(diff, hits)
	return true
}

@(export)
rz_diff_sizes_ratio :: proc "c" (diff: ^Diff, result: ^f64) -> c.bool {
	if !util.precondition(diff != nil && result != nil) {
		return false
	}
	result^ = ratio(diff, min(diff.a_size, diff.b_size))
	return true
}
