// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_diff

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Part of both arrays, without the elements at a_hi and b_hi.
Block :: struct {
	a_low, a_hi: u32,
	b_low, b_hi: u32,
}

// Array of matches, which the owner releases with free(). Matches which follow
// each other in both arrays are one.
Matches :: struct {
	items:            [^]Match,
	length, capacity: int,
}

// Where the elements of A occur in B.
Occurrences :: struct {
	// For each element of A, the number of its value, or 0 if it is not in B.
	values:    [^]u32,
	// The indices of the value n in B are positions[bounds[n - 1]:bounds[n]],
	// in ascending order.
	bounds:    [^]u32,
	positions: [^]u32,
}

// A common run of elements which ends at an element of B.
@(private = "file")
Run :: struct {
	// The pass in which the run was found.
	row:    u32,
	length: u32,
}

// Memory for searching the longest match, shared by all blocks.
@(private = "file")
Scratch :: struct {
	// One for each element of B. nil for bytes.
	runs: [^]Run,
	row:  u32,
}

// What remains after the part in front of the match.
@(private = "file")
Pending :: struct {
	match: Match,
	after: Block,
}

@(private = "file")
BLOCKS_ON_STACK :: 64

@(private = "file")
key_length :: proc "c" (key: rawptr) -> u32 {
	return size_of(u32)
}

@(private = "file")
is_ignored :: #force_inline proc "contextless" (diff: ^Diff, element: rawptr) -> bool {
	return diff.methods.ignore != nil && bool(diff.methods.ignore(element))
}

@(private = "file")
allocate :: proc "contextless" ($T: typeid, count: u64) -> [^]T {
	if count > u64(max(c.size_t) / size_of(T)) {
		return nil
	}
	// Not 0 bytes, for which malloc may return nil.
	return ([^]T)(util.malloc(max(c.size_t(count), 1) * size_of(T)))
}

// Numbers the values of the elements of B which are not ignored, beginning
// with 1, and stores the number of each element, or 0 if it is ignored.
@(private = "file")
number_values :: proc "contextless" (diff: ^Diff, table: ^util.HtPP, numbers: [^]u32) -> (count: u32, ok: bool) {
	for i in 0 ..< diff.b_size {
		element := diff.methods.elem_at(diff.b, i)
		numbers[i] = 0
		if is_ignored(diff, element) {
			continue
		}
		pair: ^util.HtPPKv
		// pair does not escape.
		switch util.ht_pp_insert_ex(table, element, rawptr(uintptr(count) + 1), (^^util.HtPPKv)(rawptr(&pair))) {
		case .Inserted:
			count += 1
			numbers[i] = count
		case .Existing:
			numbers[i] = u32(uintptr(pair.value))
		case .Error, .Updated:
			return 0, false
		}
	}
	return count, true
}

// Initializes the occurrences, which are zero, for the arrays of diff.
occurrences_init :: proc "contextless" (occurrences: ^Occurrences, diff: ^Diff) -> bool {
	options := util.HtPPOptions {
		compare    = diff.methods.compare,
		hash       = diff.methods.elem_hash,
		key_length = key_length,
	}
	// The options are copied.
	table := util.ht_pp_new_opt((^util.HtPPOptions)(rawptr(&options)))
	if table == nil {
		return false
	}
	defer util.ht_pp_free(table)
	numbers := allocate(u32, u64(diff.b_size))
	if numbers == nil {
		return false
	}
	defer util.free(numbers)
	count, ok := number_values(diff, table, numbers)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_set_b: cannot append index to vector\n")
		return false
	}

	occurrences.values = allocate(u32, u64(diff.a_size))
	occurrences.bounds = ([^]u32)(util.calloc(c.size_t(count) + 1, size_of(u32)))
	occurrences.positions = allocate(u32, u64(diff.b_size))
	if occurrences.values == nil || occurrences.bounds == nil || occurrences.positions == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_set_b: cannot allocate vector\n")
		return false
	}
	bounds := occurrences.bounds[:count + 1]
	for number in numbers[:diff.b_size] {
		bounds[number] += 1
	}
	// Ignored elements have no positions.
	bounds[0] = 0
	total: u32
	for &bound in bounds[1:] {
		start := total
		total += bound
		bound = start
	}
	// Each bound begins at the start of its value and is moved to the end.
	for number, i in numbers[:diff.b_size] {
		if number != 0 {
			occurrences.positions[bounds[number]] = u32(i)
			bounds[number] += 1
		}
	}
	for i in 0 ..< diff.a_size {
		element := diff.methods.elem_at(diff.a, i)
		occurrences.values[i] = u32(uintptr(util.ht_pp_find(table, element, nil)))
	}
	return true
}

occurrences_fini :: proc "contextless" (occurrences: ^Occurrences) {
	util.free(occurrences.values)
	util.free(occurrences.bounds)
	util.free(occurrences.positions)
	occurrences^ = {}
}

// Returns the index of the first position which is not less than bound.
@(private = "file")
lower_bound :: proc "contextless" (positions: []u32, bound: u32) -> int {
	low, high := 0, len(positions)
	for low < high {
		middle := low + (high - low) / 2
		if positions[middle] < bound {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

// Returns the first one of the longest runs of elements which are not ignored,
// in the order of their last elements in A and B.
@(private = "file")
longest_run :: proc "contextless" (diff: ^Diff, scratch: ^Scratch, block: Block) -> Match {
	best := Match{block.a_low, block.b_low, 0}
	runs := scratch.runs[:diff.b_size]
	values := diff.occurrences.values
	if u64(scratch.row) + u64(block.a_hi - block.a_low) + 1 > u64(max(u32)) {
		util.memset(scratch.runs, 0, c.size_t(diff.b_size) * size_of(Run))
		scratch.row = 0
	}
	// No run of this row exists, so that runs of other blocks are not continued.
	scratch.row += 1
	row := scratch.row
	for a in block.a_low ..< block.a_hi {
		row += 1
		value := values[a]
		if value == 0 {
			continue
		}
		start, end := diff.occurrences.bounds[value - 1], diff.occurrences.bounds[value]
		positions := diff.occurrences.positions[start:end]
		positions = positions[lower_bound(positions, block.b_low):]
		positions = positions[:lower_bound(positions, block.b_hi)]
		// In descending order, so that a run is read before it is replaced by
		// the one of this row.
		is_best_of_row := false
		#reverse for b in positions {
			length: u32 = 1
			if b > 0 && runs[b - 1].row == row - 1 {
				length += runs[b - 1].length
			}
			runs[b] = {row, length}
			if length > best.size || is_best_of_row && length == best.size {
				best = {a + 1 - length, b + 1 - length, length}
				is_best_of_row = true
			}
		}
	}
	scratch.row = row
	return best
}

// Extends the match by equal elements which are ignored or not.
@(private = "file")
extend :: proc "contextless" (diff: ^Diff, block: Block, match: Match, ignored: bool) -> Match {
	is_match :: #force_inline proc "contextless" (diff: ^Diff, a, b: u32, ignored: bool) -> bool {
		a_element := diff.methods.elem_at(diff.a, a)
		b_element := diff.methods.elem_at(diff.b, b)
		return is_ignored(diff, b_element) == ignored && diff.methods.compare(a_element, b_element) == 0
	}
	match := match
	for match.a > block.a_low && match.b > block.b_low && is_match(diff, match.a - 1, match.b - 1, ignored) {
		match.a -= 1
		match.b -= 1
		match.size += 1
	}
	for match.a + match.size < block.a_hi &&
	    match.b + match.size < block.b_hi &&
	    is_match(diff, match.a + match.size, match.b + match.size, ignored) {
		match.size += 1
	}
	return match
}

// Returns how far B has to be moved so that the next bytes match, or 0 if this
// is not possible.
@(private = "file")
find_alignment :: proc "contextless" (a, b: []u8) -> int {
	MAX_DISTANCE :: 32
	size := min(len(a), len(b))
	distances := min(len(b) - size, MAX_DISTANCE - 1)
	if size >= 8 {
		wanted := intrinsics.unaligned_load((^u64)(raw_data(a[:8])))
		candidates := raw_data(b[:distances + 8])
		for distance in 1 ..= distances {
			if intrinsics.unaligned_load((^u64)(candidates[distance:])) == wanted {
				return distance
			}
		}
		return 0
	}
	for distance in 1 ..= distances {
		if string(a[:size]) == string(b[distance:][:size]) {
			return distance
		}
	}
	return 0
}

// Compares the bytes at the same position, which is moved in b if nothing
// matches. Faster than looking for all matches, but may miss the longest one.
@(private = "file")
longest_byte_run :: proc "contextless" (a, b: []u8) -> (best: Match) {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		size := common_prefix(a[i:], b[j:]) if a[i] == b[j] else 0
		i += size
		j += size
		if size > int(best.size) {
			best = {u32(i - size), u32(j - size), u32(size)}
			// The remaining bytes can't have a longer match.
			if size >= len(a) - i || size >= len(b) - i {
				break
			}
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		if size == 0 {
			if distance := find_alignment(a[i:], b[j:]); distance > 0 {
				j += distance
				continue
			}
		}
		i += 1
		j += 1
	}
	return best
}

// Returns a match of size 0 if there is none.
@(private = "file")
find_longest_match :: proc "contextless" (diff: ^Diff, scratch: ^Scratch, block: Block) -> Match {
	if diff.kind == .Bytes {
		a := ([^]u8)(diff.a)[block.a_low:block.a_hi]
		b := ([^]u8)(diff.b)[block.b_low:block.b_hi]
		match := longest_byte_run(a, b)
		match.a += block.a_low
		match.b += block.b_low
		return match
	}
	match := extend(diff, block, longest_run(diff, scratch, block), false)
	if diff.methods.ignore == nil {
		return match
	}
	return extend(diff, block, match, true)
}

// Moves the items to memory with at least twice the capacity.
@(private = "file")
grow :: proc "contextless" (items: ^[^]$T, capacity: ^int, minimum: int) -> bool {
	larger := max(2 * capacity^, minimum)
	moved := ([^]T)(util.realloc(items^, c.size_t(larger) * size_of(T)))
	if moved == nil {
		return false
	}
	items^ = moved
	capacity^ = larger
	return true
}

@(private = "file")
append_match :: proc "contextless" (matches: ^Matches, match: Match) -> bool {
	if matches.length > 0 && match.size > 0 {
		last := &matches.items[matches.length - 1]
		if last.a + last.size == match.a && last.b + last.size == match.b {
			last.size += match.size
			return true
		}
	}
	if matches.length == matches.capacity && !grow(&matches.items, &matches.capacity, 16) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_matches_new: cannot append match into matches\n")
		return false
	}
	matches.items[matches.length] = match
	matches.length += 1
	return true
}

// Appends the matches in ascending order and one of size 0 at the end of both
// arrays. The matches also have to be released on failure.
find_matches :: proc "contextless" (diff: ^Diff, matches: ^Matches) -> bool {
	scratch: Scratch
	if diff.kind != .Bytes {
		scratch.runs = ([^]Run)(util.calloc(max(c.size_t(diff.b_size), 1), size_of(Run)))
		if scratch.runs == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "generic_find_longest_match: cannot allocate len_map\n")
			return false
		}
	}
	defer util.free(scratch.runs)
	stack: [^]Pending
	defer util.free(stack)
	depth, capacity := 0, 0

	block := Block{0, diff.a_size, 0, diff.b_size}
	for {
		if block.a_low < block.a_hi && block.b_low < block.b_hi {
			match := find_longest_match(diff, &scratch, block)
			if match.size > 0 {
				if depth == capacity && !grow(&stack, &capacity, BLOCKS_ON_STACK) {
					util.rz_log(
						#procedure,
						#file,
						#line,
						.Error,
						nil,
						"rz_diff_matches_new: cannot append high block into stack\n",
					)
					return false
				}
				stack[depth] = {match, {match.a + match.size, block.a_hi, match.b + match.size, block.b_hi}}
				depth += 1
				block.a_hi, block.b_hi = match.a, match.b
				continue
			}
		}
		if depth == 0 {
			break
		}
		depth -= 1
		if !append_match(matches, stack[depth].match) {
			return false
		}
		block = stack[depth].after
	}
	return append_match(matches, {diff.a_size, diff.b_size, 0})
}

// Appends a copy of the item to the list, which releases it with free().
append_copy :: proc "contextless" (list: ^util.List, item: $T) -> bool {
	copied := (^T)(util.malloc(size_of(T)))
	if copied == nil {
		return false
	}
	copied^ = item
	if util.rz_list_append(list, copied) == nil {
		util.free(copied)
		return false
	}
	return true
}

@(export)
rz_diff_matches_new :: proc "c" (diff: ^Diff) -> ^util.List {
	if !util.precondition(diff != nil) {
		return nil
	}
	matches: Matches
	defer util.free(matches.items)
	if !find_matches(diff, &matches) {
		return nil
	}
	list := util.rz_list_newf(util.free)
	if list == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_matches_new: cannot allocate matches\n")
		return nil
	}
	for match in matches.items[:matches.length] {
		if !append_copy(list, match) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"rz_diff_matches_new: cannot append match into non_adjacent\n",
			)
			util.rz_list_free(list)
			return nil
		}
	}
	return list
}
