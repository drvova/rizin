// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Iterator itself is declared in abi.odin. test_iterator_layout checks the C
// side of the same layout.
#assert(offset_of(Iterator, current) == 0)
#assert(offset_of(Iterator, user) == size_of(rawptr))
#assert(offset_of(Iterator, next) == 2 * size_of(rawptr))
#assert(offset_of(Iterator, free) == 3 * size_of(rawptr))
#assert(offset_of(Iterator, free_user) == 4 * size_of(rawptr))
#assert(size_of(Iterator) == 5 * size_of(rawptr))

// Counterpart of rz_warn_if_reached(), which does not depend on CHECKS_LEVEL.
warn_if_reached :: proc "contextless" (location := #caller_location) {
	rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: code should not be reached\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
	)
}

// rz_iterator_init() and rz_iterator_next() are named differently here, because
// abi.odin declares them for the files which use them.

// Fill iterator, which does not need to be initialized. Every element is passed
// to free when the next one is requested, and user to free_user at the end.
// Without next or user, user is released and false is returned.
@(export, link_name = "rz_iterator_init")
iterator_init :: proc "c" (
	next: Iterator_Next,
	free, free_user: proc "c" (rawptr),
	user: rawptr,
	iterator: ^Iterator,
) -> c.bool {
	if next == nil || user == nil {
		warn_if_reached()
		if free_user != nil {
			free_user(user)
		}
		return false
	}
	iterator^ = {nil, user, next, free, free_user}
	return true
}

// Returns nil after the last element. The previous element becomes invalid.
@(export, link_name = "rz_iterator_next")
iterator_next :: proc "c" (iterator: ^Iterator) -> rawptr {
	if !precondition(iterator != nil && iterator.next != nil) {
		return nil
	}
	if iterator.free != nil {
		iterator.free(iterator.current)
	}
	iterator.current = iterator.next(iterator)
	return iterator.current
}

@(export)
rz_iterator_fini :: proc "c" (iterator: ^Iterator) {
	if iterator == nil {
		return
	}
	if iterator.free != nil {
		iterator.free(iterator.current)
	}
	if iterator.free_user != nil {
		iterator.free_user(iterator.user)
	}
}
