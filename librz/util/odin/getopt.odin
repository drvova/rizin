// SPDX-FileCopyrightText: 1987, 1993, 1994 The Regents of the University of California
// SPDX-FileCopyrightText: 2019-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

/*
 * Copyright (c) 1987, 1993, 1994
 * The Regents of the University of California.  All rights reserved.
 * $Id: getopt.c,v 1.2 1998/01/21 22:27:05 billm Exp $ *
 */

package rz_util

import "core:c"

// Mirrors RzGetoptLong in rz_getopt.h.
Getopt_Long :: struct {
	name:          cstring,
	// Returned when the option is found.
	val:           c.int,
	// The accepted arguments, or nil if the option takes none.
	values:        ^Pointer_Vector,
	// The argument if there is none on the command line. May be nil.
	default_value: cstring,
}

// test_rz_getopt_layout checks the C side of the same layout.
#assert(offset_of(Getopt_Long, name) == 0)
#assert(offset_of(Getopt_Long, val) == size_of(rawptr))
#assert(offset_of(Getopt_Long, values) == 2 * size_of(rawptr))
#assert(offset_of(Getopt_Long, default_value) == 3 * size_of(rawptr))
#assert(size_of(Getopt_Long) == 4 * size_of(rawptr))

// Mirrors RzGetopt in rz_getopt.h.
Getopt :: struct {
	// Set to log errors, unless short_options starts with ':'.
	err:           c.int,
	// Index of the next argument.
	ind:           c.int,
	// The last short option, or '-' after an invalid long one.
	opt:           c.int,
	reset:         c.int,
	arg:           cstring,
	// The rest of a group of short options, which is empty at its end.
	place:         [^]u8,
	argc:          c.int,
	argv:          [^]cstring,
	short_options: [^]u8,
	// Elements are Getopt_Long. If it is nil, "--" always ends the options.
	long_options:  ^Vector,
}

#assert(offset_of(Getopt, err) == 0)
#assert(offset_of(Getopt, ind) == 4)
#assert(offset_of(Getopt, opt) == 8)
#assert(offset_of(Getopt, reset) == 12)
#assert(offset_of(Getopt, arg) == 16)
#assert(offset_of(Getopt, place) == 16 + size_of(rawptr))
#assert(offset_of(Getopt, argc) == 16 + 2 * size_of(rawptr))
#assert(offset_of(Getopt, argv) == 16 + 3 * size_of(rawptr))
#assert(offset_of(Getopt, short_options) == 16 + 4 * size_of(rawptr))
#assert(offset_of(Getopt, long_options) == 16 + 5 * size_of(rawptr))
#assert(size_of(Getopt) == 16 + 6 * size_of(rawptr))

@(private = "file")
INVALID_OPTION :: c.int('?')

@(private = "file")
MISSING_ARGUMENT :: c.int(':')

@(private = "file", rodata)
end_of_group := [1]u8{0}

// Whether the caller asked for ':' instead of messages.
@(private = "file")
is_silent :: proc "contextless" (state: ^Getopt) -> bool {
	return state.err == 0 || state.short_options[0] == ':'
}

@(private = "file")
is_allowed_value :: proc "contextless" (option: ^Getopt_Long, value: cstring) -> bool {
	if value == nil || ([^]u8)(value)[0] == 0 {
		return false
	}
	values := ([^]cstring)(option.values.v.a)[:option.values.v.len]
	for allowed in values {
		if rz_str_cmp(allowed, value, -1) == 0 {
			return true
		}
	}
	return false
}

@(private = "file")
next_long_option :: proc "contextless" (state: ^Getopt, name: cstring) -> c.int {
	option: ^Getopt_Long
	options := ([^]Getopt_Long)(state.long_options.a)[:state.long_options.len]
	for &candidate in options {
		if rz_str_cmp(name, candidate.name, -1) == 0 {
			option = &candidate
			break
		}
	}
	if option == nil {
		state.opt = '-'
		state.ind += 1
		if !is_silent(state) {
			rz_log(#procedure, #file, #line, .Error, nil, "%s: illegal option -- %s\n", state.argv[0], name)
		}
		return INVALID_OPTION
	}
	if option.values == nil || option.values.v.len == 0 {
		state.arg = nil
		state.ind += 1
		return option.val
	}

	is_separate := state.ind + 1 < state.argc
	value := state.argv[state.ind + 1] if is_separate else option.default_value
	if !is_allowed_value(option, value) {
		state.opt = '-'
		// Another long option is not taken as the argument.
		state.ind += 2 if is_separate && !rz_str_startswith(value, "--") else 1
		if !is_silent(state) {
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"%s: invalid argument '%s' for option -- %s\n",
				state.argv[0],
				value if value != nil else "",
				option.name,
			)
		}
		return INVALID_OPTION
	}
	state.arg = value
	state.ind += 2 if is_separate else 1
	return option.val
}

// Prepare state for the arguments after argv[0]. In short_options, a ':' behind
// a character means that the option needs an argument, and a ':' in front makes
// rz_getopt_next() return ':' instead of '?' if that is missing.
@(export)
rz_getopt_init_long :: proc "c" (
	state: ^Getopt,
	argc: c.int,
	argv: [^]cstring,
	short_options: [^]u8,
	long_options: ^Vector,
) {
	state^ = {
		err           = 1,
		ind           = 1,
		place         = raw_data(&end_of_group),
		argc          = argc,
		argv          = argv,
		short_options = short_options,
		long_options  = long_options,
	}
}

@(export)
rz_getopt_init :: proc "c" (state: ^Getopt, argc: c.int, argv: [^]cstring, short_options: [^]u8) {
	rz_getopt_init_long(state, argc, argv, short_options, nil)
}

// Returns the text after the option in short_options, or nil if it is not valid.
@(private = "file")
find_short_option :: proc "contextless" (state: ^Getopt, symbol: u8) -> [^]u8 {
	if symbol == ':' {
		return nil
	}
	for options := state.short_options; options[0] != 0; options = options[1:] {
		if options[0] == symbol {
			return options[1:]
		}
	}
	return nil
}

// Returns the character of the next short option, or the value of the next long
// one. The argument is stored in arg.
//
// Returns '?' for an invalid option, for an invalid or missing argument of a
// long option, and for a missing argument of a short one, but ':' for the latter
// if short_options starts with ':'.
//
// Returns -1 at the end of the arguments, after "--", which is consumed, and in
// front of the first argument which is not an option.
@(export)
rz_getopt_next :: proc "c" (state: ^Getopt) -> c.int {
	if state.reset != 0 || state.place[0] == 0 {
		state.reset = 0
		state.place = raw_data(&end_of_group)
		if state.ind >= state.argc {
			return -1
		}
		argument := ([^]u8)(state.argv[state.ind])
		if !precondition(argument != nil) || argument[0] != '-' {
			return -1
		}
		if argument[1] == '-' {
			if state.long_options != nil && argument[2] != 0 {
				return next_long_option(state, cstring(argument[2:]))
			}
			state.ind += 1
			return -1
		}
		state.place = argument[1:] if argument[1] != 0 else argument
	}

	symbol := state.place[0]
	state.place = state.place[1:]
	is_last := state.place[0] == 0
	state.opt = c.int(i8(symbol))

	behind := find_short_option(state, symbol)
	if behind == nil {
		if symbol == '-' {
			// A dash alone is a positional argument, unless an option follows. In
			// the middle of a group, the last option moves on to the next argument.
			if is_last {
				state.ind += 1
			}
			if rz_getopt_next(state) == -1 {
				if is_last {
					state.ind -= 1
				}
				return -1
			}
			return '-'
		}
		if is_last {
			state.ind += 1
		}
		if !is_silent(state) {
			rz_log(#procedure, #file, #line, .Error, nil, "%s: illegal option -- %c\n", state.argv[0], state.opt)
		}
		return INVALID_OPTION
	}
	if behind[0] != ':' {
		state.arg = nil
		if is_last {
			state.ind += 1
		}
		return state.opt
	}

	if !is_last {
		state.arg = cstring(state.place)
	} else {
		state.ind += 1
		if state.ind >= state.argc {
			state.place = raw_data(&end_of_group)
			if state.short_options[0] == ':' {
				return MISSING_ARGUMENT
			}
			if state.err != 0 {
				rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"%s: option requires an argument -- %c\n",
					state.argv[0],
					state.opt,
				)
			}
			return INVALID_OPTION
		}
		state.arg = state.argv[state.ind]
	}
	state.place = raw_data(&end_of_group)
	state.ind += 1
	return state.opt
}
