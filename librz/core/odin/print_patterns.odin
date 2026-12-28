// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints patterns which are used to fill buffers.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
WORD_SIZE :: 4

@(private = "file")
Alphabet :: enum {
	Letters,
	Digits,
}

@(private = "file")
pattern_length :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (length: int, ok: bool) {
	length = int(length_argument(core, argc, argv))
	if length < 1 || length > int(print_length_max(core)) {
		report_error("Invalid pattern length\n")
		return length, false
	}
	return length, true
}

@(private = "file")
print_repeated :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	text: cstring,
) -> Command_Status {
	length, is_valid := pattern_length(core, argc, argv)
	if !is_valid {
		return .Error
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for _ in 0 ..< length {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		print_text(core, text)
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

rz_print_pattern0_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_repeated(core, argc, argv, "00")
}

rz_print_pattern_oxff_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_repeated(core, argc, argv, "ff")
}

// Prints numbers with a size in bytes which count up from the seek.
@(private = "file")
print_counter :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	size: uint,
) -> Command_Status {
	length, is_valid := pattern_length(core, argc, argv)
	if !is_valid {
		return .Error
	}
	mask := max(u64) >> (64 - size * 8)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for i in 0 ..< length {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		cons.rz_cons_printf(core.cons, "%0*llx", c.int(size * 2), (core.offset + u64(i)) & mask)
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

rz_print_pattern1_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_counter(core, argc, argv, 1)
}

rz_print_pattern2_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_counter(core, argc, argv, 2)
}

rz_print_pattern4_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_counter(core, argc, argv, 4)
}

rz_print_pattern8_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_counter(core, argc, argv, 8)
}

@(private = "file")
is_in_alphabet :: proc "contextless" (character: u8, alphabet: Alphabet) -> bool {
	switch character {
	case '0' ..= '9':
		return alphabet == .Digits
	case 'a' ..= 'z', 'A' ..= 'Z':
		return alphabet == .Letters
	}
	return false
}

// Changes the first character of a word to the next one of the alphabet. After the last one it is 0,
// and the character behind it changes too.
@(private = "file")
advance_word :: proc "contextless" (word: []u8, alphabet: Alphabet) {
	for &character in word {
		for {
			character += 1
			if character == 0 {
				break
			}
			if is_in_alphabet(character, alphabet) {
				return
			}
		}
	}
}

// Prints words of an alphabet. The first character of it stands for 0.
@(private = "file")
print_words :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	alphabet: Alphabet,
) -> Command_Status {
	length, is_valid := pattern_length(core, argc, argv)
	if !is_valid {
		return .Error
	}
	first: u8 = 'A' if alphabet == .Letters else '0'
	word: [WORD_SIZE]u8
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for _ in 0 ..< length {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		advance_word(word[:], alphabet)
		text: [WORD_SIZE + 1]u8
		for character, i in word {
			text[i] = character if character != 0 else first
		}
		text[WORD_SIZE] = ' '
		cons.rz_cons_memcat(core.cons, raw_data(text[:]), len(text))
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

rz_print_pattern_latin_alphabet_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_words(core, argc, argv, .Letters)
}

rz_print_pattern_num_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_words(core, argc, argv, .Digits)
}

rz_print_pattern_debruijn_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length, is_valid := pattern_length(core, argc, argv)
	if !is_valid {
		return .Error
	}
	pattern := util.rz_debruijn_pattern(c.int(length), 0, nil)
	if pattern == nil {
		report_error("Cannot generate De Bruijn pattern\n")
		return .Error
	}
	defer util.free(pattern)
	print_hexadecimal(core, pattern[:length])
	return .Ok
}

rz_print_pattern_debruijn_find_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	value := util.rz_num_math_ut64(core.num, argv[1])
	position := util.rz_debruijn_offset(0, nil, value, config.rz_config_get_b(core.config, "cfg.bigendian"))
	if position < 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not find value %llx in De Bruijn sequence.\n",
			value,
		)
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%d\n", position)
	return .Ok
}
