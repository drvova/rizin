// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables str.*, and how rz_bin searches strings, which is configured by search.str.* too.
package rz_core

import "base:intrinsics"
import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors RZ_BIN_STRING_SEARCH_*.
@(private)
STRING_SEARCH_MIN_LENGTH :: 4
@(private)
STRING_SEARCH_BUFFER_SIZE :: 2048
@(private)
STRING_SEARCH_MAX_REGION_SIZE :: 10 * 1024 * 1024
@(private = "file")
STRING_SEARCH_MIN_ALIGNMENT :: 8

@(private = "file")
LAST_CODE_POINT :: 0x10ffff

@(rodata, private)
STRING_SETTINGS := [?]Setting {
	{name = "str.escbslash", value = "false", set = set_str_escbslash, description = "Escape the backslash."},
	{
		name = "str.encoding",
		value = "guess",
		set = set_str_encoding,
		description = "The default string encoding type (when set to guess, it is automatically guessed).",
		options = "ascii,8bit,utf8,utf16le,utf32le,utf16be,utf32be,ibm037,ibm290,ebcdices,ebcdicuk,ebcdicus,guess",
	},
	{
		name = "str.unprintable",
		value = "",
		set = set_str_unprintable,
		description = "Comma-separated hex code points treated as non-printable.",
	},
	{
		kind = .Plain_Boolean,
		name = "str.search.reload",
		value = "true",
		description = "When enabled, any change to any option `str.search.*` will reload the bin strings.",
	},
	{
		name = "str.search.mode",
		value = "auto",
		set = set_str_search_mode,
		description = "String search mode which can override how strings are found (auto, rosections or raw)",
		options = "auto,rosections,raw",
	},
}

@(private = "file")
reload_strings :: proc "contextless" (core: ^Core) {
	if core.bin == nil || !config.rz_config_get_b(core.config, "str.search.reload") {
		return
	}
	if file := binary.rz_bin_cur(core.bin); file != nil && file.o != nil {
		binary.rz_bin_object_reset_strings(core.bin, file, file.o)
	}
}

// Finds the option which is equal to the value apart from the case, and replaces the value by it.
@(private = "file")
find_option :: proc "contextless" (node: ^config.Node) -> bool {
	iterator: util.Iterator
	if !util.rz_set_s_as_iter(node.options, &iterator) {
		return false
	}
	defer util.rz_iterator_fini(&iterator)
	for option := next_string(&iterator); option != nil; option = next_string(&iterator) {
		if util.rz_str_casecmp(option, node.value) == 0 {
			replace_value(node, option)
			return true
		}
	}
	return false
}

@(private)
set_str_encoding :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	node := (^config.Node)(data)
	// There are no options yet when the variable is created.
	is_known := find_option(node) || util.rz_set_s_size(node.options) == 0
	if asks_for_options(user, data) {
		cons.rz_cons_printf(
			core.cons,
			"  -- if string's 2nd & 4th bytes are 0 then utf16le else " +
			"if 2nd - 4th & 6th bytes are 0 & no char > 0x10ffff then utf32le else " +
			"if utf8 char detected then utf8 else 8bit\n",
		)
		return false
	}
	if node.value == "settings" || (!is_known && node.value != "guess") {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid value for str.encoding (%s).\n", node.value)
		return false
	}
	encoding := util.rz_str_enc_string_as_type(node.value) if is_known else .Guess
	core.bin.str_search_cfg.string_encoding = encoding
	reload_strings(core)
	return true
}

@(private)
set_str_unprintable :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	list := node_text(data)
	if list == "?" {
		cons.rz_cons_printf(
			core.cons,
			"Comma-separated list of Unicode code points treated as non-printable.\n" +
			"Examples:\n" +
			"  e str.unprintable=0x09,0x0a,0x0d,0x1b\n" +
			"  e str.unprintable=0x200B\n" +
			"  e str.unprintable=\n" +
			"    -- reset the list to empty.\n",
		)
		return false
	}
	code_points: ^util.Vector
	if !util.str_is_empty(list) {
		code_points = parse_code_points(core.num, list)
		if code_points == nil {
			return false
		}
	}
	util.rz_vector_free(core.bin.str_search_cfg.user_unprintable)
	core.bin.str_search_cfg.user_unprintable = code_points
	reload_strings(core)
	return true
}

// The elements are util.Code_Point. The result is nil if one of the numbers is not valid.
@(private = "file")
parse_code_points :: proc "contextless" (num: ^util.Num, list: cstring) -> ^util.Vector {
	words := util.rz_str_dup(list)
	if words == nil {
		return nil
	}
	defer util.free(rawptr(words))
	count := c.int(util.rz_str_split(([^]u8)(words), ','))
	code_points := util.rz_vector_new(size_of(util.Code_Point), nil, nil)
	if code_points == nil {
		return nil
	}
	for i in 0 ..< count {
		word := util.rz_str_word_get0(words, i)
		if !push_code_point(num, code_points, word) {
			util.rz_vector_free(code_points)
			return nil
		}
	}
	return code_points
}

@(private = "file")
push_code_point :: proc "contextless" (num: ^util.Num, code_points: ^util.Vector, word: cstring) -> bool {
	if util.str_is_empty(word) || !util.rz_is_valid_input_num_value(num, word) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid value for str.unprintable (%s).\n", word)
		return false
	}
	value := util.rz_num_math_ut64(num, word)
	if value > LAST_CODE_POINT {
		util.rz_log(#procedure, #file, #line, .Error, nil, "str.unprintable code point out of range (%s).\n", word)
		return false
	}
	code_point := util.Code_Point(value)
	if util.rz_vector_push(code_points, &code_point) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot append code point to str.unprintable (%s).\n",
			word,
		)
		return false
	}
	return true
}

@(private)
set_str_search_mode :: proc "c" (user, data: rawptr) -> c.bool {
	if asks_for_options(user, data) {
		return false
	}
	core := (^Core)(user)
	value := node_text(data)
	mode := &core.bin.str_search_cfg.mode
	switch {
	case util.rz_str_casecmp("auto", value) == 0:
		mode^ = .Auto
	case util.rz_str_casecmp("rosections", value) == 0:
		mode^ = .Read_Only_Sections
	case util.rz_str_casecmp("raw", value) == 0:
		mode^ = .Raw_Binary
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid value for str.search.mode (%s).\n", value)
		return false
	}
	reload_strings(core)
	return true
}

@(private)
set_search_str_min_length :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	options := &core.bin.str_search_cfg
	length := (^config.Node)(data).i_value
	if length < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "search.str.min_length cannot be less than 1.\n")
		return false
	}
	if length >= u64(options.max_length) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search.str.min_length cannot be greater or equal to %zu.\n",
			options.max_length,
		)
		return false
	}
	options.min_length = c.size_t(length)
	reload_strings(core)
	return true
}

@(private)
set_search_str_max_length :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	options := &core.bin.str_search_cfg
	minimum := min(options.min_length, STRING_SEARCH_BUFFER_SIZE)
	length := (^config.Node)(data).i_value
	if length < u64(minimum) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search.str.max_length cannot be less than %zu.\n",
			minimum,
		)
		return false
	}
	options.max_length = c.size_t(length)
	reload_strings(core)
	return true
}

@(private)
set_search_str_max_region_size :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	size := (^config.Node)(data).i_value
	if size < STRING_SEARCH_MAX_REGION_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search.str.max_region_size cannot be less than %d.\n",
			c.int(STRING_SEARCH_MAX_REGION_SIZE),
		)
		return false
	}
	core.bin.str_search_cfg.max_region_size = c.size_t(size)
	reload_strings(core)
	return true
}

@(private)
set_search_str_raw_alignment :: proc "c" (user, data: rawptr) -> c.bool {
	alignment := (^config.Node)(data).i_value
	if alignment < STRING_SEARCH_MIN_ALIGNMENT || intrinsics.count_ones(alignment) != 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search.str.raw_alignment cannot be less than 8 and must be n^2.\n",
		)
		return false
	}
	(^Core)(user).bin.str_search_cfg.raw_alignment = c.size_t(alignment)
	return true
}

@(private)
set_search_str_check_ascii_freq :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	value := node_text(data)
	if value == "?" {
		cons.rz_cons_printf(core.cons, "true\nfalse\n")
		return false
	}
	if !util.rz_str_is_bool(value) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid value for search.str.check_ascii_freq (%s).\n",
			value,
		)
		return false
	}
	core.bin.str_search_cfg.check_ascii_freq = util.rz_str_is_true(value)
	reload_strings(core)
	return true
}

@(private)
set_str_escbslash :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).print.esc_bslash = node_boolean(data)
	return true
}
