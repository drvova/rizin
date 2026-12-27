// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ec for colors, themes and highlighted instructions.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The descriptions of the colors are a part of the help of the command. nil ends the list.
@(private = "file")
color_descriptions :: proc "contextless" (core: ^Core) -> [^]Detail_Entry {
	descriptor := rz_cmd_get_desc(core.rcmd, "ecl")
	if descriptor == nil || descriptor.help == nil || descriptor.help.details == nil {
		return nil
	}
	return descriptor.help.details[0].entries
}

@(private = "file")
find_description :: proc "contextless" (entries: []Detail_Entry, color: cstring) -> cstring {
	for entry in entries {
		if entry.text == color {
			return entry.comment
		}
	}
	return nil
}

@(export)
rz_cmd_eval_color_list_help_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	descriptions := color_descriptions(core)
	if descriptions == nil {
		return .Error
	}
	count, width := 0, 0
	for descriptions[count].text != nil {
		width = max(width, len(descriptions[count].text))
		count += 1
	}
	color_count := cons.rz_cons_pal_len()
	for i in 0 ..< color_count {
		name := cons.rz_cons_pal_get_name(core.cons, i)
		if name == nil {
			continue
		}
		description := find_description(descriptions[:count], name)
		if description == nil {
			continue
		}
		color := cons.rz_cons_pal_get_i(core.cons, i)
		code: [128]u8
		mode := cons.Color_Mode(core.cons.current.color_mode)
		cons.rz_cons_rgb_str_mode(mode, raw_data(&code), len(code), &color)
		padding := util.rz_str_pad(' ', width + 2 - len(name))
		cons.rz_cons_printf(core.cons, " %s##\x1b[0m %s%s%s\n", raw_data(&code), name, padding, description)
		util.free(padding)
	}
	return .Ok
}

@(private = "file")
set_color :: proc "contextless" (core: ^Core, name, value: cstring) -> Command_Status {
	color := value
	if util.rz_str_startswith(value, "$") {
		color = rz_cmd_alias_get(core.rcmd, value, 0)
	}
	if cons.rz_cons_pal_set(core.cons, name, color) == 0 {
		return .Error
	}
	cons.rz_cons_pal_update_event(core.cons)
	return .Ok
}

@(export)
rz_cmd_eval_color_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	switch argc {
	case 2:
		code: [32]u8
		color := cons.rz_cons_pal_get(core.cons, argv[1])
		cons.rz_cons_rgb_str(core.cons, raw_data(&code), len(code), &color)
		libc.fprintf(libc.stderr, "(%s)(%sCOLOR\x1b[0m)\n", argv[1], raw_data(&code))
		return .Ok
	case 3:
		return set_color(core, argv[1], argv[2])
	}
	#partial switch state.mode {
	case .Json:
		cons.rz_cons_pal_list_as_json(core.cons, state.d.pj)
	case .Standard:
		cons.rz_cons_pal_list_visual(core.cons)
	case:
		return .Error
	}
	return .Ok
}

@(export)
rz_cmd_eval_color_display_palette_css_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_pal_list_as_css(core.cons, data_argument(argc, argv, 1))
	return .Ok
}

@(export)
rz_cmd_eval_color_set_default_palette_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_pal_init(core.cons.current)
	return .Ok
}

@(export)
rz_cmd_eval_color_set_random_palette_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_pal_random(core.cons)
	return .Ok
}

@(export)
rz_cmd_eval_color_set_colorful_palette_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_pal_show(core.cons)
	return .Ok
}

@(export)
rz_cmd_eval_color_load_previous_theme_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_theme_nextpal(core, .Previous)
	return .Ok
}

@(export)
rz_cmd_eval_color_load_next_theme_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_theme_nextpal(core, .Next)
	return .Ok
}

@(export)
rz_cmd_eval_color_load_theme_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc == 2 {
		return data_status(bool(rz_core_theme_load(core, argv[1])))
	}
	themes := rz_core_get_themes(core)
	if themes == nil {
		return .Error
	}
	defer util.rz_pvector_free(themes)
	if state.mode == .Json {
		util.pj_a(state.d.pj)
	}
	for theme in util.pointers(themes) {
		name := cstring(theme)
		#partial switch state.mode {
		case .Json:
			util.pj_s(state.d.pj, name)
		case .Quiet:
			cons.rz_cons_printf(core.cons, "%s\n", name)
		case:
			is_current := core.curtheme != nil && core.curtheme == name
			cons.rz_cons_printf(core.cons, "%s %s\n", cstring(">") if is_current else cstring(" "), name)
		}
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return .Ok
}

@(export)
rz_cmd_eval_color_list_current_theme_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_println(core.cons, rz_core_theme_get(core))
	return .Ok
}

@(export)
rz_cmd_eval_color_list_reload_current_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_theme_load(core, rz_core_theme_get(core))
	return .Ok
}

@(export)
rz_cmd_eval_color_highlight_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	state: Command_Output
	rz_cmd_state_output_init(&state, mode, core)
	rz_core_meta_print_list_all(core, .Highlight, &state)
	rz_cmd_state_output_print(&state, core.cons)
	rz_cmd_state_output_fini(&state)
	return .Ok
}

@(export)
rz_cmd_eval_color_highlight_list_current_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	state: Command_Output
	rz_cmd_state_output_init(&state, .Standard, core)
	size: u64
	item := arch.rz_meta_get_at(core.analysis, core.offset, .Highlight, &size)
	if item != nil {
		rz_core_meta_print(core, item, core.offset, size, false, &state)
	}
	rz_cmd_state_output_print(&state, core.cons)
	rz_cmd_state_output_fini(&state)
	return .Ok
}

// The caller owns the escape sequence.
@(private = "file")
background_code :: proc "contextless" (core: ^Core, color: cstring) -> cstring {
	background := util.rz_str_newf("bgonly %s", color)
	code := cons.rz_cons_pal_parse(core.cons, background, nil)
	util.free(rawptr(background))
	if code == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Unknown color %s\n", color)
	}
	return code
}

// Highlights a word of the instruction at the current offset, or all of it.
@(private = "file")
highlight :: proc "contextless" (core: ^Core, word, code: cstring) {
	quoted := util.rz_str_newf(" \"%s%s\"", word, code)
	arch.rz_meta_set_string(core.analysis, .Highlight, core.offset, quoted)
	util.free(rawptr(quoted))
}

@(export)
rz_cmd_eval_color_highlight_current_instruction_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	code := background_code(core, argv[1])
	if code == nil {
		return .Error
	}
	highlight(core, "", code)
	util.free(rawptr(code))
	return .Ok
}

@(export)
rz_cmd_eval_color_highlight_instruction_word_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc < 3 {
		highlight(core, argv[1], core.cons.current.pal.wordhl)
		return .Ok
	}
	code := background_code(core, argv[2])
	if code == nil {
		return .Error
	}
	highlight(core, argv[1], code)
	util.free(rawptr(code))
	return .Ok
}

@(export)
rz_cmd_eval_color_highlight_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_meta_del(core.analysis, .Highlight, 0, max(u64))
	return .Ok
}

@(export)
rz_cmd_eval_color_highlight_remove_current_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_meta_del(core.analysis, .Highlight, core.offset, 1)
	return .Ok
}
