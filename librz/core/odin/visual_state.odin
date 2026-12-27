// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The state of the visual mode and what is shown in its print modes.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private)
new_visual :: proc "contextless" () -> ^Visual {
	visual := new_zeroed(Visual)
	view := new_zeroed(Visual_View)
	if visual == nil || view == nil {
		util.free(visual)
		util.free(view)
		return nil
	}
	visual.auto_block_size = true
	visual.color = 1
	visual.debug = 1
	visual.split_address = max(u64)
	visual.insert_nibble = -1
	visual.util.old_seek = max(u64)
	view.output_mode = -1
	view.output_addr = max(u64)
	visual.view = view
	return visual
}

@(private)
free_visual :: proc "contextless" (visual: ^Visual) {
	if visual == nil {
		return
	}
	rz_panels_root_free(visual.panels_root)
	config.rz_config_hold_free(visual.util.hold)
	util.rz_list_free(visual.tabs)
	util.free(rawptr(visual.view.inputing))
	util.free(rawptr(visual.view.theme))
	util.free(visual.view)
	util.free(visual)
}

// Sets the options which belong to the format of the hexdump.
rz_core_visual_applyHexMode :: proc "contextless" (core: ^Core, mode: c.int) {
	format := int(abs(mode)) % len(VISUAL_HEXDUMP_FORMATS)
	visual_of(core).current_format = c.int(format)
	config.rz_config_set_b(core.config, "hex.compact", format % 3 == 1)
	config.rz_config_set_b(core.config, "hex.comments", format % 3 != 2)
}

@(private = "file")
Disassembly_Format :: struct {
	is_pseudo:    bool,
	shows_bytes:  bool,
	shows_esil:   bool,
	// Sets emu.str, which enables asm.emu as well
	is_emulation: bool,
}

@(private = "file", rodata)
DISASSEMBLY_FORMATS := [?]Disassembly_Format {
	{shows_bytes = true},
	{shows_bytes = true, is_emulation = true},
	{is_pseudo = true, shows_bytes = true, shows_esil = true, is_emulation = true},
	{is_emulation = true},
	{is_pseudo = true, is_emulation = true},
}

// Sets the options which belong to the format of the disassembly.
rz_core_visual_applyDisMode :: proc "contextless" (core: ^Core, mode: c.int) {
	format := int(abs(mode)) % len(DISASSEMBLY_FORMATS)
	visual_of(core).current_format = c.int(format)
	selected := DISASSEMBLY_FORMATS[format]
	config.rz_config_set_b(core.config, "asm.pseudo", c.bool(selected.is_pseudo))
	config.rz_config_set_b(core.config, "asm.bytes", c.bool(selected.shows_bytes))
	config.rz_config_set_b(core.config, "asm.esil", c.bool(selected.shows_esil))
	config.rz_config_set_b(core.config, "emu.str", c.bool(selected.is_emulation))
	config.rz_config_set_b(core.config, "asm.emu", c.bool(selected.is_emulation))
}

@(private = "file", rodata)
HINT_OPTIONS := [?]cstring{"asm.hint.call", "asm.hint.jmp", "asm.hint.emu", "asm.hint.lea"}

// Whether the numbers behind the instructions are shown which jump to their targets.
@(private)
shows_jump_hints :: proc "contextless" (core: ^Core) -> bool {
	if !config.rz_config_get_b(core.config, "asm.hints") {
		return false
	}
	for option in HINT_OPTIONS {
		if config.rz_config_get_b(core.config, option) {
			return true
		}
	}
	return false
}

// Replaces the kind of hints which is enabled by the next one.
rz_core_visual_toggle_hints :: proc "contextless" (core: ^Core) {
	next := HINT_OPTIONS[0]
	for option, i in HINT_OPTIONS {
		if config.rz_config_get_b(core.config, option) {
			config.rz_config_toggle(core.config, option)
			next = HINT_OPTIONS[(i + 1) % len(HINT_OPTIONS)]
			break
		}
	}
	config.rz_config_set_b(core.config, next, true)
}

// Shows the comments of a decompiler in place of the disassembly, or restores the options which
// that has changed. With only_reset it is never enabled.
rz_core_visual_toggle_decompiler_disasm :: proc "contextless" (core: ^Core, for_graph, only_reset: c.bool) {
	visual := visual_of(core)
	if visual.util.hold != nil {
		config.rz_config_hold_restore_and_free(visual.util.hold)
		visual.util.hold = nil
		return
	}
	if only_reset {
		return
	}
	hold := config.rz_config_hold_new(core.config)
	if hold == nil {
		return
	}
	visual.util.hold = hold
	config.rz_config_hold_var(
		hold,
		cstring("asm.hint.pos"),
		cstring("asm.cmt.col"),
		cstring("asm.offset"),
		cstring("asm.lines"),
		cstring("asm.indent"),
		cstring("asm.bytes"),
		cstring("asm.comments"),
		cstring("asm.debuginfo"),
		cstring("asm.usercomments"),
		cstring("asm.instr"),
		cstring(nil),
	)
	config.rz_config_set(core.config, "asm.hint.pos", "-2" if for_graph else "0")
	config.rz_config_set_b(core.config, "asm.lines", !for_graph)
	config.rz_config_set_b(core.config, "asm.indent", !for_graph)
	config.rz_config_set(core.config, "asm.cmt.col", "0")
	config.rz_config_set_b(core.config, "asm.offset", false)
	config.rz_config_set_b(core.config, "asm.debuginfo", true)
	config.rz_config_set_b(core.config, "asm.bytes", false)
	config.rz_config_set_b(core.config, "asm.comments", false)
	config.rz_config_set_b(core.config, "asm.usercomments", true)
	config.rz_config_set_b(core.config, "asm.instr", false)
}

// Shows or hides the cursor of the terminal, and lets the terminal report the mouse if the visual
// mode runs.
rz_core_visual_showcursor :: proc "contextless" (core: ^Core, is_shown: c.int) {
	if core.vmode {
		cons.rz_cons_show_cursor(core.cons, is_shown)
		enable_mouse_wheel(core)
	} else {
		cons.rz_cons_enable_mouse(core.cons, false)
	}
	cons.rz_cons_flush(core.cons)
}

@(private)
uses_mouse_wheel :: #force_inline proc "contextless" (core: ^Core) -> c.bool {
	return config.rz_config_get_b(core.config, "scr.wheel")
}

@(private)
enable_mouse_wheel :: proc "contextless" (core: ^Core) {
	cons.rz_cons_enable_mouse(core.cons, uses_mouse_wheel(core))
}

// Turns the mouse off while the user types text. Returns the state for resume_mouse().
@(private)
suspend_mouse :: proc "contextless" (core: ^Core) -> bool {
	was_enabled := core.cons.mouse != 0
	cons.rz_cons_enable_mouse(core.cons, false)
	return was_enabled
}

@(private)
resume_mouse :: proc "contextless" (core: ^Core, was_enabled: bool) {
	cons.rz_cons_enable_mouse(core.cons, c.bool(was_enabled) && uses_mouse_wheel(core))
}

// Whether the mode shows one instruction per line.
@(private)
is_disassembly_mode :: #force_inline proc "contextless" (mode: Visual_Mode) -> bool {
	return mode == .Disassembly || mode == .Debug
}

// The mode of the content. The lists of flags and comments leave Visual.print_mode at the number behind
// the last mode: the first one is shown then, but no letter of the title and no format belongs to it.
@(private)
content_mode :: #force_inline proc "contextless" (visual: ^Visual) -> Visual_Mode {
	return Visual_Mode(u32(visual.print_mode) % len(Visual_Mode))
}

// The hexdump of the debugger and of the other half of the split view
@(private)
stack_command :: proc "contextless" (core: ^Core) -> cstring {
	format := visual_of(core).format_0
	return(
		rz_core_print_stack_command(core) if format == 0 else VISUAL_HEXDUMP_FORMATS[int(format) % len(VISUAL_HEXDUMP_FORMATS)] 	)
}

// The command which prints the content of the current tab.
@(private)
visual_print_command :: proc "contextless" (core: ^Core) -> cstring {
	if command := visual_tab_command(core); command != nil {
		return command
	}
	mode := content_mode(visual_of(core))
	if config.rz_config_get_i(core.config, "scr.dumpcols") != 0 {
		util.free(rawptr(core.stkcmd))
		core.stkcmd = cstring(util.rz_str_dup(stack_command(core)))
		return VISUAL_COMMANDS_COLUMNS[mode]
	}
	return visual_commands_single[mode]
}

// Selects the next or previous mode. The option starts again with the first one behind the last one.
@(private)
rotate_print_mode :: proc "contextless" (core: ^Core, step: c.int) {
	config.rz_config_set_i(core.config, "scr.visual.mode", u64(u32(visual_of(core).print_mode) + u32(step)))
}

@(private)
rotate_stack_format :: proc "contextless" (core: ^Core, step: c.int) {
	visual := visual_of(core)
	visual.format_0 = max(visual.format_0 + step, 0) % c.int(len(VISUAL_HEXDUMP_FORMATS))
	visual.current_format = visual.format_0
}

// Rotates between the emulation with strings, without them and no emulation.
@(private)
rotate_emulation :: proc "contextless" (core: ^Core) {
	if !config.rz_config_get_b(core.config, "asm.emu") {
		config.rz_config_set_b(core.config, "emu.str", true)
	} else if config.rz_config_get_b(core.config, "emu.str") {
		config.rz_config_set_b(core.config, "emu.str", false)
	} else {
		config.rz_config_set_b(core.config, "asm.emu", false)
	}
}

@(private = "file")
rotate_disassembly_format :: proc "contextless" (core: ^Core, step: c.int) {
	visual := visual_of(core)
	visual.disassembly_mode += step
	rz_core_visual_applyDisMode(core, visual.disassembly_mode)
	rotate_emulation(core)
	visual_commands_single[.Disassembly] = "pd"
}

@(private = "file")
rotate_format :: proc "contextless" (visual: ^Visual, format: ^c.int, step: c.int, formats: []cstring) {
	format^ += step
	visual.current_format = abs(format^) % c.int(len(formats))
	visual_commands_single[visual.print_mode] = formats[visual.current_format]
}

// Selects the next or previous format of the current print mode.
@(private)
rotate_print_format :: proc "contextless" (core: ^Core, step: c.int) {
	visual := visual_of(core)
	switch visual.print_mode {
	case .Hexdump:
		rotate_format(visual, &visual.hexdump_mode, step, VISUAL_HEXDUMP_FORMATS[:])
		rz_core_visual_applyHexMode(core, visual.hexdump_mode)
	case .Disassembly:
		rotate_disassembly_format(core, step)
	case .Debug:
		rotate_disassembly_format(core, step)
		rotate_format(visual, &visual.format_3, step, VISUAL_DEBUG_FORMATS[:])
	case .Overview:
		rotate_format(visual, &visual.format_4, step, VISUAL_OVERVIEW_FORMATS[:])
	case .Strings:
		rotate_format(visual, &visual.format_5, step, VISUAL_STRING_FORMATS[:])
	}
}

// Overrides the bits of the code at the current offset with the next size which the plugin supports.
@(private)
rotate_code_bits :: proc "contextless" (core: ^Core) {
	hint := arch.rz_analysis_hint_get(core.analysis, core.offset)
	defer arch.rz_analysis_hint_free(hint)
	bits := hint.bits if hint != nil else arch.rz_asm_get_bits(core.rasm)
	supported := arch.rz_asm_get_plugin_bits(core.rasm)
	for _ in 0 ..< 4 {
		switch bits {
		case 8, 16, 32:
			bits *= 2
		case 64:
			bits = 8
		}
		if supported & bits == bits {
			arch.rz_analysis_hint_set_bits(core.analysis, core.offset, bits)
			return
		}
	}
}
