// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of the panels: their output, its cache, the filters and the variants of a command.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
FILTER_LIMIT :: 1024

// The command with the filters. Returns nil if there is not enough memory.
@(private)
filtered_command :: proc "contextless" (core: ^Core, panel: ^Panel) -> cstring {
	command: util.String_Buffer
	util.rz_strbuf_init(&command)
	util.rz_strbuf_set(&command, panel.model.command)
	for item in util.pointers(&panel.model.filters) {
		filter := cstring(item)
		if len(filter) > FILTER_LIMIT {
			show_panels_status(core, "filter is too big.")
			break
		}
		if !util.rz_strbuf_append(&command, "~") || !util.rz_strbuf_append(&command, filter) {
			util.rz_strbuf_fini(&command)
			return nil
		}
	}
	return cstring(util.rz_strbuf_drain_nofree(&command))
}

// Runs the command. The panel owns the result, which is nil if there is no output.
@(private = "file")
run_panel_command :: proc "contextless" (core: ^Core, panel: ^Panel) -> cstring {
	command := filtered_command(core, panel)
	if command == nil {
		return nil
	}
	defer util.free(rawptr(command))
	output := rz_core_cmd_str(core, command)
	cons.rz_cons_echo(core.cons, nil)
	if util.str_is_empty(output) {
		util.free(rawptr(output))
		return nil
	}
	set_panel_output(panel, output)
	return output
}

@(private = "file")
cached_output :: proc "contextless" (panel: ^Panel) -> cstring {
	return panel.model.output if panel.model.is_cached else nil
}

// Whether the current address is in another function than at the last call.
@(private = "file")
has_new_function :: proc "contextless" (core: ^Core, panel: ^Panel) -> bool {
	last := &panel.model.function_name
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function == nil {
		had_function := !util.str_is_empty(last^)
		util.free(rawptr(last^))
		last^ = nil
		return had_function
	}
	if last^ != nil && last^ == function.name {
		return false
	}
	replace_text(last, function.name)
	return true
}

@(private = "file")
print_command_output :: proc "contextless" (core: ^Core, panel: ^Panel) {
	model := panel.model
	is_outdated := panels_tab(core).updates_itself && has_new_function(core, panel)
	output := cached_output(panel)
	if is_outdated || output == nil {
		output = run_panel_command(core, panel)
		if model.printer == .Summary {
			model.is_cached = true
		}
		if (model.printer == .Summary || model.printer == .Default) && model.is_cached && model.output != nil {
			reset_panel_scrolling(panel)
		}
	}
	draw_panel_output(core, panel, output)
}

// The disassembly commands with a number of instructions only print the visible ones.
@(private = "file")
print_disassembly :: proc "contextless" (core: ^Core, panel: ^Panel) {
	core.print.screen_bounds = 1
	output := cached_output(panel)
	if output == nil {
		command := panel.model.command
		for sized in SIZED_DISASSEMBLY_COMMANDS {
			if sized == command {
				panel.model.command = util.rz_str_newf("%s %d", command, panel.position.h - 3)
				break
			}
		}
		offset := core.offset
		core.offset = panel.model.address
		rz_core_seek(core, panel.model.address, true)
		if config.rz_config_get_b(core.config, "cfg.debug") {
			rz_core_reg_update_flags(core)
		}
		output = run_panel_command(core, panel)
		core.offset = offset
		if rawptr(panel.model.command) != rawptr(command) {
			util.free(rawptr(panel.model.command))
			panel.model.command = command
		}
	}
	draw_panel_output(core, panel, output)
}

@(private = "file")
print_stack :: proc "contextless" (core: ^Core, panel: ^Panel) {
	name: cstring = "pxw" if config.rz_config_get_i(core.config, "asm.bits") == 32 else "pxq"
	// @r: does not support an offset
	arguments := panel_command_arguments(panel)
	length := c.int(max(find_byte(string(arguments), '@'), 0))
	output := rz_core_cmd_strf(core, "%s%.*s@ 0x%llx", name, length, arguments, stack_address(core))
	defer util.free(rawptr(output))
	draw_panel_output(core, panel, output)
}

@(private = "file")
print_hexdump :: proc "contextless" (core: ^Core, panel: ^Panel) {
	output := cached_output(panel)
	if output == nil {
		offset := core.offset
		if !panel.model.is_cached {
			core.offset = panel.model.address
			rz_core_seek(core, panel.model.address, true)
			rz_core_block_read(core)
		}
		output = run_panel_command(core, panel)
		core.offset = offset
	}
	draw_panel_output(core, panel, output)
}

@(private)
print_panel :: proc "contextless" (core: ^Core, panel: ^Panel) {
	switch panel.model.printer {
	case .Default, .List, .Summary:
		print_command_output(core, panel)
	case .Disassembly:
		print_disassembly(core, panel)
	case .Stack:
		print_stack(core, panel)
	case .Hexdump:
		print_hexdump(core, panel)
	case .Graph:
		print_command_output(core, panel)
		// The command can have set its own handler
		watch_terminal_size(core)
	}
}

@(private)
toggle_panel_cache :: proc "contextless" (panel: ^Panel) {
	panel.model.is_cached = !panel.model.is_cached
	set_panel_output(panel, nil)
}

// Adds a word which the user types to the filters.
@(private)
add_panel_filter :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if word := ask_in_panels(core, "filter word: "); word != nil {
		push_pointer(&panel.model.filters, rawptr(word))
		set_panel_output(panel, nil)
	}
	reset_panel_scrolling(panel)
}

@(private)
remove_panel_filters :: proc "contextless" (panel: ^Panel) {
	util.rz_pvector_clear(&panel.model.filters)
	set_panel_output(panel, nil)
	reset_panel_scrolling(panel)
}

@(private = "file", rodata)
ENTROPY_VARIANTS := [?]cstring{"", "2", "c", "d", "e", "F", "i", "j", "m", "p", "s", "z", "0"}
@(private = "file", rodata)
ENTROPY_FIRE_VARIANTS := [?]cstring{"", "c", "e", "F", "i", "j", "m", "p", "s", "z", "0"}
@(private = "file", rodata)
REGISTER_VARIANTS := [?]cstring{"", "=", "r", "??", "i", "o"}
@(private = "file", rodata)
FUNCTION_VARIANTS := [?]cstring{"l", "i", "x"}

// Replaces what follows the prefix, up to the arguments, by the next or previous variant.
@(private = "file")
rotate_command :: proc "contextless" (panel: ^Panel, prefix: cstring, variants: []cstring, is_backward: bool) {
	model := panel.model
	remove_panel_filters(panel)
	if !is_backward {
		model.rotate += 1
	} else if model.rotate == 0 {
		model.rotate = c.int(len(variants)) - 1
	} else {
		model.rotate -= 1
	}
	variant := variants[int(model.rotate) % len(variants)]
	new_name: [64]u8
	libc.snprintf(&new_name[0], len(new_name), "%s%s", prefix, variant)
	if old_variant := cstring(util.rz_str_between(model.command, prefix, " ")); old_variant != nil {
		defer util.free(rawptr(old_variant))
		old_name: [64]u8
		libc.snprintf(&old_name[0], len(old_name), "%s%s", prefix, old_variant)
		model.command = cstring(
			util.rz_str_replace(([^]u8)(model.command), cstring(&old_name[0]), cstring(&new_name[0]), 1),
		)
	} else {
		replace_text(&model.command, cstring(&new_name[0]))
	}
	set_panel_output(panel, nil)
}

// Shows the next or previous format of the hexdump with the same arguments.
@(private = "file")
rotate_hexdump :: proc "contextless" (core: ^Core, panel: ^Panel, is_backward: bool) {
	COUNT :: len(VISUAL_HEXDUMP_FORMATS)
	model := panel.model
	arguments := panel_command_arguments(panel)
	name := string(model.command)[:len(model.command) - len(arguments)]
	// One of the formats is twice in the list, only the index tells which one it is
	if name != string(VISUAL_HEXDUMP_FORMATS[model.rotate]) {
		model.rotate = c.int(max(hexdump_format_index(name), 0))
	}
	model.rotate = (model.rotate + (COUNT - 1 if is_backward else 1)) % COUNT
	command := util.rz_str_newf("%s%s", VISUAL_HEXDUMP_FORMATS[model.rotate], arguments)
	util.free(rawptr(model.command))
	model.command = command
	set_panel_output(panel, nil)
	rz_core_visual_applyHexMode(core, model.rotate)
	toggle_emulation(core)
}

@(private)
toggle_emulation :: proc "contextless" (core: ^Core) {
	if !config.rz_config_get_b(core.config, "asm.emu") {
		config.rz_config_set(core.config, "emu.str", "true")
	} else if config.rz_config_get_b(core.config, "emu.str") {
		config.rz_config_set(core.config, "emu.str", "false")
	} else {
		config.rz_config_set(core.config, "asm.emu", "false")
	}
}

// Shows the next or previous variant of the command.
@(private)
rotate_panel_command :: proc "contextless" (core: ^Core, panel: ^Panel, is_backward: bool) {
	DISASSEMBLY_MODES :: 5
	model := panel.model
	switch model.rotation {
	case .None:
		return
	case .Disassembly:
		if is_backward {
			model.rotate = DISASSEMBLY_MODES - 1 if model.rotate == 0 else model.rotate - 1
		} else {
			model.rotate += 1
		}
		rz_core_visual_applyDisMode(core, model.rotate)
		toggle_emulation(core)
	case .Hexdump:
		rotate_hexdump(core, panel, is_backward)
	case .Registers:
		rotate_command(panel, PANEL_REGISTERS, REGISTER_VARIANTS[:], is_backward)
	case .Functions:
		rotate_command(panel, "af", FUNCTION_VARIANTS[:], is_backward)
	case .Entropy:
		rotate_command(panel, "p=", ENTROPY_VARIANTS[:], is_backward)
	case .Entropy_Fire:
		rotate_command(panel, "p==", ENTROPY_FIRE_VARIANTS[:], is_backward)
	}
}
