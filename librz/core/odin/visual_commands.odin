// SPDX-FileCopyrightText: 2024 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands `V` and `v`, which start the visual mode and the panels.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_visual :: proc(core: ^Core, input: cstring) -> c.int ---
	rz_core_visual_get_fcn_help :: proc() -> [^]cstring ---
	rz_core_visual_get_long_help :: proc() -> [^]cstring ---
	rz_core_visual_get_short_help :: proc() -> [^]cstring ---
	rz_core_visual_panels_root :: proc(core: ^Core, root: ^Panels_Root) -> c.bool ---
	rz_load_panels_layout :: proc(core: ^Core, name: cstring) -> c.bool ---
	rz_save_panels_layout :: proc(core: ^Core, name: cstring) ---
}

// Mirrors RzPanelsRoot.
@(private = "file")
Panels_Root :: struct {
	cur_tab:     c.int,
	// Of RzPanelsTab
	tabs:        util.Pointer_Vector,
	active_tab:  rawptr,
	root_state:  c.int,
	// Of cstring
	themes:      ^util.Pointer_Vector,
	from_visual: c.bool,
}

#assert(offset_of(Panels_Root, active_tab) == 64)
#assert(size_of(Panels_Root) == 96)

// Mirrors the first members of RzCoreVisual.
@(private = "file")
Visual_State :: struct {
	// Of RzCoreVisualTab
	tabs:            ^util.List,
	tab:             c.int,
	printidx:        c.int,
	obs:             c.int,
	autoblocksize:   c.bool,
	disMode:         c.int,
	hexMode:         c.int,
	printMode:       c.int,
	color:           c.int,
	debug:           c.int,
	insertMode:      c.bool,
	insertNibble:    c.int,
	splitView:       c.bool,
	splitPtr:        u64,
	currentFormat:   c.int,
	current0format:  c.int,
	current3format:  c.int,
	current4format:  c.int,
	current5format:  c.int,
	panels_root:     ^Panels_Root,
}

#assert(offset_of(Visual_State, panels_root) == 88)

@(private = "file")
visual_status :: proc "contextless" (core: ^Core, input: cstring) -> Command_Status {
	return Command_Status(rz_core_visual(core, input))
}

@(export)
rz_interactive_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.http_up != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core->http_up=false.\n")
		return .Error
	}
	if !cons.rz_cons_is_interactive(core.cons) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Visual mode requires scr.interactive=true.\n")
		return .Error
	}
	rz_core_visual(core, argv[1] if argc > 1 else "")
	return .Ok
}

@(export)
rz_interactive_visual_disas_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return visual_status(core, "p")
}

@(export)
rz_interactive_visual_management_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return visual_status(core, "v")
}

@(export)
rz_interactive_visual_emu_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return visual_status(core, "pp")
}

@(export)
rz_interactive_visual_config_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return visual_status(core, "e")
}

@(export)
rz_interactive_visual_graph_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return visual_status(core, "V")
}

@(export)
rz_interactive_visual_help_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_cmd_help(core, rz_core_visual_get_short_help())
	return .Ok
}

@(export)
rz_interactive_visual_help_detail_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_cmd_help(core, rz_core_visual_get_long_help())
	cons.rz_cons_println(core.cons, "Function Keys: (See 'e key.'), defaults to")
	rz_core_cmd_help(core, rz_core_visual_get_fcn_help())
	return .Ok
}

@(export)
rz_interactive_panel_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.vmode {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core->vmode == false.\n")
		return .Error
	}
	if !cons.rz_cons_is_interactive(core.cons) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Panel mode requires scr.interactive=true.\n")
		return .Error
	}
	if !rz_core_visual_panels_root(core, (^Visual_State)(core.visual).panels_root) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_core_visual_panels_root() failed\n")
		return .Error
	}
	return .Ok
}

@(export)
rz_interactive_panel_load_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	visual := (^Visual_State)(core.visual)
	if visual != nil && visual.panels_root != nil && visual.panels_root.active_tab != nil {
		rz_load_panels_layout(core, argv[1])
	}
	config.rz_config_set(core.config, "scr.layout", argv[1])
	util.rz_log(#procedure, #file, #line, .Info, nil, "Set scr.layout = %s", argv[1])
	return .Ok
}

@(export)
rz_interactive_panel_store_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_save_panels_layout(core, argv[1])
	if !util.precondition(core.config != nil) {
		return .Error
	}
	config.rz_config_set(core.config, "scr.layout", argv[1])
	return .Ok
}
