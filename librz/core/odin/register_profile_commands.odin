// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands which ar for the emulation and dr for the debugger have in common: the profile,
// that is which registers there are, their types and their roles.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(export)
rz_reg_types_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	for type in 0 ..< c.int(regs.TYPE_COUNT) {
		if state.mode == .Json {
			util.pj_s(state.d.pj, regs.rz_reg_get_type(type))
		} else {
			cons.rz_cons_println(core.cons, regs.rz_reg_get_type(type))
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// Leaves out the register if the role has none.
@(private = "file")
add_role_json :: proc "contextless" (json: ^util.Pj, role: c.int, register: cstring) {
	util.pj_o(json)
	util.pj_kn(json, "role", u64(role))
	util.pj_ks(json, "role_str", regs.rz_reg_get_role(role))
	if register != nil {
		util.pj_ks(json, "reg", register)
	}
	util.pj_end(json)
}

@(private = "file")
register_of_role :: proc "contextless" (reg: ^regs.Reg, role: c.int) -> cstring {
	item := regs.rz_reg_get_by_role(reg, role)
	return item.name if item != nil else nil
}

@(export)
rz_reg_roles_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	for role in 0 ..< c.int(regs.ROLE_COUNT) {
		register := register_of_role(reg, role)
		if state.mode == .Json {
			add_role_json(state.d.pj, role, register)
			continue
		}
		cons.rz_cons_strcat(core.cons, regs.rz_reg_get_role(role))
		if register != nil {
			cons.rz_cons_printf(core.cons, " -> %s", register)
		}
		cons.rz_cons_strcat(core.cons, "\n")
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(private = "file")
add_register_json :: proc "contextless" (json: ^util.Pj, item: ^regs.Item) {
	util.pj_o(json)
	util.pj_kn(json, "type", u64(item.type))
	util.pj_ks(json, "type_str", regs.rz_reg_get_type(c.int(item.type)))
	util.pj_ks(json, "name", item.name)
	util.pj_kn(json, "size", u64(item.size))
	util.pj_kn(json, "offset", u64(item.offset))
	// The text behind the definition of the register, not one of the comments of arpc and drpc
	if item.comment != nil {
		util.pj_ks(json, "comment", item.comment)
	}
	util.pj_end(json)
}

@(private = "file")
add_profile_json :: proc "contextless" (json: ^util.Pj, reg: ^regs.Reg) {
	util.pj_o(json)
	util.pj_k(json, "alias_info")
	util.pj_a(json)
	for role in 0 ..< c.int(regs.ROLE_COUNT) {
		if register := register_of_role(reg, role); register != nil {
			add_role_json(json, role, register)
		}
	}
	util.pj_end(json)
	util.pj_k(json, "reg_info")
	util.pj_a(json)
	for &set in reg.sets {
		node := regs.first_node(set.regs)
		for item in regs.next_value(&node, ^regs.Item) {
			add_register_json(json, item)
		}
	}
	util.pj_end(json)
	util.pj_end(json)
}

@(export)
rz_reg_profile_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	#partial switch state.mode {
	case .Standard:
		if reg.reg_profile_text != nil {
			cons.rz_cons_println(core.cons, reg.reg_profile_text)
		} else {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: No register profile defined.\n")
		}
	case .Json:
		add_profile_json(state.d.pj, reg)
	}
	return .Ok
}

// Shows the comments of the profile which have an own line. JSON has them in any case.
@(export)
rz_reg_profile_comments_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if state.mode == .Json {
		util.pj_o(state.d.pj)
		util.pj_ks(state.d.pj, "comments", text_or_empty(reg.reg_profile_comment))
		util.pj_end(state.d.pj)
	} else if reg.reg_profile_comment != nil {
		cons.rz_cons_println(core.cons, reg.reg_profile_comment)
	}
	return .Ok
}

@(export)
rz_reg_profile_open_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !util.precondition(argc > 1) {
		return .Wrong_Args
	}
	regs.rz_reg_set_profile(reg, argv[1])
	return .Ok
}

// Converts a profile of gdb.
@(export)
rz_reg_profile_gdb_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !util.precondition(argc > 1) {
		return .Wrong_Args
	}
	profile := regs.rz_reg_parse_gdb_profile(argv[1])
	if profile == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot parse gdb profile.\n")
		core.num.value = 1
		return .Error
	}
	defer util.free(rawptr(profile))
	cons.rz_cons_println(core.cons, profile)
	core.num.value = 0
	return .Ok
}

@(export)
rz_reg_cc_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if text := regs.rz_reg_profile_to_cc(reg); text != nil {
		cons.rz_cons_printf(core.cons, "%s\n", text)
		util.free(rawptr(text))
	}
	return .Ok
}

// Shows the processor flags and which conditions of jumps they fulfill.
@(export)
rz_reg_cond_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !read_registers(core, sync, .Any) {
		return .Error
	}
	flags: regs.Flags
	if regs.rz_reg_cond_retrieve(reg, &flags) == nil {
		return .Error
	}
	cons.rz_cons_printf(
		core.cons,
		"| s:%d z:%d c:%d o:%d p:%d\n",
		c.int(flags.sign),
		c.int(flags.zero),
		c.int(flags.carry),
		c.int(flags.overflow),
		c.int(flags.parity),
	)
	for condition in regs.Condition {
		number := c.int(condition)
		is_met := regs.rz_reg_cond_bits(reg, number, &flags)
		cons.rz_cons_printf(core.cons, "%d %s\n", is_met, regs.rz_reg_cond_to_string(number))
	}
	return .Ok
}
