// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands which ar for the emulation and dr for the debugger have in common: registers and
// their values. A caller passes its registers and how to exchange them with the debugged program.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RzCmdRegSync. Reads the registers from the program or writes them to it. nil if there is
// no other copy of them.
Register_Sync :: proc "c" (core: ^Core, type: regs.Register_Type, write: c.bool) -> c.bool

// The columns of ar= and dr=.
@(private = "file")
COLUMN_COUNT :: 4
@(private = "file")
COLUMN_WIDTH :: 24

@(private)
read_registers :: proc "contextless" (core: ^Core, sync: Register_Sync, type: regs.Register_Type) -> bool {
	if sync != nil && !sync(core, type, false) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read registers.\n")
		return false
	}
	return true
}

// Also updates the flags of the registers.
@(private)
write_registers :: proc "contextless" (core: ^Core, sync: Register_Sync, type: regs.Register_Type) -> bool {
	ok := sync == nil || bool(sync(core, type, true))
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to write registers.\n")
	}
	rz_core_reg_update_flags(core)
	return ok
}

// Reads only the type of the register if there is one.
@(private = "file")
read_listed_registers :: proc "contextless" (core: ^Core, sync: Register_Sync, items: ^util.List) -> bool {
	switch list_length(items) {
	case 0:
		return true
	case 1:
		return read_registers(core, sync, (^regs.Item)(list_first(items)).type)
	}
	return read_registers(core, sync, .Any)
}

@(private = "file")
clone_or_empty :: proc "contextless" (items: ^util.List) -> ^util.List {
	return util.rz_list_clone(items) if items != nil else util.rz_list_new()
}

// The whole text as a number like strtoul() with the base 0.
@(private = "file")
parse_bit_size :: proc "contextless" (text: cstring) -> (size: u64, ok: bool) {
	end: [^]u8
	if digits, is_negative := util.binary_digits(text); digits != nil {
		size = u64(libc.strtoul(digits, &end, 2))
		size = -size if is_negative else size
	} else {
		size = u64(libc.strtoul(text, &end, 0))
	}
	return size, end[0] == 0
}

// Finds registers by a size in bits, a type, a role or a name. Without a filter, those are the
// general purpose registers which are not a part of others. The caller owns the list, but not its
// elements ^regs.Item. nil if nothing has the name.
@(private = "file")
filter_registers :: proc "contextless" (reg: ^regs.Reg, filter: cstring) -> ^util.List {
	if !util.precondition(reg != nil) {
		return nil
	}
	general := reg.sets[regs.Register_Type.Gpr].regs
	if util.str_is_empty(filter) {
		return regs.rz_reg_filter_items_covered(general) if general != nil else util.rz_list_new()
	}
	if filter == "all" {
		return util.rz_list_clone(reg.all)
	}
	if size, ok := parse_bit_size(filter); ok {
		result := util.rz_list_new()
		if result == nil {
			return nil
		}
		node := regs.first_node(general)
		for item in regs.next_value(&node, ^regs.Item) {
			if u64(item.size) == size {
				util.rz_list_push(result, item)
			}
		}
		return result
	}
	if type := regs.rz_reg_type_by_name(filter); type >= 0 {
		return clone_or_empty(reg.sets[type].regs)
	}
	name := filter
	if role := regs.rz_reg_role_by_name(filter); role >= 0 {
		name = regs.rz_reg_get_name(reg, role)
		if name == nil {
			return nil
		}
	}
	item := rawptr(regs.rz_reg_get(reg, name, REGISTER_TYPE_ANY))
	return util.rz_list_new_from_array(&item, 1) if item != nil else nil
}

@(private = "file")
report_unknown_register :: proc "contextless" (filter: cstring) {
	message := cstring("No such register or register type: \"%s\"\n")
	util.rz_log(#procedure, #file, #line, .Error, nil, message, text_or_empty(filter))
}

@(private = "file")
filter_argument :: proc "contextless" (argc: c.int, argv: [^]cstring) -> cstring {
	return argv[1] if argc > 1 else nil
}

// The caller owns the result, a hexadecimal number.
@(private = "file")
register_text :: proc "contextless" (reg: ^regs.Reg, item: ^regs.Item) -> cstring {
	bits := regs.rz_reg_get_bv(reg, item)
	if bits == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Failed to read register\n")
		return util.rz_str_dup("ERROR")
	}
	defer util.rz_bv_free(bits)
	text := util.rz_bv_as_hex_string(bits, true)
	if text == nil {
		message := cstring("core: Failed to convert bitvector register value to string\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return util.rz_str_dup("ERROR")
	}
	return text
}

// Whether the last step has changed the value.
@(private = "file")
has_changed :: proc "contextless" (reg: ^regs.Reg, item: ^regs.Item) -> bool {
	value := regs.rz_reg_get_value(reg, item)
	regs.rz_reg_arena_swap(reg, 0)
	old := regs.rz_reg_get_value(reg, item)
	regs.rz_reg_arena_swap(reg, 0)
	return old != value
}

// nil unless the value has changed and there are colors.
@(private = "file")
register_color :: proc "contextless" (core: ^Core, reg: ^regs.Reg, item: ^regs.Item) -> cstring {
	if config.rz_config_get_i(core.config, "scr.color") == 0 || !has_changed(reg, item) {
		return nil
	}
	color := core.cons.current.pal.creg if core.cons != nil else nil
	return color if color != nil else cons.ANSI_BRIGHT_WHITE
}

@(private = "file")
role_name :: proc "contextless" (reg: ^regs.Reg, item: ^regs.Item) -> cstring {
	for role in 0 ..< c.int(regs.ROLE_COUNT) {
		name := regs.rz_reg_get_name(reg, role)
		if name != nil && name == item.name {
			return regs.rz_reg_get_role(role)
		}
	}
	return ""
}

// Errors are reported to the user.
@(export)
rz_core_reg_assign_sync :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	name: cstring,
	value: u64,
) -> c.bool {
	if !util.precondition(core != nil && reg != nil && name != nil) {
		return false
	}
	item := regs.rz_reg_get(reg, name, REGISTER_TYPE_ANY)
	if item == nil {
		report_unknown_register(name)
		return false
	}
	if !read_registers(core, sync, item.type) {
		return false
	}
	regs.rz_reg_set_value(reg, item, value)
	return c.bool(write_registers(core, sync, item.type))
}

// Parses a hexadecimal number which has more than 64 bits. nil if it is an expression or
// does not have more, else the caller owns the value of this size.
@(private = "file")
parse_wide_number :: proc "contextless" (text: cstring, size: u32) -> ^util.Bit_Vector {
	if !util.rz_str_startswith_icase(text, "0x") {
		return nil
	}
	digits := string(text)[2:]
	for len(digits) > 0 && digits[0] == '0' {
		digits = digits[1:]
	}
	if len(digits) <= 2 * size_of(u64) {
		return nil
	}
	value := util.rz_bv_new(size)
	if value == nil {
		return nil
	}
	#reverse for character, i in transmute([]u8)digits {
		digit: u8
		if util.rz_hex_to_byte(&digit, character) {
			util.rz_bv_free(value)
			return nil
		}
		first := u32(len(digits) - 1 - i) * 4
		for bit in 0 ..< u32(4) {
			if first + bit < size {
				util.rz_bv_set(value, first + bit, digit >> bit & 1 != 0)
			}
		}
	}
	return value
}

// Executes text like "rax = 0x42" with the = at the position.
@(private = "file")
assign_register :: proc "contextless" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	assignment: cstring,
	position: int,
) -> bool {
	if position == 0 {
		return false
	}
	name := ([^]u8)(util.rz_str_dup(assignment))
	if name == nil {
		return false
	}
	defer util.free(name)
	name[position] = 0
	value := name[position + 1:]
	util.rz_str_trim(name)
	util.rz_str_trim(value)
	item := regs.rz_reg_get(reg, cstring(name), REGISTER_TYPE_ANY)
	if item != nil && item.size > 64 {
		wide := parse_wide_number(cstring(value), u32(item.size))
		if wide != nil {
			defer util.rz_bv_free(wide)
			if !read_registers(core, sync, item.type) {
				return false
			}
			regs.rz_reg_set_bv(reg, item, wide)
			write_registers(core, sync, item.type)
			return true
		}
	}
	number := util.rz_num_math_ut64(core.num, cstring(value))
	return bool(rz_core_reg_assign_sync(core, reg, sync, cstring(name), number))
}

// The caller owns the result, a list of borrowed ^regs.Item which can be empty. nil if nothing has
// the name or if the registers cannot be read.
@(export)
rz_core_reg_filter_items_sync :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	filter: cstring,
) -> ^util.List {
	if !util.precondition(core != nil && reg != nil) {
		return nil
	}
	items := filter_registers(reg, filter)
	if items != nil && !read_listed_registers(core, sync, items) {
		util.rz_list_free(items)
		return nil
	}
	return items
}

@(private = "file")
print_register :: proc "contextless" (core: ^Core, reg: ^regs.Reg, item: ^regs.Item) {
	text := register_text(reg, item)
	defer util.free(rawptr(text))
	color := register_color(core, reg, item)
	if color != nil {
		cons.rz_cons_strcat(core.cons, color)
	}
	cons.rz_cons_printf(core.cons, "%s = %s", item.name, text_or_empty(text))
	if color != nil {
		cons.rz_cons_strcat(core.cons, cons.ANSI_RESET)
	}
	cons.rz_cons_strcat(core.cons, "\n")
}

@(private = "file")
show_registers :: proc "contextless" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	filter: cstring,
	state: ^Command_Output,
) -> Command_Status {
	items := rz_core_reg_filter_items_sync(core, reg, sync, filter)
	if items == nil {
		report_unknown_register(filter)
		return .Error
	}
	defer util.rz_list_free(items)

	#partial switch state.mode {
	case .Table:
		util.rz_table_set_columnsf(
			state.d.t,
			"ssXxs",
			cstring("role"),
			cstring("name"),
			cstring("value"),
			cstring("size"),
			cstring("type"),
		)
	case .Json:
		util.pj_o(state.d.pj)
	}
	node := regs.first_node(items)
	for item in regs.next_value(&node, ^regs.Item) {
		#partial switch state.mode {
		case .Standard:
			print_register(core, reg, item)
		case .Quiet:
			text := register_text(reg, item)
			cons.rz_cons_printf(core.cons, "%s\n", text_or_empty(text))
			util.free(rawptr(text))
		case .Table:
			util.rz_table_add_rowf(
				state.d.t,
				"ssXxs",
				role_name(reg, item),
				item.name,
				regs.rz_reg_get_value(reg, item),
				u64(item.size),
				regs.rz_reg_get_type(c.int(item.type)),
			)
		case .Json:
			if item.size <= 64 {
				util.pj_kn(state.d.pj, item.name, regs.rz_reg_get_value(reg, item))
			} else {
				text := register_text(reg, item)
				util.pj_ks(state.d.pj, item.name, text_or_empty(text))
				util.free(rawptr(text))
			}
		}
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return .Ok
}

// Shows registers unless an argument is an assignment.
rz_regs_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc <= 1 {
		return show_registers(core, reg, sync, nil, state)
	}
	has_assigned := false
	for argument in argv[1:argc] {
		equals := util.rz_str_strchr(argument, "=")
		if equals == nil {
			continue
		}
		has_assigned = true
		if !assign_register(core, reg, sync, argument, int(uintptr(rawptr(equals)) - uintptr(rawptr(argument)))) {
			return .Error
		}
	}
	if has_assigned {
		return .Ok
	}
	for filter in argv[1:argc] {
		if status := show_registers(core, reg, sync, filter, state); status != .Ok {
			return status
		}
	}
	return .Ok
}

rz_regs_columns_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	filter := filter_argument(argc, argv)
	items := rz_core_reg_filter_items_sync(core, reg, sync, filter)
	if items == nil {
		report_unknown_register(filter)
		return .Error
	}
	defer util.rz_list_free(items)

	column := 0
	node := regs.first_node(items)
	for item in regs.next_value(&node, ^regs.Item) {
		value := register_text(reg, item)
		text := util.rz_str_newf("%7s %s", item.name, text_or_empty(value))
		color := register_color(core, reg, item)
		if color != nil {
			cons.rz_cons_strcat(core.cons, color)
		}
		cons.rz_cons_strcat(core.cons, text_or_empty(text))
		if color != nil {
			cons.rz_cons_strcat(core.cons, cons.ANSI_RESET)
		}
		column += 1
		if column == COLUMN_COUNT {
			cons.rz_cons_strcat(core.cons, "\n")
			column = 0
		} else {
			padding := max(0, COLUMN_WIDTH - len(text_or_empty(text)))
			cons.rz_cons_printf(core.cons, "%*s", c.int(padding), cstring(""))
		}
		util.free(rawptr(text))
		util.free(rawptr(value))
	}
	if column != 0 {
		cons.rz_cons_strcat(core.cons, "\n")
	}
	return .Ok
}

@(private = "file")
add_reference_row :: proc "contextless" (
	core: ^Core,
	reg: ^regs.Reg,
	item: ^regs.Item,
	color: cstring,
	table: ^util.Table,
) {
	value := regs.rz_reg_get_value(reg, item)
	start, end := text_or_empty(color), cstring(cons.ANSI_RESET) if color != nil else cstring("")
	name := util.rz_str_newf("%s%s%s", start, item.name, end)
	defer util.free(rawptr(name))
	number := util.rz_str_newf("%s0x%llx%s", start, value, end)
	defer util.free(rawptr(number))
	references := rz_core_analysis_hasrefs(core, value, c.int(Output_Mode.Standard))
	defer util.free(rawptr(references))
	util.rz_table_add_rowf(
		table,
		"ssss",
		role_name(reg, item),
		name,
		number,
		text_or_empty(references),
	)
}

// Shows what the values refer to.
@(private = "file")
show_references :: proc "contextless" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	items: ^util.List,
	mode: Output_Mode,
) -> Command_Status {
	if !read_listed_registers(core, sync, items) {
		return .Error
	}
	// rz_core_analysis_hasrefs() has no parameter for that
	color_mode := config.rz_config_get_i(core.config, "scr.color")
	has_to_disable_colors := mode == .Json && color_mode != 0
	if has_to_disable_colors {
		config.rz_config_set_i(core.config, "scr.color", 0)
	}

	table := rz_core_table(core)
	defer util.rz_table_free(table)
	util.rz_table_set_columnsf(
		table,
		"ssss",
		cstring("role"),
		cstring("reg"),
		cstring("value"),
		cstring("refstr"),
	)
	node := regs.first_node(items)
	for item in regs.next_value(&node, ^regs.Item) {
		add_reference_row(core, reg, item, register_color(core, reg, item), table)
	}
	if has_to_disable_colors {
		config.rz_config_set_i(core.config, "scr.color", color_mode)
	}

	text := util.rz_table_tojson(table) if mode == .Json else util.rz_table_tostring(table)
	defer util.free(text)
	cons.rz_cons_strcat(core.cons, cstring(text))
	if mode == .Json {
		cons.rz_cons_strcat(core.cons, "\n")
	}
	return .Ok
}

rz_regs_references_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	filter := filter_argument(argc, argv)
	items := filter_registers(reg, filter)
	if items == nil {
		report_unknown_register(filter)
		return .Error
	}
	defer util.rz_list_free(items)
	return show_references(core, reg, sync, items, mode)
}

rz_regs_args_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	items := util.rz_list_new()
	if items == nil {
		return .Error
	}
	defer util.rz_list_free(items)
	for role in c.int(debug.ROLE_A0) ..< c.int(debug.ROLE_A0 + 10) {
		item := regs.rz_reg_get_by_role(reg, role)
		if item == nil {
			break
		}
		util.rz_list_push(items, item)
	}
	if list_is_empty(items) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: No argument roles defined.\n")
		return .Ok
	}
	return show_references(core, reg, sync, items, mode)
}

@(private = "file")
Named_Value :: struct {
	value: u64,
	// Borrowed from the register
	name:  cstring,
}

@(private = "file")
free_named_value :: proc "c" (item: rawptr) {
	util.free(item)
}

// Equal values keep their order.
@(private = "file")
compare_named_values :: proc "c" (new, old, user: rawptr) -> c.int {
	return 1 if (^Named_Value)(new).value >= (^Named_Value)(old).value else -1
}

@(private = "file")
print_value_group :: proc "contextless" (core: ^Core, first: ^util.List_Node, use_colors: bool) -> ^util.List_Node {
	value := (^Named_Value)(first.val).value
	cons.rz_cons_printf(core.cons, "0x%08llx ", value)
	if use_colors {
		cons.rz_cons_strcat(core.cons, cons.ANSI_YELLOW)
	}
	node := first
	for ; node != nil && (^Named_Value)(node.val).value == value; node = node.next {
		cons.rz_cons_printf(core.cons, " %s", (^Named_Value)(node.val).name)
	}
	reset := cstring(cons.ANSI_RESET) if use_colors else cstring("")
	cons.rz_cons_strcat(core.cons, reset)
	references := rz_core_analysis_hasrefs(core, value, c.int(Output_Mode.Standard))
	defer util.free(rawptr(references))
	if references != nil && libc.strchr(references, 'R') != nil {
		cons.rz_cons_printf(core.cons, "    ;%s%s", references, reset)
	}
	cons.rz_cons_strcat(core.cons, "\n")
	return node
}

// Shows each value once with the names of all registers that have it. Registers of a size which
// the architecture does not have are left out.
rz_regs_show_valgroup :: proc "c" (core: ^Core, reg: ^regs.Reg, sync: Register_Sync, items: ^util.List) {
	values := util.rz_list_newf(free_named_value)
	if values == nil {
		return
	}
	defer util.rz_list_free(values)
	node := regs.first_node(items)
	for item in regs.next_value(&node, ^regs.Item) {
		if !arch.rz_asm_is_bits(core.rasm, item.size) {
			continue
		}
		named := (^Named_Value)(util.malloc(size_of(Named_Value)))
		if named == nil {
			return
		}
		named^ = {regs.rz_reg_get_value(reg, item), item.name}
		util.rz_list_add_sorted(values, named, compare_named_values, nil)
	}
	use_colors := config.rz_config_get_i(core.config, "scr.color") != 0
	for group := values.head; group != nil; {
		group = print_value_group(core, group, use_colors)
	}
}

rz_regs_valgroup_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	filter := filter_argument(argc, argv)
	items := filter_registers(reg, filter)
	if items == nil {
		report_unknown_register(filter)
		return .Error
	}
	defer util.rz_list_free(items)
	rz_regs_show_valgroup(core, reg, sync, items)
	return .Ok
}

// Prints commands which set flags to the values of the registers, or which remove them.
rz_reg_flags_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
	unset: c.bool,
) -> Command_Status {
	filter := filter_argument(argc, argv)
	items: ^util.List
	if util.str_is_empty(filter) {
		items = rz_core_reg_flags_candidates(core, reg)
	} else {
		items = filter_registers(reg, filter)
		if items == nil {
			report_unknown_register(filter)
		}
	}
	if items == nil {
		return .Error
	}
	defer util.rz_list_free(items)

	node := regs.first_node(items)
	if unset {
		for item in regs.next_value(&node, ^regs.Item) {
			cons.rz_cons_printf(core.cons, "f- %s\n", item.name)
		}
		return .Ok
	}
	cons.rz_cons_strcat(core.cons, "fss+ " + FLAGS_SPACE_REGISTERS + "\n")
	if !read_listed_registers(core, sync, items) {
		return .Error
	}
	for item in regs.next_value(&node, ^regs.Item) {
		cons.rz_cons_printf(core.cons, "f+ %s @ 0x%llx\n", item.name, regs.rz_reg_get_value(reg, item))
	}
	cons.rz_cons_strcat(core.cons, "fss-\n")
	return .Ok
}

rz_regs_diff_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !read_registers(core, sync, .Any) {
		return .Error
	}
	rz_core_reg_print_diff(reg, reg.all, core.cons)
	return .Ok
}

// Shows the values before the last step. They are not read from the program, which would overwrite
// them.
rz_regs_prev_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	regs.rz_reg_arena_swap(reg, 0)
	defer regs.rz_reg_arena_swap(reg, 0)
	return show_registers(core, reg, nil, filter_argument(argc, argv), state)
}
