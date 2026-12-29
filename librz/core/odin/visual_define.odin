// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode which defines what is at the cursor: data, code, strings, names and functions.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", rodata)
define_lines := [?]cstring {
	"",
	"[Vd]- Define current block as:",
	" $    define flag size",
	" 1    edit bits",
	" a    assembly",
	" b    as byte (1 byte)",
	" B    define half word (16 bit, 2 byte size)",
	" c    as code (unset any data / string / format) in here",
	" C    define flag color (fc)",
	" d    set as data",
	" e    end of function",
	" f    analyze function",
	" F    format",
	" h    define hint (for half-word, see 'B')",
	" i    (ahi) immediate base (b(in), o(ct), d(ec), h(ex), s(tr))",
	" I    (ahi1) immediate base (b(in), o(ct), d(ec), h(ex), s(tr))",
	" j    merge down (join this and next functions)",
	" k    merge up (join this and previous function)",
	" h    define analysis hint",
	" m    manpage for current call",
	" n    rename flag used at cursor",
	" N    edit function signature (afs!)",
	" o    opcode string",
	" r    rename function",
	" R    find references /r",
	" s    set string",
	" S    set strings in current block",
	" t    set opcode type via aht hints (call, nop, jump, ...)",
	" u    undefine metadata here",
	" v    rename variable at offset that matches some hex digits",
	" x    find xrefs to current address (./r)",
	" w    set as 32bit word",
	" W    set as 64bit word",
	" q    quit menu",
	" z    zone flag",
}

@(private = "file", rodata)
hint_lines := [?]cstring{"[dh]- Define analysis hint:", " b [16,32,64]     set bits hint"}

// The rows which the menu needs below the first ones of the screen
@(private = "file")
MENU_ROWS :: 19

// The distance to the next address if a definition is repeated and has no size
@(private = "file")
DEFAULT_SIZE :: 4

@(private = "file")
Definition :: struct {
	core:        ^Core,
	addr:        u64,
	// The number of selected bytes, or the block size without a selection
	size:        int,
	// Whether two ends of the selection are set
	has_range:   bool,
	// The number which the user typed, negative if there is none
	repetitions: c.int,
}

@(private = "file")
print_menu_lines :: proc "contextless" (core: ^Core, lines: []cstring) {
	for line in lines {
		cons.rz_cons_fill_line(core.cons)
		cons.rz_cons_printf(core.cons, "\r%s\n", line)
	}
	cons.rz_cons_flush(core.cons)
}

// The bytes of the current block from the address on.
@(private = "file")
block_at :: proc "contextless" (core: ^Core, addr: u64) -> []u8 {
	offset := addr - core.offset
	return loaded_block(core)[offset:core.blocksize] if offset < u64(core.blocksize) else nil
}

@(private = "file")
selected_bytes :: proc "contextless" (definition: Definition) -> []u8 {
	data := block_at(definition.core, definition.addr)
	return data[:min(len(data), definition.size)]
}

@(private = "file")
define_data :: proc "contextless" (definition: ^Definition, item_size: int) -> int {
	core := definition.core
	if definition.size != int(core.blocksize) {
		definition.repetitions = c.int(definition.size / item_size)
	}
	arch.rz_meta_del(core.analysis, .Any, definition.addr, u64(core.blocksize))
	count := 1 if definition.repetitions < 0 else int(definition.repetitions)
	for i in 0 ..< count {
		arch.rz_meta_set(core.analysis, .Data, definition.addr + u64(i * item_size), u64(item_size), "")
	}
	return item_size
}

// Marks the string at the address, which begins with the first of the bytes, and creates a flag for it. It is wide if
// every character is followed by a zero. The size, which is returned, includes the terminator, or it is the one of all
// bytes if is_whole.
@(private = "file")
define_string :: proc "contextless" (core: ^Core, addr: u64, data: []u8, is_whole: bool) -> int {
	step := 1
	if len(data) >= 4 && data[0] != 0 && data[1] == 0 && data[2] != 0 && data[3] == 0 {
		step = 2
	}
	count := 0
	for (count + 1) * step <= len(data) && data[count * step] != 0 && (step == 1 || data[count * step + 1] == 0) {
		count += 1
	}
	PREFIX :: "str."
	// The filter can need more space than the text
	name_size := count + len(PREFIX) + 11
	name := ([^]u8)(util.calloc(1, c.size_t(name_size)))
	if name == nil {
		return 0
	}
	defer util.free(name)
	copy(name[:name_size], PREFIX)
	for i in 0 ..< count {
		name[len(PREFIX) + i] = data[i * step]
	}
	size := len(data) if is_whole else min((count + 1) * step, len(data))
	arch.rz_meta_set(core.analysis, .String, addr, u64(size), cstring(name[len(PREFIX):]))
	util.rz_name_filter(name, c.int(name_size), true)
	flag.rz_flag_set(core.flags, cstring(name), addr, u32(size))
	return size
}

@(private = "file")
define_strings :: proc "contextless" (definition: Definition) -> int {
	data := selected_bytes(definition)
	size := 0
	for size < len(data) && data[size] != 0 {
		string_size := define_string(definition.core, definition.addr + u64(size), data[size:], false)
		if string_size < 1 {
			break
		}
		size += string_size
	}
	return size
}

@(private = "file")
define_range :: proc "contextless" (definition: Definition, type: arch.Analysis_Meta_Type) {
	size := u64(definition.size)
	arch.rz_meta_del(definition.core.analysis, .Any, definition.addr, size)
	arch.rz_meta_set(definition.core.analysis, type, definition.addr, size, "")
}

@(private = "file")
define_format :: proc "contextless" (definition: Definition) {
	core := definition.core
	format: [123]u8
	cons.rz_cons_show_cursor(core.cons, 1)
	rz_core_cmd0(core, "pf?")
	cons.rz_cons_flush(core.cons)
	if read_menu_line(core, "format: ", format[:]) > 0 {
		rz_core_cmdf(core, "Cf 0 %s @ 0x%08llx", cstring(raw_data(&format)), definition.addr)
		end_menu_prompt(core)
	}
}

// Asks for the argument of a command, whose format takes it and the address.
@(private = "file")
define_with_command :: proc "contextless" (definition: Definition, prompt, format: cstring) {
	text: [128]u8
	cons.rz_cons_show_cursor(definition.core.cons, 1)
	if read_menu_line(definition.core, prompt, text[:]) > 0 {
		rz_core_cmdf(definition.core, format, cstring(raw_data(&text)), definition.addr)
	}
}

@(private = "file")
define_immediate_base :: proc "contextless" (definition: Definition) {
	core := definition.core
	text: [128]u8
	cons.rz_cons_show_cursor(core.cons, 1)
	if read_menu_line(core, "immbase: ", text[:]) > 0 {
		base := util.rz_num_base_of_string(core.num, cstring(raw_data(&text)))
		arch.rz_analysis_hint_set_immbase(core.analysis, definition.addr, c.int(base))
	}
}

@(private = "file")
define_bits_hint :: proc "contextless" (core: ^Core) {
	print_menu_lines(core, hint_lines[:])
	text: [64]u8
	if read_menu_line(core, "analysis hint: ", text[:]) <= 0 || text[0] != 'b' {
		return
	}
	bits := libc.atoi(cstring(raw_data(text[1:])))
	switch bits {
	case 8, 16, 32, 64:
		arch.rz_analysis_hint_set_bits(core.analysis, core.offset, bits)
	}
}

// Shows the manual page of the function which the instruction calls.
@(private = "file")
show_manual :: proc "contextless" (definition: Definition) {
	core := definition.core
	defer cons.rz_cons_any_key(core.cons, nil)
	op := rz_core_analysis_op(core, definition.addr, arch.OP_MASK_BASIC)
	if op == nil {
		return
	}
	item := flag.rz_flag_get_i(core.flags, op.jump) if op.jump != max(u64) else nil
	arch.rz_analysis_op_free(op)
	dot := util.rz_str_lchr(item.name, '.') if item != nil else nil
	if dot == nil {
		return
	}
	page := util.rz_str_dup(cstring(([^]u8)(dot)[1:]))
	defer util.free(rawptr(page))
	if suffix := util.strstr(page, "INODE"); suffix != nil {
		([^]u8)(suffix)[0] = 0
	}
	cons.rz_cons_clear(core.cons)
	cons.rz_cons_flush(core.cons)
	util.rz_sys_cmdf("man %s", page)
}

@(private = "file")
rename_variable_at_cursor :: proc "contextless" (core: ^Core, variable: ^arch.Analysis_Var) {
	message := util.rz_str_newf("New variable name for '%s': ", variable.name)
	defer util.free(rawptr(message))
	name := cons.rz_cons_input(core.cons, message)
	defer util.free(rawptr(name))
	if !util.str_is_empty(name) {
		arch.rz_analysis_var_rename(variable, name, true)
	}
}

// Renames the function or the flag at the address, or creates a flag.
@(private = "file")
rename_target :: proc "contextless" (core: ^Core, addr: u64) {
	function := arch.rz_analysis_get_function_at(core.analysis, addr)
	item := flag.rz_flag_get_i(core.flags, addr)
	message: cstring
	switch {
	case function != nil:
		message = util.rz_str_newf("Rename function %s to: ", function.name)
	case item != nil:
		message = util.rz_str_newf("Rename flag %s to: ", item.name)
	case:
		message = util.rz_str_newf("Create flag at 0x%llx named: ", addr)
	}
	name := cons.rz_cons_input(core.cons, message)
	util.free(rawptr(message))
	defer util.free(rawptr(name))
	switch {
	case function != nil:
		rz_core_analysis_function_rename(core, addr, name)
	case item != nil:
		flag.rz_flag_rename(core.flags, item, name)
	case:
		flag.rz_flag_set(core.flags, name, addr, 1)
	}
}

// Renames the variable which the instruction uses, or else its target.
@(private = "file")
rename_used_name :: proc "contextless" (definition: Definition) {
	core := definition.core
	data := block_at(core, definition.addr)
	mode := visual_of(core).print_mode
	if len(data) == 0 || (mode != .Disassembly && mode != .Debug) {
		return
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	arch.rz_analysis_op(
		core.analysis,
		&op,
		definition.addr,
		raw_data(data),
		u64(min(len(data), 32)),
		arch.OP_MASK_BASIC,
	)
	target := op.jump if op.jump != max(u64) else u64(op.ptr)
	if variable := arch.rz_analysis_get_used_function_var(core.analysis, op.addr); variable != nil {
		rename_variable_at_cursor(core, variable)
	} else if target != max(u64) {
		rename_target(core, target)
	}
}

@(private = "file")
define_flag_color :: proc "contextless" (core: ^Core, item: ^flag.Flag_Item) {
	text: [128]u8
	cons.rz_cons_show_cursor(core.cons, 1)
	cons.rz_cons_flush(core.cons)
	if read_menu_line(core, "color: ", text[:]) > 0 {
		flag.rz_flag_item_set_color(item, cstring(raw_data(&text)))
		end_menu_prompt(core)
	}
}

@(private = "file")
define_flag_size :: proc "contextless" (core: ^Core, item: ^flag.Flag_Item) {
	text: [128]u8
	cons.rz_cons_printf(core.cons, "Current flag size is: %lld\n", item.size)
	cons.rz_cons_show_cursor(core.cons, 1)
	cons.rz_cons_flush(core.cons)
	if read_menu_line(core, "new size: ", text[:]) > 0 {
		item.size = evaluate(core, cstring(raw_data(&text)))
		end_menu_prompt(core)
	}
}

@(private = "file")
change_flag :: proc "contextless" (
	definition: Definition,
	change: proc "contextless" (core: ^Core, item: ^flag.Flag_Item),
) {
	core := definition.core
	item := flag.rz_flag_get_i(core.flags, definition.addr)
	if item == nil {
		libc.fprintf(libc.stderr, "Sorry. No flag here\n")
		cons.rz_cons_any_key(core.cons, nil)
		return
	}
	change(core, item)
}

// Lets the function end after the instruction.
@(private = "file")
end_function :: proc "contextless" (definition: Definition) {
	core := definition.core
	function := arch.rz_analysis_get_fcn_in(core.analysis, definition.addr, 0)
	if function == nil {
		function = arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	}
	data := block_at(core, definition.addr)
	if function == nil || len(data) == 0 {
		return
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	size := arch.rz_analysis_op(
		core.analysis,
		&op,
		definition.addr,
		raw_data(data),
		u64(len(data)),
		arch.OP_MASK_BASIC,
	)
	if size > 0 {
		end := definition.addr + u64(op.size)
		arch.rz_analysis_function_resize(function, c.int(end - function.addr))
	}
}

// A function in which the current offset is ends there.
@(private = "file")
define_function :: proc "contextless" (definition: Definition) {
	core := definition.core
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function != nil {
		arch.rz_analysis_function_resize(function, c.int(core.offset - function.addr))
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	rz_core_analysis_function_add(core, nil, definition.addr, false)
	util.rz_interrupt_break_pop(core.intr)
}

// Of the next 16 instructions at addresses which end with the digits, returns the first one which uses a variable.
@(private = "file")
find_variable_near :: proc "contextless" (core: ^Core, addr, last_digits: u64) -> ^arch.Analysis_Var {
	distance := u64(0x10)
	for rest := last_digits >> 4; rest > 0; rest >>= 4 {
		distance <<= 4
	}
	mask := distance - 1
	start := (addr & ~mask) ~ last_digits
	if addr & mask > last_digits {
		start = start - distance if start > distance else last_digits
	}
	for try := start; try < start + distance * 16; try += distance {
		op := rz_core_analysis_op(core, try, arch.OP_MASK_ALL)
		if op == nil {
			break
		}
		variable := arch.rz_analysis_get_used_function_var(core.analysis, op.addr)
		arch.rz_analysis_op_free(op)
		if variable != nil {
			return variable
		}
	}
	return nil
}

@(private = "file")
rename_variable_near :: proc "contextless" (definition: Definition) {
	core := definition.core
	text := cons.rz_cons_input(core.cons, "Last hexadecimal digits of instruction: ")
	defer util.free(rawptr(text))
	end: [^]u8
	digits := libc.strtoull(text, &end, 16) if text != nil else 0
	if text == nil || end == ([^]u8)(text) {
		libc.fprintf(libc.stderr, "Invalid numeric input\n")
		cons.rz_cons_any_key(core.cons, nil)
		return
	}
	if variable := find_variable_near(core, definition.addr, u64(digits)); variable != nil {
		rename_variable_at_cursor(core, variable)
	} else {
		libc.fprintf(libc.stderr, "Cannot find instruction with a variable\n")
		cons.rz_cons_any_key(core.cons, nil)
	}
}

// Returns the size of the definition.
@(private = "file")
define_as :: proc "contextless" (definition: ^Definition, key: c.int) -> int {
	core := definition.core
	addr := definition.addr
	switch key {
	case 'N':
		rz_core_analysis_function_signature_editor(core, addr)
	case 'F':
		define_format(definition^)
	case '1':
		rz_core_visual_bit_editor(core)
	case 't':
		define_with_command(definition^, "type: ", "aht %s @ 0x%llx")
	case 'o':
		define_with_command(definition^, "opstr: ", "aho %s @ 0x%llx")
	case 'I':
		define_with_command(definition^, "immbase: ", "ahi1 %s @ 0x%llx")
	case 'i':
		define_immediate_base(definition^)
	case 'x':
		rz_core_cmd0(core, "/r $$")
	case 'a':
		rz_core_visual_asm(core, addr)
	case 'b':
		return define_data(definition, 1)
	case 'B':
		return define_data(definition, 2)
	case 'w':
		return define_data(definition, 4)
	case 'W':
		return define_data(definition, 8)
	case 'm':
		show_manual(definition^)
	case 'n':
		rename_used_name(definition^)
	case 'C':
		change_flag(definition^, define_flag_color)
	case '$':
		change_flag(definition^, define_flag_size)
	case 'e':
		end_function(definition^)
	case 'j':
		rz_core_analysis_fcn_merge(core, addr, evaluate(core, "$$+$F"))
	case 'k':
		libc.fprintf(libc.stderr, "TODO: merge up\n")
		cons.rz_cons_any_key(core.cons, nil)
	case 'h':
		define_bits_hint(core)
	case 'r':
		rz_core_cmdf(core, "%%i new function name;afn `yp` @ 0x%08llx", addr)
	case 'z':
		rz_core_cmdf(core, "%%i zone name;fz `yp` @ 0x%08llx", addr)
	case 'R':
		libc.fprintf(libc.stderr, "Finding references to 0x%08llx ...\n", addr)
		rz_core_cmdf(core, "./r 0x%08llx @ $S", addr)
	case 'S':
		return define_strings(definition^)
	case 's':
		data := selected_bytes(definition^)
		return define_string(core, addr, data, definition.has_range) if len(data) > 0 else 0
	case 'd':
		define_range(definition^, .Data)
	case 'c':
		define_range(definition^, .Code)
	case 'u':
		rz_core_analysis_undefine(core, addr)
	case 'f':
		define_function(definition^)
	case 'v':
		rename_variable_near(definition^)
	}
	return DEFAULT_SIZE
}

@(private = "file")
definition_at_cursor :: proc "contextless" (core: ^Core) -> Definition {
	definition := Definition {
		core        = core,
		addr        = core.offset,
		size        = int(core.blocksize),
		has_range   = core.print.ocur != -1,
		repetitions = -1,
	}
	if !core.print.cur_enabled {
		return definition
	}
	cursor := core.print.cur
	if definition.has_range {
		definition.size = int(abs(cursor - core.print.ocur)) + 1
		cursor = min(cursor, core.print.ocur)
	}
	definition.addr += u64(cursor)
	return definition
}

// Reads the next key, from the arguments as long as there are any. Digits before it are the number of repetitions.
@(private = "file")
read_definition_key :: proc "contextless" (definition: ^Definition, arguments: cstring) -> c.int {
	core := definition.core
	rest := ([^]u8)(arguments)
	for {
		key: c.int
		if rest[0] != 0 {
			key = c.int(rest[0])
			rest = rest[1:]
		} else {
			key = cons.rz_cons_arrow_to_hjkl(core.cons, cons.rz_cons_readchar(core.cons))
		}
		if key < '0' || key > '9' || key == '1' {
			return key
		}
		count := max(int(definition.repetitions), 0) * 10 + int(key - '0')
		if count <= int(max(c.int)) {
			definition.repetitions = c.int(count)
		}
	}
}

// Repeats the definition behind the last one as often as the distance says.
rz_core_visual_define :: proc "contextless" (core: ^Core, arguments: cstring, distance: c.int) {
	definition := definition_at_cursor(core)
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	if rows < MENU_ROWS {
		cons.rz_cons_clear00(core.cons)
	} else {
		cons.rz_cons_gotoxy(core.cons, 0, 3)
	}
	print_menu_lines(core, define_lines[:])
	key := read_definition_key(&definition, arguments)
	size := define_as(&definition, key)
	for _ in 0 ..< distance {
		definition.addr += u64(size)
		size = define_as(&definition, key)
	}
}
