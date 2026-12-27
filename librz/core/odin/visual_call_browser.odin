// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The browser of the visual mode for calls between functions: the selected function is in the middle, its callers are on
// the left and the functions which it calls on the right.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
HELP ::
	"vbg: Visual Browser (Code) Graph:\n\n" +
	" jkJK  - scroll up/down\n" +
	" hl    - move to the left/right panel\n" +
	" q     - quit this visual mode\n" +
	" _     - enter the hud\n" +
	" .     - go back to the initial function list view\n" +
	" :     - enter command\n"

Print_Item_Callback :: proc "c" (user, item: rawptr, is_selected: c.bool) -> cstring

// Joins the lines which the callback returns for the entries, at most rows with the current one in the middle.
@(export)
rz_str_widget_list :: proc "c" (
	user: rawptr,
	list: ^util.List,
	rows, current: c.int,
	print_item: Print_Item_Callback,
) -> [^]u8 {
	output := util.rz_strbuf_new("")
	first := max(current - rows / 2, 0)
	node := list.head if list != nil else nil
	for i := c.int(0); node != nil && rows >= 0 && i < first + max(rows, 1); i += 1 {
		if i >= first {
			line := print_item(user, node.val, current == i)
			if line != nil {
				util.rz_strbuf_append(output, line)
				util.free(rawptr(line))
			}
		}
		node = node.next
	}
	return util.rz_strbuf_drain(output)
}

// Owns the name: commands of the user can rename and delete functions and flags.
@(private = "file")
Call_Item :: struct {
	addr:          u64,
	name:          cstring,
	// Whether the address is in a function, and where it starts
	is_function:   bool,
	function_addr: u64,
}

@(private = "file")
Call_Order :: enum {
	Address,
	Name,
}

@(private = "file")
Call_Browser :: struct {
	core:           ^Core,
	// The last selected entry
	addr:           u64,
	is_function:    bool,
	function_addr:  u64,
	selected:       int,
	order:          Call_Order,
	// Of ^Call_Item
	callers:        ^util.List,
	functions:      ^util.List,
	called:         ^util.List,
}

@(private = "file")
free_call_item :: proc "c" (value: rawptr) {
	item := (^Call_Item)(value)
	util.free(rawptr(item.name))
	util.free(item)
}

@(private = "file")
append_call_item :: proc "contextless" (
	core: ^Core,
	list: ^util.List,
	addr: u64,
	function: ^arch.Analysis_Function,
) {
	item := new_zeroed(Call_Item)
	if item == nil {
		return
	}
	item.addr = addr
	if function != nil {
		item.name = util.rz_str_dup(function.name)
		item.is_function = true
		item.function_addr = function.addr
	} else if found := flag.rz_flag_get_at(core.flags, addr, false); found != nil {
		item.name = util.rz_str_dup(found.name)
	}
	util.rz_list_append(list, item)
}

@(private = "file")
print_call_item :: proc "c" (_, value: rawptr, is_selected: c.bool) -> cstring {
	item := (^Call_Item)(value)
	marker := c.int('>' if is_selected else ' ')
	if !util.str_is_empty(item.name) {
		return util.rz_str_newf("%c %s\n", marker, item.name)
	}
	return util.rz_str_newf("%c 0x%08llx\n", marker, item.addr)
}

@(private = "file")
compare_call_addresses :: proc "c" (a, b, _: rawptr) -> c.int {
	first, second := (^Call_Item)(a).addr, (^Call_Item)(b).addr
	return c.int(first > second) - c.int(first < second)
}

@(private = "file")
compare_call_names :: proc "c" (a, b, _: rawptr) -> c.int {
	first, second := (^Call_Item)(a).name, (^Call_Item)(b).name
	if first == nil || second == nil {
		return 0
	}
	return util.strcmp(first, second)
}

@(private = "file")
sort_call_items :: proc "contextless" (browser: ^Call_Browser, list: ^util.List) {
	util.rz_list_sort(list, compare_call_addresses if browser.order == .Address else compare_call_names, nil)
}

@(private = "file")
find_callers :: proc "contextless" (core: ^Core, addr: u64) -> ^util.List {
	result := util.rz_list_newf(free_call_item)
	xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, addr)
	defer util.rz_list_free(xrefs)
	node := xrefs.head if xrefs != nil else nil
	for xref in next_list_value(&node, ^arch.Xref) {
		if xref.type == .Call {
			append_call_item(core, result, xref.from, arch.rz_analysis_get_fcn_in(core.analysis, xref.from, 0))
		}
	}
	return result
}

@(private = "file")
find_called :: proc "contextless" (core: ^Core, addr: u64) -> ^util.List {
	result := util.rz_list_newf(free_call_item)
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, 0)
	if function == nil {
		return result
	}
	xrefs := arch.rz_analysis_function_get_xrefs_from(function)
	defer util.rz_list_free(xrefs)
	node := xrefs.head if xrefs != nil else nil
	for xref in next_list_value(&node, ^arch.Xref) {
		if xref.type == .Call {
			append_call_item(core, result, xref.to, arch.rz_analysis_get_fcn_in(core.analysis, xref.to, 0))
		}
	}
	return result
}

@(private = "file")
select_last_address :: proc "contextless" (browser: ^Call_Browser) {
	addr := browser.function_addr if browser.is_function else browser.addr
	node := browser.functions.head
	index := 0
	for item in next_list_value(&node, ^Call_Item) {
		if item.addr == addr {
			browser.selected = index
		}
		index += 1
	}
}

// Shows all functions and selects the one at the current offset.
@(private = "file")
show_all_functions :: proc "contextless" (browser: ^Call_Browser) {
	core := browser.core
	browser.addr = core.offset
	browser.is_function = arch.rz_analysis_get_function_at(core.analysis, core.offset) != nil
	browser.function_addr = core.offset if browser.is_function else 0

	util.rz_list_free(browser.functions)
	browser.functions = util.rz_list_newf(free_call_item)
	functions := arch.rz_analysis_function_list(core.analysis)
	node := functions.head if functions != nil else nil
	for function in next_list_value(&node, ^arch.Analysis_Function) {
		append_call_item(core, browser.functions, function.addr, function)
	}
	sort_call_items(browser, browser.functions)
	select_last_address(browser)
}

// Finds the callers and the called functions of the selected entry.
@(private = "file")
update_neighbours :: proc "contextless" (browser: ^Call_Browser) {
	core := browser.core
	count := list_length(browser.functions)
	browser.selected = clamp(browser.selected, 0, max(count - 1, 0))
	util.rz_list_free(browser.callers)
	util.rz_list_free(browser.called)
	if count == 0 {
		browser.callers = util.rz_list_newf(free_call_item)
		browser.called = util.rz_list_newf(free_call_item)
		return
	}
	item := (^Call_Item)(util.rz_list_get_n(browser.functions, u32(browser.selected)))
	browser.addr = item.addr
	browser.is_function = item.is_function
	browser.function_addr = item.function_addr
	browser.callers = find_callers(core, item.function_addr if item.is_function else item.addr)
	if item.is_function {
		browser.called = find_called(core, item.function_addr)
	} else {
		browser.called = util.rz_list_newf(free_call_item)
	}
	sort_call_items(browser, browser.callers)
	sort_call_items(browser, browser.called)
}

@(private = "file")
toggle_order :: proc "contextless" (browser: ^Call_Browser) {
	browser.order = .Name if browser.order == .Address else .Address
	for list in ([?]^util.List{browser.functions, browser.called, browser.callers}) {
		sort_call_items(browser, list)
	}
	select_last_address(browser)
}

// Moves the callers or the called functions to the middle.
@(private = "file")
enter_neighbours :: proc "contextless" (browser: ^Call_Browser, list: ^^util.List) {
	if list_is_empty(list^) {
		return
	}
	util.rz_list_free(browser.functions)
	browser.functions = list^
	list^ = nil
	browser.selected = 0
	update_neighbours(browser)
}

@(private = "file")
print_column :: proc "contextless" (core: ^Core, list: ^util.List, selected: int, x, width, height: c.int) {
	text := rz_str_widget_list(core, list, height, c.int(selected), print_call_item)
	cons.rz_cons_strcat_at(core.cons, cstring(text), x, 2, width, height)
	util.free(text)
}

// The disassembly at the address and its strings. The caller frees it.
@(private = "file")
describe_code :: proc "contextless" (core: ^Core, addr: u64) -> [^]u8 {
	hold := config.rz_config_hold_new(core.config)
	if hold == nil {
		return nil
	}
	config.rz_config_hold_var(hold, cstring("asm.flags"), cstring(nil))
	config.rz_config_set_i(core.config, "asm.flags", 0)
	code := rz_core_print_cons_disassembly(core, addr, 32, 0)
	config.rz_config_hold_restore_and_free(hold)

	offset := core.offset
	rz_core_seek(core, addr, true)
	texts := rz_core_print_disasm_strings(core, .Bytes, 256, nil)
	defer util.free(texts)
	rz_core_seek(core, offset, true)
	return util.rz_str_append(([^]u8)(code), cstring(texts))
}

@(private = "file")
draw_call_browser :: proc "contextless" (browser: ^Call_Browser) {
	core := browser.core
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	width, height, x := columns / 4, rows / 2, columns / 3
	cons.rz_cons_clear00(core.cons)
	title := util.rz_str_newf(
		"[rz-visual-browser] addr=0x%08llx faddr=0x%08llx",
		browser.addr,
		browser.function_addr,
	)
	if title != nil {
		cons.rz_cons_strcat_at(core.cons, title, 0, 0, columns - 1, 2)
		util.free(rawptr(title))
	}
	print_column(core, browser.callers, 0, 0, width, height)
	print_column(core, browser.functions, browser.selected, x, width * 2, height)
	print_column(core, browser.called, 0, x * 2, width, height)
	code := describe_code(core, browser.addr)
	y := height + 2
	cons.rz_cons_strcat_at(core.cons, cstring(code), 10, i8(y), columns, rows - y)
	util.free(code)
	cons.rz_cons_flush(core.cons)
}

@(private = "file")
ask_for_highlight :: proc "contextless" (core: ^Core) {
	word: [1024]u8
	begin_menu_prompt(core)
	if read_menu_line(core, ":> ", word[:]) < 0 {
		word[0] = 0
	}
	cons.rz_cons_highlight(core.cons, cstring(raw_data(&word)))
	end_menu_prompt(core)
	cons.rz_cons_clear(core.cons)
}

// Returns whether the browser goes on.
@(private = "file")
handle_browser_key :: proc "contextless" (browser: ^Call_Browser, key: c.int) -> bool {
	core := browser.core
	switch key {
	case 'h':
		enter_neighbours(browser, &browser.callers)
	case 'l':
		enter_neighbours(browser, &browser.called)
	case 'j', 'k', 'J', 'K':
		move_menu_selection(&browser.selected, key, 10)
		update_neighbours(browser)
	case '.':
		show_all_functions(browser)
	case '\t', ' ', '\r', '\n':
		// The list can be shorter than the selected index after commands and the key .
		item := (^Call_Item)(util.rz_list_get_n(browser.functions, u32(browser.selected)))
		if item != nil {
			rz_core_seek(core, item.addr, true)
			return false
		}
	case '_', 'r':
		if key == '_' {
			rz_core_visual_hudstuff(core)
		}
		show_all_functions(browser)
		update_neighbours(browser)
	case '?':
		show_menu_help(core, HELP)
	case '/':
		ask_for_highlight(core)
	case ':':
		run_menu_command(core, .Unlogged)
	case '!':
		toggle_order(browser)
	}
	return true
}

// Returns false if q ended the browser.
rz_core_visual_view_graph :: proc "contextless" (core: ^Core) -> c.int {
	browser := Call_Browser {
		core  = core,
		order = .Name,
	}
	show_all_functions(&browser)
	update_neighbours(&browser)
	defer {
		util.rz_list_free(browser.functions)
		util.rz_list_free(browser.callers)
		util.rz_list_free(browser.called)
	}
	if function := arch.rz_analysis_get_fcn_in(core.analysis, browser.addr, 0); function != nil {
		browser.addr = function.addr
		browser.is_function = true
		browser.function_addr = function.addr
	}
	for {
		draw_call_browser(&browser)
		key := read_menu_key(core) or_break
		if key == 'q' {
			return 0
		}
		if !handle_browser_key(&browser, key) {
			break
		}
	}
	return 1
}
