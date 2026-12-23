// SPDX-FileCopyrightText: 2008-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_cons_is_interactive :: proc(cons: ^Cons) -> c.bool ---
	rz_cons_get_size :: proc(cons: ^Cons, rows: ^c.int) -> c.int ---
	rz_cons_printf :: proc(cons: ^Cons, format: cstring, #c_vararg args: ..any) -> c.int ---
	rz_cons_println :: proc(cons: ^Cons, text: cstring) ---
	rz_cons_gotoxy :: proc(cons: ^Cons, x, y: c.int) ---
	rz_cons_show_cursor :: proc(cons: ^Cons, cursor: c.int) ---
	rz_cons_enable_mouse :: proc(cons: ^Cons, enable: c.bool) -> c.bool ---
	rz_cons_set_raw :: proc(cons: ^Cons, raw: c.bool) ---
	rz_cons_clear :: proc(cons: ^Cons) ---
	rz_cons_flush :: proc(cons: ^Cons) ---
	rz_cons_visual_flush :: proc(cons: ^Cons) ---
	rz_cons_any_key :: proc(cons: ^Cons, message: cstring) -> c.int ---
}

// Longer filters are cut, and matches behind this size are not marked.
@(private = "file")
HUD_BUFFER_SIZE :: 512

@(private = "file")
Match_Mask :: [HUD_BUFFER_SIZE]bool

// Show the lines of a file in the HUD.
@(export)
rz_cons_hud_file :: proc "c" (cons: ^Cons, path: cstring) -> cstring {
	text := util.rz_file_slurp(path, nil)
	if text == nil {
		return nil
	}
	selected := rz_cons_hud_string(cons, cstring(text))
	util.free(text)
	return selected
}

// Show the lines of a text in the HUD, except for empty ones and those which
// start with a #.
@(export)
rz_cons_hud_string :: proc "c" (cons: ^Cons, text: cstring) -> cstring {
	if !rz_cons_is_interactive(cons) {
		print_error_text("Hud mode requires scr.interactive=true.\n")
		return nil
	}
	copy := ([^]u8)(util.rz_str_dup(text))
	if copy == nil {
		return nil
	}
	util.rz_str_replace_ch(copy, '\r', 0, true)
	util.rz_str_replace_ch(copy, '\t', 0, true)
	list := util.rz_list_newf(util.free)
	if list == nil {
		util.free(copy)
		return nil
	}
	rest := string(cstring(copy))
	for len(rest) > 0 {
		length := 0
		for length < len(rest) && rest[length] != '\n' {
			length += 1
		}
		if length > 0 && rest[0] != '#' {
			util.rz_list_append(list, rawptr(util.rz_str_ndup(raw_data(rest), length)))
		}
		rest = rest[min(length + 1, len(rest)):]
	}
	util.free(copy)
	selected := rz_cons_hud(cons, list, nil)
	util.rz_list_free(list)
	return selected
}

// Whether all words of filter, which are separated by spaces, are found in entry
// in any order. The mask marks the bytes of entry which match.
@(private = "file")
match_entry :: proc "contextless" (entry: cstring, filter: string, mask: ^Match_Mask) -> bool {
	plain := ([^]u8)(util.rz_str_dup(entry))
	defer util.free(plain)
	// The offsets in entry of the bytes which are left without colors.
	positions: [^]c.int
	util.rz_str_ansi_filter(plain, nil, (^[^]c.int)(rawptr(&positions)), -1)
	defer util.free(positions)

	for start := 0; start < len(filter); {
		end := start
		for end < len(filter) && filter[end] != ' ' {
			end += 1
		}
		if end > start && !match_word(plain, positions, filter[start:end], mask) {
			return false
		}
		start = end + 1
	}
	return true
}

@(private = "file")
match_word :: proc "contextless" (text: [^]u8, positions: [^]c.int, word: string, mask: ^Match_Mask) -> bool {
	needle: [HUD_BUFFER_SIZE]u8 = ---
	copy(needle[:], word)
	needle[len(word)] = 0
	rest := text
	for {
		found := util.rz_str_casestr(cstring(rest), cstring(raw_data(&needle)))
		if found == nil {
			return rest != text
		}
		index := int(uintptr(rawptr(found)) - uintptr(text))
		end := min(int(positions[index + len(word)]), HUD_BUFFER_SIZE)
		for position := int(positions[index]); position < end; {
			mask[position] = true
			index += 1
			position = int(positions[index])
		}
		// The search goes on in steps of the word. The steps before the match
		// would find it again.
		rest = rest[(int(uintptr(rawptr(found)) - uintptr(rest)) / len(word) + 1) * len(word):]
	}
}

@(private = "file")
append_part :: proc "contextless" (output: ^util.String_Buffer, part: string, is_match: bool) {
	util.rz_strbuf_append(output, ANSI_GREEN if is_match else ANSI_RESET)
	util.rz_strbuf_append_n(output, raw_data(part), c.size_t(len(part)))
}

// The entry with colored matches, or with matches in upper case without colors.
@(private = "file")
emphasize :: proc "contextless" (entry: string, mask: ^Match_Mask, has_color: bool, marker: cstring) -> cstring {
	masked_length := min(len(entry), HUD_BUFFER_SIZE)
	if !has_color {
		row := util.rz_str_newf("%s%.*s", marker, c.int(len(entry)), raw_data(entry))
		if row != nil {
			text := ([^]u8)(row)[len(marker):]
			for i in 0 ..< masked_length {
				if mask[i] {
					text[i] = u8(libc.toupper(c.int(text[i])))
				}
			}
		}
		return row
	}
	output: util.String_Buffer
	util.rz_strbuf_init(&output)
	util.rz_strbuf_append(&output, marker)
	start := 0
	is_match := false
	for i in 0 ..< masked_length {
		if mask[i] != is_match {
			append_part(&output, entry[start:i], is_match)
			start = i
			is_match = mask[i]
		}
	}
	append_part(&output, entry[start:], is_match)
	if is_match {
		util.rz_strbuf_append(&output, ANSI_RESET)
	}
	return cstring(util.rz_strbuf_drain_nofree(&output))
}

// Print the entries which match the filter and are on the screen. Returns the
// first one.
@(private = "file")
print_matches :: proc "contextless" (cons: ^Cons, list: ^util.List, filter: string) -> cstring {
	hud := cons.line.hud
	rows: c.int
	rz_cons_get_size(cons, (^c.int)(rawptr(&rows)))
	selected: cstring
	count: c.int
	node := list.head if list != nil else nil
	for ; node != nil; node = node.next {
		entry := cstring(node.val)
		mask: Match_Mask
		if len(filter) > 0 && !match_entry(entry, filter, &mask) {
			continue
		}
		count += 1
		if count == rows + hud.top_entry_n {
			break
		}
		if hud.current_entry_n >= hud.top_entry_n {
			// Behind a tab are the commands, which are not shown.
			text := string(entry)
			for byte, i in transmute([]u8)text {
				if byte == '\t' {
					text = text[:i]
					break
				}
			}
			marker: cstring = " - " if selected == nil else "   "
			if len(filter) == 0 {
				rz_cons_printf(cons, "%s%.*s\n", marker, c.int(len(text)), raw_data(text))
			} else {
				row := emphasize(text, &mask, cons.current.color_mode != 0, marker)
				rz_cons_printf(cons, "%s\n", row)
				util.free(rawptr(row))
			}
			if selected == nil {
				selected = entry
			}
		}
		hud.current_entry_n += 1
	}
	if selected == nil {
		// Remove the previous first entry.
		libc.printf("%s", cstring(CLEAR_LINE))
	}
	return selected
}

@(private = "file")
hud_loop :: proc "contextless" (cons: ^Cons, list: ^util.List, prompt: cstring) -> cstring {
	hud := cons.line.hud
	filter: [HUD_BUFFER_SIZE]u8
	for {
		rz_cons_gotoxy(cons, 0, 0)
		hud.current_entry_n = 0
		hud.top_entry_n = max(hud.top_entry_n, 0)
		if prompt != nil && ([^]u8)(prompt)[0] != 0 {
			rz_cons_printf(cons, ">> %s\n", prompt)
		}
		rz_cons_printf(cons, "%d> %s|\n", hud.top_entry_n, cstring(raw_data(&filter)))
		selected := print_matches(cons, list, string(cstring(raw_data(&filter))))
		rz_cons_visual_flush(cons)
		if rz_line_readline(cons.line) == nil {
			return nil
		}
		util.rz_str_ncpy(raw_data(&filter), cstring(line_bytes(cons.line)), len(filter))
		if hud.activate == 0 {
			hud.top_entry_n = 0
			if hud.current_entry_n < 1 {
				return nil
			}
			if selected != nil {
				return util.rz_str_dup(selected)
			}
		}
	}
}

// Let the user choose one of the strings of list, which are filtered by the
// typed words. The prompt is shown above the filter. Returns a copy of the
// chosen entry, or nil if the user cancels, if there is no more input or if the
// console is not interactive.
@(export)
rz_cons_hud :: proc "c" (cons: ^Cons, list: ^util.List, prompt: cstring) -> cstring {
	if !rz_cons_is_interactive(cons) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"HUD mode requires interactive console (scr.interactive=true).\n",
		)
		return nil
	}
	hud := (^Line_Hud)(util.calloc(1, size_of(Line_Hud)))
	if hud == nil {
		return nil
	}
	line := cons.line
	line.echo = 0
	line.hud = hud
	rz_cons_show_cursor(cons, 0)
	rz_cons_enable_mouse(cons, false)
	rz_cons_clear(cons)
	selected := hud_loop(cons, list, prompt)
	util.free(hud)
	line.hud = nil
	line.echo = 1
	rz_cons_enable_mouse(cons, false)
	rz_cons_show_cursor(cons, 1)
	rz_cons_set_raw(cons, false)
	return selected
}

// Let the user choose a file, and continue in the directories which are chosen.
// Returns the absolute path.
@(export)
rz_cons_hud_path :: proc "c" (cons: ^Cons, path: cstring, dir: c.int) -> cstring {
	trimmed := util.rz_str_trim_head_ro(path) if path != nil else ""
	directory := ([^]u8)(util.rz_str_dup(trimmed if ([^]u8)(trimmed)[0] != 0 else "./"))
	for {
		files := util.rz_sys_dir(cstring(directory))
		if files == nil {
			print_error_text("No files found\n")
			util.free(directory)
			return nil
		}
		selected := rz_cons_hud(cons, files, cstring(directory))
		util.rz_list_free(files)
		if selected == nil {
			util.free(directory)
			return nil
		}
		joined := util.rz_str_newf("%s/%s", cstring(directory), selected)
		util.free(rawptr(selected))
		util.free(directory)
		directory = util.rz_file_abspath(joined)
		util.free(rawptr(joined))
		if !util.rz_file_is_directory(cstring(directory)) {
			return cstring(directory)
		}
	}
}

// Show a message in the middle of the screen until a key is pressed.
@(export)
rz_cons_message :: proc "c" (cons: ^Cons, message: cstring) {
	if !util.precondition(cons != nil && message != nil) {
		return
	}
	rows: c.int
	columns := rz_cons_get_size(cons, (^c.int)(rawptr(&rows)))
	rz_cons_clear(cons)
	rz_cons_gotoxy(cons, (columns - c.int(len(message))) / 2, rows / 2)
	rz_cons_println(cons, message)
	rz_cons_flush(cons)
	rz_cons_gotoxy(cons, 0, rows - 2)
	rz_cons_any_key(cons, nil)
}
