// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The help of commands as text.
package rz_core

import "core:c"
import "core:strings"
import cons "rz:cons/odin"
import util "rz:util/odin"

// A command with this many or more letters after its name shows `?` instead of them, like `w[?]`
// for `w[abc]`.
@(private = "file")
MAX_CHILDREN_SHOWN :: 7

@(private = "file")
MIN_SUMMARY_WIDTH :: 6
@(private = "file")
MAX_ALIGNMENT :: 20

@(private = "file")
Help_Colors :: struct {
	args, input, label, help, reset: cstring,
}

@(private = "file")
Help_Writer :: struct {
	registry:    ^Command_Registry,
	buffer:      ^util.String_Buffer,
	is_colored:  bool,
	colors:      Help_Colors,
	// Columns which the caller puts before each line
	gutter_size: int,
}

@(private = "file")
new_writer :: proc "contextless" (
	registry: ^Command_Registry,
	buffer: ^util.String_Buffer,
	is_colored: bool,
	gutter_size: c.int,
) -> Help_Writer {
	writer := Help_Writer {
		registry    = registry,
		buffer      = buffer,
		is_colored  = is_colored,
		colors      = {"", "", "", "", ""},
		gutter_size = int(gutter_size),
	}
	if registry.has_cons && is_colored {
		palette := &registry.core.cons.current.pal
		writer.colors = {palette.args, palette.input, palette.label, palette.help, palette.reset}
	}
	return writer
}

@(private = "file")
columns_of :: #force_inline proc "contextless" (text: cstring) -> int {
	return int(util.rz_str_utf8_cols(text)) if text != nil else 0
}

// Appends a text and returns its number of columns.
@(private = "file")
append_counted :: proc "contextless" (buffer: ^util.String_Buffer, text: cstring) -> int {
	util.rz_strbuf_append(buffer, text)
	return int(util.rz_str_utf8_cols(text))
}

// The line which starts the entries of a list
@(private = "file")
vertical_line :: proc "contextless" (core: ^Core) -> cstring {
	return cons.RUNE_LINE_VERT + " " if core_option(core, "scr.utf8") else "| "
}

@(private = "file")
count_longer_names :: proc "contextless" (length: int, low, high: ^int) {
	high^ = max(high^, length)
	low^ = min(low^, length)
}

// Comments are only aligned as long as the names have a similar length.
@(private = "file")
aligned_length :: proc "contextless" (low, high: int) -> int {
	return low + MAX_ALIGNMENT if high > low && high - low > MAX_ALIGNMENT else high
}

// The letters which can follow the name of a command, like `[jq?]` or `<abc>`. Returns their count.
@(private = "file")
append_next_letters :: proc "contextless" (buffer: ^util.String_Buffer, descriptor: ^Command_Descriptor) -> int {
	if descriptor.help.options != nil {
		return append_counted(buffer, descriptor.help.options)
	}
	letters: util.String_Buffer
	util.rz_strbuf_init(&letters)
	defer util.rz_strbuf_fini(&letters)
	if command := rz_cmd_desc_get_exec(descriptor); command != nil {
		for entry in MODE_SUFFIXES {
			if includes_mode(output_modes_of(command), entry.mode) {
				util.rz_strbuf_append(&letters, entry.suffix)
			}
		}
	}
	has_other_commands := false
	name := string(descriptor.name)
	for child in children_of(descriptor) {
		child_name := string(child.name)
		if len(child_name) == len(name) + 1 && child_name[:len(name)] == name {
			util.rz_strbuf_append(&letters, cstring(raw_data(child_name)[len(name):]))
		} else if child_name != name {
			has_other_commands = true
		}
	}
	if util.rz_strbuf_is_empty(&letters) || util.rz_strbuf_length(&letters) >= MAX_CHILDREN_SHOWN {
		util.rz_strbuf_set(&letters, "?")
	} else if has_other_commands {
		util.rz_strbuf_append(&letters, "?")
	}
	is_optional := descriptor.n_children == 0 || rz_cmd_desc_has_handler(descriptor)
	util.rz_strbuf_appendf(
		buffer,
		cstring("[%s]") if is_optional else cstring("<%s>"),
		cstring(util.rz_strbuf_get(&letters)),
	)
	return int(util.rz_strbuf_length(&letters)) + 2
}

@(private = "file")
has_next_letters :: proc "contextless" (descriptor: ^Command_Descriptor) -> bool {
	return descriptor.n_children != 0 || descriptor.help.options != nil || has_output_modes(descriptor)
}

// Marks everything in <> in a text.
@(private = "file")
append_with_arguments :: proc "contextless" (writer: ^Help_Writer, text: cstring, reset_color: cstring) {
	args_color := writer.colors.args
	rest := string(text)
	for {
		open := strings.index_byte(rest, '<')
		if open < 0 {
			break
		}
		length := strings.index_byte(rest[open:], '>')
		if length < 0 {
			break
		}
		end := open + length + 1
		util.rz_strbuf_appendf(writer.buffer, "%.*s%s", c.int(open), raw_data(rest), args_color)
		util.rz_strbuf_appendf(writer.buffer, "%.*s%s", c.int(end - open), raw_data(rest)[open:], reset_color)
		rest = rest[end:]
	}
	util.rz_strbuf_append(writer.buffer, cstring(raw_data(rest)))
}

// Appends the comment of an entry, which starts at the column. It is wrapped in a terminal.
@(private = "file")
append_comment :: proc "contextless" (writer: ^Help_Writer, comment: cstring, column: int) {
	if util.str_is_empty(comment) {
		return
	}
	columns := 0
	is_interactive := false
	if writer.registry.has_cons {
		console := writer.registry.core.cons
		columns = int(cons.rz_cons_get_size(console, nil))
		is_interactive = bool(cons.rz_cons_is_interactive(console))
	}
	// The text is not wrapped if there is little space, or none: then the width is unlimited.
	width := columns - column
	if !is_interactive || columns <= 0 || width >= 0 && width <= MIN_SUMMARY_WIDTH {
		util.rz_strbuf_appendf(writer.buffer, "# %s", comment)
		return
	}
	text := util.rz_str_dup(comment)
	defer util.free(rawptr(text))
	lines := util.rz_str_wrap(([^]u8)(text), c.size_t(width - 2))
	defer util.rz_list_free(lines)
	if lines == nil {
		return
	}
	is_first := true
	node := lines.head
	for line in next_list_value(&node, cstring) {
		if is_first {
			util.rz_strbuf_append(writer.buffer, "# ")
		} else {
			util.rz_strbuf_appendf(writer.buffer, "\n%*s", c.int(column + 2), cstring(""))
		}
		is_first = false
		append_with_arguments(writer, line, writer.colors.help)
	}
}

// Appends the arguments of a command, like ` <a> [<b>=1 [<c1> <c2> ...]]`. Returns the length.
append_argument_names :: proc "contextless" (buffer: ^util.String_Buffer, descriptor: ^Command_Descriptor) -> int {
	close :: proc "contextless" (buffer: ^util.String_Buffer, open: ^int) {
		for ; open^ > 0; open^ -= 1 {
			util.rz_strbuf_append(buffer, "]")
		}
	}

	if descriptor.help.args == nil {
		return 0
	}
	start := util.rz_strbuf_length(buffer)
	open := 0
	has_array := false
	for argument := descriptor.help.args; argument[0].name != nil; argument = argument[1:] {
		name := argument[0].name
		if argument[0].type == .Fake {
			if !argument[0].optional {
				// It is taken for a closing bracket.
				close(buffer, &open)
			}
			util.rz_strbuf_append(buffer, name)
			continue
		}
		if has_array {
			util.warn_if_reached()
			break
		}
		if !argument[0].no_space {
			util.rz_strbuf_append(buffer, " ")
		}
		if argument[0].optional {
			util.rz_strbuf_append(buffer, "[")
			open += 1
		}
		if argument[0].flags & ARG_FLAG_ARRAY != 0 {
			has_array = true
			util.rz_strbuf_appendf(buffer, "<%s1> <%s2> ...", name, name)
		} else if argument[0].flags & ARG_FLAG_OPTION != 0 {
			util.rz_strbuf_appendf(buffer, "-%s", name)
		} else {
			util.rz_strbuf_appendf(buffer, "<%s>", name)
			if argument[0].default_value != nil {
				util.rz_strbuf_appendf(buffer, "=%s", argument[0].default_value)
			}
		}
	}
	close(buffer, &open)
	return int(util.rz_strbuf_length(buffer) - start)
}

// The arguments as written in the description or made from their names. Returns the columns.
@(private = "file")
append_arguments :: proc "contextless" (buffer: ^util.String_Buffer, descriptor: ^Command_Descriptor) -> int {
	if descriptor.help.args_str != nil {
		return append_counted(buffer, descriptor.help.args_str)
	}
	return append_argument_names(buffer, descriptor)
}

@(private = "file")
append_usage :: proc "contextless" (writer: ^Help_Writer, descriptor: ^Command_Descriptor) {
	buffer, colors := writer.buffer, writer.colors
	column := writer.gutter_size
	util.rz_strbuf_append(buffer, colors.label)
	column += append_counted(buffer, "Usage: ")
	util.rz_strbuf_append(buffer, colors.reset)
	if descriptor.help.usage != nil {
		column += append_counted(buffer, descriptor.help.usage)
	} else {
		util.rz_strbuf_append(buffer, colors.input)
		column += append_counted(buffer, descriptor.name)
		if has_next_letters(descriptor) {
			util.rz_strbuf_append(buffer, colors.reset)
			column += append_next_letters(buffer, descriptor)
		}
		util.rz_strbuf_append(buffer, colors.args)
		column += append_arguments(buffer, descriptor)
	}
	util.rz_strbuf_append(buffer, colors.reset)

	if descriptor.help.summary != nil {
		column += append_counted(buffer, "   ")
		util.rz_strbuf_append(buffer, colors.help)
		mode := default_mode_of(descriptor)
		summary := util.rz_str_newf(
			"%s%s",
			descriptor.help.summary,
			mode_summary(mode) if mode != .Standard else cstring(""),
		)
		append_comment(writer, summary, column)
		util.free(rawptr(summary))
		util.rz_strbuf_append(buffer, colors.reset)
	}
	util.rz_strbuf_append(buffer, "\n")
}

// The columns of an entry before its comment
@(private = "file")
entry_length :: proc "contextless" (descriptor: ^Command_Descriptor, name: cstring, has_letters: bool) -> int {
	length := len(name)
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	if has_letters && has_next_letters(descriptor) {
		append_next_letters(&buffer, descriptor)
	}
	if descriptor.help.args_str != nil {
		length += columns_of(descriptor.help.args_str)
	} else {
		append_argument_names(&buffer, descriptor)
	}
	return length + int(util.rz_strbuf_length(&buffer))
}

@(private = "file")
Help_Entry :: struct {
	name:        cstring,
	summary:     cstring,
	line:        cstring,
	has_letters: bool,
	// The length to which the entry is filled with spaces
	length:      int,
}

@(private = "file")
append_entry :: proc "contextless" (writer: ^Help_Writer, descriptor: ^Command_Descriptor, entry: Help_Entry) {
	buffer, colors := writer.buffer, writer.colors
	padding := max(entry.length - entry_length(descriptor, entry.name, entry.has_letters), 0)
	column := writer.gutter_size + append_counted(buffer, entry.line)
	util.rz_strbuf_append(buffer, colors.input)
	column += append_counted(buffer, entry.name)
	if entry.has_letters && has_next_letters(descriptor) {
		util.rz_strbuf_append(buffer, colors.reset)
		column += append_next_letters(buffer, descriptor)
	}
	util.rz_strbuf_append(buffer, colors.args)
	column += append_arguments(buffer, descriptor)
	util.rz_strbuf_appendf(buffer, " %*s", c.int(padding), cstring(""))
	column += padding + 1
	util.rz_strbuf_append(buffer, colors.help)
	append_comment(writer, entry.summary, column)
	util.rz_strbuf_appendf(buffer, "%s\n", colors.reset)
}

@(private = "file")
append_children :: proc "contextless" (writer: ^Help_Writer, group: ^Command_Descriptor) {
	core := writer.registry.core
	children := children_of(group)
	low, high := max(int), 0
	for child in children {
		count_longer_names(entry_length(child, child.name, true), &low, &high)
	}
	line := vertical_line(core)
	is_curvy := core_option(core, "scr.utf8") && core_option(core, "scr.utf8.curvy")
	for child, i in children {
		entry := Help_Entry {
			name        = child.name,
			summary     = text_or_empty(child.help.summary),
			line        = line,
			has_letters = true,
			length      = aligned_length(low, high),
		}
		if is_curvy && i == 0 {
			entry.line = cons.RUNE_CURVE_CORNER_TL + " "
		} else if is_curvy && i == len(children) - 1 {
			entry.line = cons.RUNE_CURVE_CORNER_BL + " "
		}
		append_entry(writer, child, entry)
	}
}

@(private = "file")
append_modes :: proc "contextless" (writer: ^Help_Writer, descriptor: ^Command_Descriptor) {
	line := vertical_line(writer.registry.core)
	for entry in MODE_SUFFIXES {
		if !includes_mode(output_modes_of(descriptor), entry.mode) {
			continue
		}
		name := util.rz_str_newf("%s%s", descriptor.name, entry.suffix)
		summary := util.rz_str_newf("%s%s", descriptor.help.summary, entry.summary)
		// The suffix needs one more column.
		length := entry_length(descriptor, descriptor.name, true) + 1
		append_entry(writer, descriptor, {name, summary, line, false, length})
		util.free(rawptr(name))
		util.free(rawptr(summary))
	}
}

@(private = "file")
append_detail :: proc "contextless" (writer: ^Help_Writer, detail: ^Detail) {
	buffer, colors := writer.buffer, writer.colors
	if !util.str_is_empty(detail.name) {
		util.rz_strbuf_appendf(buffer, "\n%s%s:%s\n", colors.label, detail.name, colors.reset)
	}
	if detail.entries == nil {
		return
	}
	low, high := max(int), 0
	for entry := detail.entries; entry[0].text != nil; entry = entry[1:] {
		count_longer_names(len(entry[0].text) + columns_of(entry[0].arg_str), &low, &high)
	}
	aligned := aligned_length(low, high)
	for entry := detail.entries; entry[0].text != nil; entry = entry[1:] {
		arguments := text_or_empty(entry[0].arg_str)
		length := len(entry[0].text) + columns_of(arguments)
		padding := max(aligned - length, 0)
		util.rz_strbuf_appendf(
			buffer,
			"| %s%s%s%s %*s%s",
			colors.input,
			entry[0].text,
			colors.args,
			arguments,
			c.int(padding),
			cstring(""),
			colors.help,
		)
		append_comment(writer, entry[0].comment, writer.gutter_size + len("| ") + length + 1 + padding)
		util.rz_strbuf_appendf(buffer, "%s\n", colors.reset)
	}
}

@(private = "file")
append_details_list :: proc "contextless" (writer: ^Help_Writer, details: [^]Detail) {
	for detail := details; detail[0].name != nil; detail = detail[1:] {
		append_detail(writer, detail)
	}
}

// Appends the details of the descriptor or of the next one above it which has some, both the
// constant and the generated ones.
@(private = "file")
append_details :: proc "contextless" (writer: ^Help_Writer, descriptor: ^Command_Descriptor) -> (has_details: bool) {
	for current := descriptor; current != nil; current = current.parent {
		if current.help.details != nil {
			append_details_list(writer, current.help.details)
			has_details = true
			break
		}
	}
	for current := descriptor; current != nil; current = current.parent {
		if current.help.details == nil && current.help.details_cb == nil {
			continue
		}
		if current.help.details_cb != nil {
			argv := [?]cstring{0 = current.name, 1 = nil}
			details := current.help.details_cb(writer.registry.core, 1, raw_data(&argv))
			if details != nil {
				append_details_list(writer, details)
				rz_cmd_desc_details_free(details)
				has_details = true
			}
		}
		break
	}
	return
}

// The help of `cmd?` for a group
@(private = "file")
append_group_help :: proc "contextless" (writer: ^Help_Writer, group: ^Command_Descriptor) {
	append_usage(writer, group)
	append_children(writer, group)
	if append_details(writer, group) || group.type != .Group {
		return
	}
	command := group.d.group_data.exec_cd
	if command == nil || command.help.details == nil {
		return
	}
	buffer, colors := writer.buffer, writer.colors
	util.rz_strbuf_appendf(buffer, "\nDetailed help for %s%s%s", colors.input, command.name, colors.args)
	append_arguments(buffer, command)
	util.rz_strbuf_appendf(buffer, "%s is provided by %s??.\n", colors.reset, command.name)
}

@(private = "file")
append_command_help :: proc "contextless" (writer: ^Help_Writer, descriptor: ^Command_Descriptor) {
	append_usage(writer, descriptor)
	append_modes(writer, descriptor)
	if descriptor.help.description != nil {
		util.rz_strbuf_append(writer.buffer, "\n")
		append_with_arguments(writer, descriptor.help.description, writer.colors.reset)
		util.rz_strbuf_append(writer.buffer, "\n")
	}
	append_details(writer, descriptor)
}

// Appends the help for a name with the number of question marks. Returns false if there is none.
@(private = "file")
append_help :: proc "contextless" (
	writer: ^Help_Writer,
	descriptor: ^Command_Descriptor,
	name: cstring,
	question_marks: int,
) -> bool {
	descriptor := descriptor
	for descriptor.type == .Group {
		command := descriptor.d.group_data.exec_cd
		if command == nil || question_marks == 1 && name == descriptor.name {
			break
		}
		descriptor = command
	}
	#partial switch descriptor.type {
	case .Group:
		if question_marks == 1 {
			append_group_help(writer, descriptor)
			return true
		}
	case .Inner:
		util.warn_if_reached()
		return false
	case .Fake:
		if question_marks != 1 {
			return false
		}
	}
	append_command_help(writer, descriptor)

	command := rz_cmd_desc_get_exec(descriptor)
	if command != nil && command.type == .Argv_State {
		if mode, ok := selected_mode(command, name); ok && mode == .Table {
			colors := writer.colors
			util.rz_strbuf_appendf(
				writer.buffer,
				"\nTable queries are colon-attached (e.g. %s%s%s:<query>). Run '%s%s:?%s' for query help.\n",
				colors.input,
				name,
				colors.reset,
				colors.input,
				name,
				colors.reset,
			)
		}
	}
	return true
}

// Appends the line for a command in the list of a group.
@(export)
rz_cmd_get_help_strbuf :: proc "c" (
	registry: ^Command_Registry,
	descriptor: ^Command_Descriptor,
	is_colored: c.bool,
	buffer: ^util.String_Buffer,
	gutter_size: c.int,
) -> c.bool {
	if !util.precondition(registry != nil && descriptor != nil && buffer != nil) {
		return false
	}
	writer := new_writer(registry, buffer, bool(is_colored), gutter_size)
	line := vertical_line(registry.core)
	append_entry(&writer, descriptor, {descriptor.name, descriptor.help.summary, line, false, MAX_ALIGNMENT})
	return true
}

// The help for a command which ends with one or two question marks, or nil. The caller owns it.
@(export)
rz_cmd_get_help :: proc "c" (
	registry: ^Command_Registry,
	args: ^Parsed_Args,
	is_colored: c.bool,
	gutter_size: c.int,
) -> cstring {
	name := util.rz_str_dup(rz_cmd_parsed_args_cmd(args))
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	bytes := ([^]u8)(name)
	length := len(name)
	question_marks := 0
	for length > 0 && bytes[length - 1] == '?' && question_marks < 2 {
		length -= 1
		bytes[length] = 0
		question_marks += 1
	}
	if question_marks == 0 {
		return nil
	}
	descriptor := rz_cmd_get_desc(registry, name) if length > 0 else registry.root_cmd_desc
	if descriptor == nil || descriptor.help == nil {
		return nil
	}
	buffer := util.rz_strbuf_new(nil)
	writer := new_writer(registry, buffer, bool(is_colored), gutter_size)
	if !append_help(&writer, descriptor, name, question_marks) {
		util.rz_strbuf_free(buffer)
		return nil
	}
	return cstring(util.rz_strbuf_drain(buffer))
}

// Frees generated details with all their strings.
@(export)
rz_cmd_desc_details_free :: proc "c" (details: [^]Detail) {
	for detail := details; detail[0].name != nil; detail = detail[1:] {
		util.free(rawptr(detail[0].name))
		if detail[0].entries != nil {
			for entry := detail[0].entries; entry[0].text != nil; entry = entry[1:] {
				util.free(rawptr(entry[0].text))
				util.free(rawptr(entry[0].comment))
				util.free(rawptr(entry[0].arg_str))
			}
		}
		util.free(detail[0].entries)
	}
	util.free(details)
}
