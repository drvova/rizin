// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_const_get :: proc(db: ^Sdb, key: cstring) -> cstring ---
	sdb_get :: proc(db: ^Sdb, key: cstring) -> cstring ---
	sdb_set :: proc(db: ^Sdb, key, value: cstring) -> c.bool ---
	sdb_set_owned :: proc(db: ^Sdb, key: cstring, value: [^]u8) -> c.bool ---
	sdb_concat :: proc(db: ^Sdb, key, value: cstring) -> c.bool ---
	sdb_uncat :: proc(db: ^Sdb, key, value: cstring) -> c.bool ---
	sdb_unset_like :: proc(db: ^Sdb, pattern: cstring) -> c.int ---
	sdb_foreach :: proc(db: ^Sdb, callback: Pair_Callback, user: rawptr) -> c.bool ---
	sdb_get_items :: proc(db: ^Sdb, sorted: c.bool) -> ^Pointer_Vector ---
	sdb_get_items_match :: proc(db: ^Sdb, expression: cstring, sorted: c.bool) -> ^Pointer_Vector ---
	sdb_hash :: proc(text: cstring) -> u32 ---
	sdb_atoi :: proc(text: cstring) -> u64 ---
	sdb_itoa :: proc(n: u64, output: [^]u8, base: c.int) -> [^]u8 ---
	sdb_isnum :: proc(text: cstring) -> c.int ---
	sdb_num_base :: proc(text: cstring) -> c.int ---
	sdb_type :: proc(text: cstring) -> cstring ---
	sdb_encode :: proc(data: [^]u8, length: c.int) -> [^]u8 ---
	sdb_decode :: proc(text: cstring, length: ^c.int) -> [^]u8 ---
}

@(private = "file")
Pair_Callback :: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool

// Mirrors SDB_OPTION_FS in sdb.h.
@(private = "file")
OPTION_FILE_SYSTEM :: 1 << 2

// Size of the buffer for formatted queries. Longer ones are truncated.
@(private = "file")
FORMATTED_SIZE :: 4096

// State of sdb_querys().
@(private = "file")
Session :: struct {
	root:   ^Sdb,
	// Every line ends with a newline.
	output: String_Buffer,
	// Buffer of the caller, or nil.
	buffer: []u8,
}

@(private = "file")
Outcome :: enum {
	Continue,
	// Ignore the remaining commands.
	Stop,
	// Drop the output of previous commands as well.
	Fail,
}

// A command of a query. The strings are parts of the query, which is modified while
// it is parsed, unless value comes from the database.
@(private = "file")
Command :: struct {
	db:         ^Sdb,
	text:       [^]u8,
	// nil if there is no '='.
	value:      cstring,
	// The same with quotes and references as they are written.
	raw_value:  cstring,
	is_encoded: bool,
}

// Append a line unless it is nil or empty.
@(private = "file")
write_line :: proc "contextless" (session: ^Session, text: cstring) {
	if text == nil || ([^]u8)(text)[0] == 0 {
		return
	}
	rz_strbuf_append(&session.output, text)
	write_byte(&session.output, '\n')
}

@(private = "file")
write_byte :: #force_inline proc "contextless" (output: ^String_Buffer, value: u8) {
	byte := value
	rz_strbuf_append_n(output, &byte, 1)
}

@(private = "file")
empty_buffer :: #force_inline proc "contextless" (session: ^Session) {
	if len(session.buffer) > 0 {
		session.buffer[0] = 0
	}
}

// Append a line and put it into the buffer as well, truncated if necessary.
@(private = "file")
write_result :: proc "contextless" (session: ^Session, text: cstring) {
	write_line(session, text)
	if size := len(session.buffer); size > 0 {
		length := min(int(strlen(text)), size - 1)
		intrinsics.mem_copy_non_overlapping(raw_data(session.buffer), rawptr(text), length)
		session.buffer[length] = 0
	}
}

// State of write_pair().
@(private = "file")
Pair_Writer :: struct {
	output:     ^String_Buffer,
	// Path of the namespace with a '/' at the end, or empty for keys without a path.
	path:       string,
	is_encoded: bool,
}

@(private = "file")
write_pair :: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool {
	writer := (^Pair_Writer)(user)
	output := writer.output
	if len(writer.path) > 0 {
		rz_strbuf_append_n(output, raw_data(writer.path), c.size_t(len(writer.path)))
	}
	value := pair.value if pair.value != nil else ""
	decoded := sdb_decode(value, nil) if writer.is_encoded else nil
	length := strlen(pair.key)
	rz_strbuf_append_n(output, ([^]u8)(pair.key), length)
	// The key of a damaged file can contain a NUL, which ends the line.
	if length == c.size_t(pair.lengths.key) {
		write_byte(output, '=')
		rz_strbuf_append(output, cstring(decoded) if decoded != nil else value)
	}
	write_byte(output, '\n')
	free(decoded)
	return true
}

// Append all pairs of ns and of the namespaces in it. path is the one of the
// namespace which contains ns, see Pair_Writer.
@(private = "file")
write_namespace :: proc "contextless" (
	output: ^String_Buffer,
	path: string,
	ns: ^SdbNs,
	is_encoded: bool,
	parent: ^Sdb_Ancestor,
) {
	if ns.sdb == nil || sdb_is_ancestor(parent, ns.sdb) {
		return
	}
	name := input_bytes(([^]u8)(ns.name), -1)
	full_path := sdb_concatenate(path, string(name), "/")
	if full_path == nil {
		return
	}
	defer free(full_path)
	self := Sdb_Ancestor{ns.sdb, parent}
	writer := Pair_Writer{output, string(full_path[:len(path) + len(name) + 1]), is_encoded}
	// The pointers to writer and self are only used during the calls.
	sdb_foreach(ns.sdb, write_pair, rawptr(&writer))
	if ns.sdb.ns == nil {
		return
	}
	for node := ns.sdb.ns.head; node != nil; node = node.next {
		write_namespace(output, writer.path, (^SdbNs)(node.val), is_encoded, (^Sdb_Ancestor)(rawptr(&self)))
	}
}

@(private = "file")
elements_of :: #force_inline proc "contextless" (items: ^Pointer_Vector) -> []^HtSSKv {
	return ([^]^HtSSKv)(items.v.a)[:items.v.len] if items != nil else nil
}

// Handle '*', '**' and '***'. Returns false for other keys.
@(private = "file")
list_command :: proc "contextless" (session: ^Session, command: Command) -> bool {
	first: ^List_Node
	if command.db.ns != nil {
		first = command.db.ns.head
	}
	switch string(input_bytes(command.text, -1)) {
	case "***":
		for node := first; node != nil; node = node.next {
			write_namespace(&session.output, "", (^SdbNs)(node.val), command.is_encoded, nil)
		}
	case "**":
		for node := first; node != nil; node = node.next {
			write_line(session, (^SdbNs)(node.val).name)
		}
	case "*":
		items := sdb_get_items(command.db, true)
		writer := Pair_Writer{&session.output, "", command.is_encoded}
		for pair in elements_of(items) {
			write_pair(rawptr(&writer), pair)
		}
		rz_pvector_free(items)
	case:
		return false
	}
	return true
}

// "+key" and "-key" change a number and print it, "+key=n" and "-key=n" only change
// it. If the value is no number, it is appended or all occurrences are removed. With
// "+[index]key", this is an element of an array, and only printed without a value.
@(private = "file")
change_command :: proc "contextless" (session: ^Session, command: Command) -> Outcome {
	db, text := command.db, command.text
	increment := text[0] == '+'
	empty_buffer(session)
	number: [SDB_NUMBER_SIZE]u8 = ---
	if text[1] == '[' {
		bracket := libc.strchr(cstring(text), ']')
		if bracket == nil {
			libc.fprintf(libc.stderr, "Missing ']'.\n")
			return .Stop
		}
		key := cstring(([^]u8)(bracket)[1:])
		index := c.int(sdb_atoi(cstring(text[2:])))
		current: u64
		// sdb_array_get_num() does not keep the pointer.
		if !sdb_array_get_num(db, key, index, (^u64)(rawptr(&current))) {
			return .Stop
		}
		amount := sdb_atoi(command.raw_value) if command.value != nil else 1
		current = current + amount if increment else current - amount
		if command.value != nil {
			sdb_array_set_num(db, key, index, current)
		} else {
			write_line(session, cstring(sdb_itoa(current, raw_data(&number), 10)))
		}
		return .Continue
	}

	key := cstring(text[1:])
	if command.value == nil {
		is_hex := sdb_num_base(sdb_const_get(db, key)) == 16
		result := sdb_num_inc(db, key, 1) if increment else sdb_num_dec(db, key, 1)
		snprintf(raw_data(&number), len(number), "0x%llx" if is_hex else "%llu", c.ulonglong(result))
		write_result(session, cstring(raw_data(&number)))
	} else if sdb_isnum(command.value) != 0 {
		amount := ([^]u8)(command.value)
		if amount[0] == '-' {
			increment = !increment
			amount = amount[1:]
		}
		if increment {
			sdb_num_inc(db, key, sdb_atoi(cstring(amount)))
		} else {
			sdb_num_dec(db, key, sdb_atoi(cstring(amount)))
		}
	} else if increment {
		sdb_concat(db, key, command.value)
	} else {
		sdb_uncat(db, key, command.value)
	}
	return .Continue
}

// Print the element at index and remove it.
@(private = "file")
take_element :: proc "contextless" (session: ^Session, db: ^Sdb, key: cstring, index: c.int) {
	element := sdb_array_get(db, key, index)
	write_line(session, cstring(element))
	free(element)
	sdb_array_delete(db, key, index)
}

// "[+...]key" and "[-...]key", where text starts at the sign.
@(private = "file")
signed_array_command :: proc "contextless" (
	session: ^Session,
	command: Command,
	text: [^]u8,
	key: cstring,
) -> Outcome {
	db, value := command.db, command.value
	is_plus := text[0] == '+'
	if text[1] == text[0] {
		// "[++]key=value" pushes, "[--]key" pops.
		if is_plus && value != nil {
			sdb_array_push(db, key, value)
		} else if !is_plus && value == nil {
			element := sdb_array_pop(db, key)
			write_line(session, cstring(element))
			free(element)
		}
		return .Continue
	}
	// The bracket is only there if the command comes from a value of the database.
	if text[1] == 0 || text[1] == ']' {
		switch {
		case value == nil:
			take_element(session, db, key, 0 if is_plus else -1)
		case is_plus:
			sdb_array_add(db, key, value)
		case:
			sdb_array_remove(db, key, value)
		}
		return .Continue
	}

	index := max(libc.atoi(cstring(text)), -max(c.int))
	switch {
	case index < 0:
		element := sdb_array_get(db, key, -index)
		if element == nil {
			return .Continue if value == nil else .Stop
		}
		defer free(element)
		if value == nil {
			if element[0] == 0 {
				return .Continue
			}
		} else if command.is_encoded {
			decoded := sdb_decode(cstring(element), nil)
			if decoded == nil {
				return .Stop
			}
			free(element)
			element = decoded
		}
		write_line(session, cstring(element))
		sdb_array_delete(db, key, -index)
	case value != nil:
		encoded := sdb_encode(([^]u8)(value), -1) if command.is_encoded else nil
		stored := cstring(encoded) if command.is_encoded else value
		ok := sdb_array_insert(db, key, index, stored) if is_plus else sdb_array_set(db, key, index, stored)
		free(encoded)
		if ok {
			empty_buffer(session)
		}
	case index > 0:
		element := sdb_array_get(db, key, index)
		write_line(session, cstring(element))
		free(element)
	case is_plus:
		libc.fprintf(libc.stderr, "TODO: [b]foo -> get index of b key inside foo array\n")
	case:
		// "[-value]key"
		sdb_array_remove(db, key, cstring(text[1:]))
	}
	return .Continue
}

// "[]key=value", "[index]key=value", "[]key" and "[index]key", where text starts at
// the index.
@(private = "file")
element_command :: proc "contextless" (
	session: ^Session,
	command: Command,
	text: [^]u8,
	key: cstring,
) -> Outcome {
	db := command.db
	is_whole := text[0] == 0
	index := libc.atoi(cstring(text))
	if command.value != nil {
		ok: c.bool
		if !command.is_encoded {
			ok = sdb_set(db, key, command.value) if is_whole else sdb_array_set(db, key, index, command.value)
		} else {
			encoded := sdb_encode(([^]u8)(command.value), -1)
			if is_whole {
				ok = sdb_set_owned(db, key, encoded)
			} else {
				ok = sdb_array_set(db, key, index, cstring(encoded))
				free(encoded)
			}
		}
		if ok {
			empty_buffer(session)
		}
		return .Continue
	}

	value: [^]u8
	if is_whole {
		value = ([^]u8)(sdb_get(db, key))
		if value == nil {
			return .Stop
		}
		// One element per line.
		content := input_bytes(value, -1)
		for character, i in content {
			if character == SDB_SEPARATOR && i + 1 < len(content) {
				value[i] = '\n'
			}
		}
		if len(content) < len(session.buffer) {
			intrinsics.mem_copy_non_overlapping(raw_data(session.buffer), value, len(content) + 1)
		}
	} else {
		value = sdb_array_get(db, key, index)
	}
	if command.is_encoded {
		if decoded := sdb_decode(cstring(value), nil); decoded != nil {
			free(value)
			value = decoded
		}
	}
	write_line(session, cstring(value))
	free(value)
	return .Continue
}

// Commands which start with '['. key is behind the bracket.
@(private = "file")
array_command :: proc "contextless" (session: ^Session, command: Command, key: cstring) -> Outcome {
	db, text := command.db, command.text[1:]
	switch text[0] {
	case '?':
		count: [16]u8 = ---
		snprintf(raw_data(&count), len(count), "%d", sdb_array_length(db, key))
		write_result(session, cstring(raw_data(&count)))
	case '!':
		if text[1] == '+' {
			sdb_array_add_sorted(db, key, command.value)
		} else {
			sdb_array_sort(db, key)
		}
	case '#':
		if text[1] == '+' {
			sdb_array_add_sorted_num(db, key, sdb_atoi(command.value))
		} else {
			sdb_array_sort_num(db, key)
		}
	case '+', '-':
		return signed_array_command(session, command, text, key)
	case:
		return element_command(session, command, text, key)
	}
	return .Continue
}

// "key=value" and "key". White space around the '=' is not significant.
@(private = "file")
value_command :: proc "contextless" (session: ^Session, command: Command) {
	key := command.text
	if command.value == nil {
		value := sdb_const_get(command.db, cstring(key))
		if !command.is_encoded {
			write_line(session, value)
			return
		}
		decoded := sdb_decode(value, nil)
		write_line(session, cstring(decoded))
		free(decoded)
		return
	}
	encoded := sdb_encode(([^]u8)(command.value), -1) if command.is_encoded else nil
	value := encoded if command.is_encoded else ([^]u8)(command.value)
	trimmed: cstring
	if value != nil && is_space(value[0]) {
		for is_space(value[0]) {
			value = value[1:]
		}
		// The value can be the one which is replaced ("a=$a").
		trimmed = rz_str_dup(cstring(value))
		value = ([^]u8)(trimmed)
	}
	length := int(strlen(cstring(key)))
	for length > 0 && is_space(key[length - 1]) {
		length -= 1
		key[length] = 0
	}
	if sdb_set(command.db, cstring(key), cstring(value)) {
		empty_buffer(session)
	}
	free(rawptr(trimmed))
	free(encoded)
}

// Same as isspace() in the C locale.
@(private = "file")
is_space :: #force_inline proc "contextless" (value: u8) -> bool {
	return value == ' ' || (value >= '\t' && value <= '\r')
}

@(private = "file")
execute :: proc "contextless" (session: ^Session, command: Command) -> Outcome {
	command := command
	db := command.db
	// The key of an array command.
	key := command.text
	switch command.text[0] {
	case '?':
		// This is the beginning of a key, too.
		write_line(session, sdb_type(sdb_const_get(db, cstring(command.text[1:]))))
	case '*':
		if list_command(session, command) {
			return .Stop
		}
	case '[':
		bracket := ([^]u8)(libc.strchr(cstring(command.text), ']'))
		if bracket == nil {
			libc.fprintf(libc.stderr, "Missing ']'.\n")
			return .Stop
		}
		bracket[0] = 0
		key = bracket[1:]
	}
	// "$key" is replaced by the value of the key.
	replaced: cstring
	defer free(rawptr(replaced))
	if command.text[0] == '$' {
		replaced = sdb_get(db, cstring(command.text[1:]))
		if replaced == nil {
			replaced = rz_str_dup("")
			if replaced == nil {
				return .Stop
			}
		}
		command.text = ([^]u8)(replaced)
	}
	text := command.text
	switch text[0] {
	case '.':
		if db.options & OPTION_FILE_SYSTEM == 0 {
			libc.fprintf(libc.stderr, "sdb: filesystem access disabled in config\n")
		} else if sdb_query_file(db, cstring(text[1:])) == 0 {
			libc.fprintf(libc.stderr, "sdb: cannot open '%s'\n", text[1:])
			return .Stop
		}
	case '~':
		if text[1] != '~' {
			sdb_unset_like(db, cstring(text[1:]))
			break
		}
		items := sdb_get_items_match(db, cstring(text[2:]), false)
		for pair in elements_of(items) {
			rz_strbuf_append(&session.output, pair.key)
			write_byte(&session.output, '=')
			if pair.value != nil {
				rz_strbuf_append(&session.output, pair.value)
			}
			write_byte(&session.output, '\n')
		}
		libc.fflush(libc.stdout)
		rz_pvector_free(items)
	case '+', '-':
		return change_command(session, command)
	case '[':
		return array_command(session, command, cstring(key))
	case:
		value_command(session, command)
	}
	return .Continue
}

// Remove the quotes and the backslashes in front of quotes. Returns the character
// behind the second quote, or nil if there is none.
@(private = "file")
unquote :: proc "contextless" (value: [^]u8) -> [^]u8 {
	rest := value
	for {
		quote := ([^]u8)(libc.strchr(cstring(rest), '"'))
		if quote == nil {
			return nil
		}
		// There is a character in front of value, which is the first quote.
		escape := ([^]u8)(uintptr(quote) - 1)
		if escape[0] != '\\' {
			quote[0] = 0
			return quote[1:]
		}
		intrinsics.mem_copy(escape, quote, int(strlen(cstring(quote))) + 1)
		rest = quote
	}
}

// Run the first command in text. next is behind the ';' or nil if there is none.
@(private = "file")
run_command :: proc "contextless" (session: ^Session, text: [^]u8) -> (next: [^]u8, outcome: Outcome) {
	text := text
	for text[0] == ' ' || text[0] == '\t' {
		text = text[1:]
	}
	end := ([^]u8)(libc.strchr(cstring(text), ';'))
	if text[0] == '#' {
		if end != nil {
			end[0] = 0
			next = end[1:]
		}
		// The hash is followed by an empty line.
		rz_strbuf_appendf(&session.output, "0x%08x\n\n", sdb_hash(cstring(text[1:])))
		return next, .Continue
	}
	command := Command {
		db = session.root,
	}
	if text[0] == '%' {
		command.is_encoded = true
		text = text[1:]
	}
	equals := ([^]u8)(libc.strchr(cstring(text), '='))
	if equals != nil && end != nil && uintptr(end) < uintptr(equals) {
		// It belongs to the next command.
		equals = nil
	}
	if equals != nil {
		equals[0] = 0
		value := equals[1:]
		command.raw_value = cstring(value)
		if value[0] == '"' {
			value = value[1:]
			end = unquote(value)
			if end == nil {
				libc.fprintf(libc.stderr, "Missing quote\n")
				return nil, .Fail
			}
			end = ([^]u8)(libc.strchr(cstring(end), ';'))
		}
		command.value = cstring(value)
	}
	if end != nil {
		end[0] = 0
		next = end[1:]
	}
	if equals != nil && equals[1] == '$' {
		reference := cstring(equals[2:])
		command.value = sdb_const_get(session.root, reference)
		if command.value == nil {
			libc.fprintf(libc.stderr, "No value for '%s'\n", reference)
			return nil, .Stop
		}
	}
	for {
		slash := ([^]u8)(libc.strchr(cstring(text), '/'))
		if slash == nil {
			break
		}
		slash[0] = 0
		command.db = sdb_ns(command.db, cstring(text), 1 if equals != nil else 0)
		if command.db == nil {
			libc.fprintf(libc.stderr, "Cant find namespace %s\n", text)
			return nil, .Fail
		}
		text = slash[1:]
	}
	command.text = text
	return next, execute(session, command)
}

// Execute commands which are separated by ';' and return their output, which the
// caller releases with free(), or nil if there is none. The optional buffer receives
// numbers and whole arrays or gets empty after a command that stores something. It is
// the input if commands is nil.
@(export)
sdb_querys :: proc "c" (db: ^Sdb, buffer: [^]u8, length: c.size_t, commands: cstring) -> [^]u8 {
	if db == nil || (commands == nil && buffer == nil) {
		return nil
	}
	text := ([^]u8)(rz_str_dup(commands if commands != nil else cstring(buffer)))
	if text == nil {
		return nil
	}
	defer free(text)
	session := Session {
		root = db,
	}
	if buffer != nil && c.int(length) >= 1 {
		session.buffer = buffer[:length]
	}
	for next := text; next != nil; {
		outcome: Outcome
		next, outcome = run_command(&session, next)
		switch outcome {
		case .Continue:
		case .Stop:
			next = nil
		case .Fail:
			rz_strbuf_fini(&session.output)
			return nil
		}
	}
	return rz_strbuf_drain_nofree(&session.output) if session.output.length > 0 else nil
}

@(private = "file")
format_query :: #force_inline proc "contextless" (output: ^[FORMATTED_SIZE]u8, format: cstring, arguments: ^c.va_list) -> cstring {
	vsnprintf(raw_data(output), size_of(output^), format, va_list_argument(arguments))
	return cstring(raw_data(output))
}

@(export)
sdb_queryf :: proc "c" (db: ^Sdb, format: cstring, #c_vararg args: ..any) -> c.int {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	text: [FORMATTED_SIZE]u8 = ---
	return sdb_query(db, format_query(&text, format, &arguments))
}

@(export)
sdb_querysf :: proc "c" (db: ^Sdb, buffer: [^]u8, length: c.size_t, format: cstring, #c_vararg args: ..any) -> [^]u8 {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	text: [FORMATTED_SIZE]u8 = ---
	return sdb_querys(db, buffer, length, format_query(&text, format, &arguments))
}

// Execute commands and print their output. Returns whether they may have changed db.
@(export)
sdb_query :: proc "c" (db: ^Sdb, commands: cstring) -> c.int {
	must_save := ([^]u8)(commands)[0] == '~' || libc.strchr(commands, '=') != nil
	if output := sdb_querys(db, nil, 0, commands); output != nil {
		libc.puts(cstring(output))
		free(output)
	}
	return c.int(must_save)
}

// Execute each line of commands.
@(export)
sdb_query_lines :: proc "c" (db: ^Sdb, commands: cstring) -> c.int {
	if db == nil || commands == nil {
		return 0
	}
	text := ([^]u8)(rz_str_dup(commands))
	if text == nil {
		return 0
	}
	defer free(text)
	line := text
	for {
		end := ([^]u8)(libc.strchr(cstring(line), '\n'))
		if end != nil {
			end[0] = 0
		}
		sdb_query(db, cstring(line))
		if end == nil {
			return 1
		}
		line = end[1:]
	}
}

@(private = "file")
read_file :: proc "contextless" (path: cstring) -> [^]u8 {
	if path == nil || ([^]u8)(path)[0] == 0 {
		return nil
	}
	file := libc.fopen(path, "rb")
	if file == nil {
		return nil
	}
	defer libc.fclose(file)
	if libc.fseek(file, 0, .END) != 0 {
		return nil
	}
	size := libc.ftell(file)
	if size < 0 || size == max(libc.long) || libc.fseek(file, 0, .SET) != 0 {
		return nil
	}
	content := ([^]u8)(malloc(c.size_t(size) + 1))
	if content == nil {
		return nil
	}
	if libc.fread(content, 1, c.size_t(size), file) != c.size_t(size) {
		free(content)
		return nil
	}
	content[size] = 0
	return content
}

// Execute each line of a file. Returns 0 if it can not be read.
@(export)
sdb_query_file :: proc "c" (db: ^Sdb, path: cstring) -> c.int {
	content := read_file(path)
	if content == nil {
		return 0
	}
	defer free(content)
	return sdb_query_lines(db, cstring(content))
}
