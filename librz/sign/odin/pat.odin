// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The text format of FLIRT signatures. Each line is a function, or a comment if
// it starts with '#', and the line "---" is the end:
//
//   4154554889FD534889F3C60700E8........C6441DFF004189C485C07515BE2E 07 FAEE 003B :0000@ Curl_gethostname ^0027 strchr ........4885C07403C6
//
// * Pattern with variant bytes as "..", usually 32 bytes
// * Length and value of the CRC16
// * Size of the function
// * Any number of symbols: ':' for a public or '^' for a referenced function,
//   its offset, '@' if it is local, and the name
// * Optionally the bytes behind those of the checksum
package rz_sign

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	module_free :: proc(module: ^Flirt_Module) ---
	rz_sign_flirt_node_free :: proc(node: ^Flirt_Node) ---
	rz_sign_flirt_node_count_nodes :: proc(node: ^Flirt_Node) -> u32 ---
}

// Number of bytes which are read at once, and a NUL.
@(private = "file")
CHUNK_SIZE :: 1024

@(private = "file")
TAIL_BYTES_MAX :: 0xff

@(private = "file")
hex_digit :: #force_inline proc "contextless" (character: u8) -> (value: u8, ok: bool) {
	switch character {
	case '0' ..= '9':
		return character - '0', true
	case 'a' ..= 'f':
		return character - 'a' + 10, true
	case 'A' ..= 'F':
		return character - 'A' + 10, true
	}
	return 0, false
}

@(private = "file")
hex_byte :: #force_inline proc "contextless" (high, low: u8) -> (value: u8, ok: bool) {
	high_value, high_ok := hex_digit(high)
	low_value, low_ok := hex_digit(low)
	return high_value << 4 | low_value, high_ok && low_ok
}

// Whether a token starts like a pattern.
@(private = "file")
is_pattern_start :: #force_inline proc "contextless" (character: u8) -> bool {
	_, ok := hex_digit(character)
	return ok || character == '.'
}

@(private = "file")
pop_token :: #force_inline proc "contextless" (tokens: ^util.List) -> cstring {
	return cstring(util.rz_list_pop_head(tokens))
}

// Log a message with a token, which can be nil, and the number of the line.
@(private = "file")
log_token :: #force_no_inline proc "contextless" (format, token: cstring, line: u32, location := #caller_location) {
	util.rz_log("parse_line", #file, u32(location.line), .Error, nil, format, token, line)
}

@(private = "file")
parse_pattern :: proc "contextless" (node: ^Flirt_Node, token: cstring) -> bool {
	if is_empty(token) {
		return false
	}
	text := util.str_slice(token)
	if len(text) % 2 != 0 {
		return false
	}
	length := len(text) / 2
	// The node owns both, also if the pattern is invalid.
	node.pattern_bytes = ([^]u8)(util.malloc(c.size_t(length)))
	node.pattern_mask = ([^]u8)(util.malloc(c.size_t(length)))
	if node.pattern_bytes == nil || node.pattern_mask == nil {
		message: cstring = "FLIRT: cannot allocate child bytes\n"
		if node.pattern_bytes != nil {
			message = "FLIRT: cannot allocate child mask\n"
		}
		log_error(message, #procedure)
		return false
	}
	bytes, mask := node.pattern_bytes[:length], node.pattern_mask[:length]
	variants: u64
	for i in 0 ..< length {
		high, low := text[2 * i], text[2 * i + 1]
		value, is_fixed := hex_byte(high, low)
		if !is_fixed && (high != '.' || low != '.') {
			return false
		}
		bytes[i] = value if is_fixed else 0
		mask[i] = 0xff if is_fixed else 0
		variants = variants << 1 | u64(!is_fixed)
	}
	node.variant_mask = variants
	node.length = u32(length)
	return true
}

// Parse the symbols and the tail bytes, which are the rest of the line.
@(private = "file")
parse_symbols :: proc "contextless" (module: ^Flirt_Module, tokens: ^util.List, number: u32, with_tail: bool) -> bool {
	for {
		token := pop_token(tokens)
		if is_empty(token) {
			return true
		}
		text := util.str_slice(token)
		if len(text) % 2 == 0 && is_pattern_start(text[0]) {
			return !with_tail || parse_tail(module, token, number)
		}

		symbols: ^util.List
		is_local := false
		switch {
		case text[0] == ':' && len(text) >= 5:
			symbols = module.public_functions
			is_local = len(text) >= 6 && text[len(text) - 1] == '@'
		case text[0] == '^' && len(text) >= 5:
			symbols = module.referenced_functions
		case:
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"FLIRT: invalid symbol offset (%.10s len %u) at line %u\n",
				token,
				u32(len(text)),
				number,
			)
			return false
		}
		offset := u32(libc.strtol(cstring(raw_data(text[1:])), nil, 16))

		name := pop_token(tokens)
		if is_empty(name) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: empty symbol name at line %u\n", number)
			return false
		}
		function := (^Flirt_Function)(util.calloc(1, size_of(Flirt_Function)))
		if function == nil || util.rz_list_append(symbols, function) == nil {
			util.free(function)
			log_error("FLIRT: cannot allocate or append RzFlirtFunction\n", #procedure)
			return false
		}
		function.is_local = c.bool(is_local)
		function.offset = offset
		copy_name(&function.name, name)
	}
}

// Copy as much of the name as there is space for, with a NUL.
@(private = "file")
copy_name :: proc "contextless" (destination: ^[FLIRT_NAME_MAX]u8, name: cstring) {
	name := util.str_slice(name)
	length := min(len(name), FLIRT_NAME_MAX - 1)
	for character, i in name[:length] {
		destination[i] = character
	}
	destination[length] = 0
}

// token has an even length.
@(private = "file")
parse_tail :: proc "contextless" (module: ^Flirt_Module, token: cstring, number: u32) -> bool {
	module.tail_bytes = new_value_list("FLIRT: cannot allocate child module tail bytes list\n", #procedure)
	if module.tail_bytes == nil {
		return false
	}
	text := util.str_slice(token)
	// What does not fit is ignored.
	for offset := 0; 2 * offset < len(text) && offset <= int(max(u16)); offset += 1 {
		if module.tail_bytes.length >= TAIL_BYTES_MAX {
			break
		}
		high, low := text[2 * offset], text[2 * offset + 1]
		if high == '.' && low == '.' {
			continue
		}
		value, ok := hex_byte(high, low)
		if !ok {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"FLIRT: expecting tail byte at line %u but got (%s)\n",
				number,
				cstring(raw_data(text[2 * offset:])),
			)
			return false
		}
		if !append_tail_byte(module, u16(offset), value) {
			log_error("FLIRT: cannot allocate or append RzFlirtTailByte\n", #procedure)
			return false
		}
	}
	return true
}

@(private = "file")
compare_offset :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Flirt_Function)(a).offset, (^Flirt_Function)(b).offset
	return c.int(a > b) - c.int(a < b)
}

@(private = "file")
parse_tokens :: proc "contextless" (
	node: ^Flirt_Node,
	module: ^Flirt_Module,
	tokens: ^util.List,
	number: u32,
	with_tail: bool,
) -> bool {
	module.public_functions = new_value_list(
		"FLIRT: cannot allocate child module public function list\n",
		#procedure,
	)
	if module.public_functions == nil {
		return false
	}
	module.referenced_functions = new_value_list(
		"FLIRT: cannot allocate child module referenced function list\n",
		#procedure,
	)
	if module.referenced_functions == nil {
		return false
	}

	token := pop_token(tokens)
	if !parse_pattern(node, token) {
		log_token("FLIRT: invalid pattern with mask (%s) at line %u\n", token, number)
		return false
	}

	token = pop_token(tokens)
	if token == nil || util.strlen(token) != 2 {
		log_token("FLIRT: invalid crc16 length (%s) at line %u\n", token, number)
		return false
	}
	digits := ([^]u8)(token)
	crc_length, crc_length_ok := hex_byte(digits[0], digits[1])
	if !crc_length_ok {
		log_token("FLIRT: invalid crc16 length (%s) at line %u\n", token, number)
		return false
	}
	module.crc_length = u32(crc_length)

	token = pop_token(tokens)
	if token == nil || util.strlen(token) != 4 {
		log_token("FLIRT: invalid crc16 value (%s) at line %u\n", token, number)
		return false
	}
	digits = ([^]u8)(token)
	crc_high, crc_high_ok := hex_byte(digits[0], digits[1])
	crc_low, crc_low_ok := hex_byte(digits[2], digits[3])
	if !crc_high_ok || !crc_low_ok {
		log_token("FLIRT: invalid crc16 value (%s) at line %u\n", token, number)
		return false
	}
	module.crc16 = u32(crc_high) << 8 | u32(crc_low)

	token = pop_token(tokens)
	if token != nil && util.strlen(token) >= 4 {
		module.length = u32(libc.strtol(token, nil, 16))
	}
	if module.length == 0 {
		log_token("FLIRT: invalid function size (%s) at line %u\n", token, number)
		return false
	}

	if !parse_symbols(module, tokens, number, with_tail) {
		return false
	}
	if module.public_functions.length == 0 {
		log_error("FLIRT: a node must have at least one public function\n", #procedure)
		return false
	}
	// The offsets are stored relative to the previous one in a .sig file.
	util.rz_list_sort(module.public_functions, compare_offset, nil)
	return true
}

// Append the function of the line, which is not empty, to root. Returns false if
// the line is invalid or the end of the file.
@(private = "file")
parse_line :: proc "contextless" (root: ^Flirt_Node, line: ^util.String_Buffer, number: u32, with_tail: bool) -> bool {
	text := util.rz_strbuf_get(line)[:line.length]
	if libc.strncmp(cstring(raw_data(text)), "---", 3) == 0 {
		return false
	}
	if text[0] == '#' {
		return true
	}
	if text[len(text) - 1] == '\r' {
		text[len(text) - 1] = 0
		if len(text) == 1 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "FLIRT: line %u is empty\n", number)
			return true
		}
	}

	tokens := util.rz_str_split_list(raw_data(text), " ", 0)
	defer util.rz_list_free(tokens)
	if list_length(tokens) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: cannot tokenize line %u\n", number)
		return false
	}

	node := (^Flirt_Node)(util.calloc(1, size_of(Flirt_Node)))
	if node == nil {
		log_error("FLIRT: cannot allocate child node\n", #procedure)
		return false
	}
	is_complete := false
	defer if !is_complete {
		rz_sign_flirt_node_free(node)
	}
	// There is no child_list, because the search only looks at the modules then.
	node.module_list = new_module_list("FLIRT: cannot allocate child module list\n", #procedure)
	if node.module_list == nil {
		return false
	}
	module := (^Flirt_Module)(util.calloc(1, size_of(Flirt_Module)))
	if module == nil || util.rz_list_append(node.module_list, module) == nil {
		module_free(module)
		log_error("FLIRT: cannot allocate or append child module\n", #procedure)
		return false
	}
	if !parse_tokens(node, module, tokens, number, with_tail) {
		return false
	}
	if util.rz_list_append(root.child_list, node) == nil {
		log_error("FLIRT: cannot append child to root\n", #procedure)
		return false
	}
	is_complete = true
	return true
}

// Parse lines until the end of the buffer or a line which is invalid or the end
// mark. An invalid line is not an error for the caller: the functions before it
// are used.
@(private = "file")
parse_lines :: proc "contextless" (root: ^Flirt_Node, buffer: ^util.Buffer, with_tail: bool) {
	line: util.String_Buffer
	defer util.rz_strbuf_fini(&line)
	number: u32 = 1
	chunk: [CHUNK_SIZE]u8 = ---
	for {
		size := util.rz_buf_read(buffer, raw_data(&chunk), CHUNK_SIZE - 1)
		if size < 1 {
			break
		}
		// A NUL in the file hides the rest of the chunk.
		chunk[size] = 0
		rest := ([^]u8)(raw_data(&chunk))
		for {
			newline := libc.strchr(cstring(rest), '\n')
			if newline != nil {
				newline[0] = 0
			}
			util.rz_strbuf_append(&line, cstring(rest))
			if newline == nil {
				break
			}
			if line.length > 0 {
				ok := parse_line(root, &line, number, with_tail)
				util.rz_strbuf_fini(&line)
				if !ok {
					return
				}
			}
			number += 1
			rest = ([^]u8)(newline)[1:]
		}
	}
	if line.length > 0 {
		parse_line(root, &line, number, with_tail)
	}
}

// Returns the root node of the signatures in the buffer, up to the first invalid
// line. info can be nil.
@(export)
rz_sign_flirt_parse_string_pattern_from_buffer :: proc "c" (
	buffer: ^util.Buffer,
	optimization: Flirt_Optimization,
	info: ^Flirt_Info,
) -> ^Flirt_Node {
	if !util.precondition(buffer != nil) {
		return nil
	}
	if !is_valid_optimization(optimization, #procedure) {
		return nil
	}
	root := root_new(
		"FLIRT: cannot allocate root node\n",
		"FLIRT: cannot allocate root node child list\n",
		#procedure,
	)
	if root == nil {
		return nil
	}
	parse_lines(root, buffer, optimization != .Max)
	if !arrange_nodes(root, optimization) {
		rz_sign_flirt_node_free(root)
		return nil
	}
	if info != nil {
		info.type = .Pat
		info.u.pat.n_modules = rz_sign_flirt_node_count_nodes(root)
	}
	return root
}

@(private = "file")
append_hex_byte :: #force_inline proc "contextless" (line: ^util.String_Buffer, value: u8) {
	digits := "0123456789ABCDEF"
	text := [2]u8{digits[value >> 4], digits[value & 0xf]}
	util.rz_strbuf_append_n(line, raw_data(&text), len(text))
}

@(private = "file")
append_functions :: proc "contextless" (line: ^util.String_Buffer, functions: ^util.List, mark: u8) {
	for it := list_first(functions); it != nil; it = it.next {
		function := (^Flirt_Function)(it.val)
		// Only the marks of public functions tell whether they are local.
		local_mark: cstring = "@" if mark == ':' && function.is_local else ""
		util.rz_strbuf_appendf(line, "%c%04X%s ", c.int(mark), function.offset, local_mark)
		util.rz_strbuf_append(line, cstring(raw_data(&function.name)))
		util.rz_strbuf_append(line, " ")
	}
}

@(private = "file")
append_tail :: proc "contextless" (line: ^util.String_Buffer, tail_bytes: ^util.List) {
	offset: u32
	for it := list_first(tail_bytes); it != nil; it = it.next {
		tail_byte := (^Flirt_Tail_Byte)(it.val)
		for offset < u32(tail_byte.offset) {
			util.rz_strbuf_append_n(line, raw_data(string("..")), 2)
			offset += 1
		}
		append_hex_byte(line, tail_byte.value)
		offset += 1
	}
}

// Write a line for each module below node. line has the pattern of its parents,
// and has more behind it afterwards.
@(private = "file")
write_node :: proc "contextless" (node: ^Flirt_Node, buffer: ^util.Buffer, line: ^util.String_Buffer) {
	for value, i in node.pattern_bytes[:node.length] {
		if node.pattern_mask[i] == 0xff {
			append_hex_byte(line, value)
		} else {
			util.rz_strbuf_append_n(line, raw_data(string("..")), 2)
		}
	}
	if list_length(node.child_list) > 0 {
		length := line.length
		for it := node.child_list.head; it != nil; it = it.next {
			util.rz_strbuf_slice(line, 0, length)
			write_node((^Flirt_Node)(it.val), buffer, line)
		}
		return
	}

	for line.length < 2 * FLIRT_MAX_PRELUDE_SIZE {
		util.rz_strbuf_append_n(line, raw_data(string(".")), 1)
	}
	length := line.length
	for it := list_first(node.module_list); it != nil; it = it.next {
		module := (^Flirt_Module)(it.val)
		util.rz_strbuf_slice(line, 0, length)
		util.rz_strbuf_appendf(line, " %02X %04X %04X ", module.crc_length, module.crc16, module.length)
		append_functions(line, module.public_functions, ':')
		append_functions(line, module.referenced_functions, '^')
		append_tail(line, module.tail_bytes)
		util.rz_strbuf_append(line, "\n")
		util.rz_buf_append_bytes(buffer, util.rz_strbuf_get(line), u64(line.length))
	}
}

// Append the signatures below root to the buffer.
@(export)
rz_sign_flirt_write_string_pattern_to_buffer :: proc "c" (root: ^Flirt_Node, buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(root != nil && buffer != nil) {
		return false
	}
	for it := list_first(root.child_list); it != nil; it = it.next {
		line: util.String_Buffer
		write_node((^Flirt_Node)(it.val), buffer, &line)
		util.rz_strbuf_fini(&line)
	}
	util.rz_buf_append_string(buffer, "---\n")
	return true
}
