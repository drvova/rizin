// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Yaroslav Stavnichiy <yarosla@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_num_str_to_double :: proc(text: cstring, end: ^[^]u8) -> f64 ---
}

@(private = "file")
MAX_DEPTH :: 1024

// DBL_MIN, the smallest normalized double.
@(private = "file")
MIN_NORMAL_DOUBLE :: 0h00100000_00000000

// Mirrors RzJsonType in rz_json.h.
Json_Type :: enum c.int {
	Null,
	Object,
	Array,
	String,
	Integer,
	Double,
	Boolean,
}

// The value of an integer, double or boolean.
Json_Number :: struct {
	using integer: struct #raw_union {
		unsigned: u64,
		signed:   i64,
	},
	// For integers the rounded value, whose sign tells which of the fields above
	// is valid.
	double:        f64,
}

Json_Children :: struct {
	count: c.size_t,
	first: ^Json,
	last:  ^Json,
}

// Mirrors RzJson in rz_json.h, a node of a parsed document. The strings point
// into the parsed text.
Json :: struct {
	type:        Json_Type,
	// Only set for members of an object.
	key:         cstring,
	using value: struct #raw_union {
		text:     cstring,
		number:   Json_Number,
		// Of objects and arrays, in input order.
		children: Json_Children,
	},
	next:        ^Json,
}

// test_json_layout checks the C side of the same layout.
#assert(offset_of(Json, key) == size_of(rawptr))
#assert(offset_of(Json, value) == 2 * size_of(rawptr))
#assert(offset_of(Json_Number, double) == size_of(u64))
#assert(offset_of(Json_Children, first) == size_of(c.size_t))
#assert(offset_of(Json_Children, last) == 2 * size_of(c.size_t))
#assert(size_of(rawptr) != 8 || offset_of(Json, next) == 40)
#assert(size_of(Json) == offset_of(Json, next) + size_of(rawptr))

@(private = "file")
Parser :: struct {
	// With the terminating NUL. Parsing strings replaces their escape sequences
	// in place, unless is_strict is set.
	text:      []u8,
	position:  int,
	// Accept only RFC 8259 syntax. Does not change the text or create nodes.
	is_strict: bool,
}

@(private = "file")
make_parser :: proc "contextless" (text: [^]u8, is_strict: bool) -> Parser {
	return {text = text[:strlen(cstring(text)) + 1], is_strict = is_strict}
}

@(private = "file")
is_space :: #force_inline proc "contextless" (character: u8) -> bool {
	return character == ' ' || character == '\t' || character == '\n' || character == '\r'
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

// Append a new node to parent. The node is nil if parent is, because nothing
// has to be stored then. Returns false if the allocation failed.
@(private = "file")
add_node :: proc "contextless" (parent: ^Json, type: Json_Type, key: cstring) -> (node: ^Json, ok: bool) {
	if parent == nil {
		return nil, true
	}
	node = (^Json)(calloc(1, size_of(Json)))
	if node == nil {
		return nil, false
	}
	node.type = type
	node.key = key
	if parent.children.last == nil {
		parent.children.first = node
	} else {
		parent.children.last.next = node
	}
	parent.children.last = node
	parent.children.count += 1
	return node, true
}

@(private = "file")
skip_line_comment :: proc "contextless" (parser: ^Parser) -> bool {
	for character, i in parser.text[parser.position + 2:] {
		if character == '\n' {
			parser.position += i + 3
			return true
		}
	}
	return false
}

@(private = "file")
skip_block_comment :: proc "contextless" (parser: ^Parser) -> bool {
	content := parser.text[parser.position + 2:]
	for i := 1; i < len(content); i += 1 {
		if content[i] == '/' && content[i - 1] == '*' {
			parser.position += i + 3
			return true
		}
	}
	return false
}

// Skip whitespace, and comments unless parsing strictly. Returns false on an
// invalid comment.
@(private = "file")
skip_blanks :: proc "contextless" (parser: ^Parser) -> bool {
	for {
		character := parser.text[parser.position]
		if is_space(character) {
			parser.position += 1
			continue
		}
		if parser.is_strict || character != '/' {
			return true
		}
		switch parser.text[parser.position + 1] {
		case '/':
			skip_line_comment(parser) or_return
		case '*':
			skip_block_comment(parser) or_return
		case:
			return false
		}
	}
}

// Move past keyword if it is at the current position.
@(private = "file")
accept :: proc "contextless" (parser: ^Parser, keyword: string) -> bool {
	rest := parser.text[parser.position:]
	if len(rest) < len(keyword) || string(rest[:len(keyword)]) != keyword {
		return false
	}
	parser.position += len(keyword)
	return true
}

// Parse the four digits of a UTF-16 code unit.
@(private = "file")
parse_code_unit :: proc "contextless" (parser: ^Parser) -> (unit: Code_Point, ok: bool) {
	bytes: [2]u8
	for i in 0 ..< 4 {
		if rz_hex_to_byte(&bytes[i / 2], parser.text[parser.position]) {
			return 0, false
		}
		parser.position += 1
	}
	return Code_Point(bytes[0]) << 8 | Code_Point(bytes[1]), true
}

// Parse the rest of an escape sequence after "\u", which may be followed by
// another one for the second half of a surrogate pair.
@(private = "file")
parse_code_point :: proc "contextless" (parser: ^Parser) -> (code_point: Code_Point, ok: bool) {
	code_point = parse_code_unit(parser) or_return
	switch code_point {
	case 0xd800 ..< 0xdc00:
		accept(parser, "\\u") or_return
		low := parse_code_unit(parser) or_return
		if low < 0xdc00 || low >= 0xe000 {
			return 0, false
		}
		return 0x10000 + (code_point - 0xd800) << 10 + (low - 0xdc00), true
	case 0xdc00 ..< 0xe000:
		return code_point, !parser.is_strict
	}
	return code_point, true
}

@(private = "file")
simple_escape_value :: proc "contextless" (character: u8) -> (value: u8, ok: bool) {
	switch character {
	case '\\', '/', '"':
		return character, true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	}
	return 0, false
}

// Returns the position of the first quote, backslash or control character at or
// after start. The terminating NUL is one of the latter.
@(private = "file")
find_special :: proc "contextless" (text: []u8, start: int) -> int {
	ONES :: 0x0101010101010101
	HIGH_BITS :: ONES << 7
	position := start
	for len(text) - position >= size_of(u64) {
		word := u64(intrinsics.unaligned_load((^u64le)(raw_data(text[position:]))))
		// The lowest bit which is set in each term is exact. Borrows can only
		// set wrong ones above it.
		quotes := word ~ (ONES * '"')
		backslashes := word ~ (ONES * '\\')
		found := (quotes - ONES) & ~quotes
		found |= (backslashes - ONES) & ~backslashes
		found |= (word - ONES * ' ') & ~word
		found &= HIGH_BITS
		if found != 0 {
			return position + int(intrinsics.count_trailing_zeros(found) / 8)
		}
		position += size_of(u64)
	}
	for text[position] != '"' && text[position] != '\\' && text[position] >= ' ' {
		position += 1
	}
	return position
}

// Parse a string whose opening quote is at the current position. The result
// points into the text and is only NUL-terminated and without escape sequences if
// the parser is not strict.
@(private = "file")
parse_string :: proc "contextless" (parser: ^Parser) -> (result: cstring, ok: bool) {
	parser.position += 1
	text := parser.text
	start := parser.position
	// Where the next decoded character goes, which is never after position.
	output := start
	for {
		run := parser.position
		end := find_special(text, run)
		if !parser.is_strict && output != run {
			intrinsics.mem_copy(&text[output], &text[run], end - run)
		}
		output += end - run
		parser.position = end + 1

		switch character := text[end]; character {
		case '"':
			if !parser.is_strict {
				text[output] = 0
			}
			return cstring(&text[start]), true
		case '\\':
			escape := text[parser.position]
			if value, is_simple := simple_escape_value(escape); is_simple {
				parser.position += 1
				if !parser.is_strict {
					text[output] = value
				}
				output += 1
			} else if escape == 'u' {
				parser.position += 1
				code_point := parse_code_point(parser) or_return
				if !parser.is_strict {
					output += int(rz_utf8_encode(&text[output], code_point))
				}
			} else if parser.is_strict {
				return nil, false
			} else {
				text[output] = character
				output += 1
			}
		case:
			if character == 0 || parser.is_strict {
				return nil, false
			}
			text[output] = character
			output += 1
		}
	}
}

@(private = "file")
skip_digits :: proc "contextless" (parser: ^Parser) -> bool {
	start := parser.position
	for is_digit(parser.text[parser.position]) {
		parser.position += 1
	}
	return parser.position > start
}

@(private = "file")
skip_strict_number :: proc "contextless" (parser: ^Parser) -> bool {
	accept(parser, "-")
	if !accept(parser, "0") {
		skip_digits(parser) or_return
	}
	if accept(parser, ".") {
		skip_digits(parser) or_return
	}
	if accept(parser, "e") || accept(parser, "E") {
		if !accept(parser, "+") {
			accept(parser, "-")
		}
		skip_digits(parser) or_return
	}
	return true
}

// Parse a decimal integer into both integer fields. Values out of range become
// the nearest limit, and errno is set to ERANGE as by strtoll().
@(private = "file")
parse_integer :: proc "contextless" (parser: ^Parser, number: ^Json_Number) -> bool {
	negative := accept(parser, "-")
	limit := u64(1) << 63 if negative else max(u64)
	// Any digit can be appended to smaller magnitudes.
	first_unsafe :: (u64(1) << 63) / 10
	start := parser.position
	magnitude: u64
	overflow := false
	for ; is_digit(parser.text[parser.position]); parser.position += 1 {
		digit := u64(parser.text[parser.position] - '0')
		if magnitude >= first_unsafe && magnitude > (limit - digit) / 10 {
			overflow = true
		} else {
			magnitude = magnitude * 10 + digit
		}
	}
	libc.errno()^ = 0
	if overflow {
		magnitude = limit
		libc.errno()^ = libc.ERANGE
	}
	number.unsigned = -magnitude if negative else magnitude
	number.double = f64(number.signed) if negative else f64(magnitude)
	return parser.position > start
}

@(private = "file")
parse_number :: proc "contextless" (parser: ^Parser, node: ^Json) -> bool {
	start := parser.position
	parse_integer(parser, &node.number) or_return
	switch parser.text[parser.position] {
	case '.', 'e', 'E':
	case:
		return libc.errno()^ != libc.ERANGE
	}
	node.type = .Double
	libc.errno()^ = 0
	first := ([^]u8)(&parser.text[start])
	end: [^]u8
	value := rz_num_str_to_double(cstring(first), &end)
	node.number.double = value
	parser.position = start + intrinsics.ptr_sub(end, first)
	// Accept underflow, but reject overflow even if rounding returns a finite value.
	return parser.position > start && !(libc.errno()^ == libc.ERANGE && abs(value) > MIN_NORMAL_DOUBLE)
}

// Parse a key and the colon behind it.
@(private = "file")
parse_key :: proc "contextless" (parser: ^Parser) -> (key: cstring, ok: bool) {
	if parser.text[parser.position] != '"' {
		return nil, false
	}
	key = parse_string(parser) or_return
	skip_blanks(parser) or_return
	return key, accept(parser, ":")
}

// Parse the values up to the closing character into node.
@(private = "file")
parse_children :: proc "contextless" (parser: ^Parser, node: ^Json, closing: string, depth: int) -> bool {
	parser.position += 1
	skip_blanks(parser) or_return
	if accept(parser, closing) {
		return true
	}
	for {
		key: cstring
		if closing == "}" {
			key = parse_key(parser) or_return
		}
		parse_value(parser, node, key, depth + 1) or_return
		skip_blanks(parser) or_return
		if accept(parser, closing) {
			return true
		}
		accept(parser, ",") or_return
		skip_blanks(parser) or_return
	}
}

// Parse a value and append it to parent, unless that is nil. The parent of a
// strict parser is always nil.
@(private = "file")
parse_value :: proc "contextless" (parser: ^Parser, parent: ^Json, key: cstring, depth: int) -> bool {
	if depth > MAX_DEPTH {
		return false
	}
	skip_blanks(parser) or_return
	switch parser.text[parser.position] {
	case '{':
		node := add_node(parent, .Object, key) or_return
		return parse_children(parser, node, "}", depth)
	case '[':
		node := add_node(parent, .Array, key) or_return
		return parse_children(parser, node, "]", depth)
	case '"':
		text := parse_string(parser) or_return
		node := add_node(parent, .String, key) or_return
		if node != nil {
			node.text = text
		}
		return true
	case '-', '0' ..= '9':
		if parser.is_strict {
			return skip_strict_number(parser)
		}
		node := add_node(parent, .Integer, key) or_return
		return parse_number(parser, node)
	case 't':
		accept(parser, "true") or_return
		node := add_node(parent, .Boolean, key) or_return
		if node != nil {
			node.number.unsigned = 1
		}
		return true
	case 'f':
		accept(parser, "false") or_return
		_, ok := add_node(parent, .Boolean, key)
		return ok
	case 'n':
		accept(parser, "null") or_return
		_, ok := add_node(parent, .Null, key)
		return ok
	}
	return false
}

@(export)
rz_json_free :: proc "c" (json: ^Json) {
	if json == nil {
		return
	}
	if json.type == .Object || json.type == .Array {
		for child := json.children.first; child != nil; {
			next := child.next
			rz_json_free(child)
			child = next
		}
	}
	free(json)
}

// Parse the value at the start of text, which is modified and must outlive the
// result. The caller releases the result with rz_json_free().
@(export)
rz_json_parse :: proc "c" (text: [^]u8) -> ^Json {
	parser := make_parser(text, false)
	root: Json
	if !parse_value(&parser, &root, nil, 0) {
		rz_json_free(root.children.first)
		return nil
	}
	return root.children.first
}

// Same as rz_json_parse(), but nothing except whitespace and comments may
// follow the value.
@(private = "file")
parse_whole :: proc "contextless" (text: [^]u8) -> ^Json {
	parser := make_parser(text, false)
	root: Json
	if !parse_value(&parser, &root, nil, 0) || !skip_blanks(&parser) || parser.text[parser.position] != 0 {
		rz_json_free(root.children.first)
		return nil
	}
	return root.children.first
}

// Returns whether text is a stream of zero or more RFC 8259 values. The text is
// not modified.
@(export)
rz_json_validate_stream :: proc "c" (text: cstring) -> c.bool {
	if !precondition(text != nil) {
		return false
	}
	is_self_delimiting :: proc "contextless" (character: u8) -> bool {
		return character == '{' || character == '[' || character == '"'
	}
	parser := make_parser(([^]u8)(text), true)
	skip_blanks(&parser)
	for parser.text[parser.position] != 0 {
		first := parser.text[parser.position]
		if !parse_value(&parser, nil, nil, 0) {
			return false
		}
		next := parser.text[parser.position]
		if !is_self_delimiting(first) && next != 0 && !is_space(next) && !is_self_delimiting(next) {
			return false
		}
		skip_blanks(&parser)
	}
	return true
}

@(private = "file")
find_member :: proc "contextless" (json: ^Json, key: string) -> ^Json {
	// Items of an array have no keys, and in a scalar the children overlap the value.
	if json.type != .Object {
		return nil
	}
	for member := json.children.first; member != nil; member = member.next {
		if member.key != nil && string(member.key) == key {
			return member
		}
	}
	return nil
}

// Returns the first member with this key, or nil if there is none.
@(export)
rz_json_get :: proc "c" (json: ^Json, key: cstring) -> ^Json {
	if !precondition(json != nil && key != nil) {
		return nil
	}
	return find_member(json, string(key))
}

// Returns the item or member at a position in input order, or nil if there is
// none.
@(export)
rz_json_item :: proc "c" (json: ^Json, index: c.size_t) -> ^Json {
	if !precondition(json != nil) {
		return nil
	}
	// In a scalar the children overlap the value.
	if json.type != .Array && json.type != .Object {
		return nil
	}
	child := json.children.first
	for skip := index; skip > 0 && child != nil; skip -= 1 {
		child = child.next
	}
	return child
}

// Look up a value by steps of ".key" for a member and "[index]" for an item, as
// in "[0].methods[1].flags[0]". Returns nil if path is empty, invalid or leads to
// nothing.
@(export)
rz_json_get_path :: proc "c" (json: ^Json, path: cstring) -> ^Json {
	if !precondition(json != nil && path != nil) {
		return nil
	}
	path := string(path)
	if path == "" {
		return nil
	}
	current := json
	for path != "" {
		step := path[0]
		path = path[1:]
		switch step {
		case '[':
			end: [^]u8
			index := u64(libc.strtoull(cstring(raw_data(path)), &end, 10))
			size := intrinsics.ptr_sub(end, raw_data(path))
			if size == 0 || size >= len(path) || path[size] != ']' {
				return nil
			}
			path = path[size + 1:]
			current = rz_json_item(current, c.size_t(index))
		case '.':
			size := 0
			for size < len(path) && path[size] != '.' && path[size] != '[' {
				size += 1
			}
			if size == 0 {
				return nil
			}
			current = find_member(current, path[:size])
			path = path[size:]
		case:
			return nil
		}
		if current == nil {
			return nil
		}
	}
	return current
}

// The integer fields share storage. Only the double preserves the sign.
@(private = "file")
is_negative :: #force_inline proc "contextless" (json: ^Json) -> bool {
	return json.number.double < 0
}

@(private = "file")
write_json :: proc "contextless" (json: ^Json, pj: ^Pj, with_key: bool) {
	if json.type < min(Json_Type) || json.type > max(Json_Type) {
		return
	}
	has_key := with_key && json.key != nil
	if has_key {
		pj_k(pj, json.key)
	}
	switch json.type {
	case .Null:
		pj_null(pj)
	case .Object, .Array:
		if json.type == .Object {
			pj_o(pj)
		} else {
			pj_a(pj)
		}
		for child := json.children.first; child != nil; child = child.next {
			write_json(child, pj, true)
		}
		pj_end(pj)
	case .String:
		pj_s(pj, "" if has_key && json.text == nil else json.text)
	case .Integer:
		if is_negative(json) {
			pj_N(pj, json.number.signed)
		} else {
			pj_n(pj, json.number.unsigned)
		}
	case .Double:
		pj_d(pj, json.number.double)
	case .Boolean:
		pj_b(pj, json.number.unsigned != 0)
	}
}

// Write json into pj, together with its key if with_key is set and it has one.
@(export)
rz_json_to_pj :: proc "c" (json: ^Json, pj: ^Pj, with_key: c.bool) {
	if precondition(json != nil && pj != nil) {
		write_json(json, pj, with_key)
	}
}

// Returns the JSON text of a value, which the caller releases with free(), or
// nil on failure. A string without key is returned without quotes and escaping.
@(export)
rz_json_as_string :: proc "c" (json: ^Json, with_key: c.bool) -> [^]u8 {
	if !precondition(json != nil) {
		return nil
	}
	if json.type == .String && (!with_key || json.key == nil) {
		return ([^]u8)(rz_str_dup(json.text))
	}
	pj := pj_new()
	if pj == nil {
		return nil
	}
	write_json(json, pj, with_key)
	return pj_drain(pj)
}

// Compares two strings, of which each may be nil.
@(private = "file")
text_equals :: proc "contextless" (a, b: cstring) -> bool {
	if rawptr(a) == rawptr(b) {
		return true
	}
	return a != nil && b != nil && strcmp(a, b) == 0
}

// Compare an integer with a double without rounding the integer. The range is
// checked before the conversion, and its exclusive upper bound is exact in double.
@(private = "file")
integer_equals_double :: proc "contextless" (json: ^Json, value: f64) -> bool {
	if is_negative(json) {
		signed_limit :: f64(1 << 63)
		if !(value < 0 && value >= -signed_limit) {
			return false
		}
		integer := i64(value)
		return integer == json.number.signed && f64(integer) == value
	}
	unsigned_limit :: f64(1 << 64)
	if !(value >= 0 && value < unsigned_limit) {
		return false
	}
	integer := u64(value)
	return integer == json.number.unsigned && f64(integer) == value
}

// Two objects are equal if each key has the same sequence of values in both.
// Different keys may be in any order.
@(private = "file")
object_equals :: proc "contextless" (a, b: ^Json) -> bool {
	if a.children.count != b.children.count {
		return false
	}
	left, right := a.children.first, b.children.first
	// Objects written in the same order need only one pass.
	for left != nil && right != nil && text_equals(left.key, right.key) {
		value_equals(left, right) or_return
		left = left.next
		right = right.next
	}
	// The common prefix consumed the same number of occurrences of each key.
	for member := left; member != nil; member = member.next {
		skip := 0
		for previous := left; previous != member; previous = previous.next {
			if text_equals(previous.key, member.key) {
				skip += 1
			}
		}
		match := right
		for ; match != nil; match = match.next {
			if text_equals(match.key, member.key) {
				if skip == 0 {
					break
				}
				skip -= 1
			}
		}
		if match == nil {
			return false
		}
		value_equals(member, match) or_return
	}
	return true
}

@(private = "file")
array_equals :: proc "contextless" (a, b: ^Json) -> bool {
	x, y := a.children.first, b.children.first
	for x != nil && y != nil {
		value_equals(x, y) or_return
		x = x.next
		y = y.next
	}
	return x == nil && y == nil
}

@(private = "file")
value_equals :: proc "contextless" (a, b: ^Json) -> bool {
	switch {
	case a.type == .Integer && b.type == .Double:
		return integer_equals_double(a, b.number.double)
	case a.type == .Double && b.type == .Integer:
		return integer_equals_double(b, a.number.double)
	case a.type != b.type:
		return false
	}
	switch a.type {
	case .Null:
		return true
	case .Object:
		return object_equals(a, b)
	case .Array:
		return array_equals(a, b)
	case .String:
		return text_equals(a.text, b.text)
	case .Integer:
		return is_negative(a) == is_negative(b) && a.number.unsigned == b.number.unsigned
	case .Double:
		return a.number.double == b.number.double
	case .Boolean:
		return a.number.unsigned == b.number.unsigned
	}
	return false
}

// Compare two values without their own keys. Objects are equal if every key has
// equal values in the order in which they occur, arrays if all items are equal in
// order, and numbers if their exact values are, so 1 equals 1.0.
@(export)
rz_json_eq :: proc "c" (a, b: ^Json) -> c.bool {
	if !precondition(a != nil && b != nil) {
		return false
	}
	return value_equals(a, b)
}

// Compare two texts, which must contain a single value each, with rz_json_eq().
// Returns false if one is invalid.
@(export)
rz_json_string_eq :: proc "c" (a, b: cstring) -> c.bool {
	if !precondition(a != nil && b != nil) {
		return false
	}
	text_a, text_b := rz_str_dup(a), rz_str_dup(b)
	json_a, json_b: ^Json
	defer {
		free(rawptr(text_a))
		free(rawptr(text_b))
		rz_json_free(json_a)
		rz_json_free(json_b)
	}
	if text_a == nil || text_b == nil {
		return false
	}
	json_a = parse_whole(([^]u8)(text_a))
	if json_a == nil {
		return false
	}
	json_b = parse_whole(([^]u8)(text_b))
	return json_b != nil && value_equals(json_a, json_b)
}
