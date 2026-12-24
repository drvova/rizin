// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2023 Siguza <siguza@siguza.net>
// SPDX-FileCopyrightText: 2019 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The types of rz_cf_dict.h, the values of a property list in XML.
// test_cf_dict_layout checks the C side of the layouts.

// Mirrors RzCFValueType.
Cf_Type :: enum c.int {
	Invalid,
	Dict,
	Array,
	String,
	Integer,
	Data,
	Null,
	True,
	False,
}

// Mirrors RzCFValue, the start of all types of values, and RzCFValueBool and
// RzCFValueNULL which have nothing else.
Cf_Value :: struct {
	type: Cf_Type,
}

// Mirrors RzCFKeyValue.
Cf_Pair :: struct {
	key:   cstring,
	value: ^Cf_Value,
}

// Mirrors RzCFValueDict.
Cf_Dict :: struct {
	using base: Cf_Value,
	// Elements are ^Cf_Pair, in the order of the text. Keys can be repeated.
	pairs:      ^util.List,
}

// Mirrors RzCFValueArray.
Cf_Array :: struct {
	using base: Cf_Value,
	// Elements are ^Cf_Value.
	values:     ^util.List,
}

// Mirrors RzCFValueString.
Cf_String :: struct {
	using base: Cf_Value,
	value:      cstring,
}

// Mirrors RzCFValueInteger.
Cf_Integer :: struct {
	using base: Cf_Value,
	value:      u64,
}

// Mirrors RzCFValueData.
Cf_Data :: struct {
	using base: Cf_Value,
	value:      ^util.Buffer,
}

// Mirrors RZ_CF_OPTION_*.
CF_OPTION_SKIP_NSDATA :: 1
CF_OPTION_SUPPORT_IDREF :: 2

when size_of(rawptr) == 8 {
	#assert(size_of(Cf_Value) == 4)
	#assert(size_of(Cf_Pair) == 16)
	#assert(offset_of(Cf_Pair, value) == 8)
	#assert(offset_of(Cf_Dict, pairs) == 8)
	#assert(offset_of(Cf_Array, values) == 8)
	#assert(offset_of(Cf_String, value) == 8)
	#assert(offset_of(Cf_Integer, value) == 8)
	#assert(offset_of(Cf_Data, value) == 8)
}

// Mirrors yxml_ret_t of the subproject yxml.
@(private = "file")
Xml_Token :: enum c.int {
	Unexpected_End  = -5,
	Reference_Error = -4,
	Close_Error     = -3,
	Stack_Overflow  = -2,
	Syntax_Error    = -1,
	Ok              = 0,
	Element_Start   = 1,
	Content         = 2,
	Element_End     = 3,
	Attribute_Start = 4,
	Attribute_Value = 5,
	Attribute_End   = 6,
	Pi_Start        = 7,
	Pi_Content      = 8,
	Pi_End          = 9,
}

// Mirrors yxml_t.
@(private = "file")
Xml_Parser :: struct {
	elem:         cstring,
	// The last characters of an attribute or a content.
	data:         [8]u8,
	attr:         cstring,
	pi:           cstring,
	byte:         u64,
	total:        u64,
	line:         u32,
	state:        c.int,
	// The names of the open elements.
	stack:        [^]u8,
	stack_size:   c.size_t,
	stack_length: c.size_t,
	reflen:       c.uint,
	quote:        c.uint,
	next_state:   c.int,
	ignore:       c.uint,
	string:       [^]u8,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Xml_Parser, attr) == 16)
	#assert(offset_of(Xml_Parser, line) == 48)
	#assert(offset_of(Xml_Parser, stack) == 56)
	#assert(offset_of(Xml_Parser, string) == 96)
	#assert(size_of(Xml_Parser) == 104)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	yxml_init :: proc(parser: ^Xml_Parser, stack: rawptr, stack_size: c.size_t) ---
	yxml_parse :: proc(parser: ^Xml_Parser, character: c.int) -> Xml_Token ---
	yxml_eof :: proc(parser: ^Xml_Parser) -> Xml_Token ---
}

@(private = "file")
XML_STACK_SIZE :: 4096

// The name of an open element needs at least 2 bytes of the stack of yxml. There
// is one more state for the outside of the root, and one for an attribute.
@(private = "file")
MAX_STATES :: XML_STACK_SIZE / 2 + 2

// Limit of the memory for copies of elements which IDREF refers to. Nested
// references grow exponentially.
@(private = "file")
MAX_CLONED_SIZE :: 0x10000000
@(private = "file")
CLONED_NODE_SIZE :: 64
// Limit of the depth of these copies, which are handled recursively. A chain of
// references can nest them very deeply.
@(private = "file")
MAX_CLONED_DEPTH :: 1024

@(private = "file")
Phase :: enum c.int {
	Root,
	In_Dict,
	In_Array,
	In_Key,
	In_Scalar,
	// An element without a value.
	In_Ignored,
	In_Attribute_Id,
	In_Attribute_Idref,
}

@(private = "file")
Id_State :: enum {
	None,
	Set,
	Reference,
}

// An open element.
@(private = "file")
State :: struct {
	phase:      Phase,
	id_state:   Id_State,
	id:         u32,
	value_type: Cf_Type,
	// The last key of a dict without a value yet.
	key:        cstring,
	dict:       ^Cf_Dict,
	array:      ^Cf_Array,
}

@(private = "file")
Parser :: struct {
	using memory: ^Parser_Memory,
	xml:          Xml_Parser,
	skip_data:    bool,
	// The first one is above of the root element.
	states_count: int,
	// Borrowed ^Cf_Value by ID, nil if they are not supported.
	ids:          ^util.HtUP,
	// ^Cf_Value without a dict or array for them. IDs can refer to them.
	orphans:      ^util.List,
	// The text of the current element or attribute.
	content:      util.String_Buffer,
	cloned_size:  u64,
	result:       ^Cf_Dict,
}

@(private = "file")
Parser_Memory :: struct {
	states:    [MAX_STATES]State,
	xml_stack: [XML_STACK_SIZE]u8,
}

@(private = "file")
new_value :: proc "contextless" ($T: typeid, type: Cf_Type) -> ^T {
	value := new_zeroed(T)
	if value != nil {
		value.type = type
	}
	return value
}

@(private = "file")
free_pair :: proc "c" (pair: rawptr) {
	pair := (^Cf_Pair)(pair)
	util.free(rawptr(pair.key))
	free_value(pair.value)
	util.free(pair)
}

@(private = "file")
free_value :: proc "c" (value: rawptr) {
	if value == nil {
		return
	}
	#partial switch (^Cf_Value)(value).type {
	case .Dict:
		util.rz_list_free((^Cf_Dict)(value).pairs)
	case .Array:
		util.rz_list_free((^Cf_Array)(value).values)
	case .String:
		util.free(rawptr((^Cf_String)(value).value))
	case .Data:
		util.rz_buf_free((^Cf_Data)(value).value)
	}
	util.free(value)
}

@(private = "file")
new_dict :: proc "contextless" () -> ^Cf_Dict {
	dict := new_value(Cf_Dict, .Dict)
	if dict == nil {
		return nil
	}
	dict.pairs = util.rz_list_newf(free_pair)
	if dict.pairs == nil {
		util.free(dict)
		return nil
	}
	return dict
}

@(private = "file")
new_array :: proc "contextless" () -> ^Cf_Array {
	array := new_value(Cf_Array, .Array)
	if array == nil {
		return nil
	}
	array.values = util.rz_list_newf(free_value)
	if array.values == nil {
		util.free(array)
		return nil
	}
	return array
}

// Takes the ownership of the key and the value.
@(private = "file")
add_pair :: proc "contextless" (dict: ^Cf_Dict, key: cstring, value: ^Cf_Value) -> bool {
	pair := new_zeroed(Cf_Pair)
	if pair == nil {
		util.free(rawptr(key))
		free_value(value)
		return false
	}
	pair^ = {key, value}
	util.rz_list_push(dict.pairs, pair)
	return true
}

@(private = "file")
new_data :: proc "contextless" (text: cstring) -> ^Cf_Data {
	length := util.strlen(text)
	// Up to 3 bytes are written for the last, partial group.
	bytes := new_zeroed_array(u8, u64(length / 4 * 3 + 3))
	if bytes == nil {
		return nil
	}
	size := util.rz_base64_decode(bytes, ([^]u8)(text), i64(length))
	data := new_value(Cf_Data, .Data) if size >= 0 else nil
	if data == nil {
		util.free(bytes)
		return nil
	}
	data.value = util.rz_buf_new_with_pointers(bytes, u64(size), true)
	return data
}

@(private = "file")
finish_state :: proc "contextless" (state: ^State) {
	util.free(rawptr(state.key))
	free_value(state.dict)
	free_value(state.array)
}

@(private = "file")
push :: proc "contextless" (p: ^Parser, phase: Phase) -> ^State {
	if p.states_count == MAX_STATES {
		return nil
	}
	state := &p.states[p.states_count]
	state^ = {
		phase = phase,
	}
	p.states_count += 1
	return state
}

@(private = "file")
push_scalar :: proc "contextless" (p: ^Parser, type: Cf_Type) -> bool {
	state := push(p, .In_Scalar)
	if state == nil {
		return false
	}
	state.value_type = type
	return true
}

@(private = "file")
current :: #force_inline proc "contextless" (p: ^Parser) -> ^State {
	return &p.states[p.states_count - 1]
}

// Take the text of the current element, nil if it has none.
@(private = "file")
take_content :: proc "contextless" (p: ^Parser) -> cstring {
	return cstring(util.rz_strbuf_drain_nofree(&p.content)) if util.rz_strbuf_length(&p.content) != 0 else nil
}

@(private = "file")
element_start :: proc "contextless" (p: ^Parser) -> bool {
	parent := current(p)
	// The text before the element is usually only whitespace.
	util.rz_strbuf_fini(&p.content)
	switch name := string(p.xml.elem); name {
	case "dict":
		state := push(p, .In_Dict)
		if state == nil {
			return false
		}
		state.dict = new_dict()
		return state.dict != nil
	case "array":
		state := push(p, .In_Array)
		if state == nil {
			return false
		}
		state.array = new_array()
		return state.array != nil
	case "key":
		if parent.phase == .In_Dict {
			return push(p, .In_Key) != nil
		}
	case "string":
		return push_scalar(p, .String)
	case "integer":
		return push_scalar(p, .Integer)
	case "data":
		return push(p, .In_Ignored) != nil if p.skip_data else push_scalar(p, .Data)
	case "true":
		return push_scalar(p, .True)
	case "false":
		return push_scalar(p, .False)
	}
	util.rz_log(
		"element_start",
		#file,
		#line,
		.Error,
		nil,
		"Missing next state for elem: %s phase: %d\n",
		p.xml.elem,
		c.int(parent.phase),
	)
	// Elements above of the root dict, like plist, are transparent.
	return push(p, .Root if parent.phase == .Root else .In_Ignored) != nil
}

@(private = "file")
resolve_reference :: proc "contextless" (p: ^Parser, state: ^State) -> ^Cf_Value {
	value := (^Cf_Value)(util.ht_up_find(p.ids, u64(state.id), nil))
	if value == nil {
		util.rz_log("resolve_reference", #file, #line, .Error, nil, "Missing value for IDREF %u\n", state.id)
		return nil
	}
	if state.phase == .In_Dict && state.dict.pairs.length != 0 {
		log_error("Dict with IDREF already has elements\n", "resolve_reference")
		return nil
	}
	if state.phase == .In_Array && state.array.values.length != 0 {
		log_error("Array with IDREF already has elements\n", "resolve_reference")
		return nil
	}
	if state.phase == .In_Scalar && util.rz_strbuf_length(&p.content) != 0 {
		log_error("Element with IDREF already has content\n", "resolve_reference")
		return nil
	}
	return clone_value(p, value, 0)
}

@(private = "file")
take_scalar :: proc "contextless" (p: ^Parser, type: Cf_Type) -> ^Cf_Value {
	if type == .True || type == .False {
		return new_value(Cf_Value, type)
	}
	text := take_content(p)
	if text == nil {
		return new_value(Cf_Value, .Null)
	}
	#partial switch type {
	case .String:
		if value := new_value(Cf_String, .String); value != nil {
			value.value = text
			return value
		}
	case .Integer:
		value := new_value(Cf_Integer, .Integer)
		if value != nil {
			value.value = util.rz_num_get(nil, text)
		}
		util.free(rawptr(text))
		return value
	case .Data:
		value := new_data(text)
		util.free(rawptr(text))
		return value
	}
	util.free(rawptr(text))
	return nil
}

// Take the value of an element, nil on failure and for ignored elements.
@(private = "file")
take_value :: proc "contextless" (p: ^Parser, state: ^State) -> ^Cf_Value {
	value: ^Cf_Value
	#partial switch state.phase {
	case .In_Dict:
		value = state.dict
		state.dict = nil
	case .In_Array:
		value = state.array
		state.array = nil
	case .In_Scalar:
		value = take_scalar(p, state.value_type)
	}
	if p.ids != nil && state.id_state == .Set {
		if value != nil {
			util.ht_up_update(p.ids, u64(state.id), value)
		} else {
			util.rz_log("take_value", #file, #line, .Warn, nil, "Missing value for ID %u\n", state.id)
		}
	}
	return value
}

@(private = "file")
add_to_dict :: proc "contextless" (parent: ^State, value: ^Cf_Value, is_ignored: bool) -> bool {
	key := parent.key
	parent.key = nil
	if value == nil {
		if !is_ignored {
			log_text(.Error, "Missing value for key %s\n", key if key != nil else "", "add_to_dict")
		}
		util.free(rawptr(key))
		return is_ignored
	}
	if key == nil {
		log_error("Value without a key\n", "add_to_dict")
		free_value(value)
		return false
	}
	return add_pair(parent.dict, key, value)
}

@(private = "file")
add_to_array :: proc "contextless" (parent: ^State, value: ^Cf_Value, is_ignored: bool) -> bool {
	if value == nil {
		if !is_ignored {
			log_error("Missing value for array\n", "add_to_array")
		}
		return is_ignored
	}
	util.rz_list_push(parent.array.values, value)
	return true
}

@(private = "file")
close_root :: proc "contextless" (p: ^Parser, state: ^State) -> bool {
	if state.phase == .Root {
		return true
	}
	if state.phase != .In_Dict {
		log_error("Root element is not a dict\n", "close_root")
		return false
	}
	p.result = state.dict
	state.dict = nil
	return true
}

@(private = "file")
close_element :: proc "contextless" (p: ^Parser, state, parent: ^State) -> bool {
	if parent.phase == .Root {
		return close_root(p, state)
	}
	if state.phase == .In_Key {
		key := take_content(p)
		if key == nil {
			log_error("NULL key is not supported\n", "close_element")
			return false
		}
		util.free(rawptr(parent.key))
		parent.key = key
		return true
	}
	value: ^Cf_Value
	if p.ids != nil && state.id_state == .Reference {
		value = resolve_reference(p, state)
		if value == nil {
			return false
		}
	} else {
		value = take_value(p, state)
	}
	is_ignored := state.phase == .In_Ignored
	#partial switch parent.phase {
	case .In_Dict:
		return add_to_dict(parent, value, is_ignored)
	case .In_Array:
		return add_to_array(parent, value, is_ignored)
	}
	if value != nil {
		util.rz_list_push(p.orphans, value)
	}
	return true
}

@(private = "file")
element_end :: proc "contextless" (p: ^Parser) -> bool {
	if p.states_count < 2 {
		return false
	}
	state := current(p)
	p.states_count -= 1
	ok := close_element(p, state, current(p))
	finish_state(state)
	util.rz_strbuf_fini(&p.content)
	return ok
}

@(private = "file")
attribute_start :: proc "contextless" (p: ^Parser) -> bool {
	state := current(p)
	if p.ids == nil || state.phase != .In_Dict && state.phase != .In_Array && state.phase != .In_Scalar {
		return true
	}
	phase: Phase
	switch string(p.xml.attr) {
	case "ID":
		phase = .In_Attribute_Id
	case "IDREF":
		phase = .In_Attribute_Idref
	case:
		return true
	}
	if state.id_state != .None {
		log_error("Cannot have ID and IDREF on the same element", "attribute_start")
		return false
	}
	return push(p, phase) != nil
}

@(private = "file")
is_in_id_attribute :: #force_inline proc "contextless" (p: ^Parser) -> bool {
	phase := current(p).phase
	return phase == .In_Attribute_Id || phase == .In_Attribute_Idref
}

@(private = "file")
attribute_end :: proc "contextless" (p: ^Parser) {
	if !is_in_id_attribute(p) {
		return
	}
	id_state: Id_State = .Set if current(p).phase == .In_Attribute_Id else .Reference
	p.states_count -= 1
	element := current(p)
	element.id = u32(util.rz_num_get(nil, cstring(util.rz_strbuf_get(&p.content))))
	element.id_state = id_state
	util.rz_strbuf_fini(&p.content)
}

@(private = "file")
handle_token :: proc "contextless" (p: ^Parser, token: Xml_Token) -> bool {
	#partial switch token {
	case .Element_Start:
		return element_start(p)
	case .Element_End:
		return element_end(p)
	case .Content:
		return current(p).phase == .In_Ignored || util.rz_strbuf_append(&p.content, cstring(&p.xml.data[0]))
	case .Attribute_Start:
		return attribute_start(p)
	case .Attribute_Value:
		return !is_in_id_attribute(p) || util.rz_strbuf_append(&p.content, cstring(&p.xml.data[0]))
	case .Attribute_End:
		attribute_end(p)
	}
	return true
}

// Parse until the root dict is complete, or to a zero byte or the end. Returns
// false if the text is malformed.
@(private = "file")
run :: proc "contextless" (p: ^Parser, buffer: ^util.Buffer, offset, size: u64) -> bool {
	CHUNK_SIZE :: 4096
	chunk: [CHUNK_SIZE]u8 = ---
	for done := u64(0); done < size; {
		length := util.rz_buf_read_at(buffer, offset + done, &chunk[0], min(size - done, CHUNK_SIZE))
		if length <= 0 {
			return true
		}
		for character in chunk[:length] {
			if character == 0 {
				return true
			}
			token := yxml_parse(&p.xml, c.int(character))
			if token < .Ok {
				util.rz_log(
					"run",
					#file,
					#line,
					.Error,
					nil,
					"Parsing error at :%u:%llu byte offset %llu\n",
					p.xml.line,
					c.ulonglong(p.xml.byte),
					c.ulonglong(p.xml.total),
				)
				return false
			}
			if token != .Ok && !handle_token(p, token) {
				return false
			}
			if p.result != nil {
				return true
			}
		}
		done += u64(length)
	}
	return true
}

@(private = "file")
init_parser :: proc "contextless" (p: ^Parser, options: c.int) -> bool {
	util.rz_strbuf_init(&p.content)
	p.memory = (^Parser_Memory)(util.malloc(size_of(Parser_Memory)))
	p.orphans = util.rz_list_newf(free_value)
	if p.memory == nil || p.orphans == nil {
		return false
	}
	p.skip_data = options & CF_OPTION_SKIP_NSDATA != 0
	if options & CF_OPTION_SUPPORT_IDREF != 0 {
		p.ids = util.ht_up_new(nil, nil)
		if p.ids == nil {
			return false
		}
	}
	yxml_init(&p.xml, &p.xml_stack[0], XML_STACK_SIZE)
	return push(p, .Root) != nil
}

@(private = "file")
finish_parser :: proc "contextless" (p: ^Parser) {
	for i in 0 ..< p.states_count {
		finish_state(&p.states[i])
	}
	util.free(p.memory)
	util.rz_list_free(p.orphans)
	util.ht_up_free(p.ids)
	util.rz_strbuf_fini(&p.content)
}

// Parse a property list in XML, like the info of the kexts in a kernelcache. The
// text at the offset has at most size bytes, it ends earlier at a zero byte or at
// the end of the root dict. options are flags CF_OPTION_*. Returns the root dict
// for the caller to free, or nil if there is no complete one.
//
// Values whose type is not supported and data which is skipped are left out
// together with their key.
@(export)
rz_cf_value_dict_parse :: proc "c" (buffer: ^util.Buffer, offset, size: u64, options: c.int) -> ^Cf_Dict {
	p: Parser
	defer finish_parser(&p)
	if init_parser(&p, options) && run(&p, buffer, offset, size) && yxml_eof(&p.xml) < .Ok {
		log_error("Invalid xml\n", "rz_cf_value_dict_parse")
	}
	return p.result
}

@(export)
rz_cf_value_dict_free :: proc "c" (dict: ^Cf_Dict) {
	if !util.precondition(dict != nil) {
		return
	}
	free_value(dict)
}

@(private = "file")
clone_dict :: proc "contextless" (p: ^Parser, dict: ^Cf_Dict, depth: int) -> ^Cf_Dict {
	copied := new_dict()
	if copied == nil {
		return nil
	}
	node := dict.pairs.head
	for item in next_value(&node) {
		pair := (^Cf_Pair)(item)
		value := clone_value(p, pair.value, depth + 1)
		if value == nil || !add_pair(copied, util.rz_str_dup(pair.key), value) {
			free_value(copied)
			return nil
		}
	}
	return copied
}

@(private = "file")
clone_array :: proc "contextless" (p: ^Parser, array: ^Cf_Array, depth: int) -> ^Cf_Array {
	copied := new_array()
	if copied == nil {
		return nil
	}
	node := array.values.head
	for item in next_value(&node) {
		value := clone_value(p, (^Cf_Value)(item), depth + 1)
		if value == nil {
			free_value(copied)
			return nil
		}
		util.rz_list_push(copied.values, value)
	}
	return copied
}

@(private = "file")
clone_data :: proc "contextless" (data: ^Cf_Data) -> ^Cf_Data {
	copied := new_value(Cf_Data, .Data)
	if copied == nil {
		return nil
	}
	copied.value = util.rz_buf_new_with_buf(data.value)
	if copied.value == nil {
		util.free(copied)
		return nil
	}
	return copied
}

@(private = "file")
clone_string :: proc "contextless" (text: ^Cf_String) -> ^Cf_String {
	copied := new_value(Cf_String, .String)
	if copied == nil {
		return nil
	}
	copied.value = util.rz_str_dup(text.value)
	if copied.value == nil {
		util.free(copied)
		return nil
	}
	return copied
}

// Returns nil if the value is nested too deeply, or if the copies of the whole text
// need too much memory. depth is the number of copied dicts and arrays around it.
@(private = "file")
clone_value :: proc "contextless" (p: ^Parser, value: ^Cf_Value, depth: int) -> ^Cf_Value {
	if depth > MAX_CLONED_DEPTH {
		log_error("The elements with an IDREF are nested too deeply\n", "clone_value")
		return nil
	}
	size := u64(CLONED_NODE_SIZE)
	#partial switch value.type {
	case .String:
		size += u64(util.strlen((^Cf_String)(value).value))
	case .Data:
		size += util.rz_buf_size((^Cf_Data)(value).value)
	}
	if size > MAX_CLONED_SIZE - p.cloned_size {
		log_error("The elements with an IDREF are too large\n", "clone_value")
		return nil
	}
	p.cloned_size += size

	switch value.type {
	case .Dict:
		return clone_dict(p, (^Cf_Dict)(value), depth)
	case .Array:
		return clone_array(p, (^Cf_Array)(value), depth)
	case .String:
		return clone_string((^Cf_String)(value))
	case .Data:
		return clone_data((^Cf_Data)(value))
	case .Integer:
		copied := new_value(Cf_Integer, .Integer)
		if copied != nil {
			copied.value = (^Cf_Integer)(value).value
		}
		return copied
	case .Null, .True, .False:
		return new_value(Cf_Value, value.type)
	case .Invalid:
	}
	return nil
}

@(private = "file")
print_string :: proc "contextless" (text: ^Cf_String) {
	escaped := util.rz_str_replace(([^]u8)(util.rz_str_dup(text.value)), "\"", "\\\"", 1)
	libc.printf("\"%s\"", escaped)
	util.free(escaped)
}

// Print a value as JSON. Binary data is only shown as "...".
@(export)
rz_cf_value_print :: proc "c" (value: ^Cf_Value) {
	if value == nil {
		return
	}
	switch value.type {
	case .Dict:
		libc.printf("{")
		node := (^Cf_Dict)(value).pairs.head
		for item in next_value(&node) {
			pair := (^Cf_Pair)(item)
			libc.printf("\"%s\":", pair.key)
			rz_cf_value_print(pair.value)
			if node != nil {
				libc.printf(",")
			}
		}
		libc.printf("}")
	case .Array:
		libc.printf("[")
		node := (^Cf_Array)(value).values.head
		for item in next_value(&node) {
			rz_cf_value_print((^Cf_Value)(item))
			if node != nil {
				libc.printf(",")
			}
		}
		libc.printf("]")
	case .String:
		print_string((^Cf_String)(value))
	case .Integer:
		libc.printf("%llu", c.ulonglong((^Cf_Integer)(value).value))
	case .Data:
		libc.printf("\"...\"")
	case .Null:
		libc.printf("null")
	case .True:
		libc.printf("true")
	case .False:
		libc.printf("false")
	case .Invalid:
	}
}
