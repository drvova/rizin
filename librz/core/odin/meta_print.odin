// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The metadata of the analysis: comments, strings, data and so on.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
}

// Mirrors RZ_STRING_ENC_8BIT.
@(private = "file")
ENCODING_8BIT :: util.String_Encoding.Ascii

@(export)
rz_core_spaces_print :: proc "c" (core: ^Core, spaces: ^util.Spaces, state: ^Command_Output) {
	rz_cmd_state_output_array_start(state)
	iterator := util.rz_rbtree_first(spaces.spaces)
	for iterator.length > 0 {
		space := container_of(iterator.path[iterator.length - 1], util.Space, "rb")
		util.rz_rbtree_iter_next(&iterator)
		count := util.rz_spaces_count(spaces, space.name)
		#partial switch state.mode {
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_ks(pj, "name", space.name)
			util.pj_ki(pj, "count", count)
			util.pj_kb(pj, "selected", spaces.current == space)
			util.pj_end(pj)
		case .Quiet:
			cons.rz_cons_printf(core.cons, "%s\n", space.name)
		case .Standard:
			is_selected := spaces.current == nil || spaces.current == space
			cons.rz_cons_printf(
				core.cons,
				"%5d %c %s\n",
				count,
				c.int('*' if is_selected else '.'),
				space.name,
			)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
}

@(private = "file")
escape_string :: proc "contextless" (core: ^Core, item: ^arch.Analysis_Meta_Item) -> [^]u8 {
	options := util.Escape_Options {
		esc_bslash     = core.print.esc_bslash,
		keep_printable = true,
	}
	#partial switch util.String_Encoding(item.subtype) {
	case .Utf8, .Mutf8, .Utf16_LE, .Utf16_BE, .Utf32_LE, .Utf32_BE:
		// All strings of the metadata are already converted
		return util.rz_str_escape_utf8(item.str, &options)
	case .Ibm037, .Ibm290, .Ebcdic_UK, .Ebcdic_US, .Ebcdic_ES, ENCODING_8BIT:
		return util.rz_str_escape_8bit(item.str, false, &options)
	}
	util.warn_if_reached()
	return nil
}

// The owned text to print for the item, nil if there is none.
@(private = "file")
printable_text :: proc "contextless" (core: ^Core, item: ^arch.Analysis_Meta_Item) -> [^]u8 {
	if item.str == nil {
		return nil
	}
	#partial switch item.type {
	case .String:
		return escape_string(core, item)
	case .Format, .Comment:
		return util.rz_str_escape(item.str)
	case .Vartype:
		// Without escapes, to print "char *" and so on
		text := ([^]u8)(util.rz_str_dup(item.str))
		util.rz_str_sanitize(text)
		return text
	}
	text := util.rz_str_escape(item.str)
	util.rz_name_filter(text, 0, true)
	return text
}

@(private = "file")
Highlight_Color :: struct {
	r, g, b: u8,
}

// is_set is false if the text has no escape sequence.
@(private = "file")
highlight_color :: proc "contextless" (item: ^arch.Analysis_Meta_Item) -> (color: Highlight_Color, is_set: bool) {
	alpha: u8
	sequence := libc.strchr(item.str, 0x1b)
	cons.rz_cons_rgb_parse(cstring(sequence), &color.r, &color.g, &color.b, &alpha)
	return color, sequence != nil
}

@(private = "file")
print_json :: proc "contextless" (
	pj: ^util.Pj,
	item: ^arch.Analysis_Meta_Item,
	text: cstring,
	start, size: u64,
) {
	util.pj_o(pj)
	util.pj_kn(pj, "offset", start)
	util.pj_ks(pj, "type", arch.rz_meta_type_to_string(item.type))
	#partial switch item.type {
	case .Highlight:
		util.pj_k(pj, "color")
		if libc.strchr(item.str, 0x1b) != nil {
			color, _ := highlight_color(item)
			name := cons.rz_cons_rgb_tostring(color.r, color.g, color.b)
			util.pj_s(pj, name)
			util.free(rawptr(name))
		} else {
			util.pj_s(pj, text)
		}
	case .String:
		util.pj_k(pj, "name")
		encoded := util.rz_base64_encode_dyn(([^]u8)(item.str), len(item.str))
		util.pj_s(pj, cstring(encoded) if encoded != nil else text)
		util.free(encoded)
		util.pj_ks(pj, "enc", util.rz_str_enc_as_string(util.String_Encoding(item.subtype)))
		util.pj_kb(pj, "ascii", util.rz_str_is_ascii(item.str))
	case:
		util.pj_k(pj, "name")
		util.pj_s(pj, text)
		if item.type == .Data {
			util.pj_kn(pj, "size", size)
		}
	}
	util.pj_end(pj)
}

@(private = "file")
print_text :: proc "contextless" (
	console: ^cons.Cons,
	item: ^arch.Analysis_Meta_Item,
	text: cstring,
	start, size: u64,
	show_full: bool,
	mode: Output_Mode,
) {
	type := arch.rz_meta_type_to_string(item.type)
	is_long := show_full || mode == .Long
	#partial switch item.type {
	case .Comment:
		cons.rz_cons_printf(console, "0x%08llx %s \"%s\"\n", start, type, text)
	case .String:
		encoding := util.rz_str_enc_as_string(util.String_Encoding(item.subtype))
		if util.String_Encoding(item.subtype) == ENCODING_8BIT {
			encoding = "ascii" if util.rz_str_is_ascii(item.str) else "8bit"
		}
		if is_long {
			cons.rz_cons_printf(console, "0x%08llx %s[%llu] \"%s\"\n", start, encoding, size, text)
		} else if mode == .Standard {
			cons.rz_cons_printf(console, "%s[%llu] \"%s\"\n", encoding, size, text)
		} else {
			cons.rz_cons_printf(console, "\"%s\"\n", text)
		}
	case .Hide, .Data:
		if is_long {
			kind := cstring("hidden") if item.type == .Hide else "data"
			cons.rz_cons_printf(console, "0x%08llx %s %s %llu\n", start, kind, type, size)
		} else {
			cons.rz_cons_printf(console, "%llu\n", size)
		}
	case .Magic, .Format:
		if is_long {
			kind := cstring("magic") if item.type == .Magic else "format"
			cons.rz_cons_printf(console, "0x%08llx %s %llu %s\n", start, kind, size, text)
		} else {
			cons.rz_cons_printf(console, "%llu %s\n", size, text)
		}
	case .Vartype:
		cons.rz_cons_printf(console, "0x%08llx %s\n", start, text)
	case .Highlight:
		color, _ := highlight_color(item)
		cons.rz_cons_printf(
			console,
			"%s rgb:%02x%02x%02x @ 0x%08llx\n",
			type,
			c.int(color.r),
			c.int(color.g),
			c.int(color.b),
			start,
		)
	case:
		cons.rz_cons_printf(console, "0x%08llx array[%llu] %s %s\n", start, size, type, text)
	}
}

@(export)
rz_core_meta_print :: proc "c" (
	core: ^Core,
	item: ^arch.Analysis_Meta_Item,
	start, size: u64,
	show_full: c.bool,
	state: ^Command_Output,
) {
	if item.space != nil && item.space != arch.rz_analysis_get_meta_spaces(core.analysis).current {
		return
	}
	text := printable_text(core, item)
	if text == nil && item.type != .Data || item.type == .String && text[0] == 0 {
		util.free(text)
		return
	}
	shown := cstring(text) if text != nil else ""
	if state.mode == .Json {
		print_json(state.d.pj, item, shown, start, size)
	} else {
		print_text(core.cons, item, shown, start, size, bool(show_full), state.mode)
	}
	util.free(text)
}

// Mirrors rz_meta_node_size(). The intervals of the metadata include their end.
@(private = "file")
node_size :: proc "contextless" (node: ^util.Interval_Node) -> u64 {
	return node.end - node.start + 1
}

@(private = "file")
Collection :: struct {
	space:  ^util.Space,
	// Of ^util.Interval_Node
	result: ^util.Pointer_Vector,
}

@(private = "file")
collect_node :: proc "c" (node: ^util.Interval_Node, user: rawptr) -> c.bool {
	collection := (^Collection)(user)
	item := (^arch.Analysis_Meta_Item)(node.data)
	if collection.space == nil || item.space == collection.space {
		pointer: rawptr = node
		util.rz_vector_push(&collection.result.v, &pointer)
	}
	return true
}

@(export)
rz_core_meta_print_list_at :: proc "c" (core: ^Core, addr: u64, state: ^Command_Output) {
	collection := Collection {
		space  = arch.rz_analysis_get_meta_spaces(core.analysis).current,
		result = util.rz_pvector_new(nil),
	}
	if collection.result == nil {
		return
	}
	util.rz_interval_tree_all_at(arch.rz_analysis_get_meta(core.analysis), addr, collect_node, &collection)
	rz_cmd_state_output_array_start(state)
	nodes := ([^]^util.Interval_Node)(collection.result.v.a)[:collection.result.v.len]
	for node in nodes {
		rz_core_meta_print(core, (^arch.Analysis_Meta_Item)(node.data), node.start, node_size(node), true, state)
	}
	util.rz_pvector_free(collection.result)
	rz_cmd_state_output_array_end(state)
}

// Prints the items in the function at the address, or all if it is max(u64).
@(private = "file")
print_items :: proc "contextless" (
	core: ^Core,
	type: arch.Analysis_Meta_Type,
	addr: u64,
	state: ^Command_Output,
) {
	function: ^arch.Analysis_Function
	if addr != max(u64) {
		function = arch.rz_analysis_get_fcn_in(core.analysis, addr, 0)
		if function == nil {
			return
		}
	}
	tree := arch.rz_analysis_get_meta(core.analysis)
	iterator := util.rz_rbtree_first(tree.root)
	for iterator.length > 0 {
		node := (^util.Interval_Node)(iterator.path[iterator.length - 1])
		util.rz_rbtree_iter_next(&iterator)
		item := (^arch.Analysis_Meta_Item)(node.data)
		if item == nil {
			break
		}
		if type != .Any && item.type != type {
			continue
		}
		if function != nil && !arch.rz_analysis_function_contains(function, node.start) {
			continue
		}
		rz_core_meta_print(core, item, node.start, node_size(node), true, state)
	}
}

@(export)
rz_core_meta_print_list_all :: proc "c" (core: ^Core, type: arch.Analysis_Meta_Type, state: ^Command_Output) {
	rz_cmd_state_output_array_start(state)
	print_items(core, type, max(u64), state)
	rz_cmd_state_output_array_end(state)
}

@(export)
rz_core_meta_print_list_in_function :: proc "c" (
	core: ^Core,
	type: arch.Analysis_Meta_Type,
	addr: u64,
	state: ^Command_Output,
) {
	rz_cmd_state_output_array_start(state)
	print_items(core, type, addr, state)
	rz_cmd_state_output_array_end(state)
}

@(export)
rz_core_meta_append :: proc "c" (core: ^Core, comment: cstring, type: arch.Analysis_Meta_Type, addr: u64) {
	previous := arch.rz_meta_get_string(core.analysis, type, addr)
	added := ([^]u8)(util.rz_str_dup(comment))
	util.rz_str_unescape(added)
	if previous != nil {
		text := util.rz_str_newf("%s %s", previous, cstring(added))
		arch.rz_meta_set_string(core.analysis, type, addr, text)
		util.free(rawptr(text))
	} else {
		arch.rz_meta_set_string(core.analysis, type, addr, cstring(added))
	}
	util.free(added)
}

@(export)
rz_core_meta_editor :: proc "c" (core: ^Core, type: arch.Analysis_Meta_Type, addr: u64) {
	text := rz_core_editor(core, nil, arch.rz_meta_get_string(core.analysis, type, addr))
	if text != nil {
		arch.rz_meta_del(core.analysis, type, addr, 1)
		arch.rz_meta_set_string(core.analysis, type, addr, text)
		util.free(rawptr(text))
	}
}

// The owned text of at most limit bytes at the address.
@(private = "file")
read_text :: proc "contextless" (core: ^Core, addr, limit: u64) -> [^]u8 {
	if !util.precondition(limit != 0) {
		return nil
	}
	text := ([^]u8)(util.malloc(c.size_t(limit + 1)))
	if text == nil {
		return nil
	}
	if !io.rz_io_read_at_mapped(core.io, addr, text, c.size_t(limit)) {
		util.free(text)
		return nil
	}
	text[limit] = 0
	return text
}

// The first string of the file from the address on, with at most limit bytes. Owned.
@(private = "file")
detect_string :: proc "contextless" (
	core: ^Core,
	addr, limit: u64,
	encoding: util.String_Encoding,
) -> ^util.Detected_String {
	if !util.precondition(limit != 0) {
		return nil
	}
	file := binary.rz_bin_cur(core.bin)
	if file == nil || binary.rz_bin_cur_object(core.bin) == nil {
		return nil
	}
	search := &core.bin.str_search_cfg
	options := util.Scan_Options {
		max_str_length    = search.max_length,
		min_str_length    = search.min_length,
		prefer_big_endian = config.rz_config_get_b(core.config, "cfg.bigendian"),
		check_ascii_freq  = search.check_ascii_freq,
		user_unprintable  = search.user_unprintable,
	}
	strings := util.rz_list_new()
	if strings == nil {
		return nil
	}
	physical := io.rz_io_v2p(core.io, addr)
	first: ^util.Detected_String
	if util.rz_scan_strings(file.buf, strings, &options, physical, physical + limit, encoding) > 0 {
		first = (^util.Detected_String)(strings.head.val)
		for node := strings.head.next; node != nil; node = node.next {
			util.rz_detected_string_free((^util.Detected_String)(node.val))
		}
	}
	util.rz_list_free(strings)
	return first
}

// Adds a string of size bytes, or of the size up to its end if that is 0. Without a name, the
// text is read from the address.
@(export)
rz_core_meta_string_add :: proc "c" (
	core: ^Core,
	addr, size: u64,
	encoding: util.String_Encoding,
	name: cstring,
) -> c.bool {
	limit := size if size != 0 else u64(core.blocksize)
	if encoding == ENCODING_8BIT || encoding == .Utf8 {
		text := read_text(core, addr, limit)
		if text == nil {
			return false
		}
		length := size if size != 0 else u64(len(cstring(text))) + 1
		used := name if name != nil else cstring(text)
		ok := arch.rz_meta_set_with_subtype(core.analysis, .String, c.int(encoding), addr, length, used)
		util.free(text)
		return ok
	}
	detected := detect_string(core, addr, limit, encoding)
	if detected == nil {
		return false
	}
	// At most limit bytes of the converted text
	text := ([^]u8)(util.malloc(c.size_t(limit + 1)))
	ok: c.bool
	if text != nil {
		util.rz_str_ncpy(text, cstring(detected.text), c.size_t(limit))
		text[limit] = 0
		used := name if name != nil else cstring(text)
		ok = arch.rz_meta_set_with_subtype(
			core.analysis,
			.String,
			c.int(detected.encoding),
			addr,
			u64(detected.size),
			used,
		)
	}
	util.free(text)
	util.rz_detected_string_free(detected)
	return ok
}

// Adds the 8-bit or UTF-8 string whose size is the byte at the address. The string starts
// behind that byte.
@(export)
rz_core_meta_pascal_string_add :: proc "c" (
	core: ^Core,
	addr: u64,
	encoding: util.String_Encoding,
	name: cstring,
) -> c.bool {
	if !util.precondition(encoding == ENCODING_8BIT || encoding == .Utf8) {
		return false
	}
	file := binary.rz_bin_cur(core.bin)
	if file == nil {
		return false
	}
	size: u8
	if !util.rz_buf_read8_at(file.buf, io.rz_io_v2p(core.io, addr), &size) {
		return false
	}
	return rz_core_meta_string_add(core, addr + 1, u64(size), encoding, name)
}
