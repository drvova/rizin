// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Writer of the .sig format.
package rz_sign

import "core:c"
import util "rz:util/odin"

// Uncompressed size of a block when the body is compressed.
@(private = "file")
DEFLATE_BLOCK_SIZE :: 1 << 20

// zlib with the largest window
@(private = "file")
DEFLATE_WINDOW_BITS :: 15

@(private = "file")
append_byte :: #force_inline proc "contextless" (buffer: ^util.Buffer, value: u8) {
	bytes := [1]u8{value}
	util.rz_buf_append_bytes(buffer, raw_data(bytes[:]), 1)
}

// Reversal of read_max_2_bytes(). Fails if value needs more than 15 bits.
@(private = "file")
append_max_2_bytes :: proc "contextless" (buffer: ^util.Buffer, value: u32) -> bool {
	if value > 0x7fff {
		log_error("FLIRT: the variable length value is too big\n", #procedure)
		return false
	}
	bytes := [2]u8{0x80 | u8(value >> 8), u8(value)}
	if value > 0x7f {
		util.rz_buf_append_bytes(buffer, raw_data(bytes[:]), 2)
	} else {
		append_byte(buffer, u8(value))
	}
	return true
}

// Reversal of read_multiple_bytes().
@(private = "file")
append_multiple_bytes :: proc "contextless" (buffer: ^util.Buffer, value: u32) {
	bytes := [5]u8{0xff, u8(value >> 24), u8(value >> 16), u8(value >> 8), u8(value)}
	first := 0
	switch {
	case value > 0x1fffffff:
	case value > 0x3fff:
		first = 1
		bytes[first] |= 0xc0
	case value > 0x7f:
		first = 3
		bytes[first] |= 0x80
	case:
		first = 4
	}
	used := bytes[first:]
	util.rz_buf_append_bytes(buffer, raw_data(used), u64(len(used)))
}

// Numbers which became larger in version 9. Fails if value does not fit.
@(private = "file")
append_offset :: proc "contextless" (buffer: ^util.Buffer, value: u32, version: u8) -> bool {
	if version < 9 {
		return append_max_2_bytes(buffer, value)
	}
	append_multiple_bytes(buffer, value)
	return true
}

@(private = "file")
append_public_functions :: proc "contextless" (
	buffer: ^util.Buffer,
	functions: ^util.List,
	flags: Flirt_Parse_Flags,
	version: u8,
) -> bool {
	base := u32(0)
	for it := list_first(functions); it != nil; it = it.next {
		function := (^Flirt_Function)(it.val)
		append_offset(buffer, function.offset - base, version) or_return
		base = function.offset
		kind := u8(0)
		if function.is_local {
			kind |= FLIRT_FUNCTION_LOCAL
		}
		if function.is_collision {
			kind |= FLIRT_FUNCTION_COLLISION
		}
		// Without a name, the reader would take the parsing flags for these.
		if kind != 0 || function.name[0] == 0 {
			append_byte(buffer, kind)
		}
		util.rz_buf_append_string(buffer, cstring(raw_data(function.name[:])))
		append_byte(buffer, transmute(u8)(flags if it.next == nil else Flirt_Parse_Flags{.More_Public_Names}))
	}
	return true
}

@(private = "file")
append_tail_bytes :: proc "contextless" (buffer: ^util.Buffer, tail_bytes: ^util.List, version: u8) -> bool {
	has_counter := version >= 8
	if has_counter {
		// The counter became larger in version 10, one version after the offsets.
		append_offset(buffer, tail_bytes.length, 8 if version == 9 else version) or_return
	}
	for it := tail_bytes.head; it != nil; it = it.next {
		if !has_counter && it != tail_bytes.head {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"FLIRT: the number of tail bytes (%u) is > 1 when version %u does allow only 1\n",
				tail_bytes.length,
				u32(version),
			)
			break
		}
		tail_byte := (^Flirt_Tail_Byte)(it.val)
		append_offset(buffer, u32(tail_byte.offset), version) or_return
		append_byte(buffer, tail_byte.value)
	}
	return true
}

// A .sig file has at most one reference for each module.
@(private = "file")
append_reference :: proc "contextless" (buffer: ^util.Buffer, function: ^Flirt_Function, version: u8) -> bool {
	if version >= 8 {
		append_byte(buffer, 1)
	}
	append_offset(buffer, function.offset, version) or_return
	name := raw_data(function.name[:])
	name_length := u32(util.strlen(cstring(name)))
	length := name_length
	if function.negative_offset {
		// Marked by a NUL, which counts as a part of the name.
		name_length = min(name_length, FLIRT_NAME_MAX - 2)
		length = name_length + 1
	}
	// One byte can only hold the lengths from 1 to 0x7f.
	if length > 0x7f || length == 0 {
		append_byte(buffer, 0)
	}
	append_max_2_bytes(buffer, length) or_return
	util.rz_buf_append_bytes(buffer, name, u64(name_length))
	if function.negative_offset {
		append_byte(buffer, 0)
	}
	return true
}

// next_flags tells what follows the module.
@(private = "file")
append_module :: proc "contextless" (
	buffer: ^util.Buffer,
	module: ^Flirt_Module,
	next_flags: Flirt_Parse_Flags,
	version: u8,
	has_crc: bool,
) -> bool {
	if has_crc {
		append_byte(buffer, u8(module.crc_length))
		append_byte(buffer, u8(module.crc16 >> 8))
		append_byte(buffer, u8(module.crc16))
	}
	append_offset(buffer, module.length, version) or_return

	flags := next_flags
	if list_length(module.tail_bytes) > 0 {
		flags += {.Tail_Bytes}
	}
	if list_length(module.referenced_functions) > 0 {
		flags += {.Referenced_Functions}
	}
	append_public_functions(buffer, module.public_functions, flags, version) or_return
	if .Tail_Bytes in flags {
		append_tail_bytes(buffer, module.tail_bytes, version) or_return
	}
	if .Referenced_Functions in flags {
		append_reference(buffer, (^Flirt_Function)(module.referenced_functions.head.val), version) or_return
	}
	return true
}

@(private = "file")
append_leaf :: proc "contextless" (buffer: ^util.Buffer, modules: ^util.List, version: u8) -> bool {
	has_crc := true
	for it := list_first(modules); it != nil; it = it.next {
		module := (^Flirt_Module)(it.val)
		flags: Flirt_Parse_Flags
		if it.next != nil {
			next := (^Flirt_Module)(it.next.val)
			is_same := next.crc16 == module.crc16 && next.crc_length == module.crc_length
			flags = {.More_Modules_With_Same_CRC} if is_same else {.More_Modules}
		}
		append_module(buffer, module, flags, version, has_crc) or_return
		has_crc = .More_Modules_With_Same_CRC not_in flags
	}
	return true
}

@(private = "file")
append_pattern :: proc "contextless" (buffer: ^util.Buffer, node: ^Flirt_Node) -> bool {
	append_byte(buffer, u8(node.length))
	switch {
	case node.length < 0x10:
		append_max_2_bytes(buffer, u32(node.variant_mask & 0xffff)) or_return
	case node.length <= 0x20:
		append_multiple_bytes(buffer, u32(node.variant_mask))
	case node.length <= FLIRT_NODE_LENGTH_MAX:
		append_multiple_bytes(buffer, u32(node.variant_mask >> 32))
		append_multiple_bytes(buffer, u32(node.variant_mask))
	case:
		log_error("FLIRT: pattern mask size cannot be > 64 bits\n", #procedure)
		return false
	}
	bytes: [FLIRT_NODE_LENGTH_MAX]u8
	count := 0
	for mask, i in node.pattern_mask[:node.length] {
		if mask == 0xff {
			bytes[count] = node.pattern_bytes[i]
			count += 1
		}
	}
	util.rz_buf_append_bytes(buffer, raw_data(bytes[:]), u64(count))
	return true
}

@(private = "file")
append_tree :: proc "contextless" (buffer: ^util.Buffer, node: ^Flirt_Node, version: u8) -> bool {
	if node.length > FLIRT_NODE_LENGTH_MAX {
		log_error("FLIRT: pattern mask size is > 64.\n", #procedure)
		return false
	}
	count := list_length(node.child_list)
	append_multiple_bytes(buffer, count)
	if count == 0 {
		return append_leaf(buffer, node.module_list, version)
	}
	for it := node.child_list.head; it != nil; it = it.next {
		child := (^Flirt_Node)(it.val)
		append_pattern(buffer, child) or_return
		append_tree(buffer, child, version) or_return
	}
	return true
}

@(private = "file")
append_header :: proc "contextless" (
	buffer: ^util.Buffer,
	options: ^Flirt_Compressed_Options,
	name_length: u8,
	n_functions: u32,
) {
	header := Flirt_Sig_Header {
		magic               = FLIRT_SIG_MAGIC,
		version             = options.version,
		arch                = options.arch,
		file_types          = u32le(options.file),
		os_types            = u16le(options.os),
		app_types           = u16le(options.app),
		features            = FLIRT_SIG_COMPRESSED if options.deflate else 0,
		old_n_functions     = u16le(n_functions) if options.version < 6 else 0,
		library_name_length = name_length,
	}
	util.rz_buf_append_bytes(buffer, ([^]u8)(&header), size_of(header))
	extension := struct #packed {
		n_functions:  u32le,
		pattern_size: u16le,
		unknown:      u16le,
	}{u32le(n_functions), FLIRT_MAX_PRELUDE_SIZE, 0}
	size := 0
	switch {
	case options.version >= 10:
		size = 8
	case options.version >= 8:
		size = 6
	case options.version >= 6:
		size = 4
	}
	util.rz_buf_append_bytes(buffer, ([^]u8)(&extension), u64(size))
}

// Append the signatures below node as a .sig file. After a failure, the buffer
// can have a part of it.
@(export)
rz_sign_flirt_write_compressed_pattern_to_buffer :: proc "c" (
	node: ^Flirt_Node,
	buffer: ^util.Buffer,
	options: ^Flirt_Compressed_Options,
) -> c.bool {
	if !util.precondition(node != nil && buffer != nil && options != nil) {
		return false
	}
	if options.version < FLIRT_SIG_VERSION_MIN || options.version > FLIRT_SIG_VERSION_MAX {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: unsupported sig type version %u\n",
			u32(options.version),
		)
		return false
	}
	if options.arch >= FLIRT_ARCH_ANY {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: unsupported architecture %u\n", u32(options.arch))
		return false
	}
	if is_empty(options.libname) {
		log_error("FLIRT: library name is empty\n", #procedure)
		return false
	}
	name_length := util.strlen(options.libname)
	if name_length > FLIRT_LIBRARY_NAME_MAX {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: library name is too big. max size is %u\n",
			u32(FLIRT_LIBRARY_NAME_MAX),
		)
		return false
	}

	body := buffer
	if options.deflate {
		if options.version < 7 {
			log_error("FLIRT: cannot deflate body due FLIRT version being < 7\n", #procedure)
			return false
		}
		body = util.rz_buf_new_empty(0)
		if body == nil {
			log_error("FLIRT: cannot allocate body buffer\n", #procedure)
			return false
		}
	}
	defer if options.deflate {
		util.rz_buf_free(body)
	}

	append_header(buffer, options, u8(name_length), rz_sign_flirt_node_count_nodes(node))
	util.rz_buf_append_string(buffer, options.libname)
	if !append_tree(body, node, options.version) {
		return false
	}
	if options.deflate && !util.rz_deflatew_buf(body, buffer, DEFLATE_BLOCK_SIZE, nil, DEFLATE_WINDOW_BITS) {
		log_error("FLIRT: cannot deflate body\n", #procedure)
		return false
	}
	return true
}
