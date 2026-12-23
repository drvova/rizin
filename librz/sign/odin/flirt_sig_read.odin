// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Reader of the .sig format.
package rz_sign

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// A tree gets a new level for each part of the pattern, which has at most 64
// bytes. The limit is only there to not exhaust the stack.
@(private = "file")
TREE_DEPTH_MAX :: 1024

// The rest of the decompressed body. After its end all reads return 0 and set
// at_end, so a caller can check that once after several reads.
@(private = "file")
Body :: struct {
	data:    []u8,
	at_end:  bool,
	version: u8,
}

@(private = "file")
read_byte :: #force_inline proc "contextless" (body: ^Body) -> u8 {
	if intrinsics.expect(len(body.data) == 0, false) {
		body.at_end = true
		return 0
	}
	value := body.data[0]
	body.data = body.data[1:]
	return value
}

@(private = "file")
read_short :: #force_inline proc "contextless" (body: ^Body) -> u32 {
	high := u32(read_byte(body))
	return high << 8 | u32(read_byte(body))
}

// 7 or 15 bits
@(private = "file")
read_max_2_bytes :: proc "contextless" (body: ^Body) -> u32 {
	first := u32(read_byte(body))
	if first & 0x80 == 0 {
		return first
	}
	return (first & 0x7f) << 8 | u32(read_byte(body))
}

// 7, 14, 29 or 32 bits
@(private = "file")
read_multiple_bytes :: proc "contextless" (body: ^Body) -> u32 {
	first := u32(read_byte(body))
	switch {
	case first & 0x80 == 0:
		return first
	case first & 0x40 == 0:
		return (first & 0x3f) << 8 | u32(read_byte(body))
	case first & 0x20 == 0:
		second := u32(read_byte(body))
		return (first & 0x1f) << 24 | second << 16 | read_short(body)
	}
	high := read_short(body)
	return high << 16 | read_short(body)
}

// Lengths and offsets became larger in version 9.
@(private = "file")
read_offset :: #force_inline proc "contextless" (body: ^Body) -> u32 {
	return read_multiple_bytes(body) if body.version >= 9 else read_max_2_bytes(body)
}

// Number of tail bytes or references. It exists since version 8 and became
// larger in version 10, before that there is always one.
@(private = "file")
read_count :: proc "contextless" (body: ^Body) -> (count: u32, ok: bool) {
	switch {
	case body.version < 8:
		return 1, true
	case body.version <= 9:
		count = read_max_2_bytes(body)
		return count, !ended(body, "FLIRT: failed to read referenced function count because EOF (version 8 or 9).\n", #procedure)
	}
	count = read_multiple_bytes(body)
	return count, !ended(body, "FLIRT: failed to read referenced function count because EOF (version > 9).\n", #procedure)
}

// Returns whether a read went past the end, and reports it.
@(private = "file")
ended :: #force_inline proc "contextless" (body: ^Body, message, procedure: cstring) -> bool {
	if intrinsics.expect(body.at_end, false) {
		log_error(message, procedure)
		return true
	}
	return false
}

@(private = "file")
name_ended :: #force_inline proc "contextless" (body: ^Body, format: cstring, position: u32, procedure: cstring) -> bool {
	if intrinsics.expect(body.at_end, false) {
		util.rz_log(procedure, #file, #line, .Error, nil, format, position)
		return true
	}
	return false
}

@(private = "file")
read_tail_bytes :: proc "contextless" (body: ^Body, module: ^Flirt_Module) -> bool {
	module.tail_bytes = util.rz_list_newf(util.free)
	if module.tail_bytes == nil {
		log_error("FLIRT: failed to allocate tail bytes list.\n", #procedure)
		return false
	}
	count := read_count(body) or_return
	for _ in 0 ..< count {
		offset := read_offset(body)
		if ended(
			body,
			"FLIRT: failed to read tail byte offset because EOF (version >= 9).\n" if body.version >= 9 else "FLIRT: failed to read tail byte offset because EOF.\n",
			#procedure,
		) {
			return false
		}
		value := read_byte(body)
		if ended(body, "FLIRT: failed to read tail byte value because EOF.\n", #procedure) {
			return false
		}
		tail_byte := (^Flirt_Tail_Byte)(util.calloc(1, size_of(Flirt_Tail_Byte)))
		if tail_byte == nil {
			log_error("FLIRT: failed to allocate memory for tail byte.\n", #procedure)
			return false
		}
		tail_byte.offset = u16(offset)
		tail_byte.value = value
		util.rz_list_append(module.tail_bytes, tail_byte)
	}
	return true
}

@(private = "file")
function_new :: proc "contextless" () -> ^Flirt_Function {
	function := (^Flirt_Function)(util.calloc(1, size_of(Flirt_Function)))
	if function == nil {
		log_error("FLIRT: failed to allocate RzFlirtFunction.\n", #procedure)
	}
	return function
}

@(private = "file")
read_referenced_function :: proc "contextless" (body: ^Body, function: ^Flirt_Function) -> bool {
	function.offset = read_offset(body)
	if ended(
		body,
		"FLIRT: failed to read referenced function offset because EOF (version >= 9).\n" if body.version >= 9 else "FLIRT: failed to read referenced function offset because EOF.\n",
		#procedure,
	) {
		return false
	}
	length := u32(read_byte(body))
	if ended(body, "FLIRT: failed to read referenced function name length because EOF.\n", #procedure) {
		return false
	}
	if length == 0 {
		length = read_multiple_bytes(body)
		if ended(body, "FLIRT: failed to read referenced function name length because EOF (2).\n", #procedure) {
			return false
		}
	}
	if length >= FLIRT_NAME_MAX {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: invalid referenced function name length (%u >= %u).\n",
			length,
			u32(FLIRT_NAME_MAX),
		)
		return false
	}
	for i in 0 ..< length {
		function.name[i] = read_byte(body)
		if name_ended(body, "FLIRT: failed to read referenced function name[%u] because EOF.\n", i, #procedure) {
			return false
		}
	}
	// A NUL at the end of the name marks a negative offset.
	function.negative_offset = length > 0 && function.name[length - 1] == 0
	return true
}

@(private = "file")
read_referenced_functions :: proc "contextless" (body: ^Body, module: ^Flirt_Module) -> bool {
	module.referenced_functions = util.rz_list_newf(util.free)
	count := read_count(body) or_return
	for _ in 0 ..< count {
		function := function_new()
		if function == nil {
			return false
		}
		if !read_referenced_function(body, function) {
			util.free(function)
			return false
		}
		util.rz_list_append(module.referenced_functions, function)
	}
	return true
}

// Returns the flags behind the name.
@(private = "file")
read_public_name :: proc "contextless" (body: ^Body, function: ^Flirt_Function) -> (flags: Flirt_Parse_Flags, ok: bool) {
	character := read_byte(body)
	if ended(body, "FLIRT: failed to read public function flags because EOF.\n", #procedure) {
		return
	}
	if character < FLIRT_FIRST_NAME_CHARACTER {
		function.is_local = character & FLIRT_FUNCTION_LOCAL != 0
		function.is_collision = character & FLIRT_FUNCTION_COLLISION != 0
		character = read_byte(body)
		if ended(body, "FLIRT: failed to read public function current byte because EOF.\n", #procedure) {
			return
		}
	}
	// The name ends at the flags, even if it is too long to keep all of it.
	length := u32(0)
	for character >= FLIRT_FIRST_NAME_CHARACTER {
		if length < FLIRT_NAME_MAX - 1 {
			function.name[length] = character
		}
		character = read_byte(body)
		if name_ended(body, "FLIRT: failed to read public function name[%u] because EOF.\n", length, #procedure) {
			return
		}
		length += 1
	}
	if length >= FLIRT_NAME_MAX {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "FLIRT: public function name is too long\n")
	}
	return transmute(Flirt_Parse_Flags)(character), true
}

@(private = "file")
read_public_functions :: proc "contextless" (body: ^Body, module: ^Flirt_Module) -> (flags: Flirt_Parse_Flags, ok: bool) {
	module.public_functions = util.rz_list_newf(util.free)
	// Each offset is relative to the previous one.
	offset := u32(0)
	for {
		offset += read_offset(body)
		if ended(
			body,
			"FLIRT: failed to read public function offset because EOF (version >= 9).\n" if body.version >= 9 else "FLIRT: failed to read public function offset because EOF.\n",
			#procedure,
		) {
			return {}, false
		}
		function := function_new()
		if function == nil {
			return {}, false
		}
		function.offset = offset
		flags, ok = read_public_name(body, function)
		if !ok {
			util.free(function)
			return {}, false
		}
		util.rz_list_append(module.public_functions, function)
		if .More_Public_Names not_in flags {
			return flags, true
		}
	}
}

// Read the module behind its checksum.
@(private = "file")
read_module :: proc "contextless" (body: ^Body, module: ^Flirt_Module) -> (flags: Flirt_Parse_Flags, ok: bool) {
	module.length = read_offset(body)
	if ended(
		body,
		"FLIRT: failed to read module length because EOF (version >= 9).\n" if body.version >= 9 else "FLIRT: failed to read module length because EOF.\n",
		#procedure,
	) {
		return
	}
	flags = read_public_functions(body, module) or_return
	if .Tail_Bytes in flags {
		read_tail_bytes(body, module) or_return
	}
	if .Referenced_Functions in flags {
		read_referenced_functions(body, module) or_return
	}
	return flags, true
}

// Read the modules which have the pattern that ends at node.
@(private = "file")
read_leaf :: proc "contextless" (body: ^Body, node: ^Flirt_Node) -> bool {
	node.module_list = util.rz_list_newf(release_module)
	flags := Flirt_Parse_Flags{.More_Modules}
	crc_length, crc16: u32
	for flags & {.More_Modules, .More_Modules_With_Same_CRC} != {} {
		if .More_Modules_With_Same_CRC not_in flags {
			crc_length = u32(read_byte(body))
			if ended(body, "FLIRT: failed to read crc16 length.\n", #procedure) {
				return false
			}
			crc16 = read_short(body)
			if ended(body, "FLIRT: failed to read crc16.\n", #procedure) {
				return false
			}
		}
		module := (^Flirt_Module)(util.calloc(1, size_of(Flirt_Module)))
		if module == nil {
			log_error("FLIRT: failed to allocate RzFlirtModule.\n", #procedure)
			return false
		}
		module.crc_length = crc_length
		module.crc16 = crc16
		ok: bool
		flags, ok = read_module(body, module)
		if !ok {
			module_free(module)
			return false
		}
		util.rz_list_append(node.module_list, module)
	}
	return true
}

@(private = "file")
read_variant_mask :: proc "contextless" (body: ^Body, length: u32) -> u64 {
	switch {
	case length < 0x10:
		return u64(read_max_2_bytes(body))
	case length <= 0x20:
		return u64(read_multiple_bytes(body))
	}
	high := u64(read_multiple_bytes(body))
	return high << 32 + u64(read_multiple_bytes(body))
}

@(private = "file")
read_pattern :: proc "contextless" (body: ^Body, node: ^Flirt_Node) -> bool {
	node.pattern_bytes = ([^]u8)(util.malloc(c.size_t(node.length)))
	node.pattern_mask = ([^]u8)(util.malloc(c.size_t(node.length)))
	if node.pattern_bytes == nil || node.pattern_mask == nil {
		return false
	}
	bytes := node.pattern_bytes[:node.length]
	mask := node.pattern_mask[:node.length]
	for i in 0 ..< node.length {
		if node.variant_mask >> (node.length - 1 - i) & 1 != 0 {
			bytes[i] = 0
			mask[i] = 0
		} else {
			bytes[i] = read_byte(body)
			mask[i] = 0xff
		}
	}
	return !body.at_end
}

// Read one child with everything below it. What was read stays in node if it
// fails.
@(private = "file")
read_child :: proc "contextless" (body: ^Body, node: ^Flirt_Node, depth: int) -> bool {
	node.length = u32(read_byte(body))
	if body.at_end || node.length > FLIRT_NODE_LENGTH_MAX {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: failed to read pattern mask length (length %u).\n",
			node.length,
		)
		return false
	}
	node.variant_mask = read_variant_mask(body, node.length)
	if ended(body, "FLIRT: failed to read variant mask.\n", #procedure) {
		return false
	}
	if !read_pattern(body, node) {
		log_error("FLIRT: failed to read pattern.\n", #procedure)
		return false
	}
	return read_tree(body, node, depth)
}

@(private = "file")
read_tree :: proc "contextless" (body: ^Body, parent: ^Flirt_Node, depth: int) -> bool {
	count := read_multiple_bytes(body)
	if ended(body, "FLIRT: failed to read tree node number because EOF.\n", #procedure) {
		return false
	}
	if count == 0 {
		return read_leaf(body, parent)
	}
	if depth >= TREE_DEPTH_MAX {
		log_error("FLIRT: the pattern tree is too deep.\n", #procedure)
		return false
	}
	parent.child_list = util.rz_list_newf(release_node)
	for _ in 0 ..< count {
		node := (^Flirt_Node)(util.calloc(1, size_of(Flirt_Node)))
		if node == nil {
			log_error("FLIRT: failed to allocate child tree node.\n", #procedure)
			return false
		}
		if !read_child(body, node, depth + 1) {
			rz_sign_flirt_node_free(node)
			return false
		}
		util.rz_list_append(parent.child_list, node)
	}
	return true
}

@(rodata, private = "file")
header_field_sizes := [?]u8{6, 1, 1, 4, 2, 2, 2, 2, 2, 12, 1, 2}

// A field that is cut off by the end of the buffer and those after it are 0.
@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer) -> (header: Flirt_Sig_Header, ok: bool) {
	bytes := transmute([size_of(Flirt_Sig_Header)]u8)(header)
	util.rz_buf_seek(buffer, 0, util.BUFFER_SEEK_SET)
	ok = true
	position := 0
	for size in header_field_sizes {
		field := bytes[position:][:size]
		if util.rz_buf_read(buffer, raw_data(field), u64(size)) != i64(size) {
			for &value in field {
				value = 0
			}
			ok = false
			break
		}
		position += int(size)
	}
	return transmute(Flirt_Sig_Header)(bytes), ok
}

// Read the fields which newer versions have behind the header. n_functions is
// 0 for older versions.
@(private = "file")
read_header_extension :: proc "contextless" (buffer: ^util.Buffer, version: u8) -> (n_functions: u32, ok: bool) {
	if version >= 6 {
		value: u32le
		if util.rz_buf_read(buffer, ([^]u8)(&value), size_of(value)) != size_of(value) {
			log_error("FLIRT: invalid sig file (EOF in v6/v7 header).\n", #procedure)
			return
		}
		n_functions = u32(value)
	}
	ignored: [2]u8
	if version >= 8 && util.rz_buf_read(buffer, raw_data(ignored[:]), size_of(ignored)) != size_of(ignored) {
		log_error("FLIRT: invalid sig file (EOF in v8/v9 header).\n", #procedure)
		return
	}
	if version >= 10 && util.rz_buf_read(buffer, raw_data(ignored[:]), size_of(ignored)) != size_of(ignored) {
		log_error("FLIRT: invalid sig file (EOF in v10 header).\n", #procedure)
		return
	}
	return n_functions, true
}

// The caller frees the result, which is nil on failure.
@(private = "file")
read_library_name :: proc "contextless" (buffer: ^util.Buffer, length: u8) -> cstring {
	name := ([^]u8)(util.malloc(c.size_t(length) + 1))
	if name == nil {
		log_error("FLIRT: failed to allocate library name\n", #procedure)
		return nil
	}
	if util.rz_buf_read(buffer, name, u64(length)) != i64(length) {
		log_error("FLIRT: failed to read library name\n", #procedure)
		util.free(name)
		return nil
	}
	name[length] = 0
	return cstring(name)
}

// Read the version from the current position of the buffer. Returns 0 if there
// is no signature.
@(private = "file")
read_version :: proc "contextless" (buffer: ^util.Buffer) -> u8 {
	magic: [6]u8
	if util.rz_buf_read(buffer, raw_data(magic[:]), size_of(magic)) != size_of(magic) {
		log_error("FLIRT: invalid sig file (EOF in v5 header magic).\n", #procedure)
		return 0
	}
	if magic != FLIRT_SIG_MAGIC {
		log_error("FLIRT: invalid sig magic.\n", #procedure)
		return 0
	}
	version: u8
	if util.rz_buf_read(buffer, ([^]u8)(&version), 1) != 1 {
		log_error("FLIRT: invalid sig file (EOF in v5 header version).\n", #procedure)
		return 0
	}
	return version
}

@(private = "file")
is_supported :: proc "contextless" (version: u8) -> bool {
	if version < FLIRT_SIG_VERSION_MIN || version > FLIRT_SIG_VERSION_MAX {
		log_error("FLIRT: Unsupported flirt signature version\n", #procedure)
		return false
	}
	return true
}

// Read only the description of a .sig file. The caller releases info with
// rz_sign_flirt_info_fini().
@(export)
rz_sign_flirt_parse_header_compressed_pattern_from_buffer :: proc "c" (
	buffer: ^util.Buffer,
	info: ^Flirt_Info,
) -> c.bool {
	if !util.precondition(buffer != nil && info != nil) {
		return false
	}
	header, ok := read_header(buffer)
	if !ok {
		log_error("FLIRT: invalid sig header.\n", #procedure)
		return false
	}
	if header.magic != FLIRT_SIG_MAGIC {
		log_error("FLIRT: invalid sig magic.\n", #procedure)
		return false
	}
	if !is_supported(header.version) {
		return false
	}
	n_functions: u32
	n_functions, ok = read_header_extension(buffer, header.version)
	if !ok {
		return false
	}
	name := read_library_name(buffer, header.library_name_length)
	if name == nil {
		return false
	}
	info.type = .Sig
	info.u.sig = {
		version      = header.version,
		architecture = header.arch,
		n_modules    = u32(header.old_n_functions) if header.version < 6 else n_functions,
		name         = name,
	}
	return true
}

// Read the rest of the buffer and decompress it if necessary. The caller frees
// the memory of the result.
@(private = "file")
read_body :: proc "contextless" (buffer: ^util.Buffer, header: ^Flirt_Sig_Header, version: u8) -> (content: []u8, ok: bool) {
	size := c.int(u32(util.rz_buf_size(buffer) - util.rz_buf_tell(buffer)))
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		log_error("FLIRT: failed to allocate buffer for signature body\n", #procedure)
		return
	}
	if util.rz_buf_read(buffer, data, u64(size)) != i64(size) {
		log_error("FLIRT: failed to read signature body\n", #procedure)
		util.free(data)
		return
	}
	if header.features & FLIRT_SIG_COMPRESSED == 0 {
		return data[:size], true
	}
	defer util.free(data)
	if size < 1 {
		log_error("FLIRT: the signature body is empty\n", #procedure)
		return
	}
	result_size: c.int
	result: [^]u8
	if version < 7 {
		result = util.rz_inflate_ignore_header(data, size, nil, &result_size)
	} else {
		result = util.rz_inflate(data, size, nil, &result_size)
	}
	if result == nil {
		log_error("FLIRT: Failed to decompress buffer.\n", #procedure)
		return
	}
	return result[:result_size], true
}

// Read a .sig file. expected_arch is the architecture which it must have, or
// FLIRT_ARCH_ANY. info can be nil, and is only changed on success. The caller
// releases the result with rz_sign_flirt_node_free().
@(export)
rz_sign_flirt_parse_compressed_pattern_from_buffer :: proc "c" (
	buffer: ^util.Buffer,
	expected_arch: u8,
	info: ^Flirt_Info,
) -> ^Flirt_Node {
	if !util.precondition(buffer != nil && expected_arch <= FLIRT_ARCH_ANY) {
		return nil
	}
	version := read_version(buffer)
	if version == 0 || !is_supported(version) {
		return nil
	}
	// If the header is cut off, reading what follows it fails.
	header, _ := read_header(buffer)
	if expected_arch != FLIRT_ARCH_ANY && header.arch != expected_arch {
		log_error("FLIRT: the binary architecture did not match the .sig one.\n", #procedure)
		return nil
	}
	if _, ok := read_header_extension(buffer, version); !ok {
		return nil
	}
	name := read_library_name(buffer, header.library_name_length)
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	content, ok := read_body(buffer, &header, version)
	if !ok {
		return nil
	}
	defer util.free(raw_data(content))

	root := (^Flirt_Node)(util.calloc(1, size_of(Flirt_Node)))
	if root == nil {
		log_error("FLIRT: failed to allocate root RzFlirtNode\n", #procedure)
		return nil
	}
	body := Body{data = content, version = version}
	if !read_tree(&body, root, 0) {
		rz_sign_flirt_node_free(root)
		return nil
	}
	if info != nil {
		info.type = .Sig
		info.u.sig = {
			version      = version,
			architecture = header.arch,
			n_modules    = rz_sign_flirt_node_count_nodes(root),
			name         = name,
		}
		name = nil
	}
	return root
}
