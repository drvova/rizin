// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Names the analyzed functions which match a signature.
package rz_sign

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Number of bytes of a function to compare. The checksum and the tail bytes
// end in the first 66 KB, and a longer pattern is not expected.
@(private = "file")
MATCH_SIZE_MAX :: 1 << 20

@(private = "file")
NAME_PREFIX :: "flirt."

@(default_calling_convention = "c", private = "file")
foreign {
	rz_sign_flirt_parse_string_pattern_from_buffer :: proc(buffer: ^util.Buffer, optimization: Flirt_Optimization, info: ^Flirt_Info) -> ^Flirt_Node ---
}

// data starts where the pattern of the node starts.
@(private = "file")
is_pattern_matching :: proc "contextless" (node: ^Flirt_Node, data: []u8) -> bool {
	length := int(node.length)
	if len(data) < length {
		return false
	}
	mask := node.pattern_mask[:length]
	pattern := node.pattern_bytes[:length]
	#no_bounds_check for i in 0 ..< length {
		if mask[i] == 0xff && pattern[i] != data[i] {
			return false
		}
	}
	return true
}

// Compare what follows the pattern. Tail bytes behind the end of data are
// ignored.
@(private = "file")
is_module_matching :: proc "contextless" (module: ^Flirt_Module, data: []u8) -> bool {
	rest := data[FLIRT_MAX_PRELUDE_SIZE:]
	if module.crc_length != 0 {
		if len(rest) < int(module.crc_length) {
			return false
		}
		if module.crc16 != u32(flirt_crc16(raw_data(rest), c.size_t(module.crc_length))) {
			return false
		}
		rest = rest[module.crc_length:]
	}
	for it := list_first(module.tail_bytes); it != nil; it = it.next {
		tail_byte := (^Flirt_Tail_Byte)(it.val)
		if int(tail_byte.offset) < len(rest) && rest[tail_byte.offset] != tail_byte.value {
			return false
		}
	}
	return true
}

// Returns false if the name belongs to another function.
@(private = "file")
rename_function :: proc "contextless" (analysis: ^Analysis, function: ^Analysis_Function, name: cstring) -> bool {
	if function.type == ANALYSIS_FUNCTION_SYMBOL {
		// A symbol keeps its name.
		return !bool(rz_analysis_function_exists_with_name(analysis, name))
	}
	return bool(rz_analysis_function_rename(function, name))
}

// Size of the function according to the signature: up to the next global
// function or the end of the module, 0 if neither is behind it.
@(private = "file")
size_in_module :: proc "contextless" (module: ^Flirt_Module, function: ^Flirt_Function) -> u32 {
	size := module.length - function.offset if module.length > function.offset else 0
	for it := list_first(module.public_functions); it != nil; it = it.next {
		next := (^Flirt_Function)(it.val)
		if !next.is_local && !next.negative_offset && next.offset > function.offset {
			distance := next.offset - function.offset
			if size == 0 || distance < size {
				size = distance
			}
		}
	}
	return size
}

// Extend the function up to size and merge the functions which start there.
@(private = "file")
extend_function :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	old_size, size: u32,
) {
	next: ^util.List_Node
	for it := list_first(rz_analysis_function_list(analysis)); it != nil; it = next {
		next = it.next
		other := (^Analysis_Function)(it.val)
		if other == function ||
		   other.addr < function.addr + u64(old_size) ||
		   other.addr >= function.addr + u64(size) {
			continue
		}
		blocks := &other.bbs.v
		for block in ([^]^Analysis_Block)(blocks.a)[:blocks.len] {
			rz_analysis_function_add_block(function, block)
		}
		function.ninstr += other.ninstr
		rz_analysis_function_delete(other)
	}
	rz_analysis_function_resize(function, c.int(size))
	rz_analysis_trim_jmprefs(analysis, function)
}

// Give the function and its flag the name of the signature, with a number if
// that is not unique. suffix is the last number which was used.
@(private = "file")
name_function :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	signature: ^Flirt_Function,
	size: u32,
	suffix: ^u32,
) -> bool {
	signature_name := raw_data(signature.name[:])
	util.rz_name_filter(signature_name, -1, true)
	name := util.rz_str_newf(NAME_PREFIX + "%s", signature_name)
	for name != nil && !rename_function(analysis, function, name) {
		util.free(rawptr(name))
		suffix^ += 1
		name = util.rz_str_newf(NAME_PREFIX + "%s_%u", signature_name, suffix^)
	}
	if name == nil {
		log_error("FLIRT: cannot allocate string buffer for name\n", #procedure)
		return false
	}
	defer util.free(rawptr(name))

	flags := rz_analysis_get_flag_bind(analysis)
	old := flags.get_at_by_spaces(flags.flag, function.addr, cstring("fcn."), cstring("func."), rawptr(nil))
	if old != nil {
		flags.unset(flags.flag, old)
	}
	flags.set(flags.flag, name, function.addr, size)
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "FLIRT: Found %s\n", function.name)
	}
	return true
}

// Returns whether the module matches the function at address, and names its
// functions in that case.
@(private = "file")
apply_module :: proc "contextless" (analysis: ^Analysis, module: ^Flirt_Module, data: []u8, address: u64) -> bool {
	if !is_module_matching(module, data) {
		return false
	}
	suffix := u32(0)
	previous: ^Analysis_Function
	for it := list_first(module.public_functions); it != nil; it = it.next {
		signature := (^Flirt_Function)(it.val)
		function_address := address + u64(signature.offset)
		if previous != nil && previous.addr == function_address {
			// Only the first name of a function is used.
			break
		}
		function := rz_analysis_get_function_at(analysis, function_address)
		previous = function
		if function == nil {
			continue
		}
		signature_size := size_in_module(module, signature)
		size := u32(rz_analysis_function_linear_size(function))
		if size < signature_size {
			extend_function(analysis, function, size, signature_size)
			size = u32(rz_analysis_function_linear_size(function))
		}
		if !name_function(analysis, function, signature, size, &suffix) {
			return false
		}
	}
	return true
}

// position is where the pattern of the node starts in data. Returns whether a
// module was found.
@(private = "file")
apply_node :: proc "contextless" (
	analysis: ^Analysis,
	node: ^Flirt_Node,
	data: []u8,
	address: u64,
	position: int,
) -> bool {
	if !is_pattern_matching(node, data[position:]) {
		return false
	}
	if node.child_list != nil {
		end := position + int(node.length)
		for it := node.child_list.head; it != nil; it = it.next {
			if apply_node(analysis, (^Flirt_Node)(it.val), data, address, end) {
				return true
			}
		}
		return false
	}
	for it := list_first(node.module_list); it != nil; it = it.next {
		if apply_module(analysis, (^Flirt_Module)(it.val), data, address) {
			return true
		}
	}
	return false
}

// Compare the signatures with all functions which none of them has named yet.
// Returns false if a function can't be read.
@(private = "file")
apply_tree :: proc "contextless" (analysis: ^Analysis, root: ^Flirt_Node) -> bool {
	io := rz_analysis_get_io_bind(analysis)
	flags := rz_analysis_get_flag_bind(analysis)
	flags.push_space(flags.flag, "flirt")
	defer flags.pop_space(flags.flag)

	// Applying a module can delete the functions behind the current one.
	for it := list_first(rz_analysis_function_list(analysis)); it != nil; it = it.next {
		function := (^Analysis_Function)(it.val)
		if function.name != nil && libc.strncmp(function.name, NAME_PREFIX, len(NAME_PREFIX)) == 0 {
			continue
		}
		size := min(rz_analysis_function_linear_size(function), MATCH_SIZE_MAX)
		if size == 0 {
			continue
		}
		// What is missing to the end of the pattern is 0.
		data_size := max(size, FLIRT_MAX_PRELUDE_SIZE)
		data := ([^]u8)(util.calloc(1, c.size_t(data_size)))
		if data == nil {
			return false
		}
		defer util.free(data)
		if !io.read_at(io.io, function.addr, data, c.size_t(size)) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"FLIRT: Couldn't read function %s at 0x%llx\n",
				function.name,
				function.addr,
			)
			return false
		}
		address := function.addr
		for child := list_first(root.child_list); child != nil; child = child.next {
			if apply_node(analysis, (^Flirt_Node)(child.val), data[:data_size], address, 0) {
				break
			}
		}
	}
	return true
}

// Read a .sig or .pat file and name the functions which match. expected_arch
// is the architecture that a .sig file must have, or FLIRT_ARCH_ANY. Returns
// false if the file or a function can't be read, or if there are no functions.
@(export)
rz_sign_flirt_apply :: proc "c" (analysis: ^Analysis, path: cstring, expected_arch: u8) -> c.bool {
	if !util.precondition(analysis != nil && !is_empty(path)) {
		return false
	}
	if expected_arch > FLIRT_ARCH_ANY {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: unknown architecture %u\n", u32(expected_arch))
		return false
	}
	extension := util.rz_str_lchr(path, '.')
	is_pat := extension != nil && extension == ".pat"
	if !is_pat && (extension == nil || extension != ".sig") {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: unknown extension '%s'\n", extension)
		return false
	}
	buffer := util.rz_buf_new_file(path, posix.O_RDONLY, 0)
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: Can't open %s\n", path)
		return false
	}
	// Without functions nothing can match, so the file is not parsed.
	if rz_analysis_function_list_size(analysis) == 0 {
		log_error("FLIRT: There are no analyzed functions. Have you run 'aa'?\n", #procedure)
		util.rz_buf_free(buffer)
		return false
	}
	root: ^Flirt_Node
	if is_pat {
		root = rz_sign_flirt_parse_string_pattern_from_buffer(buffer, .None, nil)
	} else {
		root = rz_sign_flirt_parse_compressed_pattern_from_buffer(buffer, expected_arch, nil)
	}
	util.rz_buf_free(buffer)
	if root == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: We encountered an error while parsing the file %s. Sorry.\n",
			path,
		)
		return false
	}
	defer rz_sign_flirt_node_free(root)
	if !apply_tree(analysis, root) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "FLIRT: Error while scanning the file %s\n", path)
		return false
	}
	return true
}
