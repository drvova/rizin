// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Creates the nodes of a FLIRT signature file from the functions of an analysis,
// and merges the common prefixes of nodes.
package rz_sign

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	module_free :: proc(module: ^Flirt_Module) ---
	flirt_crc16 :: proc(data: [^]u8, length: c.size_t) -> u16 ---
	rz_sign_flirt_node_free :: proc(node: ^Flirt_Node) ---
}

// Limit of the length which the checksum covers, and of the number of tail bytes.
CHECKSUM_MAX :: 0xff

@(private = "file")
release_node :: proc "c" (node: rawptr) {
	rz_sign_flirt_node_free((^Flirt_Node)(node))
}

@(private = "file")
release_module :: proc "c" (module: rawptr) {
	module_free((^Flirt_Module)(module))
}

// Logs the message if there is no memory for the list.
@(private = "file")
new_list :: proc "contextless" (free: util.List_Free, message, procedure: cstring) -> ^util.List {
	list := util.rz_list_newf(free)
	if list == nil {
		log_error(message, procedure)
	}
	return list
}

new_node_list :: proc "contextless" (message, procedure: cstring) -> ^util.List {
	return new_list(release_node, message, procedure)
}

new_module_list :: proc "contextless" (message, procedure: cstring) -> ^util.List {
	return new_list(release_module, message, procedure)
}

// A list whose elements are released with free().
new_value_list :: proc "contextless" (message, procedure: cstring) -> ^util.List {
	return new_list(util.free, message, procedure)
}

@(private = "file")
skip_prefix :: proc "contextless" (text: cstring, prefix: string) -> (rest: cstring, found: bool) {
	if libc.strncmp(text, cstring(raw_data(prefix)), c.size_t(len(prefix))) != 0 {
		return text, false
	}
	return cstring(([^]u8)(text)[len(prefix):]), true
}

// The first public function of a module. address is only used for the name if
// there is none.
@(private = "file")
function_new :: proc "contextless" (name: cstring, address: u64) -> ^Flirt_Function {
	symbol, found := skip_prefix(name, "sym.")
	if !found {
		symbol, _ = skip_prefix(name, "flirt.")
	}
	length := util.strlen(symbol)
	if length >= FLIRT_NAME_MAX {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"FLIRT: function at %08llx exceeds the max name length (%u >= %u)\n",
			address,
			u32(length),
			u32(FLIRT_NAME_MAX),
		)
		length = FLIRT_NAME_MAX - 1
	}
	function := (^Flirt_Function)(util.calloc(1, size_of(Flirt_Function)))
	if function == nil {
		log_error("FLIRT: cannot allocate function\n", #procedure)
		return nil
	}
	if length == 0 {
		util.snprintf(raw_data(&function.name), FLIRT_NAME_MAX, "fcn.%08llx", address)
		return function
	}
	// Spaces separate the names in a .pat file, and control characters have a
	// meaning in a .sig file.
	for character, i in ([^]u8)(symbol)[:length] {
		function.name[i] = character if character > ' ' && character <= '~' else '?'
	}
	return function
}

// Number of bytes behind the prelude which the checksum covers: those before the
// first variant byte.
@(private = "file")
checksum_length :: proc "contextless" (mask: []u8) -> int {
	size := min(len(mask), CHECKSUM_MAX)
	for value, i in mask[:size] {
		if value != 0xff {
			return i
		}
	}
	return size
}

// bytes and mask are what follows the prelude.
@(private = "file")
module_new :: proc "contextless" (function: ^Analysis_Function, bytes, mask: []u8, with_tail: bool) -> ^Flirt_Module {
	module := (^Flirt_Module)(util.calloc(1, size_of(Flirt_Module)))
	if module == nil {
		log_error("FLIRT: cannot allocate module\n", #procedure)
		return nil
	}
	is_complete := false
	defer if !is_complete {
		module_free(module)
	}

	module.tail_bytes = new_value_list("FLIRT: cannot allocate module tail list\n", #procedure)
	if module.tail_bytes == nil {
		return nil
	}
	module.public_functions = new_value_list("FLIRT: cannot allocate module public function list\n", #procedure)
	if module.public_functions == nil {
		return nil
	}
	module.referenced_functions = new_value_list(
		"FLIRT: cannot allocate module referenced function list\n",
		#procedure,
	)
	if module.referenced_functions == nil {
		return nil
	}

	covered := checksum_length(mask)
	module.crc_length = u32(covered)
	if covered > 0 {
		module.crc16 = u32(flirt_crc16(raw_data(bytes), c.size_t(covered)))
	}
	module.length = u32(rz_analysis_function_size_from_entry(function))

	if with_tail {
		tail := bytes[covered:]
		for value, i in tail[:min(len(tail), CHECKSUM_MAX)] {
			if mask[covered + i] != 0xff {
				continue
			}
			if !append_tail_byte(module, u16(i), value) {
				log_error("FLIRT: cannot allocate or append tail byte to module list\n", #procedure)
				return nil
			}
		}
	}

	public := function_new(function.name, function.addr)
	if public == nil || util.rz_list_append(module.public_functions, public) == nil {
		log_error("FLIRT: cannot append function to public list\n", #procedure)
		util.free(public)
		return nil
	}
	is_complete = true
	return module
}

append_tail_byte :: proc "contextless" (module: ^Flirt_Module, offset: u16, value: u8) -> bool {
	tail_byte := (^Flirt_Tail_Byte)(util.calloc(1, size_of(Flirt_Tail_Byte)))
	if tail_byte == nil || util.rz_list_append(module.tail_bytes, tail_byte) == nil {
		util.free(tail_byte)
		return false
	}
	tail_byte.offset = offset
	tail_byte.value = value
	return true
}

// A node with a copy of the pattern, of which at most FLIRT_MAX_PRELUDE_SIZE bytes
// are used, and empty lists. bytes and mask have the same length, which is not 0.
@(private = "file")
node_new :: proc "contextless" (bytes, mask: []u8) -> ^Flirt_Node {
	node := (^Flirt_Node)(util.calloc(1, size_of(Flirt_Node)))
	if node == nil {
		log_error("FLIRT: cannot allocate child node.\n", #procedure)
		return nil
	}
	is_complete := false
	defer if !is_complete {
		rz_sign_flirt_node_free(node)
	}
	node.child_list = new_node_list("FLIRT: cannot allocate child module list.\n", #procedure)
	if node.child_list == nil {
		return nil
	}
	node.module_list = new_module_list("FLIRT: cannot allocate child module list.\n", #procedure)
	if node.module_list == nil {
		return nil
	}
	length := min(len(bytes), FLIRT_MAX_PRELUDE_SIZE)
	node.pattern_bytes = ([^]u8)(util.malloc(c.size_t(length)))
	node.pattern_mask = ([^]u8)(util.malloc(c.size_t(length)))
	if node.pattern_bytes == nil || node.pattern_mask == nil {
		log_error("FLIRT: cannot allocate child pattern buffer.\n", #procedure)
		return nil
	}
	copy_no_overlap(node.pattern_bytes[:length], bytes)
	copy_no_overlap(node.pattern_mask[:length], mask)
	node.length = u32(length)
	for value in mask[:length] {
		node.variant_mask = node.variant_mask << 1 | u64(value != 0xff)
	}
	is_complete = true
	return node
}

@(private = "file")
copy_no_overlap :: #force_inline proc "contextless" (destination, source: []u8) {
	intrinsics.mem_copy_non_overlapping(raw_data(destination), raw_data(source), min(len(destination), len(source)))
}

@(private = "file")
node_from_bytes :: proc "contextless" (
	function: ^Analysis_Function,
	bytes, mask: []u8,
	with_tail: bool,
) -> ^Flirt_Node {
	node := node_new(bytes, mask)
	if node == nil {
		return nil
	}
	prelude := min(len(bytes), FLIRT_MAX_PRELUDE_SIZE)
	module := module_new(function, bytes[prelude:], mask[prelude:], with_tail)
	if module == nil {
		rz_sign_flirt_node_free(node)
		return nil
	}
	if util.rz_list_append(node.module_list, module) == nil {
		module_free(module)
		log_error("FLIRT: cannot append module to child.\n", #procedure)
		rz_sign_flirt_node_free(node)
		return nil
	}
	return node
}

@(private = "file")
has_fixed_byte :: proc "contextless" (mask: []u8) -> bool {
	for value in mask {
		if value == 0xff {
			return true
		}
	}
	return false
}

// Returns nil if there are no bytes of the function which can identify it.
@(private = "file")
node_from_function :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	with_tail: bool,
) -> ^Flirt_Node {
	io := rz_analysis_get_io_bind(analysis)
	size := rz_analysis_function_size_from_entry(function)
	if size < 1 {
		return nil
	}
	if size > u64(max(i32)) {
		log_error("FLIRT: this function exceeds the max size allowed by iob->read_at.\n", #procedure)
		log_error("FLIRT: this should never happen. please open a bug report.\n", #procedure)
		return nil
	}

	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		log_error("FLIRT: cannot allocate function buffer.\n", #procedure)
		return nil
	}
	defer util.free(data)
	if !io.read_at(io.io, function.addr, data, c.size_t(size)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"FLIRT: couldn't read function %s at 0x%llx.\n",
			function.name,
			function.addr,
		)
		return nil
	}

	mask_data := rz_analysis_mask(analysis, u32(size), data, function.addr)
	if mask_data == nil {
		log_error("FLIRT: cannot calculate pattern mask.\n", #procedure)
		return nil
	}
	defer util.free(mask_data)
	mask := mask_data[:size]
	if !has_fixed_byte(mask[:min(len(mask), FLIRT_MAX_PRELUDE_SIZE)]) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"FLIRT: the function '%s' has a mask which remove all the bytes from the pattern.\n",
			function.name,
		)
		return nil
	}

	// Variant bytes at the end have no use, but two bytes always remain.
	for len(mask) > 2 && mask[len(mask) - 1] != 0xff {
		mask = mask[:len(mask) - 1]
	}
	return node_from_bytes(function, data[:len(mask)], mask, with_tail)
}

@(private = "file")
compare_module :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Flirt_Module)(a), (^Flirt_Module)(b)
	if a.length != b.length {
		return c.int(a.length - b.length)
	}
	if a.crc_length != b.crc_length {
		return c.int(a.crc_length - b.crc_length)
	}
	a_function := (^Flirt_Function)(a.public_functions.head.val)
	b_function := (^Flirt_Function)(b.public_functions.head.val)
	return util.strcmp(cstring(raw_data(&a_function.name)), cstring(raw_data(&b_function.name)))
}

@(private = "file")
compare_node :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Flirt_Node)(a), (^Flirt_Node)(b)
	if a.pattern_mask[0] == 0xff && b.pattern_mask[0] == 0xff {
		return util.memcmp(a.pattern_bytes, b.pattern_bytes, c.size_t(min(a.length, b.length)))
	}
	// Not an order if both start with a variant byte. The result of sorting such
	// nodes depends on the algorithm of rz_list_sort().
	return -1 if a.pattern_mask[0] == 0xff else 1
}

sort_nodes :: proc "contextless" (nodes: ^util.List) {
	util.rz_list_sort(nodes, compare_node, nil)
}

// Remove the first count bytes of the pattern.
@(private = "file")
drop_prefix :: proc "contextless" (node: ^Flirt_Node, count: u32) {
	node.length -= count
	intrinsics.mem_copy(node.pattern_bytes, node.pattern_bytes[count:], int(node.length))
	intrinsics.mem_copy(node.pattern_mask, node.pattern_mask[count:], int(node.length))
	// Odin defines shifts by the size of the type or more as 0.
	node.variant_mask &= u64(1) << node.length - 1
}

@(private = "file")
is_leaf :: #force_inline proc "contextless" (node: ^Flirt_Node) -> bool {
	return list_length(node.child_list) == 0
}

@(private = "file")
common_prefix :: #force_inline proc "contextless" (a, b: ^Flirt_Node) -> u32 {
	length := min(a.length, b.length)
	a_bytes, a_mask := a.pattern_bytes[:length], a.pattern_mask[:length]
	b_bytes, b_mask := b.pattern_bytes[:length], b.pattern_mask[:length]
	#no_bounds_check for i in 0 ..< length {
		if a_mask[i] != 0xff && b_mask[i] != 0xff {
			continue
		}
		if a_mask[i] != b_mask[i] || a_bytes[i] != b_bytes[i] {
			return i
		}
	}
	return length
}

// Insert node, which is a leaf, in the tree of root and take its ownership.
//
// A node has either modules or children, because only that can be written to a
// file. So a leaf whose pattern is only the beginning of another one is its sibling.
@(private = "file")
insert_leaf :: proc "contextless" (root, node: ^Flirt_Node) -> bool {
	for it := list_first(root.child_list); it != nil; it = it.next {
		child := (^Flirt_Node)(it.val)
		common := common_prefix(child, node)
		if common == 0 {
			continue
		}
		child_ends := child.length == common
		node_ends := node.length == common
		if child_ends && node_ends && is_leaf(child) {
			util.rz_list_join(child.module_list, node.module_list)
			rz_sign_flirt_node_free(node)
			util.rz_list_sort(child.module_list, compare_module, nil)
			return true
		}
		if node_ends || (child_ends && is_leaf(child)) {
			continue
		}
		if child_ends {
			drop_prefix(node, common)
			if !insert_leaf(child, node) {
				return false
			}
			sort_nodes(child.child_list)
			return true
		}
		return split_node(it, node, min(common, FLIRT_MAX_PRELUDE_SIZE))
	}
	if util.rz_list_append(root.child_list, node) == nil {
		log_error("FLIRT: cannot shorten node or append child to optimized list.\n", #procedure)
		rz_sign_flirt_node_free(node)
		return false
	}
	return true
}

// Replace the node in the list by a new one with the first count bytes of its
// pattern, which gets it and node as its children.
@(private = "file")
split_node :: proc "contextless" (it: ^util.List_Node, node: ^Flirt_Node, count: u32) -> bool {
	child := (^Flirt_Node)(it.val)
	middle := node_new(child.pattern_bytes[:count], child.pattern_mask[:count])
	if middle == nil {
		rz_sign_flirt_node_free(node)
		return false
	}
	it.val = middle
	if util.rz_list_append(middle.child_list, child) == nil {
		log_error("FLIRT: cannot append child to optimized list.\n", #procedure)
		rz_sign_flirt_node_free(node)
		rz_sign_flirt_node_free(child)
		return false
	}
	if util.rz_list_append(middle.child_list, node) == nil {
		log_error("FLIRT: cannot append child to optimized list.\n", #procedure)
		rz_sign_flirt_node_free(node)
		return false
	}
	drop_prefix(node, count)
	drop_prefix(child, count)
	sort_nodes(middle.child_list)
	return true
}

// Merge the common prefixes of the children of root, which have to be leaves. The
// caller has to free root if this fails.
optimize_tree :: proc "contextless" (root: ^Flirt_Node) -> bool {
	leaves := root.child_list
	if list_length(leaves) == 0 {
		return true
	}
	// The remaining leaves if inserting one fails.
	defer util.rz_list_free(leaves)
	root.child_list = new_node_list("FLIRT: cannot allocate child list.\n", #procedure)
	if root.child_list == nil {
		return false
	}
	sort_nodes(leaves)
	for it := leaves.head; it != nil; it = it.next {
		leaf := (^Flirt_Node)(it.val)
		it.val = nil
		if !insert_leaf(root, leaf) {
			return false
		}
	}
	return true
}

// A node without a pattern, whose children are the signatures. The messages are
// for the lack of memory for the node and for its list.
root_new :: proc "contextless" (node_message, list_message, procedure: cstring) -> ^Flirt_Node {
	root := (^Flirt_Node)(util.calloc(1, size_of(Flirt_Node)))
	if root == nil {
		log_error(node_message, procedure)
		return nil
	}
	root.child_list = new_node_list(list_message, procedure)
	if root.child_list == nil {
		util.free(root)
		return nil
	}
	return root
}

// Returns a root node with the signature of the function as its only child, or
// nil if it has none. Without with_tail, bytes behind the checksum are dropped.
@(export)
rz_sign_flirt_node_from_function :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	with_tail: c.bool,
) -> ^Flirt_Node {
	if !util.precondition(analysis != nil && function != nil && function.name != nil) {
		return nil
	}
	node := node_from_function(analysis, function, bool(with_tail))
	if node == nil {
		return nil
	}
	MESSAGE :: "FLIRT: cannot allocate root node.\n"
	root := root_new(MESSAGE, MESSAGE, #procedure)
	if root == nil {
		rz_sign_flirt_node_free(node)
		return nil
	}
	if util.rz_list_append(root.child_list, node) == nil {
		log_error("FLIRT: cannot append child to root list.\n", #procedure)
		rz_sign_flirt_node_free(node)
		rz_sign_flirt_node_free(root)
		return nil
	}
	return root
}

@(private = "file")
is_ignored :: proc "contextless" (name: cstring, ignore_unknown: bool) -> bool {
	for prefix in ([?]string{"imp.", "sym.imp."}) {
		if _, found := skip_prefix(name, prefix); found {
			return true
		}
	}
	_, is_unknown := skip_prefix(name, "fcn.")
	return ignore_unknown && is_unknown
}

// Returns the root node with the signatures of all functions, or nil if there are
// none. ignore_unknown skips the functions which have no name but fcn.<address>.
@(export)
rz_sign_flirt_node_new :: proc "c" (
	analysis: ^Analysis,
	optimization: Flirt_Optimization,
	ignore_unknown: c.bool,
) -> ^Flirt_Node {
	if !util.precondition(analysis != nil) {
		return nil
	}
	if !is_valid_optimization(optimization, #procedure) {
		return nil
	}
	functions := rz_analysis_function_list(analysis)
	if list_length(functions) == 0 {
		log_error("FLIRT: There are no analyzed functions. Have you run 'aa'?\n", #procedure)
		return nil
	}
	MESSAGE :: "FLIRT: cannot allocate root node.\n"
	root := root_new(MESSAGE, MESSAGE, #procedure)
	if root == nil {
		return nil
	}
	is_complete := false
	defer if !is_complete {
		rz_sign_flirt_node_free(root)
	}

	for it := functions.head; it != nil; it = it.next {
		function := (^Analysis_Function)(it.val)
		if function.name == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"FLIRT: function at 0x%llx has a null name. skipping function...\n",
				function.addr,
			)
			continue
		}
		if is_ignored(function.name, bool(ignore_unknown)) {
			continue
		}
		node := node_from_function(analysis, function, optimization != .Max)
		if node == nil {
			// Only this function has no signature.
			continue
		}
		if util.rz_list_append(root.child_list, node) == nil {
			log_error("FLIRT: cannot append child to root list.\n", #procedure)
			rz_sign_flirt_node_free(node)
			return nil
		}
	}
	if list_length(root.child_list) == 0 {
		log_error("FLIRT: cannot create signature file when i do not have signatures.\n", #procedure)
		return nil
	}
	is_complete = arrange_nodes(root, optimization)
	return root if is_complete else nil
}

is_valid_optimization :: proc "contextless" (optimization: Flirt_Optimization, procedure: cstring) -> bool {
	if optimization <= .Max {
		return true
	}
	util.rz_log(
		procedure,
		#file,
		#line,
		.Error,
		nil,
		"FLIRT: optimization value is invalid (%u > RZ_FLIRT_NODE_OPTIMIZE_MAX).\n",
		u32(optimization),
	)
	return false
}

// Sort the children of root, which have to be leaves, or merge their common
// prefixes. The caller has to free root if this fails.
arrange_nodes :: proc "contextless" (root: ^Flirt_Node, optimization: Flirt_Optimization) -> bool {
	if optimization != .None {
		return optimize_tree(root)
	}
	sort_nodes(root.child_list)
	return true
}
