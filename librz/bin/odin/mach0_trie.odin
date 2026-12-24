// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The export trie of LC_DYLD_INFO. The name of an export is the concatenation of
// the labels of the edges from the root to its node.

// Tries are expected to be shallow. A deeper one is malformed.
@(private = "file")
MAX_DEPTH :: 4096

// An edge to a node which was not visited yet.
@(private = "file")
Edge :: struct {
	// The offset of the node in the trie.
	node:          u64,
	label:         cstring,
	// The length of the name of the parent.
	prefix_length: uint,
	depth:         u32,
}

@(private = "file")
Walk :: struct {
	// The trie, there is a zero after its end.
	data:     []u8,
	// The nodes that were found, a bit for each offset.
	visited:  [^]u8,
	// Elements are Edge, the next one to visit is at the end.
	edges:    util.Vector,
	// The name of the current node, not terminated.
	name:     [^]u8,
	capacity: uint,
	count:    c.size_t,
	// Not set after an export without a name was found. The others are only
	// counted then.
	collect:  bool,
}

@(private = "file")
release_export :: proc "c" (element, user: rawptr) {
	util.free(rawptr((^Mach0_Export)(element).name))
}

mach0_exports_init :: proc "contextless" (exports: ^util.Vector) {
	util.rz_vector_init(exports, size_of(Mach0_Export), release_export, nil)
}

// Takes the name.
@(private = "file")
add_export :: proc "contextless" (object: ^Mach0_Object($W), name: cstring, flags, offset: u64) {
	entry := Mach0_Export {
		name   = name,
		flags  = flags,
		offset = offset,
	}
	if name == nil || util.rz_vector_push(&object.exports, &entry) == nil {
		util.free(rawptr(name))
	}
}

// Appends the label to the first length bytes of the name.
@(private = "file")
extend_name :: proc "contextless" (walk: ^Walk, length: uint, label: cstring) -> (new_length: uint, ok: bool) {
	label_length := uint(util.strlen(label))
	new_length = length + label_length
	if new_length >= walk.capacity {
		capacity := max(2 * walk.capacity, new_length + 1, 256)
		name := ([^]u8)(util.realloc(walk.name, capacity))
		if name == nil {
			return 0, false
		}
		walk.name = name
		walk.capacity = capacity
	}
	if label_length != 0 {
		intrinsics.mem_copy_non_overlapping(walk.name[length:], rawptr(label), int(label_length))
	}
	return new_length, true
}

// Visits the node and appends the edges to its children. Returns false if the
// trie is malformed.
@(private = "file")
visit :: proc "contextless" (object: ^Mach0_Object($W), walk: ^Walk, edge: Edge) -> bool {
	name_length := extend_name(walk, edge.prefix_length, edge.label) or_return
	base := raw_data(walk.data)
	cursor := base[edge.node:]
	end := base[len(walk.data):]

	size := mach0_read_uleb128(&cursor, end)
	if size == max(u64) {
		return false
	}
	if size != 0 {
		flags := mach0_read_uleb128(&cursor, end)
		if flags == max(u64) {
			return false
		}
		offset := mach0_read_uleb128(&cursor, end)
		if offset == max(u64) {
			return false
		}
		resolver: u64
		is_reexport := flags & MACH0_EXPORT_REEXPORT != 0
		has_resolver := flags & MACH0_EXPORT_STUB_AND_RESOLVER != 0
		if has_resolver {
			resolver = mach0_read_uleb128(&cursor, end)
			if resolver == max(u64) {
				return false
			}
		} else if is_reexport {
			// The name of the symbol in the other library.
			cursor = cursor[util.strlen(cstring(cursor)) + 1:]
			if uintptr(cursor) >= uintptr(end) {
				return false
			}
		}
		if !is_reexport {
			if edge.depth == 0 {
				// An export without a name: the exports are only counted.
				walk.collect = false
			}
			header := object.options.header_at
			if walk.collect && has_resolver {
				add_export(
					object,
					util.rz_str_newf("stub.%.*s", c.int(name_length), cstring(walk.name)),
					flags,
					offset + header,
				)
				add_export(object, util.rz_str_ndup(walk.name, int(name_length)), flags, resolver + header)
			} else if walk.collect {
				add_export(object, util.rz_str_ndup(walk.name, int(name_length)), flags, offset + header)
			}
			walk.count += 2 if has_resolver else 1
		}
	}

	child_count := mach0_read_uleb128(&cursor, end)
	if child_count == max(u64) {
		return false
	}
	first := walk.edges.len
	for _ in 0 ..< child_count {
		child := Edge {
			label         = cstring(cursor),
			prefix_length = name_length,
			depth         = edge.depth + 1,
		}
		cursor = cursor[util.strlen(child.label) + 1:]
		if uintptr(cursor) >= uintptr(end) {
			return false
		}
		child.node = mach0_read_uleb128(&cursor, end)
		// A node with two parents could be part of a loop.
		if child.node >= u64(len(walk.data)) || child.depth > MAX_DEPTH {
			return false
		}
		bit := u8(1) << (child.node % 8)
		if walk.visited[child.node / 8] & bit != 0 {
			return false
		}
		walk.visited[child.node / 8] |= bit
		if util.rz_vector_push(&walk.edges, &child) == nil {
			return false
		}
	}
	children := vector_elements(&walk.edges, Edge)[first:]
	for i in 0 ..< len(children) / 2 {
		last := len(children) - 1 - i
		children[i], children[last] = children[last], children[i]
	}
	return true
}

@(private = "file")
walk_trie :: proc "contextless" (object: ^Mach0_Object($W), walk: ^Walk) {
	walk.visited[0] = 1
	root := Edge {
		label = "",
	}
	util.rz_vector_push(&walk.edges, &root)
	edge: Edge
	for walk.edges.len != 0 {
		util.rz_vector_pop(&walk.edges, &edge)
		if !visit(object, walk, edge) {
			log_error("mach0: malformed export trie\n", "export_trie_parse")
			break
		}
	}
	if !walk.collect {
		log_error("mach0: malformed export trie\n", "export_trie_visit_pre")
	}
	object.exports_count = walk.count
}

// Adds the exports of the trie to the object. If the trie is malformed, those
// before the error are kept.
mach0_parse_exports :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) {
	if object.dyld_info == nil {
		return
	}
	size := u64(object.dyld_info.export_size)
	buffer_size := util.rz_buf_size(buffer)
	// The caches of dyld can be larger than 4 GiB.
	offset, overflow := intrinsics.overflow_add(u64(object.dyld_info.export_off), object.options.symbols_off)
	if overflow || size == 0 || offset > buffer_size || size > buffer_size - offset {
		return
	}
	data := ([^]u8)(util.calloc(uint(size) + 1, 1))
	visited := ([^]u8)(util.calloc(uint(size) / 8 + 1, 1))
	if data != nil && visited != nil && mach0_read_bytes(buffer, offset, data, size) {
		walk := Walk {
			data    = data[:size],
			visited = visited,
			collect = true,
		}
		util.rz_vector_init(&walk.edges, size_of(Edge), nil, nil)
		walk_trie(object, &walk)
		util.rz_vector_fini(&walk.edges)
		util.free(walk.name)
	}
	util.free(data)
	util.free(visited)
}
