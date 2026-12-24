// SPDX-FileCopyrightText: 2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Base classes, and the graph of the inheritance. The content of the attribute is
// "class_name,offset".
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Free the members.
@(export)
rz_analysis_class_base_fini :: proc "c" (base: ^Analysis_Base_Class) {
	util.free(rawptr(base.id))
	util.free(rawptr(base.class_name))
}

@(private = "file")
finalize :: proc "c" (element, _: rawptr) {
	rz_analysis_class_base_fini((^Analysis_Base_Class)(element))
}

@(private = "file")
bases_of :: #force_inline proc "contextless" (vector: ^util.Vector) -> []Analysis_Base_Class {
	return ([^]Analysis_Base_Class)(vector.a)[:vector.len] if vector != nil else nil
}

// The strings of the base are owned by the caller. It is undefined after an error.
@(export)
rz_analysis_class_base_get :: proc "c" (
	analysis: ^Analysis,
	class_name, base_id: cstring,
	base: ^Analysis_Base_Class,
) -> Analysis_Class_Err {
	content := class_attr_get(analysis, class_name, .Base, base_id)
	if content == nil {
		return .Nonexistent_Attr
	}
	defer util.free(rawptr(content))
	rest := ([^]u8)(content)
	name, _ := class_next_element(&rest)
	offset, has_offset := class_next_element(&rest)
	if !has_offset {
		return .Other
	}
	base.class_name = util.rz_str_dup(name)
	base.offset = util.rz_num_math_ut64(nil, offset)
	base.id = class_sanitize(base_id)
	return .Success
}

// Returns an owned vector of Analysis_Base_Class.
@(export)
rz_analysis_class_base_get_all :: proc "c" (analysis: ^Analysis, class_name: cstring) -> ^util.Vector {
	if util.str_is_empty(class_name) {
		return nil
	}
	vector := util.rz_vector_new(size_of(Analysis_Base_Class), finalize, nil)
	if vector == nil {
		return nil
	}
	ids := class_attr_ids(analysis, class_name, .Base)
	util.rz_vector_reserve(vector, c.size_t(util.sdb_alen(ids)))
	rest := ([^]u8)(ids)
	for id in class_next_element(&rest) {
		base: Analysis_Base_Class = ---
		if rz_analysis_class_base_get(analysis, class_name, id, &base) == .Success {
			util.rz_vector_push(vector, &base)
		}
	}
	util.free(rawptr(ids))
	return vector
}

// The id becomes a new one if it is nil. base_name must be sanitized.
@(private = "file")
set_base :: proc "contextless" (
	analysis: ^Analysis,
	class_name: cstring,
	base: ^Analysis_Base_Class,
	base_name: cstring,
) -> (
	err: Analysis_Class_Err,
) {
	content := util.rz_str_newf("%s,%llu", base_name, base.offset)
	if content == nil {
		return .Other
	}
	if base.id != nil {
		err = class_attr_set(analysis, class_name, .Base, base.id, content)
	} else {
		base.id, err = class_attr_add(analysis, class_name, .Base, content)
	}
	util.free(rawptr(content))
	return
}

@(private = "file")
has_base :: proc "contextless" (analysis: ^Analysis, class_name, base_name: cstring) -> bool {
	bases := rz_analysis_class_base_get_all(analysis, class_name)
	defer util.rz_vector_free(bases)
	for base in bases_of(bases) {
		if libc.strcmp(base.class_name, base_name) == 0 {
			return true
		}
	}
	return false
}

// Fails if the class already has the base.
@(export)
rz_analysis_class_base_set :: proc "c" (
	analysis: ^Analysis,
	class_name: cstring,
	base: ^Analysis_Base_Class,
) -> Analysis_Class_Err {
	base_name := class_sanitize(base.class_name)
	if base_name == nil {
		return .Other
	}
	defer util.free(rawptr(base_name))
	if !class_exists_raw(analysis, base_name) {
		return .Nonexistent_Class
	}
	if has_base(analysis, class_name, base_name) {
		return .Other
	}
	return set_base(analysis, class_name, base, base_name)
}

@(export)
rz_analysis_class_base_delete :: proc "c" (
	analysis: ^Analysis,
	class_name, base_id: cstring,
) -> Analysis_Class_Err {
	return class_attr_delete(analysis, class_name, .Base, base_id)
}

@(private = "file")
Base_Change :: struct {
	analysis: ^Analysis,
	old_name: cstring,
	// nil to delete the base
	new_name: cstring,
}

@(private = "file")
change_base :: proc "c" (user: rawptr, class: ^util.SdbKv) -> c.bool {
	change := (^Base_Change)(user)
	bases := rz_analysis_class_base_get_all(change.analysis, class.key)
	for &base in bases_of(bases) {
		if libc.strcmp(base.class_name, change.old_name) != 0 {
			continue
		}
		if change.new_name != nil {
			set_base(change.analysis, class.key, &base, change.new_name)
		} else {
			rz_analysis_class_base_delete(change.analysis, class.key, base.id)
		}
	}
	util.rz_vector_free(bases)
	return true
}

// Change the classes which have the given one as base. The names must be sanitized.
class_base_delete_class :: proc "contextless" (analysis: ^Analysis, class_name: cstring) {
	change := Base_Change{analysis, class_name, nil}
	rz_analysis_class_foreach(analysis, change_base, &change)
}

class_base_rename_class :: proc "contextless" (analysis: ^Analysis, old_name, new_name: cstring) {
	change := Base_Change{analysis, old_name, new_name}
	rz_analysis_class_foreach(analysis, change_base, &change)
}

// Returns the node of the class, which is added if it is missing, or nil.
@(private = "file")
ensure_node :: proc "contextless" (graph: ^util.Graph, nodes: ^util.HtSP, name: cstring) -> ^util.Graph_Node {
	node := (^util.Graph_Node)(util.ht_sp_find(nodes, name, nil))
	if node == nil {
		node = util.rz_graph_add_node_info(graph, name, nil, 0)
		if node != nil {
			util.ht_sp_insert(nodes, name, node)
		}
	}
	return node
}

@(private = "file")
add_class :: proc "contextless" (
	analysis: ^Analysis,
	graph: ^util.Graph,
	nodes: ^util.HtSP,
	name: cstring,
) -> bool {
	node := ensure_node(graph, nodes, name)
	if node == nil {
		return false
	}
	bases := rz_analysis_class_base_get_all(analysis, name)
	defer util.rz_vector_free(bases)
	for base in bases_of(bases) {
		base_node := ensure_node(graph, nodes, base.class_name)
		if base_node == nil {
			return false
		}
		util.rz_graph_add_edge(graph, base_node, node, nil)
	}
	return true
}

// Returns an owned graph of ^util.Graph_Node_Info with edges from the base classes
// to the derived ones.
@(export)
rz_analysis_class_get_inheritance_graph :: proc "c" (analysis: ^Analysis) -> ^util.Graph {
	if !util.precondition(analysis != nil) {
		return nil
	}
	classes := rz_analysis_class_get_all(analysis, true)
	graph := util.rz_graph_new(.List, nil, util.rz_graph_free_node_info, nil)
	nodes := util.ht_sp_new(.Duplicate, nil, nil)
	ok := classes != nil && graph != nil && nodes != nil
	if ok {
		for class in util.pointers(classes) {
			ok = add_class(analysis, graph, nodes, (^util.SdbKv)(class).key)
			if !ok {
				break
			}
		}
	}
	util.rz_pvector_free(classes)
	util.ht_sp_free(nodes)
	if !ok {
		util.rz_graph_free(graph)
		return nil
	}
	return graph
}

@(private = "file")
mark_node :: proc "c" (node: ^util.Graph_Node, visitor: ^util.Graph_Visitor) {
	util.ht_up_update((^util.HtUP)(visitor.user), util.rz_graph_node_get_id(node), rawptr(uintptr(1)))
}

@(private = "file")
find_node :: proc "contextless" (graph: ^util.Graph, name: cstring) -> (found: ^util.Graph_Node) {
	iterator: util.Iterator
	if !util.rz_graph_get_nodes(graph, &iterator) {
		return nil
	}
	for found == nil {
		node := (^util.Graph_Node)(util.rz_iterator_next(&iterator))
		if node == nil {
			break
		}
		info := (^util.Graph_Node_Info)(util.rz_graph_node_get_data(node))
		if libc.strcmp(info.text.title, name) == 0 {
			found = node
		}
	}
	util.rz_iterator_fini(&iterator)
	return
}

// Delete the nodes which are not in the table.
@(private = "file")
retain_nodes :: proc "contextless" (graph: ^util.Graph, keep: ^util.HtUP) -> bool {
	drop := util.rz_pvector_new(nil)
	if drop == nil {
		return false
	}
	iterator: util.Iterator
	if util.rz_graph_get_nodes(graph, &iterator) {
		for {
			node := (^util.Graph_Node)(util.rz_iterator_next(&iterator))
			if node == nil {
				break
			}
			if util.ht_up_find(keep, util.rz_graph_node_get_id(node), nil) == nil {
				util.rz_vector_push(&drop.v, &node)
			}
		}
		util.rz_iterator_fini(&iterator)
	}
	for node in util.pointers(drop) {
		util.rz_graph_del_node(graph, (^util.Graph_Node)(node))
	}
	util.rz_pvector_free(drop)
	return true
}

// Same as rz_analysis_class_get_inheritance_graph(), but only with the class, its
// ancestors and its descendants. Returns nil if there is no such class.
@(export)
rz_analysis_class_get_inheritance_graph_by_name :: proc "c" (
	analysis: ^Analysis,
	class_name: cstring,
) -> ^util.Graph {
	if !util.precondition(analysis != nil && class_name != nil) {
		return nil
	}
	target := class_sanitize(class_name)
	if target == nil {
		return nil
	}
	defer util.free(rawptr(target))
	graph := rz_analysis_class_get_inheritance_graph(analysis)
	if graph == nil {
		return nil
	}
	node := find_node(graph, target)
	keep := util.ht_up_new(nil, nil) if node != nil else nil
	ok := false
	if keep != nil {
		visitor := util.Graph_Visitor {
			discover_node = mark_node,
			user          = keep,
		}
		util.rz_graph_dfs_from_node(graph, node, &visitor)
		util.rz_graph_dfs_reverse_from_node(graph, node, &visitor)
		ok = retain_nodes(graph, keep)
	}
	util.ht_up_free(keep)
	if !ok {
		util.rz_graph_free(graph)
		return nil
	}
	return graph
}
