// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// The positions of the nodes in their layers, after "A Fast Layout Algorithm for k-Level Graphs" by
// C. Buchheim, M. Junger and S. Leipert: the dummy nodes of an edge are placed in one column, then the
// original nodes between them are moved close to their neighbors.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private)
HORIZONTAL_NODE_SPACING :: 4

// The class of a node which is in none yet, see Ascii_Node.klass
@(private = "file")
NO_CLASS :: -1

// The side at which the nodes of a class are lined up
@(private = "file")
Side :: enum {
	Left,
	Right,
}

@(private = "file")
Traversal :: enum {
	Down,
	Up,
}

@(private = "file")
Distance :: struct {
	is_set: bool,
	value:  c.int,
}

// All tables are indexed by Graph_Node.vec_id.
@(private = "file")
Placement :: struct {
	graph:     ^Ascii_Graph,
	layers:    []Graph_Layer,
	above:     Neighbor_Table,
	below:     Neighbor_Table,
	// The distance to the next node of the layer, if it is fixed
	distances: []Distance,
}

@(private = "file")
node_id :: #force_inline proc "contextless" (node: ^Ascii_Node) -> u64 {
	return node.gnode.vec_id
}

@(private = "file")
layer_nodes :: #force_inline proc "contextless" (placement: ^Placement, node: ^Ascii_Node) -> []^Ascii_Node {
	return placement.layers[node.layer].nodes
}

// The next dummy node of the same edge, or nil. For all other nodes the result is nil.
@(private = "file")
next_in_column :: proc "contextless" (placement: ^Placement, node: ^Ascii_Node) -> ^Ascii_Node {
	if node.is_dummy == 0 {
		return nil
	}
	targets := neighbors_in(placement.below, node)
	return targets[0] if len(targets) > 0 && targets[0].is_dummy != 0 else nil
}

// The distance between the centers of two nodes of a layer, where the first one is not behind the
// second one.
@(private = "file")
distance_between :: proc "contextless" (placement: ^Placement, left, right: ^Ascii_Node) -> (distance: c.int) {
	if left == right {
		return 0 if left.is_reversed != 0 else HORIZONTAL_NODE_SPACING
	}
	nodes := layer_nodes(placement, left)
	for i in left.pos_in_layer ..< right.pos_in_layer {
		current, next := nodes[i], nodes[i + 1]
		fixed := placement.distances[node_id(current)] if placement.distances != nil else Distance{}
		switch {
		case fixed.is_set:
			distance += fixed.value
		case current.is_reversed != 0 && next.is_reversed != 0:
			distance += 1
		case:
			distance += current.w / 2 + next.w / 2 + HORIZONTAL_NODE_SPACING
		}
	}
	return
}

// Keeps the current distance between a node of a layer and the next one.
@(private = "file")
fix_distance :: proc "contextless" (placement: ^Placement, layer: int, position: int) {
	nodes := placement.layers[layer].nodes
	left, right := nodes[position], nodes[position + 1]
	placement.distances[node_id(left)] = {true, right.x - left.x}
}

@(private = "file")
fix_distances :: proc "contextless" (placement: ^Placement, layer: int, first, end: int) {
	for position in first ..< end - 1 {
		fix_distance(placement, layer, position)
	}
}

@(private = "file")
adjacent_node :: proc "contextless" (placement: ^Placement, node: ^Ascii_Node, side: Side) -> ^Ascii_Node {
	nodes := layer_nodes(placement, node)
	position := int(node.pos_in_layer) + (-1 if side == .Left else 1)
	return nodes[position] if 0 <= position && position < len(nodes) else nil
}

@(private = "file")
opposite :: #force_inline proc "contextless" (side: Side) -> Side {
	return .Right if side == .Left else .Left
}

// Distributes the nodes to one class for each layer, so that the nodes of a column are in the same
// class and each class contains what is behind its nodes, seen from the side, up to the next class. A
// node can be in the lists twice.
@(private = "file")
create_classes :: proc "contextless" (placement: ^Placement, side: Side) -> []util.Pointer_Vector {
	classes := new_array(util.Pointer_Vector, len(placement.layers))
	for &class in classes {
		util.rz_pvector_init(&class, nil)
	}
	for layer in placement.layers {
		for node in layer.nodes {
			node.klass = NO_CLASS
		}
	}
	for layer, number in placement.layers {
		class := c.int(number)
		for i in 0 ..< len(layer.nodes) {
			node := layer.nodes[i if side == .Left else len(layer.nodes) - 1 - i]
			if node.klass != NO_CLASS {
				class = node.klass
				continue
			}
			for member := node; member != nil; member = next_in_column(placement, member) {
				push_pointer(&classes[class], member)
				member.klass = class
			}
		}
	}
	return classes
}

@(private = "file")
free_classes :: proc "contextless" (classes: []util.Pointer_Vector) {
	for &class in classes {
		util.rz_pvector_fini(&class)
	}
	free_array(classes)
}

// The coordinates of one of the two alignments
@(private = "file")
Alignment :: struct {
	side:      Side,
	positions: []c.int,
	is_placed: []bool,
}

// Places the column of the node as close as possible to the nodes of the same class at the side.
@(private = "file")
place_column :: proc "contextless" (placement: ^Placement, alignment: ^Alignment, node: ^Ascii_Node) {
	is_left := alignment.side == .Left
	position: c.int = 0 if is_left else 50
	is_first := true
	for member := node; member != nil; member = next_in_column(placement, member) {
		sibling := adjacent_node(placement, member, alignment.side)
		if sibling == nil || sibling.klass != member.klass {
			continue
		}
		if !alignment.is_placed[node_id(sibling)] {
			place_column(placement, alignment, sibling)
		}
		wanted := alignment.positions[node_id(sibling)]
		if is_left {
			wanted += distance_between(placement, sibling, member)
			position = wanted if is_first else max(position, wanted)
		} else {
			wanted -= distance_between(placement, member, sibling)
			position = wanted if is_first else min(position, wanted)
		}
		is_first = false
	}
	for member := node; member != nil; member = next_in_column(placement, member) {
		alignment.positions[node_id(member)] = position
		alignment.is_placed[node_id(member)] = true
	}
}

// The smallest free space between the class and the other classes at the opposite side
@(private = "file")
space_behind_class :: proc "contextless" (
	placement: ^Placement,
	alignment: ^Alignment,
	members: []^Ascii_Node,
	class: c.int,
) -> (
	space: c.int,
	has_other_class: bool,
) {
	for node in members {
		sibling := adjacent_node(placement, node, opposite(alignment.side))
		if sibling == nil || sibling.klass == class {
			continue
		}
		left, right := node, sibling
		if alignment.side == .Right {
			left, right = sibling, node
		}
		current :=
			alignment.positions[node_id(right)] -
			alignment.positions[node_id(left)] -
			distance_between(placement, left, right)
		space = min(space, current) if has_other_class else current
		has_other_class = true
	}
	return
}

// Negative values are the largest.
@(private = "file")
compare_descending :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	return compare_addresses(u64(uintptr(b)), u64(uintptr(a)))
}

// The median of the distances of the class to its neighbors in earlier classes
@(private = "file")
distance_to_earlier_classes :: proc "contextless" (
	placement: ^Placement,
	members: []^Ascii_Node,
	class: c.int,
) -> c.int {
	distances: util.Pointer_Vector
	util.rz_pvector_init(&distances, nil)
	defer util.rz_pvector_fini(&distances)
	add :: proc "contextless" (distances: ^util.Pointer_Vector, distance: c.int) {
		if distance != 0 {
			push_pointer(distances, rawptr(uintptr(int(distance))))
		}
	}
	for node in members {
		for source in neighbors_in(placement.above, node) {
			if source.klass < class {
				add(&distances, node.x - source.x)
			}
		}
		for target in neighbors_in(placement.below, node) {
			if target.klass < class {
				add(&distances, target.x - node.x)
			}
		}
	}
	if distances.v.len == 0 {
		return 0
	}
	util.rz_pvector_sort(&distances, compare_descending, nil)
	return c.int(uintptr(pointers_of(&distances, rawptr)[distances.v.len / 2]))
}

// The caller owns the coordinates.
@(private = "file")
align_nodes :: proc "contextless" (placement: ^Placement, side: Side) -> []c.int {
	classes := create_classes(placement, side)
	defer free_classes(classes)
	alignment := Alignment {
		side      = side,
		positions = new_array(c.int, len(placement.below.parts)),
		is_placed = new_array(bool, len(placement.below.parts)),
	}
	defer free_array(alignment.is_placed)
	for &class, number in classes {
		members := pointers_of(&class, ^Ascii_Node)
		for node in members {
			if !alignment.is_placed[node_id(node)] {
				place_column(placement, &alignment, node)
			}
		}
		distance, has_other_class := space_behind_class(placement, &alignment, members, c.int(number))
		if !has_other_class {
			distance = distance_to_earlier_classes(placement, members, c.int(number))
		}
		for node in members {
			alignment.positions[node_id(node)] += distance if side == .Left else -distance
		}
	}
	return alignment.positions
}

// Final for the dummy nodes: the middle between the two alignments
@(private = "file")
place_dummies :: proc "contextless" (placement: ^Placement) {
	left := align_nodes(placement, .Left)
	defer free_array(left)
	right := align_nodes(placement, .Right)
	defer free_array(right)
	for layer in placement.layers {
		for node in layer.nodes {
			node.x = (left[node_id(node)] + right[node_id(node)]) / 2
		}
	}
}

@(private = "file")
next_dummy :: proc "contextless" (placement: ^Placement, node: ^Ascii_Node) -> ^Ascii_Node {
	for other in layer_nodes(placement, node)[node.pos_in_layer + 1:] {
		if other.is_dummy != 0 {
			return other
		}
	}
	return nil
}

// A change of the force by which a sequence of nodes is moved, when it reaches the position
@(private = "file")
Resistance :: struct {
	change:   c.int,
	position: c.int,
}

// The nodes between two dummy nodes of a layer, which are nil at the borders of the layer
@(private = "file")
Sequence :: struct {
	layer:       int,
	traversal:   Traversal,
	left, right: ^Ascii_Node,
}

@(private = "file")
Original_Placement :: struct {
	using placement: Placement,
	// The traversal in which the nodes between a dummy node and the next one are placed
	is_placed_down:  []bool,
	// Whether the nodes behind a dummy node are placed
	is_done:         []bool,
	// Buffers for combine_sequences()
	left_buffer:     []Resistance,
	right_buffer:    []Resistance,
}

@(private = "file")
fixed_neighbors :: #force_inline proc "contextless" (
	placement: ^Original_Placement,
	node: ^Ascii_Node,
	traversal: Traversal,
) -> []^Ascii_Node {
	return neighbors_in(placement.above if traversal == .Down else placement.below, node)
}

// Places a node in the middle of its neighbors.
@(private = "file")
place_single :: proc "contextless" (placement: ^Original_Placement, sequence: Sequence, position: int) {
	node := placement.layers[sequence.layer].nodes[position]
	sum, count: c.int
	for neighbor in fixed_neighbors(placement, node, sequence.traversal) {
		if neighbor.is_reversed == 0 {
			sum += neighbor.x
			count += 1
		}
	}
	if count == 0 {
		return
	}
	node.x = sum / count
	if sequence.left != nil {
		node.x = max(node.x, sequence.left.x + distance_between(placement, sequence.left, node))
	}
	if sequence.right != nil {
		node.x = min(node.x, sequence.right.x - distance_between(placement, node, sequence.right))
	}
}

// Keeps the order of equal positions.
@(private = "file")
insert_resistance :: proc "contextless" (list: []Resistance, count: ^int, item: Resistance, is_descending: bool) {
	index := count^
	for index > 0 {
		previous := list[index - 1]
		is_behind :=
			previous.position < item.position if is_descending else previous.position > item.position
		if !is_behind {
			break
		}
		list[index] = previous
		index -= 1
	}
	list[index] = item
	count^ += 1
}

// The positions of the last node at which it becomes easier or harder to move the nodes [first, end)
// to the left, in ascending order.
@(private = "file")
left_resistances :: proc "contextless" (
	placement: ^Original_Placement,
	sequence: Sequence,
	first, end: int,
) -> []Resistance {
	list := placement.left_buffer
	count: int
	nodes := placement.layers[sequence.layer].nodes
	last := nodes[end - 1]
	for node in nodes[first:end] {
		offset := distance_between(placement, node, last)
		balance: c.int
		for neighbor in fixed_neighbors(placement, node, sequence.traversal) {
			if neighbor.x >= node.x {
				balance += 1
			} else {
				balance -= 1
				insert_resistance(list, &count, {2, neighbor.x + offset}, false)
			}
		}
		insert_resistance(list, &count, {balance, node.x + offset}, false)
	}
	if sequence.left != nil {
		limit := sequence.left.x + distance_between(placement, sequence.left, last)
		insert_resistance(list, &count, {max(c.int), limit}, false)
	}
	return list[:count]
}

// Same as left_resistances() for the first node and moving to the right, in descending order
@(private = "file")
right_resistances :: proc "contextless" (
	placement: ^Original_Placement,
	sequence: Sequence,
	first, end: int,
) -> []Resistance {
	list := placement.right_buffer
	count: int
	nodes := placement.layers[sequence.layer].nodes
	#reverse for node in nodes[first:end] {
		offset := distance_between(placement, nodes[first], node)
		balance: c.int
		for neighbor in fixed_neighbors(placement, node, sequence.traversal) {
			if neighbor.x <= node.x {
				balance += 1
			} else {
				balance -= 1
				insert_resistance(list, &count, {2, neighbor.x - offset}, true)
			}
		}
		insert_resistance(list, &count, {balance, node.x - offset}, true)
	}
	if sequence.right != nil {
		limit := sequence.right.x - distance_between(placement, nodes[first], sequence.right)
		insert_resistance(list, &count, {min(c.int), limit}, true)
	}
	return list[:count]
}

@(private = "file")
pop_resistance :: proc "contextless" (list: ^[]Resistance) -> (item: Resistance, ok: bool) {
	if len(list^) == 0 {
		return
	}
	item = list[0]
	list^ = list[1:]
	return item, true
}

// Moves the nodes [first, middle) and [middle, end) apart until they do not overlap.
@(private = "file")
combine_sequences :: proc "contextless" (
	placement: ^Original_Placement,
	sequence: Sequence,
	first, middle, end: int,
) {
	nodes := placement.layers[sequence.layer].nodes
	left, right := nodes[middle - 1], nodes[middle]
	to_left := left_resistances(placement, sequence, first, middle)
	to_right := right_resistances(placement, sequence, middle, end)
	distance := distance_between(placement, left, right)
	left_force, right_force: c.int
	for right.x - left.x < distance {
		switch {
		case right.x == left.x:
			step := distance / 2
			left.x -= step
			right.x += distance - step
		case left_force < right_force:
			limit := right.x - distance
			if resistance, ok := pop_resistance(&to_left); ok {
				left_force += resistance.change
				limit = max(limit, resistance.position)
			}
			left.x = limit
		case:
			limit := left.x + distance
			if resistance, ok := pop_resistance(&to_right); ok {
				right_force += resistance.change
				limit = min(limit, resistance.position)
			}
			right.x = limit
		}
	}
	#reverse for node in nodes[first:middle - 1] {
		node.x = min(node.x, left.x - distance_between(placement, node, left))
	}
	for node in nodes[middle + 1:end] {
		node.x = max(node.x, right.x + distance_between(placement, right, node))
	}
}

// Places the nodes [first, end) of the layer close to their neighbors in the layer which was
// traversed before.
@(private = "file")
place_sequence :: proc "contextless" (placement: ^Original_Placement, sequence: Sequence, first, end: int) {
	switch {
	case end == first + 1:
		place_single(placement, sequence, first)
	case end > first + 1:
		middle := (first + end) / 2
		place_sequence(placement, sequence, first, middle)
		place_sequence(placement, sequence, middle, end)
		combine_sequences(placement, sequence, first, middle, end)
	}
}

// The nodes in front of the first dummy node, which is returned, and otherwise the whole layer.
@(private = "file")
place_layer_start :: proc "contextless" (
	placement: ^Original_Placement,
	layer: int,
	traversal: Traversal,
) -> ^Ascii_Node {
	nodes := placement.layers[layer].nodes
	end := len(nodes)
	first_dummy: ^Ascii_Node
	for node, position in nodes {
		if node.is_dummy != 0 {
			first_dummy = node
			end = position
			break
		}
	}
	place_sequence(placement, {layer, traversal, nil, first_dummy}, 0, end)
	fix_distances(placement, layer, 0, end)
	if first_dummy != nil && end > 0 {
		fix_distance(placement, layer, end - 1)
	}
	return first_dummy
}

@(private = "file")
place_layer_end :: proc "contextless" (
	placement: ^Original_Placement,
	layer: int,
	traversal: Traversal,
	last_dummy: ^Ascii_Node,
) {
	first, end := int(last_dummy.pos_in_layer) + 1, len(placement.layers[layer].nodes)
	place_sequence(placement, {layer, traversal, last_dummy, nil}, first, end)
	fix_distances(placement, layer, first, end)
	if first < end {
		fix_distance(placement, layer, first - 1)
	}
}

// Finds out for the dummy nodes of the next layer whether the nodes behind them can be placed in this
// traversal, because the nodes between the same two edges in this layer are.
@(private = "file")
adjust_directions :: proc "contextless" (placement: ^Original_Placement, layer: int, traversal: Traversal) {
	next_layer := layer + (1 if traversal == .Down else -1)
	if next_layer < 0 || next_layer >= len(placement.layers) {
		return
	}
	nodes := placement.layers[next_layer].nodes
	// The last dummy node which belongs to an edge with a dummy node in this layer, and the latter
	previous, previous_source: ^Ascii_Node
	for node in nodes {
		if node.is_dummy == 0 {
			continue
		}
		sources := fixed_neighbors(placement, node, traversal)
		if len(sources) == 0 || sources[0].is_dummy == 0 {
			continue
		}
		source := sources[0]
		if previous != nil {
			is_done := placement.is_done[node_id(previous_source)]
			between := layer_nodes(placement, previous_source)
			for position in previous_source.pos_in_layer + 1 ..< source.pos_in_layer {
				if between[position].is_dummy != 0 {
					is_done &= placement.is_done[node_id(between[position])]
				}
			}
			if is_done {
				for other in nodes[previous.pos_in_layer:node.pos_in_layer] {
					if other.is_dummy != 0 {
						placement.is_placed_down[node_id(other)] = traversal == .Down
					}
				}
			}
		}
		previous, previous_source = node, source
	}
}

@(private = "file")
traverse_layers :: proc "contextless" (placement: ^Original_Placement, traversal: Traversal) {
	for i in 0 ..< len(placement.layers) {
		layer := i if traversal == .Down else len(placement.layers) - 1 - i
		dummy := place_layer_start(placement, layer, traversal)
		for dummy != nil {
			next := next_dummy(placement, dummy)
			if next == nil {
				place_layer_end(placement, layer, traversal, dummy)
			} else if placement.is_placed_down[node_id(dummy)] == (traversal == .Down) {
				sequence := Sequence{layer, traversal, dummy, next}
				place_sequence(placement, sequence, int(dummy.pos_in_layer) + 1, int(next.pos_in_layer))
				placement.is_done[node_id(dummy)] = true
			}
			dummy = next
		}
		adjust_directions(placement, layer, traversal)
	}
}

@(private = "file")
place_original :: proc "contextless" (placement: Placement) {
	id_count := len(placement.below.parts)
	// Each edge and each node have at most one resistance, a dummy node at the border one more.
	buffer_size := len(placement.below.nodes) + id_count + 1
	original := Original_Placement {
		placement      = placement,
		is_placed_down = new_array(bool, id_count),
		is_done        = new_array(bool, id_count),
		left_buffer    = new_array(Resistance, buffer_size),
		right_buffer   = new_array(Resistance, buffer_size),
	}
	original.distances = new_array(Distance, id_count)
	defer {
		free_array(original.is_placed_down)
		free_array(original.is_done)
		free_array(original.left_buffer)
		free_array(original.right_buffer)
		free_array(original.distances)
	}
	for layer in original.layers {
		for node in layer.nodes {
			if node.is_dummy == 0 {
				continue
			}
			if next := next_dummy(&original, node); next != nil {
				original.is_done[node_id(node)] = next.x - node.x == distance_between(&original, node, next)
			}
		}
	}
	traverse_layers(&original, .Down)
	traverse_layers(&original, .Up)
}

// Sets the x coordinates to the centers of the nodes.
@(private)
place_nodes :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	placement := Placement {
		graph  = graph,
		layers = layers,
		above  = create_neighbor_table(graph, .In, false),
		below  = create_neighbor_table(graph, .Out, false),
	}
	defer free_neighbor_table(placement.above)
	defer free_neighbor_table(placement.below)
	place_dummies(&placement)
	place_original(placement)
}
