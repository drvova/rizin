// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import util "rz:util/odin"

// Takes ownership of user if free_user is set, also on failure.
@(private = "file")
collection_new :: proc "contextless" (
	space: Search_Space,
	find: rawptr,
	is_empty: Is_Empty,
	free_user: Free_User,
	user: rawptr,
) -> ^Collection {
	collection := (^Collection)(util.calloc(1, size_of(Collection)))
	if collection == nil {
		if free_user != nil && user != nil {
			free_user(user)
		}
		log_error("search: failed to allocate RzSearchCollection\n")
		return nil
	}
	collection^ = {user, space, find, is_empty, free_user}
	return collection
}

// Create a collection which searches a graph. See collection_new().
rz_search_collection_new_graph_space :: proc "c" (
	find: Find_Graph,
	is_empty: Is_Empty,
	free_user: Free_User,
	user: rawptr,
) -> ^Collection {
	if !util.precondition(find != nil && is_empty != nil) {
		return nil
	}
	return collection_new(.Graph, rawptr(find), is_empty, free_user, user)
}

// Create a collection which searches bytes. See collection_new().
@(export)
rz_search_collection_new_bytes_space :: proc "c" (
	find: Find_Bytes,
	is_empty: Is_Empty,
	free_user: Free_User,
	user: rawptr,
) -> ^Collection {
	if !util.precondition(find != nil && is_empty != nil) {
		return nil
	}
	return collection_new(.Bytes, rawptr(find), is_empty, free_user, user)
}

@(export)
rz_search_collection_free :: proc "c" (collection: ^Collection) {
	if collection == nil {
		return
	}
	if collection.free_user != nil {
		collection.free_user(collection.user)
	}
	util.free(collection)
}

// Tells the kinds of collections apart.
@(export)
rz_search_collection_has_find_callback :: proc "c" (collection: ^Collection, expected: rawptr) -> c.bool {
	if !util.precondition(collection != nil && expected != nil) {
		return false
	}
	return collection.find == expected
}

rz_search_collection_is_empty :: proc "c" (collection: ^Collection) -> c.bool {
	if !util.precondition(collection != nil && collection.is_empty != nil) {
		return false
	}
	return collection.is_empty(collection.user)
}
