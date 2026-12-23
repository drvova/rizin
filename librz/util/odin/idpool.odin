// SPDX-FileCopyrightText: 2017-2020 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Mirrors RzIDPool in rz_idpool.h. It hands out the ids from start_id up to
// last_id, which is excluded, and reuses freed ones first.
ID_Pool :: struct {
	start_id:  u32,
	last_id:   u32,
	// All ids from here on are unused.
	next_id:   u32,
	// Unused ids below next_id, of type u32, or nil if there is none.
	freed_ids: ^Vector,
}

// Mirrors RzIDStorage.
ID_Storage :: struct {
	pool:   ^ID_Pool,
	// The elements by id, nil for unused ids.
	data:   [^]rawptr,
	top_id: u32,
	size:   u32,
}

// Mirrors ROIDStorage.
Ordered_ID_Storage :: struct {
	// The ids by order.
	permutation: [^]u32,
	psize:       u32,
	ptop:        u32,
	data:        ^ID_Storage,
	cmp:         ID_Compare,
}

ID_Callback :: proc "c" (user, data: rawptr, id: u32) -> c.bool
// Stores a negative, zero or positive number in result if element < incoming,
// element == incoming or element > incoming. Returns false on failure.
ID_Compare :: proc "c" (element, incoming, user: rawptr, result: ^c.int) -> c.bool

// test_rz_id_pool_layout and test_rz_id_storage_layout check the C side of the
// same layouts.
#assert(offset_of(ID_Pool, start_id) == 0)
#assert(offset_of(ID_Pool, last_id) == 4)
#assert(offset_of(ID_Pool, next_id) == 8)
#assert(offset_of(ID_Pool, freed_ids) == 8 + size_of(rawptr))
#assert(size_of(ID_Pool) == 8 + 2 * size_of(rawptr))
#assert(offset_of(ID_Storage, pool) == 0)
#assert(offset_of(ID_Storage, data) == size_of(rawptr))
#assert(offset_of(ID_Storage, top_id) == 2 * size_of(rawptr))
#assert(offset_of(ID_Storage, size) == 2 * size_of(rawptr) + 4)
#assert(size_of(ID_Storage) == 2 * size_of(rawptr) + 8)
#assert(offset_of(Ordered_ID_Storage, permutation) == 0)
#assert(offset_of(Ordered_ID_Storage, psize) == size_of(rawptr))
#assert(offset_of(Ordered_ID_Storage, ptop) == size_of(rawptr) + 4)
#assert(offset_of(Ordered_ID_Storage, data) == size_of(rawptr) + 8)
#assert(offset_of(Ordered_ID_Storage, cmp) == 2 * size_of(rawptr) + 8)
#assert(size_of(Ordered_ID_Storage) == 3 * size_of(rawptr) + 8)

@(private = "file")
INITIAL_ORDERED_SIZE :: 4

@(private = "file")
freed_ids :: #force_inline proc "contextless" (pool: ^ID_Pool) -> []u32 {
	if pool.freed_ids == nil {
		return nil
	}
	return ([^]u32)(pool.freed_ids.a)[:pool.freed_ids.len]
}

@(private = "file")
elements :: #force_inline proc "contextless" (storage: ^ID_Storage) -> []rawptr {
	return storage.data[:storage.size]
}

// The ids by order.
@(private = "file")
order :: #force_inline proc "contextless" (storage: ^Ordered_ID_Storage) -> []u32 {
	return storage.permutation[:storage.ptop]
}

// The index is the number of values if there is no such value.
@(private = "file")
find_u32 :: #force_inline proc "contextless" (values: []u32, value: u32) -> (index: int, ok: bool) {
	for index < len(values) && values[index] != value {
		index += 1
	}
	return index, index < len(values)
}

// Returns nil if start_id is not less than last_id.
@(export)
rz_id_pool_new :: proc "c" (start_id, last_id: u32) -> ^ID_Pool {
	if start_id >= last_id {
		return nil
	}
	pool := (^ID_Pool)(calloc(1, size_of(ID_Pool)))
	if pool != nil {
		pool^ = {start_id, last_id, start_id, nil}
	}
	return pool
}

// Stores max(u32) and returns false if all ids are in use.
@(export)
rz_id_pool_grab_id :: proc "c" (pool: ^ID_Pool, id: ^u32) -> c.bool {
	if !precondition(pool != nil && id != nil) {
		return false
	}
	switch {
	case pool.freed_ids != nil:
		rz_vector_pop_front(pool.freed_ids, id)
		if pool.freed_ids.len == 0 {
			rz_vector_free(pool.freed_ids)
			pool.freed_ids = nil
		}
	case pool.next_id < pool.last_id:
		id^ = pool.next_id
		pool.next_id += 1
	case:
		id^ = max(u32)
		return false
	}
	return true
}

// Give an id back to the pool. Returns false if it is not in use or if the
// allocation fails.
@(export)
rz_id_pool_kick_id :: proc "c" (pool: ^ID_Pool, id: u32) -> c.bool {
	if pool == nil || id < pool.start_id || id >= pool.next_id {
		return false
	}
	if _, is_freed := find_u32(freed_ids(pool), id); is_freed {
		return false
	}
	if id == pool.next_id - 1 {
		pool.next_id -= 1
		return true
	}
	if pool.freed_ids == nil {
		pool.freed_ids = rz_vector_new(size_of(u32), nil, nil)
		if pool.freed_ids == nil {
			return false
		}
		// The vector must not stay empty, see rz_id_pool_grab_id().
		if rz_vector_reserve(pool.freed_ids, 2) == nil {
			rz_vector_free(pool.freed_ids)
			pool.freed_ids = nil
			return false
		}
	}
	id := id
	return rz_vector_push(pool.freed_ids, &id) != nil
}

@(export)
rz_id_pool_free :: proc "c" (pool: ^ID_Pool) {
	if pool != nil {
		rz_vector_free(pool.freed_ids)
		free(pool)
	}
}

@(export)
rz_id_storage_new :: proc "c" (start_id, last_id: u32) -> ^ID_Storage {
	pool := rz_id_pool_new(start_id, last_id)
	if pool == nil {
		return nil
	}
	storage := (^ID_Storage)(calloc(1, size_of(ID_Storage)))
	if storage == nil {
		rz_id_pool_free(pool)
		return nil
	}
	storage.pool = pool
	return storage
}

@(private = "file")
storage_resize :: proc "contextless" (storage: ^ID_Storage, size: u32) -> bool {
	data := ([^]rawptr)(realloc(storage.data, c.size_t(size) * size_of(rawptr)))
	if data == nil {
		return false
	}
	if size > storage.size {
		memset(data[storage.size:], 0, c.size_t(size - storage.size) * size_of(rawptr))
	}
	storage.data = data
	storage.size = size
	return true
}

@(private = "file")
order_resize :: proc "contextless" (storage: ^Ordered_ID_Storage, size: u32) -> bool {
	permutation := ([^]u32)(realloc(storage.permutation, c.size_t(size) * size_of(u32)))
	if permutation == nil {
		return false
	}
	if size > storage.psize {
		memset(permutation[storage.psize:], 0, c.size_t(size - storage.psize) * size_of(u32))
	}
	storage.permutation = permutation
	storage.psize = size
	return true
}

// Store an element under an id below the next one of the pool.
@(export)
rz_id_storage_set :: proc "c" (storage: ^ID_Storage, data: rawptr, id: u32) -> c.bool {
	if storage == nil || storage.pool == nil || id >= storage.pool.next_id {
		return false
	}
	highest_bit := u32(1) << (31 - intrinsics.count_leading_zeros(id + 1))
	if id >= storage.size || highest_bit > storage.size / 2 + storage.size / 4 {
		// Both limits are above id.
		size := u32(min(u64(highest_bit) * 2, u64(storage.pool.last_id)))
		if size > storage.size && !storage_resize(storage, size) {
			return false
		}
	}
	elements(storage)[id] = data
	storage.top_id = max(storage.top_id, id)
	return true
}

@(export)
rz_id_storage_add :: proc "c" (storage: ^ID_Storage, data: rawptr, id: ^u32) -> c.bool {
	return storage != nil && rz_id_pool_grab_id(storage.pool, id) && rz_id_storage_set(storage, data, id^)
}

@(export)
rz_id_storage_get :: proc "c" (storage: ^ID_Storage, id: u32) -> rawptr {
	if storage == nil || storage.data == nil || id >= storage.size {
		return nil
	}
	return storage.data[id]
}

// Stores the size of the storage and returns false if it is empty.
@(export)
rz_id_storage_get_lowest :: proc "c" (storage: ^ID_Storage, id: ^u32) -> c.bool {
	if !precondition(storage != nil) {
		return false
	}
	id^ = storage.size
	for element, i in elements(storage) {
		if element != nil {
			id^ = u32(i)
			return true
		}
	}
	return false
}

@(export)
rz_id_storage_get_highest :: proc "c" (storage: ^ID_Storage, id: ^u32) -> c.bool {
	if !precondition(storage != nil) || storage.size == 0 {
		return false
	}
	id^ = 0
	#reverse for element, i in elements(storage) {
		if element != nil {
			id^ = u32(i)
			return true
		}
	}
	return false
}

// Replace the id by the next one with an element. It is unchanged if there is
// none or if the id is outside of the storage.
@(export)
rz_id_storage_get_next :: proc "c" (storage: ^ID_Storage, id: ^u32) -> c.bool {
	if !precondition(id != nil && storage != nil) || storage.data == nil || id^ >= storage.size {
		return false
	}
	for element, i in elements(storage)[id^ + 1:] {
		if element != nil {
			id^ += 1 + u32(i)
			return true
		}
	}
	return false
}

// Counterpart of rz_id_storage_get_next() for the previous id.
@(export)
rz_id_storage_get_prev :: proc "c" (storage: ^ID_Storage, id: ^u32) -> c.bool {
	if !precondition(id != nil && storage != nil) || storage.data == nil || id^ >= storage.size {
		return false
	}
	#reverse for element, i in elements(storage)[:id^] {
		if element != nil {
			id^ = u32(i)
			return true
		}
	}
	return false
}

// Remove an element and give its id back to the pool. If this was the last
// element, the pool starts again with the first id.
@(export)
rz_id_storage_delete :: proc "c" (storage: ^ID_Storage, id: u32) {
	if storage == nil || storage.data == nil || id >= storage.size {
		return
	}
	elements(storage)[id] = nil
	if id == storage.top_id {
		for storage.top_id != 0 && elements(storage)[storage.top_id] == nil {
			storage.top_id -= 1
		}
		if storage.top_id == 0 {
			if storage.data[0] == nil {
				pool := rz_id_pool_new(storage.pool.start_id, storage.pool.last_id)
				free(storage.data)
				rz_id_pool_free(storage.pool)
				storage^ = {
					pool = pool,
				}
				return
			}
			storage_resize(storage, 2)
		} else if storage.top_id + 1 < storage.size / 4 {
			storage_resize(storage, storage.size / 2)
		}
	}
	rz_id_pool_kick_id(storage.pool, id)
}

@(export)
rz_id_storage_take :: proc "c" (storage: ^ID_Storage, id: u32) -> rawptr {
	element := rz_id_storage_get(storage, id)
	rz_id_storage_delete(storage, id)
	return element
}

// Call the callback in the order of the ids, until it returns false. Returns
// false in that case or if the storage is empty. The callback may delete any
// element.
@(export)
rz_id_storage_foreach :: proc "c" (storage: ^ID_Storage, callback: ID_Callback, user: rawptr) -> c.bool {
	if callback == nil || storage == nil || storage.data == nil {
		return false
	}
	id: u32
	for ; id < storage.top_id; id += 1 {
		if element := elements(storage)[id]; element != nil && !callback(user, element, id) {
			return false
		}
	}
	if id < storage.size && storage.data[id] != nil {
		return callback(user, storage.data[id], id)
	}
	return true
}

@(export)
rz_id_storage_free :: proc "c" (storage: ^ID_Storage) {
	if storage != nil {
		rz_id_pool_free(storage.pool)
		free(storage.data)
		free(storage)
	}
}

@(private = "file")
append_element :: proc "c" (list, element: rawptr, id: u32) -> c.bool {
	rz_list_append((^List)(list), element)
	return true
}

// Returns a list which does not own the elements.
@(export)
rz_id_storage_list :: proc "c" (storage: ^ID_Storage) -> ^List {
	list := rz_list_newf(nil)
	rz_id_storage_foreach(storage, append_element, list)
	return list
}

@(export)
rz_oids_new :: proc "c" (start_id, last_id: u32) -> ^Ordered_ID_Storage {
	storage := (^Ordered_ID_Storage)(calloc(1, size_of(Ordered_ID_Storage)))
	if storage == nil {
		return nil
	}
	storage.data = rz_id_storage_new(start_id, last_id)
	if storage.data == nil {
		free(storage)
		return nil
	}
	return storage
}

@(export)
rz_oids_get :: proc "c" (storage: ^Ordered_ID_Storage, id: u32) -> rawptr {
	return rz_id_storage_get(storage.data, id) if storage != nil else nil
}

// Returns the element at a position in the order.
@(export)
rz_oids_oget :: proc "c" (storage: ^Ordered_ID_Storage, od: u32) -> rawptr {
	id: u32
	if !rz_oids_get_id(storage, od, &id) {
		return nil
	}
	return rz_id_storage_get(storage.data, id)
}

@(export)
rz_oids_get_id :: proc "c" (storage: ^Ordered_ID_Storage, od: u32, id: ^u32) -> c.bool {
	if storage == nil || storage.permutation == nil || od >= storage.ptop {
		return false
	}
	id^ = storage.permutation[od]
	return true
}

// Stores the number of elements and returns false if the id has no order.
@(export)
rz_oids_get_od :: proc "c" (storage: ^Ordered_ID_Storage, id: u32, od: ^u32) -> c.bool {
	if storage == nil || storage.permutation == nil || storage.data == nil || id >= storage.data.pool.next_id {
		return false
	}
	index, ok := find_u32(order(storage), id)
	od^ = u32(index)
	return c.bool(ok)
}

// Double the space for the order if it is almost used up.
@(private = "file")
order_grow :: proc "contextless" (storage: ^Ordered_ID_Storage) {
	if storage.permutation == nil {
		order_resize(storage, INITIAL_ORDERED_SIZE)
	} else if storage.ptop > storage.psize * 3 / 4 {
		order_resize(storage, storage.psize * 2)
	}
}

// Release space for the order after an element was removed.
@(private = "file")
order_shrink :: proc "contextless" (storage: ^Ordered_ID_Storage) {
	if storage.ptop == 0 {
		free(storage.permutation)
		storage.permutation = nil
		storage.psize = 0
	} else if storage.ptop + 1 < storage.psize / 4 {
		order_resize(storage, storage.psize / 2)
	}
}

// Add an element with the highest order.
@(export)
rz_oids_add :: proc "c" (storage: ^Ordered_ID_Storage, data: rawptr, id, od: ^u32) -> c.bool {
	if storage == nil || id == nil || od == nil || !rz_id_storage_add(storage.data, data, id) {
		return false
	}
	order_grow(storage)
	if storage.psize <= storage.ptop {
		rz_id_storage_delete(storage.data, id^)
		return false
	}
	od^ = storage.ptop
	storage.permutation[storage.ptop] = id^
	storage.ptop += 1
	return true
}

// Give the element the highest order.
@(export)
rz_oids_to_front :: proc "c" (storage: ^Ordered_ID_Storage, id: u32) -> c.bool {
	if storage == nil || storage.permutation == nil {
		return false
	}
	ids := order(storage)
	index, ok := find_u32(ids, id)
	if !ok {
		return false
	}
	copy(ids[index:], ids[index + 1:])
	ids[len(ids) - 1] = id
	return true
}

// Give the element the lowest order.
@(export)
rz_oids_to_rear :: proc "c" (storage: ^Ordered_ID_Storage, id: u32) -> c.bool {
	if storage == nil || storage.permutation == nil || storage.data == nil || id >= storage.data.pool.next_id {
		return false
	}
	ids := order(storage)
	index, ok := find_u32(ids, id)
	if !ok {
		return false
	}
	copy(ids[1:], ids[:index])
	ids[0] = id
	return true
}

@(export)
rz_oids_delete :: proc "c" (storage: ^Ordered_ID_Storage, id: u32) {
	if !rz_oids_to_front(storage, id) {
		return
	}
	rz_id_storage_delete(storage.data, id)
	storage.ptop -= 1
	order_shrink(storage)
}

@(export)
rz_oids_odelete :: proc "c" (storage: ^Ordered_ID_Storage, od: u32) {
	if storage == nil || storage.permutation == nil || od >= storage.ptop {
		return
	}
	ids := order(storage)
	rz_id_storage_delete(storage.data, ids[od])
	copy(ids[od:], ids[od + 1:])
	storage.ptop -= 1
	order_shrink(storage)
}

@(export)
rz_oids_take :: proc "c" (storage: ^Ordered_ID_Storage, id: u32) -> rawptr {
	if !precondition(storage != nil) {
		return nil
	}
	element := rz_id_storage_get(storage.data, id)
	rz_oids_delete(storage, id)
	return element
}

@(export)
rz_oids_otake :: proc "c" (storage: ^Ordered_ID_Storage, od: u32) -> rawptr {
	element := rz_oids_oget(storage, od)
	rz_oids_odelete(storage, od)
	return element
}

@(export)
rz_oids_free :: proc "c" (storage: ^Ordered_ID_Storage) {
	if storage != nil {
		free(storage.permutation)
		rz_id_storage_free(storage.data)
		free(storage)
	}
}

@(private = "file")
has_elements :: #force_inline proc "contextless" (storage: ^Ordered_ID_Storage) -> bool {
	return storage != nil && storage.data != nil && storage.data.data != nil && storage.permutation != nil
}

// Returns the element with the lowest order.
@(export)
rz_oids_last :: proc "c" (storage: ^Ordered_ID_Storage) -> rawptr {
	return elements(storage.data)[order(storage)[0]] if has_elements(storage) else nil
}

// Returns the element with the highest order.
@(export)
rz_oids_first :: proc "c" (storage: ^Ordered_ID_Storage) -> rawptr {
	return elements(storage.data)[order(storage)[storage.ptop - 1]] if has_elements(storage) else nil
}

// Call the callback from the highest to the lowest order, until it returns
// false. Returns false in that case or if the storage is empty. The callback
// may delete any element.
@(export)
rz_oids_foreach :: proc "c" (storage: ^Ordered_ID_Storage, callback: ID_Callback, user: rawptr) -> c.bool {
	if callback == nil || !has_elements(storage) {
		return false
	}
	for od := storage.ptop; od > 0; od -= 1 {
		if od > storage.ptop {
			continue
		}
		id := order(storage)[od - 1]
		if !callback(user, elements(storage.data)[id], id) {
			return false
		}
	}
	return true
}

// Counterpart of rz_oids_foreach() from the lowest to the highest order.
@(export)
rz_oids_foreach_prev :: proc "c" (storage: ^Ordered_ID_Storage, callback: ID_Callback, user: rawptr) -> c.bool {
	if callback == nil || !has_elements(storage) {
		return false
	}
	for od: u32 = 0; od < storage.ptop; od += 1 {
		id := order(storage)[od]
		if !callback(user, elements(storage.data)[id], id) {
			return false
		}
	}
	return true
}

// Find the order of an element which is equal to incoming, or the one at which
// it has to be inserted. Returns false if the storage is empty or if the
// comparison fails.
@(export)
oids_od_bfind :: proc "c" (storage: ^Ordered_ID_Storage, od: ^u32, incoming, user: rawptr) -> c.bool {
	if storage.ptop == 0 {
		return false
	}
	low := i64(0)
	high := i64(storage.ptop) - 1
	for {
		middle := (low + high) / 2 if low < high else low
		od^ = u32(middle)
		result: c.int
		if !storage.cmp(rz_oids_oget(storage, od^), incoming, user, &result) {
			return false
		}
		if low >= high {
			if result < 0 {
				od^ += 1
			}
			return true
		}
		if result == 0 {
			return true
		}
		if result < 0 {
			low = middle + 1
		} else {
			high = middle - 1
		}
	}
}

// Insert an id in the order of its element. There must be room for it.
@(export)
oids_od_binsert :: proc "c" (storage: ^Ordered_ID_Storage, id: u32, od: ^u32, incoming, user: rawptr) -> c.bool {
	if !oids_od_bfind(storage, od, incoming, user) {
		return false
	}
	storage.ptop += 1
	ids := order(storage)
	copy(ids[od^ + 1:], ids[od^:])
	ids[od^] = id
	return true
}

// Add an element to a storage which is sorted by its comparison function.
@(export)
rz_oids_insert :: proc "c" (storage: ^Ordered_ID_Storage, data: rawptr, id, od: ^u32, user: rawptr) -> c.bool {
	if storage == nil || storage.cmp == nil || id == nil || od == nil {
		return false
	}
	if storage.ptop == 0 {
		return rz_oids_add(storage, data, id, od)
	}
	if !rz_id_storage_add(storage.data, data, id) {
		return false
	}
	order_grow(storage)
	if storage.psize <= storage.ptop || !oids_od_binsert(storage, id^, od, data, user) {
		rz_id_storage_delete(storage.data, id^)
		return false
	}
	return true
}

// The order is unchanged if a comparison fails.
@(export)
rz_oids_sort :: proc "c" (storage: ^Ordered_ID_Storage, user: rawptr) -> c.bool {
	if storage == nil || storage.ptop == 0 || storage.cmp == nil {
		return false
	}
	if storage.ptop == 1 {
		return true
	}
	sorted := ([^]u32)(calloc(c.size_t(storage.psize), size_of(u32)))
	if sorted == nil {
		return false
	}
	ids := order(storage)
	sorted[0] = ids[0]
	storage.permutation = sorted
	storage.ptop = 1
	for id in ids[1:] {
		od: u32
		if !oids_od_binsert(storage, id, &od, rz_id_storage_get(storage.data, id), user) {
			free(sorted)
			storage.permutation = raw_data(ids)
			storage.ptop = u32(len(ids))
			return false
		}
	}
	free(raw_data(ids))
	return true
}

// Returns the order of an element which is equal to incoming, or the one at
// which it would be inserted.
@(export)
rz_oids_find :: proc "c" (storage: ^Ordered_ID_Storage, incoming, user: rawptr) -> u32 {
	od: u32
	return od if oids_od_bfind(storage, &od, incoming, user) else storage.ptop
}
