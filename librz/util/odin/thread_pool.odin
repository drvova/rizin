// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Pools of threads, and iterators which visit the elements of a container with
// several threads.
package rz_util

import "core:c"

// Mirrors N_THREAD_LIMIT in rz_userconf.h. Meson passes the configured value.
THREAD_LIMIT :: #config(N_THREAD_LIMIT, 32767)

// Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors RzThreadNCores, which has only the value 0 in C and is thus unsigned.
Thread_Count :: distinct c.uint

ALL_AVAILABLE_CORES :: Thread_Count(0)

// Owns the structures of its threads, but does not wait for them when freed.
Thread_Pool :: struct {
	size:    c.size_t,
	// Unused places are nil.
	threads: [^]^Thread,
}

// Returns false to stop the iteration.
Thread_Iterator :: proc "c" (element, user: rawptr) -> c.bool

// _SC_NPROCESSORS_ONLN of glibc and musl.
@(private = "file")
SC_NPROCESSORS_ONLN :: 84

@(private = "file", default_calling_convention = "c")
foreign {
	sysconf :: proc(name: c.int) -> c.long ---
}

@(export)
rz_th_physical_core_number :: proc "c" () -> Thread_Count {
	return Thread_Count(sysconf(SC_NPROCESSORS_ONLN))
}

// Returns the number of threads to use if the given number was requested.
@(export)
rz_th_max_threads :: proc "c" (requested: Thread_Count) -> Thread_Count {
	if requested == ALL_AVAILABLE_CORES {
		return rz_th_physical_core_number()
	}
	if u64(requested) > THREAD_LIMIT {
		rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"The number of requested threads is higher than the thread limit (%zu).\n",
			c.size_t(THREAD_LIMIT),
		)
		return THREAD_LIMIT
	}
	return requested
}

@(private = "file")
pool_threads :: #force_inline proc "contextless" (pool: ^Thread_Pool) -> []^Thread {
	return pool.threads[:pool.size]
}

@(export)
rz_th_pool_new :: proc "c" (max_threads: Thread_Count) -> ^Thread_Pool {
	pool := (^Thread_Pool)(calloc(1, size_of(Thread_Pool)))
	if pool == nil {
		return nil
	}
	pool.size = c.size_t(rz_th_max_threads(max_threads))
	pool.threads = ([^]^Thread)(calloc(pool.size, size_of(^Thread)))
	if pool.threads == nil {
		free(pool)
		return nil
	}
	return pool
}

@(export)
rz_th_pool_free :: proc "c" (pool: ^Thread_Pool) {
	if pool == nil {
		return
	}
	for thread in pool_threads(pool) {
		rz_th_free(thread)
	}
	free(pool.threads)
	free(pool)
}

// Takes ownership of the thread, unless false is returned because the pool is
// full.
@(export)
rz_th_pool_add_thread :: proc "c" (pool: ^Thread_Pool, thread: ^Thread) -> c.bool {
	if !precondition(pool != nil && thread != nil) {
		return false
	}
	for &place, index in pool_threads(pool) {
		if place == nil {
			if BUILD_DEBUG {
				rz_log(#procedure, #file, #line, .Debug, nil, "thread: thread %u added\n", c.uint(index))
			}
			place = thread
			return true
		}
	}
	return false
}

@(export)
rz_th_pool_get_thread :: proc "c" (pool: ^Thread_Pool, index: c.size_t) -> ^Thread {
	if !precondition(pool != nil && index < pool.size) {
		return nil
	}
	return pool.threads[index]
}

// Wait for all threads, even if that fails for some. Returns false in this case.
@(export)
rz_th_pool_wait :: proc "c" (pool: ^Thread_Pool) -> c.bool {
	if !precondition(pool != nil) {
		return false
	}
	all_exited := true
	for thread, index in pool_threads(pool) {
		if thread != nil {
			if BUILD_DEBUG {
				rz_log(#procedure, #file, #line, .Debug, nil, "thread: waiting for thread %u\n", c.uint(index))
			}
			all_exited = bool(rz_th_wait(thread)) && all_exited
		}
	}
	return all_exited
}

@(export)
rz_th_pool_size :: proc "c" (pool: ^Thread_Pool) -> c.size_t {
	return pool.size if precondition(pool != nil) else 1
}

// The state which the threads of an iteration share. lock protects position.
@(private = "file")
Iteration :: struct($Position: typeid) {
	lock:     ^Thread_Lock,
	running:  ^Atomic_Bool,
	position: Position,
	iterator: Thread_Iterator,
	user:     rawptr,
}

@(private = "file")
Vector_Position :: struct {
	vector: ^Pointer_Vector,
	index:  c.size_t,
	length: c.size_t,
}

@(private = "file")
next_element :: proc {
	next_list_element,
	next_vector_element,
}

@(private = "file")
next_list_element :: proc "contextless" (position: ^^List_Node) -> (element: rawptr, ok: bool) {
	node := position^
	if node == nil {
		return nil, false
	}
	position^ = node.next
	return node.val, true
}

// The buffer is not kept, because the iterator may cause it to move.
@(private = "file")
next_vector_element :: proc "contextless" (position: ^Vector_Position) -> (element: rawptr, ok: bool) {
	index := position.index
	if index >= position.length {
		return nil, false
	}
	position.index += 1
	vector := &position.vector.v
	return ([^]rawptr)(vector.a)[index] if index < vector.len else nil, true
}

// Visit elements until there are none left or an iterator returned false in any
// of the threads.
@(private = "file")
visit_elements :: proc "contextless" (iteration: ^Iteration($Position)) {
	for {
		rz_th_lock_enter(iteration.lock)
		element, ok := next_element(&iteration.position)
		rz_th_lock_leave(iteration.lock)
		if !ok {
			return
		}
		if element != nil && !iteration.iterator(element, iteration.user) {
			rz_atomic_bool_set(iteration.running, false)
			return
		}
		if !rz_atomic_bool_get(iteration.running) {
			return
		}
	}
}

@(private = "file")
visit_list_elements :: proc "c" (iteration: rawptr) -> rawptr {
	visit_elements((^Iteration(^List_Node))(iteration))
	return nil
}

@(private = "file")
visit_vector_elements :: proc "c" (iteration: rawptr) -> rawptr {
	visit_elements((^Iteration(Vector_Position))(iteration))
	return nil
}

// Run the function in up to max_threads threads and wait for them. Returns false
// if no thread could be started.
@(private = "file")
run_threads :: proc "contextless" (function: Thread_Function, user: rawptr, max_threads: Thread_Count) -> bool {
	pool := rz_th_pool_new(max_threads)
	if pool == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "th: failed to allocate thread pool\n")
		return false
	}
	defer rz_th_pool_free(pool)

	rz_log(
		#procedure,
		#file,
		#line,
		.Verbose,
		nil,
		"th: using %u threads for threaded iteration\n",
		c.uint(pool.size),
	)
	threads := pool_threads(pool)
	for &thread in threads {
		thread = rz_th_new(function, user)
		if thread == nil {
			// The threads which did start visit all elements.
			break
		}
	}
	rz_th_pool_wait(pool)
	return threads[0] != nil
}

@(private = "file")
iterate :: proc "contextless" (
	position: $Position,
	iterator: Thread_Iterator,
	max_threads: Thread_Count,
	user: rawptr,
	visit: Thread_Function,
	message: cstring,
) -> bool {
	iteration := Iteration(Position) {
		lock     = rz_th_lock_new(false),
		running  = rz_atomic_bool_new(true),
		position = position,
		iterator = iterator,
		user     = user,
	}
	defer {
		rz_th_lock_free(iteration.lock)
		rz_atomic_bool_free(iteration.running)
	}
	if iteration.lock == nil || iteration.running == nil {
		rz_log(#procedure, #file, #line, .Error, nil, message)
		return false
	}
	// All threads have ended when this returns, so iteration does not escape.
	return run_threads(visit, rawptr(&iteration), max_threads)
}

// Call the iterator for all elements which are not nil, in several threads at the
// same time. Returns false if this was not possible.
@(export)
rz_th_iterate_list :: proc "c" (
	list: ^List,
	iterator: Thread_Iterator,
	max_threads: Thread_Count,
	user: rawptr,
) -> c.bool {
	if !precondition(list != nil && iterator != nil) {
		return false
	}
	if list.length == 0 {
		return true
	}
	return iterate(
		list.head,
		iterator,
		max_threads,
		user,
		visit_list_elements,
		"th: failed to allocate list lock or atomic boolean\n",
	)
}

// Same as rz_th_iterate_list(). The iterator must not remove elements.
@(export)
rz_th_iterate_pvector :: proc "c" (
	vector: ^Pointer_Vector,
	iterator: Thread_Iterator,
	max_threads: Thread_Count,
	user: rawptr,
) -> c.bool {
	if !precondition(vector != nil && iterator != nil) {
		return false
	}
	if vector.v.len == 0 {
		return true
	}
	return iterate(
		Vector_Position{vector = vector, length = vector.v.len},
		iterator,
		max_threads,
		user,
		visit_vector_elements,
		"th: failed to allocate vector lock or atomic boolean\n",
	)
}
