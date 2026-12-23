// SPDX-FileCopyrightText: 2020-2021 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020-2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Threads and the primitives to synchronize them. All of them are opaque in C.
package rz_util

import "core:c"
import "core:c/libc"

// Only the parts of the C version for Linux and common to POSIX were ported.
// Naming threads, affinity, the native types and the number of cores differ on
// other systems.
when ODIN_OS != .Linux {
	#panic("The threads were only ported for Linux")
}

Thread_Function :: proc "c" (user: rawptr) -> rawptr

Thread :: struct {
	id:         Native_Thread,
	function:   Thread_Function,
	user:       rawptr,
	result:     rawptr,
	// Set after result.
	terminated: ^Atomic_Bool,
}

Thread_Lock :: struct {
	native: Native_Mutex,
}

Thread_Condition :: struct {
	native: Native_Condition,
}

// sem_t must not move, but the C version hides it behind a pointer only because
// macOS needs that.
Thread_Semaphore :: struct {
	native: Native_Semaphore,
}

// A value which is protected by a lock. So getting and setting it orders all
// memory accesses of the threads in both directions, not only after a set.
Atomic_Bool :: struct {
	value: bool,
	lock:  ^Thread_Lock,
}

// pthread_t is an integer in glibc and a pointer in musl.
@(private = "file")
Native_Thread :: distinct uintptr

// The sizes are those of the largest native types in glibc and musl for any
// architecture. This is sufficient, since the types are never copied or put into
// arrays. calloc() provides at least their alignment.
@(private = "file")
Native_Mutex :: struct #align (align_of(c.longlong)) {
	storage: [48]u8,
}

@(private = "file")
Native_Condition :: struct #align (align_of(c.longlong)) {
	storage: [48]u8,
}

@(private = "file")
Native_Semaphore :: struct #align (align_of(c.longlong)) {
	storage: [32]u8,
}

@(private = "file")
Native_Mutex_Attributes :: struct #align (align_of(c.longlong)) {
	storage: [8]u8,
}

@(private = "file")
PTHREAD_CANCEL_ENABLE :: 0
@(private = "file")
PTHREAD_CANCEL_ASYNCHRONOUS :: 1
@(private = "file")
PTHREAD_MUTEX_RECURSIVE :: 1

@(private = "file")
EINTR :: 4

@(private = "file")
CPU_SET_BITS :: 1024

// Mirrors cpu_set_t in sched.h.
@(private = "file")
Cpu_Set :: [CPU_SET_BITS / (8 * size_of(c.ulong))]c.ulong

#assert(size_of(Cpu_Set) == CPU_SET_BITS / 8)

@(private = "file", default_calling_convention = "c")
foreign {
	pthread_create :: proc(thread: ^Native_Thread, attributes: rawptr, function: Thread_Function, user: rawptr) -> c.int ---
	pthread_join :: proc(thread: Native_Thread, result: ^rawptr) -> c.int ---
	pthread_setcancelstate :: proc(state: c.int, old_state: ^c.int) -> c.int ---
	pthread_setcanceltype :: proc(type: c.int, old_type: ^c.int) -> c.int ---
	pthread_setname_np :: proc(thread: Native_Thread, name: cstring) -> c.int ---
	pthread_getname_np :: proc(thread: Native_Thread, name: [^]u8, length: c.size_t) -> c.int ---
	pthread_setaffinity_np :: proc(thread: Native_Thread, size: c.size_t, set: ^Cpu_Set) -> c.int ---

	pthread_mutexattr_init :: proc(attributes: ^Native_Mutex_Attributes) -> c.int ---
	pthread_mutexattr_settype :: proc(attributes: ^Native_Mutex_Attributes, type: c.int) -> c.int ---
	pthread_mutexattr_destroy :: proc(attributes: ^Native_Mutex_Attributes) -> c.int ---
	pthread_mutex_init :: proc(mutex: ^Native_Mutex, attributes: ^Native_Mutex_Attributes) -> c.int ---
	pthread_mutex_lock :: proc(mutex: ^Native_Mutex) -> c.int ---
	pthread_mutex_trylock :: proc(mutex: ^Native_Mutex) -> c.int ---
	pthread_mutex_unlock :: proc(mutex: ^Native_Mutex) -> c.int ---
	pthread_mutex_destroy :: proc(mutex: ^Native_Mutex) -> c.int ---

	pthread_cond_init :: proc(condition: ^Native_Condition, attributes: rawptr) -> c.int ---
	pthread_cond_signal :: proc(condition: ^Native_Condition) -> c.int ---
	pthread_cond_broadcast :: proc(condition: ^Native_Condition) -> c.int ---
	pthread_cond_wait :: proc(condition: ^Native_Condition, mutex: ^Native_Mutex) -> c.int ---
	pthread_cond_destroy :: proc(condition: ^Native_Condition) -> c.int ---

	sem_init :: proc(semaphore: ^Native_Semaphore, shared: c.int, value: c.uint) -> c.int ---
	sem_post :: proc(semaphore: ^Native_Semaphore) -> c.int ---
	sem_wait :: proc(semaphore: ^Native_Semaphore) -> c.int ---
	sem_destroy :: proc(semaphore: ^Native_Semaphore) -> c.int ---

	rz_sys_usleep :: proc(microseconds: c.int) -> c.int ---
}

@(private = "file")
thread_main :: proc "c" (user: rawptr) -> rawptr {
	pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, nil)
	pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, nil)
	thread := (^Thread)(user)
	thread.result = thread.function(thread.user)
	rz_atomic_bool_set(thread.terminated, true)
	return nil
}

// Create and start a thread. Returns nil on failure.
@(export)
rz_th_new :: proc "c" (function: Thread_Function, user: rawptr) -> ^Thread {
	if !precondition(function != nil) {
		return nil
	}
	thread := (^Thread)(calloc(1, size_of(Thread)))
	if thread == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "thread: Failed to allocate RzThread\n")
		return nil
	}
	thread.function = function
	thread.user = user
	thread.terminated = rz_atomic_bool_new(false)
	if thread.terminated == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "thread: Failed to allocate RzThread\n")
		free(thread)
		return nil
	}
	if pthread_create(&thread.id, nil, thread_main, thread) != 0 {
		rz_log(#procedure, #file, #line, .Error, nil, "thread: Failed to start the RzThread\n")
		rz_th_free(thread)
		return nil
	}
	return thread
}

// Release the structure. The thread must have been waited for.
@(export)
rz_th_free :: proc "c" (thread: ^Thread) {
	if thread != nil {
		rz_atomic_bool_free(thread.terminated)
		free(thread)
	}
}

// Wait for the end of the thread. Returns false if that is not possible.
@(export)
rz_th_wait :: proc "c" (thread: ^Thread) -> c.bool {
	return precondition(thread != nil) && pthread_join(thread.id, nil) == 0
}

@(export)
rz_th_get_user :: proc "c" (thread: ^Thread) -> rawptr {
	return thread.user if precondition(thread != nil) else nil
}

// Only valid after the thread was waited for or rz_th_terminated() returned true.
@(export)
rz_th_get_retv :: proc "c" (thread: ^Thread) -> rawptr {
	return thread.result if precondition(thread != nil) else nil
}

@(export)
rz_th_terminated :: proc "c" (thread: ^Thread) -> c.bool {
	return precondition(thread != nil) && rz_atomic_bool_get(thread.terminated)
}

@(export)
rz_th_set_name :: proc "c" (thread: ^Thread, name: cstring) -> c.bool {
	if !precondition(thread != nil && name != nil) {
		return false
	}
	if pthread_setname_np(thread.id, name) != 0 {
		rz_log(#procedure, #file, #line, .Error, nil, "thread: Failed to set thread name\n")
		return false
	}
	return true
}

@(export)
rz_th_get_name :: proc "c" (thread: ^Thread, name: [^]u8, length: c.size_t) -> c.bool {
	if !precondition(thread != nil && name != nil && length > 0) {
		return false
	}
	if pthread_getname_np(thread.id, name, length) != 0 {
		rz_log(#procedure, #file, #line, .Error, nil, "thread: Failed to get thread name\n")
		return false
	}
	return true
}

// Let the thread run only on the given CPU.
@(export)
rz_th_set_affinity :: proc "c" (thread: ^Thread, cpu: c.int) -> c.bool {
	if !precondition(thread != nil) {
		return false
	}
	// An empty set is rejected, so an invalid CPU needs no other handling.
	set: Cpu_Set
	if cpu >= 0 && cpu < CPU_SET_BITS {
		BITS :: 8 * size_of(c.ulong)
		set[cpu / BITS] = c.ulong(1) << uint(cpu % BITS)
	}
	if pthread_setaffinity_np(thread.id, size_of(set), &set) != 0 {
		rz_log(#procedure, #file, #line, .Error, nil, "thread: Failed to set cpu affinity\n")
		return false
	}
	return true
}

// Sleeps for a moment, because sched_yield() is not available everywhere.
@(export)
rz_th_yield :: proc "c" () -> c.bool {
	rz_sys_usleep(1)
	return true
}

@(export)
rz_th_lock_new :: proc "c" (recursive: c.bool) -> ^Thread_Lock {
	lock := (^Thread_Lock)(calloc(1, size_of(Thread_Lock)))
	if lock == nil {
		return nil
	}
	if recursive {
		attributes: Native_Mutex_Attributes
		pthread_mutexattr_init(&attributes)
		pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_RECURSIVE)
		pthread_mutex_init(&lock.native, &attributes)
		pthread_mutexattr_destroy(&attributes)
	} else {
		pthread_mutex_init(&lock.native, nil)
	}
	return lock
}

@(export)
rz_th_lock_free :: proc "c" (lock: ^Thread_Lock) {
	if lock != nil {
		pthread_mutex_destroy(&lock.native)
		free(lock)
	}
}

@(export)
rz_th_lock_enter :: proc "c" (lock: ^Thread_Lock) {
	if precondition(lock != nil) {
		pthread_mutex_lock(&lock.native)
	}
}

// Returns false instead of waiting if the lock is taken.
@(export)
rz_th_lock_tryenter :: proc "c" (lock: ^Thread_Lock) -> c.bool {
	return precondition(lock != nil) && pthread_mutex_trylock(&lock.native) == 0
}

@(export)
rz_th_lock_leave :: proc "c" (lock: ^Thread_Lock) {
	if precondition(lock != nil) {
		pthread_mutex_unlock(&lock.native)
	}
}

@(export)
rz_th_cond_new :: proc "c" () -> ^Thread_Condition {
	condition := (^Thread_Condition)(calloc(1, size_of(Thread_Condition)))
	if condition == nil {
		return nil
	}
	if pthread_cond_init(&condition.native, nil) != 0 {
		free(condition)
		return nil
	}
	return condition
}

@(export)
rz_th_cond_free :: proc "c" (condition: ^Thread_Condition) {
	if condition != nil {
		pthread_cond_destroy(&condition.native)
		free(condition)
	}
}

// Wake up at least one waiting thread.
@(export)
rz_th_cond_signal :: proc "c" (condition: ^Thread_Condition) {
	if precondition(condition != nil) {
		pthread_cond_signal(&condition.native)
	}
}

@(export)
rz_th_cond_signal_all :: proc "c" (condition: ^Thread_Condition) {
	if precondition(condition != nil) {
		pthread_cond_broadcast(&condition.native)
	}
}

// The calling thread must hold the lock, which is released while waiting. It may
// wake up without a signal.
@(export)
rz_th_cond_wait :: proc "c" (condition: ^Thread_Condition, lock: ^Thread_Lock) {
	if precondition(condition != nil && lock != nil) {
		pthread_cond_wait(&condition.native, &lock.native)
	}
}

@(export)
rz_th_sem_new :: proc "c" (initial: c.uint) -> ^Thread_Semaphore {
	semaphore := (^Thread_Semaphore)(calloc(1, size_of(Thread_Semaphore)))
	if semaphore == nil {
		return nil
	}
	if sem_init(&semaphore.native, 0, initial) != 0 {
		free(semaphore)
		return nil
	}
	return semaphore
}

@(export)
rz_th_sem_free :: proc "c" (semaphore: ^Thread_Semaphore) {
	if semaphore != nil {
		sem_destroy(&semaphore.native)
		free(semaphore)
	}
}

@(export)
rz_th_sem_post :: proc "c" (semaphore: ^Thread_Semaphore) {
	if precondition(semaphore != nil) {
		sem_post(&semaphore.native)
	}
}

@(export)
rz_th_sem_wait :: proc "c" (semaphore: ^Thread_Semaphore) {
	if !precondition(semaphore != nil) {
		return
	}
	for sem_wait(&semaphore.native) < 0 && libc.errno()^ == EINTR {
	}
}

@(export)
rz_atomic_bool_new :: proc "c" (value: c.bool) -> ^Atomic_Bool {
	atomic := (^Atomic_Bool)(malloc(size_of(Atomic_Bool)))
	if atomic == nil {
		return nil
	}
	atomic^ = {bool(value), rz_th_lock_new(false)}
	if atomic.lock == nil {
		free(atomic)
		return nil
	}
	return atomic
}

@(export)
rz_atomic_bool_free :: proc "c" (atomic: ^Atomic_Bool) {
	if atomic != nil {
		rz_th_lock_free(atomic.lock)
		free(atomic)
	}
}

@(export)
rz_atomic_bool_get :: proc "c" (atomic: ^Atomic_Bool) -> c.bool {
	if !precondition(atomic != nil) {
		return false
	}
	rz_th_lock_enter(atomic.lock)
	defer rz_th_lock_leave(atomic.lock)
	return atomic.value
}

@(export)
rz_atomic_bool_set :: proc "c" (atomic: ^Atomic_Bool, value: c.bool) {
	if !precondition(atomic != nil) {
		return
	}
	rz_th_lock_enter(atomic.lock)
	atomic.value = value
	rz_th_lock_leave(atomic.lock)
}
