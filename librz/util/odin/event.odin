// SPDX-FileCopyrightText: 2018 pancake
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"

Event_Callback :: proc "c" (event: ^Event, type: c.int, user, data: rawptr)

// RZ_EVENT_ALL in rz_event.h. Callbacks for this type get all events.
EVENT_ALL :: 0

// Mirrors RzEvent in rz_event.h.
Event :: struct {
	user:           rawptr,
	// Set while callbacks are running.
	in_call:        c.bool,
	// Vectors of Event_Hook by type.
	callbacks:      ^HtUP,
	// Elements are of type Event_Hook.
	all_callbacks:  Vector,
	// Elements are of type Event_Handle. They are unhooked after the current call.
	pending_unhook: Vector,
	next_handle:    c.int,
}

// Mirrors RzEventCallbackHandle.
Event_Handle :: struct {
	handle: c.int,
	type:   c.int,
}

// test_rz_event_layout checks the C side of the same layouts.
#assert(offset_of(Event, user) == 0)
#assert(offset_of(Event, in_call) == size_of(rawptr))
#assert(offset_of(Event, callbacks) == 2 * size_of(rawptr))
#assert(offset_of(Event, all_callbacks) == 3 * size_of(rawptr))
#assert(offset_of(Event, pending_unhook) == 3 * size_of(rawptr) + size_of(Vector))
#assert(offset_of(Event, next_handle) == 3 * size_of(rawptr) + 2 * size_of(Vector))
#assert(size_of(Event) == 4 * size_of(rawptr) + 2 * size_of(Vector))
#assert(offset_of(Event_Handle, handle) == 0)
#assert(offset_of(Event_Handle, type) == 4)
#assert(size_of(Event_Handle) == 8)

@(private = "file")
Event_Hook :: struct {
	callback: Event_Callback,
	user:     rawptr,
	handle:   c.int,
}

@(private = "file")
hooks_of :: #force_inline proc "contextless" (vector: ^Vector) -> []Event_Hook {
	return ([^]Event_Hook)(vector.a)[:vector.len]
}

@(private = "file")
free_hooks :: proc "c" (vector: rawptr) {
	rz_vector_free((^Vector)(vector))
}

// Types are sign-extended.
@(private = "file")
find_hooks :: #force_inline proc "contextless" (event: ^Event, type: c.int) -> ^Vector {
	return (^Vector)(ht_up_find(event.callbacks, u64(i64(type)), nil))
}

@(export)
rz_event_new :: proc "c" (user: rawptr) -> ^Event {
	event := (^Event)(calloc(1, size_of(Event)))
	if event == nil {
		return nil
	}
	event.user = user
	event.callbacks = ht_up_new(nil, free_hooks)
	if event.callbacks == nil {
		free(event)
		return nil
	}
	rz_vector_init(&event.all_callbacks, size_of(Event_Hook), nil, nil)
	rz_vector_init(&event.pending_unhook, size_of(Event_Handle), nil, nil)
	return event
}

@(export)
rz_event_free :: proc "c" (event: ^Event) {
	if event == nil {
		return
	}
	rz_vector_fini(&event.pending_unhook)
	ht_up_free(event.callbacks)
	rz_vector_fini(&event.all_callbacks)
	free(event)
}

// Returns a zero handle on failure.
@(export)
rz_event_hook :: proc "c" (event: ^Event, type: c.int, callback: Event_Callback, user: rawptr) -> Event_Handle {
	if !precondition(event != nil) {
		return {}
	}
	hook := Event_Hook{callback, user, event.next_handle}
	event.next_handle += 1
	hooks := &event.all_callbacks
	if type != EVENT_ALL {
		hooks = find_hooks(event, type)
		if hooks == nil {
			hooks = rz_vector_new(size_of(Event_Hook), nil, nil)
			if hooks == nil {
				return {}
			}
			ht_up_insert(event.callbacks, u64(i64(type)), hooks)
		}
	}
	rz_vector_push(hooks, &hook)
	return {hook.handle, type}
}

@(private = "file")
remove_hook :: proc "contextless" (vector: ^Vector, handle: c.int) {
	for hook, i in hooks_of(vector) {
		if hook.handle == handle {
			rz_vector_remove_at(vector, c.size_t(i), nil)
			return
		}
	}
}

@(private = "file")
remove_hook_of_type :: proc "c" (user: rawptr, type: u64, vector: rawptr) -> c.bool {
	remove_hook((^Vector)(vector), (^c.int)(user)^)
	return true
}

// Inside of a callback, this takes effect after the event has been sent.
@(export)
rz_event_unhook :: proc "c" (event: ^Event, handle: Event_Handle) {
	if !precondition(event != nil) {
		return
	}
	handle := handle
	if event.in_call {
		rz_vector_push(&event.pending_unhook, &handle)
		return
	}
	if handle.type == EVENT_ALL {
		ht_up_foreach(event.callbacks, remove_hook_of_type, &handle.handle)
		remove_hook(&event.all_callbacks, handle.handle)
		return
	}
	hooks := find_hooks(event, handle.type)
	if precondition(hooks != nil) {
		remove_hook(hooks, handle.handle)
	}
}

@(private = "file")
call_hooks :: proc "contextless" (event: ^Event, hooks: ^Vector, type: c.int, data: rawptr) {
	event.in_call = true
	// A callback may hook another one, which can move the elements.
	for i := 0; i < len(hooks_of(hooks)); i += 1 {
		hook := hooks_of(hooks)[i]
		hook.callback(event, type, hook.user, data)
	}
	event.in_call = false
}

// Call the callbacks for all types, then the ones for this type. Callbacks may
// hook and unhook callbacks, but not send events. A new callback for the same
// type is already called for this event.
@(export)
rz_event_send :: proc "c" (event: ^Event, type: c.int, data: rawptr) {
	if !precondition(event != nil && !event.in_call) {
		return
	}
	call_hooks(event, &event.all_callbacks, type, data)
	if hooks := find_hooks(event, type); hooks != nil {
		call_hooks(event, hooks, type, data)
	}
	for handle in ([^]Event_Handle)(event.pending_unhook.a)[:event.pending_unhook.len] {
		rz_event_unhook(event, handle)
	}
	rz_vector_clear(&event.pending_unhook)
}
