// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The tasks of rizin, which have an own state of the console: commands of the user and internal
// functions. task.odin has the scheduler.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_cmd :: proc(core: ^Core, command: cstring, log: c.int) -> c.int ---
	rz_core_cmd_str :: proc(core: ^Core, command: cstring) -> cstring ---
}

// First member of every Task.runner_user of rz_core.
@(private = "file")
Task_Context :: struct {
	core:    ^Core,
	console: ^cons.Context,
}

@(private = "file")
Command_Task :: struct {
	using base:    Task_Context,
	command:       cstring,
	result:        cstring,
	finished:      proc "c" (result: cstring, user: rawptr),
	finished_user: rawptr,
}

@(private = "file")
Function_Task :: struct {
	using base:    Task_Context,
	function:      proc "c" (core: ^Core, user: rawptr) -> rawptr,
	function_user: rawptr,
	result:        rawptr,
}

@(private = "file")
init_context :: proc "contextless" (state: ^Task_Context, core: ^Core) -> bool {
	state.core = core
	state.console = cons.rz_cons_context_new(core.cons.current)
	if state.console == nil {
		return false
	}
	state.console.cmd_depth = core.max_cmd_depth
	cons.rz_cons_context_break_push(state.console, nil, nil)
	return true
}

@(private = "file")
fini_context :: proc "contextless" (state: ^Task_Context) {
	if state.console != nil && state.console.intr != nil {
		cons.rz_cons_context_break_pop(state.console)
	}
	cons.rz_cons_context_free(state.console)
}

@(private = "file")
run_command :: proc "c" (sched: ^Task_Scheduler, user: rawptr) {
	state := (^Command_Task)(user)
	core := state.core
	task := rz_core_task_self(sched)
	is_main := task == sched.main_task
	if is_main {
		rz_core_cmd(core, state.command, 0)
		state.result = nil
	} else {
		state.result = rz_core_cmd_str(core, state.command)
		cons.rz_cons_context_reset(core.cons)
	}
	if state.finished != nil {
		state.finished(state.result, state.finished_user)
	}
	if !is_main && cons.rz_cons_is_interactive(core.cons) {
		libc.fprintf(libc.stderr, "\nTask %d finished\n", task.id)
	}
}

@(private = "file")
free_command_task :: proc "c" (user: rawptr) {
	state := (^Command_Task)(user)
	util.free(rawptr(state.command))
	util.free(rawptr(state.result))
	fini_context(state)
	util.free(state)
}

// Creates a task which runs a command and keeps its output. `&` shows these tasks.
@(export)
rz_core_cmd_task_new :: proc "c" (
	core: ^Core,
	command: cstring,
	finished: proc "c" (result: cstring, user: rawptr),
	finished_user: rawptr,
) -> ^Task {
	if !util.precondition(command != nil) {
		return nil
	}
	state := (^Command_Task)(util.calloc(1, size_of(Command_Task)))
	if state == nil {
		return nil
	}
	if !init_context(state, core) {
		util.free(state)
		return nil
	}
	state.command = util.rz_str_dup(command)
	state.finished = finished
	state.finished_user = finished_user
	task := rz_core_task_new(&core.tasks, run_command, free_command_task, state)
	if task == nil {
		free_command_task(state)
	}
	return task
}

is_command_task :: proc "contextless" (task: ^Task) -> bool {
	return task.runner == run_command
}

// The output of a finished task of rz_core_cmd_task_new(), which owns it, nil for others.
@(export)
rz_core_cmd_task_get_result :: proc "c" (task: ^Task) -> cstring {
	if task.runner_user == nil || !is_command_task(task) {
		return nil
	}
	return (^Command_Task)(task.runner_user).result
}

@(private = "file")
run_function :: proc "c" (sched: ^Task_Scheduler, user: rawptr) {
	state := (^Function_Task)(user)
	core := state.core
	if rz_core_task_self(sched) == sched.main_task {
		cons.rz_cons_push(core.cons)
		state.result = state.function(core, state.function_user)
		cons.rz_cons_pop(core.cons)
	} else {
		state.result = state.function(core, state.function_user)
		cons.rz_cons_context_reset(core.cons)
	}
}

@(private = "file")
free_function_task :: proc "c" (user: rawptr) {
	state := (^Function_Task)(user)
	fini_context(state)
	util.free(state)
}

// Creates a task which calls a function and keeps its result. `&` hides these tasks.
@(export)
rz_core_function_task_new :: proc "c" (
	core: ^Core,
	function: proc "c" (core: ^Core, user: rawptr) -> rawptr,
	function_user: rawptr,
) -> ^Task {
	state := (^Function_Task)(util.calloc(1, size_of(Function_Task)))
	if state == nil {
		return nil
	}
	if !init_context(state, core) {
		util.free(state)
		return nil
	}
	state.function = function
	state.function_user = function_user
	task := rz_core_task_new(&core.tasks, run_function, free_function_task, state)
	if task == nil {
		free_function_task(state)
	}
	return task
}

// The result of a finished task of rz_core_function_task_new(), nil for others.
@(export)
rz_core_function_task_get_result :: proc "c" (task: ^Task) -> rawptr {
	if task.runner_user == nil || task.runner != run_function {
		return nil
	}
	return (^Function_Task)(task.runner_user).result
}

// Task_Scheduler.ctx_switch of a core, which is the user. The main task has no own context.
switch_task_context :: proc "c" (next: ^Task, user: rawptr) {
	state := (^Task_Context)(next.runner_user) if next != nil else nil
	core := state.core if state != nil && state.core != nil else (^Core)(user)
	if core == nil || core.cons == nil {
		return
	}
	if state != nil && state.console != nil {
		cons.rz_cons_context_load(core.cons, state.console)
	} else {
		cons.rz_cons_context_reset(core.cons)
	}
}

// Task_Scheduler.break_cb of a core.
break_task_context :: proc "c" (task: ^Task, user: rawptr) {
	state := (^Task_Context)(task.runner_user)
	cons.rz_cons_context_break(state.console if state != nil else nil)
}

// The states in JSON are stable for scripts, unlike rz_core_task_status().
@(private = "file", rodata)
JSON_STATES := [Task_State]cstring {
	.Before_Start = "before_start",
	.Running      = "running",
	.Sleeping     = "sleeping",
	.Done         = "done",
}

// Prints one task, as JSON if j is not nil. Tasks of internal functions are omitted. Needs the
// lock of the scheduler.
print_task :: proc "contextless" (core: ^Core, task: ^Task, j: ^util.Pj) {
	is_main := task == core.tasks.main_task
	if !is_main && !is_command_task(task) {
		return
	}
	command := cstring(nil) if is_main else (^Command_Task)(task.runner_user).command
	if j == nil {
		cons.rz_cons_printf(
			core.cons,
			"%3d %3s %12s  %s\n",
			task.id,
			cstring("(t)") if task.transient else cstring(""),
			rz_core_task_status(task),
			command if command != nil else cstring("-- MAIN TASK --"),
		)
		return
	}
	util.pj_o(j)
	util.pj_ki(j, "id", task.id)
	util.pj_ks(j, "state", JSON_STATES[task.state])
	util.pj_kb(j, "transient", task.transient)
	if command != nil {
		util.pj_ks(j, "cmd", command)
	}
	util.pj_end(j)
}

@(export)
rz_core_task_is_cmd :: proc "c" (core: ^Core, id: c.int) -> c.bool {
	task := rz_core_task_get_incref(&core.tasks, id)
	if task == nil {
		return false
	}
	is_command := is_command_task(task)
	rz_core_task_decref(task)
	return c.bool(is_command)
}
