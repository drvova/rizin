// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import "core:sys/posix"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors RzCoreTaskJoinErr.
Task_Join_Error :: enum c.int {
	Success,
	Current,
	No_Task,
	One_No_Semaphore,
	All_No_Semaphore,
}

Task_One_Shot :: proc "c" (user: rawptr)

// Element of Task_Scheduler.oneshot_queue.
@(private = "file")
Queued_One_Shot :: struct {
	function: Task_One_Shot,
	user:     rawptr,
}

// Runs tasks in turns: only one of them is active, until it yields, sleeps or ends. Callbacks
// must not be changed while tasks run.
@(export)
rz_core_task_scheduler_init :: proc "c" (
	sched: ^Task_Scheduler,
	ctx_switch: proc "c" (next: ^Task, user: rawptr),
	ctx_switch_user: rawptr,
	break_cb: proc "c" (task: ^Task, user: rawptr),
	break_cb_user: rawptr,
) {
	sched^ = {
		ctx_switch      = ctx_switch,
		ctx_switch_user = ctx_switch_user,
		break_cb        = break_cb,
		break_cb_user   = break_cb_user,
		tasks           = util.rz_list_newf(release_task),
		tasks_queue     = util.rz_list_new(),
		oneshot_queue   = util.rz_list_newf(util.free),
		lock            = util.rz_th_lock_new(true),
	}
	sched.main_task = rz_core_task_new(sched, nil, nil, nil)
	util.rz_list_append(sched.tasks, sched.main_task)
}

@(export)
rz_core_task_scheduler_fini :: proc "c" (sched: ^Task_Scheduler) {
	util.rz_list_free(sched.tasks)
	util.rz_list_free(sched.tasks_queue)
	util.rz_list_free(sched.oneshot_queue)
	util.rz_th_lock_free(sched.lock)
}

// Enters the recursive lock of the scheduler and returns the signal mask for leave(). The handler
// of SIGWINCH may use the scheduler, so it must not interrupt the owner of the lock.
@(private = "file")
enter :: proc "contextless" (sched: ^Task_Scheduler) -> (old_mask: posix.sigset_t) {
	mask: posix.sigset_t
	posix.sigemptyset(&mask)
	posix.sigaddset(&mask, posix.Signal(posix.SIGWINCH))
	util.rz_signal_sigmask(posix.SIG_BLOCK, &mask, &old_mask)
	util.rz_th_lock_enter(sched.lock)
	return
}

@(private = "file")
leave :: proc "contextless" (sched: ^Task_Scheduler, old_mask: posix.sigset_t) {
	old_mask := old_mask
	util.rz_th_lock_leave(sched.lock)
	util.rz_signal_sigmask(posix.SIG_SETMASK, &old_mask, nil)
}

@(export)
rz_core_task_running_tasks_count :: proc "c" (sched: ^Task_Scheduler) -> c.int {
	count: c.int
	old_mask := enter(sched)
	for node := sched.tasks.head; node != nil; node = node.next {
		task := (^Task)(node.val)
		if task != sched.main_task && task.state != .Done {
			count += 1
		}
	}
	leave(sched, old_mask)
	return count
}

// Waits until the task is done. Returns false if it was never enqueued.
@(private = "file")
wait_for_end :: proc "contextless" (task: ^Task) -> bool {
	semaphore := task.running_sem
	if semaphore == nil {
		return false
	}
	util.rz_th_sem_wait(semaphore)
	util.rz_th_sem_post(semaphore)
	return true
}

// Releases the reference to the task.
@(private = "file")
join_task :: proc "contextless" (task, current: ^Task) -> bool {
	if current != nil {
		rz_core_task_sleep_begin(current)
	}
	is_joined := wait_for_end(task)
	if current != nil {
		rz_core_task_sleep_end(current)
	}
	rz_core_task_decref(task)
	return is_joined
}

// Waits for one task, or for all others if id is negative. current is the calling task, if any.
@(export)
rz_core_task_join :: proc "c" (sched: ^Task_Scheduler, current: ^Task, id: c.int) -> Task_Join_Error {
	if current != nil && id == current.id {
		return .Current
	}
	if id >= 0 {
		task := rz_core_task_get_incref(sched, id)
		if task == nil {
			return .No_Task
		}
		return .Success if join_task(task, current) else .One_No_Semaphore
	}

	old_mask := enter(sched)
	tasks := util.rz_list_clone(sched.tasks)
	for node := tasks.head if tasks != nil else nil; node != nil; node = node.next {
		if node.val != current {
			rz_core_task_incref((^Task)(node.val))
		}
	}
	leave(sched, old_mask)

	result := Task_Join_Error.Success
	for node := tasks.head if tasks != nil else nil; node != nil; node = node.next {
		if node.val != current && !join_task((^Task)(node.val), current) {
			result = .All_No_Semaphore
		}
	}
	util.rz_list_free(tasks)
	return result
}

@(private = "file")
free_task :: proc "contextless" (task: ^Task) {
	if task == nil {
		return
	}
	if task.runner_free != nil {
		task.runner_free(task.runner_user)
	}
	if task.thread != nil {
		util.rz_th_wait(task.thread)
		util.rz_th_free(task.thread)
	}
	util.rz_th_sem_free(task.running_sem)
	util.rz_th_cond_free(task.dispatch_cond)
	util.rz_th_lock_free(task.dispatch_lock)
	util.free(task)
}

// The task owns runner_user if it could be created and runner_free is not nil.
@(export)
rz_core_task_new :: proc "c" (
	sched: ^Task_Scheduler,
	runner: proc "c" (sched: ^Task_Scheduler, user: rawptr),
	runner_free: proc "c" (user: rawptr),
	runner_user: rawptr,
) -> ^Task {
	task := (^Task)(util.calloc(1, size_of(Task)))
	if task == nil {
		return nil
	}
	task.sched = sched
	task.dispatch_cond = util.rz_th_cond_new()
	task.dispatch_lock = util.rz_th_lock_new(false)
	if task.dispatch_cond == nil || task.dispatch_lock == nil {
		free_task(task)
		return nil
	}
	task.runner = runner
	task.runner_free = runner_free
	task.runner_user = runner_user
	task.state = .Before_Start
	task.refcount = 1
	old_mask := enter(sched)
	task.id = sched.task_id_next
	sched.task_id_next += 1
	leave(sched, old_mask)
	return task
}

@(export)
rz_core_task_incref :: proc "c" (task: ^Task) {
	if task == nil {
		return
	}
	old_mask := enter(task.sched)
	task.refcount += 1
	leave(task.sched, old_mask)
}

@(export)
rz_core_task_decref :: proc "c" (task: ^Task) {
	if task == nil {
		return
	}
	sched := task.sched
	old_mask := enter(sched)
	task.refcount -= 1
	if task.refcount <= 0 {
		free_task(task)
	}
	leave(sched, old_mask)
}

@(private = "file")
release_task :: proc "c" (task: rawptr) {
	rz_core_task_decref((^Task)(task))
}

// Removes the tasks which are done and transient. Needs the lock.
@(private = "file")
remove_transient_tasks :: proc "contextless" (sched: ^Task_Scheduler, exclude: ^Task) {
	next: ^util.List_Node
	for node := sched.tasks.head; node != nil; node = next {
		next = node.next
		task := (^Task)(node.val)
		if task != exclude && task.transient && task.state == .Done {
			util.rz_list_delete(sched.tasks, node)
		}
	}
}

// Needs the lock.
@(private = "file")
run_one_shot :: proc "contextless" (sched: ^Task_Scheduler, function: Task_One_Shot, user: rawptr) {
	sched.oneshot_running = true
	function(user)
	sched.oneshot_running = false
}

// Needs task.dispatch_lock.
@(private = "file")
wait_for_dispatch :: proc "contextless" (task: ^Task) {
	for !task.dispatched {
		util.rz_th_cond_wait(task.dispatch_cond, task.dispatch_lock)
	}
	task.dispatched = false
}

@(private = "file")
dispatch :: proc "contextless" (task: ^Task) {
	util.rz_th_lock_enter(task.dispatch_lock)
	task.dispatched = true
	// Signal with the lock, otherwise the task can run, end and be freed before.
	util.rz_th_cond_signal(task.dispatch_cond)
	util.rz_th_lock_leave(task.dispatch_lock)
}

@(private = "file")
activate :: proc "contextless" (task: ^Task) {
	sched := task.sched
	sched.current_task = task
	if sched.ctx_switch != nil {
		sched.ctx_switch(task, sched.ctx_switch_user)
	}
}

// Lets the next waiting task run. Returns when it is the turn of the current one again, or
// immediately if its next state is not .Running.
@(export)
rz_core_task_schedule :: proc "c" (current: ^Task, next_state: Task_State) {
	sched := current.sched
	is_stopping := next_state != .Running

	old_mask := enter(sched)
	is_alone := !is_stopping && sched.tasks_running == 1 && sched.oneshots_enqueued == 0
	if bool(sched.oneshot_running) || is_alone {
		leave(sched, old_mask)
		return
	}

	sched.current_task = nil
	current.state = next_state
	if is_stopping {
		sched.tasks_running -= 1
	}
	remove_transient_tasks(sched, current)

	// One-shots have priority over all tasks.
	for one_shot := (^Queued_One_Shot)(util.rz_list_pop_head(sched.oneshot_queue));
	    one_shot != nil;
	    one_shot = (^Queued_One_Shot)(util.rz_list_pop_head(sched.oneshot_queue)) {
		sched.oneshots_enqueued -= 1
		run_one_shot(sched, one_shot.function, one_shot.user)
		util.free(one_shot)
	}

	next := (^Task)(util.rz_list_pop_head(sched.tasks_queue))
	if next != nil && !is_stopping {
		util.rz_list_append(sched.tasks_queue, current)
		util.rz_th_lock_enter(current.dispatch_lock)
	}
	leave(sched, old_mask)

	if next != nil {
		dispatch(next)
	}
	// From here on, current may be freed by others if it stops.
	if is_stopping {
		return
	}
	if next != nil {
		wait_for_dispatch(current)
		util.rz_th_lock_leave(current.dispatch_lock)
		old_mask = enter(sched)
		remove_transient_tasks(sched, current)
		leave(sched, old_mask)
	}
	activate(current)
}

// Returns when it is the turn of the task.
@(private = "file")
wake_up :: proc "contextless" (task: ^Task) {
	sched := task.sched
	old_mask := enter(sched)
	sched.tasks_running += 1
	task.state = .Running
	is_single := sched.tasks_running == 1 || sched.tasks_running == 0
	util.rz_th_lock_enter(task.dispatch_lock)
	if !is_single {
		util.rz_list_append(sched.tasks_queue, task)
	}
	leave(sched, old_mask)
	if !is_single {
		wait_for_dispatch(task)
	}
	util.rz_th_lock_leave(task.dispatch_lock)
	activate(task)
}

@(export)
rz_core_task_yield :: proc "c" (sched: ^Task_Scheduler) {
	if task := rz_core_task_self(sched); task != nil {
		rz_core_task_schedule(task, .Running)
	}
}

@(private = "file")
run_task :: proc "c" (user: rawptr) -> rawptr {
	task := (^Task)(user)
	sched := task.sched
	wake_up(task)

	old_mask := enter(sched)
	// Maybe it was interrupted before its start.
	is_breaked := task.breaked
	leave(sched, old_mask)
	if !is_breaked {
		task.runner(sched, task.runner_user)
	} else if sched.ctx_switch != nil {
		// A runner leaves its context at the end, which can be freed with the task.
		sched.ctx_switch(sched.main_task, sched.ctx_switch_user)
	}

	old_mask = enter(sched)
	rz_core_task_schedule(task, .Done)
	if task.running_sem != nil {
		util.rz_th_sem_post(task.running_sem)
	}
	leave(sched, old_mask)
	return nil
}

// Starts the task in an own thread. The scheduler takes over the reference.
@(export)
rz_core_task_enqueue :: proc "c" (sched: ^Task_Scheduler, task: ^Task) {
	if sched == nil || task == nil {
		return
	}
	old_mask := enter(sched)
	if task.running_sem == nil {
		task.running_sem = util.rz_th_sem_new(0)
	}
	util.rz_list_append(sched.tasks, task)
	task.thread = util.rz_th_new(run_task, task)
	leave(sched, old_mask)
}

// Calls the function when no task is active, which can be now.
@(export)
rz_core_task_enqueue_oneshot :: proc "c" (sched: ^Task_Scheduler, function: Task_One_Shot, user: rawptr) {
	if sched == nil || function == nil {
		return
	}
	old_mask := enter(sched)
	if sched.tasks_running == 0 {
		// The lock keeps all tasks from starting.
		run_one_shot(sched, function, user)
	} else if one_shot := (^Queued_One_Shot)(util.calloc(1, size_of(Queued_One_Shot))); one_shot != nil {
		one_shot^ = {function, user}
		util.rz_list_append(sched.oneshot_queue, one_shot)
		sched.oneshots_enqueued += 1
	}
	leave(sched, old_mask)
}

// Runs the task in this thread.
@(export)
rz_core_task_run_sync :: proc "c" (sched: ^Task_Scheduler, task: ^Task) -> c.int {
	task.thread = nil
	return c.int(run_task(task) != nil)
}

// Makes this thread run as the main task until rz_core_task_sync_end().
@(export)
rz_core_task_sync_begin :: proc "c" (sched: ^Task_Scheduler) {
	task := sched.main_task
	old_mask := enter(sched)
	task.thread = nil
	task.state = .Before_Start
	leave(sched, old_mask)
	wake_up(task)
}

@(export)
rz_core_task_sync_end :: proc "c" (sched: ^Task_Scheduler) {
	rz_core_task_schedule(sched.main_task, .Done)
}

// Lets other tasks run until rz_core_task_sleep_end(). Must be called by the task itself.
@(export)
rz_core_task_sleep_begin :: proc "c" (task: ^Task) {
	rz_core_task_schedule(task, .Sleeping)
}

@(export)
rz_core_task_sleep_end :: proc "c" (task: ^Task) {
	wake_up(task)
}

@(export)
rz_core_task_self :: proc "c" (sched: ^Task_Scheduler) -> ^Task {
	return sched.current_task if sched.current_task != nil else sched.main_task
}

// Needs the lock.
@(private = "file")
find_task_node :: proc "contextless" (sched: ^Task_Scheduler, id: c.int) -> ^util.List_Node {
	for node := sched.tasks.head; node != nil; node = node.next {
		if (^Task)(node.val).id == id {
			return node
		}
	}
	return nil
}

// The caller has to release the result with rz_core_task_decref().
@(export)
rz_core_task_get_incref :: proc "c" (sched: ^Task_Scheduler, id: c.int) -> ^Task {
	task: ^Task
	old_mask := enter(sched)
	if node := find_task_node(sched, id); node != nil {
		task = (^Task)(node.val)
		rz_core_task_incref(task)
	}
	leave(sched, old_mask)
	return task
}

// Needs the lock.
@(private = "file")
interrupt_task :: proc "contextless" (task: ^Task) {
	if task.state == .Done {
		return
	}
	task.breaked = true
	if task.sched.break_cb != nil {
		task.sched.break_cb(task, task.sched.break_cb_user)
	}
}

@(export)
rz_core_task_break :: proc "c" (sched: ^Task_Scheduler, id: c.int) {
	old_mask := enter(sched)
	if node := find_task_node(sched, id); node != nil {
		interrupt_task((^Task)(node.val))
	}
	leave(sched, old_mask)
}

@(export)
rz_core_task_break_all :: proc "c" (sched: ^Task_Scheduler) {
	old_mask := enter(sched)
	for node := sched.tasks.head; node != nil; node = node.next {
		interrupt_task((^Task)(node.val))
	}
	leave(sched, old_mask)
}

// Deletes a task now, or when it is done.
@(export)
rz_core_task_del :: proc "c" (sched: ^Task_Scheduler, id: c.int) -> c.int {
	old_mask := enter(sched)
	defer leave(sched, old_mask)
	node := find_task_node(sched, id)
	if node == nil || node.val == sched.main_task {
		return 0
	}
	task := (^Task)(node.val)
	if task.state == .Done {
		util.rz_list_delete(sched.tasks, node)
	} else {
		task.transient = true
	}
	return 1
}

@(export)
rz_core_task_status :: proc "c" (task: ^Task) -> cstring {
	switch task.state {
	case .Running:
		return "running"
	case .Sleeping:
		return "sleeping"
	case .Done:
		return "done"
	case .Before_Start:
		return "before start"
	}
	return "unknown"
}

// Deletes the finished tasks of commands.
@(export)
rz_core_task_del_all_done :: proc "c" (core: ^Core) {
	sched := &core.tasks
	old_mask := enter(sched)
	next: ^util.List_Node
	for node := sched.tasks.head; node != nil; node = next {
		next = node.next
		task := (^Task)(node.val)
		if task != sched.main_task && task.state == .Done && is_command_task(task) {
			util.rz_list_delete(sched.tasks, node)
		}
	}
	leave(sched, old_mask)
}

@(export)
rz_core_tasks_print :: proc "c" (core: ^Core, mode: Output_Mode) {
	sched := &core.tasks
	j: ^util.Pj
	if mode == .Json {
		j = util.pj_new()
		util.pj_a(j)
	}
	old_mask := enter(sched)
	for node := sched.tasks.head; node != nil; node = node.next {
		print_task(core, (^Task)(node.val), j)
	}
	if j != nil {
		util.pj_end(j)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(j)))
		util.pj_free(j)
	} else {
		cons.rz_cons_printf(core.cons, "--\ntotal running: %d\n", sched.tasks_running)
	}
	leave(sched, old_mask)
}
