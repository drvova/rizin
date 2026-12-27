// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands `&`, which run others in the background.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
task_id :: proc "contextless" (core: ^Core, text: cstring) -> c.int {
	return c.int(util.rz_num_math_ut64(core.num, text))
}

@(private = "file")
start_task :: proc "contextless" (core: ^Core, command: cstring, is_transient: bool) -> Command_Status {
	task := rz_core_cmd_task_new(core, command, nil, nil)
	if task == nil {
		return .Error
	}
	task.transient = c.bool(is_transient)
	rz_core_task_enqueue(&core.tasks, task)
	return .Ok
}

@(export)
rz_tasks_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	switch argc {
	case 1:
		rz_core_tasks_print(core, mode)
		return .Ok
	case 2:
		return start_task(core, argv[1], false)
	}
	return .Error
}

@(export)
rz_tasks_transient_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return start_task(core, argv[1], true)
}

@(export)
rz_tasks_output_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := task_id(core, argv[1])
	if id == 0 {
		return .Error
	}
	task := rz_core_task_get_incref(&core.tasks, id)
	if task == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find task\n")
		return .Error
	}
	defer rz_core_task_decref(task)
	if output := rz_core_cmd_task_get_result(task); output != nil {
		cons.rz_cons_println(core.cons, output)
	}
	return .Ok
}

@(export)
rz_tasks_break_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := task_id(core, argv[1])
	if id == 0 || !rz_core_task_is_cmd(core, id) {
		return .Error
	}
	rz_core_task_break(&core.tasks, id)
	return .Ok
}

@(export)
rz_tasks_delete_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := task_id(core, argv[1])
	if !rz_core_task_is_cmd(core, id) {
		return .Error
	}
	return status_from_success(rz_core_task_del(&core.tasks, id) != 0)
}

@(export)
rz_tasks_delete_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_task_del_all_done(core)
	return .Ok
}

// Waits for one task, or for all of them.
@(export)
rz_tasks_wait_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id: c.int
	if argc == 2 {
		id = task_id(core, argv[1])
		if !rz_core_task_is_cmd(core, id) {
			return .Error
		}
	}
	rz_core_task_join(&core.tasks, core.tasks.current_task, id if id != 0 else -1)
	return .Ok
}
