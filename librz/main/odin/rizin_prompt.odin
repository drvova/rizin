// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rizin: the scripts and the commands of the options, the prompt and the way out of it.
package rz_main

import "core:c"
import "core:sys/posix"
import config "rz:config/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

// The value which the command q leaves for the questions at the end.
@(private = "file")
Quit_Flag :: enum u64 {
	Never_Ask_Debugger,
	Never_Ask_Project,
	Kill_Process,
	Save_Project,
}

@(private = "file")
Quit_Flags :: distinct bit_set[Quit_Flag; u64]

// Returns whether the options leave no prompt after the scripts and commands.
quits_after_commands :: proc "contextless" (r: ^Rizin, scripts, commands: ^util.List, is_quiet: bool) -> bool {
	return is_quiet && (r.analysis_level > 0 || commands != nil && commands.length > 0 || scripts.length > 0)
}

// Runs the scripts, then the commands, which can be nil. Records failures in has_error.
// Returns whether rizin has to quit afterwards.
run_rizin_scripts :: proc "contextless" (r: ^Rizin, scripts, commands: ^util.List, is_quiet: bool) -> bool {
	target := r.target
	quits := quits_after_commands(r, scripts, commands, is_quiet)
	for node := scripts.head; node != nil; node = node.next {
		script := cstring(node.val)
		if !util.rz_file_exists(script) {
			log_tool_error("Script '%s' not found.\n", script)
			r.has_error = true
			return quits
		}
		if !rz_core_run_script(target, script) {
			r.has_error = true
			if is_quiet {
				// It must not continue with the commands from stdin.
				cons.rz_cons_flush(target.cons)
				return true
			}
		}
	}
	if commands == nil {
		return quits
	}
	for node := commands.head; node != nil; node = node.next {
		status := rz_core_cmd_lines_rzshell(target, cstring(node.val))
		// A line which ends with q has this status even if a command before it failed.
		if status == .Exit {
			status = target.last_cmd_status
		}
		if status != .Ok && status != .Exit {
			r.has_error = true
		}
		cons.rz_cons_flush(target.cons)
	}
	return quits
}

@(private = "file")
is_answered_with_yes :: proc "contextless" (target: ^core.Core, default: rune, question: cstring) -> bool {
	return bool(cons.rz_cons_yesno(target.cons, c.int(default), "%s", question))
}

// Saves the project if there is one and nobody refuses. Returns false after an error.
@(private = "file")
save_project_at_end :: proc "contextless" (target: ^core.Core, flags: Quit_Flags) -> bool {
	project := config.rz_config_get(target.config, "prj.file")
	if util.str_is_empty(project) {
		return true
	}
	is_saved: bool
	if .Never_Ask_Project in flags {
		is_saved = .Save_Project in flags
	} else {
		is_saved = bool(
			cons.rz_cons_yesno(target.cons, 'y', "Do you want to save the '%s' project? (Y/n)", project),
		)
	}
	if !is_saved {
		return true
	}
	error := core.rz_project_save_file(target, project, config.rz_config_get_b(target.config, "prj.compress"))
	if error != .Success {
		log_tool_error("Failed to save project: %s\n", core.rz_project_err_message(error))
		return false
	}
	return true
}

// Asks what to do with tasks, the project and the debugged process. Returns whether
// rizin can end.
@(private = "file")
confirm_end :: proc "contextless" (target: ^core.Core, is_debugged, is_input_at_end: bool) -> bool {
	flags := transmute(Quit_Flags)target.num.value
	if core.rz_core_task_running_tasks_count(&target.tasks) > 0 {
		if !is_answered_with_yes(target, 'y', "There are running background tasks. Do you want to kill them? (Y/n)") &&
		   !is_input_at_end {
			return false
		}
		core.rz_core_task_break_all(&target.tasks)
		core.rz_core_task_join(&target.tasks, target.tasks.main_task, -1)
	}
	if !save_project_at_end(target, flags) && !is_input_at_end {
		return false
	}
	if config.rz_config_get_i(target.config, "scr.confirmquit") != 0 &&
	   !is_answered_with_yes(target, 'n', "Do you want to quit? (Y/n)") &&
	   !is_input_at_end {
		return false
	}
	if !is_debugged || config.rz_config_get_i(target.config, "dbg.exitkills") == 0 {
		return true
	}
	is_killed: bool
	if .Never_Ask_Debugger in flags {
		is_killed = .Kill_Process in flags
	} else {
		is_killed =
			bool(debug.rz_debug_can_kill(target.dbg)) &&
			is_answered_with_yes(target, 'y', "Do you want to kill the process? (Y/n)")
	}
	if is_killed {
		debug.rz_debug_kill(target.dbg, target.dbg.pid, target.dbg.tid, c.int(posix.SIGKILL))
	}
	return true
}

// Runs the prompt until the user quits. Returns the exit code.
run_rizin_prompt :: proc "contextless" (r: ^Rizin) -> c.int {
	target := r.target
	settings := target.config
	if config.rz_config_get_i(settings, "scr.prompt") != 0 &&
	   r.uses_rc &&
	   config.rz_config_get_i(settings, "cfg.fortunes") != 0 {
		core.rz_core_fortune_print_random(target)
		cons.rz_cons_flush(target.cons)
	}
	if r.is_quiet {
		config.rz_config_set(settings, "scr.wheel", "false")
		config.rz_config_set(settings, "scr.interactive", "false")
		config.rz_config_set(settings, "scr.prompt", "false")
	}
	target.num.value = 0
	if r.has_zeros {
		cons.rz_cons_zero(target.cons)
	}
	if r.seek_address != NO_OPTION_ADDRESS {
		core.rz_core_seek(target, r.seek_address, true)
	}
	util.rz_spaces_set(&target.flags.spaces, nil)
	for {
		util.free(rawptr(target.cmdqueue))
		target.cmdqueue = nil
		core.rz_core_prompt_loop(target)
		// Without any command and terminal the input is at its end: nobody will answer the
		// questions, asking them again would never end.
		is_input_at_end := target.cmdqueue == nil && !posix.isatty(posix.STDIN_FILENO)
		is_debugged := config.rz_config_get_i(settings, "cfg.debug") != 0
		if c.int(target.num.value) != -1 && bool(cons.rz_cons_is_interactive(target.cons)) {
			if confirm_end(target, is_debugged, is_input_at_end) {
				break
			}
			continue
		}
		if is_debugged && config.rz_config_get_i(settings, "dbg.exitkills") != 0 {
			debug.rz_debug_kill(target.dbg, 0, 0, c.int(posix.SIGKILL))
		}
		break
	}
	if config.rz_config_get_i(settings, "scr.histsave") != 0 && bool(cons.rz_cons_is_interactive(target.cons)) {
		history := util.rz_path_home_history()
		cons.rz_line_hist_save(target.cons.line, cstring(history))
		util.free(history)
	}
	return c.int(target.num.value)
}
