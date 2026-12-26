// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the possible base addresses of a raw binary.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

@(private = "file")
print_progress :: proc "c" (progress: ^Basefind_Thread_Info, user: rawptr) -> c.bool {
	core := (^Core)(user)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_printf(
		core.cons,
		"basefind: thread %u: 0x%08llx / 0x%08llx %u%%\n",
		progress.thread_idx,
		progress.current_address,
		progress.end_address,
		progress.percentage,
	)
	cons.rz_cons_flush(core.cons)
	if progress.thread_idx + 1 >= progress.n_threads {
		cons.rz_cons_gotoxy(core.cons, 1, cons.rz_cons_get_cur_line() - c.int(progress.n_threads))
	}
	return !util.rz_interrupt_is_breaked(core.intr)
}

@(private = "file")
is_not_interrupted :: proc "c" (_: ^Basefind_Thread_Info, user: rawptr) -> c.bool {
	return !util.rz_interrupt_is_breaked((^Core)(user).intr)
}

@(export)
rz_core_bin_basefind_print :: proc "c" (core: ^Core, pointer_size: u32, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	settings := core.config
	shows_progress := config.rz_config_get_b(settings, "basefind.progress")
	begin_line := cons.rz_cons_get_cur_line()
	options := Basefind_Options {
		max_threads       = util.Thread_Count(config.rz_config_get_i(settings, "basefind.max.threads")),
		pointer_size      = pointer_size,
		start_address     = config.rz_config_get_i(settings, "basefind.search.start"),
		end_address       = config.rz_config_get_i(settings, "basefind.search.end"),
		alignment         = config.rz_config_get_i(settings, "basefind.alignment"),
		min_score         = u32(config.rz_config_get_i(settings, "basefind.min.score")),
		min_string_len = u32(config.rz_config_get_i(settings, "basefind.min.string")),
		callback          = print_progress if shows_progress else is_not_interrupted,
		user              = core,
	}
	scores := rz_basefind(core, &options)
	if shows_progress {
		// Continue below the line of the last thread.
		threads := util.rz_th_max_threads(options.max_threads)
		cons.rz_cons_gotoxy(core.cons, 1, begin_line + c.int(threads))
	}
	if scores == nil {
		return false
	}
	defer util.rz_list_free(scores)

	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(state, "nX", cstring("score"), cstring("candidate"))
	for node := scores.head; node != nil; node = node.next {
		item := (^Basefind_Score)(node.val)
		#partial switch state.mode {
		case .Json:
			util.pj_o(state.d.pj)
			util.pj_kn(state.d.pj, "score", u64(item.score))
			util.pj_kn(state.d.pj, "candidate", item.candidate)
			util.pj_end(state.d.pj)
		case .Quiet:
			cons.rz_cons_printf(core.cons, "%u 0x%llx\n", item.score, item.candidate)
		case .Table:
			util.rz_table_add_rowf(state.d.t, "nX", u64(item.score), item.candidate)
		case:
			util.warn_if_reached()
		}
	}
	return true
}
