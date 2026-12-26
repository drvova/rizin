// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_autocomplete_rzshell :: proc(core: ^Core, buffer: ^cons.Line_Buffer, prompt_type: cons.Line_Prompt_Type) -> ^cons.Line_Ns_Completion_Result ---
	rz_core_cmd :: proc(core: ^Core, command: cstring, log: c.int) -> c.int ---
	rz_core_cmd_has_push :: proc(command: cstring) -> c.bool ---
	rz_core_cmd_str :: proc(core: ^Core, command: cstring) -> cstring ---
}

// Mirrors RZ_CORE_CMD_EXIT, the result of commands which leave the prompt.
@(private = "file")
COMMAND_EXIT :: -2

// The size of a line from the prompt
@(private = "file")
LINE_SIZE :: 4096

@(private = "file")
complete :: proc "c" (
	buffer: ^cons.Line_Buffer,
	prompt_type: cons.Line_Prompt_Type,
	user: rawptr,
) -> ^cons.Line_Ns_Completion_Result {
	return rz_core_autocomplete_rzshell((^Core)(user), buffer, prompt_type)
}

// Reads a line for the console, with completion if it is interactive. Returns the length or -1.
@(export)
rz_core_fgets :: proc "c" (buffer: [^]u8, length: c.int, user: rawptr) -> c.int {
	core := (^Core)(user)
	line := core.cons.line
	buffer[0] = 0
	if core.cons.current.is_interactive {
		line.ns_completion.run = complete
		line.ns_completion.run_user = core
		line.completion.run = nil
	} else {
		cons.rz_line_completion_set(&line.completion, 0, nil)
		line.completion.run = nil
		line.completion.run_user = nil
	}
	text := cons.rz_line_readline(line)
	if text == nil {
		return -1
	}
	return c.int(util.rz_str_ncpy(buffer, text, c.size_t(length - 1)))
}

// Removes the commands which must not be in the history from a loaded one.
remove_unsafe_history :: proc "contextless" (line: ^cons.Line) {
	history := &line.history
	if history.data == nil {
		return
	}
	kept: c.int
	for i in 0 ..< history.top {
		command := history.data[i]
		if command == nil {
			continue
		}
		if rz_core_cmd_has_push(command) {
			util.free(rawptr(command))
			continue
		}
		history.data[kept] = command
		kept += 1
	}
	for i in kept ..< history.top {
		history.data[i] = nil
	}
	history.top = kept
	history.index = min(history.index, history.top)
}

// Each part of the prompt is separated from the previous one, and tells whether there is one now.

@(private = "file")
add_file :: proc "contextless" (core: ^Core, prompt: ^util.String_Buffer, is_separated: bool) -> bool {
	if !config.rz_config_get_b(core.config, "scr.prompt.file") || core.io.descriptor == nil {
		return is_separated
	}
	if is_separated {
		util.rz_strbuf_append(prompt, ":")
	}
	util.rz_strbuf_append(prompt, util.rz_file_basename(core.io.descriptor.name))
	return true
}

@(private = "file")
add_section :: proc "contextless" (core: ^Core, prompt: ^util.String_Buffer, is_separated: bool) -> bool {
	if !config.rz_config_get_b(core.config, "scr.prompt.sect") {
		return is_separated
	}
	object := binary.rz_bin_cur_object(core.bin)
	section := binary.rz_bin_get_section_at(object, core.offset, true) if object != nil else nil
	if section == nil {
		return is_separated
	}
	if is_separated {
		util.rz_strbuf_append(prompt, ":")
	}
	util.rz_strbuf_append(prompt, section.name)
	return true
}

@(private = "file")
add_offset :: proc "contextless" (core: ^Core, prompt: ^util.String_Buffer, is_separated: bool) {
	if is_separated {
		util.rz_strbuf_append(prompt, ":")
	}
	if config.rz_config_get_b(core.config, "scr.prompt.flag") {
		description := rz_core_addr_get_flag_offset_prompt(core.flags, core.offset)
		if description != nil {
			util.rz_strbuf_append(prompt, description)
			util.free(rawptr(description))
			if config.rz_config_get_b(core.config, "scr.prompt.flag.only") {
				return
			}
			util.rz_strbuf_append(prompt, ":")
		}
	}
	if config.rz_config_get_b(core.config, "asm.segoff") {
		granularity := u32(config.rz_config_get_i(core.config, "asm.seggrn"))
		// C leaves the result undefined for a shift out of range, the CPU masks the count.
		segment := u32((core.offset >> 16) << ((16 - granularity) & 63))
		util.rz_strbuf_appendf(prompt, "%04x:%04x", segment, u32(core.offset & 0xffff))
		return
	}
	is_wide := bool(core.print.wide_offsets) && u32(core.dbg.bits) & debug.BITS_64 != 0
	util.rz_strbuf_appendf(prompt, cstring("0x%016llx") if is_wide else cstring("0x%08llx"), core.offset)
}

// Runs cmd.prompt and sets the prompt of the line.
@(private = "file")
update_prompt :: proc "contextless" (core: ^Core) {
	// `_s` reports the last command of the user, not the ones which run for the prompt.
	status := core.last_cmd_status
	command := config.rz_config_get(core.config, "cmd.prompt")
	if !util.str_is_empty(command) {
		rz_core_cmd(core, command, 0)
	}
	remote := cstring("")
	if core.cmdremote != nil {
		offset := rz_core_cmd_str(core, "s")
		core.offset = util.rz_num_math_ut64(nil, offset)
		util.free(rawptr(offset))
		remote = "R!"
	}
	core.last_cmd_status = status

	begin, end := cstring(""), cstring("")
	if config.rz_config_get_i(core.config, "scr.color") != 0 {
		begin = core.cons.current.pal.prompt
		end = core.cons.current.pal.reset
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	util.rz_strbuf_appendf(&buffer, "%s[%s", begin, remote)
	is_separated := add_file(core, &buffer, false)
	is_separated = add_section(core, &buffer, is_separated)
	add_offset(core, &buffer, is_separated)
	util.rz_strbuf_appendf(&buffer, "]>%s ", end)

	prompt := util.rz_strbuf_drain_nofree(&buffer)
	cons.rz_line_set_prompt(core.cons.line, cstring(prompt))
	util.free(prompt)
}

// Reads a line and either runs it or puts it into the queue for rz_core_prompt_exec(). Returns 0
// if nothing could be read and COMMAND_EXIT at the end of the input.
@(export)
rz_core_prompt :: proc "c" (core: ^Core, is_sync: c.int) -> c.int {
	value := core.num.value
	update_prompt(core)
	line: [LINE_SIZE]u8 = ---
	switch cons.rz_cons_fgets(core.cons, raw_data(&line), len(line), 0, nil) {
	case -2:
		return COMMAND_EXIT
	case -1:
		return 0
	}
	// C keeps only 32 bits of it.
	core.num.value = u64(i64(i32(value)))
	util.free(rawptr(core.cmdqueue))
	core.cmdqueue = util.rz_str_dup(cstring(raw_data(&line)))
	if is_sync != 0 {
		return rz_core_prompt_exec(core)
	}
	core.num.value = core.rc
	return 1
}

@(export)
rz_core_prompt_exec :: proc "c" (core: ^Core) -> c.int {
	result := rz_core_cmd(core, core.cmdqueue, 1)
	core.rc = core.num.value
	cons.rz_cons_echo(core.cons, nil)
	cons.rz_cons_flush(core.cons)
	if core.cons != nil && core.cons.line != nil && core.cons.line.zerosep {
		cons.rz_cons_zero(core.cons)
	}
	rz_core_print_warnings_after(core)
	return result
}

@(export)
rz_core_prompt_loop :: proc "c" (core: ^Core) {
	for {
		if config.rz_config_get_b(core.config, "dbg.status") {
			rz_core_debug_print_status(core)
		}
		if rz_core_prompt(core, 0) < 1 {
			// The main program returns it.
			core.num.value = 0
			return
		}
		if rz_core_prompt_exec(core) == COMMAND_EXIT {
			return
		}
	}
}
