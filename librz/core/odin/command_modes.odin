// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Output modes and results of commands.
package rz_core

import "core:c"
import util "rz:util/odin"

// A mode of the output and the letter which selects it at the end of the name of a command
Mode_Suffix :: struct {
	suffix:  cstring,
	summary: cstring,
	name:    cstring,
	mode:    Output_Mode,
}

@(rodata)
MODE_SUFFIXES := [?]Mode_Suffix {
	{"", "", "standard", .Standard},
	{"j", " (JSON mode)", "json", .Json},
	{"q", " (quiet mode)", "quiet", .Quiet},
	{"Q", " (quietest mode)", "quietest", .Quietest},
	{"k", " (sdb mode)", "sdb", .Sdb},
	{"l", " (verbose mode)", "long", .Long},
	{"J", " (verbose JSON mode)", "long_json", .Long_Json},
	{"t", " (table mode)", "table", .Table},
	{"g", " (graph mode)", "graph", .Graph},
}

includes_mode :: #force_inline proc "contextless" (modes: c.int, mode: Output_Mode) -> bool {
	return modes & c.int(mode) != 0
}

// The mode of a suffix, which is empty for the standard mode
mode_of_suffix :: proc "contextless" (suffix: string) -> (mode: Output_Mode, ok: bool) {
	for entry in MODE_SUFFIXES {
		if string(entry.suffix) == suffix {
			return entry.mode, true
		}
	}
	return
}

mode_summary :: proc "contextless" (mode: Output_Mode) -> cstring {
	for entry in MODE_SUFFIXES {
		if entry.mode == mode {
			return entry.summary
		}
	}
	return ""
}

@(private = "file")
Status_Text :: struct {
	// Scripts compare it, it must not change.
	code:    cstring,
	message: cstring,
}

@(rodata, private = "file")
STATUS_TEXTS := [Command_Status]Status_Text {
	.Ok              = {"OK", "Command executed successfully"},
	.Wrong_Args      = {"WRONG_ARGS", "Wrong number or type of arguments"},
	.Error           = {"ERROR", "Command execution failed"},
	.Invalid         = {"INVALID", "Invalid command or expression"},
	.Nonexisting_Cmd = {"NONEXISTINGCMD", "Command does not exist"},
	.Exit            = {"EXIT", "Command requested to exit the prompt"},
}

@(private = "file")
text_of_status :: proc "contextless" (status: Command_Status) -> Status_Text {
	if status < min(Command_Status) || status > max(Command_Status) {
		util.warn_if_reached()
		return {"UNKNOWN", "Unknown command status"}
	}
	return STATUS_TEXTS[status]
}

@(export)
rz_cmd_status_tostring :: proc "c" (status: Command_Status) -> cstring {
	return text_of_status(status).code
}

// Adds the object of `_sj` and cfg.json.status. The optional arguments are those of the command
// which returned the status.
rz_cmd_status_json :: proc "c" (pj: ^util.Pj, status: Command_Status, args: ^Parsed_Args) {
	if !util.precondition(pj != nil) {
		return
	}
	util.pj_o(pj)
	defer util.pj_end(pj)
	if status == .Ok {
		util.pj_knull(pj, "error")
		return
	}
	util.pj_ko(pj, "error")
	defer util.pj_end(pj)
	text := text_of_status(status)
	util.pj_ks(pj, "code", text.code)
	util.pj_ks(pj, "message", text.message)
	if args == nil {
		return
	}
	util.pj_ks(pj, "command", rz_cmd_parsed_args_cmd(args))
	util.pj_ka(pj, "args")
	for argument in args.argv[1:max(args.argc, 1)] {
		util.pj_s(pj, argument)
	}
	util.pj_end(pj)
}

// Mirrors rz_cmd_status2int().
status_to_int :: proc "contextless" (status: Command_Status) -> c.int {
	#partial switch status {
	case .Ok:
		return 0
	case .Exit:
		return -2
	}
	return -1
}

