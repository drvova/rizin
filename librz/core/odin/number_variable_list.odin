// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The names and descriptions of the variables which expressions can use, see
// number_variables.odin for their values.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Number_Variable :: struct {
	name:        cstring,
	description: cstring,
}

@(private = "file", rodata)
VARIABLES := [?]Number_Variable {
	{"$$", "here (current virtual seek)"},
	{"$$$", "current non-temporary virtual seek"},
	{"$?", "last comparison value"},
	{"$B", "base address (aligned lowest map address)"},
	{"$b", "block size"},
	{"$c", "get terminal width in character columns"},
	{"$Cn", "get nth call of function"},
	{"$D", "current debug map base address %v $D @ rsp"},
	{"$DB", "same as dbg.baddr, progam base address"},
	{"$DD", "current debug map size"},
	{"$Dn", "get nth data reference in function"},
	{"$e", "1 if end of block, else 0"},
	{"$f", "jump fail address (e.g. jz 0x10 => next instruction)"},
	{"$F", "Same as $FB"},
	{"$Fb", "begin of basic block"},
	{"$FB", "begin of function"},
	{"$Fe", "end of basic block"},
	{"$FE", "end of function"},
	{"$Ff", "function false destination"},
	{"$Fi", "basic block instructions"},
	{"$FI", "function instructions"},
	{"$Fj", "function jump destination"},
	{"$fl", "flag length (size) at current address (fla; pD $l @ entry0)"},
	{"$FS", "function size (linear length)"},
	{"$Fs", "size of the current basic block"},
	{"$FSS", "function size (sum bb sizes)"},
	{"$j", "jump address (e.g. jmp 0x10, jz 0x10 => 0x10)"},
	{"$Ja", "get nth jump of function"},
	{"$l", "opcode length"},
	{"$M", "map address (lowest map address)"},
	{"$m", "opcode memory reference (e.g. mov eax,[0x10] => 0x10)"},
	{"$MM", "map size (lowest map address)"},
	{"$O", "cursor here (current offset pointed by the cursor)"},
	{"$o", "here (current disk io offset)"},
	{"$p", "getpid()"},
	{"$P", "pid of children (only in debug)"},
	{"$r", "get console height (in rows, see $c for columns)"},
	{"$s", "file size"},
	{"$S", "section offset"},
	{"$SS", "section size"},
	{"$v", "opcode immediate value (e.g. lui a0,0x8010 => 0x8010)"},
	{"$w", "get word size, 4 if asm.bits=32, 8 if 64, ..."},
	{"$Xn", "get nth xref of function"},
}

// With a part which the user chooses.
@(private = "file", rodata)
VARIABLE_PATTERNS := [?]Number_Variable {
	{"flag", "offset of flag"},
	{"${ev}", "get value of eval <config variable <ev>"},
	{"$alias", "alias commands (simple macros, see $?)"},
	{"$e{flag}", "end of <flag> (flag->offset + flag->size)"},
	{"$k{kv}", "get value of an sdb query value"},
	{"$r{reg}", "get value of named register <reg>"},
	{"$s{flag}", "get size of <flag>"},
}

// The names of VARIABLES for C callers. The last element is nil, which must not be in the
// initializer: Odin would leave the whole array empty.
@(private = "file")
variable_names: [len(VARIABLES) + 1]cstring

// Returns the names, with nil at the end. The result belongs to rz_core.
@(export)
rz_core_help_vars_get :: proc "c" (core: ^Core) -> [^]cstring {
	for variable, i in VARIABLES {
		variable_names[i] = variable.name
	}
	return raw_data(&variable_names)
}

@(export)
rz_core_help_vars_print :: proc "c" (core: ^Core) {
	rz_list_rizin_vars_handler(core, 0, nil)
}

// Prints the values of all variables, or of the one with the name.
@(export)
rz_list_rizin_vars_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	is_wide := config.rz_config_get_i(core.config, "scr.wideoff") != 0
	for variable in VARIABLES {
		if argc > 1 && argv[1] != variable.name {
			continue
		}
		value := util.rz_num_math_ut64(core.num, variable.name)
		// The name has at most 4 characters
		if is_wide {
			cons.rz_cons_printf(core.cons, "%-6s  0x%016llx\n", variable.name, value)
		} else {
			cons.rz_cons_printf(core.cons, "%-6s  0x%08llx\n", variable.name, value)
		}
	}
	return .Ok
}

// Returns the descriptions of all variables. The caller owns the result.
@(export)
rz_cmd_math_help_vars_details_cb :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> [^]Detail {
	details := ([^]Detail)(util.calloc(2, size_of(Detail)))
	if details == nil {
		return nil
	}
	details[0].name = util.rz_str_dup("Rizin variables")
	details[0].entries =
	([^]Detail_Entry)(util.calloc(len(VARIABLES) + len(VARIABLE_PATTERNS) + 1, size_of(Detail_Entry)))
	if details[0].name == nil || details[0].entries == nil {
		rz_cmd_desc_details_free(details)
		return nil
	}
	i := 0
	for variables in ([2][]Number_Variable{VARIABLES[:], VARIABLE_PATTERNS[:]}) {
		for variable in variables {
			entry := &details[0].entries[i]
			entry.text = util.rz_str_dup(variable.name)
			entry.arg_str = util.rz_str_dup("")
			entry.comment = util.rz_str_dup(variable.description)
			if entry.text == nil || entry.arg_str == nil || entry.comment == nil {
				rz_cmd_desc_details_free(details)
				return nil
			}
			i += 1
		}
	}
	return details
}
