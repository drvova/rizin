// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands with which the visual mode prints its content.
package rz_core

// The registers of the debugger or of the emulation
@(private)
VISUAL_REGISTERS :: "%== true `e cfg.debug`; %! dr=; %% ar="
@(private = "file")
DEBUGGER :: "pxw 64@r:SP;" + VISUAL_REGISTERS + ";pd $r"

// The command of every Visual_Mode. The user changes them while the visual mode runs, for all tabs.
@(private)
visual_commands_single := [Visual_Mode]cstring {
	.Hexdump     = "xc",
	.Disassembly = "pd $r",
	.Debug       = DEBUGGER,
	.Overview    = "prc",
	.Strings     = "pxi",
}

@(private, rodata)
VISUAL_COMMANDS_COLUMNS := [Visual_Mode]cstring {
	.Hexdump     = "pCx",
	.Disassembly = "pCd $r-1",
	.Debug       = "pCD",
	.Overview    = "pCA",
	.Strings     = "pCc",
}

@(private, rodata)
VISUAL_HEXDUMP_FORMATS := [?]cstring{"px", "pxa", "pxr", "prx", "pxb", "pxh", "pxw", "pxq", "pxd", "pxr"}

@(private, rodata)
VISUAL_DEBUG_FORMATS := [?]cstring{DEBUGGER, "pCD"}

@(private, rodata)
VISUAL_OVERVIEW_FORMATS := [?]cstring{"prc", "pxA", "pxx", "p=e $r-2", "pk 64"}

@(private, rodata)
VISUAL_STRING_FORMATS := [?]cstring{"pca", "pcA", "p8", "pcc", "pss", "pcp", "pcd", "pcj"}

// The previews of the list of functions. The first one handles functions whose blocks are not contiguous.
@(private, rodata)
FUNCTION_PREVIEWS := [?]cstring{"pdr", "pd $r", "agf", "agl", "afi", "pxa"}

// The disassembly commands which take a number of instructions.
@(private, rodata)
SIZED_DISASSEMBLY_COMMANDS := [?]cstring{"pd", "pda", "pdC", "pde", "pdJ", "pdl"}
