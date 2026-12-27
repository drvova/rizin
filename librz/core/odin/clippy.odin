// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The command clippy: characters with a message in a speech bubble.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The formats take the upper border, the padding, the message, the padding and the lower
// border.
@(rodata, private = "file")
ORANGE := [?]cstring {
	"      _______\n" +
	"     /       \\      .-%s-.\n" +
	"   _| ( o) (o)\\_    | %s |\n" +
	"  / _     .\\. | \\  <| %s |\n" +
	"  \\| \\   ____ / 7`  | %s |\n" +
	"  '|\\|  `---'/      `-%s-'\n" +
	"     | /----. \\\n" +
	"     | \\___/  |___\n" +
	"     `-----'`-----'\n",
}

@(rodata, private = "file")
CLIPPY := [?]cstring {
	" .--.     .-%s-.\n" +
	" | _|     | %s |\n" +
	" | O O   <  %s |\n" +
	" |  |  |  | %s |\n" +
	" || | /   `-%s-'\n" +
	" |`-'|\n" +
	" `---'\n",
	" .--.     .-%s-.\n" +
	" |   \\    | %s |\n" +
	" | O o   <  %s |\n" +
	" |   | /  | %s |\n" +
	" |  ( /   `-%s-'\n" +
	" |   / \n" +
	" `--'\n",
	" .--.     .-%s-.\n" +
	" | _|_    | %s |\n" +
	" | O O   <  %s |\n" +
	" |  ||    | %s |\n" +
	" | _:|    `-%s-'\n" +
	" |   |\n" +
	" `---'\n",
}

@(rodata, private = "file")
CLIPPY_UTF8 := [?]cstring {
	" ╭──╮    ╭─%s─╮\n" +
	" │ _│    │ %s │\n" +
	" │ O O  <  %s │\n" +
	" │  │╭   │ %s │\n" +
	" ││ ││   ╰─%s─╯\n" +
	" │└─┘│\n" +
	" ╰───╯\n",
	" ╭──╮    ╭─%s─╮\n" +
	" │ ╶│╶   │ %s │\n" +
	" │ O o  <  %s │\n" +
	" │  │  ╱ │ %s │\n" +
	" │ ╭┘ ╱  ╰─%s─╯\n" +
	" │ ╰ ╱\n" +
	" ╰──'\n",
	" ╭──╮    ╭─%s─╮\n" +
	" │ _│_   │ %s │\n" +
	" │ O O  <  %s │\n" +
	" │  │╷   │ %s │\n" +
	" │  ││   ╰─%s─╯\n" +
	" │ ─╯│\n" +
	" ╰───╯\n",
}

@(rodata, private = "file")
CAT := [?]cstring {
	"     /\\.---./\\       .-%s-.\n" +
	" '--           --'   | %s |\n" +
	"----   ^   ^   ---- <  %s |\n" +
	"  _.-    Y    -._    | %s |\n" +
	"                     `-%s-'\n",
	"     /\\.---./\\       .-%s-.\n" +
	" '--   @   @   --'   | %s |\n" +
	"----     Y     ---- <  %s |\n" +
	"  _.-    O    -._    | %s |\n" +
	"                     `-%s-'\n",
	"     /\\.---./\\       .-%s-.\n" +
	" '--   =   =   --'   | %s |\n" +
	"----     Y     ---- <  %s |\n" +
	"  _.-    U    -._    | %s |\n" +
	"                     `-%s-'\n",
}

// Returns the picture with the message. A message like "+ text" chooses the orange and
// "3 text" the cat. The caller owns the result, which is nil if such a message has no text.
@(export)
rz_core_clippy :: proc "c" (core: ^Core, message: cstring) -> cstring {
	if !util.precondition(core != nil && message != nil) {
		return nil
	}
	text := message
	avatars := CLIPPY[:]
	line: cstring = "-"
	switch ([^]u8)(message)[0] {
	case '+', '3':
		avatars = ORANGE[:] if ([^]u8)(message)[0] == '+' else CAT[:]
		space := libc.strchr(message, ' ')
		if space == nil {
			return nil
		}
		text = cstring(space[1:])
	case:
		if config.rz_config_get_i(core.config, "scr.utf8") != 0 {
			avatars = CLIPPY_UTF8[:]
			line = "─"
		}
	}
	columns := util.rz_str_utf8_cols(text)
	border := util.rz_str_repeat(line, u16(columns))
	defer util.free(border)
	padding := util.rz_str_repeat(" ", u16(columns))
	defer util.free(padding)
	avatar := avatars[util.rz_num_rand32(u32(len(avatars)))]
	return util.rz_str_newf(avatar, border, padding, text, padding, border)
}

@(export)
rz_core_clippy_print :: proc "c" (core: ^Core, message: cstring) {
	if picture := rz_core_clippy(core, message); picture != nil {
		cons.rz_cons_strcat(core.cons, picture)
		util.free(rawptr(picture))
	}
}

@(export)
rz_cmd_shell_clippy_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc > 1 {
		message := util.rz_str_array_join(argv[1:], uint(argc - 1), " ")
		rz_core_clippy_print(core, cstring(message))
		util.free(message)
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}
