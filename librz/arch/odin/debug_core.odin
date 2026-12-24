// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

// The members of RzCore which the import of debug information uses. rz_core is still
// in C, test_core_debug_formats checks its side of the layout.
Debug_Core :: struct #raw_union {
	rasm:     ^Asm,
	using _:  struct {
		_:        [16]u8,
		analysis: ^Analysis,
	},
	using _:  struct {
		_:   [32]u8,
		bin: ^binary.Bin,
	},
	using _:  struct {
		_:      [72]u8,
		config: ^config.Config,
	},
	using _:  struct {
		_:     [1296]u8,
		flags: ^flag.Flag,
	},
	using _:  struct {
		_:        [1872]u8,
		sys_path: ^util.Path,
	},
}
