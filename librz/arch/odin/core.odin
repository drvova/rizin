// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

// The members of RzCore which this package uses. rz_core is still in C, test_arch_layout
// checks its side of the layout.
Core :: struct #raw_union {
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
		_:    [144]u8,
		cons: ^cons.Cons,
	},
	using _:  struct {
		_:   [168]u8,
		num: ^util.Num,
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
