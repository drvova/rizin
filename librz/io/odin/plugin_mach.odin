// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

when ODIN_OS != .Linux {
	#panic("the debugger for Mach was not ported")
}

// The plugin only has procedures on macOS.
@(export)
rz_io_plugin_mach: Plugin = {
	name    = "mach",
	desc    = "mach debug io (unsupported in this platform)",
	license = "LGPL",
}
