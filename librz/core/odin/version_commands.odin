// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands V.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_version_str :: proc(path: ^util.Path, program: cstring) -> cstring ---
}

@(private = "file")
Version :: struct {
	major, minor, patch: c.int,
}

// The first numbers in util.RZ_VERSION, for example "0.8.0-git".
@(private = "file")
version :: proc "contextless" () -> Version {
	numbers: [3]c.int
	index := 0
	for char in util.RZ_VERSION {
		switch char {
		case '0' ..= '9':
			numbers[index] = numbers[index] * 10 + c.int(char - '0')
		case '.':
			index += 1
		case:
			index = len(numbers)
		}
		if index == len(numbers) {
			break
		}
	}
	return {numbers[0], numbers[1], numbers[2]}
}

// Mirrors RZ_VERSION_NUMBER.
@(private = "file")
version_number :: proc "contextless" () -> c.int {
	version := version()
	return version.major * 1000000 + version.minor * 1000 + version.patch
}

// The digits of the version with a 0 in place of each '.'.
@(private = "file")
version_digits :: proc "contextless" () -> (number: c.int) {
	for char in util.RZ_VERSION {
		switch char {
		case '0' ..= '9':
			number = number * 10 + c.int(char - '0')
		case '.':
			number *= 10
		case:
			return
		}
	}
	return
}

@(export)
rz_show_version_info_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	#partial switch state.mode {
	case .Standard:
		text := rz_version_str(core.sys_path, nil)
		cons.rz_cons_printf(core.cons, "%s\n", text)
		util.free(rawptr(text))
	case .Quiet:
		cons.rz_cons_println(core.cons, util.RZ_VERSION)
	case .Json:
		version := version()
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "arch", debug.SYSTEM_ARCH)
		util.pj_ks(pj, "os", "linux")
		util.pj_ki(pj, "bits", debug.SYSTEM_BITS)
		util.pj_ki(pj, "major", version.major)
		util.pj_ki(pj, "minor", version.minor)
		util.pj_ki(pj, "patch", version.patch)
		util.pj_ki(pj, "number", version_number())
		util.pj_ki(pj, "nversion", version_digits())
		util.pj_ks(pj, "version", util.RZ_VERSION)
		util.pj_end(pj)
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

@(export)
rz_show_version_numeric_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%d\n", version_digits())
	return .Ok
}

@(export)
rz_show_version_numeric2_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%d\n", version_number())
	return .Ok
}

@(export)
rz_show_version_major_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%d\n", version().major)
	return .Ok
}

@(export)
rz_show_version_minor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%d\n", version().minor)
	return .Ok
}

@(export)
rz_show_version_patch_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%d\n", version().patch)
	return .Ok
}
