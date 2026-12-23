// SPDX-FileCopyrightText: 2023-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// The array of the C library, which ends with nil.
	environ: [^]cstring

	getenv :: proc(name: cstring) -> cstring ---
	setenv :: proc(name, value: cstring, overwrite: c.int) -> c.int ---
	unsetenv :: proc(name: cstring) -> c.int ---
}

// Unset all variables. It also clears the array, but not the strings.
@(export)
rz_sys_clearenv :: proc "c" () -> c.int {
	if environ != nil {
		// The array may belong to someone else, so it is left at its end.
		for environ[0] != nil {
			environ[0] = nil
			environ = environ[1:]
		}
	}
	return 0
}

// Unsets the variable if value is nil. Returns 0 on success.
@(export)
rz_sys_setenv :: proc "c" (name, value: cstring) -> c.int {
	if name == nil {
		return 0
	}
	if value == nil {
		unsetenv(name)
		return 0
	}
	return setenv(name, value, 1)
}

// Returns a copy of the value, or nil if the variable is not set. The caller
// releases it with free().
@(export)
rz_sys_getenv :: proc "c" (name: cstring) -> [^]u8 {
	return ([^]u8)(rz_str_dup(getenv(name))) if name != nil else nil
}

@(export)
rz_sys_getenv_as_bool :: proc "c" (name: cstring, default: c.bool) -> c.bool {
	value := cstring(rz_sys_getenv(name))
	defer free(rawptr(value))
	return rz_str_is_true(value) if rz_str_is_bool(value) else default
}

@(export)
rz_sys_getenv_as_unsigned :: proc "c" (name: cstring, default: u64) -> u64 {
	value := cstring(rz_sys_getenv(name))
	defer free(rawptr(value))
	return rz_num_math_ut64(nil, value) if rz_is_valid_input_num_value(nil, value) else default
}

// Kept for platforms which need it. Here, rz_sys_get_environ() always asks the
// C library.
@(export)
rz_sys_env_init :: proc "c" () {}

@(export)
rz_sys_get_environ :: proc "c" () -> [^]cstring {
	if environ == nil {
		// The variable itself is then an empty array, so callers which iterate
		// over the result need no check.
		return ([^]cstring)(rz_sys_dlsym(nil, "environ"))
	}
	return environ
}

@(export)
rz_sys_set_environ :: proc "c" (variables: [^]cstring) {
	environ = variables
}
