// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import "core:c"
import util "rz:util/odin"

@(export)
rz_il_bool_new :: proc "c" (value: c.bool) -> ^Bool {
	result := (^Bool)(util.malloc(size_of(Bool)))
	if result != nil {
		result.b = value
	}
	return result
}

@(export)
rz_il_bool_and :: proc "c" (a, b: ^Bool) -> ^Bool {
	if !util.precondition(a != nil && b != nil) {
		return nil
	}
	return rz_il_bool_new(a.b && b.b)
}

@(export)
rz_il_bool_or :: proc "c" (a, b: ^Bool) -> ^Bool {
	if !util.precondition(a != nil && b != nil) {
		return nil
	}
	return rz_il_bool_new(a.b || b.b)
}

@(export)
rz_il_bool_xor :: proc "c" (a, b: ^Bool) -> ^Bool {
	if !util.precondition(a != nil && b != nil) {
		return nil
	}
	return rz_il_bool_new(a.b != b.b)
}

@(export)
rz_il_bool_not :: proc "c" (a: ^Bool) -> ^Bool {
	if !util.precondition(a != nil) {
		return nil
	}
	return rz_il_bool_new(!a.b)
}

@(export)
rz_il_bool_free :: proc "c" (value: ^Bool) {
	util.free(value)
}
