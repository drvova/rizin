// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The JSON printer in pj.c. The pointers are PJ.
// The user is a PJ. It reports an excessive depth itself.
@(private = "file", rodata)
json_iterator := Structured_Data_Iterator {
	new_struct = proc "c" (pj: rawptr, block: Structured_Data_Block, count: c.size_t) {
		switch block {
		case .Map:
			pj_o((^Pj)(pj))
		case .Array:
			pj_a((^Pj)(pj))
		}
	},
	end_struct = proc "c" (pj: rawptr) {
		pj_end((^Pj)(pj))
	},
	key = proc "c" (pj: rawptr, key: cstring) {
		pj_k((^Pj)(pj), key)
	},
	val_unsigned = proc "c" (pj: rawptr, value: u64, hex: c.bool) {
		pj_n((^Pj)(pj), value)
	},
	val_signed = proc "c" (pj: rawptr, value: i64) {
		pj_N((^Pj)(pj), value)
	},
	val_double = proc "c" (pj: rawptr, value: f64) {
		pj_d((^Pj)(pj), value)
	},
	val_bool = proc "c" (pj: rawptr, value: c.bool) {
		pj_b((^Pj)(pj), value)
	},
	val_string = proc "c" (pj: rawptr, value: cstring) {
		pj_s((^Pj)(pj), value)
	},
	val_null = proc "c" (pj: rawptr) {
		pj_null((^Pj)(pj))
	},
	val_float = proc "c" (pj: rawptr, value: f32) {
		pj_f((^Pj)(pj), value)
	},
}

// Write data as the next value of pj, a PJ.
@(export)
rz_structured_data_to_pj :: proc "c" (data: ^Structured_Data, pj: rawptr) {
	if precondition(data != nil && pj != nil) {
		rz_structured_data_iterate(data, &json_iterator, pj)
	}
}

// Returns a string which the caller releases with free(), or nil if the nesting
// is too deep.
@(export)
rz_structured_data_to_json :: proc "c" (data: ^Structured_Data) -> [^]u8 {
	if !precondition(data != nil) {
		return nil
	}
	pj := pj_new()
	if pj == nil {
		return nil
	}
	rz_structured_data_iterate(data, &json_iterator, pj)
	return pj_drain(pj)
}
