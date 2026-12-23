// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The JSON printer in pj.c. The pointers are PJ.
@(private = "file", default_calling_convention = "c")
foreign _ {
	pj_new :: proc() -> rawptr ---
	pj_drain :: proc(pj: rawptr) -> [^]u8 ---
	pj_o :: proc(pj: rawptr) -> rawptr ---
	pj_a :: proc(pj: rawptr) -> rawptr ---
	pj_end :: proc(pj: rawptr) -> rawptr ---
	pj_k :: proc(pj: rawptr, key: cstring) -> rawptr ---
	pj_n :: proc(pj: rawptr, value: u64) -> rawptr ---
	pj_N :: proc(pj: rawptr, value: i64) -> rawptr ---
	pj_d :: proc(pj: rawptr, value: f64) -> rawptr ---
	pj_f :: proc(pj: rawptr, value: f32) -> rawptr ---
	pj_b :: proc(pj: rawptr, value: c.bool) -> rawptr ---
	pj_s :: proc(pj: rawptr, value: cstring) -> rawptr ---
	pj_null :: proc(pj: rawptr) -> rawptr ---
}

// The user is a PJ. It reports an excessive depth itself.
@(private = "file", rodata)
json_iterator := Structured_Data_Iterator {
	new_struct = proc "c" (pj: rawptr, block: Structured_Data_Block, count: c.size_t) {
		switch block {
		case .Map:
			pj_o(pj)
		case .Array:
			pj_a(pj)
		}
	},
	end_struct = proc "c" (pj: rawptr) {
		pj_end(pj)
	},
	key = proc "c" (pj: rawptr, key: cstring) {
		pj_k(pj, key)
	},
	val_unsigned = proc "c" (pj: rawptr, value: u64, hex: c.bool) {
		pj_n(pj, value)
	},
	val_signed = proc "c" (pj: rawptr, value: i64) {
		pj_N(pj, value)
	},
	val_double = proc "c" (pj: rawptr, value: f64) {
		pj_d(pj, value)
	},
	val_bool = proc "c" (pj: rawptr, value: c.bool) {
		pj_b(pj, value)
	},
	val_string = proc "c" (pj: rawptr, value: cstring) {
		pj_s(pj, value)
	},
	val_null = proc "c" (pj: rawptr) {
		pj_null(pj)
	},
	val_float = proc "c" (pj: rawptr, value: f32) {
		pj_f(pj, value)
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
