// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024-2025 Rot127 <rot127@posteo.com>
// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// The hits of a search and the values which describe them.
package rz_search

import "core:c"
import util "rz:util/odin"

// Unsigned details from this value on are shown as hexadecimal numbers.
@(private = "file")
FIRST_HEXADECIMAL :: 128

@(private = "file")
detail_new :: proc "contextless" (type: Hit_Detail_Type) -> ^Hit_Detail {
	detail := (^Hit_Detail)(util.calloc(1, size_of(Hit_Detail)))
	if detail != nil {
		detail.type = type
	}
	return detail
}

// Returns nil for an empty text.
@(export)
rz_search_hit_detail_string_new :: proc "c" (text: cstring) -> ^Hit_Detail {
	length := len(text)
	if length == 0 {
		return nil
	}
	copy := util.rz_str_ndup(([^]u8)(text), length)
	if copy == nil {
		return nil
	}
	detail := detail_new(.String)
	if detail == nil {
		util.free(rawptr(copy))
		return nil
	}
	detail.value.text = ([^]u8)(copy)
	detail.length = c.size_t(length)
	return detail
}

@(export)
rz_search_hit_detail_unsigned_new :: proc "c" (value: u64) -> ^Hit_Detail {
	detail := detail_new(.Unsigned)
	if detail != nil {
		detail.value.unsigned = value
	}
	return detail
}

rz_search_hit_detail_signed_new :: proc "c" (value: i64) -> ^Hit_Detail {
	detail := detail_new(.Signed)
	if detail != nil {
		detail.value.signed = value
	}
	return detail
}

@(export)
rz_search_hit_detail_double_new :: proc "c" (value: f64) -> ^Hit_Detail {
	detail := detail_new(.Double)
	if detail != nil {
		detail.value.double = value
	}
	return detail
}

// Returns nil if length is 0.
@(export)
rz_search_hit_detail_bytes_new :: proc "c" (data: [^]u8, length: c.size_t) -> ^Hit_Detail {
	copy := copy_bytes(data, length)
	if copy == nil {
		return nil
	}
	detail := detail_new(.Bytes)
	if detail == nil {
		util.free(copy)
		return nil
	}
	detail.value.bytes = copy
	detail.length = length
	return detail
}

rz_search_hit_detail_free :: proc "c" (detail: ^Hit_Detail) {
	if detail == nil {
		return
	}
	#partial switch detail.type {
	case .String:
		util.free(detail.value.text)
	case .Bytes:
		util.free(detail.value.bytes)
	}
	util.free(detail)
}

@(export)
rz_search_hit_detail_get_type :: proc "c" (detail: ^Hit_Detail, type: ^Hit_Detail_Type) -> c.bool {
	if !util.precondition(type != nil) || detail == nil {
		return false
	}
	type^ = detail.type
	return true
}

// The caller frees the string. It is not set if false is returned, also for the
// other types.
@(export)
rz_search_hit_detail_get_string :: proc "c" (detail: ^Hit_Detail, text: ^cstring) -> c.bool {
	if !util.precondition(text != nil) || detail == nil || detail.type != .String {
		return false
	}
	copy := util.rz_str_ndup(detail.value.text, int(detail.length))
	if copy == nil {
		log_error("search: failed to duplicate string.\n")
		return false
	}
	text^ = copy
	return true
}

@(export)
rz_search_hit_detail_get_unsigned :: proc "c" (detail: ^Hit_Detail, value: ^u64) -> c.bool {
	if !util.precondition(value != nil) || detail == nil || detail.type != .Unsigned {
		return false
	}
	value^ = detail.value.unsigned
	return true
}

@(export)
rz_search_hit_detail_get_signed :: proc "c" (detail: ^Hit_Detail, value: ^i64) -> c.bool {
	if !util.precondition(value != nil) || detail == nil || detail.type != .Signed {
		return false
	}
	value^ = detail.value.signed
	return true
}

@(export)
rz_search_hit_detail_get_double :: proc "c" (detail: ^Hit_Detail, value: ^f64) -> c.bool {
	if !util.precondition(value != nil) || detail == nil || detail.type != .Double {
		return false
	}
	value^ = detail.value.double
	return true
}

// The caller frees the bytes.
@(export)
rz_search_hit_detail_get_bytes :: proc "c" (detail: ^Hit_Detail, data: ^[^]u8, length: ^c.size_t) -> c.bool {
	if !util.precondition(data != nil && length != nil) || detail == nil || detail.type != .Bytes {
		return false
	}
	copy := copy_bytes(detail.value.bytes, detail.length)
	if copy == nil {
		log_error("search: failed to allocate byte buffer for copy.\n")
		return false
	}
	data^ = copy
	length^ = detail.length
	return true
}

// Returns a string which the caller frees, or nil if there is no detail.
@(export)
rz_search_hit_detail_as_string :: proc "c" (hit: ^Hit) -> cstring {
	if !util.precondition(hit != nil) || hit.detail == nil {
		return nil
	}
	detail := hit.detail
	switch detail.type {
	case .String:
		return util.rz_str_ndup(detail.value.text, int(detail.length))
	case .Unsigned:
		return util.rz_str_newf("%llu" if detail.value.unsigned < FIRST_HEXADECIMAL else "%llx", detail.value.unsigned)
	case .Signed:
		return util.rz_str_newf("%lld", detail.value.signed)
	case .Double:
		return util.rz_str_newf("%.4f", detail.value.double)
	case .Bytes:
		return cstring(util.rz_hex_bin2strdup(detail.value.bytes, c.int(detail.length)))
	}
	util.warn_if_reached()
	return nil
}

// Add the member "detail" to the current object if there is a detail.
@(export)
rz_search_hit_detail_as_json :: proc "c" (hit: ^Hit, json: ^util.Pj) {
	if !util.precondition(hit != nil && json != nil) || hit.detail == nil {
		return
	}
	KEY :: "detail"
	detail := hit.detail
	switch detail.type {
	case .String:
		util.pj_ks(json, KEY, cstring(detail.value.text))
	case .Unsigned:
		util.pj_kn(json, KEY, detail.value.unsigned)
	case .Signed:
		util.pj_kN(json, KEY, detail.value.signed)
	case .Double:
		util.pj_kd(json, KEY, detail.value.double)
	case .Bytes:
		digits := util.rz_hex_bin2strdup(detail.value.bytes, c.int(detail.length))
		util.pj_ks(json, KEY, cstring(digits))
		util.free(digits)
	case:
		util.warn_if_reached()
	}
}

// Takes ownership of detail, also on failure. description and detail can be nil.
@(export)
rz_search_hit_new :: proc "c" (description: cstring, address: u64, size: c.size_t, detail: ^Hit_Detail) -> ^Hit {
	hit := (^Hit)(util.malloc(size_of(Hit)))
	if hit == nil {
		rz_search_hit_detail_free(detail)
		return nil
	}
	hit^ = {util.rz_str_dup(description), address, size, detail}
	return hit
}

@(export)
rz_search_hit_free :: proc "c" (hit: ^Hit) {
	if hit == nil {
		return
	}
	util.free(rawptr(hit.description))
	rz_search_hit_detail_free(hit.detail)
	util.free(hit)
}

// Returns "prefix.description.id" to be freed by the caller. The default prefix
// is "hit", and a missing description is left out.
@(export)
rz_search_hit_flag_name :: proc "c" (hit: ^Hit, id: c.size_t, prefix: cstring) -> cstring {
	if !util.precondition(hit != nil) {
		return nil
	}
	prefix := prefix if prefix != nil else "hit"
	if hit.description == nil {
		return util.rz_str_newf("%s.%zd", prefix, id)
	}
	return util.rz_str_newf("%s.%s.%zd", prefix, hit.description, id)
}
