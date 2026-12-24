// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Names and addresses of the entries of the tables, and the header.

@(private = "file")
log_index :: #force_no_inline proc "contextless" (
	format: cstring,
	index: u32,
	procedure: cstring,
	location := #caller_location,
) {
	util.rz_log(procedure, #file, u32(location.line), .Info, nil, format, index)
}

@(private = "file")
string_at :: #force_inline proc "contextless" (dex: ^Bin_Dex, index: u32) -> ^Dex_String {
	strings := util.pointers(dex.strings)
	return (^Dex_String)(strings[index]) if int(index) < len(strings) else nil
}

// Returns the string itself, or nil.
dex_borrow_string :: proc "contextless" (dex: ^Bin_Dex, index: u32) -> cstring {
	entry := string_at(dex, index)
	if entry == nil {
		log_index("cannot find string with index %u\n", index, "dex_resolve_string_id")
		return nil
	}
	return cstring(entry.data)
}

// Returns the string itself, or nil.
dex_borrow_type :: proc "contextless" (dex: ^Bin_Dex, index: u32) -> cstring {
	if index >= dex.type_ids_size {
		log_index("cannot find type_id with index %u\n", index, "dex_resolve_type_id")
		return nil
	}
	return dex_borrow_string(dex, dex.types[index])
}

// Returns name, which can be nil, and the types of the parameters and of the
// result for the caller to free, or nil.
dex_prototype :: proc "contextless" (dex: ^Bin_Dex, name: cstring, index: u32, varargs: bool) -> cstring {
	PROCEDURE :: "dex_resolve_proto_id"
	protos := util.pointers(dex.proto_ids)
	if int(index) >= len(protos) {
		log_index("cannot find proto_id with index %u\n", index, PROCEDURE)
		return nil
	}
	proto := (^Dex_Proto_Id)(protos[index])
	if proto.return_type_idx >= dex.type_ids_size {
		log_index("cannot find return type id with index %u\n", proto.return_type_idx, PROCEDURE)
		return nil
	}
	return_type := string_at(dex, dex.types[proto.return_type_idx])
	if return_type == nil {
		log_index("cannot find return type string with index %u\n", proto.return_type_idx, PROCEDURE)
		return nil
	}
	text := util.rz_strbuf_new(name)
	if text == nil {
		return nil
	}
	util.rz_strbuf_append(text, "(")
	parameters := proto.type_list[:proto.type_list_size]
	for type_idx, i in parameters {
		if u32(type_idx) >= dex.type_ids_size {
			continue
		}
		parameter := string_at(dex, dex.types[type_idx])
		if parameter == nil {
			log_index("cannot find param string with index %d\n", dex.types[type_idx], PROCEDURE)
			util.rz_strbuf_free(text)
			return nil
		}
		if varargs && i + 1 == len(parameters) {
			util.rz_strbuf_append(text, "...")
		}
		util.rz_strbuf_append_n(text, parameter.data, c.size_t(parameter.size))
	}
	util.rz_strbuf_append(text, ")")
	util.rz_strbuf_append_n(text, return_type.data, c.size_t(return_type.size))
	return cstring(util.rz_strbuf_drain(text))
}

// The address of the code of a method, which can be a relocation.
dex_code_address :: #force_inline proc "contextless" (code_offset: u64) -> (vaddr, paddr: u64) {
	if code_offset < DEX_RELOC_ADDRESS {
		return DEX_VIRT_ADDRESS + code_offset, code_offset
	}
	return code_offset, 0
}

// Returns "class->name(parameters)result" for the caller to free, or nil.
@(export)
rz_bin_dex_resolve_method_by_idx :: proc "c" (dex: ^Bin_Dex, method_idx: u32) -> cstring {
	if !util.precondition(dex != nil) {
		return nil
	}
	methods := util.pointers(dex.method_ids)
	if int(method_idx) >= len(methods) {
		return nil
	}
	method := (^Dex_Method_Id)(methods[method_idx])
	name := dex_borrow_string(dex, method.name_idx)
	if name == nil {
		return nil
	}
	prototype := dex_prototype(dex, name, u32(method.proto_idx), false)
	if prototype == nil {
		return nil
	}
	defer util.free(rawptr(prototype))
	class := dex_borrow_type(dex, u32(method.class_idx))
	return util.rz_str_newf("%s->%s", class, prototype) if class != nil else nil
}

// Returns "class->name type" for the caller to free, or nil.
@(export)
rz_bin_dex_resolve_field_by_idx :: proc "c" (dex: ^Bin_Dex, field_idx: u32) -> cstring {
	if !util.precondition(dex != nil) {
		return nil
	}
	fields := util.pointers(dex.field_ids)
	if int(field_idx) >= len(fields) {
		return nil
	}
	field := (^Dex_Field_Id)(fields[field_idx])
	class := dex_borrow_type(dex, u32(field.class_idx))
	if class == nil {
		return nil
	}
	name := dex_borrow_string(dex, field.name_idx)
	if name == nil {
		return nil
	}
	type := dex_borrow_type(dex, u32(field.type_idx))
	return util.rz_str_newf("%s->%s %s", class, name, type) if type != nil else nil
}

// Returns max(u64) if there is no such string.
@(export)
rz_bin_dex_resolve_string_offset_by_idx :: proc "c" (dex: ^Bin_Dex, string_idx: u32) -> u64 {
	if !util.precondition(dex != nil) {
		return max(u64)
	}
	entry := string_at(dex, string_idx)
	if entry == nil {
		log_index("cannot find string with index %u\n", string_idx, "rz_bin_dex_resolve_string_offset_by_idx")
		return max(u64)
	}
	return DEX_VIRT_ADDRESS + entry.offset
}

// Returns the address of the name, or max(u64).
@(export)
rz_bin_dex_resolve_type_id_offset_by_idx :: proc "c" (dex: ^Bin_Dex, type_idx: u32) -> u64 {
	if !util.precondition(dex != nil) {
		return max(u64)
	}
	if type_idx >= dex.type_ids_size {
		log_index("cannot find type_id with index %u\n", type_idx, "rz_bin_dex_resolve_type_id_offset_by_idx")
		return max(u64)
	}
	return rz_bin_dex_resolve_string_offset_by_idx(dex, dex.types[type_idx])
}

// Returns the address of the code, or max(u64).
@(export)
rz_bin_dex_resolve_method_offset_by_idx :: proc "c" (dex: ^Bin_Dex, method_idx: u32) -> u64 {
	if !util.precondition(dex != nil) {
		return max(u64)
	}
	methods := util.pointers(dex.method_ids)
	if int(method_idx) >= len(methods) {
		log_index("cannot find method with index %u\n", method_idx, "rz_bin_dex_resolve_method_offset_by_idx")
		return max(u64)
	}
	method := (^Dex_Method_Id)(methods[method_idx])
	if method.code_offset == 0 {
		return max(u64)
	}
	vaddr, _ := dex_code_address(method.code_offset)
	return vaddr
}

// The next four return a string for the caller to free, or nil.

@(export)
rz_bin_dex_resolve_type_id_by_idx :: proc "c" (dex: ^Bin_Dex, type_idx: u32) -> cstring {
	if !util.precondition(dex != nil) {
		return nil
	}
	if type_idx >= dex.type_ids_size {
		log_index("cannot find type_id with index %u\n", type_idx, "rz_bin_dex_resolve_type_id_by_idx")
		return nil
	}
	return rz_bin_dex_resolve_string_by_idx(dex, dex.types[type_idx])
}

@(export)
rz_bin_dex_resolve_string_by_idx :: proc "c" (dex: ^Bin_Dex, string_idx: u32) -> cstring {
	return util.rz_str_dup(dex_borrow_string(dex, string_idx)) if util.precondition(dex != nil) else nil
}

@(export)
rz_bin_dex_resolve_class_by_idx :: proc "c" (dex: ^Bin_Dex, class_idx: u32) -> cstring {
	return util.rz_str_dup(dex_borrow_type(dex, class_idx)) if util.precondition(dex != nil) else nil
}

@(export)
rz_bin_dex_resolve_proto_by_idx :: proc "c" (dex: ^Bin_Dex, proto_idx: u32) -> cstring {
	return dex_prototype(dex, "", proto_idx, false) if util.precondition(dex != nil) else nil
}

// Set the checksum of the header.
@(export)
rz_bin_dex_checksum :: proc "c" (dex: ^Bin_Dex, hash: ^Bin_Hash) {
	if !util.precondition(dex != nil && hash != nil) {
		return
	}
	hash.type = "adler32"
	hash.len = size_of(dex.checksum)
	hash.addr = dex.checksum_offset
	hash.from = dex.checksum_offset + size_of(dex.checksum)
	hash.to = u64(dex.file_size) - hash.from
	(^[4]u8)(&hash.buf)^ = transmute([4]u8)dex.checksum
}

// Set the signature of the header.
@(export)
rz_bin_dex_sha1 :: proc "c" (dex: ^Bin_Dex, hash: ^Bin_Hash) {
	if !util.precondition(dex != nil && hash != nil) {
		return
	}
	hash.type = "sha1"
	hash.len = size_of(dex.signature)
	hash.addr = dex.signature_offset
	hash.from = dex.signature_offset + size_of(dex.signature)
	hash.to = u64(dex.file_size) - hash.from
	(^[20]u8)(&hash.buf)^ = dex.signature
}

// Returns a description of the version for the caller to free, or nil.
// See https://developer.android.com/studio/releases/platforms
@(export)
rz_bin_dex_version :: proc "c" (dex: ^Bin_Dex) -> cstring {
	if !util.precondition(dex != nil) {
		return nil
	}
	description: cstring
	switch string(dex.version[:3]) {
	case "009":
		description = "Android M3 release (Nov-Dec 2007)"
	case "013":
		description = "Android M5 release (Feb-Mar 2008)"
	case "035":
		description = "Android 3.2 (API level 13 and earlier)"
	case "037":
		description = "Android 7 (API level 24 and earlier)"
	case "038":
		description = "Android 8 (API level 26 and earlier)"
	case "039":
		description = "Android 9 (API level 28 and earlier)"
	case "040":
		description = "Android 10+ (Aug 2019)"
	}
	return util.rz_str_dup(description)
}

// Returns the BIN_DBG_* flags. Debug information is not supported.
@(export)
rz_bin_dex_debug_info :: proc "c" (dex: ^Bin_Dex) -> u64 {
	util.precondition(dex != nil)
	return 0
}
