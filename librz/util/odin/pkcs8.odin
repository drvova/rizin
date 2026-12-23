// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_asn1_object_parse :: proc(buffer: [^]u8, length: u32) -> ^Der_Object ---
	rz_asn1_object_free :: proc(object: ^Der_Object) ---
	rz_asn1_binary_free :: proc(binary: ^Der_Binary) ---
	rz_asn1_string_free :: proc(text: ^Der_String) ---
	rz_asn1_stringify_bytes :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_asn1_stringify_oid :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_str_startswith :: proc(text, needle: cstring) -> c.bool ---
	rz_str_trim_tail :: proc(text: [^]u8) -> [^]u8 ---
	rz_structured_data_new_map :: proc() -> ^Der_Structure ---
	rz_structured_data_map_add_map :: proc(parent: ^Der_Structure, key: cstring) -> ^Der_Structure ---
}

// RZ_LOGLVL_INFO, which Log_Level does not name.
@(private = "file")
LOG_INFO :: Log_Level(2)

// The parameters of an algorithm with this name are the OID of a curve.
@(private = "file")
EC_ALGORITHM :: "ecPublicKey"

// Mirrors RzPKCS8PrivateKeyAlgorithm in rz_pkcs8.h.
Pkcs8_Private_Key_Algorithm :: struct {
	algorithm:  ^Der_String,
	parameters: ^Der_Binary,
}

// Mirrors RzPrivateKeyInfo in rz_pkcs8.h.
Pkcs8_Private_Key_Info :: struct {
	version:     u32,
	algorithm:   Pkcs8_Private_Key_Algorithm,
	private_key: ^Der_Binary,
	public_key:  ^Der_Binary,
}

// test_pkcs8_layout checks the C side of the same layouts.
when size_of(rawptr) == 8 {
	#assert(offset_of(Pkcs8_Private_Key_Algorithm, parameters) == 8)
	#assert(offset_of(Pkcs8_Private_Key_Info, algorithm) == 8)
	#assert(offset_of(Pkcs8_Private_Key_Info, private_key) == 24)
	#assert(offset_of(Pkcs8_Private_Key_Info, public_key) == 32)
	#assert(size_of(Pkcs8_Private_Key_Info) == 40)
}

@(private = "file")
parse_key_algorithm :: proc "contextless" (algorithm: ^Pkcs8_Private_Key_Algorithm, object: ^Der_Object) -> bool {
	fields := der_children(object)
	if len(fields) < 1 || fields[0] == nil || fields[0].tag != .Oid || fields[0].length == 0 {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: expected pka.tag=oid but wasn't\n")
		return false
	}
	algorithm.algorithm = der_oid(fields[0])
	if algorithm.algorithm == nil {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: failed to decode algorithm oid\n")
		return false
	}
	// The meaning of the optional parameters depends on the algorithm.
	if len(fields) > 1 && fields[1] != nil && fields[0].length > 1 {
		algorithm.parameters = der_binary(fields[1])
		if algorithm.parameters == nil {
			rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: failed to alloc parameters bin\n")
			return false
		}
	}
	return true
}

@(private = "file")
parse_key_info :: proc "contextless" (info: ^Pkcs8_Private_Key_Info, fields: []^Der_Object) -> bool {
	VERSION_2 :: 1

	version, algorithm, private_key := fields[0], fields[1], fields[2]
	if version.tag != .Integer || version.length != 1 {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: expected pki[0].tag=integer but wasn't\n")
		return false
	}
	if algorithm.tag != .Sequence || algorithm.list.length == 0 {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: expected pki[1].tag=sequence but wasn't\n")
		return false
	}
	if private_key.tag != .Octet_String || private_key.length == 0 {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: expected pki[2].tag=octet_string but wasn't\n")
		return false
	}
	info.version = u32(version.sector[0])
	if !parse_key_algorithm(&info.algorithm, algorithm) {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: expected valid pka but wasn't\n")
		return false
	}
	info.private_key = der_binary(private_key)
	if info.private_key == nil {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: failed to alloc private key bin\n")
		return false
	}
	if info.version != VERSION_2 || len(fields) == 3 {
		return true
	}
	// The public key is optional and follows the attributes, so it is the last
	// field. It is kept as bytes instead of bits for convenience.
	last := fields[len(fields) - 1]
	if last != nil && last.tag == .Bit_String && last.length > 0 {
		info.public_key = der_binary(last)
		if info.public_key == nil {
			rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: failed to alloc public key bin\n")
			return false
		}
	}
	return true
}

// Parse a DER encoded PKCS#8 PrivateKeyInfo. Returns nil if it is invalid.
@(export)
rz_pkcs8_private_key_info_parse :: proc "c" (buffer: [^]u8, length: u32) -> ^Pkcs8_Private_Key_Info {
	if buffer == nil || length == 0 {
		return nil
	}
	info := der_allocate(Pkcs8_Private_Key_Info)
	if info == nil {
		return nil
	}
	object := rz_asn1_object_parse(buffer, length)
	defer rz_asn1_object_free(object)
	fields := der_children(object)
	if len(fields) < 3 ||
	   object.class != .Universal ||
	   object.form != .Constructed ||
	   fields[0] == nil ||
	   fields[1] == nil ||
	   fields[2] == nil {
		rz_log(#procedure, #file, #line, LOG_INFO, nil, "pkcs8: invalid asn1 object\n")
		free(info)
		return nil
	}
	if !parse_key_info(info, fields) {
		rz_pkcs8_private_key_info_free(info)
		return nil
	}
	return info
}

@(export)
rz_pkcs8_private_key_info_free :: proc "c" (info: ^Pkcs8_Private_Key_Info) {
	if info == nil {
		return
	}
	rz_asn1_string_free(info.algorithm.algorithm)
	rz_asn1_binary_free(info.algorithm.parameters)
	rz_asn1_binary_free(info.private_key)
	rz_asn1_binary_free(info.public_key)
	free(info)
}

// Copy the name out of a decoded OID, which has the form "name (1.2.3)".
@(private = "file")
copy_oid_name :: proc "contextless" (oid: ^Der_String) -> cstring {
	text := ([^]u8)(oid.string)
	length := 0
	for text[length] != 0 && text[length] != ' ' && text[length] != '\t' {
		length += 1
	}
	return rz_str_ndup(text, length)
}

// Returns the name of the algorithm. For an EC key, this is the name of its
// curve, or ecPublicKey if the key does not specify a valid one. The caller
// releases the result with free().
@(export)
rz_pkcs8_private_key_algorithm :: proc "c" (info: ^Pkcs8_Private_Key_Info) -> cstring {
	if !precondition(info != nil && info.algorithm.algorithm != nil) {
		return nil
	}
	algorithm := &info.algorithm
	if algorithm.parameters != nil && rz_str_startswith(algorithm.algorithm.string, EC_ALGORITHM) {
		curve := rz_asn1_stringify_oid(algorithm.parameters.binary, algorithm.parameters.length)
		if curve != nil {
			name := copy_oid_name(curve)
			rz_asn1_string_free(curve)
			return name
		}
	}
	return copy_oid_name(algorithm.algorithm)
}

@(private = "file")
stringify_bytes_trimmed :: proc "c" (buffer: [^]u8, length: u32) -> ^Der_String {
	text := rz_asn1_stringify_bytes(buffer, length)
	if text != nil {
		rz_str_trim_tail(([^]u8)(text.string))
	}
	return text
}

@(export)
rz_pkcs8_private_key_info_to_structure :: proc "c" (info: ^Pkcs8_Private_Key_Info) -> ^Der_Structure {
	if info == nil {
		return nil
	}
	root := rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	parent := rz_structured_data_map_add_map(root, "PrivateKeyInfo")
	algorithm := rz_structured_data_map_add_map(parent, "privateKeyAlgorithm")
	if name := info.algorithm.algorithm; name != nil {
		der_add_text(algorithm, "algorithm", name)
		is_curve := rz_str_startswith(name.string, EC_ALGORITHM)
		der_add_binary(
			algorithm,
			"parameters",
			info.algorithm.parameters,
			rz_asn1_stringify_oid if is_curve else stringify_bytes_trimmed,
		)
	}
	der_add_binary(parent, "privateKey", info.private_key, stringify_bytes_trimmed)
	der_add_binary(parent, "publicKey", info.public_key, stringify_bytes_trimmed)
	return root
}
