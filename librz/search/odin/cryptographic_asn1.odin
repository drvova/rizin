// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds keys and X.509 certificates in memory, which are DER or BER encoded.
package rz_search

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The version of the structure is searched in the first bytes, a smaller
// buffer has no key.
@(private = "file")
MARKER_SEARCH_SIZE :: 16

@(private = "file")
CERTIFICATE_MIN_SIZE :: 9

// The tag of a sequence with content.
@(private = "file")
SEQUENCE :: 0x30

// Says that two bytes with the length follow.
@(private = "file")
LENGTH_OF_TWO_BYTES :: 0x82

// The version of a key and the tag behind it.
Asn1_Marker :: distinct [4]u8

// RFC 3447
RSA_MARKER :: Asn1_Marker{0x02, 0x01, 0x00, 0x02}
// RFC 5915
ECC_MARKER :: Asn1_Marker{0x02, 0x01, 0x01, 0x04}
// RFC 5958, PrivateKeyInfo and OneAsymmetricKey
PKCS8_MARKER :: Asn1_Marker{0x02, 0x01, 0x00, 0x30}

// The explicit version of a certificate.
@(private = "file")
CERTIFICATE_VERSION :: Asn1_Marker{0xa0, 0x03, 0x02, 0x01}

@(private = "file")
has_marker_at :: #force_inline proc "contextless" (data: []u8, offset: int, marker: Asn1_Marker) -> bool {
	return(
		offset + len(marker) <= len(data) &&
		intrinsics.unaligned_load((^u32)(raw_data(data[offset:]))) == transmute(u32)marker \
	)
}

@(private = "file")
has_version :: proc "contextless" (data: []u8, marker: Asn1_Marker) -> bool {
	if len(data) < MARKER_SEARCH_SIZE || data[0] != SEQUENCE {
		return false
	}
	for i in 1 ..< min(len(data) - len(marker), MARKER_SEARCH_SIZE) {
		if has_marker_at(data, i, marker) {
			return true
		}
	}
	return false
}

// Returns the size of the object with its header.
@(private = "file")
object_size :: proc "contextless" (data: []u8) -> (size: c.size_t, ok: bool) {
	object := util.rz_asn1_object_parse_header(raw_data(data), u32(len(data)))
	if object == nil {
		return
	}
	size = c.size_t(object.total_size)
	util.rz_asn1_object_free(object)
	return size, true
}

find_asn1_key :: proc "contextless" (marker: Asn1_Marker, name: cstring, address: u64, data: []u8) -> ^Hit {
	if !has_version(data, marker) {
		return nil
	}
	size, ok := object_size(data)
	if !ok {
		return nil
	}
	return rz_search_hit_new(name, address, size, nil)
}

// Returns a hit with the algorithm of the key as detail.
find_pkcs8_key :: proc "contextless" (address: u64, data: []u8) -> ^Hit {
	if !has_version(data, PKCS8_MARKER) {
		return nil
	}
	info := util.rz_pkcs8_private_key_info_parse(raw_data(data), u32(len(data)))
	defer util.rz_pkcs8_private_key_info_free(info)
	size, ok := object_size(data)
	if info == nil || !ok {
		return nil
	}
	detail: ^Hit_Detail
	if algorithm := util.rz_pkcs8_private_key_algorithm(info); algorithm != nil {
		detail = rz_search_hit_detail_string_new(algorithm)
		util.free(rawptr(algorithm))
	}
	return rz_search_hit_new("pkcs8_pkey", address, size, detail)
}

// Checks if data starts with two sequences, followed by the version or the serial
// number of the certificate.
@(private = "file")
is_certificate :: proc "contextless" (data: []u8) -> bool {
	if len(data) < CERTIFICATE_MIN_SIZE ||
	   data[0] != SEQUENCE ||
	   data[1] != LENGTH_OF_TWO_BYTES ||
	   data[4] != SEQUENCE {
		return false
	}
	switch data[5] {
	case LENGTH_OF_TWO_BYTES:
		return data[8] == 0x02 || has_marker_at(data, 8, CERTIFICATE_VERSION)
	case 0x81:
		return has_marker_at(data, 7, CERTIFICATE_VERSION)
	}
	return false
}

find_certificate :: proc "contextless" (address: u64, data: []u8) -> ^Hit {
	if !is_certificate(data) {
		return nil
	}
	size, ok := object_size(data)
	if !ok {
		return nil
	}
	return rz_search_hit_new("x509", address, size, nil)
}
