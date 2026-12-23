// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import util "rz:util/odin"

@(private = "file")
Method :: struct {
	name:         cstring,
	// The size of the data which has to be visible at an address to find a hit.
	element_size: c.size_t,
}

@(private = "file", rodata)
methods := [Cryptographic_Type]Method {
	.Aes_128           = {"aes128", 16 + AES_CHECKED_SIZE},
	.Aes_192           = {"aes192", 24 + AES_CHECKED_SIZE},
	.Aes_256           = {"aes256", 32 + AES_CHECKED_SIZE},
	.Sm4_BE            = {"sm4be", SM4_CHECKED_WORDS * size_of(u32)},
	.Sm4_LE            = {"sm4le", SM4_CHECKED_WORDS * size_of(u32)},
	.Rsa               = {"rsa", 0x4000},
	.Ecc               = {"ecc", 0x800},
	.Pkcs8_Private_Key = {"pkcs8_pkey", 0x4000},
	.X509              = {"x509", 0x4000},
	.Constants         = {"constants", 0},
	.All               = {},
}

@(private = "file")
Cryptographic_Search :: struct {
	// What to search in the order in which it was added, without the constants.
	types:        [int(Cryptographic_Type.Constants)]Cryptographic_Type,
	type_count:   int,
	added:        bit_set[Cryptographic_Type],
	// nil if the constants are not searched.
	constants:    ^Constants_Index,
	element_size: c.size_t,
}

@(private = "file")
cryptographic_free :: proc "c" (user: rawptr) {
	if user == nil {
		return
	}
	util.free((^Cryptographic_Search)(user).constants)
	util.free(user)
}

// Sets type to the one with this name in any case. Returns false if there is
// none.
@(export)
rz_search_collection_cryptographic_name_to_type :: proc "c" (name: cstring, type: ^Cryptographic_Type) -> c.bool {
	if !util.precondition(name != nil && type != nil) {
		return false
	}
	for &method, i in methods {
		if method.name != nil && util.rz_str_casecmp(name, method.name) == 0 {
			type^ = i
			return true
		}
	}
	return false
}

@(private = "file")
find_aes_key :: #force_inline proc "contextless" (
	$KEY_SIZE: int,
	name: cstring,
	address: u64,
	data: []u8,
) -> ^Hit {
	if !is_aes_key(data, KEY_SIZE) {
		return nil
	}
	return rz_search_hit_new(name, address, c.size_t(KEY_SIZE), nil)
}

// Returns a hit if data starts with an element of this type.
@(private = "file")
find_type :: proc "contextless" (type: Cryptographic_Type, address: u64, data: []u8) -> ^Hit {
	switch type {
	case .Aes_128:
		return find_aes_key(16, "aes128", address, data)
	case .Aes_192:
		return find_aes_key(24, "aes192", address, data)
	case .Aes_256:
		return find_aes_key(32, "aes256", address, data)
	case .Sm4_BE:
		return find_sm4_key(u32be, "sm4.be", address, data)
	case .Sm4_LE:
		return find_sm4_key(u32le, "sm4.le", address, data)
	case .Rsa:
		return find_asn1_key(RSA_MARKER, "rsa", address, data)
	case .Ecc:
		return find_asn1_key(ECC_MARKER, "ecc", address, data)
	case .Pkcs8_Private_Key:
		return find_pkcs8_key(address, data)
	case .X509:
		return find_certificate(address, data)
	case .Constants, .All:
	}
	return nil
}

@(private = "file")
cryptographic_find :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool {
	if options == nil {
		log_error("cryptographic_find requires valid find options.\n")
		return false
	}
	search := (^Cryptographic_Search)(user)
	data := buffer_bytes(buffer)
	hit_count^ = 0
	for offset := 0; offset < len(data); {
		if padding := alignment_padding(address + u64(offset), options.alignment); padding != 0 {
			offset += padding
			continue
		}
		start := address + u64(offset)
		rest := data[offset:]
		step := 1
		is_found := false
		for type in search.types[:search.type_count] {
			hit := find_type(type, start, rest)
			if hit == nil {
				continue
			}
			size := hit.size
			push_hit(hits, hit_count, hit) or_return
			if !options.match_overlap {
				step = hit_step(int(min(size, c.size_t(len(data)))), len(data))
				is_found = true
				break
			}
		}
		if search.constants != nil && !is_found {
			if hit := find_constant(search.constants, start, rest); hit != nil {
				size := hit.size
				push_hit(hits, hit_count, hit) or_return
				if !options.match_overlap {
					step = hit_step(int(size), len(data))
				}
			}
		}
		offset += step
	}
	return true
}

@(private = "file")
cryptographic_is_empty :: proc "c" (user: rawptr) -> c.bool {
	return (^Cryptographic_Search)(user).added == {}
}

// Returns a collection to search for keys, certificates and constants, or nil on
// failure.
@(export)
rz_search_collection_cryptographic :: proc "c" () -> ^Collection {
	search := util.calloc(1, size_of(Cryptographic_Search))
	if search == nil {
		log_error("search: cannot allocate internal data for cryptographic search collection\n")
		return nil
	}
	return rz_search_collection_new_bytes_space(
		cryptographic_find,
		cryptographic_is_empty,
		cryptographic_free,
		search,
	)
}

// Returns false if there is not enough memory.
@(private = "file")
add_type :: proc "contextless" (search: ^Cryptographic_Search, type: Cryptographic_Type) -> bool {
	if type in search.added {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"search: %s already in cryptographic search collection!\n",
			methods[type].name,
		)
		return true
	}
	element_size := methods[type].element_size
	if type == .Constants {
		search.constants = new_constants_index()
		if search.constants == nil {
			log_error("search: failed to initialize cryptographic constants index\n")
			return false
		}
		element_size = c.size_t(search.constants.max_length)
	} else {
		search.types[search.type_count] = type
		search.type_count += 1
	}
	search.added += {type}
	search.element_size = max(search.element_size, element_size)
	return true
}

// Adds one type, or all of them. Types which were already added are ignored.
@(export)
rz_search_collection_cryptographic_add :: proc "c" (collection: ^Collection, type: Cryptographic_Type) -> c.bool {
	if !util.precondition(collection != nil) {
		return false
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(cryptographic_find)) {
		log_error("search: cannot add cryptographic method to non-cryptographic search collection\n")
		return false
	}
	search := (^Cryptographic_Search)(collection.user)
	// Every number above the last type stands for all types.
	if u32(type) < u32(Cryptographic_Type.All) {
		return add_type(search, type)
	}
	for i in Cryptographic_Type.Aes_128 ..= Cryptographic_Type.Constants {
		add_type(search, i) or_return
	}
	return true
}

// Returns the largest size of the data which has to be visible to find a hit, or
// 0 on failure.
@(export)
rz_search_cryptographic_get_element_size :: proc "c" (collection: ^Collection) -> u64 {
	if !util.precondition(collection != nil) {
		return 0
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(cryptographic_find)) {
		log_error("search: requires a cryptographic search collection. But the given collection isn't one.\n")
		return 0
	}
	if cryptographic_is_empty(collection.user) {
		log_error("search: no cryptographic methods added to search collection.\n")
		return 0
	}
	return u64((^Cryptographic_Search)(collection.user).element_size)
}
