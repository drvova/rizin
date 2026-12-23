// SPDX-FileCopyrightText: 2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzStrConstPool in rz_str_constpool.h. The keys are the strings.
String_Const_Pool :: struct {
	ht: ^HtSP,
}

#assert(size_of(String_Const_Pool) == size_of(rawptr))

@(export)
rz_str_constpool_init :: proc "c" (pool: ^String_Const_Pool) -> c.bool {
	pool.ht = ht_sp_new(.Duplicate, nil, nil)
	return pool.ht != nil
}

@(export)
rz_str_constpool_fini :: proc "c" (pool: ^String_Const_Pool) {
	ht_sp_free(pool.ht)
}

// Returns the copy of str in the pool, which is valid as long as the pool.
@(export)
rz_str_constpool_get :: proc "c" (pool: ^String_Const_Pool, str: cstring) -> cstring {
	if str == nil {
		return nil
	}
	pair: ^HtSPKv
	if ht_sp_insert_ex(pool.ht, str, nil, &pair) == .Error {
		return nil
	}
	return pair.key
}
