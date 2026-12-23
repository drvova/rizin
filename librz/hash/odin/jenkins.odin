// SPDX-FileCopyrightText: 2026 shessaanand <shessaasiva@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:encoding/endian"

// The one-at-a-time hash of Bob Jenkins.
@(private = "file")
Jenkins :: Algorithm(u32, 4, 0, jenkins_init, jenkins_update, jenkins_final, true)

@(private = "file")
jenkins_init :: proc "contextless" (state: rawptr) -> bool {
	(^u32)(state)^ = 0
	return true
}

@(private = "file")
jenkins_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	hash := (^u32)(state)^
	for byte in data {
		hash += u32(byte)
		hash += hash << 10
		hash ~= hash >> 6
	}
	(^u32)(state)^ = hash
	return true
}

@(private = "file")
jenkins_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	hash := (^u32)(state)^
	hash += hash << 3
	hash ~= hash >> 11
	hash += hash << 15
	endian.unchecked_put_u32be(digest, hash)
	return true
}

@(export)
rz_hash_plugin_jenkins: Plugin(Jenkins) = {
	info = {"jenkins", "LGPL3", "shessaanand", "Jenkins non-cryptographic hash", false},
	procs = {
		proc "c" () -> ^Jenkins {return plugin_new(Jenkins)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
