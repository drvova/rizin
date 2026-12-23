// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// URIs of the plugins, like "ihex://firmware.hex".
package rz_io

has_scheme :: proc "contextless" (uri: cstring, scheme: string) -> bool {
	bytes := ([^]u8)(uri)
	for i in 0 ..< len(scheme) {
		if bytes[i] != scheme[i] {
			return false
		}
	}
	return true
}

// Returns the rest of uri, which must begin with scheme.
after_scheme :: #force_inline proc "contextless" (uri: cstring, scheme: string) -> cstring {
	return cstring(([^]u8)(uri)[len(scheme):])
}
