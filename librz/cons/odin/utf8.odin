// SPDX-FileCopyrightText: 2015-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import util "rz:util/odin"

// Whether the first set variable of the locale names UTF-8. An empty one is like
// an unset one.
@(export)
rz_cons_is_utf8 :: proc "c" () -> c.bool {
	names := [3]cstring{"LC_ALL", "LC_CTYPE", "LANG"}
	for name in names {
		value := util.rz_sys_getenv(name)
		if value == nil || value[0] == 0 {
			util.free(value)
			continue
		}
		util.rz_str_case(value, false)
		locale := cstring(value)
		is_utf8 := util.strstr(locale, "utf-8") != nil || util.strstr(locale, "utf8") != nil
		util.free(value)
		return c.bool(is_utf8)
	}
	return false
}
