// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import util "rz:util/odin"

// Append the template with value for each # and store for each @.
esil_append_template :: proc "contextless" (output: ^util.String_Buffer, template, value, store: cstring) {
	text := string(template)
	start := 0
	for character, i in transmute([]u8)text {
		if character != '#' && character != '@' {
			continue
		}
		util.rz_strbuf_append_n(output, raw_data(text[start:]), c.size_t(i - start))
		util.rz_strbuf_append(output, value if character == '#' else store)
		start = i + 1
	}
	if start < len(text) {
		util.rz_strbuf_append(output, cstring(raw_data(text[start:])))
	}
}
