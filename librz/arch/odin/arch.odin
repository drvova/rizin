// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The table of the configured plugins.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The arrays in arch_plugins.c, declared as their first element.
@(private = "file")
foreign {
	rz_arch_static_plugins: ^Arch_Plugin
	rz_arch_static_plugins_count: c.size_t
}

@(export)
rz_arch_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(private = "file")
plugin_at :: proc "contextless" (index: c.size_t) -> ^Arch_Plugin {
	if index >= rz_arch_static_plugins_count {
		return nil
	}
	return ([^]^Arch_Plugin)(&rz_arch_static_plugins)[index]
}

@(export)
rz_arch_get_n_plugins :: proc "c" () -> c.size_t {
	return rz_arch_static_plugins_count
}

@(export)
rz_arch_get_asm_plugin :: proc "c" (index: c.size_t) -> ^Asm_Plugin {
	plugin := plugin_at(index)
	return plugin.p_asm if plugin != nil else nil
}

@(export)
rz_arch_get_analysis_plugin :: proc "c" (index: c.size_t) -> ^Analysis_Plugin {
	plugin := plugin_at(index)
	return plugin.p_analysis if plugin != nil else nil
}

@(export)
rz_arch_get_parse_plugin :: proc "c" (index: c.size_t) -> ^Parse_Plugin {
	plugin := plugin_at(index)
	return plugin.p_parse if plugin != nil else nil
}
