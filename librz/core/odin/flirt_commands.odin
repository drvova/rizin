// SPDX-FileCopyrightText: 2021-2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands for files with FLIRT signatures (F).
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import sign "rz:sign/odin"
import util "rz:util/odin"

@(export)
rz_flirt_create_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	filename := argv[1]
	written_nodes: u32
	if !rz_core_flirt_create_file(core, filename, &written_nodes) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: failed to create FLIRT file '%s'\n", filename)
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%u FLIRT signatures were written in '%s'\n", written_nodes, filename)
	return .Ok
}

@(export)
rz_flirt_dump_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_flirt_dump_file(core, argv[1])
	return .Ok
}

@(export)
rz_flirt_scan_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	depth := c.int(config.rz_config_get_i(core.config, "dir.depth"))
	files := util.rz_file_globsearch(argv[1], depth)
	defer util.rz_list_free(files)
	arch_id := rz_core_flirt_arch_from_name(config.rz_config_get(core.config, "asm.arch"))

	has_failed := list_is_empty(files)
	if has_failed {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: No signature file found via %s\n", argv[1])
	}
	old_count := flag.rz_flag_count(core.flags, "flirt")
	if files != nil {
		node := files.head
		for file in next_list_value(&node, cstring) {
			if !sign.rz_sign_flirt_apply((^sign.Analysis)(core.analysis), file, arch_id) {
				has_failed = true
			}
		}
	}
	count := flag.rz_flag_count(core.flags, "flirt") - old_count
	cons.rz_cons_printf(core.cons, "Found %d FLIRT signatures via %s\n", count, argv[1])
	return .Error if has_failed else .Ok
}

// Prints the signature of the function at the current offset.
@(export)
rz_flirt_function_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := arch.rz_analysis_get_function_at(core.analysis, core.offset)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find function at 0x%08llx\n", core.offset)
		return .Error
	}
	node := sign.rz_sign_flirt_node_from_function(
		(^sign.Analysis)(core.analysis),
		(^sign.Analysis_Function)(function),
		true,
	)
	if node == nil {
		return .Error
	}
	defer sign.rz_sign_flirt_node_free(node)

	buffer := util.rz_buf_new_empty(0)
	if buffer == nil {
		report_error("core: Cannot allocate RzBuffer for writing FLIRT signature\n")
		return .Error
	}
	defer util.rz_buf_free(buffer)
	if !sign.rz_sign_flirt_write_string_pattern_to_buffer(node, buffer) {
		return .Error
	}
	util.rz_buf_seek(buffer, 0, util.BUFFER_SEEK_SET)
	pattern := util.rz_buf_to_string(buffer)
	if pattern != nil {
		print_text(core, cstring(pattern))
		cons.rz_cons_flush(core.cons)
		util.free(pattern)
	}
	return .Ok
}
