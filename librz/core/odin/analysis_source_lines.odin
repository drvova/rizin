// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds where the source code of functions and global variables is.
package rz_core

import arch "rz:arch/odin"
import binary "rz:bin/odin"
import util "rz:util/odin"

// The first sample with a file which starts at the address.
@(private = "file")
source_line_at :: proc "contextless" (
	core: ^Core,
	addr: u64,
) -> ^binary.Bin_Source_Line_Sample {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil || object.lines == nil {
		return nil
	}
	sample := binary.rz_bin_source_line_info_get_first_at(object.lines, addr)
	if sample == nil || sample.address != addr {
		return nil
	}
	for sample != nil && sample.file == nil {
		sample = binary.rz_bin_source_line_info_get_next(object.lines, sample)
	}
	return sample
}

@(export)
rz_analysis_function_sourceline_information :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
) -> ^binary.Bin_Source_Line_Sample {
	if !util.precondition(core != nil && fcn != nil) {
		return nil
	}
	return source_line_at(core, fcn.addr)
}

@(export)
rz_analysis_var_global_sourceline_information :: proc "c" (
	core: ^Core,
	glb: ^arch.Analysis_Var_Global,
) -> ^binary.Bin_Source_Line_Sample {
	if !util.precondition(core != nil && glb != nil) {
		return nil
	}
	return source_line_at(core, glb.addr)
}
