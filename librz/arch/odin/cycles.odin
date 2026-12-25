// SPDX-FileCopyrightText: 2014-2020 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import util "rz:util/odin"

@(export)
rz_analysis_cycle_frame_new :: proc "c" () -> ^Analysis_Cycle_Frame {
	frame := (^Analysis_Cycle_Frame)(util.calloc(1, size_of(Analysis_Cycle_Frame)))
	if frame == nil {
		return nil
	}
	frame.hooks = util.rz_list_new()
	if frame.hooks == nil {
		util.free(frame)
		return nil
	}
	return frame
}

@(export)
rz_analysis_cycle_frame_free :: proc "c" (frame: ^Analysis_Cycle_Frame) {
	if frame != nil {
		util.rz_list_free(frame.hooks)
		util.free(frame)
	}
}
