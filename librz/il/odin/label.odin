// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import util "rz:util/odin"

@(export)
rz_il_effect_label_new :: proc "c" (name: cstring, type: Label_Type) -> ^Label {
	label := (^Label)(util.calloc(1, size_of(Label)))
	if label == nil {
		return nil
	}
	label.name = util.rz_str_dup(name)
	label.type = type
	return label
}

@(export)
rz_il_effect_label_free :: proc "c" (label: ^Label) {
	if label == nil {
		return
	}
	util.free(rawptr(label.name))
	if label.type == .Address {
		util.rz_bv_free(label.target.address)
	}
	util.free(label)
}

@(export)
rz_il_effect_label_dup :: proc "c" (label: ^Label) -> ^Label {
	if !util.precondition(label != nil) {
		return nil
	}
	copy := rz_il_effect_label_new(label.name, label.type)
	if copy == nil {
		return nil
	}
	if label.type != .Address {
		copy.target.hook = label.target.hook
	} else if label.target.address != nil {
		// Without an address, it was created by rz_il_vm_create_label_lazy().
		copy.target.address = util.rz_bv_dup(label.target.address)
	}
	return copy
}
