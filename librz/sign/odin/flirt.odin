// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The tree of FLIRT signatures: what the readers and writers of both file
// formats, the generator and the matcher have in common.
package rz_sign

import "core:c"
import util "rz:util/odin"

// Reversed polynomial of CRC-16/X-25. The bytes of the result are swapped.
@(private = "file")
CRC16_POLYNOMIAL :: 0x8408

@(export)
flirt_crc16 :: proc "c" (data: [^]u8, length: c.size_t) -> u16 {
	if !util.precondition(data != nil) {
		return 0
	}
	if length == 0 {
		return 0
	}
	crc := u32(0xffff)
	for value in data[:length] {
		crc ~= u32(value)
		for _ in 0 ..< 8 {
			crc = crc >> 1 ~ (CRC16_POLYNOMIAL & -(crc & 1))
		}
	}
	crc = ~crc
	return u16(crc << 8 | crc >> 8 & 0xff)
}

@(export)
module_free :: proc "c" (module: ^Flirt_Module) {
	if module == nil {
		return
	}
	util.rz_list_free(module.public_functions)
	util.rz_list_free(module.tail_bytes)
	util.rz_list_free(module.referenced_functions)
	util.free(module)
}

// Callback for the lists of modules.
release_module :: proc "c" (module: rawptr) {
	module_free((^Flirt_Module)(module))
}

// Callback for the lists of nodes.
release_node :: proc "c" (node: rawptr) {
	rz_sign_flirt_node_free((^Flirt_Node)(node))
}

// Free the node with everything below it.
@(export)
rz_sign_flirt_node_free :: proc "c" (node: ^Flirt_Node) {
	if node == nil {
		return
	}
	util.free(node.pattern_mask)
	util.free(node.pattern_bytes)
	util.rz_list_free(node.module_list)
	util.rz_list_free(node.child_list)
	util.free(node)
}

// Free the content of info, but not info itself.
@(export)
rz_sign_flirt_info_fini :: proc "c" (info: ^Flirt_Info) {
	if info == nil {
		return
	}
	if info.type == .Sig {
		util.free(rawptr(info.u.sig.name))
	}
	info^ = {}
}

// Number of the nodes with modules, including the given one.
@(export)
rz_sign_flirt_node_count_nodes :: proc "c" (node: ^Flirt_Node) -> u32 {
	if !util.precondition(node != nil) {
		return 0
	}
	count := u32(1) if list_length(node.module_list) > 0 else 0
	for it := list_first(node.child_list); it != nil; it = it.next {
		count += rz_sign_flirt_node_count_nodes((^Flirt_Node)(it.val))
	}
	return count
}
