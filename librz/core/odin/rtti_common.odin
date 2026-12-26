// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "base:intrinsics"
import arch "rz:arch/odin"
import util "rz:util/odin"

// The elements of a vector, which can be nil.
vector_elements :: #force_inline proc "contextless" (vector: ^util.Vector, $T: typeid) -> []T {
	return ([^]T)(vector.a)[:vector.len] if vector != nil else nil
}

// The pointers in a vector, which can be nil.
vector_pointers :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector) -> []rawptr {
	return util.pointers(vector) if vector != nil else nil
}

// The first node of a list, which can be nil.
first_node :: #force_inline proc "contextless" (list: ^util.List) -> ^util.List_Node {
	return list.head if list != nil else nil
}

read_u32_le :: #force_inline proc "contextless" (data: [^]u8) -> u32 {
	return u32(intrinsics.unaligned_load((^u32le)(data)))
}

read_u64_le :: #force_inline proc "contextless" (data: [^]u8) -> u64 {
	return u64(intrinsics.unaligned_load((^u64le)(data)))
}

// Mirrors rz_read_ble64().
read_u64 :: #force_inline proc "contextless" (data: [^]u8, big_endian: bool) -> u64 {
	return u64(intrinsics.unaligned_load((^u64be)(data))) if big_endian else read_u64_le(data)
}

// The function which starts at the address, or else one that contains it.
function_at_or_around :: proc "contextless" (analysis: ^arch.Analysis, addr: u64) -> ^arch.Analysis_Function {
	function := arch.rz_analysis_get_fcn_in(analysis, addr, arch.FCN_TYPE_ROOT)
	if function == nil {
		function = arch.rz_analysis_get_fcn_in(analysis, addr, arch.FCN_TYPE_NULL)
	}
	return function
}
