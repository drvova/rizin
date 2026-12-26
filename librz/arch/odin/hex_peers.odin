// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The functions which other parts of the Hexagon plugin implement.
package rz_arch

import "core:c"
import il "rz:il/odin"

@(default_calling_convention = "c")
foreign _ {
	hex_get_il_op :: proc(address: u32, get_packet_op: c.bool, state: ^Hexagon_State) -> ^il.Effect ---
	hex_il_pkt_stats_reset :: proc(statistics: ^Hexagon_Il_Statistics) ---
	hex_il_pkt_stats_fini :: proc(statistics: ^Hexagon_Il_Statistics) ---
}
