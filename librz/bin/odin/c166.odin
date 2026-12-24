// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The vector table and the description of the C166 family, for its raw dumps and OMF166.

C166_VECTOR_SIZE :: 4

// The names of the vectors from the start of the table.
@(private = "file", rodata)
vector_names := [?]cstring {
	"RESET", "user_01", "NMI_trap", "user_03", "STKOF_trap", "user_05", "STKUF_trap", "user_07",
	"user_08", "user_09", "Class_B_trap", "reserved_0B", "reserved_0C", "reserved_0D", "reserved_0E", "reserved_0F",
	"CC0INT", "CC1INT", "CC2INT", "CC3INT", "CC4INT", "CC5INT", "CC6INT", "CC7INT",
	"CC8INT", "CC9INT", "CC10INT", "CC11INT", "CC12INT", "CC13INT", "CC14INT", "CC15INT",
	"T0INT", "T1INT", "T2INT", "T3INT", "T4INT", "T5INT", "T6INT", "CRINT",
	"ADCINT", "ADEINT", "S0TINT", "S0RINT", "S0EINT", "SCTINT", "SCRINT", "SCEINT",
	"CC16INT", "CC17INT", "CC18INT", "CC19INT", "CC20INT", "CC21INT", "CC22INT", "CC23INT",
	"CC24INT", "CC25INT", "CC26INT", "CC27INT", "CC28INT", "T7INT", "T8INT", "PWMINT",
	"XP0INT", "XP1INT", "XP2INT", "XP3INT", "CC29INT", "CC30INT", "CC31INT", "S0TBINT",
}
#assert(len(vector_names) == 72)

// The vectors from here to the end of the table have no function. Those between the
// named ones and these are not used.
@(private = "file")
FIRST_USER_VECTOR :: 80
@(private = "file")
VECTOR_COUNT :: 128

// Add a symbol for each address in interrupts which is a vector. base_addr is the
// start of the table, its lowest 16 bits are 0.
c166_add_interrupts :: proc "contextless" (symbols: ^util.Pointer_Vector, interrupts: ^util.Vector, base_addr: u64) {
	for address in ([^]u64)(interrupts.a)[:interrupts.len] {
		// Wraps to a large number for addresses in front of the table.
		offset := address - base_addr
		vector := offset / C166_VECTOR_SIZE
		if offset % C166_VECTOR_SIZE != 0 || vector >= VECTOR_COUNT {
			continue
		}
		if vector >= len(vector_names) && vector < FIRST_USER_VECTOR {
			continue
		}
		symbol := omf_add_new(symbols, Bin_Symbol)
		if symbol == nil {
			return
		}
		if vector < len(vector_names) {
			symbol.name = util.rz_str_newf("isr.%s", vector_names[vector])
		} else {
			symbol.name = util.rz_str_newf("isr.user_%i", i32(vector))
		}
		symbol.paddr = address
		symbol.vaddr = address
		symbol.size = C166_VECTOR_SIZE
		symbol.bits = 16
		symbol.bind = BIN_BIND_GLOBAL_STR
		symbol.type = BIN_TYPE_FUNC_STR
	}
}

c166_cpu_name :: proc "contextless" (cpu: C166_Cpu) -> cstring {
	switch cpu {
	case .St10:
		return "st10"
	case .C167:
		return "c167"
	case .C166:
		return "c166-generic"
	}
	return "c166-generic"
}

// Set the members which are the same for all files of this machine.
c166_describe_machine :: proc "contextless" (info: ^Bin_Info, cpu: C166_Cpu) {
	info.compiler = util.rz_str_dup("keil")
	info.os = util.rz_str_dup("c166")
	info.cpu = util.rz_str_dup(c166_cpu_name(cpu))
	info.machine = util.rz_str_dup("Siemens/Infineon C166 family microcontroller")
	info.arch = util.rz_str_dup("c166")
	info.has_va = true
	info.bits = 16
}
