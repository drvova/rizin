// SPDX-FileCopyrightText: 2022 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the loads and stores of the PowerPC.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

// Returns the access and logs if it is not known, also for the instructions which
// are not lifted.
@(private = "file")
known_access :: proc "contextless" (instruction: ^Ppc_Instruction) -> Ppc_Access {
	access := ppc_memory_access(instruction.id)
	if access.bits == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Memory access size for instruction %d requested. But it is not in the switch case.\n",
			instruction.id,
		)
	}
	return access
}

@(private = "file")
address :: proc "contextless" (instruction: ^Ppc_Instruction, access: Ppc_Access) -> ^il.Pure {
	memory := ppc_operand(instruction, 1).mem
	base := il_varg(cs.cs_reg_name(instruction.handle, memory.base))
	if .Indexed in access.flags {
		return il_add(base, il_varg(cs.cs_reg_name(instruction.handle, memory.offset)))
	}
	return il_add(base, ppc_il_extend(instruction.bits, il_sn(16, i64(memory.disp))))
}

@(private = "file")
lift_load :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	access := known_access(instruction)
	memory := ppc_operand(instruction, 1).mem
	target, base := ppc_register(instruction, 0), cs.cs_reg_name(instruction.handle, memory.base)
	value: ^il.Pure
	if .Algebraic in access.flags {
		value = ppc_il_extend(instruction.bits, il_varlp("loadw"))
	} else {
		value = ppc_il_zero_extend(instruction, il_varlp("loadw"))
	}
	value = il_let("loadw", il_loadw(access.bits, il_varlp("ea")), value)
	if .Update not_in access.flags {
		return il_seq(il_setg(target, il_let("ea", address(instruction, access), value)), il_empty())
	}
	is_index_overwritten :=
		.Indexed in access.flags && target == cs.cs_reg_name(instruction.handle, memory.offset)
	if is_index_overwritten {
		// The base is set first and then holds the address
		update := il_setg(base, address(instruction, access))
		return il_seq(update, il_setg(target, il_let("ea", il_varg(base), value)))
	}
	load := il_setg(target, il_let("ea", address(instruction, access), value))
	return il_seq(load, il_setg(base, address(instruction, access)))
}

// Loads the bytes in the opposite order of the one of the mode.
@(private = "file")
lift_reversed_load :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	access := known_access(instruction)
	count := access.bits / 8
	value: ^il.Pure
	for i in 0 ..< count {
		// The value is built from its least significant byte
		offset := i if instruction.is_big_endian else count - 1 - i
		byte := il_loadw(8, il_add(il_varlp("ea"), ppc_il_word(instruction, u64(offset))))
		value = byte if value == nil else il_append(byte, value)
	}
	// Such an instruction has always an index register
	access.flags += {.Indexed}
	value = il_let("ea", address(instruction, access), value)
	target := ppc_register(instruction, 0)
	return il_seq(il_setg(target, ppc_il_zero_extend(instruction, value)), il_empty())
}

@(private = "file")
lift_store :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	access := known_access(instruction)
	source := il_cast(access.bits, il_false(), il_varg(ppc_register(instruction, 0)))
	store := il_storew(address(instruction, access), source)
	if .Update not_in access.flags {
		return il_seq(store, il_empty())
	}
	base := cs.cs_reg_name(instruction.handle, ppc_operand(instruction, 1).mem.base)
	return il_seq(store, il_setg(base, address(instruction, access)))
}

// Clears the cache line of the address.
@(private = "file")
lift_line_store :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	known_access(instruction)
	memory := ppc_operand(instruction, 0).mem
	base := il_varg(cs.cs_reg_name(instruction.handle, memory.base))
	address := il_add(base, il_varg(cs.cs_reg_name(instruction.handle, memory.offset)))
	mask := il_shiftl0(ppc_il_word(instruction, max(u64)), il_u8(LINE_SIZE_LOG_2))
	store := il_storew(il_logand(address, mask), il_un(PPC_CACHE_LINE_SIZE * 8, 0))
	return il_seq(store, il_empty())
}

@(private = "file")
LINE_SIZE_LOG_2 :: 7
#assert(1 << LINE_SIZE_LOG_2 == PPC_CACHE_LINE_SIZE)

ppc_lift_memory_access :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	switch instruction.id {
	case cs.PPC_INS_LBZ,
	     cs.PPC_INS_LBZCIX,
	     cs.PPC_INS_LBZU,
	     cs.PPC_INS_LBZUX,
	     cs.PPC_INS_LBZX,
	     cs.PPC_INS_LD,
	     cs.PPC_INS_LDCIX,
	     cs.PPC_INS_LDU,
	     cs.PPC_INS_LDUX,
	     cs.PPC_INS_LDX,
	     cs.PPC_INS_LHA,
	     cs.PPC_INS_LHAU,
	     cs.PPC_INS_LHAUX,
	     cs.PPC_INS_LHAX,
	     cs.PPC_INS_LHZ,
	     cs.PPC_INS_LHZCIX,
	     cs.PPC_INS_LHZU,
	     cs.PPC_INS_LHZUX,
	     cs.PPC_INS_LHZX,
	     cs.PPC_INS_LWA,
	     cs.PPC_INS_LWAUX,
	     cs.PPC_INS_LWAX,
	     cs.PPC_INS_LWZ,
	     cs.PPC_INS_LWZCIX,
	     cs.PPC_INS_LWZU,
	     cs.PPC_INS_LWZUX,
	     cs.PPC_INS_LWZX:
		return lift_load(instruction)
	case cs.PPC_INS_LDBRX, cs.PPC_INS_LHBRX, cs.PPC_INS_LWBRX:
		return lift_reversed_load(instruction)
	case cs.PPC_INS_STB,
	     cs.PPC_INS_STBCIX,
	     cs.PPC_INS_STBU,
	     cs.PPC_INS_STBUX,
	     cs.PPC_INS_STBX,
	     cs.PPC_INS_STD,
	     cs.PPC_INS_STDCIX,
	     cs.PPC_INS_STDU,
	     cs.PPC_INS_STDUX,
	     cs.PPC_INS_STDX,
	     cs.PPC_INS_STH,
	     cs.PPC_INS_STHCIX,
	     cs.PPC_INS_STHU,
	     cs.PPC_INS_STHUX,
	     cs.PPC_INS_STHX,
	     cs.PPC_INS_STW,
	     cs.PPC_INS_STWCIX,
	     cs.PPC_INS_STWU,
	     cs.PPC_INS_STWUX,
	     cs.PPC_INS_STWX:
		return lift_store(instruction)
	case cs.PPC_INS_DCBZ:
		return lift_line_store(instruction)
	case cs.PPC_INS_LA,
	     cs.PPC_INS_STFD,
	     cs.PPC_INS_STFDU,
	     cs.PPC_INS_STFDUX,
	     cs.PPC_INS_STFDX,
	     cs.PPC_INS_STFIWX,
	     cs.PPC_INS_STFS,
	     cs.PPC_INS_STFSU,
	     cs.PPC_INS_STFSUX,
	     cs.PPC_INS_STFSX,
	     cs.PPC_INS_STSWI,
	     cs.PPC_INS_STVEBX,
	     cs.PPC_INS_STVEHX,
	     cs.PPC_INS_STVEWX,
	     cs.PPC_INS_STVX,
	     cs.PPC_INS_STVXL,
	     cs.PPC_INS_STXSDX,
	     cs.PPC_INS_STXVD2X,
	     cs.PPC_INS_STXVW4X:
		known_access(instruction)
	}
	return ppc_not_lifted()
}
