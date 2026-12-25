// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of TriCore instructions which access the memory or calculate addresses.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
Address_Mode :: enum u8 {
	// Absolute, or a register with an offset
	Plain,
	Post_Increment,
	Pre_Increment,
	Bit_Reverse,
	Circular,
	Unknown,
}

// A memory operand.
Tricore_Address :: struct {
	mode:        Address_Mode,
	// The offset is the address
	is_absolute: bool,
	// Index of the address register in TRICORE_REGISTERS
	base:        u32,
	// Offset or increment
	offset:      i32,
}

// The modes for bits 26 and 27 of the instructions with and without a pair of
// address registers.
@(rodata, private = "file")
SINGLE_MODES := [4]Address_Mode{.Post_Increment, .Pre_Increment, .Plain, .Unknown}

@(rodata, private = "file")
PAIR_MODES := [4]Address_Mode{.Bit_Reverse, .Circular, .Unknown, .Unknown}

// Returns the addressing mode, which is not in the operands of Capstone.
@(private = "file")
address_mode :: proc "contextless" (l: ^Tricore_Lifter) -> Address_Mode {
	if l.instruction.size == 2 {
		// The opcodes of the first version differ from those of the others, but the text does not.
		for character in l.instruction.op_str {
			switch character {
			case 0:
				return .Plain
			case '+':
				return .Post_Increment
			}
		}
		return .Plain
	}
	variant := tricore_word_bits(l, 26, 2)
	switch l.instruction.bytes[0] {
	case 0x09, 0x49, 0x89:
		return SINGLE_MODES[variant]
	case 0x29, 0x69, 0xa9:
		return PAIR_MODES[variant]
	}
	return .Plain
}

// Decodes the memory operand of an access with the given number of bytes.
tricore_address_operand :: proc "contextless" (
	l: ^Tricore_Lifter,
	index: int,
	size: u32,
) -> (address: Tricore_Address, ok: bool) {
	op := &l.operands[index]
	address.mode = address_mode(l)
	register: u32
	switch op.type {
	case cs.TRICORE_OP_IMM:
		address.is_absolute = true
		address.offset = i32(op.imm)
		return address, address.mode == .Plain
	case cs.TRICORE_OP_REG:
		register = op.reg
		if address.mode == .Post_Increment && l.instruction.size == 2 {
			address.offset = i32(size)
		}
	case cs.TRICORE_OP_MEM:
		register = u32(op.mem.base)
		address.offset = i32(op.mem.disp)
	case:
		return address, false
	}
	is_pair := register >= cs.TRICORE_REG_P0 && register <= cs.TRICORE_REG_P14
	is_single := register >= cs.TRICORE_REG_A0 && register <= cs.TRICORE_REG_A15
	if !is_pair && !is_single {
		return address, false
	}
	address.base = tricore_register_index(register)
	switch address.mode {
	case .Bit_Reverse, .Circular:
		return address, is_pair
	case .Plain, .Post_Increment, .Pre_Increment:
		return address, is_single
	case .Unknown:
	}
	return address, false
}

@(private = "file")
base_name :: proc "contextless" (address: Tricore_Address) -> cstring {
	return TRICORE_REGISTERS[address.base]
}

// The register with the index in the lower half and the length of the buffer or the
// increment in the upper half.
@(private = "file")
index_name :: proc "contextless" (address: Tricore_Address) -> cstring {
	return TRICORE_REGISTERS[address.base + 1]
}

@(private = "file")
index_limit :: proc "contextless" (address: Tricore_Address) -> ^il.Pure {
	return il_shiftr0(il_varg(index_name(address)), il_u8(16))
}

// Sets the local variable "ea", for some modes also "index", before an access.
tricore_address_before :: proc "contextless" (address: Tricore_Address) -> ^il.Effect {
	base := base_name(address)
	switch address.mode {
	case .Pre_Increment:
		return il_setl("ea", il_add(il_varg(base), il_s32(i64(address.offset))))
	case .Post_Increment:
		return il_setl("ea", il_varg(base))
	case .Bit_Reverse, .Circular:
		return il_seq(
			il_setl("index", il_logand(il_varg(index_name(address)), il_u32(0xffff))),
			il_setl("ea", il_add(il_varg(base), il_varl("index"))),
		)
	case .Plain, .Unknown:
	}
	if address.is_absolute {
		return il_setl("ea", il_u32(u64(u32(address.offset))))
	}
	if address.offset == 0 {
		return il_setl("ea", il_varg(base))
	}
	return il_setl("ea", il_add(il_varg(base), il_s32(i64(address.offset))))
}

@(private = "file")
reverse_half_word :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_shiftr0(il_bitrev32(x), il_u8(16))
}

// Returns the change of the address registers after an access, or nil.
@(private = "file")
address_after :: proc "contextless" (address: Tricore_Address) -> ^il.Effect {
	base := base_name(address)
	switch address.mode {
	case .Pre_Increment:
		return il_setg(base, il_varl("ea"))
	case .Post_Increment:
		return il_setg(base, il_add(il_varl("ea"), il_s32(i64(address.offset))))
	case .Bit_Reverse:
		sum := il_add(reverse_half_word(il_varl("index")), reverse_half_word(index_limit(address)))
		return tricore_set_bits(index_name(address), 0xffff, reverse_half_word(sum))
	case .Circular:
		wrapped := il_ite(
			il_msb(il_varl("index")),
			il_add(il_varl("index"), index_limit(address)),
			il_mod(il_varl("index"), index_limit(address)),
		)
		return il_seq(
			il_setl("index", il_add(il_varl("index"), il_s32(i64(address.offset)))),
			tricore_set_bits(index_name(address), 0xffff, il_logand(wrapped, il_u32(0xffff))),
		)
	case .Plain, .Unknown:
	}
	return nil
}

// Returns the address of the bytes from position on. Accesses to circular buffers
// can wrap around.
@(private = "file")
part_address :: proc "contextless" (address: Tricore_Address, position: u32) -> ^il.Pure {
	if position == 0 {
		return il_varl("ea")
	}
	if address.mode == .Circular {
		index := il_mod(il_add(il_varl("index"), il_u32(u64(position))), index_limit(address))
		return il_add(il_varg(base_name(address)), index)
	}
	return il_add(il_varl("ea"), il_u32(u64(position)))
}

// The data of a load or store.
@(private = "file")
Access :: struct {
	// Bytes in the memory
	size:      u32,
	// Bytes which are always contiguous in a circular buffer
	part:      u32,
	// Extend the sign of the loaded value
	is_signed: bool,
	// Access the upper half of the register
	is_upper:  bool,
}

@(private = "file")
SIGNED_BYTE :: Access{1, 1, true, false}

@(private = "file")
BYTE :: Access{1, 1, false, false}

@(private = "file")
SIGNED_HALF_WORD :: Access{2, 2, true, false}

@(private = "file")
HALF_WORD :: Access{2, 2, false, false}

@(private = "file")
FRACTION :: Access{2, 2, false, true}

@(private = "file")
WORD :: Access{4, 2, false, false}

@(private = "file")
DOUBLE_WORD :: Access{8, 2, false, false}

@(private = "file")
ADDRESS :: Access{4, 4, false, false}

@(private = "file")
ADDRESS_PAIR :: Access{8, 4, false, false}

@(private = "file")
is_split :: proc "contextless" (address: Tricore_Address, access: Access) -> bool {
	return address.mode == .Circular && access.part != access.size
}

// Whether the operand is a register or a pair of registers with the data.
@(private = "file")
is_data_operand :: proc "contextless" (l: ^Tricore_Lifter, index: int, is_pair: bool) -> bool {
	op := &l.operands[index]
	if op.type != cs.TRICORE_OP_REG {
		return false
	}
	if is_pair {
		return tricore_is_pair(op.reg)
	}
	return op.reg >= cs.TRICORE_REG_A0 && op.reg <= cs.TRICORE_REG_D15
}

@(private = "file")
lift_load :: proc "contextless" (l: ^Tricore_Lifter, access: Access) -> ^il.Effect {
	if len(l.operands) != 2 || !is_data_operand(l, 0, access.size > TRICORE_WORD_BYTES) {
		return nil
	}
	address, ok := tricore_address_operand(l, 1, access.size)
	if !ok {
		return nil
	}
	x: ^il.Pure
	if is_split(address, access) {
		for position := u32(0); position < access.size; position += access.part {
			part := il_loadw(access.part * 8, part_address(address, position))
			x = il_append(part, x) if x != nil else part
		}
	} else {
		x = il_loadw(access.size * 8, il_varl("ea"))
	}
	if access.size < TRICORE_WORD_BYTES {
		x = tricore_extend(TRICORE_WORD_BITS, access.is_signed, x)
	}
	if access.is_upper {
		x = il_shiftl0(x, il_u8(16))
	}
	before := tricore_address_before(address)
	after := address_after(address)
	if after == nil {
		return il_seq(before, tricore_write(l, 0, x))
	}
	return il_seq(before, il_setl("data", x), after, tricore_write(l, 0, il_varl("data")))
}

@(private = "file")
lift_store :: proc "contextless" (l: ^Tricore_Lifter, access: Access) -> ^il.Effect {
	if len(l.operands) != 2 || !is_data_operand(l, 1, access.size > TRICORE_WORD_BYTES) {
		return nil
	}
	address, ok := tricore_address_operand(l, 0, access.size)
	if !ok {
		return nil
	}
	x := tricore_value(l, 1)
	if access.is_upper {
		x = il_shiftr0(x, il_u8(16))
	}
	effect := tricore_address_before(address)
	if is_split(address, access) {
		effect = il_seq(effect, il_setl("data", x))
		for position := u32(0); position < access.size; position += access.part {
			part := il_unsigned(access.part * 8, il_shiftr0(il_varl("data"), il_u8(u64(position * 8))))
			effect = il_seq(effect, il_storew(part_address(address, position), part))
		}
	} else {
		if access.size < TRICORE_WORD_BYTES {
			x = il_unsigned(access.size * 8, x)
		}
		effect = il_seq(effect, il_storew(il_varl("ea"), x))
	}
	return tricore_then(effect, address_after(address))
}

@(private = "file")
lift_load_address :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rm") && !tricore_operands_are(l, "ri") {
		return nil
	}
	address, ok := tricore_address_operand(l, 1, TRICORE_WORD_BYTES)
	if !ok {
		return nil
	}
	return il_seq(tricore_address_before(address), tricore_write(l, 0, il_varl("ea")))
}

// `lha`: the upper bits of an address. The constant is no address, so that of
// Capstone can not be used.
@(private = "file")
lift_load_high_address :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "ri") {
		return nil
	}
	constant :=
		tricore_word_bits(l, 16, 6) |
		tricore_word_bits(l, 28, 4) << 6 |
		tricore_word_bits(l, 22, 4) << 10 |
		tricore_word_bits(l, 12, 4) << 14
	return tricore_write(l, 0, il_u32(u64(constant << 14)))
}

// The cache instructions change nothing but the address registers.
@(private = "file")
lift_cache :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "m") && !tricore_operands_are(l, "p") {
		return nil
	}
	address, ok := tricore_address_operand(l, 0, TRICORE_WORD_BYTES)
	if !ok {
		return nil
	}
	after := address_after(address)
	return il_seq(tricore_address_before(address), after) if after != nil else il_nop()
}

@(private = "file")
Exchange :: enum {
	Swap,
	Compare_Swap,
	Swap_Mask,
	// `ldmst`, which does not change the register
	Modify,
}

// Instructions which read and write a word in the memory at once. The upper
// register of a pair has the mask or the value to compare with.
@(private = "file")
lift_exchange :: proc "contextless" (l: ^Tricore_Lifter, kind: Exchange) -> ^il.Effect {
	if len(l.operands) != 2 || !is_data_operand(l, 1, kind != .Swap) {
		return nil
	}
	address, ok := tricore_address_operand(l, 0, TRICORE_WORD_BYTES)
	if !ok {
		return nil
	}
	data := tricore_low_name(l, 1)
	x := il_varg(data)
	switch kind {
	case .Swap:
	case .Compare_Swap:
		x = il_ite(il_eq(il_varl("old"), il_varg(tricore_high_name(l, 1))), x, il_varl("old"))
	case .Swap_Mask, .Modify:
		mask := tricore_high_name(l, 1)
		x = il_logor(il_logand(il_varl("old"), il_lognot(il_varg(mask))), il_logand(x, il_varg(mask)))
	}
	effect := il_seq(
		tricore_address_before(address),
		il_setl("old", il_loadw(TRICORE_WORD_BITS, il_varl("ea"))),
		il_storew(il_varl("ea"), x),
	)
	if kind != .Modify {
		effect = il_seq(effect, il_setg(data, il_varl("old")))
	}
	return tricore_then(effect, address_after(address))
}

// `st.t`: writes one bit in the memory.
@(private = "file")
lift_store_bit :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "iii") {
		return nil
	}
	address := u64(tricore_immediate(l, 0))
	bit := u8(1) << (tricore_immediate(l, 1) & 7)
	x := il_logand(il_loadw(8, il_u32(address)), il_u8(u64(~bit)))
	if tricore_immediate(l, 2) & 1 != 0 {
		x = il_logor(x, il_u8(u64(bit)))
	}
	return il_storew(il_u32(address), x)
}

tricore_lift_memory :: proc "contextless" (l: ^Tricore_Lifter) -> (effect: ^il.Effect, is_known: bool) {
	switch l.instruction.id {
	case cs.TRICORE_INS_LD_B:
		effect = lift_load(l, SIGNED_BYTE)
	case cs.TRICORE_INS_LD_BU:
		effect = lift_load(l, BYTE)
	case cs.TRICORE_INS_LD_H:
		effect = lift_load(l, SIGNED_HALF_WORD)
	case cs.TRICORE_INS_LD_HU:
		effect = lift_load(l, HALF_WORD)
	case cs.TRICORE_INS_LD_Q:
		effect = lift_load(l, FRACTION)
	case cs.TRICORE_INS_LD_W:
		effect = lift_load(l, WORD)
	case cs.TRICORE_INS_LD_D:
		effect = lift_load(l, DOUBLE_WORD)
	case cs.TRICORE_INS_LD_A:
		effect = lift_load(l, ADDRESS)
	case cs.TRICORE_INS_LD_DA:
		effect = lift_load(l, ADDRESS_PAIR)
	case cs.TRICORE_INS_ST_B:
		effect = lift_store(l, SIGNED_BYTE)
	case cs.TRICORE_INS_ST_H:
		effect = lift_store(l, SIGNED_HALF_WORD)
	case cs.TRICORE_INS_ST_Q:
		effect = lift_store(l, FRACTION)
	case cs.TRICORE_INS_ST_W:
		effect = lift_store(l, WORD)
	case cs.TRICORE_INS_ST_D:
		effect = lift_store(l, DOUBLE_WORD)
	case cs.TRICORE_INS_ST_A:
		effect = lift_store(l, ADDRESS)
	case cs.TRICORE_INS_ST_DA:
		effect = lift_store(l, ADDRESS_PAIR)
	case cs.TRICORE_INS_ST_T:
		effect = lift_store_bit(l)
	case cs.TRICORE_INS_LEA:
		effect = lift_load_address(l)
	case cs.TRICORE_INS_LHA:
		effect = lift_load_high_address(l)
	case cs.TRICORE_INS_SWAP_W, cs.TRICORE_INS_SWAP_A:
		effect = lift_exchange(l, .Swap)
	case cs.TRICORE_INS_CMPSWAP_W:
		effect = lift_exchange(l, .Compare_Swap)
	case cs.TRICORE_INS_SWAPMSK_W:
		effect = lift_exchange(l, .Swap_Mask)
	case cs.TRICORE_INS_LDMST:
		effect = lift_exchange(l, .Modify)
	case cs.TRICORE_INS_CACHEA_I,
	     cs.TRICORE_INS_CACHEA_W,
	     cs.TRICORE_INS_CACHEA_WI,
	     cs.TRICORE_INS_CACHEI_I,
	     cs.TRICORE_INS_CACHEI_W,
	     cs.TRICORE_INS_CACHEI_WI:
		effect = lift_cache(l)
	case:
		return nil, false
	}
	return effect, true
}
