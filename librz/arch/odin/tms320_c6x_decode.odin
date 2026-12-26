// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The decoder of the TMS320C6000 family: which instruction an address holds, given
// its fetch packet, and the timing which follows from the instruction alone.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Mirrors C6xFeature
C6X_FEATURE_FP :: 1
C6X_FEATURE_SIMD :: 2

@(private = "file")
HEADER_OFFSET :: C6X_FETCH_PACKET_SIZE - C6X_WORD_SIZE

@(private = "file")
Cpu :: struct {
	name:         cstring,
	architecture: C6x_Architecture,
}

// C64x+ is a superset of C64x; its additions are gated by the feature which the
// description of C64x already carries.
@(rodata, private = "file")
CPUS := [?]Cpu {
	{"c62x", {gen = .C62x, num_regs = 16}},
	{"c67x", {gen = .C67x, num_regs = 16, features = C6X_FEATURE_FP}},
	{"c64x", {gen = .C64x, num_regs = 32, features = C6X_FEATURE_SIMD}},
	{"c64x+", {gen = .C64x, num_regs = 32, features = C6X_FEATURE_SIMD}},
	{"c64xp", {gen = .C64x, num_regs = 32, features = C6X_FEATURE_SIMD}},
	{"c64x_plus", {gen = .C64x, num_regs = 32, features = C6X_FEATURE_SIMD}},
	{"c674x", {gen = .C674x, num_regs = 32, features = C6X_FEATURE_FP | C6X_FEATURE_SIMD}},
	{"c66x", {gen = .C66x, num_regs = 32, features = C6X_FEATURE_FP | C6X_FEATURE_SIMD}},
}

// The description of a CPU, or nil if it is no C6000.
@(export)
c6x_desc_from_cpu :: proc "c" (name: cstring) -> ^C6x_Architecture {
	if name == nil {
		return nil
	}
	for &cpu in CPUS {
		if util.rz_str_casecmp(name, cpu.name) == 0 {
			return &cpu.architecture
		}
	}
	return nil
}

// The mnemonic of an opcode, or nil if it is not recognised.
@(export)
c6x_ins_name :: proc "c" (id: C6x_Instruction_Id) -> cstring {
	return id > .Invalid && id < .Last ? c6x_mnemonic_names[id] : nil
}

// Every mnemonic the decoder can print, sorted. The caller frees the vector, but not
// its strings.
@(export)
c6x_mnemonics :: proc "c" () -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(nil)
	if result == nil {
		return nil
	}
	for name, id in c6x_mnemonic_names {
		// .fphead names the header word of a fetch packet, not an opcode
		if id != .Invalid && id != .Fphead && id != .Last {
			il_push_pointer(result, rawptr(name))
		}
	}
	return result
}

// Delay slots before a result is visible: an instruction issued n cycles later reads
// the old value of the destination for every n up to them. Only the destination is
// late; an address update or the link register of a call is visible to the next
// execute packet. The odd register of a pair can be a cycle later than the even one.
c6x_delay_slots :: proc "contextless" (insn: ^C6x_Instruction, is_odd: bool) -> u8 {
	if insn.id <= .Invalid || insn.id >= .Last {
		return 0
	}
	delay := c6x_delay_slots_of[insn.id]
	return is_odd ? delay.odd : delay.even
}

// Cycles of NOP which an instruction adds to its execute packet: NOP n takes n cycles,
// and BNOP, ADDKPC and CALLP issue NOPs after themselves, as does a protected load.
// Only one instruction of an execute packet may do so (SPRUFE8B 3.8.10), and a branch
// completing during the NOPs cuts them short.
@(export)
c6x_nop_cycles :: proc "c" (insn: ^C6x_Instruction) -> u8 {
	if !util.precondition(insn != nil) {
		return 0
	}
	if insn.protected_load {
		return 4
	}
	#partial switch insn.id {
	case .Nop:
		return insn.nops > 0 ? u8(max(insn.ops[0].v.imm.value - 1, 0)) : 0
	case .Bnop:
		return insn.nops >= 2 ? u8(insn.ops[1].v.imm.value) : 0
	case .Addkpc:
		return insn.nops >= 3 ? u8(insn.ops[2].v.imm.value) : 0
	case .Callp:
		return 5
	}
	return 0
}

// Set an opcode reserved. Nothing of it is known but its size and its parallel bit,
// its predicate and unit included.
@(private = "file")
set_reserved :: proc "contextless" (insn: ^C6x_Instruction) {
	c6x_set_name(insn, .Invalid, OP_TYPE_ILL)
	c6x_set_unit(insn, .None, .A)
	insn.is_fp = false
	insn.creg = 0
	insn.z = false
	insn.nops = 0
}

// Whether an operand names a register which the hardware cannot: a pair which starts
// at an odd one (dis6x lists the word as data), or one past the register file, which
// has sixteen per side on C62x and C67x.
@(private = "file")
has_bad_register :: proc "contextless" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction) -> bool {
	count := architecture.num_regs
	for &operand in insn.ops[:insn.nops] {
		#partial switch operand.kind {
		case .Reg, .Regpair, .Regquad:
			if operand.v.reg.odd || operand.v.reg.num >= count {
				return true
			}
		case .Mem:
			memory := &operand.v.mem
			if memory.base >= count || (c6x_is_register_offset(memory.mode) && memory.off_reg >= count) {
				return true
			}
		}
	}
	return false
}

// The word of the header, which ends the fetch packet. It is read from the image when
// the buffer stops short, so a slot decodes the same either way.
@(private = "file")
read_header :: proc "contextless" (image: C6x_Image, bytes: []u8, pc: u64) -> (header: u32, ok: bool) {
	offset := HEADER_OFFSET - int(pc - c6x_packet_base(pc))
	if offset + C6X_WORD_SIZE <= len(bytes) {
		return c6x_read_word(bytes[offset:], image.big_endian), true
	}
	word: [C6X_WORD_SIZE]u8
	if image.read == nil || !image.read(image.user, c6x_packet_base(pc) + HEADER_OFFSET, &word[0], len(word)) {
		return 0, false
	}
	return c6x_read_word(word[:], image.big_endian), true
}

// The opcode of a compact slot. A word holds the same value in either byte order, and
// its less significant half is its first compact slot (SPRUFE8B Table 3-16).
// Big-endian memory puts that half at the higher address, so there the bytes of a slot
// are those of the other half word: past the slot for the first one, before it for the
// second, where only the image reaches.
@(private = "file")
read_compact :: proc "contextless" (image: C6x_Image, bytes: []u8, pc: u64) -> (opcode: u16, ok: bool) {
	if !image.big_endian {
		return u16(bytes[0]) | u16(bytes[1]) << 8, true
	}
	half: [C6X_COMPACT_SIZE]u8
	if pc & 2 == 0 && len(bytes) >= C6X_WORD_SIZE {
		half = {bytes[2], bytes[3]}
	} else if image.read == nil || !image.read(image.user, pc ~ 2, &half[0], len(half)) {
		return 0, false
	}
	return u16(half[0]) << 8 | u16(half[1]), true
}

// The iteration interval of the SPLOOP, SPLOOPD or SPLOOPW which opens the loop that a
// SPKERNEL at pc closes: the nearest one before it, unless another SPKERNEL comes
// first. 0 when none can be read within reach.
@(private = "file")
find_loop_interval :: proc "contextless" (architecture: ^C6x_Architecture, image: C6x_Image, pc: u64) -> u8 {
	// The body runs at most 48 cycles (SPRUFE8B 7.7), each one execute packet of up to
	// eight words, and those span 56 fetch packets, the one of the SPLOOP included,
	// even with headers.
	REACH :: 56
	base := c6x_packet_base(pc)
	for _ in 0 ..< REACH {
		bytes: [C6X_FETCH_PACKET_SIZE]u8
		if !image.read(image.user, base, &bytes[0], len(bytes)) {
			return 0
		}
		slots: [C6X_FETCH_PACKET_SLOTS]C6x_Slot = ---
		count := c6x_fetch_packet_slots(&bytes, base, image.big_endian, &slots)
		#reverse for slot in slots[:count] {
			if slot.header || slot.addr >= pc {
				continue
			}
			insn := C6x_Instruction {
				word = slot.opcode,
			}
			if slot.size == C6X_COMPACT_SIZE {
				c6x_decode_compact_loop(&insn, u16(slot.opcode))
			} else {
				c6x_decode_without_unit(architecture, &insn)
			}
			#partial switch insn.id {
			case .Sploop, .Sploopd, .Sploopw:
				return u8(insn.ops[0].v.imm.value)
			case .Spkernel, .Spkernelr:
				return 0
			}
		}
		if base < C6X_FETCH_PACKET_SIZE {
			return 0
		}
		base -= C6X_FETCH_PACKET_SIZE
	}
	return 0
}

// Split the field of a SPKERNEL, which holds the stage from its top bit down, lowest
// stage bit first, and the cycle in as many low bits as the iteration interval needs
// (SPRUFE8B Table 3-29).
@(private = "file")
split_stage_cycle :: proc "contextless" (field, interval: u8) -> (stage, cycle: u8) {
	cycle_bits: uint
	for 1 << cycle_bits < u32(interval) {
		cycle_bits += 1
	}
	for i in 0 ..< 6 - cycle_bits {
		stage |= ((field >> (5 - i)) & 1) << i
	}
	return stage, field & (1 << cycle_bits - 1)
}

// Split the operand of a SPKERNEL once the interval of its loop is known. Without it
// the field stays whole, as dis6x prints it.
@(private = "file")
split_kernel_operand :: proc "contextless" (
	architecture: ^C6x_Architecture,
	insn: ^C6x_Instruction,
	image: C6x_Image,
	pc: u64,
) {
	interval := image.read != nil ? find_loop_interval(architecture, image, pc) : 0
	if interval == 0 {
		return
	}
	stage, cycle := split_stage_cycle(u8(insn.ops[0].v.imm.value), interval)
	c6x_set_operands(insn, c6x_immediate(i64(stage), decimal = true), c6x_immediate(i64(cycle), decimal = true))
}

// The cycles of the epilog of a loop with an iteration interval before the code after
// the loop issues, fstg * ii + fcyc (SPRUFE8B 7.9.4), whether the decoder could split
// the operand of its SPKERNEL or not.
c6x_spkernel_delay :: proc "contextless" (insn: ^C6x_Instruction, interval: u8) -> u32 {
	if !util.precondition(insn.id == .Spkernel && interval != 0) {
		return 0
	}
	stage, cycle: u8
	if insn.nops >= 2 {
		stage = u8(insn.ops[0].v.imm.value)
		cycle = u8(insn.ops[1].v.imm.value)
	} else {
		stage, cycle = split_stage_cycle(u8(insn.ops[0].v.imm.value), interval)
	}
	return u32(stage) * u32(interval) + u32(cycle)
}

@(private = "file")
decode_word :: proc "contextless" (
	architecture: ^C6x_Architecture,
	insn: ^C6x_Instruction,
	image: C6x_Image,
	bytes: []u8,
	pc: u64,
) {
	A0 :: 6 // a predicate from C64x on
	RESERVED :: 7 // (SPRUFE8B Table 3-9) where the word is no header
	insn.word = c6x_read_word(bytes, image.big_endian)
	insn.size = C6X_WORD_SIZE
	// The position decides about a header as much as the tag: an ordinary instruction
	// whose top bits happen to be the tag is none.
	if c6x_is_compact_header(insn.word) && pc - c6x_packet_base(pc) == HEADER_OFFSET {
		insn.is_header = true
		c6x_set_name(insn, .Fphead, OP_TYPE_NULL)
		return
	}
	word := C6x_Word(insn.word)
	insn.parallel = word.parallel
	insn.creg = word.predicate
	insn.z = word.negated
	if word.predicate == RESERVED || (word.predicate == A0 && architecture.num_regs == 16) {
		set_reserved(insn)
		return
	}
	if c6x_decode_without_unit(architecture, insn) {
		if insn.id == .Spkernel {
			split_kernel_operand(architecture, insn, image, pc)
		}
		return
	}
	if !c6x_decode_unit(architecture, insn) || has_bad_register(architecture, insn) {
		set_reserved(insn)
	}
}

// Decode the instruction at pc. A CPU with compact instructions has a header in the
// last word of a compact fetch packet (SPRUFE8B 3.10): its layout field marks which of
// the other words hold two 16-bit opcodes, whose parallel bits it has too.
//
// The buffer starts at pc. The reader, which may be nil, serves what the buffer lacks:
// the header past its end, in big endian the half word before a second compact slot,
// and the SPLOOP whose iteration interval splits the operand of a SPKERNEL.
//
// Returns true if an instruction slot was consumed, 4 bytes or the 2 of a compact one,
// even when it is not recognised, in which case the mnemonic is nil.
@(export)
c6x_decode :: proc "c" (
	architecture: ^C6x_Architecture,
	buffer: [^]u8,
	length: c.int,
	pc: u64,
	big_endian: c.bool,
	read: C6x_Read,
	user: rawptr,
	insn: ^C6x_Instruction,
) -> c.bool {
	if !util.precondition(architecture != nil && buffer != nil && insn != nil) {
		return false
	}
	if length < C6X_COMPACT_SIZE {
		return false
	}
	insn^ = {}
	image := C6x_Image{read, user, big_endian}
	bytes := buffer[:length]
	offset := uint(pc - c6x_packet_base(pc))
	is_protected: bool
	if c6x_has(architecture, .Simd) && offset < HEADER_OFFSET {
		word, is_known := read_header(image, bytes, pc)
		if is_known && c6x_is_compact_header(word) {
			header := C6x_Packet_Header(word)
			// The scale of a branch depends on the packet even for a slot which the
			// header does not split, and so does the protection of a load.
			insn.compact_packet = true
			is_protected = header.protected
			if (header.layout >> (offset / C6X_WORD_SIZE)) & 1 != 0 {
				insn.parallel = (header.parallel >> (offset / C6X_COMPACT_SIZE)) & 1 != 0
				insn.size = C6X_COMPACT_SIZE
				if opcode, ok := read_compact(image, bytes, pc); ok {
					insn.word = u32(opcode)
					c6x_decode_compact(insn, opcode, header)
				}
				if insn.id == .Invalid {
					set_reserved(insn)
				}
				insn.protected_load = is_protected && insn.op_type == OP_TYPE_LOAD
				if insn.id == .Spkernel {
					split_kernel_operand(architecture, insn, image, pc)
				}
				return true
			}
		} else if !is_known && offset & 2 != 0 {
			// 32-bit opcodes are word aligned, so a half word can only be a compact slot,
			// and one cannot be decoded without its header
			opcode, _ := read_compact(image, bytes, pc)
			insn.word = u32(opcode)
			insn.size = C6X_COMPACT_SIZE
			insn.op_type = OP_TYPE_ILL
			return true
		}
	}
	if length < C6X_WORD_SIZE {
		return false
	}
	decode_word(architecture, insn, image, bytes, pc)
	insn.protected_load = is_protected && insn.op_type == OP_TYPE_LOAD
	return true
}
