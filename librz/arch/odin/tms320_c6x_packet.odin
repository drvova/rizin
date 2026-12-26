// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Rebuilding execute packets.
//
// The C6000 issues an execute packet per cycle, so the semantics of a single
// instruction are only defined relative to the packet it belongs to: every
// instruction in a packet reads the register file and memory as they stood at the
// start of the packet, and writes become visible a per-instruction number of
// cycles later.
//
// Packet boundaries come from the parallel bit, but where that bit lives depends
// on the fetch packet. A fetch packet is eight words; when its last word is a
// compact header the other seven words may hold two 16-bit opcodes each, and the
// parallel bits of those sit in the header rather than in the opcodes.
//
// Fetch packets are 32-byte aligned, so a packet is rebuilt by reading whole fetch
// packets. Decoding backwards from an arbitrary address cannot work, since landing
// mid-word in a compact packet gives a different instruction stream.
package rz_arch

import "core:c"
import "core:encoding/endian"
import util "rz:util/odin"

// Mirrors C6xReadFn. Reads bytes of the image, and returns false unless the whole
// request was satisfied, so a caller can tell a short read from zeroes.
C6x_Read :: proc "c" (user: rawptr, addr: u64, output: [^]u8, length: c.size_t) -> c.bool

// The code around an instruction.
C6x_Image :: struct {
	read:       C6x_Read, // may be nil
	user:       rawptr,
	big_endian: bool,
}

// The header word of a compact fetch packet (SPRUFE8B 3.10.2).
C6x_Packet_Header :: bit_field u32 {
	parallel:       u16  | 14, // the parallel bit of each slot
	saturate:       bool | 1, // the arithmetic and multiplies of compact opcodes saturate
	branches:       bool | 1, // the compact .S opcodes are branches
	data_size:      u8   | 3, // of compact loads and stores
	high_registers: bool | 1, // the compact opcodes name A16-A31 and B16-B31
	protected:      bool | 1, // a compact load is followed by four NOP cycles
	layout:         u8   | 7, // which words hold two 16-bit opcodes
	tag:            u8   | 4,
}

@(private = "file")
HEADER_TAG :: 0xe

c6x_is_compact_header :: #force_inline proc "contextless" (word: u32) -> bool {
	return C6x_Packet_Header(word).tag == HEADER_TAG
}

// The base address of the fetch packet at pc. Branch displacements are relative to
// it (PCE1), not to the instruction itself.
c6x_packet_base :: #force_inline proc "contextless" (pc: u64) -> u64 {
	return pc &~ (C6X_FETCH_PACKET_SIZE - 1)
}

c6x_read_word :: proc "contextless" (bytes: []u8, big_endian: bool) -> u32 {
	word, _ := endian.get_u32(bytes, big_endian ? .Big : .Little)
	return word
}

// Expand the 32 bytes of a fetch packet into its instruction slots, in address
// order. Returns how many there are.
c6x_fetch_packet_slots :: proc "contextless" (
	fetch_packet: ^[C6X_FETCH_PACKET_SIZE]u8,
	base: u64,
	big_endian: bool,
	output: ^[C6X_FETCH_PACKET_SLOTS]C6x_Slot,
) -> int {
	words: [8]u32
	for &word, i in words {
		word = c6x_read_word(fetch_packet[i * C6X_WORD_SIZE:], big_endian)
	}
	is_compact := c6x_is_compact_header(words[7])
	header := is_compact ? C6x_Packet_Header(words[7]) : {}
	count := 0
	for word, i in words {
		addr := base + u64(i) * C6X_WORD_SIZE
		if (header.layout >> uint(i)) & 1 == 0 {
			// a 32-bit opcode keeps its own parallel bit, the one of the header for
			// its word being zero (SPRUFE8B 3.10.2.3)
			is_header := is_compact && i == 7
			output[count] = {
				addr     = addr,
				size     = C6X_WORD_SIZE,
				opcode   = word,
				parallel = !is_header && word & 1 != 0,
				header   = is_header,
			}
			count += 1
			continue
		}
		// the less significant half comes first in either byte order (SPRUFE8B
		// Table 3-16), wherever big-endian memory puts it
		for half in 0 ..< 2 {
			output[count] = {
				addr     = addr + u64(half) * C6X_COMPACT_SIZE,
				size     = C6X_COMPACT_SIZE,
				opcode   = (word >> uint(16 * half)) & 0xffff,
				parallel = (header.parallel >> uint(2 * i + half)) & 1 != 0,
			}
			count += 1
		}
	}
	return count
}

@(private = "file")
Neighbourhood :: struct {
	slots: [3 * C6X_FETCH_PACKET_SLOTS]C6x_Slot,
	count: int,
}

// Add the slots of the fetch packet at the address, if it can be read.
@(private = "file")
add_fetch_packet :: proc "contextless" (around: ^Neighbourhood, read: C6x_Read, user: rawptr, base: u64, big_endian: bool) -> bool {
	bytes: [C6X_FETCH_PACKET_SIZE]u8
	if !read(user, base, &bytes[0], len(bytes)) {
		return false
	}
	output := (^[C6X_FETCH_PACKET_SLOTS]C6x_Slot)(&around.slots[around.count])
	around.count += c6x_fetch_packet_slots(&bytes, base, big_endian, output)
	return true
}

// Find the execute packet which has pc anywhere inside. Returns false if the
// image could not be read.
//
// An execute packet runs from a slot whose predecessor has its parallel bit clear
// up to and including the first slot whose own parallel bit is clear, passing over
// the header of a compact fetch packet, which is a packet of its own. It can run
// across the boundary of the fetch packet either way, so those on both sides are
// read where mapped.
@(export)
c6x_packet_at :: proc "c" (
	read: C6x_Read,
	user: rawptr,
	pc: u64,
	big_endian: c.bool,
	output: ^C6x_Packet,
) -> c.bool {
	if !util.precondition(read != nil && output != nil) {
		return false
	}
	around: Neighbourhood = ---
	around.count = 0
	base := c6x_packet_base(pc)
	if base >= C6X_FETCH_PACKET_SIZE {
		add_fetch_packet(&around, read, user, base - C6X_FETCH_PACKET_SIZE, big_endian)
	}
	at := around.count
	if !add_fetch_packet(&around, read, user, base, big_endian) {
		return false
	}
	add_fetch_packet(&around, read, user, base + C6X_FETCH_PACKET_SIZE, big_endian)
	slots := around.slots[:around.count]
	for at < len(slots) && !(slots[at].addr <= pc && pc < slots[at].addr + u64(slots[at].size)) {
		at += 1
	}
	if at == len(slots) {
		return false
	}
	if slots[at].header {
		output.slots[0] = slots[at]
		output.n = 1
		output.addr = slots[at].addr
		output.next = slots[at].addr + u64(slots[at].size)
		return true
	}
	// step back while the slot before, past a header, claims parallel execution
	start := at
	#reverse for slot, i in slots[:at] {
		if slot.header {
			continue
		}
		if !slot.parallel {
			break
		}
		start = i
	}
	last := start
	count := 0
	for slot, i in slots[start:] {
		if slot.header {
			continue
		}
		output.slots[count] = slot
		count += 1
		last = start + i
		if !slot.parallel || count == len(output.slots) {
			break
		}
	}
	output.n = uint(count)
	output.addr = output.slots[0].addr
	// the next execute packet starts past a header, which holds no instruction
	output.next = slots[last].addr + u64(slots[last].size)
	if last + 1 < len(slots) && slots[last + 1].header {
		output.next += C6X_WORD_SIZE
	}
	return true
}

// Whether the instruction at pc continues the execute packet before it, for which
// TI writes "||". Rebuilding the packet answers it for any address, a look-back
// only while disassembling forwards. Returns false if the image could not be read,
// leaving the result untouched.
@(export)
c6x_continues_packet :: proc "c" (read: C6x_Read, user: rawptr, pc: u64, big_endian: c.bool, result: ^c.bool) -> c.bool {
	if !util.precondition(result != nil) {
		return false
	}
	packet: C6x_Packet = ---
	if !c6x_packet_at(read, user, pc, big_endian, &packet) {
		return false
	}
	result^ = packet.addr != pc
	return true
}

@(private = "file")
is_unit_mask :: proc "contextless" (insn: ^C6x_Instruction) -> bool {
	return insn.id == .Spmask || insn.id == .Spmaskr
}

// The units which the SPMASK and SPMASKR instructions before pc in its execute
// packet name; the disassembler of TI marks an instruction of one of them with
// "^". Returns false if the image could not be read, leaving the result untouched.
@(export)
c6x_packet_masks :: proc "c" (
	architecture: ^C6x_Architecture,
	read: C6x_Read,
	user: rawptr,
	pc: u64,
	big_endian: c.bool,
	result: ^u8,
) -> c.bool {
	if !util.precondition(architecture != nil && result != nil) {
		return false
	}
	packet: C6x_Packet = ---
	if !c6x_packet_at(read, user, pc, big_endian, &packet) {
		return false
	}
	units: u8
	for slot in packet.slots[:packet.n] {
		if slot.addr >= pc {
			break
		}
		if slot.header {
			continue
		}
		bytes: [C6X_WORD_SIZE]u8
		if !read(user, slot.addr, &bytes[0], c.size_t(slot.size)) {
			return false
		}
		insn: C6x_Instruction = ---
		if c6x_decode(architecture, &bytes[0], c.int(slot.size), slot.addr, big_endian, read, user, &insn) &&
		   is_unit_mask(&insn) {
			units |= insn.ops[0].v.units
		}
	}
	result^ = units
	return true
}

// The bit of the unit of an instruction in an SPMASK unit bitmap, or max(u8)
// without a functional unit.
@(export)
c6x_unit_bit :: proc "c" (insn: ^C6x_Instruction) -> u8 {
	side := u8(insn.unit_side) & 1
	switch insn.unit {
	case .L:
		return side
	case .S:
		return 2 + side
	case .D:
		return 4 + side
	case .M:
		return 6 + side
	case .None:
	}
	return max(u8)
}

// Flag whether an instruction continues the previous execute packet, and whether
// an SPMASK before it there masks its unit. The address just past the last
// instruction, its parallel bit and the units the SPMASKs of its packet named
// carry that look-back across calls; all are updated for the next call.
@(export)
c6x_mark_parallel :: proc "c" (
	insn: ^C6x_Instruction,
	addr: u64,
	previous_end: ^u64,
	previous_parallel: ^c.bool,
	masks: ^u8,
) {
	if insn.is_header {
		// a header occupies a word but is no part of any execute packet: pass the
		// parallel state through unchanged so a packet can span it
		insn.cont = false
		insn.masked = false
		previous_end^ = addr + u64(insn.size)
		return
	}
	// only a word landing exactly after the previous one continues its packet; a
	// gap (random-access disassembly, region restart) starts fresh
	insn.cont = addr == previous_end^ && previous_parallel^
	if !insn.cont {
		masks^ = 0
	}
	bit := c6x_unit_bit(insn)
	insn.masked = bit != max(u8) && (masks^ >> bit) & 1 != 0
	if is_unit_mask(insn) {
		masks^ |= insn.ops[0].v.units
	}
	previous_end^ = addr + u64(insn.size)
	previous_parallel^ = insn.parallel
}
