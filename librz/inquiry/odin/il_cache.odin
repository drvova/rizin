// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts blocks of instructions to RzIL and keeps them.
package rz_inquiry

import "core:c"
import util "rz:util/odin"

// Instructions of the word size of the architecture which are read at once.
@(private = "file")
WORDS_PER_READ :: 16

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_plugin_current :: proc(analysis: ^Analysis) -> ^Analysis_Plugin ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, length: u64, mask: Analysis_Op_Mask) -> c.int ---
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_io_map_get :: proc(io: ^IO, addr: u64) -> ^IO_Map ---
	rz_io_nread_at :: proc(io: ^IO, addr: u64, output: [^]u8, length: c.size_t) -> c.int ---
	rz_il_op_effect_stringify :: proc(effect: ^Effect, output: ^util.String_Buffer, pretty: c.bool) ---
	rz_il_op_effect_free :: proc(effect: ^Effect) ---
	rz_il_op_new_nop :: proc() -> ^Effect ---
	rz_il_op_new_seq :: proc(x, y: ^Effect) -> ^Effect ---
}

// Mirrors RzILCacheConfig.
IL_Cache_Option :: enum {
	// Replace instructions that can't be lifted by a nop.
	Nop_Unlifted,
	// Log lifted blocks.
	Trace,
}
IL_Cache_Options :: distinct bit_set[IL_Cache_Option;c.uint]

// Opaque in C.
IL_Cache :: struct {
	analysis: ^Analysis,
	io:       ^IO,
	options:  IL_Cache_Options,
	// Owned ^IL_Block by address
	blocks:   ^util.HtUP,
}

block_packets :: #force_inline proc "contextless" (block: ^IL_Block) -> []^Instruction_Packet {
	return ([^]^Instruction_Packet)(block.packets.v.a)[:block.packets.v.len]
}

// Returns a description for the caller to free.
@(export)
rz_il_cache_block_str :: proc "c" (block: ^IL_Block) -> [^]u8 {
	if !util.precondition(block != nil) {
		return nil
	}
	output: util.String_Buffer
	util.rz_strbuf_init(&output)
	util.rz_strbuf_appendf(&output, "[0x%llx, 0x%llx)\n", block.addr, block.addr + u64(block.size))
	for packet in block_packets(block) {
		util.rz_strbuf_appendf(&output, "(sz = 0x%llx) ", u64(packet.size))
		rz_il_op_effect_stringify(packet.effect, &output, false)
		util.rz_strbuf_append(&output, "\n")
	}
	return util.rz_strbuf_drain_nofree(&output)
}

@(private = "file")
free_packet :: proc "c" (pointer: rawptr) {
	packet := (^Instruction_Packet)(pointer)
	if packet == nil {
		return
	}
	rz_il_op_effect_free(packet.effect)
	util.free(packet)
}

@(private = "file")
free_block :: proc "c" (pointer: rawptr) {
	block := (^IL_Block)(pointer)
	if block == nil {
		return
	}
	util.rz_pvector_free(block.packets)
	util.free(block)
}

@(private = "file")
is_not_only_fallthrough :: proc "contextless" (effect: ^Effect, fallthrough_addr: u64) -> bool {
	#partial switch effect.code {
	case .Jmp:
		destination := effect.op.jmp.destination
		return destination.code != .Bitv || util.rz_bv_to_ut64(destination.op.bitv.value) != fallthrough_addr
	case .Goto:
		return true
	case .Seq:
		// The type checker does not allow a control effect in x.
		return is_not_only_fallthrough(effect.op.seq.y, fallthrough_addr)
	case .Blk:
		return is_not_only_fallthrough(effect.op.blk.control_effect, fallthrough_addr)
	case .Branch:
		return(
			is_not_only_fallthrough(effect.op.branch.true_effect, fallthrough_addr) ||
			is_not_only_fallthrough(effect.op.branch.false_effect, fallthrough_addr) \
		)
	}
	return false
}

// Adds instructions to the empty block until the first control flow and its
// delay slots. Returns false if an instruction is missing.
@(private = "file")
lift_packets :: proc "contextless" (cache: ^IL_Cache, block: ^IL_Block, buffer: []u8) -> bool {
	op: Analysis_Op
	rz_analysis_op_init(&op)
	defer rz_analysis_op_fini(&op)

	// The plugin of sparc reorders delay slots itself through stateful hacks.
	reorder_delay := util.strcmp(rz_analysis_plugin_current(cache.analysis).arch, "sparc") != 0
	addr := block.addr
	packet: ^Instruction_Packet
	delayed: ^Effect
	defer rz_il_op_effect_free(delayed)
	has_control_flow := false
	delay := u32(0)
	for !has_control_flow || delay != 0 {
		// rz_io_read_at_mapped() would fail at the end of a mapped region,
		// this reads less bytes.
		if rz_io_nread_at(cache.io, addr, raw_data(buffer), len(buffer)) <= 0 {
			return false
		}
		if rz_analysis_op(cache.analysis, &op, addr, raw_data(buffer), u64(len(buffer)), {.Il, .Insn_Pkt}) <= 0 {
			when BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "Failed to decode IL op\n")
			}
			return false
		}
		effect := op.il_op
		op.il_op = nil
		size := u64(op.size)
		if effect != nil {
			has_control_flow ||= is_not_only_fallthrough(effect, addr + size)
		} else if .Nop_Unlifted in cache.options {
			effect = rz_il_op_new_nop()
		} else {
			return false
		}
		block.size += c.size_t(size)

		if delay != 0 {
			// Run the delay slots before the jump. Their semantics are more
			// complex, but this is the best approximation until RzArch.
			delayed = rz_il_op_new_seq(delayed, effect) if delayed != nil else effect
			packet.size += c.size_t(size)
			delay -= 1
			if delay == 0 {
				if reorder_delay {
					packet.effect = rz_il_op_new_seq(delayed, packet.effect)
				} else {
					packet.effect = rz_il_op_new_seq(packet.effect, delayed)
				}
				delayed = nil
			}
		} else {
			packet = (^Instruction_Packet)(util.calloc(1, size_of(Instruction_Packet)))
			if packet == nil {
				rz_il_op_effect_free(effect)
				return false
			}
			packet^ = {effect, c.size_t(size)}
			util.rz_vector_push(&block.packets.v, &packet)
			if op.delay > 0 && has_control_flow {
				delay = u32(op.delay)
			}
		}

		addr += size
		rz_analysis_op_fini(&op)
		// Bytes that can't be read are 0 for the next instruction.
		for &byte in buffer {
			byte = 0
		}
	}
	return true
}

@(private = "file")
lift_block :: proc "contextless" (cache: ^IL_Cache, addr: u64) -> ^IL_Block {
	io_map := rz_io_map_get(cache.io, addr)
	if io_map == nil || io_map.perm & PERM_X == 0 {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "Tried to get effect from non exectuable region.'n'")
		}
		return nil
	}
	size := int(rz_analysis_plugin_current(cache.analysis).bits / 8) * WORDS_PER_READ
	buffer := ([^]u8)(util.calloc(uint(max(size, 0)), 1))
	defer util.free(buffer)
	block := (^IL_Block)(util.calloc(1, size_of(IL_Block)))
	if size <= 0 || buffer == nil || block == nil {
		util.warn_if_reached()
		util.free(block)
		return nil
	}
	block.addr = addr
	block.packets = util.rz_pvector_new(free_packet)
	if block.packets == nil {
		util.warn_if_reached()
		util.free(block)
		return nil
	}
	if !lift_packets(cache, block, buffer[:size]) {
		free_block(block)
		return nil
	}
	if .Trace in cache.options {
		description := rz_il_cache_block_str(block)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Lifted IL Block: %s\n",
			cstring(description) if description != nil else "(null)",
		)
		util.free(description)
	}
	return block
}

// Returns the block that starts at the address, which is lifted if it is not
// in the cache, or nil. The cache keeps the block.
@(export)
rz_il_cache_lift_il_block :: proc "c" (cache: ^IL_Cache, addr: u64) -> ^IL_Block {
	if !util.precondition(cache != nil && rz_analysis_plugin_current(cache.analysis) != nil && cache.io != nil) {
		return nil
	}
	block := (^IL_Block)(util.ht_up_find(cache.blocks, addr, nil))
	if block != nil {
		return block
	}
	block = lift_block(cache, addr)
	if block == nil {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "ILCache: Failed to lift block at 0x%llx\n", addr)
		}
		return nil
	}
	util.ht_up_insert(cache.blocks, addr, block)
	return block
}

@(export)
rz_il_cache_free :: proc "c" (cache: ^IL_Cache) {
	if cache == nil {
		return
	}
	util.ht_up_free(cache.blocks)
	util.free(cache)
}

// The cache borrows analysis and io.
@(export)
rz_il_cache_new :: proc "c" (analysis: ^Analysis, io: ^IO, options: IL_Cache_Options) -> ^IL_Cache {
	if !util.precondition(analysis != nil && io != nil) {
		return nil
	}
	cache := (^IL_Cache)(util.calloc(1, size_of(IL_Cache)))
	if cache == nil {
		util.warn_if_reached()
		return nil
	}
	cache^ = {
		analysis = analysis,
		io       = io,
		options  = options,
		blocks   = util.ht_up_new(nil, free_block),
	}
	if cache.blocks == nil {
		util.warn_if_reached()
		util.free(cache)
		return nil
	}
	return cache
}
