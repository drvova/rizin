// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembler plugin of the TMS320 DSPs. Their families have different instruction
// sets, each with a decoder of its own.
package rz_arch

import "core:c"
import util "rz:util/odin"

Tms320_Cpu :: enum u8 {
	Unknown,
	C2x,
	C5x,
	C54x,
	C55x,
	C55xplus,
	C28x,
	C6x, // the C6000 with all of its members
}

// The parallel instructions of the C6000: whether the last instruction runs in parallel
// with the next one, and what its execute packet has masked.
Tms320_Parallel_State :: struct {
	previous_end: u64, // the address behind the last instruction
	is_parallel:  c.bool,
	masks:        u8, // see c6x_unit_bit()
}

@(private = "file")
Context :: struct {
	parallel:         Tms320_Parallel_State,
	// The last instruction of the C6000 and the bytes which came with it
	previous_address: u64,
	previous_bytes:   [C6X_WORD_SIZE]u8,
	previous_length:  u8,
	// The index of the C28x, which is made for its first instruction
	c28x_index:       rawptr,
}

@(private = "file")
Cpu_Name :: struct {
	name: cstring,
	cpu:  Tms320_Cpu,
}

@(rodata, private = "file")
CPU_NAMES := [?]Cpu_Name {
	{"c2x", .C2x},
	{"c5x", .C5x},
	{"c54x", .C54x},
	{"c55x", .C55x},
	{"c55x+", .C55xplus},
	{"c28x", .C28x},
}

// The family with the given name, which can be nil. The case does not matter.
tms320_cpu :: proc "contextless" (name: cstring) -> Tms320_Cpu {
	if name == nil {
		return .Unknown
	}
	for entry in CPU_NAMES {
		if util.rz_str_casecmp(name, entry.name) == 0 {
			return entry.cpu
		}
	}
	return .C6x if c6x_desc_from_cpu(name) != nil else .Unknown
}

// The start of a core, which RzAsm knows only as a pointer.
@(private = "file")
Core_Start :: struct {
	rasm:                 rawptr,
	pointer_alignment_i:  u8,
	analysis:             ^Analysis,
	pointer_alignment_ii: u8,
}

// Read code around an instruction of the C6000. A compact instruction needs the header
// at the end of its fetch packet, which callers often do not hand over, and the second
// one in a big endian word needs the half word in front of it. The bytes of the last
// instruction come first, because they are not always those of the image: rz-asm has
// none. The analysis of the core reads the others.
@(private = "file")
read_image :: proc "c" (user: rawptr, address: u64, output: [^]u8, length: c.size_t) -> c.bool {
	a := (^Asm)(user)
	state := (^Context)(a.plugin_data)
	offset := address - state.previous_address
	if offset < u64(state.previous_length) && u64(length) <= u64(state.previous_length) - offset {
		copy(output[:length], state.previous_bytes[offset:])
		return true
	}
	if a.core == nil {
		return false
	}
	analysis := (^Core_Start)(a.core).analysis
	return analysis != nil && analysis.iob.read_at != nil && analysis.iob.read_at(analysis.iob.io, address, output, length)
}

// The text of an instruction of the C6000, which the caller frees, and its size.
@(private = "file")
disassemble_c6x :: proc "contextless" (a: ^Asm, data: [^]u8, length: c.int) -> (text: cstring, size: c.int) {
	state := (^Context)(a.plugin_data)
	parallel := &state.parallel
	architecture := c6x_desc_from_cpu(a.cpu)
	big_endian := a.big_endian != 0
	instruction: C6x_Instruction
	is_valid := c6x_decode(architecture, data, length, a.pc, big_endian, read_image, a, &instruction)
	state.previous_address = a.pc
	state.previous_length = u8(clamp(length, 0, C6X_WORD_SIZE))
	copy(state.previous_bytes[:], data[:state.previous_length])
	// An unknown word has the size of an instruction.
	if !is_valid {
		return nil, C6X_WORD_SIZE
	}
	if a.pc != parallel.previous_end && !instruction.is_header {
		// The last instruction was elsewhere, so that only the image can tell whether this
		// one continues an execute packet.
		continues: c.bool
		masks: u8
		if c6x_continues_packet(read_image, a, a.pc, big_endian, &continues) &&
		   continues &&
		   c6x_packet_masks(architecture, read_image, a, a.pc, big_endian, &masks) {
			parallel^ = {
				previous_end = a.pc,
				is_parallel  = true,
				masks        = masks,
			}
		}
	}
	c6x_mark_parallel(&instruction, a.pc, &parallel.previous_end, &parallel.is_parallel, &parallel.masks)
	text = c6x_format(architecture, &instruction, a.pc)
	return text, c.int(instruction.size) if text != nil else C6X_WORD_SIZE
}

@(private = "file")
disassemble_c28x :: proc "contextless" (a: ^Asm, data: [^]u8, length: c.int) -> (text: cstring, size: c.int) {
	state := (^Context)(a.plugin_data)
	if state.c28x_index == nil {
		state.c28x_index = c28x_index_new()
	}
	instruction: C28x_Instruction
	if state.c28x_index != nil && c28x_decode(state.c28x_index, data, length, a.pc, &instruction) {
		if text = c28x_format(&instruction, a.pc); text != nil {
			return text, c.int(instruction.size)
		}
	}
	return nil, 2
}

// The other families, whose decoders return the same type of instruction.
@(private = "file")
disassemble_c5000 :: proc "contextless" (cpu: Tms320_Cpu, data: [^]u8, length: c.int) -> (text: cstring, size: c.int) {
	code := data[:max(length, 0)]
	family: ^C55_Family
	instruction: C55_Instruction
	is_valid: bool
	#partial switch cpu {
	case .C2x:
		family = &C2X_FAMILY
		is_valid = c2x_decode(code, &instruction)
	case .C5x:
		family = &C5X_FAMILY
		is_valid = c5x_decode(code, &instruction)
	case .C54x:
		family = &C54X_FAMILY
		is_valid = c54x_decode(code, &instruction)
	case:
		family = &c55x_arch_desc if cpu == .C55x else &c55plus_arch_desc
		is_valid = bool(c55_decode(family, data, length, &instruction))
	}
	if is_valid {
		if text = cstring(c55_format(family, &instruction)); text != nil {
			return text, c.int(instruction.size)
		}
	}
	return nil, 1
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	text: cstring
	switch cpu := tms320_cpu(a.cpu); cpu {
	case .Unknown:
		rz_asm_op_set_asm(op, "unknown asm.cpu")
		op.size = -1
		return op.size
	case .C6x:
		text, op.size = disassemble_c6x(a, data, length)
	case .C28x:
		text, op.size = disassemble_c28x(a, data, length)
	case .C2x, .C5x, .C54x, .C55x, .C55xplus:
		text, op.size = disassemble_c5000(cpu, data, length)
	}
	rz_asm_op_set_asm(op, text if text != nil else "invalid")
	util.free(rawptr(text))
	return op.size
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	state := util.calloc(1, size_of(Context))
	if state == nil {
		return false
	}
	user^ = state
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	if !util.precondition(user != nil) {
		return false
	}
	c28x_index_free((^Context)(user).c28x_index)
	util.free(user)
	return true
}

@(private = "file")
list_mnemonics :: proc "contextless" (mnemonics: []cstring, json: bool) -> cstring {
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	if json {
		util.rz_strbuf_append(&buffer, "[")
	}
	for mnemonic, i in mnemonics {
		if json {
			util.rz_strbuf_appendf(&buffer, "%s\"%s\"", cstring("," if i > 0 else ""), mnemonic)
		} else {
			util.rz_strbuf_appendf(&buffer, "%s\n", mnemonic)
		}
	}
	if json {
		util.rz_strbuf_append(&buffer, "]\n")
	}
	return cstring(util.rz_strbuf_drain_nofree(&buffer))
}

// All mnemonics of the C6000 or the C28x, or the one with the given number. The others
// have no list. The caller frees the text.
@(private = "file")
get_mnemonics :: proc "c" (a: ^Asm, id: c.int, json: c.bool) -> cstring {
	cpu := tms320_cpu(a.cpu)
	names: ^util.Pointer_Vector
	#partial switch cpu {
	case .C6x:
		names = c6x_mnemonics()
	case .C28x:
		names = c28x_mnemonics()
	}
	if names == nil {
		return nil
	}
	defer util.rz_pvector_free(names)
	mnemonics := ([^]cstring)(names.v.a)[:names.v.len]
	if id < 0 {
		return list_mnemonics(mnemonics, bool(json))
	}
	// The numbers are those in Analysis_Op.id. The first one of the C28x is one.
	mnemonic: cstring
	if cpu == .C6x {
		mnemonic = c6x_ins_name(C6x_Instruction_Id(id))
	} else if id > 0 && int(id) <= len(mnemonics) {
		mnemonic = mnemonics[id - 1]
	}
	if mnemonic == nil {
		return nil
	}
	return util.rz_str_newf("[\"%s\"]\n", mnemonic) if json else util.rz_str_dup(mnemonic)
}

@(private = "file")
Cpu_Description :: struct {
	name, description: cstring,
}

// The last element ends the list. It is {} because an array with a nil among its
// constants is not a constant.
@(rodata, private = "file")
CPU_DESCRIPTIONS := [?]Cpu_Description {
	{"c54x", "Texas Instruments TMS320C54x DSP family"},
	{"c2x", "Texas Instruments TMS320C2x legacy fixed-point DSP family"},
	{"c5x", "Texas Instruments TMS320C5x fixed-point DSP family (C2x-compatible superset)"},
	{"c28x", "Texas Instruments TMS320C28x fixed-point DSP family (C2000)"},
	{"c55x", "Texas Instruments TMS320C55x DSP family"},
	{"c55x+", "Texas Instruments TMS320C55x+ DSP family"},
	{"c62x", "Texas Instruments TMS320C62x fixed-point VLIW DSP family"},
	{"c64x", "Texas Instruments TMS320C64x/C64x+ fixed-point VLIW DSP family"},
	{"c67x", "Texas Instruments TMS320C67x/C67x+ floating-point VLIW DSP family"},
	{"c674x", "Texas Instruments TMS320C674x unified fixed/floating-point DSP family"},
	{"c66x", "Texas Instruments TMS320C66x VLIW DSP family"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &CPU_DESCRIPTIONS[0].name
}

@(export)
rz_asm_plugin_tms320: Asm_Plugin = {
	name         = "tms320",
	arch         = "tms320",
	cpus         = "c54x,c55x,c55x+,c2x,c5x,c28x,c62x,c64x,c67x,c674x,c66x",
	desc         = "Texas Instruments TMS320 DSP family (c54x,c55x,c55x+,c2x,c5x,c28x,c6x) disassembler",
	license      = "LGPL3",
	bits         = 16 | 32,
	endian       = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	init         = init,
	fini         = fini,
	disassemble  = disassemble,
	mnemonics    = get_mnemonics,
	get_cpu_desc = describe_cpus,
}
