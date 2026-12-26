// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The packets of Hexagon. What an instruction means and how it is printed depends
// on the other instructions of its packet, so the last packets are kept in the
// state of the plugin, and the code around an instruction is decoded with it.
package rz_arch

import "core:encoding/endian"
import io "rz:io/odin"
import util "rz:util/odin"

// Where the code around the instruction to decode is read from.
Hexagon_Code :: struct {
	// Starts at the address. The bytes do not need to be in the IO, as for the command pad.
	data:    []u8,
	address: u64,
	// Has the other bytes. nil if there is no IO.
	iob:     ^io.Io_Bind,
}

// The value of an immext, for the instruction at an address.
Hexagon_Extender :: struct {
	address, value: u32,
}

// The parse bits, bits 15:14 of an instruction.
@(private = "file")
Parse :: enum u8 {
	Duplex, // always the last of a packet
	Not_End,
	Loop_End, // in the first two instructions, otherwise the same as Not_End
	End,
}

@(private = "file")
PACKET_SIZE :: 4

// Extenders of instructions that are never decoded stay in the list.
@(private = "file")
MAX_EXTENDERS :: 512

// How a packet is printed. The prefixes have 4 columns.
@(private = "file")
Markers :: struct {
	single, first, middle, last: string,
	end:                         string,
	loop0, loop1, loop01:        string,
}

@(rodata, private = "file")
MARKERS_ASCII := Markers {
	single = "[   ",
	first  = "/   ",
	middle = "|   ",
	last   = "\\   ",
	loop0  = "     < endloop0",
	loop1  = "     < endloop1",
	loop01 = "     < endloop01",
}

@(rodata, private = "file")
MARKERS_UTF8 := Markers {
	single = "[   ",
	first  = "┌   ",
	middle = "│   ",
	last   = "└   ",
	loop0  = "     ∎ endloop0",
	loop1  = "     ∎ endloop1",
	loop01 = "     ∎ endloop01",
}

@(rodata, private = "file")
MARKERS_SDK := Markers {
	single = "{   ",
	first  = "{   ",
	middle = "    ",
	last   = "    ",
	end    = " }",
	loop0  = ":endloop0",
	loop1  = ":endloop1",
	loop01 = ":endloop01",
}

// It is not known whether the instruction is the first one.
@(private = "file")
MARKER_UNKNOWN :: "?   "

// Text in a buffer of the state. What does not fit is cut off.
Hexagon_Writer :: struct {
	text:   []u8,
	length: int,
}

hexagon_write :: proc "contextless" (w: ^Hexagon_Writer, text: string) {
	count := min(len(text), len(w.text) - 1 - w.length)
	copy(w.text[w.length:][:count], text)
	w.length += count
	w.text[w.length] = 0
}

hexagon_write_hex :: proc "contextless" (w: ^Hexagon_Writer, value: u32) {
	digits: [8]u8
	first := len(digits)
	for rest := value; rest != 0 || first == len(digits); rest >>= 4 {
		first -= 1
		digit := u8(rest & 0xf)
		digits[first] = digit + ('0' if digit < 10 else 'a' - 10)
	}
	hexagon_write(w, "0x")
	hexagon_write(w, string(digits[first:]))
}

@(private = "file")
get_parse_bits :: proc "contextless" (opcode: u32) -> Parse {
	return Parse(opcode >> 14 & 3)
}

@(private = "file")
ends_packet :: proc "contextless" (parse: Parse) -> bool {
	return parse == .Duplex || parse == .End
}

@(private = "file")
free_container :: proc "c" (pointer: rawptr) {
	container := (^Hexagon_Container)(pointer)
	if container != nil {
		util.free(container.instruction.sub[0])
		util.free(container.instruction.sub[1])
	}
	util.free(container)
}

hexagon_state_new :: proc "contextless" () -> ^Hexagon_State {
	state := (^Hexagon_State)(util.calloc(1, size_of(Hexagon_State)))
	if state == nil {
		return nil
	}
	state.constant_extenders = util.rz_list_newf(util.free)
	is_complete := state.constant_extenders != nil
	for &packet in state.packets {
		packet.containers = util.rz_list_newf(free_container)
		packet.il_operations = util.rz_pvector_new(nil)
		is_complete &&= packet.containers != nil && packet.il_operations != nil
	}
	if !is_complete {
		hexagon_state_free(state)
		return nil
	}
	hexagon_state_clear(state)
	return state
}

hexagon_state_free :: proc "contextless" (state: ^Hexagon_State) {
	if state == nil {
		return
	}
	util.rz_pvector_free(state.token_patterns)
	util.rz_list_free(state.constant_extenders)
	for &packet in state.packets {
		util.rz_list_free(packet.containers)
		util.rz_pvector_free(packet.il_operations)
		hex_il_pkt_stats_fini(&packet.il_statistics)
	}
	util.free(state)
}

@(private = "file")
clear_packet :: proc "contextless" (packet: ^Hexagon_Packet) {
	util.rz_list_purge(packet.containers)
	util.rz_pvector_clear(packet.il_operations)
	hex_il_pkt_stats_reset(&packet.il_statistics)
	packet^ = {
		loop0_address = max(u64),
		loop1_address = max(u64),
		containers    = packet.containers,
		il_operations = packet.il_operations,
		il_statistics = packet.il_statistics,
	}
}

hexagon_state_clear :: proc "contextless" (state: ^Hexagon_State) {
	for &packet in state.packets {
		clear_packet(&packet)
	}
	// Their instructions have to be decoded again together with them.
	util.rz_list_purge(state.constant_extenders)
}

@(private = "file")
get_container :: proc "contextless" (packet: ^Hexagon_Packet, position: u32) -> ^Hexagon_Container {
	node := packet.containers.head
	for _ in 0 ..< position {
		node = node.next
	}
	return (^Hexagon_Container)(node.val)
}

// The position of the instruction at an address, which can also be the second one
// of a duplex. max(u8) if it is not in the packet.
hexagon_packet_index :: proc "contextless" (packet: ^Hexagon_Packet, address: u32) -> u8 {
	if !util.precondition(packet != nil) {
		return max(u8)
	}
	// The instructions of a packet follow each other.
	offset := address - packet.address
	position := offset / HEXAGON_INSTRUCTION_SIZE
	if position >= packet.containers.length {
		return max(u8)
	}
	switch offset % HEXAGON_INSTRUCTION_SIZE {
	case 0:
		return u8(position)
	case 2:
		if get_container(packet, position).is_duplex {
			return u8(position)
		}
	}
	return max(u8)
}

// The packet with an instruction, nil if it is not decoded.
@(export)
hex_get_pkt :: proc "c" (state: ^Hexagon_State, address: u32) -> ^Hexagon_Packet {
	for &packet in state.packets {
		if packet.containers.length != 0 && hexagon_packet_index(&packet, address) != max(u8) {
			packet.last_access = util.rz_time_now_mono()
			return &packet
		}
	}
	return nil
}

// The instruction which starts at an address, nil if it is not decoded.
@(export)
hex_get_hic_at_addr :: proc "c" (state: ^Hexagon_State, address: u32) -> ^Hexagon_Container {
	for &packet in state.packets {
		offset := address - packet.address
		if offset / HEXAGON_INSTRUCTION_SIZE < packet.containers.length && offset % HEXAGON_INSTRUCTION_SIZE == 0 {
			packet.last_access = util.rz_time_now_mono()
			return get_container(&packet, offset / HEXAGON_INSTRUCTION_SIZE)
		}
	}
	return nil
}

// The hardware loops which end with this packet.
@(export)
hex_get_loop_flag :: proc "c" (packet: ^Hexagon_Packet) -> Hexagon_Loop {
	if packet == nil || packet.containers.length < 2 {
		return .None
	}
	first := Parse(get_container(packet, 0).parse_bits)
	second := Parse(get_container(packet, 1).parse_bits)
	#partial switch first {
	case .Not_End:
		if second == .Loop_End {
			return .Loop_1
		}
	case .Loop_End:
		if second == .Loop_End {
			return .Loop_01
		}
		if second == .Duplex {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Verbose,
				nil,
				"Undocumented hardware loop 0 endloop packet.",
			)
		}
		return .Loop_0
	}
	return .None
}

hexagon_set_text :: proc "contextless" (container: ^Hexagon_Container) {
	instruction := &container.instruction
	w := Hexagon_Writer {
		text = container.text[:],
	}
	hexagon_write(&w, string(cstring(raw_data(&container.packet_info.prefix))))
	hexagon_write(&w, string(cstring(raw_data(&instruction.sub[0].text))))
	if container.is_duplex {
		hexagon_write(&w, " ; ")
		hexagon_write(&w, string(cstring(raw_data(&instruction.sub[1].text))))
	}
	hexagon_write(&w, string(cstring(raw_data(&container.packet_info.postfix))))
}

@(private = "file")
set_packet_info :: proc "contextless" (
	state: ^Hexagon_State,
	packet: ^Hexagon_Packet,
	container: ^Hexagon_Container,
	position: int,
) {
	info := &container.packet_info
	info.is_first = position == 0
	info.is_last = ends_packet(Parse(container.parse_bits))
	info.postfix = {}
	prefix := Hexagon_Writer {
		text = info.prefix[:],
	}
	if !packet.is_valid {
		hexagon_write(&prefix, MARKER_UNKNOWN)
		return
	}
	markers := &MARKERS_ASCII
	if state.sdk_syntax {
		markers = &MARKERS_SDK
	} else if state.utf8_enabled {
		markers = &MARKERS_UTF8
	}
	if !info.is_last {
		hexagon_write(&prefix, markers.first if info.is_first else markers.middle)
		return
	}
	hexagon_write(&prefix, markers.single if info.is_first else markers.last)
	postfix := Hexagon_Writer {
		text = info.postfix[:],
	}
	hexagon_write(&postfix, markers.end)
	if info.is_first {
		return
	}
	switch hex_get_loop_flag(packet) {
	case .None:
	case .Loop_0:
		hexagon_write(&postfix, markers.loop0)
	case .Loop_1:
		hexagon_write(&postfix, markers.loop1)
	case .Loop_01:
		hexagon_write(&postfix, markers.loop01)
	}
}

@(private = "file")
make_valid :: proc "contextless" (state: ^Hexagon_State, packet: ^Hexagon_Packet) {
	packet.is_valid = true
	position := 0
	slot: u8
	for node := packet.containers.head; node != nil; node = node.next {
		container := (^Hexagon_Container)(node.val)
		set_packet_info(state, packet, container, position)
		hexagon_set_text(container)
		position += 1
		if container.is_duplex {
			container.instruction.sub[0].slot = 0
			container.instruction.sub[1].slot = 1
			slot = 2
		} else {
			container.instruction.single.slot = slot
			slot += 1
		}
	}
	packet.last_access = util.rz_time_now_mono()
}

@(private = "file")
add_container :: proc "contextless" (
	state: ^Hexagon_State,
	packet: ^Hexagon_Packet,
	container: ^Hexagon_Container,
) {
	position := int(packet.containers.length)
	if position == 0 {
		packet.address = container.address
	}
	// The lifted instructions describe the packet without the new one.
	util.rz_pvector_clear(packet.il_operations)
	util.rz_list_append(packet.containers, container)
	set_packet_info(state, packet, container, position)
	packet.last_access = util.rz_time_now_mono()
	if !container.packet_info.is_last {
		return
	}
	packet.last_instruction_present = true
	// Now it is known where the next packet starts.
	next := container.address + HEXAGON_INSTRUCTION_SIZE
	for &other in state.packets {
		if other.address == next {
			if !other.is_valid {
				make_valid(state, &other)
			}
			break
		}
	}
}

// Appends the instruction to the packet it belongs to, or starts a new one.
@(private = "file")
add_to_state :: proc "contextless" (state: ^Hexagon_State, container: ^Hexagon_Container) {
	is_last := ends_packet(Parse(container.parse_bits))
	previous := -1
	for &packet, i in state.packets {
		if packet.containers.length == 0 {
			continue
		}
		if packet.address == container.address + HEXAGON_INSTRUCTION_SIZE && !is_last {
			// The instructions of this packet were decoded without its beginning.
			// Registers of new values, extended immediates and the end of loops
			// depend on it, so they have to be decoded again.
			clear_packet(&packet)
			continue
		}
		end := packet.address + packet.containers.length * HEXAGON_INSTRUCTION_SIZE
		if container.address != 0 && end == container.address {
			previous = i
		}
	}
	if previous < 0 {
		oldest := &state.packets[0]
		for &packet in state.packets {
			if packet.last_access < oldest.last_access {
				oldest = &packet
			}
		}
		clear_packet(oldest)
		add_container(state, oldest, container)
		return
	}
	packet := &state.packets[previous]
	if packet.last_instruction_present || packet.containers.length >= PACKET_SIZE {
		next := &state.packets[(previous + 1) % HEXAGON_STATE_PACKETS]
		clear_packet(next)
		next.loop0_address = packet.loop0_address
		next.loop1_address = packet.loop1_address
		next.is_valid = packet.is_valid || packet.last_instruction_present
		packet = next
	}
	add_container(state, packet, container)
}

@(private = "file")
new_instruction :: proc "contextless" (address: u32) -> ^Hexagon_Instruction {
	instruction := (^Hexagon_Instruction)(util.calloc(1, size_of(Hexagon_Instruction)))
	if instruction != nil {
		instruction.address = address
	}
	return instruction
}

@(private = "file")
new_container :: proc "contextless" (address, opcode: u32) -> ^Hexagon_Container {
	container := (^Hexagon_Container)(util.calloc(1, size_of(Hexagon_Container)))
	if container == nil {
		return nil
	}
	parse := get_parse_bits(opcode)
	container.parse_bits = u8(parse)
	container.is_duplex = parse == .Duplex && opcode != 0
	container.address = address
	container.bytes = opcode
	container.asm_op.size = HEXAGON_INSTRUCTION_SIZE
	op := &container.analysis_op
	rz_analysis_op_init(op)
	op.addr = u64(address)
	op.size = HEXAGON_INSTRUCTION_SIZE
	for &value in op.analysis_vals {
		value.imm = max(i64)
	}
	container.instruction.sub[0] = new_instruction(address)
	is_complete := container.instruction.sub[0] != nil
	if container.is_duplex {
		container.instruction.sub[1] = new_instruction(address + 2)
		is_complete &&= container.instruction.sub[1] != nil
	}
	if !is_complete {
		free_container(container)
		return nil
	}
	return container
}

// Changes the value of an instruction if there is an immext before it.
hexagon_extend :: proc "contextless" (state: ^Hexagon_State, operand: ^Hexagon_Operand, address: u32) {
	for node := state.constant_extenders.head; node != nil; node = node.next {
		extender := (^Hexagon_Extender)(node.val)
		if extender.address != address {
			continue
		}
		// The operand has the lowest 6 bits, which are not scaled then.
		value := u32(operand.value.immediate >> operand.shift)
		operand.value.immediate = i64(value & 0x3f | extender.value)
		util.rz_list_delete(state.constant_extenders, node)
		return
	}
}

// Keeps the value of the immext at an address for the next instruction.
hexagon_add_extender :: proc "contextless" (state: ^Hexagon_State, value, address: u32) {
	extenders := state.constant_extenders
	next := address + HEXAGON_INSTRUCTION_SIZE
	for node := extenders.head; node != nil; node = node.next {
		if (^Hexagon_Extender)(node.val).address == next {
			util.rz_list_delete(extenders, node)
			break
		}
	}
	if extenders.length >= MAX_EXTENDERS {
		util.rz_list_delete(extenders, extenders.head)
	}
	extender := (^Hexagon_Extender)(util.malloc(size_of(Hexagon_Extender)))
	if extender == nil {
		return
	}
	extender^ = {next, value}
	util.rz_list_append(extenders, extender)
}

// A packet with a jump and a deallocframe is a tail call.
hexagon_mark_tail_calls :: proc "contextless" (packet: ^Hexagon_Packet) {
	if !packet.last_instruction_present || packet.containers.length < 2 {
		return
	}
	has_jump, has_deallocframe := false, false
	for node := packet.containers.head; node != nil; node = node.next {
		container := (^Hexagon_Container)(node.val)
		if container.is_duplex {
			for instruction in container.instruction.sub {
				has_deallocframe ||= instruction.id == .Sl2_Deallocframe
			}
			continue
		}
		#partial switch container.instruction.single.id {
		case .J2_Jump:
			has_jump = true
		case .L2_Deallocframe:
			has_deallocframe = true
		}
	}
	if !has_jump || !has_deallocframe {
		return
	}
	for node := packet.containers.head; node != nil; node = node.next {
		(^Hexagon_Container)(node.val).analysis_op.type |= OP_TYPE_TAIL
	}
	op := &(^Hexagon_Container)(packet.containers.tail.val).analysis_op
	op.eob = true
	// It is not a return, but the analysis of blocks does not know another way
	// to end a function here.
	op.type = OP_TYPE_TAIL | OP_TYPE_RET
}

@(private = "file")
read_opcode :: proc "contextless" (code: ^Hexagon_Code, address: u64) -> (opcode: u32, ok: bool) {
	if address >= code.address {
		offset := address - code.address
		if offset < u64(len(code.data)) {
			if opcode, ok = endian.get_u32(code.data[offset:], .Little); ok {
				return
			}
		}
	}
	data: [HEXAGON_INSTRUCTION_SIZE]u8
	if code.iob == nil || !code.iob.read_at(code.iob.io, address, raw_data(&data), len(data)) {
		return 0, false
	}
	return endian.get_u32(data[:], .Little)
}

// The start of the packet before the address. Less if that can not be read or is
// not found within a few instructions.
@(private = "file")
find_start :: proc "contextless" (code: ^Hexagon_Code, address: u64) -> u64 {
	start := address
	for _ in 0 ..< PACKET_SIZE {
		if start < HEXAGON_INSTRUCTION_SIZE {
			break
		}
		opcode := read_opcode(code, start - HEXAGON_INSTRUCTION_SIZE) or_break
		start -= HEXAGON_INSTRUCTION_SIZE
		if ends_packet(get_parse_bits(opcode)) {
			break
		}
	}
	return start
}

@(private = "file")
decode_at :: proc "contextless" (state: ^Hexagon_State, opcode, address: u32) -> ^Hexagon_Container {
	container := new_container(address, opcode)
	if container == nil {
		return nil
	}
	add_to_state(state, container)
	hexagon_disassemble(state, hex_get_pkt(state, address), container)
	return container
}

// Decodes the instruction at the address of the code together with its packet and
// the end of the previous one. The state owns the result, nil if there is no code.
hexagon_decode :: proc "contextless" (state: ^Hexagon_State, code: ^Hexagon_Code) -> ^Hexagon_Container {
	address := code.address
	start := find_start(code, address)
	is_cleared := false
	last: ^Hexagon_Container
	current := start
	for {
		is_in_packet := last != nil && !last.packet_info.is_last && current < address + PACKET_SIZE * HEXAGON_INSTRUCTION_SIZE
		if current > address && !is_in_packet {
			break
		}
		opcode, is_readable := read_opcode(code, current)
		decoded := hex_get_hic_at_addr(state, u32(current))
		if decoded != nil && is_readable && decoded.bytes != opcode && !is_cleared {
			// The code was changed since it was decoded.
			hexagon_state_clear(state)
			is_cleared = true
			current = start
			last = nil
			continue
		}
		if decoded == nil {
			if !is_readable {
				break
			}
			last = decode_at(state, opcode, u32(current))
			if last == nil {
				break
			}
		}
		current += HEXAGON_INSTRUCTION_SIZE
	}

	container := hex_get_hic_at_addr(state, u32(address))
	if container == nil {
		opcode, is_readable := read_opcode(code, address)
		if is_readable {
			container = decode_at(state, opcode, u32(address))
		}
		if container == nil {
			when BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "Could not decode packet.\n")
			}
			return nil
		}
	}
	// Nothing can be read before the address, so a packet starts there.
	packet := hex_get_pkt(state, u32(address))
	if start == address && packet != nil && packet.last_instruction_present {
		make_valid(state, packet)
	}
	return container
}
