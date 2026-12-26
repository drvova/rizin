// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers in the RzIL of Hexagon. The instructions of a packet read the
// values from before the packet. They write to <reg>_tmp, which holds the .new
// value, and the end of the packet copies it to <reg>. For that the registers
// which an operation uses are logged. The parts of a pair are separate variables.
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
GENERAL_BITS :: 32
@(private = "file")
PAIR_BITS :: 64
@(private = "file")
PREDICATE_BITS :: 8

// Numbers of control registers
@(private = "file")
C4_PREDICATES :: 4 // P3:0, all predicates
@(private = "file")
C9_PC :: 9
@(private = "file")
C12_CIRCULAR_START_0 :: 12

// What the names of registers are looked up with, and the last register.
@(private = "file")
File :: enum {
	Predicate,
	General,
	Control,
	System,
}

@(rodata, private = "file")
CLASS_OF_FILE := [File]Hexagon_Register_Class {
	.Predicate = .Pred_Regs,
	.General   = .Int_Regs,
	.Control   = .Ctr_Regs,
	.System    = .Sys_Regs,
}

@(rodata, private = "file")
LAST_REGISTER := [File]u32 {
	.Predicate = 3,
	.General   = 31,
	.Control   = 31,
	.System    = LAST_SYSTEM_REGISTER,
}

@(private = "file")
LAST_SYSTEM_REGISTER :: 80

// What the operations of a packet did with the variables <reg>_tmp so far.
Hexil_Tmp_Registers :: struct {
	written:   [File]Register_Set,
	// Set in the packet before they are read.
	has_value: [File]Register_Set,
}

@(private = "file")
Register_Set :: [LAST_SYSTEM_REGISTER + 1]bool

@(private = "file")
IMMUTABLE :: max(u32)

// The bits of the control registers which a write does not change, as in QEMU.
@(rodata, private = "file")
IMMUTABLE_CONTROL_BITS := [32]u32 {
	8  = 0xc13000c0, // USR
	9  = IMMUTABLE, // PC
	11 = 0x3f, // GP
	14 = IMMUTABLE, // UPCYCLELO
	15 = IMMUTABLE, // UPCYCLEHI
	30 = IMMUTABLE, // UTIMERLO
	31 = IMMUTABLE, // UTIMERHI
}

// Where the accesses to the registers of a file are logged.
@(private = "file")
Log :: struct {
	read, tmp_read, written: ^util.Bit_Vector,
}

@(private = "file")
get_log :: proc "contextless" (packet: ^Hexagon_Packet, file: File) -> Log {
	s := &packet.il_statistics
	switch file {
	case .General:
		return {s.general_read, s.general_tmp_read, s.general_written}
	case .Control:
		return {s.control_read, s.control_tmp_read, s.control_written}
	case .System:
		return {s.system_read, s.system_tmp_read, s.system_written}
	case .Predicate:
		return {s.predicate_read, s.predicate_tmp_read, s.predicate_written}
	}
	return {}
}

@(private = "file")
get_file :: proc "contextless" (class: Hexagon_Register_Class) -> (file: File, is_pair, is_supported: bool) {
	#partial switch class {
	case .Int_Regs, .Int_Regs_Low8, .General_Sub_Regs:
		return .General, false, true
	case .Double_Regs, .General_Double_Low8_Regs:
		return .General, true, true
	case .Ctr_Regs, .Mod_Regs:
		return .Control, false, true
	case .Ctr_Regs64:
		return .Control, true, true
	case .Sys_Regs:
		return .System, false, true
	case .Sys_Regs64:
		return .System, true, true
	case .Pred_Regs:
		return .Predicate, false, true
	}
	return
}

@(private = "file")
get_name :: proc "contextless" (file: File, number: u32, tmp: bool) -> cstring {
	return hex_get_reg_in_class(c.uint(CLASS_OF_FILE[file]), c.int(number), false, tmp, true)
}

@(private = "file")
warn_about_class :: proc "contextless" (class: Hexagon_Register_Class, location := #caller_location) {
	util.warn_if_reached(location)
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"Writing ops of class %d is not implemented yet.",
		c.int(class),
	)
}

@(private = "file")
log_read :: proc "contextless" (packet: ^Hexagon_Packet, file: File, number: u32, tmp: bool) {
	log := get_log(packet, file)
	util.rz_bv_set(log.tmp_read if tmp else log.read, number, true)
}

// Reads a register, or its .new value if tmp is set. A register which an
// instruction reads and writes (Rx) gives the .new value once the instruction has
// written it. All instructions of a packet start with the old value.
hexil_read_operand :: proc "contextless" (
	packet: ^Hexagon_Packet,
	operand: ^Hexagon_Operand,
	tmp: bool,
	location := #caller_location,
) -> ^il.Pure {
	if !util.precondition(packet != nil && operand != nil, location = location) {
		return nil
	}
	class := Hexagon_Register_Class(operand.class)
	file, is_pair, is_supported := get_file(class)
	if !is_supported {
		warn_about_class(class)
		return nil
	}
	number := hex_resolve_reg_enum_id(c.uint(class), u32(operand.value.register))
	requested_tmp, tmp := tmp, tmp
	log := get_log(packet, file)
	was_updated :: proc "contextless" (log: Log, operand: ^Hexagon_Operand, number: u32) -> bool {
		return operand.isa_id == 'x' && bool(util.rz_bv_get(log.written, number))
	}
	high: ^il.Pure
	if is_pair {
		tmp ||= was_updated(log, operand, number + 1)
		high = read_variable(packet, file, number + 1, tmp)
		if high == nil {
			return nil
		}
		high = il_shiftl0(hexil_u(PAIR_BITS, high), il_u8(GENERAL_BITS))
	}
	tmp ||= was_updated(log, operand, number)
	low := read_variable(packet, file, number, tmp)
	if low == nil {
		il.rz_il_op_pure_free(high)
		return nil
	}

	// What the operation has written itself is not logged as read. A loop can put the
	// results 'd' and 'e' together from parts, but all of their bits get replaced.
	is_result := operand.isa_id == 'd' || operand.isa_id == 'e'
	if tmp == requested_tmp && !(tmp && is_result) {
		log_read(packet, file, number, tmp)
		if is_pair {
			log_read(packet, file, number + 1, tmp)
		}
	}
	return il_logor(high, hexil_u(PAIR_BITS, low)) if is_pair else low
}

@(private = "file")
read_variable :: proc "contextless" (packet: ^Hexagon_Packet, file: File, number: u32, tmp: bool) -> ^il.Pure {
	if file == .Control {
		switch number {
		case C4_PREDICATES:
			value: ^il.Pure
			for i in 0 ..= LAST_REGISTER[.Predicate] {
				predicate := il_varg(get_name(.Predicate, i, tmp))
				log_read(packet, .Predicate, i, tmp)
				value = il_append(predicate, value) if value != nil else predicate
			}
			return value
		case C9_PC:
			// The VM has no variable for it.
			return il_u32(u64(packet.address))
		}
	}
	name := get_name(file, number, tmp)
	return il_varg(name) if name != nil else nil
}

// Writes to the .new value of a register. The value of a pair is evaluated once,
// because it can depend on the half which is written first. If several
// instructions write a predicate their values get ANDed, see hexil.odin.
hexil_write_operand :: proc "contextless" (
	packet: ^Hexagon_Packet,
	operand: ^Hexagon_Operand,
	value: ^il.Pure,
	location := #caller_location,
) -> ^il.Effect {
	if !util.precondition(packet != nil && operand != nil && value != nil, location = location) {
		return nil
	}
	class := Hexagon_Register_Class(operand.class)
	file, is_pair, is_supported := get_file(class)
	if !is_supported {
		warn_about_class(class)
		il.rz_il_op_pure_free(value)
		return nil
	}
	number := hex_resolve_reg_enum_id(c.uint(class), u32(operand.value.register))
	result: ^il.Effect
	if is_pair {
		result = write_pair(packet, file, number, value)
	} else {
		result = write_variable(packet, file, number, value)
	}
	if result == nil {
		return nil
	}
	log_write(packet, file, number)
	if is_pair {
		log_write(packet, file, number + 1)
	}
	return result
}

@(private = "file")
write_pair :: proc "contextless" (packet: ^Hexagon_Packet, file: File, number: u32, value: ^il.Pure) -> ^il.Effect {
	set_pair := il_setl("reg_pair", value)
	low := write_variable(packet, file, number, il_varl("reg_pair"))
	high := write_variable(
		packet,
		file,
		number + 1,
		il_shiftr0(il_varl("reg_pair"), il_u8(GENERAL_BITS)),
		is_high = true,
	)
	if low == nil || high == nil {
		il.rz_il_op_effect_free(set_pair)
		il.rz_il_op_effect_free(low)
		il.rz_il_op_effect_free(high)
		return nil
	}
	is_low_empty, is_high_empty := low.code == .Empty, high.code == .Empty
	if is_low_empty {
		il.rz_il_op_effect_free(low)
	}
	if is_high_empty {
		il.rz_il_op_effect_free(high)
	}
	switch {
	case is_low_empty && is_high_empty:
		il.rz_il_op_effect_free(set_pair)
		return il_empty()
	case is_high_empty:
		return il_seq(set_pair, low)
	case is_low_empty:
		return il_seq(set_pair, high)
	}
	return il_seq(set_pair, low, high)
}

// Gives an empty effect if the register cannot be written.
@(private = "file")
write_variable :: proc "contextless" (
	packet: ^Hexagon_Packet,
	file: File,
	number: u32,
	value: ^il.Pure,
	is_high := false,
) -> ^il.Effect {
	immutable_bits := IMMUTABLE_CONTROL_BITS[number] if file == .Control else 0
	if immutable_bits == IMMUTABLE {
		il.rz_il_op_pure_free(value)
		return il_empty()
	}
	name := get_name(file, number, true)
	if name == nil {
		il.rz_il_op_pure_free(value)
		return nil
	}
	if file == .Predicate {
		return il_setg(name, hexil_u(PREDICATE_BITS, value))
	}
	value := value
	if !is_high || file == .Control {
		value = hexil_u(GENERAL_BITS, value)
	}
	if immutable_bits != 0 {
		log_read(packet, file, number, true)
		value = il_logor(
			il_logand(il_varg(name), il_u32(u64(immutable_bits))),
			il_logand(value, il_lognot(il_u32(u64(immutable_bits)))),
		)
	}
	result := il_setg(name, hexil_u(GENERAL_BITS, value))
	if file == .Control && number == C4_PREDICATES {
		result = il_seq(result, write_predicates(packet, value))
	}
	return result
}

// The writes of P3 to P0 with the bytes of a value, which is only copied.
@(private = "file")
write_predicates :: proc "contextless" (packet: ^Hexagon_Packet, value: ^il.Pure) -> ^il.Effect {
	result: ^il.Effect
	for i in u32(0) ..= LAST_REGISTER[.Predicate] {
		bits := il_dup(value)
		if i != 0 {
			bits = il_shiftr0(bits, il_u8(u64(i * PREDICATE_BITS)))
		}
		write := write_variable(packet, .Predicate, i, hexil_u(PREDICATE_BITS, bits))
		log_write(packet, .Predicate, i)
		result = il_seq(write, result) if result != nil else write
	}
	return result
}

@(private = "file")
log_write :: proc "contextless" (packet: ^Hexagon_Packet, file: File, number: u32) {
	if file == .Control && IMMUTABLE_CONTROL_BITS[number] == IMMUTABLE {
		return
	}
	util.rz_bv_set(get_log(packet, file).written, number, true)
}

// The start address of the circular buffer of the modifier Mu: CS0 for M0, CS1 for M1.
hexil_circular_start :: proc "contextless" (
	bundle: ^Hexagon_Bundle,
	isa_id: i8,
	location := #caller_location,
) -> ^il.Pure {
	modifier := hex_isa_to_reg(bundle.instruction, isa_id, false)
	if !util.precondition(
		modifier != nil && Hexagon_Register_Class(modifier.class) == .Mod_Regs,
		location = location,
	) {
		return nil
	}
	if modifier.value.register > 1 {
		util.warn_if_reached(location)
		return nil
	}
	start := Hexagon_Operand {
		class = u8(Hexagon_Register_Class.Ctr_Regs),
	}
	start.value.register = C12_CIRCULAR_START_0 + modifier.value.register
	return hexil_read_operand(bundle.packet, &start, false)
}

// Start with an empty log for the next operation of a packet, the commit gets all writes.
hexil_reset_log :: proc "contextless" (
	packet: ^Hexagon_Packet,
	registers: ^Hexil_Tmp_Registers,
	is_commit: bool,
) {
	for file in File {
		log := get_log(packet, file)
		util.rz_bv_set_all(log.tmp_read, false)
		util.rz_bv_set_all(log.written, false)
		if is_commit {
			for number in 0 ..= LAST_REGISTER[file] {
				util.rz_bv_set(log.written, number, c.bool(registers.written[file][number]))
			}
		}
	}
}

// Combine the predicates which this and a previous operation write with AND. An
// operation can write a predicate several times, so this is done with its last value.
hexil_combine_predicates :: proc "contextless" (
	packet: ^Hexagon_Packet,
	registers: ^Hexil_Tmp_Registers,
	effect: ^il.Effect,
) -> ^il.Effect {
	@(rodata, static)
	PREVIOUS := [?]cstring{"p0_previous", "p1_previous", "p2_previous", "p3_previous"}

	effect := effect
	written := get_log(packet, .Predicate).written
	for previous, i in PREVIOUS {
		if !registers.written[.Predicate][i] || !util.rz_bv_get(written, u32(i)) {
			continue
		}
		name := get_name(.Predicate, u32(i), true)
		effect = il_seq(
			il_setl(previous, il_varg(name)),
			effect,
			il_setg(name, il_logand(il_varl(previous), il_varg(name))),
		)
	}
	return effect
}

// Add what an operation did with the registers. If it reads <reg>_tmp, or writes it
// only under a condition, and nothing has set it before, the packet has to start
// with the old value of <reg>: this is added to init, which is nil if it is empty.
hexil_log_operation :: proc "contextless" (
	packet: ^Hexagon_Packet,
	registers: ^Hexil_Tmp_Registers,
	is_conditional: bool,
	init: ^il.Effect,
) -> ^il.Effect {
	init := init
	for file in File {
		log := get_log(packet, file)
		if util.rz_bv_is_zero_vector(log.tmp_read) && util.rz_bv_is_zero_vector(log.written) {
			continue
		}
		for number in 0 ..= LAST_REGISTER[file] {
			is_written := bool(util.rz_bv_get(log.written, number))
			needs_value := bool(util.rz_bv_get(log.tmp_read, number)) || is_written && is_conditional
			has_value := &registers.has_value[file][number]
			if needs_value && !has_value^ {
				set := il_setg(get_name(file, number, true), il_varg(get_name(file, number, false)))
				init = il_seq(init, set) if init != nil else set
			}
			has_value^ ||= needs_value || is_written
			registers.written[file][number] ||= is_written
		}
	}
	return init
}

// The end of a packet: copies the .new values of all registers which were written.
hexil_commit_packet :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect {
	files := [?]File{.Control, .General, .System, .Predicate}
	result := il_empty()
	for file in files {
		written := get_log(bundle.packet, file).written
		for number in 0 ..= LAST_REGISTER[file] {
			if !util.rz_bv_get(written, number) {
				continue
			}
			result = il_seq(result, il_setg(get_name(file, number, false), il_varg(get_name(file, number, true))))
		}
	}
	return result
}

@(export)
hex_il_pkt_stats_fini :: proc "c" (statistics: ^Hexagon_Il_Statistics) {
	if statistics == nil {
		return
	}
	for bits in transmute([size_of(Hexagon_Il_Statistics) / size_of(rawptr)]^util.Bit_Vector)statistics^ {
		util.rz_bv_free(bits)
	}
}

@(export)
hex_il_pkt_stats_reset :: proc "c" (statistics: ^Hexagon_Il_Statistics) {
	GENERAL_COUNT :: 64
	SYSTEM_COUNT :: 128
	PREDICATE_COUNT :: 32
	SLOT_COUNT :: 64

	hex_il_pkt_stats_fini(statistics)
	if !util.precondition(statistics != nil) {
		return
	}
	statistics^ = {
		slot_cancelled     = util.rz_bv_new(SLOT_COUNT),
		predicate_read     = util.rz_bv_new(PREDICATE_COUNT),
		predicate_tmp_read = util.rz_bv_new(PREDICATE_COUNT),
		predicate_written  = util.rz_bv_new(PREDICATE_COUNT),
		general_read       = util.rz_bv_new(GENERAL_COUNT),
		general_tmp_read   = util.rz_bv_new(GENERAL_COUNT),
		general_written    = util.rz_bv_new(GENERAL_COUNT),
		system_read        = util.rz_bv_new(SYSTEM_COUNT),
		system_tmp_read    = util.rz_bv_new(SYSTEM_COUNT),
		system_written     = util.rz_bv_new(SYSTEM_COUNT),
		control_read       = util.rz_bv_new(GENERAL_COUNT),
		control_tmp_read   = util.rz_bv_new(GENERAL_COUNT),
		control_written    = util.rz_bv_new(GENERAL_COUNT),
	}
}
