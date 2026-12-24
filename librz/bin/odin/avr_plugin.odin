// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Detects the ROM of an AVR program. It starts with the interrupt vector table,
// whose first entry jumps to the main function. The table has no other mark, so its
// end is the first vector which is no jump. An unused vector goes back to the start
// or to a handler which does so. The slots have either
//   - 2 bytes: rjmp, rcall or reti
//   - 4 bytes: jmp, or rjmp or rcall with a filler
// The size of the slots and their number tell the board.

@(private = "file")
MIN_FILE_SIZE :: 32
// The handler of a vector which returns from the interrupt.
@(private = "file")
NO_HANDLER :: max(u64)
@(private = "file")
RETI :: 0x9518

@(private = "file")
Rom :: struct {
	vector_size:   u64,
	// The handler of the unused vectors, or NO_HANDLER.
	bad_interrupt: u64,
	// Nil if it is unknown.
	board:         ^Avr_Board,
	// The interrupts of the board.
	interrupts:    []Avr_Interrupt,
	// The address or NO_HANDLER for each vector, elements are of type u64.
	handlers:      util.Vector,
}

@(private = "file")
rom_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Rom {
	return (^Rom)(file.o.bin_obj)
}

@(private = "file")
handlers_of :: #force_inline proc "contextless" (rom: ^Rom) -> []u64 {
	return vector_elements(&rom.handlers, u64)
}

@(private = "file")
read_opcode :: proc "contextless" (buffer: ^util.Buffer, address: u64) -> (opcode: u16, ok: bool) {
	ok = buffer_read(buffer, address, &opcode)
	return
}

// Decode a jump or call with an address relative to the next instruction.
@(private = "file")
decode_relative :: proc "contextless" (buffer: ^util.Buffer, address: u64, opcode_bits: u16) -> (target: u64, ok: bool) {
	opcode := read_opcode(buffer, address) or_return
	if opcode & 0xf000 != opcode_bits {
		return
	}
	words := i64(i16(opcode << 4) >> 4) + 1
	return address + u64(2 * words), true
}

@(private = "file")
decode_rjmp :: proc "contextless" (buffer: ^util.Buffer, address: u64) -> (target: u64, ok: bool) {
	return decode_relative(buffer, address, 0xc000)
}

@(private = "file")
decode_rcall :: proc "contextless" (buffer: ^util.Buffer, address: u64) -> (target: u64, ok: bool) {
	return decode_relative(buffer, address, 0xd000)
}

// Decode an rjmp in a slot of 4 bytes, which is filled with a nop or 0xffff.
@(private = "file")
decode_padded_rjmp :: proc "contextless" (buffer: ^util.Buffer, address: u64) -> (target: u64, ok: bool) {
	filler := read_opcode(buffer, address + 2) or_return
	if filler != 0 && filler != 0xffff {
		return
	}
	return decode_rjmp(buffer, address)
}

@(private = "file")
decode_jmp :: proc "contextless" (buffer: ^util.Buffer, address: u64) -> (target: u64, ok: bool) {
	opcode := read_opcode(buffer, address) or_return
	low := read_opcode(buffer, address + 2) or_return
	if opcode & 0xfe0e != 0x940c {
		return
	}
	high := u64(opcode & 0x01f0) >> 3 | u64(opcode & 1)
	return (high << 16 | u64(low)) * 2, true
}

// Decode a vector. The target is only wrapped to the size of the memory later.
@(private = "file")
decode_vector :: proc "contextless" (buffer: ^util.Buffer, address, vector_size: u64) -> (target: u64, ok: bool) {
	if vector_size == 4 {
		if target, ok = decode_jmp(buffer, address); ok {
			return
		}
		if target, ok = decode_padded_rjmp(buffer, address); ok {
			return
		}
		return decode_rcall(buffer, address)
	}
	if opcode, has_opcode := read_opcode(buffer, address); has_opcode && opcode == RETI {
		return NO_HANDLER, true
	}
	if target, ok = decode_rjmp(buffer, address); ok {
		return
	}
	return decode_rcall(buffer, address)
}

@(private = "file")
detect_vector_size :: proc "contextless" (buffer: ^util.Buffer) -> (size: u64, ok: bool) {
	if _, is_jmp := decode_jmp(buffer, 0); is_jmp {
		return 4, true
	}
	if _, is_padded := decode_padded_rjmp(buffer, 0); is_padded {
		return 4, true
	}
	_, is_rjmp := decode_rjmp(buffer, 0)
	return 2, is_rjmp
}

@(private = "file")
find_board :: proc "contextless" (rom: ^Rom) {
	first: u32
	for &board in avr_boards {
		count := board.interrupts_count
		if c.size_t(count) == rom.handlers.len && u64(board.vector_size) == rom.vector_size {
			rom.board = &board
			rom.interrupts = avr_interrupts[first:][:count]
			return
		}
		first += count
	}
}

// Whether a handler only starts the program again.
@(private = "file")
is_bad_interrupt :: proc "contextless" (buffer: ^util.Buffer, address, vector_size: u64) -> bool {
	if vector_size == 4 {
		if target, is_jmp := decode_jmp(buffer, address); is_jmp {
			return target == 0
		}
	}
	_, is_rjmp := decode_rjmp(buffer, address)
	return is_rjmp
}

// Wrap the targets of relative jumps and find the handler of the unused vectors.
@(private = "file")
resolve_handlers :: proc "contextless" (rom: ^Rom, buffer: ^util.Buffer) {
	pc_bits := rom.board.pc_bits if rom.board != nil else AVR_DEFAULT_PC_BITS
	mask := (u64(1) << pc_bits) - 1
	for &handler, index in handlers_of(rom) {
		if handler == NO_HANDLER {
			continue
		}
		address := u64(index) * rom.vector_size
		is_absolute: bool
		if rom.vector_size == 4 {
			_, is_absolute = decode_jmp(buffer, address)
		}
		if !is_absolute {
			handler = address &~ mask | handler & mask
		}
		if index != 0 &&
		   handler != 0 &&
		   rom.bad_interrupt == NO_HANDLER &&
		   is_bad_interrupt(buffer, handler, rom.vector_size) {
			rom.bad_interrupt = handler
		}
	}
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	C166_JMP :: 0xfa
	first: u8
	if util.rz_buf_size(buffer) < MIN_FILE_SIZE || !buffer_read(buffer, 0, &first) || first == C166_JMP {
		return false
	}
	_, ok := detect_vector_size(buffer)
	return c.bool(ok)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil && sdb != nil) {
		return false
	}
	if util.rz_buf_size(buffer) < MIN_FILE_SIZE {
		return false
	}
	vector_size := detect_vector_size(buffer) or_return
	rom := new_zeroed(Rom)
	if rom == nil {
		return false
	}
	rom.vector_size = vector_size
	rom.bad_interrupt = NO_HANDLER
	util.rz_vector_init(&rom.handlers, size_of(u64), nil, nil)
	for address: u64 = 0;; address += vector_size {
		target, ok := decode_vector(buffer, address, vector_size)
		if !ok || util.rz_vector_push(&rom.handlers, &target) == nil {
			break
		}
	}
	find_board(rom)
	resolve_handlers(rom, buffer)
	object.bin_obj = rom
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	rom := rom_of(file)
	if rom != nil {
		util.rz_vector_fini(&rom.handlers)
		util.free(rom)
	}
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if !util.precondition(file != nil) {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	board := rom_of(file).board
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("ROM")
	result.machine = util.rz_str_dup(board.name if board != nil else "ATmel (unknown)")
	result.os = util.rz_str_dup("avr usermode")
	result.arch = util.rz_str_dup("avr")
	result.cpu = util.rz_str_dup(board.cpu if board != nil else AVR_DEFAULT_CPU)
	result.bits = 8
	return result
}

@(private = "file")
new_main :: proc "contextless" (rom: ^Rom) -> ^Bin_Addr {
	handlers := handlers_of(rom)
	if len(handlers) == 0 || handlers[0] == NO_HANDLER {
		return nil
	}
	main := new_zeroed(Bin_Addr)
	if main != nil {
		main.type = c.int(Bin_Special_Symbol.Main)
		main.paddr = handlers[0]
		main.vaddr = handlers[0]
		main.hpaddr = handlers[0]
		main.hvaddr = handlers[0]
	}
	return main
}

// The entry point is the first vector, which is at the address 0.
@(private = "file")
new_entry :: proc "contextless" () -> ^Bin_Addr {
	entry := new_zeroed(Bin_Addr)
	if entry != nil {
		entry.type = c.int(Bin_Special_Symbol.Entry)
	}
	return entry
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil) {
		return nil
	}
	rom := rom_of(file)
	result := util.rz_pvector_new(util.free)
	if result == nil || rom.handlers.len == 0 {
		return result
	}
	if entry := new_entry(); entry != nil {
		append_pointer(result, entry)
	}
	if main := new_main(rom); main != nil {
		append_pointer(result, main)
	}
	return result
}

@(private = "file")
binsym :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	#partial switch symbol {
	case .Entry:
		return new_entry()
	case .Main:
		return new_main(rom_of(file))
	}
	return nil
}

// Takes the ownership of the name.
@(private = "file")
add_symbol :: proc "contextless" (symbols: ^util.Pointer_Vector, name: cstring, address: u64) {
	symbol := new_zeroed(Bin_Symbol)
	if symbol == nil {
		util.free(rawptr(name))
		return
	}
	symbol.name = name
	symbol.paddr = address
	symbol.vaddr = address
	if !append_pointer(symbols, symbol) {
		rz_bin_symbol_free(symbol)
	}
}

@(private = "file")
interrupt_name :: proc "contextless" (rom: ^Rom, address: u64) -> cstring {
	if address == 0 {
		return "RESET"
	}
	for interrupt in rom.interrupts {
		if u64(interrupt.address) * 2 == address {
			return interrupt.name
		}
	}
	return nil
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil) {
		return nil
	}
	rom := rom_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	// The addresses which have a symbol.
	seen := util.ht_uu_new()
	defer util.ht_uu_free(seen)
	if result == nil || seen == nil {
		util.rz_pvector_free(result)
		return nil
	}
	if rom.bad_interrupt != NO_HANDLER {
		add_symbol(result, util.rz_str_dup("__bad_interrupt"), rom.bad_interrupt)
		util.ht_uu_insert(seen, rom.bad_interrupt, 1)
	}
	unknown_name: [32]u8
	for handler, index in handlers_of(rom) {
		address := u64(index) * rom.vector_size
		name := interrupt_name(rom, address)
		if name == nil {
			util.snprintf(&unknown_name[0], len(unknown_name), "unknown_%llx", address / 2)
			name = cstring(&unknown_name[0])
		}
		add_symbol(result, util.rz_str_newf("vector.%s", name), address)
		// Several vectors can have the same handler.
		if handler != NO_HANDLER && handler != 0 && util.ht_uu_insert(seen, handler, 1) {
			add_symbol(result, util.rz_str_newf("handler.%s", name), handler)
		}
	}
	return result
}

// The instructions look like strings too often, so there are none.
@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return util.rz_pvector_new(rz_bin_string_free)
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	rom := rom_of(file)
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	output := util.rz_structured_data_map_add_map(root, "avr")
	if output == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	if rom.board != nil {
		util.rz_structured_data_map_add_string(output, "board", rom.board.name)
		util.rz_structured_data_map_add_string(output, "cpu", rom.board.cpu)
	}
	handlers := handlers_of(rom)
	if len(handlers) != 0 && handlers[0] != NO_HANDLER {
		if reset := util.rz_structured_data_map_add_map(output, "reset_vector"); reset != nil {
			add(reset, "address", 0, true)
			add(reset, "handler", handlers[0], true)
		}
	}
	add(output, "interrupt_vector_size", rom.vector_size, false)
	add(output, "num_interrupts", u64(len(handlers)), false)
	if rom.bad_interrupt != NO_HANDLER {
		add(output, "bad_interrupt", rom.bad_interrupt, true)
	}
	return root
}

@(export)
rz_bin_plugin_avr: Bin_Plugin = {
	name          = "avr",
	desc          = "ATmel AVR usermode",
	license       = "LGPL3",
	author        = "deroad",
	load_buffer   = load_buffer,
	destroy       = destroy,
	binsym        = binsym,
	entries       = entries,
	symbols       = symbols,
	check_buffer  = check_buffer,
	info          = info,
	strings       = strings,
	bin_structure = structure,
}
