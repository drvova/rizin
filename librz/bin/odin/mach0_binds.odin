// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021-2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The interpreter for the opcodes of LC_DYLD_INFO, which describe the pointers
// that dyld binds to symbols.

// The callbacks and what is the same for all opcodes of a file.
@(private = "file")
Visitor :: struct($W: typeid) {
	object:        ^Mach0_Object(W),
	table_size:    Mach0_Table_Size_Callback,
	// Can be nil.
	bind:          Mach0_Bind_Callback,
	apply:         Mach0_Threaded_Apply_Callback,
	user:          rawptr,
	word_size:     u64,
	// Set by the first opcode Threaded for the rest of the file.
	is_threaded:   bool,
	symbols:       Undefined_Symbols,
}

// The registers of the interpreter.
@(private = "file")
State :: struct {
	type:           u8,
	library:        c.int,
	// Negative if they are not set, like symbol.
	segment:        c.int,
	segment_offset: u64,
	segment_size:   u64,
	symbol:         c.int,
	symbol_name:    cstring,
	addend:         i64,
}

// Finds the undefined symbols by name. The table is created for the first name.
@(private = "file")
Undefined_Symbols :: struct {
	// The number of the symbol + 1 or 0.
	slots:   [^]u32,
	mask:    u32,
	created: bool,
}

// Malformed files can have many symbols with the same long name.
@(private = "file")
HASHED_LENGTH :: 64

@(private = "file")
hash_name :: proc "contextless" (name: cstring) -> u32 {
	hash := u32(2166136261)
	bytes := ([^]u8)(name)
	for i := 0; i < HASHED_LENGTH && bytes[i] != 0; i += 1 {
		hash = (hash ~ u32(bytes[i])) * 16777619
	}
	return hash ~ hash >> 15
}

@(private = "file")
undefined_symbol_name :: proc "contextless" (object: ^Mach0_Object($W), number: u32) -> cstring {
	index := u64(object.dysymtab.iundefsym) + u64(number)
	if index >= u64(object.nsymtab) || object.symtab[index].n_strx >= u32(object.symstrlen) {
		return nil
	}
	return cstring(object.symstr[object.symtab[index].n_strx:])
}

@(private = "file")
create_symbols :: proc "contextless" (object: ^Mach0_Object($W), symbols: ^Undefined_Symbols) {
	symbols.created = true
	count := object.dysymtab.nundefsym
	if object.symtab == nil || count >= u32(max(u16)) {
		return
	}
	capacity := u32(16)
	for capacity / 2 < count {
		capacity *= 2
	}
	symbols.slots = ([^]u32)(util.calloc(uint(capacity), size_of(u32)))
	if symbols.slots == nil {
		return
	}
	symbols.mask = capacity - 1
	for number in 0 ..< count {
		name := undefined_symbol_name(object, number)
		if name == nil {
			continue
		}
		index := hash_name(name) & symbols.mask
		// Only the first symbol with a name is found: many equal names in a
		// malformed file must not fill the table.
		is_duplicate := false
		for symbols.slots[index] != 0 && !is_duplicate {
			other := undefined_symbol_name(object, symbols.slots[index] - 1)
			is_duplicate = rawptr(other) == rawptr(name) || util.strcmp(other, name) == 0
			index = (index + 1) & symbols.mask
		}
		if !is_duplicate {
			symbols.slots[index] = number + 1
		}
	}
}

// Hot path. The number of the first undefined symbol with the name, or -1.
@(private = "file")
find_symbol :: proc "contextless" (
	object: ^Mach0_Object($W),
	symbols: ^Undefined_Symbols,
	name: cstring,
) -> c.int {
	if !symbols.created {
		create_symbols(object, symbols)
	}
	if symbols.slots == nil {
		return -1
	}
	for index := hash_name(name) & symbols.mask; symbols.slots[index] != 0; index = (index + 1) & symbols.mask {
		number := symbols.slots[index] - 1
		if util.strcmp(undefined_symbol_name(object, number), name) == 0 {
			return c.int(number)
		}
	}
	return -1
}

@(private = "file")
report_malformed :: proc "contextless" (message: cstring) -> bool {
	log_error(message, "bind_opcodes_foreach")
	return false
}

// Calls the callback for the pointer at the current offset.
@(private = "file")
bind_pointer :: proc "contextless" (visitor: ^Visitor($W), state: ^State) {
	if visitor.bind == nil || !visitor.is_threaded && state.segment < 0 {
		return
	}
	addend := state.addend
	address, offset: u64
	if state.segment >= 0 {
		segment := &visitor.object.segs[state.segment]
		address = u64(segment.vmaddr) + state.segment_offset
		offset = u64(segment.fileoff) + state.segment_offset
		if state.type == MACH0_BIND_TYPE_TEXT_PCREL32 {
			addend -= i64(visitor.object.baddr + address)
		}
	}
	visitor.bind(
		offset,
		address,
		addend,
		u8(visitor.word_size * 8),
		state.library,
		state.symbol,
		state.symbol_name,
		visitor.user,
	)
}

// Whether the pointers of an opcode with a repeat count are in the segment. They
// cannot need more space than the file has, which limits the count in malformed
// files whose segments have a huge size in memory. step is not 0.
@(private = "file")
fits_in_segment :: proc "contextless" (state: ^State, file_size, count, step: u64) -> bool {
	space := min(state.segment_size, file_size)
	if count == 0 {
		return true
	}
	if state.segment_offset >= space {
		return false
	}
	if count > (space - state.segment_offset - 1) / step + 1 {
		return false
	}
	size, size_overflow := intrinsics.overflow_mul(count, step)
	_, end_overflow := intrinsics.overflow_add(state.segment_offset, size)
	return !size_overflow && !end_overflow
}

// Moves the offset after a pointer and skip bytes. The offset must not overflow:
// the opcodes could bind the same pointers almost forever.
@(private = "file")
advance :: proc "contextless" (visitor: ^Visitor($W), state: ^State, skip: u64) -> bool {
	step, step_overflow := intrinsics.overflow_add(skip, visitor.word_size)
	offset, overflow := intrinsics.overflow_add(state.segment_offset, step)
	if step_overflow || overflow {
		return false
	}
	state.segment_offset = offset
	return true
}

@(private = "file")
bind_repeatedly :: proc "contextless" (visitor: ^Visitor($W), state: ^State, count, skip: u64) -> bool {
	MALFORMED :: "mach0: malformed ULEB TIMES bind opcode\n"
	step, overflow := intrinsics.overflow_add(skip, visitor.word_size)
	if overflow || !fits_in_segment(state, visitor.object.size, count, step) {
		return report_malformed(MALFORMED)
	}
	if !visitor.is_threaded && state.segment < 0 {
		state.segment_offset += count * step
		return true
	}
	for _ in 0 ..< count {
		bind_pointer(visitor, state)
		state.segment_offset += step
	}
	return true
}

@(private = "file")
visit_threaded :: proc "contextless" (
	visitor: ^Visitor($W),
	state: ^State,
	immediate: u8,
	cursor: ^[^]u8,
	end: [^]u8,
) {
	switch immediate {
	case MACH0_BIND_THREADED_SET_TABLE_SIZE:
		visitor.is_threaded = true
		size := mach0_read_uleb128(cursor, end)
		if size == 0 || size > u64(max(u16)) {
			log_error(
				"mach0: BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB size is wrong\n",
				"bind_opcodes_foreach",
			)
			return
		}
		visitor.table_size(size, visitor.user)
		state.symbol = 0
	case MACH0_BIND_THREADED_APPLY:
		if state.segment >= 0 {
			visitor.apply(state.segment, state.segment_offset, visitor.user)
		}
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"mach0: unexpected BIND_OPCODE_THREADED sub-opcode: 0x%x\n",
			u32(immediate),
		)
	}
}

// Skips the name at the cursor. Returns nil if there is no terminator before the
// last byte.
@(private = "file")
read_symbol_name :: proc "contextless" (cursor: ^[^]u8, end: [^]u8) -> cstring {
	name := cstring(cursor^)
	for {
		is_last := cursor[0] == 0
		cursor^ = cursor[1:]
		if is_last || uintptr(cursor^) >= uintptr(end) {
			break
		}
	}
	return name if cursor^ != end else nil
}

// Hot path. Executes the opcodes of a table, which has a zero after its end or
// is followed by another table. Returns false if the opcodes are malformed.
@(private = "file")
visit_table :: proc "contextless" (visitor: ^Visitor($W), opcodes: []u8, is_lazy: bool) -> bool {
	object := visitor.object
	state := State {
		segment      = -1,
		segment_size = u64(object.segs[0].vmsize),
		symbol       = -1,
	}
	cursor := raw_data(opcodes)
	end := cursor[len(opcodes):]
	for uintptr(cursor) < uintptr(end) {
		immediate := cursor[0] & MACH0_BIND_IMMEDIATE_MASK
		opcode := Mach0_Bind_Opcode(cursor[0] & MACH0_BIND_OPCODE_MASK)
		cursor = cursor[1:]
		switch opcode {
		case .Done:
			// The entries of the lazy table end with this.
			if !is_lazy {
				return true
			}
		case .Threaded:
			visit_threaded(visitor, &state, immediate, &cursor, end)
		case .Set_Dylib_Ordinal_Imm:
			state.library = c.int(immediate)
		case .Set_Dylib_Ordinal_Uleb:
			state.library = c.int(mach0_read_uleb128(&cursor, end))
		case .Set_Dylib_Special_Imm:
			state.library = c.int(i8(MACH0_BIND_OPCODE_MASK | immediate)) if immediate != 0 else 0
		case .Set_Symbol_Trailing_Flags_Imm:
			state.symbol_name = read_symbol_name(&cursor, end)
			if state.symbol_name != nil && !visitor.is_threaded {
				state.symbol = find_symbol(object, &visitor.symbols, state.symbol_name)
			}
		case .Set_Type_Imm:
			state.type = immediate
		case .Set_Addend_Sleb:
			state.addend = util.rz_sleb128(&cursor, end)
		case .Set_Segment_And_Offset_Uleb:
			state.segment = c.int(immediate)
			if state.segment >= object.nsegs {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"mach0: BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB has unexistent segment %d\n",
					state.segment,
				)
				return false
			}
			state.segment_offset = mach0_read_uleb128(&cursor, end)
			state.segment_size = u64(object.segs[state.segment].vmsize)
		case .Add_Addr_Uleb:
			state.segment_offset += mach0_read_uleb128(&cursor, end)
		case .Do_Bind:
			if !visitor.is_threaded && state.segment_offset >= state.segment_size {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"mach0: malformed DO bind opcode 0x%llx\n",
					state.segment_offset,
				)
				return false
			}
			bind_pointer(visitor, &state)
			if visitor.is_threaded {
				state.symbol += 1
			} else {
				state.segment_offset += visitor.word_size
			}
		case .Do_Bind_Add_Addr_Uleb:
			MALFORMED :: "mach0: malformed ADDR ULEB bind opcode\n"
			if state.segment_offset >= state.segment_size {
				return report_malformed(MALFORMED)
			}
			bind_pointer(visitor, &state)
			if !advance(visitor, &state, mach0_read_uleb128(&cursor, end)) {
				return report_malformed(MALFORMED)
			}
		case .Do_Bind_Add_Addr_Imm_Scaled:
			MALFORMED :: "mach0: malformed IMM SCALED bind opcode\n"
			if state.segment_offset >= state.segment_size {
				return report_malformed(MALFORMED)
			}
			bind_pointer(visitor, &state)
			if !advance(visitor, &state, u64(immediate) * visitor.word_size) {
				return report_malformed(MALFORMED)
			}
		case .Do_Bind_Uleb_Times_Skipping_Uleb:
			count := mach0_read_uleb128(&cursor, end)
			skip := mach0_read_uleb128(&cursor, end)
			bind_repeatedly(visitor, &state, count, skip) or_return
		case:
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"mach0: unknown bind opcode 0x%02x in dyld_info\n",
				u32(cursor[0]),
			)
			return false
		}
	}
	return true
}

// Calls the callbacks for the opcodes of the normal, lazy and weak binds.
mach0_visit_binds :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	table_size: Mach0_Table_Size_Callback,
	bind: Mach0_Bind_Callback,
	apply: Mach0_Threaded_Apply_Callback,
	user: rawptr,
) {
	info := object.dyld_info
	if info == nil || info.bind_size == 0 && info.lazy_bind_size == 0 || object.segs == nil || object.nsegs <= 0 {
		return
	}
	bind_size, lazy_size, weak_size := u64(info.bind_size), u64(info.lazy_bind_size), u64(info.weak_bind_size)
	size := bind_size + lazy_size + weak_size
	if u64(info.bind_off) + bind_size + lazy_size > object.size ||
	   u64(info.lazy_bind_off) + lazy_size > object.size ||
	   u64(info.weak_bind_off) + weak_size > object.size ||
	   size > u64(max(u32)) {
		return
	}
	opcodes := ([^]u8)(util.calloc(1, uint(size) + 1))
	if opcodes == nil {
		return
	}
	if !mach0_read_bytes(buffer, u64(info.bind_off), opcodes, bind_size) ||
	   !mach0_read_bytes(buffer, u64(info.lazy_bind_off), opcodes[bind_size:], lazy_size) ||
	   !mach0_read_bytes(buffer, u64(info.weak_bind_off), opcodes[bind_size + lazy_size:], weak_size) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"mach0: read (dyld_info bind) at 0x%08llx\n",
			u64(info.bind_off),
		)
		util.free(opcodes)
		return
	}
	visitor := Visitor(W) {
		object     = object,
		table_size = table_size,
		bind       = bind,
		apply      = apply,
		user       = user,
		word_size  = mach0_word_size(object),
	}
	if visit_table(&visitor, opcodes[:bind_size], false) &&
	   visit_table(&visitor, opcodes[bind_size:][:lazy_size], true) {
		visit_table(&visitor, opcodes[bind_size + lazy_size:][:weak_size], false)
	}
	util.free(visitor.symbols.slots)
	util.free(opcodes)
}

// The size of a pointer in the file.
mach0_word_size :: proc "contextless" (object: ^Mach0_Object($W)) -> u64 {
	return u64(max(mach0_bits(object) / 8, 4))
}
