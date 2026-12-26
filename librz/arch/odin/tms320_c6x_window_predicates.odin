// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// What a lift of C6000 code knows of the predicate registers and the counters of
// BDECs: the outcome of a branch decides the others which depend on the same
// value, so that no path is lifted which the code can not take.
package rz_arch

// The creg code testing the register, 0 when it is no predicate register.
c6x_creg_of :: proc "contextless" (register: cstring) -> u8 {
	for creg in u8(1) ..< 7 {
		if c6x_same_register(c6x_pred_reg_name(creg), register) {
			return creg
		}
	}
	return 0
}

// The index of a general register, A0 to A31 then B0 to B31.
c6x_general_register :: proc "contextless" (register: cstring) -> (index: int, ok: bool) {
	text := ([^]u8)(register)
	if (text[0] != 'a' && text[0] != 'b') || text[1] < '0' || text[1] > '9' {
		return
	}
	number := int(text[1] - '0')
	if text[2] != 0 {
		if text[2] < '0' || text[2] > '9' || text[3] != 0 {
			return
		}
		number = number * 10 + int(text[2] - '0')
	}
	if number >= 32 {
		return
	}
	return text[0] == 'b' ? 32 + number : number, true
}

// The register an instruction counts down when it is a BDEC taken on that
// register alone: unpredicated, or predicated on the counter not being zero.
c6x_counter :: proc "contextless" (insn: ^C6x_Instruction) -> (index: int, predicated, ok: bool) {
	if insn.id != .Bdec || insn.nops < 2 || insn.ops[1].kind != .Reg {
		return
	}
	register := c6x_register_name(insn.ops[1].v.reg)
	predicated = insn.creg != 0
	if predicated && (insn.z || !c6x_same_register(c6x_pred_reg_name(insn.creg), register)) {
		return
	}
	index, ok = c6x_general_register(register)
	return
}

// Forget what is known of the predicate registers, as where cycles are counted anew.
c6x_reset_log :: proc "contextless" (path: ^C6x_Path) {
	path.log_count = 0
	path.log_floor = 0
	path.log_base = {}
	for &landing in c6x_landings(path) {
		// the log has what is in flight no longer
		landing.logged = false
	}
}

// Whether an entry tells nothing yet as the cycle starts: a write lands at the end of its cycle.
@(private = "file")
is_after :: proc "contextless" (entry: C6x_Log_Entry, cycle: u32) -> bool {
	return entry.cycle > cycle || (entry.cycle == cycle && entry.kind != .Is)
}

// Whether a register is written under a predicate of this value.
@(private = "file")
is_true :: proc "contextless" (value: C6x_Known, z: bool) -> bool {
	return (value == .Nonzero) != z
}

// What is known of the predicate registers as the cycle starts.
@(private = "file")
replay :: proc "contextless" (path: ^C6x_Path, cycle: u32) -> C6x_Known_Predicates {
	known := path.log_base
	found := known // what the cycle of the entry found
	at := path.log_floor
	for entry in path.log[:path.log_count] {
		if is_after(entry, cycle) {
			break
		}
		if entry.cycle != at {
			found = known
			at = entry.cycle
		}
		if entry.kind == .Is {
			known[entry.creg] = entry.value
			found[entry.creg] = entry.value
			continue
		}
		value := entry.kind == .Copy ? found[entry.source] : entry.value
		if entry.guard == 0 {
			known[entry.creg] = value
			continue
		}
		guard := found[entry.guard]
		if entry.guard_cycle != entry.cycle {
			// tested cycles before it lands, which the log may not reach back to
			guard = .Any
			if entry.guard_cycle >= path.log_floor {
				then := replay(path, entry.guard_cycle)
				guard = then[entry.guard]
			}
		}
		if guard == .Any {
			// written or not
			if known[entry.creg] != value {
				known[entry.creg] = .Any
			}
		} else if is_true(guard, entry.guard_z) {
			known[entry.creg] = value
		}
	}
	return known
}

// Start the log at the cycle, which nothing a branch may yet tell is older than.
c6x_fold_log :: proc "contextless" (path: ^C6x_Path, cycle: u32) {
	if cycle <= path.log_floor {
		return
	}
	known := replay(path, cycle)
	kept := 0
	for entry in path.log[:path.log_count] {
		if is_after(entry, cycle) {
			path.log[kept] = entry
			kept += 1
		}
	}
	path.log_count = kept
	path.log_floor = cycle
	path.log_base = known
}

// Add an entry in the order of its cycle. Returns whether the log holds it: a
// write before the cycle the log starts in is not kept.
@(private = "file")
add_entry :: proc "contextless" (path: ^C6x_Path, entry: C6x_Log_Entry) -> bool {
	if path.log_count == C6X_PREDICATE_LOG {
		// start over past everything logged, knowing nothing
		last := max(path.log[path.log_count - 1].cycle, entry.cycle)
		c6x_reset_log(path)
		path.log_floor = last + 1
	}
	if entry.cycle < path.log_floor {
		if entry.kind != .Is {
			path.log_base[entry.creg] = .Any
		} else if path.predicate_written[entry.creg] <= entry.cycle {
			// not written since, so the first cycle of the log found the same
			path.log_base[entry.creg] = entry.value
		}
		return false
	}
	at := 0
	for at < path.log_count {
		other := path.log[at]
		if other.cycle > entry.cycle || (other.cycle == entry.cycle && entry.kind == .Is && other.kind != .Is) {
			break
		}
		at += 1
	}
	copy(path.log[at + 1:path.log_count + 1], path.log[at:path.log_count])
	path.log[at] = entry
	path.log_count += 1
	return true
}

// Note that a predicate register is found to have a value as the cycle starts.
c6x_log_found :: proc "contextless" (path: ^C6x_Path, creg: u8, cycle: u32, value: C6x_Known) {
	add_entry(path, {cycle = cycle, kind = .Is, creg = creg, value = value, guard_cycle = cycle})
}

// Note that a predicate register is written with anything at the end of the
// cycle. Returns whether the log holds the write.
c6x_log_unknown_write :: proc "contextless" (path: ^C6x_Path, creg: u8, cycle: u32) -> bool {
	return add_entry(path, {cycle = cycle, kind = .Set, creg = creg, guard_cycle = cycle})
}

// What is known of the predicate register as the cycle starts.
c6x_known_predicate :: proc "contextless" (path: ^C6x_Path, creg: u8, cycle: u32) -> C6x_Known {
	register := c6x_pred_reg_name(creg)
	if register == nil {
		return .Any
	}
	for landing in c6x_landings(path) {
		// a result landing before then is not in the log yet
		if landing.due < cycle && !landing.logged && c6x_same_register(landing.register, register) {
			return .Any
		}
	}
	known := replay(path, cycle)
	return known[creg & 7]
}

// Note in the log that a branch on a predicate alone was taken, or not.
c6x_log_outcome :: proc "contextless" (path: ^C6x_Path, flight: C6x_Flight, taken: bool) {
	if flight.creg != 0 {
		c6x_log_found(path, flight.creg, flight.issued, taken != flight.z ? .Nonzero : .Zero)
	}
}

// Note in the log that an instruction issuing in the cycle writes the predicate
// register at the end of the cycle it lands in: with a constant or another
// predicate register when it moves one. Its own predicate is tested as it
// issues, also when the result lands later. Returns whether the log holds the
// write, or the instruction does not issue.
c6x_log_write :: proc "contextless" (path: ^C6x_Path, insn: ^C6x_Instruction, creg: u8, cycle, lands: u32) -> bool {
	entry := C6x_Log_Entry {
		cycle       = lands,
		kind        = .Set,
		creg        = creg,
		guard       = insn.creg,
		guard_z     = insn.z,
		guard_cycle = cycle,
	}
	if lands != cycle {
		guard := insn.creg != 0 ? c6x_known_predicate(path, insn.creg, cycle) : .Any
		if guard != .Any {
			if !is_true(guard, insn.z) {
				return true
			}
			entry.guard = 0
			entry.guard_z = false
		}
		return add_entry(path, entry)
	}
	source := &insn.ops[0]
	#partial switch insn.id {
	case .Zero:
		entry.value = .Zero
	case .Mvk:
		if insn.nops == 2 && source.kind == .Imm {
			entry.value = source.v.imm.value != 0 ? .Nonzero : .Zero
		}
	case .Mv:
		if insn.nops == 2 && source.kind == .Reg {
			if from := c6x_creg_of(c6x_register_name(source.v.reg)); from != 0 {
				entry.kind = .Copy
				entry.source = from
			}
		}
	}
	return add_entry(path, entry)
}

// Note that the register was written in the cycle, for telling whether two
// branches tested the same value: of their predicate, or of the counter of a
// BDEC, which its own counting down leaves as a later one finds it when it is
// not taken.
c6x_note_write :: proc "contextless" (path: ^C6x_Path, register: cstring, cycle: u32, counted: bool) {
	if creg := c6x_creg_of(register); creg != 0 {
		path.predicate_written[creg] = max(path.predicate_written[creg], cycle + 1)
	}
	if counted {
		return
	}
	if index, ok := c6x_general_register(register); ok {
		path.counter_written[index] = max(path.counter_written[index], cycle + 1)
	}
}

// Whether two branches are taken on one value of one predicate register: it was
// not written between their tests.
c6x_is_same_test :: proc "contextless" (a, b: C6x_Flight) -> bool {
	early, late := a, b
	if a.issued > b.issued {
		early, late = b, a
	}
	return a.creg != 0 && a.creg == b.creg && late.predicate_written <= early.issued
}

// Whether a BDEC issued after another one on the same counter is not taken
// because that one was not: a counter below zero, or zero under the predicate,
// stays so until something else writes it.
@(private = "file")
is_counted_out_by :: proc "contextless" (flight, earlier: C6x_Flight) -> bool {
	return(
		earlier.counter != 0 &&
		earlier.counter == flight.counter &&
		(flight.counter_predicated || !earlier.counter_predicated) &&
		flight.issued > earlier.issued &&
		flight.counter_written <= earlier.issued \
	)
}

// Note that a BDEC was not taken: nor is a later one on its counter, until
// something else writes it.
c6x_note_counted_out :: proc "contextless" (path: ^C6x_Path, flight: C6x_Flight) {
	if flight.counter == 0 {
		return
	}
	index := flight.counter - 1
	out := path.counter_out[index]
	if out != 0 && path.counter_written[index] < out && out <= flight.issued + 1 {
		return // an earlier one still holds
	}
	path.counter_out[index] = flight.issued + 1
	path.counter_out_predicated[index] = flight.counter_predicated
}

// Whether a BDEC on the counter issuing now is known not to be taken.
c6x_is_counted_out :: proc "contextless" (path: ^C6x_Path, index: int, predicated: bool) -> bool {
	out := path.counter_out[index]
	return out != 0 && path.counter_written[index] < out && (predicated || !path.counter_out_predicated[index])
}

// Settle the branches in flight that the outcome of a branch decides: what it
// tells of its predicate, and of those written from it since, takes the ones on
// a value now known and drops the others, as it does the BDECs a BDEC not taken
// counts out. Left undecided, a path the IL cannot take would still be lifted,
// and analysis would find edges that are not there.
c6x_settle :: proc "contextless" (path: ^C6x_Path, outcome: C6x_Flight, taken: bool) {
	if !taken {
		c6x_note_counted_out(path, outcome)
	}
	c6x_log_outcome(path, outcome, taken)
	kept := 0
	for other in c6x_flights(path) {
		flight := other
		if !taken && is_counted_out_by(flight, outcome) {
			c6x_free_flight(path, flight)
			continue
		}
		known := C6x_Known.Any
		if c6x_is_same_test(outcome, flight) {
			known = taken != outcome.z ? .Nonzero : .Zero
		} else if flight.creg != 0 && flight.taken != C6X_NO_LOCAL {
			// what the outcome tells of its predicate, through the writes since
			known = c6x_known_predicate(path, flight.creg, flight.issued)
		}
		if known != .Any {
			if !is_true(known, flight.z) {
				c6x_free_flight(path, flight)
				continue
			}
			c6x_free_local(path, flight.taken)
			flight.taken = C6X_NO_LOCAL
		}
		path.flights[kept] = flight
		kept += 1
	}
	path.flight_count = kept
}
