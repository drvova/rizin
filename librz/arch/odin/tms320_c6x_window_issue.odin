// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Issuing the instructions of one cycle of C6000 code: each one runs against the
// state the cycle found, and what it writes is kept in locals until the cycle it
// lands in, unless nothing could tell the difference.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// How many packets ahead a hazard is looked for, enough for the longest delay.
@(private = "file")
LOOKAHEAD :: 16

// Instructions one cycle may issue: a packet, and the stages of a loop beside it.
C6X_CYCLE_SLOTS :: 32

// A register an instruction writes.
C6x_Write :: struct {
	register:    cstring,
	conditional: bool, // written only on some paths through the instruction
	delay:       u32, // delay slots before it lands
	staged:      bool, // kept in flight rather than written in place
	counted:     bool, // a BDEC counting the register down
	logged:      bool, // in the predicate log
	value:       C6x_Local, // holds it, when staged
	flag:        C6x_Local, // says whether it was written, when staged and conditional
}

// An instruction of the cycle being issued.
C6x_Issue :: struct {
	insn:           ^C6x_Instruction,
	addr:           u64,
	body:           ^il.Effect,
	writes:         [8]C6x_Write,
	write_count:    int,
	at_once:        bool, // what it writes lands with the cycle, whatever the delay slots of its instruction
	jumps:          bool, // it is a branch
	conditional:    bool, // taken on some paths only
	target_known:   bool,
	target_address: u64,
	taken:          C6x_Local,
	target:         C6x_Local,
}

// The instructions of one cycle. It owns their bodies.
C6x_Cycle :: struct {
	issues: [C6X_CYCLE_SLOTS]C6x_Issue,
	count:  int,
}

// The code which issues after a cycle, for looking for hazards in it. It is not
// known when the code there is not all that issues.
C6x_Ahead :: struct {
	pc:    u64,
	cycle: u32,
	known: bool,
}

// Whether an instruction names the register in an operand, tests it as its
// predicate or reaches it implicitly. Over-approximating is safe: it only keeps a
// result in flight where it could have been written at once.
@(private = "file")
is_touching :: proc "contextless" (insn: ^C6x_Instruction, register: cstring) -> bool {
	if c6x_same_register(c6x_pred_reg_name(insn.creg), register) {
		return true
	}
	for &operand in insn.ops[:insn.nops] {
		#partial switch operand.kind {
		case .Reg, .Regpair, .Regquad:
			for i in 0 ..< c6x_register_count(operand.kind) {
				if c6x_same_register(c6x_register_name(operand.v.reg, i), register) {
					return true
				}
			}
		case .Mem:
			memory := &operand.v.mem
			if c6x_same_register(c6x_il_reg(u8(memory.base_side), memory.base), register) ||
			   c6x_same_register(c6x_il_reg(u8(memory.base_side), memory.off_reg), register) {
				return true
			}
		case .Ctrlreg:
			if c6x_same_register(operand.v.ctrl, register) {
				return true
			}
		}
	}
	if insn.id == .Dint || insn.id == .Rint {
		return register == "csr" || register == "tsr"
	}
	return false
}

// Whether a slot writes memory, i.e. is a store.
c6x_is_store :: proc "contextless" (insn: ^C6x_Instruction) -> bool {
	return insn.nops != 0 && insn.ops[insn.nops - 1].kind == .Mem
}

// The cycles an execute packet takes: one, or as many as its multi-cycle NOP.
c6x_packet_cycles :: proc "contextless" (insns: []C6x_Instruction) -> u32 {
	extra: u8
	for &insn in insns {
		extra = max(extra, c6x_nop_cycles(&insn))
	}
	return 1 + u32(extra)
}

// The delay slots of a write: those of the result of the instruction when the
// register is its destination, none for an address update or the like.
@(private = "file")
write_delay :: proc "contextless" (insn: ^C6x_Instruction, register: cstring) -> u32 {
	if insn.nops == 0 {
		return 0
	}
	destination := &insn.ops[insn.nops - 1]
	for i in 0 ..< c6x_register_count(destination.kind) {
		if c6x_same_register(c6x_register_name(destination.v.reg, i), register) {
			// the odd register of a pair may land a cycle late, a quad lands at once
			return u32(c6x_delay_slots(insn, destination.kind == .Regpair && i != 0))
		}
	}
	return 0
}

// Collect the registers which an instruction writes, noting those written on some
// paths only. False when there are too many.
c6x_collect_writes :: proc "contextless" (effect: ^il.Effect, conditional: bool, issue: ^C6x_Issue) -> bool {
	if effect == nil {
		return true
	}
	#partial switch effect.code {
	case .Set:
		set := &effect.op.set
		if set.is_local {
			return true
		}
		for &write in issue.writes[:issue.write_count] {
			if c6x_same_register(write.register, set.name) {
				write.conditional &= conditional
				return true
			}
		}
		if issue.write_count >= len(issue.writes) {
			return false
		}
		issue.writes[issue.write_count] = {
			register    = set.name,
			conditional = conditional,
			delay       = issue.at_once ? 0 : write_delay(issue.insn, set.name),
		}
		issue.write_count += 1
		return true
	case .Seq:
		return(
			c6x_collect_writes(effect.op.seq.x, conditional, issue) &&
			c6x_collect_writes(effect.op.seq.y, conditional, issue) \
		)
	case .Branch:
		return(
			c6x_collect_writes(effect.op.branch.true_effect, true, issue) &&
			c6x_collect_writes(effect.op.branch.false_effect, true, issue) \
		)
	case .Repeat:
		return c6x_collect_writes(effect.op.repeat.data_effect, true, issue)
	case .Blk:
		return(
			c6x_collect_writes(effect.op.blk.data_effect, conditional, issue) &&
			c6x_collect_writes(effect.op.blk.control_effect, conditional, issue) \
		)
	}
	return true
}

// Set the flag after every write of the register, so a later write-back knows
// whether the instruction wrote it.
@(private = "file")
flag_writes :: proc "contextless" (effect: ^il.Effect, register: cstring, flag: C6x_Local) -> ^il.Effect {
	if effect == nil {
		return nil
	}
	#partial switch effect.code {
	case .Set:
		if !effect.op.set.is_local && c6x_same_register(effect.op.set.name, register) {
			return il_seq(effect, c6x_set_local(flag, il_true()))
		}
	case .Seq:
		seq := &effect.op.seq
		seq.x = flag_writes(seq.x, register, flag)
		seq.y = flag_writes(seq.y, register, flag)
	case .Branch:
		branch := &effect.op.branch
		branch.true_effect = flag_writes(branch.true_effect, register, flag)
		branch.false_effect = flag_writes(branch.false_effect, register, flag)
	case .Repeat:
		repeat := &effect.op.repeat
		repeat.data_effect = flag_writes(repeat.data_effect, register, flag)
	}
	return effect
}

// Replace the jump in the effect by setting the taken flag and the target of the
// branch, so the instruction can run at issue and the transfer happen cycles
// later. Clears ok when the effect jumps in more than one place.
c6x_capture_jump :: proc "contextless" (
	effect: ^il.Effect,
	conditional: bool,
	issue: ^C6x_Issue,
	ok: ^bool,
) -> ^il.Effect {
	if effect == nil || !ok^ {
		return effect
	}
	#partial switch effect.code {
	case .Jmp:
		if issue.jumps {
			ok^ = false
			return effect
		}
		issue.jumps = true
		issue.conditional = conditional
		destination := effect.op.jmp.destination
		effect.op.jmp.destination = nil
		il.rz_il_op_effect_free(effect)
		target, taken: ^il.Effect
		if destination.code == .Bitv {
			issue.target_known = true
			issue.target_address = util.rz_bv_to_ut64(destination.op.bitv.value)
			il.rz_il_op_pure_free(destination)
		} else {
			target = c6x_set_local(issue.target, destination)
		}
		if conditional {
			taken = c6x_set_local(issue.taken, il_true())
		}
		if target != nil && taken != nil {
			return il_seq(target, taken)
		}
		return target != nil ? target : taken != nil ? taken : il_nop()
	case .Seq:
		seq := &effect.op.seq
		seq.x = c6x_capture_jump(seq.x, conditional, issue, ok)
		seq.y = c6x_capture_jump(seq.y, conditional, issue, ok)
		// a jump replaced by nothing leaves a NOP not worth keeping
		kept: ^il.Effect
		if seq.y != nil && seq.y.code == .Nop {
			kept = seq.x
			seq.x = nil
		} else if seq.x != nil && seq.x.code == .Nop {
			kept = seq.y
			seq.y = nil
		}
		if kept != nil {
			il.rz_il_op_effect_free(effect)
			return kept
		}
	case .Branch:
		branch := &effect.op.branch
		branch.true_effect = c6x_capture_jump(branch.true_effect, true, issue, ok)
		branch.false_effect = c6x_capture_jump(branch.false_effect, true, issue, ok)
	case .Goto:
		ok^ = false
	}
	return effect
}

// Whether the effect transfers control.
c6x_is_jumping :: proc "contextless" (effect: ^il.Effect) -> bool {
	if effect == nil {
		return false
	}
	#partial switch effect.code {
	case .Jmp, .Goto:
		return true
	case .Seq:
		return c6x_is_jumping(effect.op.seq.x) || c6x_is_jumping(effect.op.seq.y)
	case .Branch:
		return c6x_is_jumping(effect.op.branch.true_effect) || c6x_is_jumping(effect.op.branch.false_effect)
	case .Blk:
		return c6x_is_jumping(effect.op.blk.control_effect)
	}
	return false
}

// Whether a packet issuing up to the cycle due touches the register, following
// the fallthrough path.
@(private = "file")
is_touched_ahead :: proc "contextless" (
	window: ^C6x_Window,
	start: u64,
	first_cycle: u32,
	register: cstring,
	due: u32,
) -> bool {
	pc, cycle := start, first_cycle
	for _ in 0 ..< LOOKAHEAD {
		if cycle > due {
			break
		}
		insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
		packet: C6x_Packet = ---
		count := window.read(window.user, pc, &insns[0], &packet)
		if count == 0 {
			return false
		}
		for &insn in insns[:count] {
			if is_touching(&insn, register) {
				return true
			}
		}
		cycle += c6x_packet_cycles(insns[:count])
		pc = packet.next
	}
	return false
}

// Whether a result in flight is touched before it lands.
c6x_is_hazard_ahead :: #force_no_inline proc "contextless" (window: ^C6x_Window, path: ^C6x_Path) -> bool {
	for landing in c6x_landings(path) {
		if landing.due >= path.cycle &&
		   is_touched_ahead(window, path.pc, path.cycle, landing.register, landing.due) {
			return true
		}
	}
	return false
}

// Whether a packet about to issue holds a branch known not to be taken, on a
// known predicate or a BDEC whose counter ran out, and the address of the packet.
// A lift ending before it loses that, and the code there, such as a loop kernel
// cleared to run once, may not lift without it.
c6x_find_decided_branch :: proc "contextless" (window: ^C6x_Window, path: ^C6x_Path) -> (addr: u64, ok: bool) {
	pc := path.pc
	for _ in 0 ..< C6X_BRANCH_CYCLES {
		insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
		packet: C6x_Packet = ---
		count := window.read(window.user, pc, &insns[0], &packet)
		if count == 0 {
			return 0, false
		}
		for &insn in insns[:count] {
			if counter, predicated, counts := c6x_counter(&insn);
			   counts && c6x_is_counted_out(path, counter, predicated) {
				return pc, true
			}
			// a BDEC on a false predicate is not taken whatever its counter holds
			if (insn.id != .B && insn.id != .Bnop && insn.id != .Bdec) || insn.creg == 0 {
				continue
			}
			flying := false
			for landing in c6x_landings(path) {
				flying ||= c6x_same_register(landing.register, c6x_pred_reg_name(insn.creg))
			}
			known := flying ? .Any : c6x_known_predicate(path, insn.creg, path.cycle)
			if known != .Any && (known == .Nonzero) == insn.z {
				return pc, true
			}
		}
		pc = packet.next
	}
	return 0, false
}

c6x_free_cycle :: proc "contextless" (cycle: ^C6x_Cycle) {
	for &issue in cycle.issues[:cycle.count] {
		il.rz_il_op_effect_free(issue.body)
		issue.body = nil
	}
}

// Capture the jumps and collect the writes of the instructions. Returns how many jump.
@(private = "file")
prepare :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	cycle: ^C6x_Cycle,
) -> (
	jumps: int,
	prepared: bool,
) {
	for &issue in cycle.issues[:cycle.count] {
		if c6x_is_jumping(issue.body) {
			issue.taken = c6x_take_local(path, C6X_TAKEN)
			issue.target = c6x_take_local(path, C6X_TARGETS)
			ok := issue.taken != C6X_NO_LOCAL && issue.target != C6X_NO_LOCAL
			issue.body = c6x_capture_jump(issue.body, false, &issue, &ok)
			if !ok || path.flight_count + jumps >= C6X_WINDOW_FLIGHTS {
				c6x_refuse(window, .Flights, issue.addr)
				return
			}
			jumps += 1
		}
		if !c6x_collect_writes(issue.body, false, &issue) {
			return
		}
	}
	return jumps, true
}

// A write is staged, i.e. kept in a local until it lands, when anything could see
// it early: a later slot of the cycle touching the register, a packet before it
// lands doing so, which the code at the target of a branch may, or an earlier
// result still in flight to it.
@(private = "file")
stage_writes :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	cycle: ^C6x_Cycle,
	ahead: C6x_Ahead,
	jumps: bool,
) {
	// the first cycle a branch, in flight or of this cycle, may fetch from its target
	turn := jumps ? path.cycle + C6X_BRANCH_CYCLES : max(u32)
	for flight in c6x_flights(path) {
		turn = min(turn, flight.issued + C6X_BRANCH_CYCLES)
	}
	issues := cycle.issues[:cycle.count]
	for &issue, i in issues {
		counter, _, counts := c6x_counter(issue.insn)
		for &write in issue.writes[:issue.write_count] {
			if counts {
				index, general := c6x_general_register(write.register)
				write.counted = general && index == counter
			}
			staged := false
			for &later in issues[i + 1:] {
				staged ||= is_touching(later.insn, write.register)
			}
			for landing in c6x_landings(path) {
				staged ||= c6x_same_register(landing.register, write.register)
			}
			if !staged && write.delay != 0 {
				due := path.cycle + write.delay
				staged = !ahead.known || turn <= due || is_touched_ahead(window, ahead.pc, ahead.cycle, write.register, due)
			}
			write.staged = staged
		}
	}
	// every writer of a staged register is staged, so that they land in order
	for &issue in issues {
		for &write in issue.writes[:issue.write_count] {
			for &other in issues {
				for other_write in other.writes[:other.write_count] {
					if other_write.staged && c6x_same_register(other_write.register, write.register) {
						write.staged = true
					}
				}
			}
		}
	}
}

// A staged register as the cycle found it, which each instruction is run against.
@(private = "file")
Snapshot :: struct {
	register: cstring,
	local:    C6x_Local,
	// an instruction of the cycle has written the register since
	dirty:    bool,
}

@(private = "file")
Snapshots :: struct {
	elements: [C6X_SNAPSHOTS.count]Snapshot,
	count:    int,
}

// Take a snapshot of the register unless there is one. False when there are too many.
@(private = "file")
take_snapshot :: proc "contextless" (snapshots: ^Snapshots, register: cstring) -> bool {
	for snapshot in snapshots.elements[:snapshots.count] {
		if c6x_same_register(snapshot.register, register) {
			return true
		}
	}
	if snapshots.count >= len(snapshots.elements) {
		return false
	}
	snapshots.elements[snapshots.count] = {
		register = register,
		local    = C6X_SNAPSHOTS.first + C6x_Local(snapshots.count),
	}
	snapshots.count += 1
	return true
}

@(private = "file")
restore :: proc "contextless" (snapshot: ^Snapshot, steps: ^C6x_Steps) {
	c6x_step(steps, il_setg(snapshot.register, c6x_local_value(snapshot.local)))
	snapshot.dirty = false
}

@(private = "file")
allocate_staged :: proc "contextless" (path: ^C6x_Path, cycle: ^C6x_Cycle, snapshots: ^Snapshots) -> bool {
	for &issue in cycle.issues[:cycle.count] {
		for &write in issue.writes[:issue.write_count] {
			if !write.staged {
				continue
			}
			write.value = c6x_take_local(path, C6X_VALUES)
			write.flag = write.conditional ? c6x_take_local(path, C6X_FLAGS) : C6X_NO_LOCAL
			if write.value == C6X_NO_LOCAL || (write.conditional && write.flag == C6X_NO_LOCAL) {
				return false
			}
			if !take_snapshot(snapshots, write.register) {
				return false
			}
		}
	}
	return true
}

// Put what an instruction has written into flight, or note it when it was written
// in place. False when too much is in flight.
@(private = "file")
track_writes :: proc "contextless" (
	path: ^C6x_Path,
	issue: ^C6x_Issue,
	snapshots: []Snapshot,
	steps: ^C6x_Steps,
	ahead_known: bool,
) -> bool {
	for &write in issue.writes[:issue.write_count] {
		due := path.cycle + write.delay
		creg := c6x_creg_of(write.register)
		if creg != 0 {
			// A slot of a loop may not issue at all, so what it writes is not
			// known. A result with delay slots is logged as it issues for its
			// predicate, which may tell later that it never did.
			if ahead_known {
				if write.delay == 0 || issue.insn.creg != 0 {
					write.logged = c6x_log_write(path, issue.insn, creg, path.cycle, due)
				}
			} else if write.delay == 0 {
				write.logged = c6x_log_unknown_write(path, creg, due)
			}
		}
		if !write.staged {
			// written in place, it still changes in the cycle it lands in
			if creg != 0 && !write.logged {
				c6x_log_unknown_write(path, creg, due)
			}
			c6x_note_write(path, write.register, due, write.counted)
			continue
		}
		c6x_step(steps, c6x_set_local(write.value, il_varg(write.register)))
		for &snapshot in snapshots {
			snapshot.dirty ||= c6x_same_register(snapshot.register, write.register)
		}
		if path.landing_count >= len(path.landings) {
			return false
		}
		path.landings[path.landing_count] = {
			register = write.register,
			value    = write.value,
			flag     = write.flag,
			due      = due,
			counted  = write.counted,
			logged   = write.logged,
		}
		path.landing_count += 1
	}
	return true
}

// Put a branch into flight, unless what is known of its predicate or its counter
// tells that it is not taken.
@(private = "file")
track_branch :: proc "contextless" (path: ^C6x_Path, issue: ^C6x_Issue, ahead_known: bool) {
	insn := issue.insn
	counter, predicated, counts := c6x_counter(insn)
	// only B and BNOP are taken on their predicate alone
	plain := insn.id == .B || insn.id == .Bnop
	known := C6x_Known.Any
	if issue.conditional && insn.creg != 0 && ahead_known {
		known = c6x_known_predicate(path, insn.creg, path.cycle)
	}
	never := known != .Any && (known == .Nonzero) == insn.z
	always := known != .Any && !never && plain
	never ||= issue.conditional && counts && c6x_is_counted_out(path, counter, predicated)
	path.told ||= never || always
	if never {
		c6x_free_local(path, issue.taken)
		c6x_free_local(path, issue.target)
		return
	}
	conditional := issue.conditional && !always
	flight := C6x_Flight {
		issued         = path.cycle,
		taken          = conditional ? issue.taken : C6X_NO_LOCAL,
		target         = issue.target_known ? C6X_NO_LOCAL : issue.target,
		target_address = issue.target_address,
		z              = insn.z,
		addr           = issue.addr,
	}
	if plain && conditional {
		flight.creg = insn.creg
		flight.predicate_written = insn.creg != 0 ? path.predicate_written[insn.creg] : 0
	}
	flight.counter_predicated = predicated
	if counts && issue.conditional {
		flight.counter = u8(counter) + 1
		flight.counter_written = path.counter_written[counter]
	}
	path.flights[path.flight_count] = flight
	path.flight_count += 1
	if !conditional {
		c6x_free_local(path, issue.taken)
	}
	if issue.target_known {
		c6x_free_local(path, issue.target)
	}
}

// Issue the instructions of the current cycle of the path: every one runs against
// the state the cycle found, and what lands later or is read again within the
// cycle goes into flight. A delayed result goes into flight when the code ahead
// touches it before it lands, or when that code is not known. The caller releases
// the cycle.
c6x_issue_cycle :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	steps: ^C6x_Steps,
	cycle: ^C6x_Cycle,
	ahead := C6x_Ahead{},
) -> bool {
	if ahead.known {
		// no branch in flight tells of a cycle before the one it issued in
		floor := path.cycle
		for flight in c6x_flights(path) {
			floor = min(floor, flight.issued)
		}
		c6x_fold_log(path, floor)
	}
	jumps, prepared := prepare(window, path, cycle)
	if !prepared {
		return false
	}
	stage_writes(window, path, cycle, ahead, jumps != 0)
	taken: Snapshots
	if !allocate_staged(path, cycle, &taken) {
		c6x_refuse(window, .Landings, path.pc)
		return false
	}
	snapshots := taken.elements[:taken.count]
	for snapshot in snapshots {
		c6x_step(steps, c6x_set_local(snapshot.local, il_varg(snapshot.register)))
	}
	for &issue in cycle.issues[:cycle.count] {
		// run against the state the cycle found
		for &snapshot in snapshots {
			if snapshot.dirty && is_touching(issue.insn, snapshot.register) {
				restore(&snapshot, steps)
			}
		}
		if issue.jumps && issue.conditional {
			c6x_step(steps, c6x_set_local(issue.taken, il_false()))
		}
		if issue.jumps && !issue.target_known {
			c6x_step(steps, c6x_set_local(issue.target, il_u32(0)))
		}
		for write in issue.writes[:issue.write_count] {
			if write.staged && write.flag != C6X_NO_LOCAL {
				c6x_step(steps, c6x_set_local(write.flag, il_false()))
				issue.body = flag_writes(issue.body, write.register, write.flag)
			}
		}
		if issue.body.code == .Nop {
			// a NOP, or a branch whose transfer comes later
			il.rz_il_op_effect_free(issue.body)
		} else {
			c6x_step(steps, issue.body)
		}
		issue.body = nil
		if !track_writes(path, &issue, snapshots, steps, ahead.known) {
			c6x_refuse(window, .Landings, path.pc)
			return false
		}
		if issue.jumps {
			track_branch(path, &issue, ahead.known)
		}
	}
	// the writes of the cycle land at its end at the earliest
	for &snapshot in snapshots {
		if snapshot.dirty {
			restore(&snapshot, steps)
		}
	}
	return true
}

// Put what an instruction or a part of it does when the guard holds into the
// cycle. Takes the ownership of the body and the guard, which may be nil. With
// at_once its writes land with the cycle.
@(private = "file")
put :: proc "contextless" (
	window: ^C6x_Window,
	cycle: ^C6x_Cycle,
	insn: ^C6x_Instruction,
	addr: u64,
	body: ^il.Effect,
	guard: ^il.Pure,
	at_once: bool,
) -> bool {
	if body == nil {
		c6x_refuse(window, .No_IL, addr, insn.id)
		il.rz_il_op_pure_free(guard)
		return false
	}
	if cycle.count >= len(cycle.issues) {
		c6x_refuse(window, .Cycle_Full, addr)
		il.rz_il_op_effect_free(body)
		il.rz_il_op_pure_free(guard)
		return false
	}
	cycle.issues[cycle.count] = {
		insn    = insn,
		addr    = addr,
		body    = guard != nil ? il_branch(guard, body, il_nop()) : body,
		at_once = at_once,
	}
	cycle.count += 1
	return true
}

// The body of a slot: what it does when it issues. The packet it is issued from
// may be nil.
c6x_slot_body :: proc "contextless" (insn: ^C6x_Instruction, addr: u64, packet: ^C6x_Packet) -> ^il.Effect {
	if insn.id == .Callp && packet != nil {
		// it returns to the execute packet after its own
		return c6x_lift_call(insn, addr, packet.next)
	}
	return c6x_lift(insn, addr)
}

// Add an instruction to the cycle. It runs when the guard holds, which may be nil.
c6x_add_to_cycle :: proc "contextless" (
	window: ^C6x_Window,
	cycle: ^C6x_Cycle,
	insn: ^C6x_Instruction,
	addr: u64,
	packet: ^C6x_Packet,
	guard: ^il.Pure = nil,
) -> bool {
	if !c6x_load_into_base(insn) {
		return put(window, cycle, insn, addr, c6x_slot_body(insn, addr, packet), guard, false)
	}
	// It writes the register twice, so it issues as two: the address lands with
	// the cycle, what it loads after the delay slots.
	again := guard != nil ? il_dup(guard) : nil
	if !put(window, cycle, insn, addr, c6x_lift_load_part(insn, addr, true), guard, true) {
		il.rz_il_op_pure_free(again)
		return false
	}
	return put(window, cycle, insn, addr, c6x_lift_load_part(insn, addr, false), again, false)
}

// Add the slots of a packet from the first one on: a load and a store to the same
// location in one cycle load the old value (SPRUFE8B 4.2), so the slots reading
// memory run first.
c6x_add_packet :: proc "contextless" (
	window: ^C6x_Window,
	cycle: ^C6x_Cycle,
	insns: []C6x_Instruction,
	packet: ^C6x_Packet,
	first := 0,
) -> bool {
	return(
		c6x_add_packet_slots(window, cycle, insns, packet, first, false) &&
		c6x_add_packet_slots(window, cycle, insns, packet, first, true) \
	)
}

// Add the stores of a packet from the first slot on, or its other slots.
c6x_add_packet_slots :: proc "contextless" (
	window: ^C6x_Window,
	cycle: ^C6x_Cycle,
	insns: []C6x_Instruction,
	packet: ^C6x_Packet,
	first: int,
	stores: bool,
) -> bool {
	for i in first ..< len(insns) {
		insn := &insns[i]
		if c6x_is_store(insn) == stores && !c6x_add_to_cycle(window, cycle, insn, packet.slots[i].addr, packet) {
			return false
		}
	}
	return true
}
