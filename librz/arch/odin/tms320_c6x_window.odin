// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifting C6000 code over the cycles its effects take to land.
//
// Every instruction of an execute packet reads the register file as it stood when
// the packet issued, and most write it at the end of that cycle; others land
// later, a load four cycles on and a double-precision multiply nine (SPRUFE8B
// 3.4). A branch takes effect five cycles after it issues, and the packets issued
// in between still run. So the IL at an address covers more than the execute
// packet there: the cycles until every effect it starts has landed, or at least
// until nothing reads a register that is still in flight. For a packet
// "ldw *a4,a5 || b L" and five single-cycle packets after it:
//
//     cycle    0            1     2     3     4     5     6
//     issues   ldw || b L   P1    P2    P3    P4    P5    L
//     ldw      reads a4 --------------------------> a5 written
//     b L      issues ----------------------------------> control at L
//              |<--------------- one op --------------->|
//     its IL   (seq (set v (loadw a4)) P1 P2 P3 P4 (set a5 (var v)) P5 (jmp L))
//
// The packets are issued cycle by cycle, a multi-cycle NOP counting all its
// cycles. A branch's taken flag and target are kept in locals like the results in
// flight, and the transfer happens at its cycle; a branch issued in the delay slots
// of another one is followed into the target of the first one, where the second
// takes over. A result still in flight as a branch is taken lands in the code at
// the target: that code is followed until it has when it touches the register
// before then. Otherwise the result is written at the transfer, as it is for a
// computed target, whose code is not in hand.
//
// Every conditional branch in flight doubles the paths to lift, and few of them
// can be taken, so what the outcome of a branch tells settles the others it
// decides, see tms320_c6x_window_predicates.odin. A path forks where a branch it
// cannot decide takes effect, into two that each run to their own end, so no
// effect follows a jump:
//
//     [b0] b L issued at cycle 0:   (seq P0 P1 P2 P3 P4 P5
//                                     (branch (var taken)
//                                       (seq <what is in flight lands> (jmp L))
//                                       (seq P6 ...)))
//
// Lifting a path is recursive, and a lift may nest hundreds of paths. The procedures
// with decoded packets or a cycle in their frame return before the next path is run
// and are never inlined, which keeps them out of the frames that nest.
//
// The three kinds of loops which run as the body of a repeat are in
// tms320_c6x_window_loop.odin, tms320_c6x_window_branch.odin and
// tms320_c6x_window_round.odin.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
Issue_Result :: enum {
	Failed,
	Issued,
	Loop, // not issued: the packet starts a SPLOOP
}

// Issue the execute packet the path is at from the slot there on, in the current
// cycle, beside the epilog of a loop draining in it.
@(private = "file")
issue_packet :: #force_no_inline proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, steps: ^C6x_Steps) -> Issue_Result {
	if window.packets == 0 || window.work == 0 {
		c6x_refuse(window, .Packets, path.pc)
		return .Failed
	}
	insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
	packet: C6x_Packet = ---
	count := int(window.read(window.user, path.pc, &insns[0], &packet))
	if count == 0 || (packet.n == 1 && packet.slots[0].header) {
		c6x_refuse(window, .No_Packet, path.pc)
		return .Failed
	}
	first := c6x_first_slot(&packet, count, path.pc)
	if first == count {
		return .Failed
	}
	if c6x_is_sploop(&insns[first]) {
		return .Loop
	}
	window.packets -= 1
	window.work -= 1
	cycles := c6x_packet_cycles(insns[first:count])
	// while an epilog drains, every cycle of a multi-cycle NOP issues its slots
	draining := path.epilog != nil
	next_cycle := path.cycle + (draining ? 1 : cycles)
	cycle: C6x_Cycle = ---
	cycle.count = 0
	ok :=
		c6x_add_packet_slots(window, &cycle, insns[:count], &packet, first, false) &&
		c6x_add_epilog_slots(window, path, &cycle, false) &&
		c6x_add_packet_slots(window, &cycle, insns[:count], &packet, first, true) &&
		c6x_add_epilog_slots(window, path, &cycle, true) &&
		c6x_issue_cycle(window, path, steps, &cycle, {packet.next, next_cycle, !draining})
	c6x_free_cycle(&cycle)
	if !ok {
		return .Failed
	}
	path.pc = packet.next
	path.idle = draining ? cycles - 1 : 0
	c6x_advance(path, next_cycle - path.cycle)
	return .Issued
}

// Issue a cycle no packet issues in, the epilog of a loop draining in it.
@(private = "file")
issue_idle :: #force_no_inline proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, steps: ^C6x_Steps) -> bool {
	cycle: C6x_Cycle = ---
	cycle.count = 0
	ok :=
		c6x_add_epilog_slots(window, path, &cycle, false) &&
		c6x_add_epilog_slots(window, path, &cycle, true) &&
		c6x_issue_cycle(window, path, steps, &cycle)
	c6x_free_cycle(&cycle)
	path.idle -= 1
	c6x_advance(path, 1)
	return ok
}

// Give back what a path that did not lift used up.
@(private = "file")
rewind :: proc "contextless" (window: ^C6x_Window, budget: C6x_Budget) {
	for &loop in window.loops[budget.loop_count:window.loop_count] {
		util.free(loop)
		loop = nil
	}
	window.budget = budget
	window.spent = false
}

// Follow control taken to where the path is, a path of its own: the loop there
// when it is pipelined around its branch, or own, which brought control there, is
// the one branch of a loop, or the path came around to it before; its packets
// otherwise.
@(private = "file")
follow :: proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, own: ^C6x_Flight) -> ^il.Effect {
	shape := c6x_shape_of(path)
	defer util.free(shape)
	if shape != nil {
		#reverse for round in window.rounds[:window.round_count] {
			if c6x_is_same_shape(&round.head, shape) {
				return c6x_close_round(window, round, path)
			}
		}
	}
	if loop := c6x_run_branch_loop(window, path, own); loop != nil {
		return loop
	}
	if shape != nil && window.round_work != 0 {
		if loop := try_round(window, path, shape); loop != nil {
			return loop
		}
	}
	if shape == nil || window.trail_count >= len(window.trail) {
		return c6x_run_path(window, path, false, true)
	}
	window.trail[window.trail_count] = shape
	window.trail_count += 1
	effect := c6x_run_path(window, path, false, true)
	window.trail_count -= 1
	return effect
}

// Run the code as a loop when control has come around to where it arrived on this
// path before, with the same in flight: followed on, the paths would fork again on
// every branch whose predicate the loop computes. One that does not lift leaves
// the lift as it found it, its effort taken from what is left for trying loops, so
// the paths are followed as they would be without it.
@(private = "file")
try_round :: proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, shape: ^C6x_Shape) -> ^il.Effect {
	from := window.round_count != 0 ? window.rounds[window.round_count - 1].trail_base : 0
	arrived := false
	for earlier in window.trail[from:window.trail_count] {
		arrived ||= c6x_is_same_shape(earlier, shape)
	}
	if !arrived {
		return nil
	}
	budget := window.budget
	work, probe := window.work, window.probe
	end_count, seen_count := window.end_count, window.seen_count
	carries := window.carries
	limit := min(work, window.round_work)
	window.work = limit
	loop := c6x_run_round(window, path, shape)
	used := limit - window.work
	if loop != nil {
		window.work = work - used
		return loop
	}
	window.round_work -= min(window.round_work, used + probe - window.probe)
	window.work = work
	window.probe = probe
	window.end_count = end_count
	window.seen_count = seen_count
	window.carries = carries
	rewind(window, budget)
	return nil
}

// Note that a path of a plain lift leaves to the address.
@(private = "file")
note_end :: proc "contextless" (window: ^C6x_Window, addr: u64) {
	if window.ends == nil || window.end_count > C6X_WINDOW_ENDS {
		return
	}
	for end in window.ends[:window.end_count] {
		if end == addr {
			return
		}
	}
	if window.end_count < C6X_WINDOW_ENDS {
		window.ends[window.end_count] = addr
	}
	window.end_count += 1
}

// Whether an op lifts at the address knowing nothing and ending wherever it can,
// within the packets of one lift and what the window has left for trying. Returns
// how many addresses its paths leave to when they are asked for.
@(private = "file")
try_plain :: proc "contextless" (
	window: ^C6x_Window,
	addr: u64,
	ends: ^[C6X_WINDOW_ENDS]u64,
) -> (
	end_count: int,
	lifts: bool,
) {
	sub := (^C6x_Window)(util.malloc(size_of(C6x_Window)))
	if sub == nil {
		return
	}
	defer util.free(sub)
	init_window(sub, window.read, window.user, C6X_FALL_TO_END, true)
	sub.ends = ends
	share := min(window.probe, C6X_WINDOW_PACKETS)
	sub.work = share
	// the loops it tries that do not lift take from what the lift has for them
	sub.round_work = window.round_work
	effect, _ := run_window(sub, addr)
	window.probe -= share - sub.work
	window.round_work = sub.round_work
	il.rz_il_op_effect_free(effect)
	return sub.end_count, effect != nil
}

// Whether ops lift from the address on without what a path arriving there knows of
// the branch in the packet at upto: the op starting there, those starting where
// its paths leave to, and on from the ones that start no further than that packet.
// A path that knows what decides a branch ahead ends there only then. Going on for
// it regardless moves the end of the op to wherever that knowledge runs out, which
// may be between the branches of a prolog, where an op takes all of them into
// flight at once and so may not lift.
@(private = "file")
is_ending_well :: proc "contextless" (window: ^C6x_Window, addr, upto: u64) -> bool {
	for seen in window.seen[:window.seen_count] {
		if seen.addr == addr && seen.upto == upto {
			return seen.well
		}
	}
	pending: [C6X_WINDOW_ENDS]u64
	pending[0] = addr
	count := 1
	well := true
	for done := 0; well && done < count; done += 1 {
		start := pending[done]
		ends: [C6X_WINDOW_ENDS]u64
		leads := start >= addr && start <= upto
		end_count, lifts := try_plain(window, start, leads ? &ends : nil)
		well = lifts && end_count <= C6X_WINDOW_ENDS
		if !well || !leads {
			continue
		}
		for end in ends[:end_count] {
			if is_known(pending[:count], end) {
				continue
			}
			if count == len(pending) {
				well = false
				break
			}
			pending[count] = end
			count += 1
		}
	}
	if window.seen_count < len(window.seen) {
		window.seen[window.seen_count] = {addr, upto, well}
		window.seen_count += 1
	}
	return well
}

@(private = "file")
is_known :: proc "contextless" (addresses: []u64, addr: u64) -> bool {
	for known in addresses {
		if known == addr {
			return true
		}
	}
	return false
}

// Whether a branch ahead is decided by what the path knows, which the ops from
// where it is do not lift without.
@(private = "file")
is_needing_knowledge :: #force_no_inline proc "contextless" (window: ^C6x_Window, path: ^C6x_Path) -> bool {
	if window.plain {
		return false
	}
	branch, found := c6x_find_decided_branch(window, path)
	return found && !is_ending_well(window, path.pc, branch)
}

// Whether a later branch takes over once control arrives.
@(private = "file")
Takeover :: struct {
	surely: bool,
	flag:   ^il.Pure, // that one of them is taken, nil with none
}

@(private = "file")
takeover_of :: proc "contextless" (path: ^C6x_Path) -> (result: Takeover) {
	for flight in c6x_flights(path) {
		if flight.taken == C6X_NO_LOCAL {
			il.rz_il_op_pure_free(result.flag)
			return {surely = true}
		}
		taken := c6x_local_value(flight.taken)
		result.flag = result.flag != nil ? il_or(result.flag, taken) : taken
	}
	return
}

// What a path does which leaves with no later branch taken: control leaves with
// every result in flight written, unless the code at the target touches one before
// it lands or does not lift without what the path knows. The path is the arrival.
// Takes the ownership of leave, and returns whether the code was followed.
@(private = "file")
arrive_quietly :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	flight: ^C6x_Flight,
	leave: ^il.Effect,
) -> (
	effect: ^il.Effect,
	followed: bool,
) {
	hazard := c6x_is_hazard_ahead(window, path)
	if !hazard && !is_needing_knowledge(window, path) {
		return leave, false
	}
	budget := window.budget
	if !hazard {
		path.carried = true
		path.told = false
		window.carries = true
	}
	if on := follow(window, path, flight); on != nil {
		il.rz_il_op_effect_free(leave)
		return on, true
	}
	if hazard {
		c6x_refuse(window, .Not_Followed, flight.target_address)
		il.rz_il_op_effect_free(leave)
		return nil, false
	}
	rewind(window, budget)
	return leave, false
}

// Arrive at the target of the branch, where the arrival and the quiet one, with no
// later branch taken, are copies of the path. Takes the ownership of leave.
@(private = "file")
arrive :: proc "contextless" (
	window: ^C6x_Window,
	path, quiet: ^C6x_Path,
	flight: ^C6x_Flight,
	leave: ^il.Effect,
) -> ^il.Effect {
	takeover := takeover_of(path)
	quiet^ = path^
	quiet.flight_count = 0
	for later in c6x_flights(path) {
		c6x_note_counted_out(quiet, later)
		c6x_log_outcome(quiet, later, false)
		c6x_free_flight(quiet, later)
	}
	later: ^il.Effect
	if path.flight_count != 0 {
		later = follow(window, path, nil)
		if later == nil || takeover.surely {
			il.rz_il_op_pure_free(takeover.flag)
			il.rz_il_op_effect_free(leave)
			return later
		}
	}
	alone, followed := arrive_quietly(window, quiet, flight, leave)
	if alone == nil {
		il.rz_il_op_pure_free(takeover.flag)
		il.rz_il_op_effect_free(later)
		return nil
	}
	if !followed {
		note_end(window, flight.target_address)
	}
	return later != nil ? il_branch(takeover.flag, later, alone) : alone
}

// The transfer of a branch out of the path, when taken in the cycle. A later
// branch still in flight is followed into the target until it takes over, or runs
// the loop the target starts when it is pipelined around its branch. A loop buffer
// goes idle once a branch is taken, so its epilog stops draining.
c6x_run_taken :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	taken_flight: C6x_Flight,
	cycle: u32,
) -> ^il.Effect {
	flight := taken_flight
	steps: C6x_Steps
	util.rz_pvector_init(&steps, nil)
	c6x_land_copy(path, &steps)
	is_computed := flight.target != C6X_NO_LOCAL
	target := is_computed ? c6x_local_value(flight.target) : il_u32(u64(u32(flight.target_address)))
	leave := c6x_seal(&steps, c6x_jump_from(window, target))
	if is_computed || flight.loop {
		// A computed target is not in hand, and a pipelined loop is not run again
		// once one of its branches was not taken. The branches still in flight are
		// dropped, which is wrong when one of them is taken too; the compiler of TI
		// keeps the branches of a loop from being taken after one was not.
		if path.flight_count != 0 {
			c6x_debug(
				is_computed ? "c6x: a branch to a computed target drops the branches in flight\n" : "c6x: a branch to the loop at 0x%llx after it exited drops the branches in flight\n",
				flight.target_address,
			)
		}
		if !is_computed {
			note_end(window, flight.target_address)
		}
		return leave
	}
	fork := c6x_copy_path(path)
	defer util.free(fork)
	quiet := (^C6x_Path)(util.malloc(size_of(C6x_Path)))
	defer util.free(quiet)
	if fork == nil || quiet == nil {
		il.rz_il_op_effect_free(leave)
		return nil
	}
	fork.pc = flight.target_address
	fork.cycle = cycle
	fork.epilog = nil
	fork.idle = 0
	c6x_settle(fork, flight, true)
	// two branches taking effect in one cycle are undefined, so those landing with
	// this one are not taken
	kept := 0
	for other in c6x_flights(fork) {
		if other.issued + C6X_BRANCH_CYCLES > cycle {
			fork.flights[kept] = other
			kept += 1
		} else {
			c6x_free_flight(fork, other)
		}
	}
	fork.flight_count = kept
	return arrive(window, fork, quiet, &flight, leave)
}

// Note where the fallthrough path leaves the code covered, unless it did before.
@(private = "file")
note_first_end :: proc "contextless" (window: ^C6x_Window, addr: u64) {
	if window.end == nil {
		window.end = addr
	}
}

// The branch in flight which takes effect first, if it does so in the current cycle.
@(private = "file")
due_branch :: proc "contextless" (path: ^C6x_Path) -> (index: int, due: bool) {
	flights := c6x_flights(path)
	for flight, i in flights {
		if flight.issued < flights[index].issued {
			index = i
		}
	}
	return index, len(flights) != 0 && flights[index].issued + C6X_BRANCH_CYCLES <= path.cycle
}

// Transfer control for the branch, and go on when it is not taken.
@(private = "file")
transfer :: proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, index: int, main_path: bool) -> ^il.Effect {
	flight := c6x_remove_flight(path, index)
	// its flag and target are read as it takes effect, before any reuse
	c6x_free_flight(path, flight)
	taken := c6x_run_taken(window, path, flight, flight.issued + C6X_BRANCH_CYCLES)
	if taken == nil {
		return nil
	}
	if flight.taken == C6X_NO_LOCAL {
		if main_path {
			note_first_end(window, path.pc)
		}
		return taken
	}
	c6x_settle(path, flight, false)
	rest := c6x_run_path(window, path, main_path, false)
	if rest == nil {
		il.rz_il_op_effect_free(taken)
		return nil
	}
	return il_branch(c6x_local_value(flight.taken), taken, rest)
}

// End the path where nothing it started is read ahead, or lift it on past a branch
// ahead that it knows is not taken, when that takes no other branch into it.
// Returns the effect which ends the path, nil when none is needed.
@(private = "file")
finish :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	steps: ^C6x_Steps,
	main_path: bool,
) -> (
	tail: ^il.Effect,
	ok: bool,
) {
	if is_needing_knowledge(window, path) {
		budget := window.budget
		if on := c6x_copy_path(path); on != nil {
			on.carried = true
			on.told = false
			window.carries = true
			tail = c6x_run_path(window, on, main_path, true)
			util.free(on)
		}
		if tail != nil {
			return tail, true
		}
		rewind(window, budget)
	}
	if path.carried && !path.told {
		// What it was lifted on for is gone before the branch: the op ends where it
		// would have, not some packets into that code.
		c6x_refuse(window, .Nothing_Decided, path.pc)
		return nil, false
	}
	note_end(window, path.pc)
	c6x_land_before(path, max(u32), steps)
	if main_path {
		window.end = path.pc
		if window.fall == C6X_FALL_TO_END || window.fall == path.pc {
			return nil, true
		}
	}
	return c6x_jump_from(window, il_u32(u64(u32(path.pc)))), true
}

// Issue packets until the path ends. Returns the effect which ends it, nil when
// none is needed.
@(private = "file")
run_steps :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	steps: ^C6x_Steps,
	main_path, issue_first: bool,
) -> (
	tail: ^il.Effect,
	ok: bool,
) {
	for check := !issue_first;; check = true {
		if path.epilog == nil {
			path.cycle += path.idle
			path.idle = 0
		}
		if check {
			index, due := due_branch(path)
			// a branch cuts a multi-cycle NOP short, and what would land during the
			// rest of it is still in flight at the target
			c6x_land_before(path, due ? path.flights[index].issued + C6X_BRANCH_CYCLES : path.cycle, steps)
			if due {
				tail = transfer(window, path, index, main_path)
				return tail, tail != nil
			}
			if path.flight_count == 0 && path.epilog == nil && !c6x_is_hazard_ahead(window, path) {
				return finish(window, path, steps, main_path)
			}
		}
		if path.idle != 0 {
			if !issue_idle(window, path, steps) {
				return nil, false
			}
			continue
		}
		switch issue_packet(window, path, steps) {
		case .Failed:
			return nil, false
		case .Loop:
			tail = c6x_run_sploop(window, path, steps, main_path)
			return tail, tail != nil
		case .Issued:
		}
	}
}

// Lift from where the path is on: issue packets until no branch is in flight and
// nothing reads a result before it lands, then write what is in flight and leave.
// The main path is the one where no branch was taken. Without issue_first the path
// may end before its first packet.
c6x_run_path :: proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, main_path, issue_first: bool) -> ^il.Effect {
	steps: C6x_Steps
	util.rz_pvector_init(&steps, nil)
	tail, ok := run_steps(window, path, &steps, main_path, issue_first)
	if !ok {
		c6x_free_steps(&steps)
		return nil
	}
	return c6x_seal(&steps, tail)
}

// With plain every path ends where it can.
@(private = "file")
init_window :: proc "contextless" (
	window: ^C6x_Window,
	read: C6x_Read_Packet,
	user: rawptr,
	fall: u64,
	plain: bool,
) {
	window^ = {
		read = read,
		user = user,
		fall = fall,
		plain = plain,
		budget = {packets = C6X_WINDOW_PACKETS, loop_cycles = C6X_WINDOW_LOOP_CYCLES},
		work = C6X_WINDOW_WORK,
		probe = C6X_WINDOW_WORK,
		round_work = C6X_WINDOW_WORK,
	}
}

// c6x_lift_window() for once, as the window is set up. It tells whether a path was
// lifted on for what it knows and why there is no IL; when plain and asked to,
// where the paths leave to.
@(private = "file")
run_window :: proc "contextless" (window: ^C6x_Window, addr: u64) -> (effect: ^il.Effect, end: u64) {
	insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
	packet: C6x_Packet = ---
	if window.read(window.user, addr, &insns[0], &packet) == 0 {
		return nil, 0
	}
	if packet.n == 1 && packet.slots[0].header {
		// not an instruction: execution runs past it
		if window.fall == C6X_FALL_TO_END || window.fall == packet.next {
			return il_nop(), packet.next
		}
		return il_jmp(il_u32(u64(u32(packet.next)))), packet.next
	}
	path := (^C6x_Path)(util.calloc(1, size_of(C6x_Path)))
	if path == nil {
		return nil, 0
	}
	path.pc = addr
	effect = c6x_run_path(window, path, true, true)
	util.free(path)
	for loop in window.loops[:window.loop_count] {
		util.free(loop)
	}
	window.loop_count = 0
	return effect, window.end.? or_else packet.next
}

when BUILD_DEBUG {
	@(private = "file")
	Effect_Kind :: bit_set[enum {
		Data,
		Control,
		Bad,
	}]

	// Whether the effect has data and control effects as RzIL types them, with .Bad
	// where it breaks the rules: more after a jump in a seq, or a jump in the body of
	// a repeat. The paths of a lift branch off into continuations that each run to
	// their own end, so that is a bug of the lifter.
	@(private = "file")
	kind_of :: proc "contextless" (effect: ^il.Effect) -> Effect_Kind {
		if effect == nil {
			return {}
		}
		#partial switch effect.code {
		case .Jmp, .Goto:
			return {.Control}
		case .Set, .Store, .Storew:
			return {.Data}
		case .Seq:
			x, y := kind_of(effect.op.seq.x), kind_of(effect.op.seq.y)
			return x | y | (.Control in x && y != {} ? {.Bad} : {})
		case .Branch:
			return kind_of(effect.op.branch.true_effect) | kind_of(effect.op.branch.false_effect)
		case .Repeat:
			body := kind_of(effect.op.repeat.data_effect)
			return body | (.Control in body ? {.Bad} : {})
		case .Blk:
			return kind_of(effect.op.blk.data_effect) | kind_of(effect.op.blk.control_effect)
		}
		return {}
	}
}

// Lift what runs from the address until the effects it starts have landed.
//
// The address is an execute packet, a slot inside one, which runs the rest of it
// (SPRUFE8B 3.5.2), or a fetch-packet header, which runs nothing. fall is where the
// caller continues when the effect does not jump, or C6X_FALL_TO_END when it
// continues at end, which is set past the code the effect covers when no branch is
// taken, or to 0 when the packet at the address could not be decoded.
//
// Returns nil when the code cannot be lifted: an instruction without IL, a packet
// that cannot be read, a branch to follow into a computed target, or a SPLOOP that
// reloads.
@(export)
c6x_lift_window :: proc "c" (packet: C6x_Read_Packet, user: rawptr, addr, fall: u64, end: ^u64) -> ^il.Effect {
	if !util.precondition(packet != nil && end != nil) {
		return nil
	}
	window: C6x_Window = ---
	init_window(&window, packet, user, fall, false)
	effect: ^il.Effect
	effect, end^ = run_window(&window, addr)
	if effect == nil && window.carries {
		// what its paths were lifted on with is not left for the others
		init_window(&window, packet, user, fall, true)
		effect, end^ = run_window(&window, addr)
	}
	if effect == nil {
		c6x_log_refusal(&window, addr)
	}
	when BUILD_DEBUG {
		util.precondition(.Bad not_in kind_of(effect))
	}
	return effect
}
