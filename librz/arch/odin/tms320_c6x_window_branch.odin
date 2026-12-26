// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Loops of C6000 code pipelined around their branch, without the loop buffer: the
// kernel branches to itself every iteration, and the branch takes effect
// iterations later, the prolog having issued those due before. The iterations are
// the body of a repeat, with the taken flags of the branches in flight moving up
// an iteration on every repetition beside the results in flight. A loop whose one
// branch takes effect within the iteration is run the same way when results are
// in flight across that branch.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// Execute packets the kernel may hold. The hardware does not bound it, unlike a
// SPLOOP body: take that bound.
@(private = "file")
KERNEL_PACKETS :: C6X_LOOP_LENGTH

// The local saying whether the loop runs another iteration
@(private = "file")
RUNS :: "_bl"

// An execute packet of the kernel.
@(private = "file")
Kernel_Packet :: struct {
	pc:    u64,
	cycle: u32, // of an iteration, in which it issues
}

// A kernel at the target of its own branch, which takes effect some iterations
// after it issues, as the compiler of TI builds loops for C6000s without SPLOOP.
@(private = "file")
Branch_Loop :: struct {
	start:   u64, // the first execute packet of the kernel, the target of its branch
	end:     u64, // the execute packet after the kernel
	length:  u32, // cycles of an iteration
	lag:     u32, // iterations from the branch issuing to it taking effect
	packets: [KERNEL_PACKETS]Kernel_Packet,
	count:   int,
	exits:   int, // branches out of the loop its packets issue beside its own
}

// Whether a branch is taken on its predicate alone.
@(private = "file")
is_plain_branch :: proc "contextless" (insn: ^C6x_Instruction) -> bool {
	return insn.id == .B || insn.id == .Bnop
}

// The branch of the kernel as it is searched
@(private = "file")
Kernel_Branch :: struct {
	found: bool,
	cycle: u32,
	creg:  u8, // the predicate it is taken on alone
	z:     bool,
}

// Look at a slot of the kernel. False when it can not be one of the loop.
@(private = "file")
check_slot :: proc "contextless" (
	loop: ^Branch_Loop,
	branch: ^Kernel_Branch,
	insn: ^C6x_Instruction,
	addr: u64,
	packet: ^C6x_Packet,
	cycle: u32,
	own_addr: Maybe(u64),
) -> bool {
	effect := c6x_slot_body(insn, addr, packet)
	if effect == nil {
		return false
	}
	if !c6x_is_jumping(effect) {
		il.rz_il_op_effect_free(effect)
		return true
	}
	issue := C6x_Issue {
		taken  = C6X_TAKEN.first,
		target = C6X_TARGETS.first,
	}
	ok := true
	effect = c6x_capture_jump(effect, false, &issue, &ok)
	il.rz_il_op_effect_free(effect)
	if !ok {
		return false
	}
	plain := is_plain_branch(insn)
	is_back := issue.target_known && issue.target_address == loop.start
	if branch.found && !is_back {
		loop.exits += 1
		return plain && issue.conditional && branch.creg != 0 && insn.creg == branch.creg && insn.z != branch.z
	}
	if branch.found || !is_back {
		return false
	}
	branch^ = {
		found = true,
		cycle = cycle,
		creg  = plain && issue.conditional ? insn.creg : 0,
		z     = insn.z,
	}
	if own, given := own_addr.?; given {
		if own != addr {
			return false
		}
		loop.length = cycle + C6X_BRANCH_CYCLES
	}
	return true
}

// Whether control, just taken to where the path is, enters a loop pipelined
// around its branch. With branches to there still in flight, they take effect a
// whole number of iterations apart, an iteration being the packets issued in the
// cycles until the first of them does, and those packets hold one branch, back to
// there, taking effect at the start of an iteration too. With none, the branch
// own that brought control here is the one of the loop: the packets issue it
// again, and an iteration ends as it takes effect. A branch issued after it on
// the opposite of its predicate leaves the loop as it exits: the compiler of TI
// puts the return of a function that ends in a loop there.
@(private = "file")
find_loop :: #force_no_inline proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	own: ^C6x_Flight,
	loop: ^Branch_Loop,
) -> bool {
	loop.start = path.pc
	loop.length = max(u32)
	flights := c6x_flights(path)
	for flight in flights {
		if flight.target != C6X_NO_LOCAL || flight.target_address != path.pc || flight.loop {
			return false
		}
		loop.length = min(loop.length, flight.issued + C6X_BRANCH_CYCLES - path.cycle)
	}
	if len(flights) == 0 && own == nil {
		return false
	}
	lands: u32
	for flight in flights {
		// two branches taking effect in one cycle are undefined
		distance := flight.issued + C6X_BRANCH_CYCLES - path.cycle
		if distance % loop.length != 0 || (lands >> distance) & 1 != 0 {
			return false
		}
		lands |= 1 << distance
	}
	own_addr: Maybe(u64)
	if len(flights) == 0 {
		own_addr = own.addr
	}
	pc := path.pc
	cycle: u32
	branch: Kernel_Branch
	for cycle < loop.length {
		insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
		packet: C6x_Packet = ---
		count := window.read(window.user, pc, &insns[0], &packet)
		if count == 0 ||
		   packet.addr != pc ||
		   (packet.n == 1 && packet.slots[0].header) ||
		   loop.count >= len(loop.packets) {
			return false
		}
		for &insn, i in insns[:count] {
			if c6x_is_sploop(&insn) ||
			   !check_slot(loop, &branch, &insn, packet.slots[i].addr, &packet, cycle, own_addr) {
				return false
			}
		}
		loop.packets[loop.count] = {pc, cycle}
		loop.count += 1
		cycle += c6x_packet_cycles(insns[:count])
		pc = packet.next
	}
	loop.end = pc
	lag := branch.cycle + C6X_BRANCH_CYCLES
	if cycle != loop.length || !branch.found || lag % loop.length != 0 {
		return false
	}
	loop.lag = lag / loop.length
	// a branch out takes effect after the loop only when its own ends the iteration
	return loop.exits == 0 || loop.lag == 1
}

// Visit the instructions of the kernel with the registers they write. Stops when
// the visitor returns false, and returns whether none did.
@(private = "file")
visit_writes :: proc "contextless" (
	window: ^C6x_Window,
	loop: ^Branch_Loop,
	user: ^$T,
	visitor: proc "contextless" (user: ^T, issue: ^C6x_Issue, cycle: u32) -> bool,
) -> bool {
	for kernel in loop.packets[:loop.count] {
		insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
		packet: C6x_Packet = ---
		count := window.read(window.user, kernel.pc, &insns[0], &packet)
		for &insn, i in insns[:count] {
			issue := C6x_Issue {
				insn = &insn,
			}
			body := c6x_slot_body(&insn, packet.slots[i].addr, &packet)
			ok := c6x_collect_writes(body, false, &issue)
			il.rz_il_op_effect_free(body)
			if !ok || !visitor(user, &issue, kernel.cycle) {
				return false
			}
		}
	}
	return true
}

@(private = "file")
Carried_Search :: struct {
	carried: ^C6x_Carried,
	length:  u32, // of an iteration
}

// Carry a result which lands so many cycles after the start of an iteration.
@(private = "file")
add_landing :: proc "contextless" (search: ^Carried_Search, register: cstring, due: u32) -> bool {
	if c6x_find_carried(search.carried, register, due) >= 0 || c6x_add_carried(search.carried, register, due) {
		return true
	}
	c6x_debug("c6x: too many results in flight in a loop\n")
	return false
}

// The results in flight across an iteration boundary of the loop: those the
// kernel leaves in flight, and those in flight as the loop starts, each due an
// iteration sooner after every boundary.
@(private = "file")
find_carried :: #force_no_inline proc "contextless" (
	window: ^C6x_Window,
	loop: ^Branch_Loop,
	path: ^C6x_Path,
	carried: ^C6x_Carried,
) -> bool {
	search := Carried_Search{carried, loop.length}
	in_kernel :: proc "contextless" (search: ^Carried_Search, issue: ^C6x_Issue, cycle: u32) -> bool {
		for write in issue.writes[:issue.write_count] {
			for due := cycle + write.delay; due >= search.length; {
				due -= search.length
				if !add_landing(search, write.register, due) {
					return false
				}
			}
		}
		return true
	}
	if !visit_writes(window, loop, &search, in_kernel) {
		return false
	}
	for landing in c6x_landings(path) {
		for due := landing.due;; due -= loop.length {
			if !add_landing(&search, landing.register, due) {
				return false
			}
			if due < loop.length {
				break
			}
		}
	}
	return true
}

// Whether the kernel keeps a zero in the predicate register: it only clears the
// register, or writes it when it is not zero.
@(private = "file")
is_keeping_zero :: proc "contextless" (window: ^C6x_Window, loop: ^Branch_Loop, creg: u8) -> bool {
	keeps :: proc "contextless" (creg: ^u8, issue: ^C6x_Issue, cycle: u32) -> bool {
		insn := issue.insn
		is_clearing :=
			insn.id == .Zero ||
			(insn.id == .Mvk && insn.nops == 2 && insn.ops[0].kind == .Imm && insn.ops[0].v.imm.value == 0)
		is_guarded := insn.creg == creg^ && !insn.z
		for write in issue.writes[:issue.write_count] {
			if c6x_same_register(write.register, c6x_pred_reg_name(creg^)) &&
			   (write.delay != 0 || !(is_clearing || is_guarded)) {
				return false
			}
		}
		return true
	}
	wanted := creg
	return visit_writes(window, loop, &wanted, keeps)
}

// How a branch of the loop not being taken leaves the later ones not taken.
@(private = "file")
Exit :: struct {
	// They are BDECs counting one register down that nothing else writes: one more
	// than that register, or 0 with none in flight.
	counted:            bool,
	counter:            u8,
	counter_predicated: bool,
	// Or they are taken on one predicate register not being zero, which stays zero
	// once it is: the compiler of TI clears it for the loop to end. 0 with none in
	// flight.
	latched:            bool,
	creg:               u8,
}

@(private = "file")
is_same_counter :: proc "contextless" (exit: Exit, flight: C6x_Flight) -> bool {
	return(
		flight.counter != 0 &&
		(exit.counter == 0 ||
				(flight.counter == exit.counter && flight.counter_predicated == exit.counter_predicated)) \
	)
}

// Whether the branches in flight as the loop starts are BDECs on one counter.
@(private = "file")
find_counter :: proc "contextless" (path: ^C6x_Path, exit: ^Exit) {
	exit.counted = true
	first := max(u32)
	flights := c6x_flights(path)
	for flight in flights {
		exit.counted = exit.counted && is_same_counter(exit^, flight)
		exit.counter = flight.counter
		exit.counter_predicated = flight.counter_predicated
		first = min(first, flight.issued)
	}
	for flight in flights {
		exit.counted =
			exit.counted &&
			flight.counter_written <= first &&
			path.counter_written[exit.counter - 1] <= first
	}
}

// Whether a branch in flight to the loop as it starts not being taken leaves the
// later ones not taken, and their predicate register zero as the loop starts:
// they are taken on that one register not being zero, and nothing writes it
// otherwise in between. Branches always taken may come before them.
@(private = "file")
find_latch :: proc "contextless" (path: ^C6x_Path, exit: ^Exit) {
	told := c6x_copy_path(path)
	if told == nil {
		return
	}
	defer util.free(told)
	previous: ^C6x_Flight
	after: Maybe(u32)
	for _ in 0 ..< path.flight_count {
		// in the order they issued
		next: ^C6x_Flight
		for &flight in c6x_flights(path) {
			last, given := after.?
			if (!given || flight.issued > last) && (next == nil || flight.issued < next.issued) {
				next = &flight
			}
		}
		if next == nil {
			return
		}
		after = next.issued
		if next.taken == C6X_NO_LOCAL {
			if previous != nil {
				return
			}
			continue
		}
		if next.creg == 0 || next.z || (previous != nil && previous.creg != next.creg) {
			return
		}
		if previous != nil {
			told^ = path^
			c6x_log_outcome(told, previous^, false)
			if c6x_known_predicate(told, next.creg, next.issued) != .Zero {
				return
			}
		}
		previous = next
	}
	exit.latched = true
	if previous != nil {
		told^ = path^
		c6x_log_outcome(told, previous^, false)
		exit.latched = c6x_known_predicate(told, previous.creg, path.cycle) == .Zero
		exit.creg = previous.creg
	}
}

// Issue the kernel packet of an iteration.
@(private = "file")
issue_packet :: #force_no_inline proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	steps: ^C6x_Steps,
	kernel: Kernel_Packet,
) -> bool {
	if window.loop_cycles == 0 || window.work == 0 {
		c6x_refuse(window, .Branch_Loop_Cycles)
		return false
	}
	window.loop_cycles -= 1
	window.work -= 1
	c6x_land_before(path, kernel.cycle, steps)
	path.cycle = kernel.cycle
	insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
	packet: C6x_Packet = ---
	count := window.read(window.user, kernel.pc, &insns[0], &packet)
	if count == 0 {
		return false
	}
	cycle: C6x_Cycle = ---
	cycle.count = 0
	// the iteration repeats, so what lands later is kept in flight
	ok :=
		c6x_add_packet(window, &cycle, insns[:count], &packet) &&
		c6x_issue_cycle(window, path, steps, &cycle)
	c6x_free_cycle(&cycle)
	path.cycle = kernel.cycle + 1
	return ok
}

// The repeated iteration as the body of a repeat, and the branches out of the
// loop. Updates the exit with the branch of the kernel.
@(private = "file")
repeat_iteration :: #force_no_inline proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	loop: ^Branch_Loop,
	carried: ^C6x_Carried,
	written_late: bit_set[0 ..< 8],
	exit: ^Exit,
	exits: ^[C6X_WINDOW_FLIGHTS]C6x_Flight,
) -> ^il.Effect {
	body_path := c6x_copy_path(path)
	if body_path == nil {
		return nil
	}
	defer util.free(body_path)
	body_path.counter_written = 0
	body_path.predicate_written = 0
	body: C6x_Steps
	util.rz_pvector_init(&body, nil)
	ok := true
	for kernel in loop.packets[:loop.count] {
		ok = ok && issue_packet(window, body_path, &body, kernel)
	}
	if ok {
		c6x_land_before(body_path, loop.length, &body)
	}
	if !ok || body_path.flight_count != 1 + loop.exits {
		c6x_free_steps(&body)
		return nil
	}
	// the branch of the kernel, the first to issue, and those out of the loop
	branch := body_path.flights[0]
	for flight, i in body_path.flights[1:body_path.flight_count] {
		// taken when the one of the kernel is not, on the value that one tested
		if flight.z == branch.z || !c6x_is_same_test(branch, flight) {
			c6x_free_steps(&body)
			return nil
		}
		exits[i] = flight
	}
	// the branch of the kernel is one of them, and nothing else in it writes the counter
	exit.counted =
		exit.counted && is_same_counter(exit^, branch) && body_path.counter_written[branch.counter - 1] == 0
	exit.counter = branch.counter
	exit.counter_predicated = branch.counter_predicated
	exit.latched =
		exit.latched &&
		branch.creg != 0 &&
		!branch.z &&
		(exit.creg == 0 || exit.creg == branch.creg) &&
		int(branch.creg) not_in written_late &&
		is_keeping_zero(window, loop, branch.creg)
	exit.creg = branch.creg
	// the branch of this iteration takes effect at the start of the one lag on
	queue := C6X_QUEUED_BRANCHES.first
	last := queue + C6x_Local(loop.lag - 1)
	taken := branch.taken != C6X_NO_LOCAL ? c6x_local_value(branch.taken) : il_true()
	c6x_step(&body, c6x_set_local(last, taken))
	body_path.flight_count = 0
	c6x_step(&body, il_setl(RUNS, c6x_local_value(queue)))
	for local in queue ..< last {
		c6x_step(&body, c6x_set_local(local, c6x_local_value(local + 1)))
	}
	if !c6x_carry(body_path, &body, carried, loop.length) {
		c6x_free_steps(&body)
		return nil
	}
	return il_repeat(il_varl(RUNS), c6x_seal(&body, nil))
}

// Set whether the branches in flight to the loop are taken, by the iteration each
// takes effect at the start of, and drop them.
@(private = "file")
queue_branches :: proc "contextless" (path: ^C6x_Path, loop: ^Branch_Loop, steps: ^C6x_Steps) {
	for iteration in 1 ..< loop.lag {
		// without a branch taking effect at its start, control leaves the kernel
		taken: ^il.Pure
		for flight in c6x_flights(path) {
			if taken == nil && flight.issued + C6X_BRANCH_CYCLES - path.cycle == iteration * loop.length {
				taken = flight.taken != C6X_NO_LOCAL ? c6x_local_value(flight.taken) : il_true()
			}
		}
		if taken == nil {
			taken = il_false()
		}
		c6x_step(steps, c6x_set_local(C6X_QUEUED_BRANCHES.first + C6x_Local(iteration - 1), taken))
	}
	for flight in c6x_flights(path) {
		c6x_free_flight(path, flight)
	}
	path.flight_count = 0
}

// Note what the loop left with tells, and put the branches it may leave in
// flight into the path, whose cycles count on from where the loop exited.
@(private = "file")
leave_loop :: proc "contextless" (path: ^C6x_Path, loop: ^Branch_Loop, exit: Exit, exits: []C6x_Flight) {
	c6x_forget_cycles(path, path.cycle)
	if exit.counted {
		// the BDEC that was not taken leaves none of those after it taken
		out := C6x_Flight {
			issued             = path.cycle,
			counter            = exit.counter,
			counter_predicated = exit.counter_predicated,
		}
		c6x_note_counted_out(path, out)
	}
	if exit.latched {
		// the register is zero, as the branch that was not taken found it
		c6x_log_found(path, exit.creg, path.cycle, .Zero)
	}
	if !exit.counted && !exit.latched {
		for iteration in 1 ..< loop.lag {
			path.flights[path.flight_count] = {
				issued         = path.cycle + iteration * loop.length - C6X_BRANCH_CYCLES,
				taken          = C6X_QUEUED_BRANCHES.first + C6x_Local(iteration - 1),
				target_address = loop.start,
				loop           = true,
			}
			path.flight_count += 1
		}
	}
	for flight in exits {
		// taken in the iteration the loop exited from, with the target it read then
		path.flights[path.flight_count] = {
			issued         = path.cycle + flight.issued - loop.length,
			target         = flight.target,
			target_address = flight.target_address,
			addr           = flight.addr,
		}
		path.flight_count += 1
		path.locals[flight.target] = .Used
	}
	path.pc = loop.end
}

@(private = "file")
run_loop_steps :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	loop: ^Branch_Loop,
	steps: ^C6x_Steps,
) -> ^il.Effect {
	exit: Exit
	find_counter(path, &exit)
	find_latch(path, &exit)
	// Both tell of a branch that is not taken. Where none takes effect at the start
	// of an iteration, the loop exits with the later ones undecided.
	if u32(path.flight_count) + 1 < loop.lag {
		exit.counted = false
		exit.latched = false
	}
	written_late: bit_set[0 ..< 8] // the predicate registers a result is in flight to, by creg
	for landing in c6x_landings(path) {
		written_late += {int(c6x_creg_of(landing.register))}
	}
	path.counter_out = 0
	c6x_reset_log(path)
	queue_branches(path, loop, steps)
	// the cycles of the loop count from its first iteration
	for &landing in c6x_landings(path) {
		landing.due -= path.cycle
	}
	path.cycle = 0
	carried: C6x_Carried
	if !find_carried(window, loop, path, &carried) {
		return nil
	}
	if allocated, ok := c6x_start_carrying(path, steps, &carried, 0, true); !ok {
		if !allocated {
			c6x_refuse(window, .Branch_Loop_Landings, loop.start)
		}
		return nil
	}
	c6x_step(steps, il_setl(RUNS, il_true()))
	exits: [C6X_WINDOW_FLIGHTS]C6x_Flight
	repeat := repeat_iteration(window, path, loop, &carried, written_late, &exit, &exits)
	if repeat == nil {
		return nil
	}
	c6x_step(steps, repeat)
	// late enough for the last branches of the loop to have issued
	path.cycle = C6X_BRANCH_CYCLES
	c6x_stop_carrying(path)
	for &landing in c6x_landings(path) {
		landing.due += path.cycle
	}
	leave_loop(path, loop, exit, exits[:loop.exits])
	return c6x_run_path(window, path, false, true)
}

// Run the loop pipelined around its branch which control enters where the path
// is, taken there by the branch own unless others are still in flight to there,
// then what follows it. One iteration runs when the branch taking effect at its
// start is taken, as the iteration lag before it decided when its branch issued.
// When a branch is not taken, the code after the kernel issues with the results
// still in flight, and with the later branches unless that leaves none of them
// taken. Returns nil and leaves the path alone when there is no such loop or it
// does not lift.
c6x_run_branch_loop :: proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, own: ^C6x_Flight) -> ^il.Effect {
	loop: Branch_Loop
	if !find_loop(window, path, own, &loop) {
		return nil
	}
	loop_path := c6x_copy_path(path)
	if loop_path == nil {
		return nil
	}
	defer util.free(loop_path)
	steps: C6x_Steps
	util.rz_pvector_init(&steps, nil)
	tail := run_loop_steps(window, loop_path, &loop, &steps)
	if tail == nil {
		c6x_free_steps(&steps)
		return nil
	}
	return c6x_seal(&steps, tail)
}
