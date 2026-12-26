// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Loops of C6000 code found by following branches. A path that a taken branch
// brings back to where one brought it before, with the same branches and results
// in flight, has come around a loop that decides its own branches. Every path from
// there is the body of a repeat: one arriving back again moves what it has in
// flight to the next iteration, and any other notes where it leaves to. RzIL types
// the body of a repeat as data effects only, so the jump comes after the loop:
//
//     code     P0 P1 ... H ... --+--> back at H, the same in flight
//                                +--> elsewhere, out to E
//     its IL   (seq P0 P1 ... (set glx H) (set gl true)
//                (repeat (var gl)
//                  (seq (set gl false)
//                    (branch ...
//                      <back at H: what is in flight moves, (set gl true)>
//                      <out to E: (set glx E)>)))
//                (jmp (var glx)))
package rz_arch

import "core:slice"
import il "rz:il/odin"
import util "rz:util/odin"

// Whether a loop runs another iteration, by its depth
@(rodata, private = "file")
RUNS := [C6X_WINDOW_ROUNDS]cstring{"_gl0", "_gl1", "_gl2"}

// Where a path leaving such a loop goes
@(private = "file")
EXIT :: "_glx"

// A branch in flight as control arrives somewhere.
@(private = "file")
Shape_Flight :: struct {
	back:    u32, // cycles since it issued
	target:  u64,
	addr:    u64, // the branch instruction
	on_flag: bool, // taken on a flag, not always
}

// A result in flight as control arrives somewhere.
@(private = "file")
Shape_Landing :: struct {
	register: cstring,
	ahead:    u32, // cycles until it lands
}

// What a path has in flight as a branch takes control to an address, by cycles
// from there: arriving twice with the same is coming around a loop, whatever the
// values. Each list is sorted and has no two of a kind.
C6x_Shape :: struct {
	pc:            u64,
	flights:       [C6X_WINDOW_FLIGHTS]Shape_Flight,
	flight_count:  int,
	landings:      [C6X_WINDOW_LANDINGS]Shape_Landing,
	landing_count: int,
}

// A loop found by following branches, run as the body of a repeat.
C6x_Round :: struct {
	head:       C6x_Shape, // where its iterations start
	trail_base: int, // the depth of the trail it starts at
	runs:       cstring, // says whether another iteration runs
	taken:      [C6X_WINDOW_FLIGHTS]C6x_Local, // by flight of the head: the flags carried, no local for a branch always taken
	carried:    C6x_Carried, // due by cycles from the head
}

@(private = "file")
compare_flights :: proc "contextless" (a, b: Shape_Flight) -> slice.Ordering {
	if a.back != b.back {
		return a.back < b.back ? .Less : .Greater
	}
	if a.target != b.target {
		return a.target < b.target ? .Less : .Greater
	}
	return a.addr < b.addr ? .Less : a.addr > b.addr ? .Greater : .Equal
}

@(private = "file")
compare_landings :: proc "contextless" (a, b: Shape_Landing) -> slice.Ordering {
	if order := util.strcmp(a.register, b.register); order != 0 {
		return order < 0 ? .Less : .Greater
	}
	return a.ahead < b.ahead ? .Less : a.ahead > b.ahead ? .Greater : .Equal
}

// Insert the element into the sorted list, which has space for it. False when it is there already.
@(private = "file")
insert :: proc "contextless" (
	list: []$T,
	count: ^int,
	element: T,
	compare: proc "contextless" (a, b: T) -> slice.Ordering,
) -> bool {
	at := count^
	for at > 0 {
		order := compare(list[at - 1], element)
		if order == .Equal {
			return false
		}
		if order == .Less {
			break
		}
		at -= 1
	}
	copy(list[at + 1:count^ + 1], list[at:count^])
	list[at] = element
	count^ += 1
	return true
}

// What the path has in flight as control arrives, or nil when a loop is not run
// from there: a loop buffer draining, nothing in flight, where the op could end, a
// path lifted on for what it knows, which a loop would forget, a computed target
// or a branch of a pipelined loop in flight, or two of a kind. The caller releases
// the result with util.free().
c6x_shape_of :: proc "contextless" (path: ^C6x_Path) -> ^C6x_Shape {
	if path.epilog != nil ||
	   path.idle != 0 ||
	   (path.flight_count == 0 && path.landing_count == 0) ||
	   path.carried {
		return nil
	}
	shape := (^C6x_Shape)(util.calloc(1, size_of(C6x_Shape)))
	if shape == nil {
		return nil
	}
	ok := true
	shape.pc = path.pc
	for flight in c6x_flights(path) {
		ok =
			ok &&
			flight.target == C6X_NO_LOCAL &&
			!flight.loop &&
			flight.issued <= path.cycle &&
			insert(
				shape.flights[:],
				&shape.flight_count,
				Shape_Flight {
					path.cycle - flight.issued,
					flight.target_address,
					flight.addr,
					flight.taken != C6X_NO_LOCAL,
				},
				compare_flights,
			)
	}
	for landing in c6x_landings(path) {
		ok =
			ok &&
			!landing.counted &&
			landing.due >= path.cycle &&
			insert(
				shape.landings[:],
				&shape.landing_count,
				Shape_Landing{landing.register, landing.due - path.cycle},
				compare_landings,
			)
	}
	if !ok {
		util.free(shape)
		return nil
	}
	return shape
}

c6x_is_same_shape :: proc "contextless" (a, b: ^C6x_Shape) -> bool {
	if a.pc != b.pc || a.flight_count != b.flight_count || a.landing_count != b.landing_count {
		return false
	}
	for i in 0 ..< a.flight_count {
		if a.flights[i] != b.flights[i] {
			return false
		}
	}
	for i in 0 ..< a.landing_count {
		if compare_landings(a.landings[i], b.landings[i]) != .Equal {
			return false
		}
	}
	return true
}

// The index in the shape of a branch of the path, or -1.
@(private = "file")
find_flight :: proc "contextless" (shape: ^C6x_Shape, path: ^C6x_Path, flight: C6x_Flight) -> int {
	for other, i in shape.flights[:shape.flight_count] {
		if other.back == path.cycle - flight.issued &&
		   other.target == flight.target_address &&
		   other.addr == flight.addr {
			return i
		}
	}
	return -1
}

// Leave the op for the destination: a jump, or in the body of a loop found by
// following branches, the target of the jump after it.
c6x_jump_from :: proc "contextless" (window: ^C6x_Window, destination: ^il.Pure) -> ^il.Effect {
	return window.round_count != 0 ? il_setl(EXIT, destination) : il_jmp(destination)
}

// Give the taken flags and the results in flight locals which the repetitions
// share. False when there are not enough.
@(private = "file")
carry_into_round :: proc "contextless" (round: ^C6x_Round, path: ^C6x_Path, steps: ^C6x_Steps) -> bool {
	for &flight in c6x_flights(path) {
		index := find_flight(&round.head, path, flight)
		if index < 0 {
			return false
		}
		if flight.taken != C6X_NO_LOCAL {
			taken := c6x_take_local(path, C6X_TAKEN, .Pinned)
			if taken == C6X_NO_LOCAL {
				return false
			}
			c6x_step(steps, c6x_set_local(taken, c6x_local_value(flight.taken)))
			c6x_free_local(path, flight.taken)
			flight.taken = taken
			round.taken[index] = taken
		}
		// what the path knew of the registers does not hold in a later iteration
		flight = {
			issued         = flight.issued,
			taken          = flight.taken,
			target_address = flight.target_address,
			addr           = flight.addr,
		}
	}
	for landing in c6x_landings(path) {
		c6x_add_carried(&round.carried, landing.register, landing.due - path.cycle)
	}
	if _, ok := c6x_start_carrying(path, steps, &round.carried, path.cycle, false); !ok {
		return false
	}
	for &landing in c6x_landings(path) {
		landing.due += path.cycle
	}
	return true
}

@(private = "file")
run_round :: proc "contextless" (
	window: ^C6x_Window,
	round: ^C6x_Round,
	path: ^C6x_Path,
	steps: ^C6x_Steps,
) -> bool {
	if !carry_into_round(round, path, steps) {
		c6x_refuse(window, .Round_Landings, round.head.pc)
		return false
	}
	path.counter_out = 0
	path.counter_out_predicated = false
	c6x_forget_cycles(path, 0)
	// Every path out of the loop sets the target, but a local read after a repeat
	// must be set before it as well.
	if window.round_count == 0 {
		c6x_step(steps, il_setl(EXIT, il_u32(u64(u32(round.head.pc)))))
	}
	c6x_step(steps, il_setl(round.runs, il_true()))
	window.rounds[window.round_count] = round
	window.round_count += 1
	body := c6x_run_path(window, path, false, true)
	window.round_count -= 1
	if body == nil {
		return false
	}
	c6x_step(steps, il_repeat(il_varl(round.runs), il_seq(il_setl(round.runs, il_false()), body)))
	return true
}

// Run the loop control came around to, arriving with the shape it had when it
// arrived there before on this path: an iteration is every path from there. One
// arriving back with the same in flight carries its taken flags and results to
// the next iteration; any other leaves the loop as it leaves the op, its jump
// taken after the loop.
c6x_run_round :: proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, shape: ^C6x_Shape) -> ^il.Effect {
	if window.round_count >= C6X_WINDOW_ROUNDS {
		return nil
	}
	round := (^C6x_Round)(util.calloc(1, size_of(C6x_Round)))
	defer util.free(round)
	round_path := c6x_copy_path(path)
	defer util.free(round_path)
	if round == nil || round_path == nil {
		return nil
	}
	round.head = shape^
	round.trail_base = window.trail_count
	round.runs = RUNS[window.round_count]
	steps: C6x_Steps
	util.rz_pvector_init(&steps, nil)
	if !run_round(window, round, round_path, &steps) {
		c6x_free_steps(&steps)
		return nil
	}
	// a path leaving an inner loop leaves the outer ones too, whose flags stay
	// clear, so the outermost jumps for all of them
	return c6x_seal(&steps, window.round_count == 0 ? il_jmp(il_varl(EXIT)) : nil)
}

// Carry what the path has in flight, arriving back at the start of an iteration,
// to the next one.
c6x_close_round :: proc "contextless" (window: ^C6x_Window, round: ^C6x_Round, path: ^C6x_Path) -> ^il.Effect {
	steps: C6x_Steps
	util.rz_pvector_init(&steps, nil)
	// a flag still in flight from the last iteration is read before it is replaced
	#reverse for local, i in round.taken[:round.head.flight_count] {
		if local == C6X_NO_LOCAL {
			continue
		}
		for flight in c6x_flights(path) {
			if find_flight(&round.head, path, flight) == i {
				taken := flight.taken != C6X_NO_LOCAL ? c6x_local_value(flight.taken) : il_true()
				c6x_step(&steps, c6x_set_local(local, taken))
			}
		}
	}
	if !c6x_carry(path, &steps, &round.carried, path.cycle) {
		c6x_refuse(window, .Round_Not_Carried, round.head.pc)
		c6x_free_steps(&steps)
		return nil
	}
	c6x_step(&steps, il_setl(round.runs, il_true()))
	return c6x_seal(&steps, nil)
}
