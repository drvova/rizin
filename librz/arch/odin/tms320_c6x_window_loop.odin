// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The software-pipelined loops of the C6000 loop buffer (SPRUFE8B chapter 7). A
// SPLOOP starts an iteration of its body every ii cycles, overlaid on those still
// running, until ILC runs out or the condition of a SPLOOPW fails. Its periods of
// ii cycles are lifted as the body of a repeat, every slot guarded by whether its
// iteration runs in that period; the results in flight across a period boundary
// are kept in locals that move up a period on every repetition, and the epilog
// drains beside the code after the loop.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// Cycles a SPLOOP body may take (SPRUFE8B 7.7), and so its execute packets.
C6X_LOOP_LENGTH :: 48

// Instructions a SPLOOP body may hold: the fourteen packets of eight of the loop buffer.
@(private = "file")
LOOP_SLOTS :: 128

// The locals of a SPLOOP: the period it is in, its iterations, the period it
// stops before and whether a SPLOOPW still runs.
@(private = "file")
PERIOD :: "_lp"
@(private = "file")
ITERATIONS :: "_ln"
@(private = "file")
END :: "_le"
@(private = "file")
RUNS :: "_lr"

// The samples of the condition of a SPLOOPW which the stage boundaries test, the
// last one first.
@(rodata, private = "file")
SAMPLES := [4]cstring{"_lw0", "_lw1", "_lw2", "_lw3"}

// An instruction of a SPLOOP body.
C6x_Loop_Slot :: struct {
	insn:   C6x_Instruction,
	addr:   u64,
	stage:  u32, // the stage it issues in: its cycle in the body over ii
	offset: u32, // its cycle within the stage
	unit:   u8, // its bit in an SPMASK unit list, max(u8) without a unit
	masked: bool, // SPMASKed: issued from program memory in the first iteration only
}

// An SPMASK, inhibiting buffered instructions on its units in the cycle it issues in.
@(private = "file")
Loop_Mask :: struct {
	stage, offset: u32,
	units:         u8,
}

// A SPLOOP and the body it buffers.
C6x_Loop :: struct {
	kind:       C6x_Instruction_Id, // .Sploop, .Sploopd or .Sploopw
	creg:       u8, // the condition of a SPLOOPW
	z:          bool,
	ii:         u32, // cycles from one iteration starting to the next
	length:     u32, // cycles of one iteration
	stages:     u32, // length over ii, rounded up
	delay:      u32, // cycles of the epilog before the code after the loop issues
	post:       u64, // the execute packet after the SPKERNEL one
	slots:      [LOOP_SLOTS]C6x_Loop_Slot,
	slot_count: int,
	masks:      [C6X_LOOP_LENGTH]Loop_Mask,
	mask_count: int,
}

// When a slot issues: always, never, or when a guard holds.
@(private = "file")
Guard :: struct {
	never:     bool,
	condition: ^il.Pure,
}

@(private = "file")
conjunction :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return a != nil ? il_and(a, b) : b
}

c6x_is_sploop :: proc "contextless" (insn: ^C6x_Instruction) -> bool {
	return insn.id == .Sploop || insn.id == .Sploopd || insn.id == .Sploopw
}

// Put the epilog slots of the current cycle into it, the stores or the others:
// the later stages of the last iterations, period by period.
c6x_add_epilog_slots :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	cycle: ^C6x_Cycle,
	stores: bool,
) -> bool {
	loop := path.epilog
	if loop == nil || path.cycle >= path.epilog_end {
		return true
	}
	elapsed := path.cycle - path.epilog_start
	period := path.epilog_first + elapsed / loop.ii
	offset := elapsed % loop.ii
	found := 0
	for &slot in loop.slots[:loop.slot_count] {
		if slot.masked || slot.offset != offset || slot.stage <= period {
			continue
		}
		if found == C6X_CYCLE_SLOTS {
			break
		}
		found += 1
		if c6x_is_store(&slot.insn) == stores && !c6x_add_to_cycle(window, cycle, &slot.insn, slot.addr, nil) {
			return false
		}
	}
	return true
}

// Move on by some cycles, dropping the epilog once it has drained.
c6x_advance :: proc "contextless" (path: ^C6x_Path, cycles: u32) {
	path.cycle += cycles
	if path.epilog != nil && path.cycle >= path.epilog_end {
		path.epilog = nil
	}
}

// The cycle of a period at whose start a SPLOOPW samples its condition for the
// stage boundary some periods later: three cycles before that boundary
// (SPRUFE8B 7.10.2).
@(private = "file")
sample_at :: proc "contextless" (loop: ^C6x_Loop) -> (lag, offset: u32) {
	lag = (loop.ii + 3) / loop.ii - 1
	return lag, lag * loop.ii + loop.ii - 4
}

// When a slot issues in a period, or without one in the period held in the local:
// a stage of an iteration that has started and not ended, of the first iteration
// alone for a masked slot, and not beside a masked slot on its unit.
@(private = "file")
guard_of :: proc "contextless" (loop: ^C6x_Loop, slot: ^C6x_Loop_Slot, period: Maybe(u32)) -> Guard {
	is_while := loop.kind == .Sploopw
	condition: ^il.Pure
	number, fixed := period.?
	if fixed {
		if slot.masked ? number != slot.stage : number < slot.stage {
			return {never = true}
		}
		if !slot.masked && !is_while {
			condition = il_ult(il_u32(u64(number - slot.stage)), il_varl(ITERATIONS))
		}
	} else if slot.masked {
		condition = il_eq(il_varl(PERIOD), il_u32(u64(slot.stage)))
	} else if !is_while {
		// iterations count up from 0, so one that has not started wraps
		condition = il_ult(il_sub(il_varl(PERIOD), il_u32(u64(slot.stage))), il_varl(ITERATIONS))
	} else if slot.stage != 0 {
		condition = il_ule(il_u32(u64(slot.stage)), il_varl(PERIOD))
	}
	if !slot.masked && slot.unit != max(u8) {
		for mask in loop.masks[:loop.mask_count] {
			if mask.offset != slot.offset || mask.stage == slot.stage || (mask.units >> slot.unit) & 1 == 0 {
				continue
			}
			if !fixed {
				condition = conjunction(condition, il_inv(il_eq(il_varl(PERIOD), il_u32(u64(mask.stage)))))
			} else if number == mask.stage {
				il.rz_il_op_pure_free(condition)
				return {never = true}
			}
		}
	}
	if is_while && fixed {
		// a period lifted on its own may follow the boundary the loop ended on
		runs := il_varl(RUNS)
		condition = condition != nil ? il_and(runs, condition) : runs
	}
	return {condition = condition}
}

// Issue a cycle of a period of the loop: of the given one, or of the one held in
// the local.
@(private = "file")
issue_cycle :: #force_no_inline proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	steps: ^C6x_Steps,
	loop: ^C6x_Loop,
	offset: u32,
	period: Maybe(u32),
) -> bool {
	if window.loop_cycles == 0 || window.work == 0 {
		c6x_refuse(window, .Loop_Cycles)
		return false
	}
	window.loop_cycles -= 1
	window.work -= 1
	c6x_land_before(path, path.cycle, steps)
	if loop.kind == .Sploopw {
		if _, at := sample_at(loop); offset == at {
			condition := il_varg(c6x_pred_reg_name(loop.creg))
			c6x_step(steps, il_setl(SAMPLES[0], loop.z ? il_is_zero(condition) : il_non_zero(condition)))
		}
	}
	cycle: C6x_Cycle = ---
	cycle.count = 0
	ok := true
	for stores in 0 ..< 2 {
		for &slot in loop.slots[:loop.slot_count] {
			if !ok || slot.offset != offset || c6x_is_store(&slot.insn) != (stores == 1) {
				continue
			}
			guard := guard_of(loop, &slot, period)
			if !guard.never {
				ok = c6x_add_to_cycle(window, &cycle, &slot.insn, slot.addr, nil, guard.condition)
			}
		}
	}
	ok = ok && c6x_issue_cycle(window, path, steps, &cycle)
	c6x_free_cycle(&cycle)
	path.cycle += 1
	return ok
}

// The stage boundary ending a period, or the one in the local: a SPLOOPW stops on
// it when its condition failed three cycles before.
@(private = "file")
end_period :: proc "contextless" (loop: ^C6x_Loop, steps: ^C6x_Steps, period: Maybe(u32)) {
	if loop.kind != .Sploopw {
		return
	}
	lag, _ := sample_at(loop)
	// the boundaries of the first three cycles are not tested
	if number, fixed := period.?; !fixed {
		runs := il_varl(SAMPLES[lag])
		if lag != 0 {
			runs = il_or(il_ult(il_varl(PERIOD), il_u32(u64(lag))), runs)
		}
		c6x_step(steps, il_setl(RUNS, runs))
	} else if number >= lag {
		c6x_step(steps, il_setl(RUNS, il_and(il_varl(RUNS), il_varl(SAMPLES[lag]))))
	}
	for i := lag; i > 0; i -= 1 {
		c6x_step(steps, il_setl(SAMPLES[i], il_varl(SAMPLES[i - 1])))
	}
}

// Read the body of the loop up to the execute packet of its SPKERNEL. False for
// what is not lifted: a reload, a branch in the body, a body too large for the
// loop buffer, or an instruction without IL.
@(private = "file")
decode_body :: #force_no_inline proc "contextless" (window: ^C6x_Window, loop: ^C6x_Loop, start: u64) -> bool {
	pc := start
	elapsed: u32
	for _ in 0 ..< C6X_LOOP_LENGTH {
		insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
		packet: C6x_Packet = ---
		count := int(window.read(window.user, pc, &insns[0], &packet))
		if count == 0 || packet.addr != pc {
			return false
		}
		units: u8
		is_kernel := false
		for &insn, i in insns[:count] {
			#partial switch insn.id {
			case .Spmask:
				units |= insn.ops[0].v.units
			case .Spkernel:
				is_kernel = true
				loop.delay = c6x_spkernel_delay(&insn, u8(loop.ii))
			case .Spkernelr, .Spmaskr, .Sploop, .Sploopd, .Sploopw:
				c6x_refuse(window, .Loop_Reload, packet.slots[i].addr)
				return false
			}
		}
		stage, offset := elapsed / loop.ii, elapsed % loop.ii
		if units != 0 {
			loop.masks[loop.mask_count] = {stage, offset, units}
			loop.mask_count += 1
		}
		for &insn, i in insns[:count] {
			if insn.id == .Nop || insn.id == .Spmask || insn.id == .Spkernel {
				continue
			}
			addr := packet.slots[i].addr
			effect := c6x_lift(&insn, addr)
			ok := effect != nil && !c6x_is_jumping(effect) && loop.slot_count < LOOP_SLOTS
			il.rz_il_op_effect_free(effect)
			if !ok {
				c6x_refuse(window, .Loop_Body, addr, insn.id)
				return false
			}
			unit := c6x_unit_bit(&insn)
			loop.slots[loop.slot_count] = {
				insn   = insn,
				addr   = addr,
				stage  = stage,
				offset = offset,
				unit   = unit,
				masked = unit != max(u8) && (units >> unit) & 1 != 0,
			}
			loop.slot_count += 1
		}
		elapsed += c6x_packet_cycles(insns[:count])
		if elapsed > C6X_LOOP_LENGTH {
			return false
		}
		if is_kernel {
			loop.length = elapsed
			loop.stages = (elapsed + loop.ii - 1) / loop.ii
			loop.post = packet.next
			// SPRUFE8B 7.7.3.3: the assembler rejects shorter bodies
			return elapsed >= loop.ii + (loop.kind != .Sploopw ? 1 : 0)
		}
		pc = packet.next
	}
	return false
}

// The results which a loop keeps in flight across the boundary of its iterations,
// each in locals which the repetitions share.
C6x_Carried :: struct {
	landings: [C6X_WINDOW_LANDINGS]C6x_Landing,
	count:    int,
}

// The index of the carried result which lands in the register in the cycle due, or -1.
c6x_find_carried :: proc "contextless" (carried: ^C6x_Carried, register: cstring, due: u32) -> int {
	for landing, i in carried.landings[:carried.count] {
		if landing.due == due && c6x_same_register(landing.register, register) {
			return i
		}
	}
	return -1
}

// False when there are too many.
c6x_add_carried :: proc "contextless" (carried: ^C6x_Carried, register: cstring, due: u32) -> bool {
	if carried.count >= len(carried.landings) {
		return false
	}
	carried.landings[carried.count] = {
		register = register,
		due      = due,
	}
	carried.count += 1
	return true
}

// The results the periods of the loop leave in flight across a stage boundary: a
// slot whose result lands d cycles after the start of its period leaves it in
// flight over d / ii boundaries, due ii cycles sooner after each.
@(private = "file")
find_carried :: #force_no_inline proc "contextless" (loop: ^C6x_Loop, carried: ^C6x_Carried) -> bool {
	carried.count = 0
	for &slot in loop.slots[:loop.slot_count] {
		issue := C6x_Issue {
			insn = &slot.insn,
		}
		body := c6x_lift(&slot.insn, slot.addr)
		ok := c6x_collect_writes(body, false, &issue)
		il.rz_il_op_effect_free(body)
		if !ok {
			return false
		}
		for write in issue.writes[:issue.write_count] {
			lands := slot.offset + write.delay
			for due := lands; due >= loop.ii; {
				due -= loop.ii
				if c6x_find_carried(carried, write.register, due) >= 0 {
					c6x_debug("c6x: two results of a SPLOOP land in a register at once\n")
					return false
				}
				if !c6x_add_carried(carried, write.register, due) {
					return false
				}
			}
		}
	}
	return true
}

// Give the carried results their locals and make them those in flight on the
// path, with what it has in flight now. Without zero the values are not set
// before. False, with a message for the caller to give, when there are not enough
// locals or a result in flight is not carried.
c6x_start_carrying :: proc "contextless" (
	path: ^C6x_Path,
	steps: ^C6x_Steps,
	carried: ^C6x_Carried,
	shift: u32,
	zero: bool,
) -> (
	allocated, ok: bool,
) {
	for &landing in carried.landings[:carried.count] {
		landing.value = c6x_take_local(path, C6X_VALUES, .Pinned)
		landing.flag = c6x_take_local(path, C6X_FLAGS, .Pinned)
		if landing.value == C6X_NO_LOCAL || landing.flag == C6X_NO_LOCAL {
			return
		}
		if zero {
			c6x_step(steps, c6x_set_local(landing.value, il_u32(0)))
		}
	}
	allocated = true
	if !c6x_carry(path, steps, carried, shift) {
		return
	}
	for landing in c6x_landings(path) {
		c6x_free_landing(path, landing)
	}
	copy(path.landings[:], carried.landings[:carried.count])
	path.landing_count = carried.count
	return true, true
}

// The locals of the carried results are not read again after the loop.
c6x_stop_carrying :: proc "contextless" (path: ^C6x_Path) {
	for landing in c6x_landings(path) {
		path.locals[landing.value] = .Used
		path.locals[landing.flag] = .Used
	}
}

// Move what the path has in flight into the carried results, each due some cycles
// sooner than what it moves in; a carried result nothing moves into is cleared.
c6x_carry :: proc "contextless" (path: ^C6x_Path, steps: ^C6x_Steps, carried: ^C6x_Carried, shift: u32) -> bool {
	used: [C6X_WINDOW_LANDINGS]bool
	for landing in c6x_landings(path) {
		index := landing.due >= shift ? c6x_find_carried(carried, landing.register, landing.due - shift) : -1
		if index < 0 || used[index] {
			c6x_debug("c6x: a result in flight is not carried through the loop\n")
			return false
		}
		used[index] = true
	}
	// a carried result moving up a period is read before the one behind it takes its place
	landings := path.landings
	sorted := landings[:path.landing_count]
	c6x_sort_landings(sorted)
	for landing in sorted {
		to := carried.landings[c6x_find_carried(carried, landing.register, landing.due - shift)]
		if to.value == landing.value {
			continue
		}
		flag := landing.flag != C6X_NO_LOCAL ? c6x_local_value(landing.flag) : il_true()
		c6x_step(steps, c6x_set_local(to.value, c6x_local_value(landing.value)))
		c6x_step(steps, c6x_set_local(to.flag, flag))
	}
	for landing, i in carried.landings[:carried.count] {
		if !used[i] {
			c6x_step(steps, c6x_set_local(landing.flag, il_false()))
		}
	}
	return true
}

// What was written is not known cycle by cycle.
c6x_forget_cycles :: proc "contextless" (path: ^C6x_Path, written: u32) {
	path.predicate_written = written
	path.counter_written = written
	c6x_reset_log(path)
}

// The code after the loop issues once the epilog has run for the SPKERNEL delay,
// or once it has drained when that is sooner, or when the loop exits before its
// kernel; then the buffer has only run whole stages.
@(private = "file")
epilog_delay :: proc "contextless" (loop: ^C6x_Loop) -> (periods, cycles: u32) {
	delay := min(loop.delay, loop.length - loop.ii)
	return delay / loop.ii, delay % loop.ii
}

// Set the locals which the periods of the loop read.
@(private = "file")
start_loop :: proc "contextless" (loop: ^C6x_Loop, steps: ^C6x_Steps) {
	if loop.kind == .Sploopw {
		c6x_step(steps, il_setl(RUNS, il_true()))
		for i in 0 ..< len(SAMPLES) {
			c6x_step(steps, il_setl(SAMPLES[i], il_true()))
		}
		return
	}
	if loop.kind == .Sploopd {
		c6x_step(steps, il_setl(ITERATIONS, il_add(il_varg("ilc"), il_u32(u64(1 + 3 / loop.ii)))))
	}
	stages := u64(loop.stages)
	periods, _ := epilog_delay(loop)
	early := il_ite(
		il_is_zero(il_varl(ITERATIONS)),
		il_u32(stages),
		il_add(il_varl(ITERATIONS), il_u32(stages - 1)),
	)
	end := il_ite(
		il_ult(il_varl(ITERATIONS), il_u32(stages)),
		early,
		il_add(il_varl(ITERATIONS), il_u32(u64(periods))),
	)
	c6x_step(steps, il_setl(END, end))
}

// The repeated period, as the body of a repeat
@(private = "file")
repeat_period :: #force_no_inline proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	loop: ^C6x_Loop,
	carried: ^C6x_Carried,
) -> ^il.Effect {
	body_path := c6x_copy_path(path)
	if body_path == nil {
		return nil
	}
	defer util.free(body_path)
	body: C6x_Steps
	util.rz_pvector_init(&body, nil)
	for offset in 0 ..< loop.ii {
		if !issue_cycle(window, body_path, &body, loop, offset, nil) {
			c6x_free_steps(&body)
			return nil
		}
	}
	c6x_land_before(body_path, loop.ii, &body)
	end_period(loop, &body, nil)
	if !c6x_carry(body_path, &body, carried, loop.ii) {
		c6x_free_steps(&body)
		return nil
	}
	c6x_step(&body, il_setl(PERIOD, il_add(il_varl(PERIOD), il_u32(1))))
	again := loop.kind == .Sploopw ? il_varl(RUNS) : il_ult(il_varl(PERIOD), il_varl(END))
	return il_repeat(again, c6x_seal(&body, nil))
}

// What follows the periods of a SPLOOP or a SPLOOPD. ILC counts down to zero;
// after an early exit the code after the loop issues with the buffer drained,
// otherwise the epilog drains beside it.
@(private = "file")
leave_loop :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	loop: ^C6x_Loop,
	main_path: bool,
) -> ^il.Effect {
	early_path := c6x_copy_path(path)
	if early_path == nil {
		return nil
	}
	early := c6x_run_path(window, early_path, false, false)
	util.free(early_path)
	if early == nil {
		return nil
	}
	if periods, cycles := epilog_delay(loop); periods + 1 < loop.stages {
		path.epilog = loop
		path.epilog_first = periods
		path.epilog_start = 0
		path.epilog_end = loop.length - (periods + 1) * loop.ii
		path.idle = cycles
	}
	drain := c6x_run_path(window, path, main_path, false)
	if drain == nil {
		il.rz_il_op_effect_free(early)
		return nil
	}
	return il_branch(il_ult(il_varl(ITERATIONS), il_u32(u64(loop.stages))), early, drain)
}

// Add the effects of the loop to the steps and return those of what follows it.
@(private = "file")
run_loop_steps :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	loop: ^C6x_Loop,
	main_path: bool,
	steps: ^C6x_Steps,
) -> ^il.Effect {
	is_while := loop.kind == .Sploopw
	start_loop(loop, steps)
	// the cycles of the loop count from its first period
	last: u32
	for &landing in c6x_landings(path) {
		landing.due -= path.cycle
		last = max(last, landing.due + 1)
	}
	path.cycle = 0
	c6x_forget_cycles(path, 0)
	// the periods results from before the loop land in are lifted on their own
	peeled := (last + loop.ii - 1) / loop.ii
	if !is_while && peeled > loop.stages {
		c6x_refuse(window, .Loop_Late, loop.post)
		return nil
	}
	for period in 0 ..< peeled {
		for offset in 0 ..< loop.ii {
			if !issue_cycle(window, path, steps, loop, offset, period) {
				return nil
			}
		}
		end_period(loop, steps, period)
	}
	c6x_land_before(path, path.cycle, steps)
	for &landing in c6x_landings(path) {
		landing.due -= path.cycle
	}
	path.cycle = 0
	// what one period leaves in flight for the next one
	carried: C6x_Carried
	if !find_carried(loop, &carried) {
		return nil
	}
	if allocated, ok := c6x_start_carrying(path, steps, &carried, 0, true); !ok {
		if !allocated {
			c6x_refuse(window, .Loop_Landings, loop.post)
		}
		return nil
	}
	c6x_step(steps, il_setl(PERIOD, il_u32(u64(peeled))))
	repeat := repeat_period(window, path, loop, &carried)
	if repeat == nil {
		return nil
	}
	c6x_step(steps, repeat)
	c6x_stop_carrying(path)
	c6x_forget_cycles(path, 1)
	path.pc = loop.post
	if is_while {
		return c6x_run_path(window, path, main_path, false)
	}
	c6x_step(steps, il_setg("ilc", il_u32(0)))
	return leave_loop(window, path, loop, main_path)
}

// Run the loop from its first cycle, then what follows it: its periods, those
// whose guards depend on the period alone as the body of a repeat. The iterations
// of a SPLOOP are the ILC it found, of a SPLOOPD the ILC its packet leaves plus
// those it runs regardless (SPRUFE8B Table 7-4); a SPLOOPW runs until its
// condition fails, and its epilog is skipped.
@(private = "file")
run_loop :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	loop: ^C6x_Loop,
	main_path: bool,
) -> ^il.Effect {
	steps: C6x_Steps
	util.rz_pvector_init(&steps, nil)
	tail := run_loop_steps(window, path, loop, main_path, &steps)
	if tail == nil {
		c6x_free_steps(&steps)
		return nil
	}
	return c6x_seal(&steps, tail)
}

// Read the loop whose execute packet the path is at, and issue the other slots of
// the packet once. The window owns the result.
@(private = "file")
enter_loop :: #force_no_inline proc "contextless" (window: ^C6x_Window, path: ^C6x_Path, steps: ^C6x_Steps) -> ^C6x_Loop {
	if path.epilog != nil || window.loop_count >= len(window.loops) {
		c6x_refuse(window, .Loop_Beside, path.pc)
		return nil
	}
	insns: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction = ---
	packet: C6x_Packet = ---
	count := int(window.read(window.user, path.pc, &insns[0], &packet))
	first := c6x_first_slot(&packet, count, path.pc)
	if first == count {
		return nil
	}
	loop := (^C6x_Loop)(util.calloc(1, size_of(C6x_Loop)))
	if loop == nil {
		return nil
	}
	window.loops[window.loop_count] = loop
	window.loop_count += 1
	insn := &insns[first]
	loop.kind = insn.id
	loop.ii = u32(u8(insn.ops[0].v.imm.value))
	loop.creg = insn.creg
	loop.z = insn.z
	// The predicate of a SPLOOP(D) only decides whether the loop reloads, which
	// starts at an SPKERNELR ending the body or an SPMASKR after it (SPRUFE8B
	// 7.9.6). Neither lifts, so a predicated loop that does runs as the plain
	// one. A SPLOOPW is always predicated.
	if loop.ii == 0 || (loop.kind == .Sploopw && c6x_pred_reg_name(loop.creg) == nil) {
		c6x_refuse(window, .Loop_Invalid, path.pc)
		return nil
	}
	if !decode_body(window, loop, packet.next) {
		return nil
	}
	if loop.kind == .Sploop {
		c6x_step(steps, il_setl(ITERATIONS, il_varg("ilc")))
	}
	cycle: C6x_Cycle = ---
	cycle.count = 0
	flights := path.flight_count
	ok :=
		c6x_add_packet(window, &cycle, insns[:count], &packet, first + 1) &&
		c6x_issue_cycle(window, path, steps, &cycle)
	c6x_free_cycle(&cycle)
	if !ok {
		return nil
	}
	path.pc = packet.next
	path.cycle += 1
	c6x_land_before(path, path.cycle, steps)
	if path.flight_count != flights ||
	   flights > 1 ||
	   (flights == 1 && path.flights[0].issued + C6X_BRANCH_CYCLES != path.cycle) {
		c6x_refuse(window, .Loop_Branch, packet.slots[first].addr)
		return nil
	}
	return loop
}

// Lift the SPLOOP whose execute packet the path is at and what follows it: the
// other slots of the packet issue once, then the loop runs. A branch issued
// before may take effect as the loop would start, as when a function returns
// early in place of a loop it began in the delay slots: the loop buffer goes idle
// once a branch is taken, so the loop runs only when that one is not. Reloading
// loops are not lifted.
c6x_run_sploop :: proc "contextless" (
	window: ^C6x_Window,
	path: ^C6x_Path,
	steps: ^C6x_Steps,
	main_path: bool,
) -> ^il.Effect {
	loop := enter_loop(window, path, steps)
	if loop == nil {
		return nil
	}
	if path.flight_count == 0 {
		return run_loop(window, path, loop, main_path)
	}
	flight := c6x_remove_flight(path, 0)
	c6x_free_flight(path, flight)
	taken := c6x_run_taken(window, path, flight, path.cycle)
	if taken == nil {
		return nil
	}
	if flight.taken == C6X_NO_LOCAL {
		if main_path && window.end == nil {
			window.end = path.pc
		}
		return taken
	}
	run := run_loop(window, path, loop, main_path)
	if run == nil {
		il.rz_il_op_effect_free(taken)
		return nil
	}
	return il_branch(c6x_local_value(flight.taken), taken, run)
}

// The index of the slot of the packet at the address, or count.
c6x_first_slot :: proc "contextless" (packet: ^C6x_Packet, count: int, addr: u64) -> int {
	for slot, i in packet.slots[:count] {
		if slot.addr == addr {
			return i
		}
	}
	return count
}
