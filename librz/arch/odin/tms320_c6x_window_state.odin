// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The state of a lift of C6000 code over the cycles its effects take to land:
// the locals it hands out, the results and the branches in flight on a path,
// and what limits its effort. See tms320_c6x_window.odin.
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

// Packets one lift may issue, over all its paths.
C6X_WINDOW_PACKETS :: 256
// Packets and loop cycles one lift may issue with those of the paths it gave
// up, and as many again in the lifts it tries where a path could end and in the
// loops it tries that do not lift: a path given up leaves the packets it issued
// to the others, so this is what bounds the time.
C6X_WINDOW_WORK :: 1024
// Loop cycles one lift may issue, over all its paths.
C6X_WINDOW_LOOP_CYCLES :: 256
// Results in flight at once.
C6X_WINDOW_LANDINGS :: 48
// Branches in flight at once.
C6X_WINDOW_FLIGHTS :: 16
// Cycles from a branch issuing to its target issuing: the five delay slots and one.
C6X_BRANCH_CYCLES :: 6
// Entries of the predicate log.
C6X_PREDICATE_LOG :: 32
// Addresses the paths of one lift may leave to and still be looked at.
C6X_WINDOW_ENDS :: 16
// Loops one lift may run into.
C6X_WINDOW_LOOPS :: 4
// Arrivals of one path at branch targets kept to find a loop it comes around.
C6X_WINDOW_TRAIL :: 32
// Loops found by following branches that one lift may run one inside another.
C6X_WINDOW_ROUNDS :: 3

// Mirrors C6X_FALL_TO_END: the caller of c6x_lift_window() continues where the
// code of the effect ends.
C6X_FALL_TO_END :: max(u64)

// Mirrors C6xPacketFn. Decodes every slot of the execute packet holding addr, in
// address order, and returns how many; 0 when it cannot be read or decoded.
C6x_Read_Packet :: proc "c" (
	user: rawptr,
	addr: u64,
	instructions: [^]C6x_Instruction,
	packet: ^C6x_Packet,
) -> c.size_t

// A local variable of the IL which the lift hands out, an index into LOCAL_NAMES.
// The zero value is no local.
C6x_Local :: distinct u8

C6X_NO_LOCAL :: C6x_Local(0)

C6x_Local_Pool :: struct {
	first: C6x_Local,
	count: int,
}

// Values in flight
C6X_VALUES :: C6x_Local_Pool{1, 100}
// Whether they were written at all
C6X_FLAGS :: C6x_Local_Pool{101, 50}
// Registers as a cycle found them
C6X_SNAPSHOTS :: C6x_Local_Pool{151, 30}
// Whether a branch is taken
C6X_TAKEN :: C6x_Local_Pool{181, 30}
// Where it goes
C6X_TARGETS :: C6x_Local_Pool{211, 30}
// The taken flags of the branches in flight in a loop pipelined around its
// branch, by the iteration each takes effect at the start of
C6X_QUEUED_BRANCHES :: C6x_Local_Pool{241, C6X_BRANCH_CYCLES}

@(private = "file")
LOCAL_COUNT :: 247

// RzIL never copies the name of a variable, so they are literals.
@(rodata, private = "file")
LOCAL_NAMES := [LOCAL_COUNT]cstring {
	"",
	"_wv0", "_wv1", "_wv2", "_wv3", "_wv4", "_wv5", "_wv6", "_wv7", "_wv8", "_wv9",
	"_wv10", "_wv11", "_wv12", "_wv13", "_wv14", "_wv15", "_wv16", "_wv17", "_wv18", "_wv19",
	"_wv20", "_wv21", "_wv22", "_wv23", "_wv24", "_wv25", "_wv26", "_wv27", "_wv28", "_wv29",
	"_wv30", "_wv31", "_wv32", "_wv33", "_wv34", "_wv35", "_wv36", "_wv37", "_wv38", "_wv39",
	"_wv40", "_wv41", "_wv42", "_wv43", "_wv44", "_wv45", "_wv46", "_wv47", "_wv48", "_wv49",
	"_wv50", "_wv51", "_wv52", "_wv53", "_wv54", "_wv55", "_wv56", "_wv57", "_wv58", "_wv59",
	"_wv60", "_wv61", "_wv62", "_wv63", "_wv64", "_wv65", "_wv66", "_wv67", "_wv68", "_wv69",
	"_wv70", "_wv71", "_wv72", "_wv73", "_wv74", "_wv75", "_wv76", "_wv77", "_wv78", "_wv79",
	"_wv80", "_wv81", "_wv82", "_wv83", "_wv84", "_wv85", "_wv86", "_wv87", "_wv88", "_wv89",
	"_wv90", "_wv91", "_wv92", "_wv93", "_wv94", "_wv95", "_wv96", "_wv97", "_wv98", "_wv99",
	"_wf0", "_wf1", "_wf2", "_wf3", "_wf4", "_wf5", "_wf6", "_wf7", "_wf8", "_wf9",
	"_wf10", "_wf11", "_wf12", "_wf13", "_wf14", "_wf15", "_wf16", "_wf17", "_wf18", "_wf19",
	"_wf20", "_wf21", "_wf22", "_wf23", "_wf24", "_wf25", "_wf26", "_wf27", "_wf28", "_wf29",
	"_wf30", "_wf31", "_wf32", "_wf33", "_wf34", "_wf35", "_wf36", "_wf37", "_wf38", "_wf39",
	"_wf40", "_wf41", "_wf42", "_wf43", "_wf44", "_wf45", "_wf46", "_wf47", "_wf48", "_wf49",
	"_ws0", "_ws1", "_ws2", "_ws3", "_ws4", "_ws5", "_ws6", "_ws7", "_ws8", "_ws9",
	"_ws10", "_ws11", "_ws12", "_ws13", "_ws14", "_ws15", "_ws16", "_ws17", "_ws18", "_ws19",
	"_ws20", "_ws21", "_ws22", "_ws23", "_ws24", "_ws25", "_ws26", "_ws27", "_ws28", "_ws29",
	"_bt0", "_bt1", "_bt2", "_bt3", "_bt4", "_bt5", "_bt6", "_bt7", "_bt8", "_bt9",
	"_bt10", "_bt11", "_bt12", "_bt13", "_bt14", "_bt15", "_bt16", "_bt17", "_bt18", "_bt19",
	"_bt20", "_bt21", "_bt22", "_bt23", "_bt24", "_bt25", "_bt26", "_bt27", "_bt28", "_bt29",
	"_bg0", "_bg1", "_bg2", "_bg3", "_bg4", "_bg5", "_bg6", "_bg7", "_bg8", "_bg9",
	"_bg10", "_bg11", "_bg12", "_bg13", "_bg14", "_bg15", "_bg16", "_bg17", "_bg18", "_bg19",
	"_bg20", "_bg21", "_bg22", "_bg23", "_bg24", "_bg25", "_bg26", "_bg27", "_bg28", "_bg29",
	"_bq0", "_bq1", "_bq2", "_bq3", "_bq4", "_bq5",
}

C6x_Local_State :: enum u8 {
	Free,
	Used,
	Pinned, // read again on the next repetition of the loop body being lifted
}

// A result in flight.
C6x_Landing :: struct {
	register: cstring,
	// holds the result
	value:    C6x_Local,
	// says whether it was written, no local when it always is
	flag:     C6x_Local,
	// the cycle at whose end it lands
	due:      u32,
	// a BDEC counting its register down
	counted:  bool,
	// in the predicate log since it issued
	logged:   bool,
}

// A branch in flight.
C6x_Flight :: struct {
	issued:             u32, // the cycle it issued in
	taken:              C6x_Local, // no local when it is always taken
	target:             C6x_Local, // no local when the target is target_address
	target_address:     u64,
	creg:               u8, // the predicate of a branch taken on it alone, 0 for any other
	z:                  bool, // its sense
	predicate_written:  u32, // one past the cycle of the last write to it the branch saw
	counter:            u8, // one more than the register a BDEC taken on it alone counts down, 0 for any other
	counter_predicated: bool, // that BDEC is predicated on its counter too
	counter_written:    u32, // one past the cycle of the last write to it but by such BDECs
	addr:               u64, // the branch instruction
	loop:               bool, // issued by a loop pipelined around its branch that has exited
}

// What a lift knows of the value of a predicate register.
C6x_Known :: enum u8 {
	Any,
	Zero,
	Nonzero,
}

// By creg.
C6x_Known_Predicates :: [8]C6x_Known

C6x_Log_Kind :: enum u8 {
	Is, // the outcome of a branch tells the value its cycle found
	Set, // the register is written with a value of that kind
	Copy, // the register is written with another predicate register
}

// What happened to a predicate register in a cycle. The compiler of TI nullifies
// the predicate of a branch when an earlier one is taken, so what the outcome
// of one tells of its predicate decides the other.
C6x_Log_Entry :: struct {
	cycle:       u32, // the instruction reads as it starts and writes at its end
	kind:        C6x_Log_Kind,
	creg:        u8,
	value:       C6x_Known, // of Is and Set
	source:      u8, // creg of the register copied
	guard:       u8, // creg of the predicate it is written under, 0 for none
	guard_z:     bool, // the sense of that predicate
	guard_cycle: u32, // the cycle it is tested in, before cycle for a result with delay slots
}

// Where one path through the lift stands.
C6x_Path :: struct {
	pc:                     u64, // the next packet to issue
	cycle:                  u32, // the cycle it issues in
	landings:               [C6X_WINDOW_LANDINGS]C6x_Landing,
	landing_count:          int,
	flights:                [C6X_WINDOW_FLIGHTS]C6x_Flight,
	flight_count:           int,
	locals:                 [LOCAL_COUNT]C6x_Local_State,
	// by creg: one past the cycle of the last write to the register
	predicate_written:      [8]u32,
	// by general register: the same, leaving out a BDEC counting it down
	counter_written:        [64]u32,
	// by general register: one past the cycle a BDEC counting it down was not
	// taken in, 0 for none, and whether that BDEC was predicated on it too
	counter_out:            [64]u32,
	counter_out_predicated: [64]bool,
	// by cycle, what a branch tells before the writes
	log:                    [C6X_PREDICATE_LOG]C6x_Log_Entry,
	log_count:              int,
	// the cycle the log starts in, and what it found
	log_floor:              u32,
	log_base:               C6x_Known_Predicates,
	// a loop whose epilog drains beside this code, nil when none
	epilog:                 ^C6x_Loop,
	// the cycle the period epilog_first starts in, and the one after the last
	epilog_start:           u32,
	epilog_end:             u32,
	epilog_first:           u32,
	// cycles before the next packet issues while an epilog drains
	idle:                   u32,
	// lifted on from where it could have ended, for what the path knows of a
	// branch ahead, and whether that has decided a branch since
	carried:                bool,
	told:                   bool,
}

// Why a path does not lift.
C6x_Refusal :: enum u8 {
	None,
	Flights,
	Landings,
	No_IL,
	Cycle_Full,
	Packets,
	No_Packet,
	Not_Followed,
	Loop_Cycles,
	Loop_Reload,
	Loop_Body,
	Loop_Late,
	Loop_Landings,
	Loop_Beside,
	Loop_Invalid,
	Loop_Branch,
	Branch_Loop_Cycles,
	Branch_Loop_Landings,
	Round_Landings,
	Round_Not_Carried,
	Nothing_Decided,
}

// The formats of the messages. No_IL and Loop_Body have the mnemonic before the address.
@(rodata, private = "file")
REFUSALS := [C6x_Refusal]cstring {
	.None                 = "",
	.Flights              = "too many branches in flight at 0x%llx",
	.Landings             = "too many results in flight at 0x%llx",
	.No_IL                = "no IL for %s at 0x%llx",
	.Cycle_Full           = "too many instructions in the cycle at 0x%llx",
	.Packets              = "lifting at 0x%llx issues more packets than one lift may",
	.No_Packet            = "no execute packet to lift at 0x%llx",
	.Not_Followed         = "the code at 0x%llx is not followed for the results in flight to land",
	.Loop_Cycles          = "lifting a SPLOOP issues more cycles than one lift may",
	.Loop_Reload          = "a SPLOOP that reloads or nests at 0x%llx is not lifted",
	.Loop_Body            = "%s at 0x%llx in a SPLOOP body is not lifted",
	.Loop_Late            = "a result lands too late in the SPLOOP before 0x%llx",
	.Loop_Landings        = "too many results in flight in the SPLOOP before 0x%llx",
	.Loop_Beside          = "a SPLOOP at 0x%llx beside another loop is not lifted",
	.Loop_Invalid         = "an invalid SPLOOP at 0x%llx is not lifted",
	.Loop_Branch          = "a SPLOOP at 0x%llx running into a branch is not lifted",
	.Branch_Loop_Cycles   = "lifting a loop issues more cycles than one lift may",
	.Branch_Loop_Landings = "too many results in flight in the loop at 0x%llx",
	.Round_Landings       = "too much is in flight in the loop at 0x%llx",
	.Round_Not_Carried    = "a result in flight around the loop at 0x%llx is not carried",
	.Nothing_Decided      = "a path lifted on for what it knows ends at 0x%llx with no branch decided",
}

// Whether ops lift from an address on up to another.
C6x_Ends_Well :: struct {
	addr, upto: u64,
	well:       bool,
}

// What a path that may fail to lift uses up of a lift.
C6x_Budget :: struct {
	packets:     int, // left to issue
	loop_cycles: int, // left to issue
	loop_count:  int,
	end:         Maybe(u64), // where the fallthrough path leaves the code covered
}

// One lift.
C6x_Window :: struct {
	read:         C6x_Read_Packet,
	user:         rawptr,
	fall:         u64, // where the caller falls through to, or C6X_FALL_TO_END
	using budget: C6x_Budget,
	work:         int, // packets and loop cycles left to issue, those of the paths given up counted
	probe:        int, // and left to the lifts tried where a path could end
	round_work:   int, // and left to the loops tried that do not lift
	loops:        [C6X_WINDOW_LOOPS]^C6x_Loop, // the loops run into, owned
	plain:        bool, // every path ends where it can, whatever it knows
	carries:      bool, // a path was lifted on for what it knows
	ends:         ^[C6X_WINDOW_ENDS]u64, // where the paths of a plain lift leave to, when asked for
	end_count:    int, // C6X_WINDOW_ENDS + 1 when there are more
	seen:         [C6X_WINDOW_ENDS]C6x_Ends_Well,
	seen_count:   int,
	trail:        [C6X_WINDOW_TRAIL]^C6x_Shape, // the arrivals the path being lifted was followed through, owned
	trail_count:  int,
	rounds:       [C6X_WINDOW_ROUNDS]^C6x_Round, // the loops being run, the innermost last
	round_count:  int,
	// why the last path refused does not lift, or the first once the packets ran out
	refusal:      C6x_Refusal,
	refused_addr: u64,
	refused_id:   C6x_Instruction_Id,
	spent:        bool, // the packets had run out as the refusal was noted
}

// The effects of a path in the order they are executed.
C6x_Steps :: util.Pointer_Vector

c6x_same_register :: #force_inline proc "contextless" (a, b: cstring) -> bool {
	return a != nil && b != nil && a == b
}

c6x_local_name :: #force_inline proc "contextless" (local: C6x_Local) -> cstring {
	return LOCAL_NAMES[local]
}

c6x_local_value :: #force_inline proc "contextless" (local: C6x_Local) -> ^il.Pure {
	return il_varl(LOCAL_NAMES[local])
}

c6x_set_local :: #force_inline proc "contextless" (local: C6x_Local, value: ^il.Pure) -> ^il.Effect {
	return il_setl(LOCAL_NAMES[local], value)
}

c6x_take_local :: proc "contextless" (path: ^C6x_Path, pool: C6x_Local_Pool, state := C6x_Local_State.Used) -> C6x_Local {
	for &current, i in path.locals[pool.first:][:pool.count] {
		if current == .Free {
			current = state
			return pool.first + C6x_Local(i)
		}
	}
	return C6X_NO_LOCAL
}

// A pinned local stays so, a long lift would run out of the others.
c6x_free_local :: proc "contextless" (path: ^C6x_Path, local: C6x_Local) {
	if path.locals[local] != .Pinned {
		path.locals[local] = .Free
	}
}

c6x_free_landing :: proc "contextless" (path: ^C6x_Path, landing: C6x_Landing) {
	c6x_free_local(path, landing.value)
	c6x_free_local(path, landing.flag)
}

c6x_free_flight :: proc "contextless" (path: ^C6x_Path, flight: C6x_Flight) {
	c6x_free_local(path, flight.taken)
	c6x_free_local(path, flight.target)
}

// The caller releases the copy with util.free().
c6x_copy_path :: proc "contextless" (path: ^C6x_Path) -> ^C6x_Path {
	result := (^C6x_Path)(util.malloc(size_of(C6x_Path)))
	if result != nil {
		result^ = path^
	}
	return result
}

c6x_landings :: #force_inline proc "contextless" (path: ^C6x_Path) -> []C6x_Landing {
	return path.landings[:path.landing_count]
}

c6x_flights :: #force_inline proc "contextless" (path: ^C6x_Path) -> []C6x_Flight {
	return path.flights[:path.flight_count]
}

c6x_remove_flight :: proc "contextless" (path: ^C6x_Path, index: int) -> C6x_Flight {
	flight := path.flights[index]
	copy(path.flights[index:path.flight_count - 1], path.flights[index + 1:path.flight_count])
	path.flight_count -= 1
	return flight
}

// The first element of the lowest order goes first, as they land.
c6x_sort_landings :: proc "contextless" (landings: []C6x_Landing) {
	for i in 1 ..< len(landings) {
		landing := landings[i]
		at := i
		for at > 0 && landings[at - 1].due > landing.due {
			landings[at] = landings[at - 1]
			at -= 1
		}
		landings[at] = landing
	}
}

@(private = "file")
refusal_text :: proc "contextless" (refusal: C6x_Refusal, addr: u64, id: C6x_Instruction_Id, output: []u8) -> cstring {
	format := REFUSALS[refusal]
	if refusal == .No_IL || refusal == .Loop_Body {
		name := c6x_ins_name(id)
		util.snprintf(raw_data(output), len(output), format, name == nil ? "" : name, c.ulonglong(addr))
	} else {
		util.snprintf(raw_data(output), len(output), format, c.ulonglong(addr))
	}
	return cstring(raw_data(output))
}

// For events which do not refuse a path on their own
c6x_debug :: proc "contextless" (format: cstring, addr: u64 = 0) {
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, format, c.ulonglong(addr))
	}
}

// Note why a path does not lift, for the lift to say when it is left without IL:
// a lift is refused where the VM stops, and without the reason that is all a user
// of a release build can report. Once the packets ran out, the paths refusing on
// the way out do so for that, which stays the reason.
c6x_refuse :: proc "contextless" (
	window: ^C6x_Window,
	refusal: C6x_Refusal,
	addr: u64 = 0,
	id := C6x_Instruction_Id.Invalid,
) {
	when BUILD_DEBUG {
		text: [96]u8
		message := refusal_text(refusal, addr, id, text[:])
		util.rz_log(#procedure, #file, #line, .Debug, nil, "c6x: %s\n", message)
	}
	if !window.spent {
		window.refusal = refusal
		window.refused_addr = addr
		window.refused_id = id
		window.spent = window.packets == 0 || window.work == 0
	}
}

c6x_log_refusal :: proc "contextless" (window: ^C6x_Window, addr: u64) {
	if window.refusal != .None {
		text: [96]u8
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"c6x: no IL at 0x%llx: %s\n",
			c.ulonglong(addr),
			refusal_text(window.refusal, window.refused_addr, window.refused_id, text[:]),
		)
	}
}

c6x_step :: #force_inline proc "contextless" (steps: ^C6x_Steps, effect: ^il.Effect) {
	il_push_pointer(steps, effect)
}

c6x_free_steps :: proc "contextless" (steps: ^C6x_Steps) {
	for effect in util.pointers(steps) {
		il.rz_il_op_effect_free((^il.Effect)(effect))
	}
	util.rz_pvector_fini(steps)
}

// Fold the effects into a balanced sequence, so the depth grows with the
// logarithm of a long window rather than its length.
@(private = "file")
fold :: proc "contextless" (effects: []rawptr) -> ^il.Effect {
	if len(effects) == 1 {
		return (^il.Effect)(effects[0])
	}
	half := len(effects) / 2
	return il_seq(fold(effects[:half]), fold(effects[half:]))
}

// The steps followed by tail, which ends the effect and may be nil. Releases the steps.
c6x_seal :: proc "contextless" (steps: ^C6x_Steps, tail: ^il.Effect) -> ^il.Effect {
	if tail != nil {
		c6x_step(steps, tail)
	}
	effects := util.pointers(steps)
	result := len(effects) == 0 ? il_nop() : fold(effects)
	util.rz_pvector_fini(steps)
	return result
}

@(private = "file")
landing_write :: proc "contextless" (landing: C6x_Landing) -> ^il.Effect {
	write := il_setg(landing.register, c6x_local_value(landing.value))
	if landing.flag == C6X_NO_LOCAL {
		return write
	}
	return il_branch(c6x_local_value(landing.flag), write, il_nop())
}

// Write the results due before the cycle, in the order they land, and drop them
// from the path.
c6x_land_before :: proc "contextless" (path: ^C6x_Path, cycle: u32, steps: ^C6x_Steps) {
	for {
		first := -1
		for landing, i in c6x_landings(path) {
			if landing.due < cycle && (first < 0 || landing.due < path.landings[first].due) {
				first = i
			}
		}
		if first < 0 {
			return
		}
		landing := path.landings[first]
		c6x_step(steps, landing_write(landing))
		c6x_note_write(path, landing.register, landing.due, landing.counted)
		if creg := c6x_creg_of(landing.register); creg != 0 && !landing.logged {
			c6x_log_unknown_write(path, creg, landing.due)
		}
		c6x_free_landing(path, landing)
		copy(path.landings[first:path.landing_count - 1], path.landings[first + 1:path.landing_count])
		path.landing_count -= 1
	}
}

// Write every result in flight, in the order they land, leaving the path as it is.
c6x_land_copy :: proc "contextless" (path: ^C6x_Path, steps: ^C6x_Steps) {
	landings := path.landings
	sorted := landings[:path.landing_count]
	c6x_sort_landings(sorted)
	for landing in sorted {
		c6x_step(steps, landing_write(landing))
	}
}
