// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_debug_reg_sync :: proc(debug: ^Debug, type: c.int, write: c.int) -> c.bool ---
	rz_debug_reg_get_by_role :: proc(debug: ^Debug, role: c.uint) -> u64 ---
}

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Largest memory write that is recorded into a session. It has space for an
// XSAVE area of x86 (576 bytes for the legacy region and the header, more with
// AVX-512), which the resolvers of glibc write on every call.
@(private = "file")
MEMORY_WRITE_MAX :: 4096

// Enough bytes for any instruction.
@(private = "file")
CODE_SIZE :: 32

// Enough for "trace.", two numbers and a dot.
@(private = "file")
KEY_SIZE :: 64

@(private = "file")
trace_key :: proc "contextless" (buffer: ^[KEY_SIZE]u8, tag: c.int, addr: u64) -> cstring {
	util.snprintf(raw_data(buffer), KEY_SIZE, "trace.%d.%llx", tag, c.ulonglong(addr))
	return cstring(raw_data(buffer))
}

@(export)
rz_debug_trace_new :: proc "c" () -> ^Debug_Trace {
	trace := (^Debug_Trace)(util.calloc(1, size_of(Debug_Trace)))
	if trace == nil {
		return nil
	}
	trace.tag = 1
	trace.traces = util.rz_list_newf(util.free)
	trace.ht = util.ht_sp_new(.Duplicate, nil, nil)
	if trace.traces == nil || trace.ht == nil {
		rz_debug_trace_free(trace)
		return nil
	}
	return trace
}

@(export)
rz_debug_trace_free :: proc "c" (trace: ^Debug_Trace) {
	if trace == nil {
		return
	}
	util.rz_list_free(trace.traces)
	util.ht_sp_free(trace.ht)
	util.free(trace)
}

// Selects the tag for the following tracepoints, all bits if tag is less than 1.
@(export)
rz_debug_trace_tag :: proc "c" (debug: ^Debug, tag: c.int) -> c.int {
	debug.trace.tag = tag if tag > 0 else -1
	return debug.trace.tag
}

@(private = "file")
is_recordable :: proc "contextless" (value: ^Analysis_Value) -> bool {
	return value.memref >= 1 && value.memref <= MEMORY_WRITE_MAX
}

// Returns the address of a memory access with the current registers.
@(private = "file")
effective_address :: proc "contextless" (registers: ^reg.Reg, value: ^Analysis_Value) -> u64 {
	addr := value.base + u64(value.delta)
	if value.segment != nil {
		addr += reg.rz_reg_get_value(registers, value.segment)
	}
	if value.register != nil {
		addr += reg.rz_reg_get_value(registers, value.register)
	}
	if value.index_register != nil {
		// C narrows the factor to int
		factor := i64(i32(value.multiplier)) if value.multiplier != 0 else 1
		addr += u64(factor) * reg.rz_reg_get_value(registers, value.index_register)
	}
	return addr
}

// Analyzes the next instruction into debug.cur_op. Only its writes are kept, and
// the base of those to the memory becomes their address, because the registers
// are different after the step.
@(export)
rz_debug_trace_ins_before :: proc "c" (debug: ^Debug) -> c.bool {
	// Still there if the last step failed. It must not be recorded for this one.
	rz_analysis_op_free(debug.cur_op)
	debug.cur_op = nil

	pc := rz_debug_reg_get_by_role(debug, ROLE_PC)
	if debug.iob.read_at == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "dbg->iob.read_at missing\n")
		return false
	}
	code: [CODE_SIZE]u8 = ---
	if !debug.iob.read_at(debug.iob.io, pc, raw_data(&code), len(code)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"dbg->iob.read_at failure -- pc 0x%llx\n",
			c.ulonglong(pc),
		)
		return false
	}
	op := rz_analysis_op_new()
	debug.cur_op = op
	if op == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_analysis_op_new failure\n")
		return false
	}
	if rz_analysis_op(debug.analysis, op, pc, raw_data(&code), len(code), {.Val}) < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz_analysis_op failure -- pc 0x%llx\n",
			c.ulonglong(pc),
		)
		rz_analysis_op_free(op)
		debug.cur_op = nil
		return false
	}

	node := first_node(op.access)
	for node != nil {
		current := node
		value := next_value(&node, ^Analysis_Value) or_break
		keep := true
		#partial switch value.type {
		case .Register:
			keep = .Write in value.access
		case .Memory:
			if !is_recordable(value) {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Warn,
					nil,
					"not recording a %d byte memory write at 0x%llx; stepping back over it will restore stale memory\n",
					value.memref,
					c.ulonglong(op.addr),
				)
				keep = false
			} else if .Write in value.access {
				value.base = effective_address(debug.reg, value)
			} else {
				keep = false
			}
		}
		if !keep {
			util.rz_list_delete(op.access, current)
		}
	}
	return true
}

@(private = "file")
record_memory :: proc "contextless" (debug: ^Debug, value: ^Analysis_Value) {
	data: [MEMORY_WRITE_MAX]u8 = ---
	written := data[:value.memref]
	util.memset(raw_data(written), 0, c.size_t(len(written)))
	if !debug.iob.read_at(debug.iob.io, value.base, raw_data(written), c.size_t(len(written))) {
		util.rz_log(
			"rz_debug_trace_ins_after",
			#file,
			#line,
			.Error,
			nil,
			"cannot read %d byte(s) at 0x%llx\n",
			value.memref,
			c.ulonglong(value.base),
		)
		return
	}
	for byte, i in written {
		rz_debug_session_add_mem_change(debug.session, value.base + u64(i), byte)
	}
}

// Adds the changes of the instruction from rz_debug_trace_ins_before() to the
// session. Returns false if it is not known: that happens if the debugger can
// step over code which the analysis does not know.
@(export)
rz_debug_trace_ins_after :: proc "c" (debug: ^Debug) -> c.bool {
	if !util.precondition(debug != nil) || debug.cur_op == nil {
		return false
	}
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Any), 0)
	node := first_node(debug.cur_op.access)
	for value in next_value(&node, ^Analysis_Value) {
		if .Write not_in value.access {
			continue
		}
		#partial switch value.type {
		case .Register:
			item := value.register
			if item == nil {
				when BUILD_DEBUG {
					util.rz_log(
						#procedure,
						#file,
						#line,
						.Debug,
						nil,
						"no register profile entry for a write at 0x%llx; the change is not recorded\n",
						c.ulonglong(debug.cur_op.addr),
					)
				}
				continue
			}
			data := reg.rz_reg_get_value(debug.reg, item)
			rz_debug_session_add_reg_change(debug.session, item.arena, u64(item.offset), data)
		case .Memory:
			if is_recordable(value) {
				record_memory(debug, value)
			}
		}
	}
	rz_analysis_op_free(debug.cur_op)
	debug.cur_op = nil
	return true
}

// Adds a tracepoint for the instruction at pc, see rz_debug_trace_op().
@(export)
rz_debug_trace_pc :: proc "c" (debug: ^Debug, pc: u64) -> c.int {
	if !debug.iob.is_valid_offset(debug.iob.io, pc, 0) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"trace_pc: cannot read memory at 0x%llx\n",
			c.ulonglong(pc),
		)
		return 0
	}
	code: [CODE_SIZE]u8
	debug.iob.read_at(debug.iob.io, pc, raw_data(&code), len(code))
	op: Analysis_Op
	if rz_analysis_op(debug.analysis, &op, pc, raw_data(&code), len(code), {.Esil}) < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"trace_pc: cannot get opcode size at 0x%llx\n",
			c.ulonglong(pc),
		)
		return 0
	}
	rz_debug_trace_op(debug, &op)
	rz_analysis_op_fini(&op)
	return 1
}

// The address of the last instruction, or max(u64) before the first one.
@(private = "file")
previous_pc: u64 = max(u64)

// Adds a tracepoint for the instruction before op, but with the size of op.
@(export)
rz_debug_trace_op :: proc "c" (debug: ^Debug, op: ^Analysis_Op) {
	if debug.trace.enabled != 0 {
		if esil := rz_analysis_get_esil(debug.analysis); esil != nil {
			rz_analysis_esil_trace_op(esil, op.addr, cstring(util.rz_strbuf_get(&op.esil)))
		} else if debug.verbose {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"debug: Run aeim to get esil initialized\n",
			)
		}
	}
	if previous_pc != max(u64) {
		rz_debug_trace_add(debug, previous_pc, op.size)
	}
	previous_pc = op.addr
}

// Returns the last tracepoint at addr with the current tag.
@(export)
rz_debug_trace_get :: proc "c" (debug: ^Debug, addr: u64) -> ^Debug_Tracepoint {
	key: [KEY_SIZE]u8 = ---
	return (^Debug_Tracepoint)(util.ht_sp_find(debug.trace.ht, trace_key(&key, debug.trace.tag, addr), nil))
}

@(private = "file")
compare_address :: proc "c" (a, b, _: rawptr) -> c.int {
	x := (^Debug_List_Info)(a).pitv.addr
	y := (^Debug_List_Info)(b).pitv.addr
	return c.int(x > y) - c.int(x < y)
}

// Returns an owned list of ^Debug_List_Info with the tracepoints of the current
// tag, sorted by their address. The name is the number of hits as text and extra
// the position in the trace. offset is not used.
@(export)
rz_debug_traces_info :: proc "c" (debug: ^Debug, offset: u64) -> ^util.List {
	if !util.precondition(debug != nil) {
		return nil
	}
	list := util.rz_list_newf(free_info)
	if list == nil {
		return nil
	}
	node := first_node(debug.trace.traces)
	for point in next_value(&node, ^Debug_Tracepoint) {
		if point.tag != 0 && debug.trace.tag & point.tag == 0 {
			continue
		}
		info := (^Debug_List_Info)(util.calloc(1, size_of(Debug_List_Info)))
		if info == nil {
			util.rz_list_free(list)
			return nil
		}
		info.pitv = {point.addr, u64(point.size)}
		info.vitv = info.pitv
		info.perm = -1
		info.name = util.rz_str_newf("%d", point.times)
		info.extra = util.rz_str_newf("%d", point.count)
		util.rz_list_append(list, info)
	}
	util.rz_list_sort(list, compare_address, nil)
	return list
}

// Returns the new tracepoint, which belongs to the trace.
@(export)
rz_debug_trace_add :: proc "c" (debug: ^Debug, addr: u64, size: c.int) -> ^Debug_Tracepoint {
	trace := debug.trace
	rz_analysis_trace_bb(debug.analysis, addr)
	point := (^Debug_Tracepoint)(util.calloc(1, size_of(Debug_Tracepoint)))
	if point == nil {
		return nil
	}
	trace.count += 1
	point^ = {
		addr  = addr,
		tags  = u64(trace.tag),
		size  = size,
		count = trace.count,
		times = 1,
		stamp = util.rz_time_now_mono(),
	}
	util.rz_list_append(trace.traces, point)
	key: [KEY_SIZE]u8 = ---
	util.ht_sp_update(trace.ht, trace_key(&key, trace.tag, addr), point)
	return point
}

// Deletes all tracepoints.
@(export)
rz_debug_trace_reset :: proc "c" (debug: ^Debug) {
	trace := debug.trace
	util.rz_list_purge(trace.traces)
	util.ht_sp_free(trace.ht)
	trace.ht = util.ht_sp_new(.Duplicate, nil, nil)
}

// Copies both strings, which can be nil.
@(export)
rz_debug_listinfo_new :: proc "c" (
	name: cstring,
	pitv, vitv: util.Address_Interval,
	perm: c.int,
	extra: cstring,
) -> ^Debug_List_Info {
	info := (^Debug_List_Info)(util.malloc(size_of(Debug_List_Info)))
	if info == nil {
		return nil
	}
	info^ = {util.rz_str_dup(name), pitv, vitv, perm, util.rz_str_dup(extra)}
	return info
}

@(export)
rz_debug_listinfo_free :: proc "c" (info: ^Debug_List_Info) {
	if info == nil {
		return
	}
	util.free(rawptr(info.name))
	util.free(rawptr(info.extra))
	util.free(info)
}

@(private = "file")
free_info :: proc "c" (value: rawptr) {
	rz_debug_listinfo_free((^Debug_List_Info)(value))
}
