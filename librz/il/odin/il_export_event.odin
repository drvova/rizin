// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Exports values, their sorts and the events of the VM. An event looks like
//    mem_write(addr: 0x0, old: 0x0, new: 0x1)
// as text and like
//    {"type": "mem_write", "address": "0x0", "old": "0x0", "new": "0x1"}
// as JSON.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_il_event_exception_msg :: proc(exception: Exceptions) -> cstring ---
	rz_il_value_to_bv :: proc(value: ^Value) -> ^util.Bit_Vector ---
}

@(private = "file")
UNINITIALIZED_MEMORY :: cstring("uninitialized memory")

@(private = "file")
UNINITIALIZED_VARIABLE :: cstring("uninitialized variable")

// Returns the value in a readable form to release with free(), or nil on
// failure.
@(export)
rz_il_value_stringify :: proc "c" (value: ^Value) -> cstring {
	if !util.precondition(value != nil) {
		return nil
	}
	if value.type == .Float {
		return util.rz_float_as_string(value.data.f)
	}
	bits := rz_il_value_to_bv(value)
	if bits == nil {
		return nil
	}
	defer util.rz_bv_free(bits)
	return util.rz_bv_as_hex_string(bits, false)
}

// Returns a string to release with free().
@(export)
rz_il_sort_pure_stringify :: proc "c" (sort: Sort) -> cstring {
	switch sort.type {
	case .Bit_Vector:
		return util.rz_str_newf("bitvector:%u", sort.props.bv.length)
	case .Bool:
		return util.rz_str_dup("bool")
	case .Float:
		return util.rz_str_newf("float:%u", c.uint(sort.props.f.format))
	}
	return util.rz_str_dup("invalid")
}

// The values of an event as text. Those which it does not have, or which could
// not be converted, are nil.
@(private = "file")
Event_Texts :: struct {
	address, old, new: cstring,
}

// A read has only a new value.
@(private = "file")
event_texts :: proc "contextless" (event: ^Event) -> (texts: Event_Texts) {
	hex :: proc "contextless" (bits: ^util.Bit_Vector) -> cstring {
		return util.rz_bv_as_hex_string(bits, false)
	}
	data := &event.data
	switch event.type {
	case .Exception:
	case .Pc_Write:
		texts.old = hex(data.pc_write.old_pc)
		texts.new = hex(data.pc_write.new_pc)
	case .Mem_Read:
		texts.address = hex(data.mem_read.address)
		if data.mem_read.value != nil {
			texts.new = hex(data.mem_read.value)
		}
	case .Var_Read:
		texts.new = rz_il_value_stringify(data.var_read.value)
	case .Mem_Write:
		texts.address = hex(data.mem_write.address)
		if data.mem_write.old_value != nil {
			texts.old = hex(data.mem_write.old_value)
		}
		texts.new = hex(data.mem_write.new_value)
	case .Var_Write:
		texts.old = rz_il_value_stringify(data.var_write.old_value)
		texts.new = rz_il_value_stringify(data.var_write.new_value)
	}
	return
}

@(private = "file")
event_texts_fini :: proc "contextless" (texts: Event_Texts) {
	util.free(rawptr(texts.address))
	util.free(rawptr(texts.old))
	util.free(rawptr(texts.new))
}

@(private = "file")
or_default :: #force_inline proc "contextless" (text, fallback: cstring) -> cstring {
	return text if text != nil else fallback
}

@(export)
rz_il_event_stringify :: proc "c" (event: ^Event, buffer: ^util.String_Buffer) {
	if !util.precondition(event != nil && buffer != nil) {
		return
	}
	texts := event_texts(event)
	defer event_texts_fini(texts)
	switch event.type {
	case .Exception:
		util.rz_strbuf_appendf(buffer, "exception(%s)", rz_il_event_exception_msg(event.data.exception))
	case .Pc_Write:
		util.rz_strbuf_appendf(buffer, "pc_write(old: %s, new: %s)", texts.old, texts.new)
	case .Mem_Read:
		util.rz_strbuf_append(buffer, "mem_read(")
		append_memory_index(buffer, event.data.mem_read.index)
		value := or_default(texts.new, UNINITIALIZED_MEMORY)
		util.rz_strbuf_appendf(buffer, "addr: %s, value: %s)", texts.address, value)
	case .Var_Read:
		value := or_default(texts.new, UNINITIALIZED_VARIABLE)
		util.rz_strbuf_appendf(buffer, "var_read(name: %s, value: %s)", event.data.var_read.variable, value)
	case .Mem_Write:
		util.rz_strbuf_append(buffer, "mem_write(")
		append_memory_index(buffer, event.data.mem_write.index)
		old := or_default(texts.old, UNINITIALIZED_MEMORY)
		util.rz_strbuf_appendf(buffer, "addr: %s, old: %s, new: %s)", texts.address, old, texts.new)
	case .Var_Write:
		name := event.data.var_write.variable
		old := or_default(texts.old, UNINITIALIZED_VARIABLE)
		util.rz_strbuf_appendf(buffer, "var_write(name: %s, old: %s, new: %s)", name, old, texts.new)
	case:
		util.warn_if_reached()
		util.rz_strbuf_append(buffer, "unknown(?)")
	}
}

// The first memory is the default and not mentioned.
@(private = "file")
append_memory_index :: proc "contextless" (buffer: ^util.String_Buffer, index: Memory_Index) {
	if index != 0 {
		util.rz_strbuf_appendf(buffer, "index: %u, ", index)
	}
}

@(export)
rz_il_event_json :: proc "c" (event: ^Event, json: ^util.Pj) {
	if !util.precondition(event != nil && json != nil) {
		return
	}
	texts := event_texts(event)
	defer event_texts_fini(texts)
	util.pj_o(json)
	defer util.pj_end(json)
	switch event.type {
	case .Exception:
		util.pj_ks(json, "type", "exception")
		util.pj_ks(json, "exception", rz_il_event_exception_msg(event.data.exception))
	case .Pc_Write:
		util.pj_ks(json, "type", "pc_write")
		util.pj_ks(json, "old", texts.old)
		util.pj_ks(json, "new", texts.new)
	case .Mem_Read:
		util.pj_ks(json, "type", "mem_read")
		util.pj_ks(json, "address", texts.address)
		util.pj_ks(json, "value", texts.new)
	case .Var_Read:
		util.pj_ks(json, "type", "var_read")
		util.pj_ks(json, "name", event.data.var_read.variable)
		util.pj_ks(json, "value", or_default(texts.new, UNINITIALIZED_VARIABLE))
	case .Mem_Write:
		util.pj_ks(json, "type", "mem_write")
		util.pj_ks(json, "address", texts.address)
		util.pj_ks(json, "old", or_default(texts.old, UNINITIALIZED_MEMORY))
		util.pj_ks(json, "new", texts.new)
	case .Var_Write:
		util.pj_ks(json, "type", "var_write")
		util.pj_ks(json, "name", event.data.var_write.variable)
		util.pj_ks(json, "old", or_default(texts.old, UNINITIALIZED_VARIABLE))
		util.pj_ks(json, "new", texts.new)
	case:
		util.warn_if_reached()
		util.pj_ks(json, "type", "unknown")
	}
}
