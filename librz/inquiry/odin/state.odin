// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Abstract states: the values of all variables at one point of the program.
package rz_inquiry

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_var_name_hash :: proc(name: cstring) -> u64 ---
}

// Visits the variables of a table in the order of an iterator, without its
// allocation.
@(private = "file")
Visitor :: struct {
	domain: ^Value_Domain,
	// The table with the other or the new values
	other:  ^util.HtUP,
	names:  ^util.HtUP,
	output: ^util.String_Buffer,
	// A value of a has changed, a variable was printed.
	found:  bool,
}

@(private = "file")
visit :: #force_inline proc "contextless" (
	table: ^util.HtUP,
	visitor: ^Visitor,
	callback: proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool,
) -> bool {
	return util.ht_up_foreach_kv(table, callback, visitor)
}

@(private = "file")
free_variables :: proc "contextless" (domain: ^Value_Domain, variables: ^util.HtUP) {
	if variables == nil {
		return
	}
	visitor := Visitor {
		domain = domain,
	}
	visit(variables, &visitor, proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool {
		(^Visitor)(user).domain.free((^Value)(pair.value))
		return true
	})
	util.ht_up_free(variables)
}

// Returns nil without memory.
@(private = "file")
clone_variables :: proc "contextless" (domain: ^Value_Domain, variables: ^util.HtUP) -> ^util.HtUP {
	visitor := Visitor {
		domain = domain,
		other  = util.ht_up_new(nil, nil),
	}
	if visitor.other == nil {
		return nil
	}
	ok := visit(variables, &visitor, proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool {
		visitor := (^Visitor)(user)
		value := visitor.domain.new_top()
		if value == nil {
			return false
		}
		visitor.domain.copy(value, (^Value)(pair.value))
		if !util.ht_up_insert(visitor.other, pair.key, value) {
			visitor.domain.free(value)
			return false
		}
		return true
	})
	if !ok {
		free_variables(domain, visitor.other)
		return nil
	}
	return visitor.other
}

// Joins the values of b into those of a. Returns whether a has changed.
@(private = "file")
join_variables :: proc "contextless" (domain: ^Value_Domain, a, b: ^util.HtUP) -> bool {
	visitor := Visitor {
		domain = domain,
		other  = b,
	}
	visit(a, &visitor, proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool {
		visitor := (^Visitor)(user)
		other := (^Value)(util.ht_up_find(visitor.other, pair.key, nil))
		if other != nil && visitor.domain.join((^Value)(pair.value), other) {
			visitor.found = true
		}
		return true
	})
	return visitor.found
}

set_variables_to_top :: proc "contextless" (domain: ^Value_Domain, variables: ^util.HtUP) {
	visitor := Visitor {
		domain = domain,
	}
	visit(variables, &visitor, proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool {
		(^Visitor)(user).domain.set_top((^Value)(pair.value))
		return true
	})
}

// Returns an unreachable state with all registers set to top, or nil.
@(export)
rz_absint_state_new :: proc "c" (instance: ^Instance) -> ^State {
	if !util.precondition(instance != nil) {
		return nil
	}
	state := (^State)(util.calloc(1, size_of(State)))
	if state == nil {
		return nil
	}
	state^ = {
		pc_state = .Unreachable,
		globals  = util.ht_up_new(nil, nil),
		locals   = util.ht_up_new(nil, nil),
		lets     = util.ht_up_new(nil, nil),
	}
	if state.globals == nil || state.locals == nil || state.lets == nil {
		rz_absint_state_free(instance, state)
		return nil
	}
	bindings := instance.il_context.reg_bindings
	for register in bindings.regs[:bindings.regs_count] {
		value := instance.config.value_domain.new_top()
		if value == nil {
			util.warn_if_reached()
			rz_absint_state_free(instance, state)
			return nil
		}
		if !util.ht_up_insert(state.globals, rz_il_var_name_hash(register.name), value) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to add %s to the global variable map.",
				register.name,
			)
			instance.config.value_domain.free(value)
			rz_absint_state_free(instance, state)
			return nil
		}
	}
	return state
}

@(export)
rz_absint_state_free :: proc "c" (instance: ^Instance, state: ^State) {
	if state == nil {
		return
	}
	free_variables(instance.config.value_domain, state.globals)
	free_variables(instance.config.value_domain, state.locals)
	free_variables(instance.config.value_domain, state.lets)
	util.free(state)
}

@(export)
rz_absint_state_set_pc_const :: proc "c" (state: ^State, pc: u64) {
	if !util.precondition(state != nil) {
		return
	}
	state.pc = pc
	state.pc_state = .Const
}

// Prints the pc and all globals to output.
@(export)
rz_absint_state_as_str :: proc "c" (instance: ^Instance, state: ^State, output: ^util.String_Buffer) -> c.bool {
	if !util.precondition(instance != nil && state != nil && output != nil) {
		return false
	}
	util.rz_strbuf_append(output, "Globals\n\n\tpc = ")
	switch state.pc_state {
	case .Const:
		util.rz_strbuf_appendf(output, "0x%llx", state.pc)
	case .Any:
		util.rz_strbuf_append(output, TOP)
	case .Unreachable:
		util.rz_strbuf_append(output, BOTTOM)
	}
	util.rz_strbuf_append(output, "\n\n")

	visitor := Visitor {
		domain = instance.config.value_domain,
		names  = instance.variable_names,
		output = output,
	}
	visit(state.globals, &visitor, proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool {
		visitor := (^Visitor)(user)
		name := (^u8)(util.ht_up_find(visitor.names, pair.key, nil))
		util.rz_strbuf_appendf(visitor.output, "\t%s = ", name)
		visitor.domain.as_string((^Value)(pair.value), visitor.output)
		util.rz_strbuf_append(visitor.output, "\n")
		return true
	})
	return true
}

// Prints all globals that are not top to output, on a single line.
@(export)
rz_absint_state_as_str_short :: proc "c" (instance: ^Instance, state: ^State, output: ^util.String_Buffer) -> c.bool {
	if !util.precondition(instance != nil && state != nil && output != nil) {
		return false
	}
	visitor := Visitor {
		domain = instance.config.value_domain,
		names  = instance.variable_names,
		output = output,
	}
	visit(state.globals, &visitor, proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool {
		visitor := (^Visitor)(user)
		value := (^Value)(pair.value)
		if visitor.domain.is_top(value) {
			return true
		}
		if visitor.found {
			util.rz_strbuf_append(visitor.output, ", ")
		}
		visitor.found = true
		name := (^u8)(util.ht_up_find(visitor.names, pair.key, nil))
		util.rz_strbuf_appendf(visitor.output, "%s = ", name)
		visitor.domain.as_string(value, visitor.output)
		return true
	})
	if !visitor.found {
		util.rz_strbuf_append(output, TOP)
	}
	return true
}

// Returns nil without memory.
@(export)
rz_absint_state_clone :: proc "c" (instance: ^Instance, state: ^State) -> ^State {
	if !util.precondition(instance != nil && state != nil) {
		return nil
	}
	result := (^State)(util.calloc(1, size_of(State)))
	if result == nil {
		return nil
	}
	domain := instance.config.value_domain
	result^ = {
		pc       = state.pc,
		pc_state = state.pc_state,
		globals  = clone_variables(domain, state.globals),
		locals   = clone_variables(domain, state.locals),
		lets     = clone_variables(domain, state.lets),
	}
	if result.globals == nil || result.locals == nil || result.lets == nil {
		rz_absint_state_free(instance, result)
		return nil
	}
	return result
}

// Sets a to the least upper bound of both states. Returns whether a has
// changed. Lets don't matter, as they are immutable within their scope.
join_states :: proc "contextless" (instance: ^Instance, a, b: ^State) -> bool {
	domain := instance.config.value_domain
	globals_changed := join_variables(domain, a.globals, b.globals)
	locals_changed := join_variables(domain, a.locals, b.locals)
	return globals_changed || locals_changed
}
