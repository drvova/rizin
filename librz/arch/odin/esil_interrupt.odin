// SPDX-FileCopyrightText: 2018 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The handlers of the interrupts of an ESIL VM. Each keeps a claim on the library
// which defines it, see esil_sources.odin.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
release_interrupt :: proc "c" (value: rawptr) {
	interrupt := (^Esil_Interrupt)(value)
	rz_analysis_esil_interrupt_free(interrupt.esil, interrupt)
}

@(export)
rz_analysis_esil_interrupts_init :: proc "c" (esil: ^Esil) {
	if util.precondition(esil != nil) {
		esil.interrupts = util.ht_up_new(nil, release_interrupt)
	}
}

// Prepares a handler, which is borrowed. src_id is the source which contains it, or
// 0.
@(export)
rz_analysis_esil_interrupt_new :: proc "c" (
	esil: ^Esil,
	src_id: u32,
	handler: ^Esil_Interrupt_Handler,
) -> ^Esil_Interrupt {
	if !util.precondition(esil != nil && handler != nil && handler.cb != nil) {
		return nil
	}
	interrupt := (^Esil_Interrupt)(util.calloc(1, size_of(Esil_Interrupt)))
	if interrupt == nil {
		return nil
	}
	interrupt.esil = esil
	interrupt.handler = handler
	if handler.init != nil && handler.fini != nil {
		interrupt.user = handler.init(esil)
	}
	interrupt.src_id = src_id
	rz_analysis_esil_claim_source(esil, src_id)
	return interrupt
}

@(export)
rz_analysis_esil_interrupt_free :: proc "c" (esil: ^Esil, interrupt: ^Esil_Interrupt) {
	if !util.precondition(esil != nil) || interrupt == nil {
		return
	}
	if interrupt.user != nil {
		// There is only user data if there is a function to release it.
		interrupt.handler.fini(interrupt.user)
	}
	rz_analysis_esil_release_source(esil, interrupt.src_id)
	util.free(interrupt)
}

// Takes the ownership of an interrupt on success and replaces the one of the same
// number.
@(export)
rz_analysis_esil_set_interrupt :: proc "c" (esil: ^Esil, interrupt: ^Esil_Interrupt) -> c.bool {
	if !util.precondition(
		esil != nil &&
		esil.interrupts != nil &&
		interrupt != nil &&
		interrupt.handler != nil &&
		interrupt.handler.cb != nil,
	) {
		return false
	}
	return util.ht_up_update(esil.interrupts, u64(interrupt.handler.num), interrupt)
}

// Runs the command for interrupts, or the handler if the command fails.
@(export)
rz_analysis_esil_fire_interrupt :: proc "c" (esil: ^Esil, number: u32) -> c.int {
	if !util.precondition(esil != nil) {
		return 0
	}
	if rz_analysis_esil_call_cmd(esil, esil.config.cmd_intr, u64(number), 0) {
		return 1
	}
	if esil.interrupts == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "no interrupts initialized\n")
		return 0
	}
	interrupt := (^Esil_Interrupt)(util.ht_up_find(esil.interrupts, u64(number), nil))
	if interrupt == nil || interrupt.handler == nil || interrupt.handler.cb == nil {
		return 0
	}
	return c.int(interrupt.handler.cb(esil, number, interrupt.user))
}

// handlers ends with nil. Those before one which fails stay set.
@(export)
rz_analysis_esil_load_interrupts :: proc "c" (
	esil: ^Esil,
	handlers: [^]^Esil_Interrupt_Handler,
	src_id: u32,
) -> c.bool {
	if !util.precondition(esil != nil && esil.interrupts != nil && handlers != nil) {
		return false
	}
	for i := 0; handlers[i] != nil; i += 1 {
		interrupt := rz_analysis_esil_interrupt_new(esil, src_id, handlers[i])
		if interrupt == nil {
			return false
		}
		if !rz_analysis_esil_set_interrupt(esil, interrupt) {
			rz_analysis_esil_interrupt_free(esil, interrupt)
		}
	}
	return true
}

// Loads the handlers from the array "interrupts" of a shared library.
@(export)
rz_analysis_esil_load_interrupts_from_lib :: proc "c" (esil: ^Esil, path: cstring) -> c.bool {
	if !util.precondition(esil != nil) {
		return false
	}
	src_id := rz_analysis_esil_load_source(esil, path)
	if src_id == 0 {
		return false
	}
	handlers := util.rz_sys_dlsym(rz_analysis_esil_get_source(esil, src_id), "interrupts")
	if handlers == nil {
		rz_analysis_esil_release_source(esil, src_id)
		return false
	}
	return rz_analysis_esil_load_interrupts(esil, ([^]^Esil_Interrupt_Handler)(handlers), src_id)
}

@(export)
rz_analysis_esil_interrupts_fini :: proc "c" (esil: ^Esil) {
	if util.precondition(esil != nil && esil.interrupts != nil) {
		util.ht_up_free(esil.interrupts)
		esil.interrupts = nil
	}
}
