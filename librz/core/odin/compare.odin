// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RzCompareData.
Comparison :: struct {
	// Number of bytes, or COMPARISON_OF_TEXT if the data is the text of an instruction
	len:   u32,
	same:  c.bool,
	data1: [^]u8,
	data2: [^]u8,
	addr1: u64,
	// max(u64) if data2 is not from memory
	addr2: u64,
}

#assert(offset_of(Comparison, same) == 4)
#assert(offset_of(Comparison, addr2) == 32)
#assert(size_of(Comparison) == 40)

COMPARISON_OF_TEXT :: max(u32)

// Bytes which are read behind the compared ones
@(private = "file")
PADDING :: 32

// Returns nil if not all bytes can be read.
@(private = "file")
read_exactly :: proc "contextless" (core: ^Core, addr: u64, length: u32) -> [^]u8 {
	data := ([^]u8)(util.malloc(c.size_t(length)))
	if data != nil && u32(io.rz_io_nread_at(core.io, addr, data, c.size_t(length))) != length {
		util.free(data)
		return nil
	}
	return data
}

// Takes the ownership of the data.
@(private = "file")
new_comparison :: proc "contextless" (addr1, addr2: u64, data1, data2: [^]u8, length: u32) -> ^Comparison {
	comparison := new_zeroed(Comparison)
	if comparison == nil {
		util.free(data1)
		util.free(data2)
		return nil
	}
	comparison^ = {
		len   = length,
		same  = util.memcmp(data1, data2, c.size_t(length)) == 0,
		data1 = data1,
		data2 = data2,
		addr1 = addr1,
		addr2 = addr2,
	}
	return comparison
}

@(export)
rz_core_cmp_mem_mem :: proc "c" (core: ^Core, addr1, addr2: u64, length: u32) -> ^Comparison {
	if !util.precondition(core != nil) {
		return nil
	}
	data1 := read_exactly(core, addr1, length)
	data2: [^]u8
	if data1 != nil {
		data2 = read_exactly(core, addr2, length)
	}
	if data2 == nil {
		util.free(data1)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot read %u bytes at provided addresses: 0x%llx 0x%llx\n",
			length,
			addr1,
			addr2,
		)
		return nil
	}
	return new_comparison(addr1, addr2, data1, data2, length)
}

@(export)
rz_core_cmp_mem_data :: proc "c" (core: ^Core, addr: u64, data: [^]u8, length: u32) -> ^Comparison {
	if !util.precondition(core != nil && data != nil) {
		return nil
	}
	data1 := read_exactly(core, addr, length)
	if data1 == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot read %u bytes at provided address: 0x%llx\n",
			length,
			addr,
		)
		return nil
	}
	data2 := ([^]u8)(util.malloc(c.size_t(length)))
	if data2 == nil {
		util.free(data1)
		return nil
	}
	copy(data2[:length], data[:length])
	return new_comparison(addr, max(u64), data1, data2, length)
}

@(private = "file")
print_difference :: proc "contextless" (core: ^Core, comparison: ^Comparison, index: u32) {
	a, b := comparison.data1[index], comparison.data2[index]
	cons.rz_cons_printf(core.cons, "0x%08llx", comparison.addr1 + u64(index))
	if comparison.addr2 != max(u64) {
		cons.rz_cons_printf(core.cons, "  ->  0x%08llx", comparison.addr2 + u64(index))
	}
	cons.rz_cons_printf(
		core.cons,
		" (byte=%.2d)   %02x '%c'  ->  %02x '%c'\n",
		index + 1,
		c.int(a),
		printable_or_space(a),
		c.int(b),
		printable_or_space(b),
	)
}

@(private = "file")
difference_to_json :: proc "contextless" (pj: ^util.Pj, comparison: ^Comparison, index: u32) {
	base2 := comparison.addr2 if comparison.addr2 != max(u64) else 0
	util.pj_o(pj)
	util.pj_kn(pj, "offset1", comparison.addr1 + u64(index))
	util.pj_kn(pj, "offset2", base2 + u64(index))
	util.pj_ki(pj, "rel_offset", c.int(index))
	util.pj_ki(pj, "value1", c.int(comparison.data1[index]))
	util.pj_ki(pj, "value2", c.int(comparison.data2[index]))
	util.pj_end(pj)
}

// Returns the number of differences, or -1 for a comparison of instructions. The mode
// is standard if there is no output state.
@(export)
rz_core_cmp_print :: proc "c" (core: ^Core, comparison: ^Comparison, state: ^Command_Output) -> c.int {
	if !util.precondition(core != nil && comparison != nil) {
		return -1
	}
	length := comparison.len
	if length == COMPARISON_OF_TEXT {
		return -1
	}
	mode := state.mode if state != nil else .Standard
	pj := state.d.pj if state != nil else nil
	if mode == .Json {
		util.pj_o(pj)
		util.pj_ka(pj, "diff_bytes")
	}
	equal := u32(0)
	for i in 0 ..< length {
		if comparison.data1[i] == comparison.data2[i] {
			equal += 1
			continue
		}
		#partial switch mode {
		case .Standard:
			print_difference(core, comparison, i)
		case .Json:
			difference_to_json(pj, comparison, i)
		case:
			util.warn_if_reached()
		}
	}
	#partial switch mode {
	case .Standard:
		percentage := c.int(100 * f64(equal) / f64(length)) if length > 0 else 100
		cons.rz_cons_printf(core.cons, "Compare %d/%d equal bytes (%d%%)\n", equal, length, percentage)
	case .Json:
		util.pj_end(pj)
		util.pj_ki(pj, "equal_bytes", c.int(equal))
		util.pj_ki(pj, "total_bytes", c.int(length))
		// Closes the object, and the array of the caller
		util.pj_end(pj)
		util.pj_end(pj)
	}
	return c.int(length - equal)
}

// The bytes after the end of the readable memory are zero or those of io.ff.
@(private = "file")
read_code :: proc "contextless" (core: ^Core, addr: u64, length: u32) -> []u8 {
	size := int(length) + PADDING
	data := ([^]u8)(util.calloc(c.size_t(size), 1))
	if data == nil {
		return nil
	}
	io.rz_io_nread_at(core.io, addr, data, c.size_t(size))
	return data[:size]
}

// Returns the text of the first instruction, and its size, at least 1.
@(private = "file")
disassemble_first :: proc "contextless" (core: ^Core, addr: u64, code: []u8) -> (text: cstring, size: u32) {
	op: arch.Asm_Op
	arch.rz_asm_set_pc(core.rasm, addr)
	arch.rz_asm_disassemble(core.rasm, &op, raw_data(code), c.int(len(code)))
	text = util.rz_str_dup(cstring(util.rz_strbuf_get(&op.buf_asm)))
	size = u32(max(op.size, 1))
	arch.rz_asm_op_fini(&op)
	return
}

@(private = "file")
comparison_free :: proc "c" (value: rawptr) {
	rz_core_cmp_free((^Comparison)(value))
}

// Returns a list of ^Comparison, one for each instruction in the first length bytes of
// both addresses.
@(export)
rz_core_cmp_disasm :: proc "c" (core: ^Core, addr1, addr2: u64, length: u32) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	code1 := read_code(core, addr1, length)
	defer util.free(raw_data(code1))
	code2 := read_code(core, addr2, length)
	defer util.free(raw_data(code2))
	if code1 == nil || code2 == nil {
		return nil
	}
	list := util.rz_list_newf(comparison_free)
	if list == nil {
		return nil
	}
	i, j := u32(0), u32(0)
	for i < length && j < length && !util.rz_interrupt_is_breaked(core.intr) {
		text1, size1 := disassemble_first(core, addr1 + u64(i), code1[i:length])
		text2, size2 := disassemble_first(core, addr2 + u64(j), code2[j:length])
		comparison := new_zeroed(Comparison)
		if comparison == nil {
			util.free(rawptr(text1))
			util.free(rawptr(text2))
			util.rz_list_free(list)
			return nil
		}
		comparison^ = {
			len   = COMPARISON_OF_TEXT,
			same  = text1 == text2,
			data1 = ([^]u8)(text1),
			data2 = ([^]u8)(text2),
			addr1 = addr1 + u64(i),
			addr2 = addr2 + u64(j),
		}
		util.rz_list_append(list, comparison)
		i += size1
		j += size2
	}
	return list
}

@(export)
rz_core_cmp_free :: proc "c" (comparison: ^Comparison) {
	if comparison == nil {
		return
	}
	util.free(comparison.data1)
	util.free(comparison.data2)
	util.free(comparison)
}

@(private = "file")
print_unified :: proc "contextless" (core: ^Core, comparison: ^Comparison, has_color: bool) {
	if comparison.same {
		cons.rz_cons_printf(core.cons, " 0x%08llx  %s\n", comparison.addr1, comparison.data1)
		return
	}
	palette := &core.cons.current.pal
	if has_color {
		print_text(core, palette.graph_false)
	}
	cons.rz_cons_printf(core.cons, "-0x%08llx  %s\n", comparison.addr1, comparison.data1)
	if has_color {
		print_text(core, palette.graph_true)
	}
	cons.rz_cons_printf(core.cons, "+0x%08llx  %s\n", comparison.addr2, comparison.data2)
	if has_color {
		print_text(core, cons.ANSI_RESET)
	}
}

@(private = "file")
print_side_by_side :: proc "contextless" (core: ^Core, comparison: ^Comparison, columns: c.int, has_color: bool) {
	palette := &core.cons.current.pal
	if has_color {
		print_text(core, palette.graph_true if comparison.same else palette.graph_false)
	}
	padding := max(columns - c.int(util.strlen(cstring(comparison.data1))), 0)
	cons.rz_cons_printf(core.cons, " 0x%08llx  %s %*s", comparison.addr1, comparison.data1, padding, cstring(""))
	cons.rz_cons_printf(
		core.cons,
		"%c 0x%08llx  %s\n",
		c.int('=' if comparison.same else '!'),
		comparison.addr2,
		comparison.data2,
	)
	if has_color {
		print_text(core, cons.ANSI_RESET)
	}
}

// Prints the list of rz_core_cmp_disasm().
@(export)
rz_core_cmp_disasm_print :: proc "c" (core: ^Core, comparisons: ^util.List, unified: c.bool) -> c.bool {
	if !util.precondition(core != nil && comparisons != nil) {
		return false
	}
	has_color := config.rz_config_get_i(core.config, "scr.color") != 0
	columns := c.int(config.rz_config_get_i(core.config, "hex.cols")) * 2
	node := comparisons.head
	for comparison in next_list_value(&node, ^Comparison) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if unified {
			print_unified(core, comparison, has_color)
		} else {
			print_side_by_side(core, comparison, columns, has_color)
		}
	}
	return true
}
