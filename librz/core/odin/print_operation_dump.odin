// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// A dump which shows every instruction as a coloured cell with a symbol for its kind.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Background :: enum {
	Black,
	Mov,
	Push,
	Swi,
	Trap,
	Pop,
	Nop,
	Math,
	Bin,
	Jmp,
	Cjmp,
	Call,
	Cmp,
	Ret,
	Invalid,
}

@(private = "file")
Cell :: struct {
	symbol:     cstring,
	foreground: cstring,
	background: Background,
}

@(private = "file")
OP_TYPE_FAILED :: max(u32)

@(private = "file")
cell_of :: proc "contextless" (type: u32) -> Cell {
	switch type {
	case arch.OP_TYPE_LEA, arch.OP_TYPE_MOV, arch.OP_TYPE_CAST, arch.OP_TYPE_LENGTH, arch.OP_TYPE_CMOV:
		return {"mv", cons.ANSI_YELLOW, .Mov}
	case arch.OP_TYPE_PUSH, arch.OP_TYPE_UPUSH, arch.OP_TYPE_RPUSH:
		return {"->", cons.ANSI_WHITE, .Push}
	case arch.OP_TYPE_IO:
		return {"io", cons.ANSI_WHITE, .Swi}
	case arch.OP_TYPE_TRAP, arch.OP_TYPE_SWI, arch.OP_TYPE_NEW:
		return {"$$", cons.ANSI_WHITE, .Trap}
	case arch.OP_TYPE_POP:
		return {"<-", cons.ANSI_WHITE, .Pop}
	case arch.OP_TYPE_NOP:
		return {"..", cons.ANSI_WHITE, .Nop}
	case arch.OP_TYPE_MUL:
		return {"_*", cons.ANSI_BLACK, .Math}
	case arch.OP_TYPE_DIV:
		return {"_/", cons.ANSI_BLACK, .Math}
	case arch.OP_TYPE_AND:
		return {"_&", cons.ANSI_BLACK, .Bin}
	case arch.OP_TYPE_XOR:
		return {"_^", cons.ANSI_BLACK, .Bin}
	case arch.OP_TYPE_OR:
		return {"_|", cons.ANSI_BLACK, .Bin}
	case arch.OP_TYPE_SHR:
		return {">>", cons.ANSI_BLACK, .Bin}
	case arch.OP_TYPE_SHL:
		return {"<<", cons.ANSI_BLACK, .Bin}
	case arch.OP_TYPE_SUB:
		return {"--", cons.ANSI_WHITE, .Math}
	case arch.OP_TYPE_ADD:
		return {"++", cons.ANSI_WHITE, .Math}
	case arch.OP_TYPE_JMP, arch.OP_TYPE_UJMP, arch.OP_TYPE_IJMP, arch.OP_TYPE_RJMP, arch.OP_TYPE_IRJMP, arch.OP_TYPE_MJMP:
		return {"_J", cons.ANSI_BLACK, .Jmp}
	case arch.OP_TYPE_CJMP, arch.OP_TYPE_UCJMP:
		return {"cJ", cons.ANSI_BLACK, .Cjmp}
	case arch.OP_TYPE_CALL,
	     arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_ICALL,
	     arch.OP_TYPE_RCALL,
	     arch.OP_TYPE_IRCALL,
	     arch.OP_TYPE_UCCALL:
		return {"_C", cons.ANSI_WHITE, .Call}
	case arch.OP_TYPE_ACMP, arch.OP_TYPE_CMP:
		return {"==", cons.ANSI_BLACK, .Cmp}
	case arch.OP_TYPE_RET:
		return {"_R", cons.ANSI_WHITE, .Ret}
	case OP_TYPE_FAILED, arch.OP_TYPE_ILL, arch.OP_TYPE_UNK:
		return {"XX", cons.ANSI_WHITE, .Invalid}
	}
	return {nil, cons.ANSI_WHITE, .Black}
}

// The palette has foreground colours except for the first kinds. The result is released with free().
@(private = "file")
background_text :: proc "contextless" (palette: ^cons.Printable_Palette, background: Background) -> cstring {
	switch background {
	case .Black:
		return util.rz_str_dup(cons.ANSI_BG_BLACK)
	case .Mov:
		return util.rz_str_dup(palette.mov)
	case .Push:
		return util.rz_str_dup(palette.push)
	case .Swi:
		return util.rz_str_dup(palette.swi)
	case .Trap:
		return util.rz_str_dup(palette.trap)
	case .Pop:
		return cons.rz_cons_swap_ground(palette.pop)
	case .Nop:
		return cons.rz_cons_swap_ground(palette.nop)
	case .Math:
		return cons.rz_cons_swap_ground(palette.math)
	case .Bin:
		return cons.rz_cons_swap_ground(palette.bin)
	case .Jmp:
		return cons.rz_cons_swap_ground(palette.jmp)
	case .Cjmp:
		return cons.rz_cons_swap_ground(palette.cjmp)
	case .Call:
		return cons.rz_cons_swap_ground(palette.call)
	case .Cmp:
		return cons.rz_cons_swap_ground(palette.cmp)
	case .Ret:
		return cons.rz_cons_swap_ground(palette.ret)
	case .Invalid:
		return cons.rz_cons_swap_ground(palette.invalid)
	}
	return nil
}

// The part of the symbol which is shown in a cell of one character
@(private = "file")
short_symbol :: proc "contextless" (symbol: cstring) -> [2]u8 {
	if symbol == nil {
		return {'.', 0}
	}
	text := ([^]u8)(symbol)
	return {text[1] if text[0] == '_' || text[0] == '.' else text[0], 0}
}

// Prints the instruction at the start of the data. Returns its size, which is not less than 1.
@(private = "file")
print_operation :: proc "contextless" (core: ^Core, addr: u64, data: []u8, has_color, is_short: bool) -> int {
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	is_decoded := arch.rz_analysis_op(core.analysis, &op, addr, raw_data(data), u64(len(data)), arch.OP_MASK_BASIC) > 0
	cell := cell_of(op.type if is_decoded else arch.OP_TYPE_NULL)
	size := int(max(op.size, 1)) if is_decoded else 1

	first := addr - core.offset
	cursor := u64(core.print.cur)
	is_selected := core.print.cur_enabled && first <= cursor && cursor < first + u64(size)
	if is_selected {
		cons.rz_cons_invert(core.cons, 1, 1)
	}
	short := short_symbol(cell.symbol)
	symbol := cell.symbol if cell.symbol != nil else "  "
	if is_short {
		symbol = cstring(raw_data(short[:]))
	}
	if has_color {
		background := background_text(&core.cons.current.pal, cell.background) if is_decoded else util.rz_str_dup(cons.ANSI_BG_RED)
		defer util.free(rawptr(background))
		cons.rz_cons_printf(core.cons, "%s%s%s\x1b[0m", background, cell.foreground, symbol)
	} else {
		print_text(core, symbol)
	}
	if is_selected {
		cons.rz_cons_invert(core.cons, 0, 1)
	}
	return size
}

@(private = "file")
print_operation_cells :: proc "contextless" (core: ^Core, data: []u8) {
	settings := core.config
	columns := i32(config.rz_config_get_i(settings, "hex.cols"))
	has_color := c.int(config.rz_config_get_i(settings, "scr.color")) != 0
	is_short := c.int(config.rz_config_get_i(settings, "hex.onechar")) != 0
	shows_offset := config.rz_config_get_i(settings, "hex.offset") != 0
	columns *= 4 if is_short else 2
	// Every digit behind the eighth takes the room of a cell
	for digits := core.offset >> 32; digits != 0; digits >>= 4 {
		columns -= 2
	}
	row_start, index := 0, 0
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for count := 0; index < len(data) && !util.rz_interrupt_is_breaked(core.intr); count += 1 {
		is_row_start := index == 0
		if index != 0 && columns > 0 && count % int(columns) == 0 {
			cons.rz_cons_printf(core.cons, "  %llu\n", u64(index - row_start))
			row_start = index
			is_row_start = true
		}
		if is_row_start && shows_offset {
			cons.rz_cons_printf(core.cons, "0x%08llx  ", core.offset + u64(index))
		}
		index += print_operation(core, core.offset + u64(index), data[index:], has_color, is_short)
	}
	cons.rz_cons_printf(core.cons, "  %lld\n", i64(index - row_start))
}

// Prints the first bytes of the block, all of them for a length below 1.
@(private)
print_operation_dump :: proc "contextless" (core: ^Core, length: c.int) -> bool {
	if length == 0 {
		return false
	}
	size := length if length > 0 else c.int(core.blocksize)
	if size < 0 || size > c.int(core.blocksize) {
		report_error("core: Invalid length\n")
		return false
	}
	print_operation_cells(core, loaded_block(core)[:size])
	return true
}

// Prints as many bytes as fit onto the screen if every instruction has only a few.
@(private)
print_operation_dump_of_screen :: proc "contextless" (core: ^Core) -> bool {
	columns := i64(i32(config.rz_config_get_i(core.config, "hex.cols")))
	size := columns * 8 * i64(core.cons.rows)
	data := bytes_at_seek(core, size)
	if data == nil {
		return false
	}
	defer util.free(data)
	print_operation_cells(core, data[:size])
	return true
}
