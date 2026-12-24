// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Recovers the jump tables which GCC creates for PA-RISC.
package rz_arch

import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
INSN_SIZE :: 4

// Instructions searched before a dispatch for the compare of its index.
@(private = "file")
SEARCH_WINDOW :: 8

@(private = "file")
DEFAULT_MAX_COUNT :: 512

// The upper 6 bits of an instruction.
@(private = "file")
OPCODE_ARITH :: 0x02
@(private = "file")
OPCODE_LDIL :: 0x08
@(private = "file")
OPCODE_LDO :: 0x0d
@(private = "file")
OPCODE_COMBT :: 0x20
@(private = "file")
OPCODE_COMIBF :: 0x23
@(private = "file")
OPCODE_COMICLR :: 0x24
@(private = "file")
EXTENSION_COMCLR :: 0x22

@(private = "file")
Compare :: enum {
	None,
	Less,
	Less_Equal,
	Greater,
	Greater_Equal,
}

@(private = "file")
Guard_Insn :: struct {
	word:            u32,
	// It may continue elsewhere.
	is_flow:         bool,
	writes_register: bool,
	jump:            u64,
}

@(private = "file")
field :: #force_inline proc "contextless" (word: u32, $LOWEST, $COUNT: uint) -> u32 {
	return word >> LOWEST & (1 << COUNT - 1)
}

@(private = "file")
opcode_of :: #force_inline proc "contextless" (word: u32) -> u32 {
	return field(word, 26, 6)
}

// The registers are the first and the second operand of the encoding.
@(private = "file")
registers_of :: #force_inline proc "contextless" (word: u32) -> (first, second: u32) {
	return field(word, 21, 5), field(word, 16, 5)
}

// An immediate of COUNT bits whose sign is the lowest one.
@(private = "file")
low_sign_extend :: #force_inline proc "contextless" (value: u32, $COUNT: uint) -> i32 {
	magnitude := i32(value >> 1)
	return magnitude - 1 << (COUNT - 1) if value & 1 != 0 else magnitude
}

// The unsigned condition of a compare. Others are not supported.
@(private = "file")
unsigned_compare :: proc "contextless" (condition: u32, is_negated: bool) -> Compare {
	switch condition {
	case 4:
		return .Greater_Equal if is_negated else .Less
	case 5:
		return .Greater if is_negated else .Less_Equal
	}
	return .None
}

// How many values an index can have while `index compare bound`, or for false
// is_index_left `bound compare index`, is true. Returns 0 if there is no limit.
@(private = "file")
count_below :: proc "contextless" (compare: Compare, is_index_left: bool, bound: u32) -> u64 {
	#partial switch compare {
	case .Less:
		return u64(bound) if is_index_left else 0
	case .Less_Equal:
		return u64(bound) + 1 if is_index_left else 0
	case .Greater:
		return 0 if is_index_left else u64(bound)
	case .Greater_Equal:
		return 0 if is_index_left else u64(bound) + 1
	}
	return 0
}

@(private = "file")
load_word :: proc "contextless" (analysis: ^Analysis, bytes: []u8) -> u32 {
	b := bytes[:INSN_SIZE]
	if analysis.big_endian != 0 {
		return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
	}
	return u32(b[3]) << 24 | u32(b[2]) << 16 | u32(b[1]) << 8 | u32(b[0])
}

@(private = "file")
read_bytes :: proc "contextless" (analysis: ^Analysis, addr: u64, bytes: []u8) -> bool {
	return bool(analysis.iob.read_at(analysis.iob.io, addr, raw_data(bytes), len(bytes)))
}

// Decode the instruction at addr, and find out whether it writes a general register.
@(private = "file")
decode_guard :: proc "contextless" (analysis: ^Analysis, addr: u64, register: u32) -> (insn: Guard_Insn, ok: bool) {
	bytes: [INSN_SIZE]u8
	read_bytes(analysis, addr, bytes[:]) or_return
	op: Analysis_Op = ---
	defer rz_analysis_op_fini(&op)
	size := rz_analysis_op(analysis, &op, addr, &bytes[0], INSN_SIZE, OP_MASK_VAL)
	if size != INSN_SIZE || op.type == OP_TYPE_ILL || op.access == nil {
		return
	}
	insn.word = load_word(analysis, bytes[:])
	insn.jump = op.jump
	insn.is_flow =
		bool(rz_analysis_op_is_eob(&op)) ||
		bool(rz_analysis_op_is_call(&op)) ||
		op.type == OP_TYPE_SWI ||
		op.type & OP_TYPE_COND != 0
	for node := op.access.head; node != nil; node = node.next {
		value := (^Analysis_Value)(node.val)
		if value.access & ACC_W != 0 &&
		   value.reg != nil &&
		   util.strcmp(value.reg.name, hppa_gpr_names[register]) == 0 {
			insn.writes_register = true
			break
		}
	}
	return insn, true
}

// The constant which an ldi in front of addr puts into register.
@(private = "file")
find_constant :: proc "contextless" (analysis: ^Analysis, addr: u64, register: u32) -> (value: u32, ok: bool) {
	position := addr
	for _ in 0 ..< SEARCH_WINDOW {
		if position < INSN_SIZE {
			break
		}
		position -= INSN_SIZE
		insn := decode_guard(analysis, position, register) or_return
		if insn.is_flow {
			break
		}
		base, target := registers_of(insn.word)
		if opcode_of(insn.word) == OPCODE_LDO && base == 0 && target == register {
			return u32(low_sign_extend(field(insn.word, 0, 14), 14)), true
		}
		if insn.writes_register {
			break
		}
	}
	return
}

// Count the cases of a switch by the compare in front of addr which limits the
// register with its index. The compare branches to the default case, or skips the
// branch to it. Returns the address of the default case as well, or 0 cases.
@(private = "file")
find_bound :: proc "contextless" (
	analysis: ^Analysis,
	addr: u64,
	index_register: u32,
) -> (
	count: u64,
	default_addr: u64,
) {
	default_addr = max(u64)
	position := addr
	index := index_register
	for _ in 0 ..< SEARCH_WINDOW {
		if position < INSN_SIZE {
			return
		}
		position -= INSN_SIZE
		insn, ok := decode_guard(analysis, position, index)
		if !ok {
			return
		}
		jump := insn.jump
		opcode := opcode_of(insn.word)
		right, left := registers_of(insn.word)
		is_immediate: bool
		compare: Compare
		if opcode >= OPCODE_COMBT && opcode <= OPCODE_COMIBF {
			// cmpb and cmpib branch if the condition is true, or false for the F forms.
			compare = unsigned_compare(field(insn.word, 13, 3), opcode & 2 == 0)
			is_immediate = opcode & 1 != 0
			if is_immediate {
				left = u32(low_sign_extend(left, 5))
			}
		} else if insn.is_flow {
			// Only cmpclr and cmpiclr which skip `b,l default,r0` lead to the dispatch.
			LINK_MASK :: ~u32(0x3ff << 16 | 0xfff << 1 | 1)
			if position < INSN_SIZE || insn.word & LINK_MASK != 0xe8000000 || right != 0 {
				return
			}
			position -= INSN_SIZE
			insn, ok = decode_guard(analysis, position, index)
			if !ok {
				return
			}
			right, left = registers_of(insn.word)
			cleared: u32
			switch opcode_of(insn.word) {
			case OPCODE_COMICLR:
				cleared = left
				left = u32(low_sign_extend(field(insn.word, 0, 11), 11))
				is_immediate = true
			case OPCODE_ARITH:
				if field(insn.word, 6, 6) != EXTENSION_COMCLR {
					return
				}
				cleared = field(insn.word, 0, 5)
			case:
				return
			}
			if cleared == index {
				return
			}
			compare = unsigned_compare(field(insn.word, 13, 3), field(insn.word, 12, 1) != 0)
		} else {
			if !insn.writes_register {
				continue
			}
			if insn.word & 0xffe0ffe0 != 0x08000240 || insn.word & 0x1f != index {
				return
			}
			// copy left,index
			index = left
			continue
		}

		is_index_left := !is_immediate && left == index
		if !is_index_left && right != index {
			return
		}
		bound := left
		if !is_immediate {
			bound, ok = find_constant(analysis, position, right if is_index_left else left)
			if !ok {
				return
			}
		}
		return count_below(compare, is_index_left, bound), jump
	}
	return
}

@(private = "file")
is_case_address :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	if addr % INSN_SIZE != 0 {
		return false
	}
	mapping := analysis.iob.map_get(analysis.iob.io, addr)
	return mapping != nil && mapping.perm & io.PERM_X != 0
}

@(private = "file")
Dispatch :: struct {
	// The address of the first instruction.
	start:  u64,
	// The register with the number of the case.
	index:  u32,
	table:  u64,
	// The table follows the dispatch, and its entries are relative to it.
	is_pic: bool,
}

// Match the instructions in front of the `bv r0(target)` at addr. They load the target
// from a table of addresses placed with ldil and ldo, or for PIC add the entry to the
// address of the table, which `b,l .+8` gives.
@(private = "file")
match_dispatch :: proc "contextless" (analysis: ^Analysis, addr: u64, bv: u32) -> (dispatch: Dispatch, ok: bool) {
	if bv & 0xfc1ffffd != 0xe800c000 || addr < 3 * INSN_SIZE {
		return
	}
	target := field(bv, 21, 5)
	code: [3 * INSN_SIZE]u8
	dispatch.start = addr - len(code)
	read_bytes(analysis, dispatch.start, code[:]) or_return
	first := load_word(analysis, code[:])
	ldo := load_word(analysis, code[INSN_SIZE:])
	load := load_word(analysis, code[2 * INSN_SIZE:])
	add := load
	dispatch.is_pic = add & 0xfc00ffe0 == 0x08000a00
	if dispatch.is_pic {
		ldo, load = first, ldo
	}
	// ldo displacement(base),base; ldw,s index(base),target
	base, index := registers_of(load)
	ldo_base, ldo_target := registers_of(ldo)
	if base == 0 ||
	   index == 0 ||
	   index == base ||
	   load & 0xfc00ffff != 0x0c002080 | target ||
	   opcode_of(ldo) != OPCODE_LDO ||
	   ldo_base != base ||
	   ldo_target != base {
		return
	}
	dispatch.index = index
	displacement := u64(i64(low_sign_extend(field(ldo, 0, 14), 14)))

	if dispatch.is_pic {
		left, right := registers_of(add)
		is_sum := (left == base && right == target) || (left == target && right == base)
		link: [2 * INSN_SIZE]u8
		if base == target || add & 0x1f != target || !is_sum || dispatch.start < len(link) {
			return
		}
		dispatch.start -= len(link)
		read_bytes(analysis, dispatch.start, link[:]) or_return
		// The link supplies the PC. depwi clears its privilege bits in the delay slot.
		if load_word(analysis, link[:]) != 0xe8000000 | base << 21 ||
		   load_word(analysis, link[INSN_SIZE:]) != 0xd4001c1e | base << 21 {
			return
		}
		dispatch.table = u64(u32(dispatch.start + len(link) + displacement))
		return dispatch, true
	}

	if opcode_of(first) != OPCODE_LDIL || field(first, 21, 5) != base {
		return
	}
	op: Analysis_Op = ---
	defer rz_analysis_op_fini(&op)
	size := rz_analysis_op(analysis, &op, dispatch.start, &code[0], INSN_SIZE, OP_MASK_BASIC)
	dispatch.table = u64(u32(op.val + displacement))
	return dispatch, size == INSN_SIZE && op.type == OP_TYPE_MOV
}

// Recover the cases of the switch which jumps with the instruction bv at addr. The
// compare of the index limits the table. For PIC without one, the first case after
// the table ends it. Returns nil if there is no valid table.
@(export)
rz_analysis_hppa_switch :: proc "c" (analysis: ^Analysis, addr: u64, bv: u32) -> ^Analysis_Switch_Op {
	dispatch, ok := match_dispatch(analysis, addr, bv)
	if !ok {
		return nil
	}
	table, is_pic := dispatch.table, dispatch.is_pic
	count, default_addr := find_bound(analysis, dispatch.start, dispatch.index)
	max_count := u64(analysis.opt.jmptbl_maxcount) if analysis.opt.jmptbl_maxcount > 0 else DEFAULT_MAX_COUNT
	if count > max_count || (!is_pic && count < 2) || table % INSN_SIZE != 0 {
		return nil
	}
	switch_op := rz_analysis_switch_op_new(addr, 0, 0, default_addr)
	if switch_op == nil {
		return nil
	}
	end := table + (count if count != 0 else max_count) * INSN_SIZE
	is_bounded := count != 0
	case_count: u64
	is_valid := true
	for entry := table; entry < end; entry += INSN_SIZE {
		bytes: [INSN_SIZE]u8
		if entry > u64(max(u32)) || !read_bytes(analysis, entry, bytes[:]) {
			is_valid = false
			break
		}
		word := load_word(analysis, bytes[:])
		destination := u64(u32(table) + word) if is_pic else u64(word)
		if !is_case_address(analysis, destination) {
			is_valid = false
			break
		}
		if is_pic && destination >= table && destination <= end {
			if destination <= entry || (count != 0 && destination < end) {
				is_valid = false
				break
			}
			end = destination
			is_bounded = true
		}
		if rz_analysis_switch_op_add_case(switch_op, entry, case_count, destination) == nil {
			is_valid = false
			break
		}
		case_count += 1
	}
	if !is_valid || !is_bounded || case_count < 2 {
		rz_analysis_switch_op_free(switch_op)
		return nil
	}
	switch_op.max_val = case_count - 1
	return switch_op
}
