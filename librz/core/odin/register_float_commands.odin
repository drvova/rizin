// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands arF for the emulation and drF for the debugger have in common: registers as
// floating point numbers.
package rz_core

when ODIN_OS != .Linux {
	#panic("the format of long double is only known for Linux")
}

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The format of long double, which Odin does not have.
@(private = "file")
LONG_DOUBLE_FORMAT ::
	util.Float_Format.Binary80 when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 else
	util.Float_Format.Binary64 when ODIN_ARCH == .arm32 else
	util.Float_Format.Binary128
@(private = "file")
LONG_DOUBLE_BITS ::
	80 when LONG_DOUBLE_FORMAT == .Binary80 else 64 when LONG_DOUBLE_FORMAT == .Binary64 else 128

@(private = "file")
Long_Double_Memory :: struct #align (16) {
	bytes: [16]u8,
}

// The caller owns the result.
@(private = "file")
load_long_double :: proc "contextless" (memory: ^Long_Double_Memory, format: util.Float_Format) -> ^util.Float {
	native := util.rz_float_new(LONG_DOUBLE_FORMAT)
	if native == nil {
		return nil
	}
	defer util.rz_float_free(native)
	util.rz_bv_set_from_bytes_le(native.bits, &memory.bytes[0], 0, LONG_DOUBLE_BITS)
	switch {
	case bool(util.rz_float_is_nan(native)):
		return util.rz_float_new_qnan(format)
	case bool(util.rz_float_is_inf(native)):
		return util.rz_float_new_inf(format, util.rz_float_is_negative(native))
	}
	return util.rz_float_convert(native, format, .To_Zero)
}

// Reads a number with the precision of a register of this size in bits. The caller owns the
// result, which is nil if the text is no number or if there are no such floats.
@(private = "file")
parse_float :: proc "contextless" (text: cstring, bits: c.int) -> ^util.Float {
	switch bits {
	case 32:
		value: f32
		if c.int(libc.sscanf(text, "%f", &value)) == 1 {
			return util.rz_float_new_from_f32(value)
		}
	case 64:
		value: f64
		if c.int(libc.sscanf(text, "%lf", &value)) == 1 {
			return util.rz_float_new_from_f64(value)
		}
	case 80, 128:
		memory: Long_Double_Memory
		if c.int(libc.sscanf(text, "%Lf", &memory)) == 1 {
			return load_long_double(&memory, .Binary80 if bits == 80 else .Binary128)
		}
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: no float has %d bits\n", bits)
		return nil
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: invalid number '%s'\n", text)
	return nil
}

@(private = "file")
set_float :: proc "contextless" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	item: ^regs.Item,
	text: cstring,
) -> bool {
	value := parse_float(text, item.size)
	if value == nil {
		return false
	}
	defer util.rz_float_free(value)
	return(
		bool(regs.rz_reg_set_bv(reg, item, value.bits)) &&
		write_registers(core, sync, .Gpr) &&
		write_registers(core, sync, .Fpu) \
	)
}

@(private = "file")
print_float :: proc "contextless" (core: ^Core, reg: ^regs.Reg, item: ^regs.Item) -> bool {
	bits := regs.rz_reg_get_bv(reg, item)
	if bits == nil {
		return false
	}
	defer util.rz_bv_free(bits)
	value := util.rz_float_new_from_bv(bits)
	if value == nil {
		return false
	}
	defer util.rz_float_free(value)
	text := util.rz_float_as_dec_string(value)
	cons.rz_cons_printf(core.cons, "%s\n", text)
	util.free(rawptr(text))
	return true
}

// Shows a register, or sets it with an argument like "st0 = 1.5".
@(export)
rz_regs_fpu_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if argc <= 1 {
		// A negative type makes the plugin of the debugger print all registers
		all := regs.Register_Type(-c.int(regs.Register_Type.Fpu))
		return .Ok if read_registers(core, sync, all) else .Error
	}
	name := util.rz_str_trim_dup(argv[1])
	if name == nil {
		return .Error
	}
	defer util.free(name)
	text: cstring
	if equals := libc.strchr(cstring(name), '='); equals != nil {
		equals[0] = 0
		text = cstring(equals[1:])
	}
	if space := libc.strchr(cstring(name), ' '); space != nil {
		space[0] = 0
	}
	if !read_registers(core, sync, .Gpr) || !read_registers(core, sync, .Fpu) {
		return .Error
	}
	item := regs.rz_reg_get(reg, cstring(name), REGISTER_TYPE_ANY)
	if item == nil {
		message := cstring("core: cannot find multimedia register '%s'\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, cstring(name))
		return .Error
	}
	ok := set_float(core, reg, sync, item, text) if text != nil else print_float(core, reg, item)
	return .Ok if ok else .Error
}
