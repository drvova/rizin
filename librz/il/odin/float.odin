// SPDX-FileCopyrightText: 2023 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import util "rz:util/odin"

// Create a float with a copy of its bits. Returns nil if their number does not
// match the format.
@(export)
rz_il_float_new :: proc "c" (format: util.Float_Format, bits: ^util.Bit_Vector) -> ^util.Float {
	if !util.precondition(format != .Unknown && bits != nil) {
		return nil
	}
	length := util.rz_float_get_format_info(format, .Total_Length)
	if length != bits.len {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"The size of the float :%d does not match the size of the bitvector :%d.\n",
			length,
			bits.len,
		)
		return nil
	}
	result := (^util.Float)(util.calloc(1, size_of(util.Float)))
	if result == nil {
		return nil
	}
	result.format = format
	result.bits = util.rz_bv_dup(bits)
	if result.bits == nil {
		util.free(result)
		return nil
	}
	return result
}

@(export)
rz_il_float_stringify_rmode :: proc "c" (mode: util.Float_Rounding_Mode) -> cstring {
	#partial switch mode {
	case .Nearest_Away:
		return "rna"
	case .Nearest_Even:
		return "rne"
	case .Down:
		return "rtn"
	case .To_Zero:
		return "rtz"
	case .Up:
		return "rtp"
	}
	return "unk_round"
}

@(export)
rz_il_float_stringify_exception :: proc "c" (exception: util.Float_Exception) -> cstring {
	// The C type has the bit of the exception instead of its position.
	switch transmute(util.Float_Exceptions)exception {
	case {.Division_By_Zero}:
		return "e_div_zero"
	case {.Inexact}:
		return "e_inexact"
	case {.Overflow}:
		return "e_overflow"
	case {.Invalid_Operation}:
		return "e_invalid_op"
	case {.Underflow}:
		return "e_underflow"
	}
	return "e_unk"
}

@(export)
rz_il_float_stringify_format :: proc "c" (format: util.Float_Format) -> cstring {
	#partial switch format {
	case .Binary16:
		return "ieee754-bin16"
	case .Binary32:
		return "ieee754-bin32"
	case .Binary64:
		return "ieee754-bin64"
	case .Binary80:
		return "ieee754-bin80"
	case .Binary128:
		return "ieee754-bin128"
	case .Decimal64:
		return "ieee754-dec64"
	case .Decimal128:
		return "ieee754-dec128"
	}
	return "unk_format"
}
