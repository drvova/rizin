// SPDX-FileCopyrightText: 2020 NIRMAL MANOJ C <nimmumanoj@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzCodeAnnotationType in rz_annotated_code.h.
Code_Annotation_Type :: enum c.int {
	Offset,
	Syntax_Highlight,
	Function_Name,
	Global_Variable,
	Constant_Variable,
	Local_Variable,
	Function_Parameter,
}

// Mirrors RzCodeAnnotation. The range is from start to before end, and type
// selects the variant.
Code_Annotation :: struct {
	start, end: c.size_t,
	type:       Code_Annotation_Type,
	using data: struct #raw_union {
		offset:           struct {
			offset: u64,
		},
		// RSyntaxHighlightType, which is not used here.
		syntax_highlight: struct {
			type: c.int,
		},
		// The name is only set for functions.
		reference:        struct {
			name:   rawptr,
			offset: u64,
		},
		variable:         struct {
			name: rawptr,
		},
	},
}

// u64 is only aligned to 4 bytes on some 32 bit platforms.
@(private = "file")
DATA_OFFSET :: (2 * size_of(c.size_t) + size_of(c.int) + align_of(u64) - 1) / align_of(u64) * align_of(u64)
@(private = "file")
NAME_SIZE :: max(size_of(rawptr), align_of(u64))

// test_rz_annotated_code_layout checks the C side of the same layouts.
#assert(offset_of(Code_Annotation, end) == size_of(c.size_t))
#assert(offset_of(Code_Annotation, type) == 2 * size_of(c.size_t))
#assert(offset_of(Code_Annotation, data) == DATA_OFFSET)
#assert(offset_of(type_of(Code_Annotation{}.reference), offset) == NAME_SIZE)
#assert(size_of(Code_Annotation) == DATA_OFFSET + NAME_SIZE + size_of(u64))

// Mirrors RzAnnotatedCode, which owns code.
Annotated_Code :: struct {
	code:        cstring,
	annotations: Vector,
}

#assert(offset_of(Annotated_Code, annotations) == size_of(rawptr))
#assert(size_of(Annotated_Code) == size_of(rawptr) + size_of(Vector))

@(private = "file")
annotations_of :: proc "contextless" (code: ^Annotated_Code) -> []Code_Annotation {
	return ([^]Code_Annotation)(code.annotations.a)[:code.annotations.len]
}

// Whether the range of annotation has a part from start to before end.
@(private = "file")
overlaps :: proc "contextless" (annotation: Code_Annotation, start, end: c.size_t) -> bool {
	return start < annotation.end && annotation.start < end
}

// Takes ownership of code, which must be released with free().
@(export)
rz_annotated_code_new :: proc "c" (code: cstring) -> ^Annotated_Code {
	result := (^Annotated_Code)(calloc(1, size_of(Annotated_Code)))
	if result != nil {
		result.code = code
		rz_vector_init(&result.annotations, size_of(Code_Annotation), rz_annotation_free, nil)
	}
	return result
}

// Free the memory owned by an annotation, but not the annotation itself.
@(export)
rz_annotation_free :: proc "c" (element, user: rawptr) {
	annotation := (^Code_Annotation)(element)
	#partial switch annotation.type {
	case .Function_Name:
		free(annotation.reference.name)
	case .Local_Variable, .Function_Parameter:
		free(annotation.variable.name)
	}
}

@(export)
rz_annotation_is_reference :: proc "c" (annotation: ^Code_Annotation) -> c.bool {
	#partial switch annotation.type {
	case .Global_Variable, .Constant_Variable, .Function_Name:
		return true
	}
	return false
}

@(export)
rz_annotation_is_variable :: proc "c" (annotation: ^Code_Annotation) -> c.bool {
	return annotation.type == .Local_Variable || annotation.type == .Function_Parameter
}

@(export)
rz_annotated_code_free :: proc "c" (code: ^Annotated_Code) {
	if code != nil {
		rz_vector_clear(&code.annotations)
		free(rawptr(code.code))
		free(code)
	}
}

// Add a copy of annotation, whose name is then owned by code.
@(export)
rz_annotated_code_add_annotation :: proc "c" (code: ^Annotated_Code, annotation: ^Code_Annotation) {
	rz_vector_push(&code.annotations, annotation)
}

// Returns a new vector with pointers to the annotations around offset. They are
// valid until an annotation is added.
@(export)
rz_annotated_code_annotations_in :: proc "c" (code: ^Annotated_Code, offset: c.size_t) -> ^Pointer_Vector {
	result := rz_pvector_new(nil)
	if result == nil {
		return nil
	}
	for &annotation in annotations_of(code) {
		if offset >= annotation.start && offset < annotation.end {
			pointer := &annotation
			rz_vector_push(&result.v, &pointer)
		}
	}
	return result
}

// Same as rz_annotated_code_annotations_in(), but with the annotations which
// have a part from start to before end.
@(export)
rz_annotated_code_annotations_range :: proc "c" (code: ^Annotated_Code, start, end: c.size_t) -> ^Pointer_Vector {
	result := rz_pvector_new(nil)
	if result == nil {
		return nil
	}
	for &annotation in annotations_of(code) {
		if overlaps(annotation, start, end) {
			pointer := &annotation
			rz_vector_push(&result.v, &pointer)
		}
	}
	return result
}

// Returns the offset of the first Offset annotation in lines [start, end), or
// the maximum if there is none.
@(private = "file")
range_offset :: proc "contextless" (code: ^Annotated_Code, start, end: c.size_t) -> u64 {
	for &annotation in annotations_of(code) {
		if annotation.type == .Offset && overlaps(annotation, start, end) {
			return annotation.offset.offset
		}
	}
	return max(u64)
}

// Returns a new vector with one u64 for each line of the code, which has at
// least one line. It is the maximum for lines without an offset.
@(export)
rz_annotated_code_line_offsets :: proc "c" (code: ^Annotated_Code) -> ^Vector {
	result := rz_vector_new(size_of(u64), nil, nil)
	if result == nil {
		return nil
	}
	text := ([^]u8)(code.code)[:strlen(code.code)]
	start := 0
	for i in 0 ..< len(text) {
		if text[i] == '\n' {
			offset := range_offset(code, c.size_t(start), c.size_t(i + 1))
			rz_vector_push(result, &offset)
			start = i + 1
		}
	}
	if start < len(text) || start == 0 {
		offset := range_offset(code, c.size_t(start), c.size_t(len(text)))
		rz_vector_push(result, &offset)
	}
	return result
}
