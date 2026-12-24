// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

// Names of the constants of DWARF, nil for values without a name.

@(private = "file", rodata)
TAG_NAMES := [?]cstring {
	int(Dwarf_Tag.Null_Entry)             = "DW_TAG_null_entry",
	int(Dwarf_Tag.Array_Type)             = "DW_TAG_array_type",
	int(Dwarf_Tag.Class_Type)             = "DW_TAG_class_type",
	int(Dwarf_Tag.Entry_Point)            = "DW_TAG_entry_point",
	int(Dwarf_Tag.Enumeration_Type)       = "DW_TAG_enumeration_type",
	int(Dwarf_Tag.Formal_Parameter)       = "DW_TAG_formal_parameter",
	int(Dwarf_Tag.Imported_Declaration)   = "DW_TAG_imported_declaration",
	int(Dwarf_Tag.Label)                  = "DW_TAG_label",
	int(Dwarf_Tag.Lexical_Block)          = "DW_TAG_lexical_block",
	int(Dwarf_Tag.Member)                 = "DW_TAG_member",
	int(Dwarf_Tag.Pointer_Type)           = "DW_TAG_pointer_type",
	int(Dwarf_Tag.Reference_Type)         = "DW_TAG_reference_type",
	int(Dwarf_Tag.Compile_Unit)           = "DW_TAG_compile_unit",
	int(Dwarf_Tag.String_Type)            = "DW_TAG_string_type",
	int(Dwarf_Tag.Structure_Type)         = "DW_TAG_structure_type",
	int(Dwarf_Tag.Subroutine_Type)        = "DW_TAG_subroutine_type",
	int(Dwarf_Tag.Typedef)                = "DW_TAG_typedef",
	int(Dwarf_Tag.Union_Type)             = "DW_TAG_union_type",
	int(Dwarf_Tag.Unspecified_Parameters) = "DW_TAG_unspecified_parameters",
	int(Dwarf_Tag.Variant)                = "DW_TAG_variant",
	int(Dwarf_Tag.Common_Block)           = "DW_TAG_common_block",
	int(Dwarf_Tag.Common_Inclusion)       = "DW_TAG_common_inclusion",
	int(Dwarf_Tag.Inheritance)            = "DW_TAG_inheritance",
	int(Dwarf_Tag.Inlined_Subroutine)     = "DW_TAG_inlined_subroutine",
	int(Dwarf_Tag.Module)                 = "DW_TAG_module",
	int(Dwarf_Tag.Ptr_To_Member_Type)     = "DW_TAG_ptr_to_member_type",
	int(Dwarf_Tag.Set_Type)               = "DW_TAG_set_type",
	int(Dwarf_Tag.Subrange_Type)          = "DW_TAG_subrange_type",
	int(Dwarf_Tag.With_Stmt)              = "DW_TAG_with_stmt",
	int(Dwarf_Tag.Access_Declaration)     = "DW_TAG_access_declaration",
	int(Dwarf_Tag.Base_Type)              = "DW_TAG_base_type",
	int(Dwarf_Tag.Catch_Block)            = "DW_TAG_catch_block",
	int(Dwarf_Tag.Const_Type)             = "DW_TAG_const_type",
	int(Dwarf_Tag.Constant)               = "DW_TAG_constant",
	int(Dwarf_Tag.Enumerator)             = "DW_TAG_enumerator",
	int(Dwarf_Tag.File_Type)              = "DW_TAG_file_type",
	int(Dwarf_Tag.Friend)                 = "DW_TAG_friend",
	int(Dwarf_Tag.Namelist)               = "DW_TAG_namelist",
	int(Dwarf_Tag.Namelist_Item)          = "DW_TAG_namelist_item",
	int(Dwarf_Tag.Packed_Type)            = "DW_TAG_packed_type",
	int(Dwarf_Tag.Subprogram)             = "DW_TAG_subprogram",
	int(Dwarf_Tag.Template_Type_Param)    = "DW_TAG_template_type_param",
	int(Dwarf_Tag.Template_Value_Param)   = "DW_TAG_template_value_param",
	int(Dwarf_Tag.Thrown_Type)            = "DW_TAG_thrown_type",
	int(Dwarf_Tag.Try_Block)              = "DW_TAG_try_block",
	int(Dwarf_Tag.Variant_Part)           = "DW_TAG_variant_part",
	int(Dwarf_Tag.Variable)               = "DW_TAG_variable",
	int(Dwarf_Tag.Volatile_Type)          = "DW_TAG_volatile_type",
	int(Dwarf_Tag.Dwarf_Procedure)        = "DW_TAG_dwarf_procedure",
	int(Dwarf_Tag.Restrict_Type)          = "DW_TAG_restrict_type",
	int(Dwarf_Tag.Interface_Type)         = "DW_TAG_interface_type",
	int(Dwarf_Tag.Namespace)              = "DW_TAG_namespace",
	int(Dwarf_Tag.Imported_Module)        = "DW_TAG_imported_module",
	int(Dwarf_Tag.Unspecified_Type)       = "DW_TAG_unspecified_type",
	int(Dwarf_Tag.Partial_Unit)           = "DW_TAG_partial_unit",
	int(Dwarf_Tag.Imported_Unit)          = "DW_TAG_imported_unit",
	int(Dwarf_Tag.Mutable_Type)           = "DW_TAG_mutable_type",
	int(Dwarf_Tag.Condition)              = "DW_TAG_condition",
	int(Dwarf_Tag.Shared_Type)            = "DW_TAG_shared_type",
	int(Dwarf_Tag.Type_Unit)              = "DW_TAG_type_unit",
	int(Dwarf_Tag.Rvalue_Reference_Type)  = "DW_TAG_rvalue_reference_type",
	int(Dwarf_Tag.Template_Alias)         = "DW_TAG_template_alias",
	int(Dwarf_Tag.Coarray_Type)           = "DW_TAG_coarray_type",
	int(Dwarf_Tag.Generic_Subrange)       = "DW_TAG_generic_subrange",
	int(Dwarf_Tag.Dynamic_Type)           = "DW_TAG_dynamic_type",
	int(Dwarf_Tag.Atomic_Type)            = "DW_TAG_atomic_type",
	int(Dwarf_Tag.Call_Site)              = "DW_TAG_call_site",
	int(Dwarf_Tag.Call_Site_Parameter)    = "DW_TAG_call_site_parameter",
	int(Dwarf_Tag.Skeleton_Unit)          = "DW_TAG_skeleton_unit",
	int(Dwarf_Tag.Immutable_Type)         = "DW_TAG_immutable_type",
}

@(private = "file", rodata)
ATTRIBUTE_NAMES := [?]cstring {
	int(Dwarf_Attribute_Name.Sibling)                 = "DW_AT_sibling",
	int(Dwarf_Attribute_Name.Location)                = "DW_AT_location",
	int(Dwarf_Attribute_Name.Name)                    = "DW_AT_name",
	int(Dwarf_Attribute_Name.Ordering)                = "DW_AT_ordering",
	int(Dwarf_Attribute_Name.Byte_Size)               = "DW_AT_byte_size",
	int(Dwarf_Attribute_Name.Bit_Size)                = "DW_AT_bit_size",
	int(Dwarf_Attribute_Name.Stmt_List)               = "DW_AT_stmt_list",
	int(Dwarf_Attribute_Name.Low_Pc)                  = "DW_AT_low_pc",
	int(Dwarf_Attribute_Name.High_Pc)                 = "DW_AT_high_pc",
	int(Dwarf_Attribute_Name.Language)                = "DW_AT_language",
	int(Dwarf_Attribute_Name.Discr)                   = "DW_AT_discr",
	int(Dwarf_Attribute_Name.Discr_Value)             = "DW_AT_discr_value",
	int(Dwarf_Attribute_Name.Visibility)              = "DW_AT_visibility",
	int(Dwarf_Attribute_Name.Import)                  = "DW_AT_import",
	int(Dwarf_Attribute_Name.String_Length)           = "DW_AT_string_length",
	int(Dwarf_Attribute_Name.Common_Reference)        = "DW_AT_common_reference",
	int(Dwarf_Attribute_Name.Comp_Dir)                = "DW_AT_comp_dir",
	int(Dwarf_Attribute_Name.Const_Value)             = "DW_AT_const_value",
	int(Dwarf_Attribute_Name.Containing_Type)         = "DW_AT_containing_type",
	int(Dwarf_Attribute_Name.Default_Value)           = "DW_AT_default_value",
	int(Dwarf_Attribute_Name.Inline)                  = "DW_AT_inline",
	int(Dwarf_Attribute_Name.Is_Optional)             = "DW_AT_is_optional",
	int(Dwarf_Attribute_Name.Lower_Bound)             = "DW_AT_lower_bound",
	int(Dwarf_Attribute_Name.Producer)                = "DW_AT_producer",
	int(Dwarf_Attribute_Name.Prototyped)              = "DW_AT_prototyped",
	int(Dwarf_Attribute_Name.Return_Addr)             = "DW_AT_return_addr",
	int(Dwarf_Attribute_Name.Start_Scope)             = "DW_AT_start_scope",
	int(Dwarf_Attribute_Name.Stride_Size)             = "DW_AT_stride_size",
	int(Dwarf_Attribute_Name.Upper_Bound)             = "DW_AT_upper_bound",
	int(Dwarf_Attribute_Name.Abstract_Origin)         = "DW_AT_abstract_origin",
	int(Dwarf_Attribute_Name.Accessibility)           = "DW_AT_accessibility",
	int(Dwarf_Attribute_Name.Address_Class)           = "DW_AT_address_class",
	int(Dwarf_Attribute_Name.Artificial)              = "DW_AT_artificial",
	int(Dwarf_Attribute_Name.Base_Types)              = "DW_AT_base_types",
	int(Dwarf_Attribute_Name.Calling_Convention)      = "DW_AT_calling_convention",
	int(Dwarf_Attribute_Name.Count)                   = "DW_AT_count",
	int(Dwarf_Attribute_Name.Data_Member_Location)    = "DW_AT_data_member_location",
	int(Dwarf_Attribute_Name.Decl_Column)             = "DW_AT_decl_column",
	int(Dwarf_Attribute_Name.Decl_File)               = "DW_AT_decl_file",
	int(Dwarf_Attribute_Name.Decl_Line)               = "DW_AT_decl_line",
	int(Dwarf_Attribute_Name.Declaration)             = "DW_AT_declaration",
	int(Dwarf_Attribute_Name.Discr_List)              = "DW_AT_discr_list",
	int(Dwarf_Attribute_Name.Encoding)                = "DW_AT_encoding",
	int(Dwarf_Attribute_Name.External)                = "DW_AT_external",
	int(Dwarf_Attribute_Name.Frame_Base)              = "DW_AT_frame_base",
	int(Dwarf_Attribute_Name.Friend)                  = "DW_AT_friend",
	int(Dwarf_Attribute_Name.Identifier_Case)         = "DW_AT_identifier_case",
	int(Dwarf_Attribute_Name.Macro_Info)              = "DW_AT_macro_info",
	int(Dwarf_Attribute_Name.Namelist_Item)           = "DW_AT_namelist_item",
	int(Dwarf_Attribute_Name.Priority)                = "DW_AT_priority",
	int(Dwarf_Attribute_Name.Segment)                 = "DW_AT_segment",
	int(Dwarf_Attribute_Name.Specification)           = "DW_AT_specification",
	int(Dwarf_Attribute_Name.Static_Link)             = "DW_AT_static_link",
	int(Dwarf_Attribute_Name.Type)                    = "DW_AT_type",
	int(Dwarf_Attribute_Name.Use_Location)            = "DW_AT_use_location",
	int(Dwarf_Attribute_Name.Variable_Parameter)      = "DW_AT_variable_parameter",
	int(Dwarf_Attribute_Name.Virtuality)              = "DW_AT_virtuality",
	int(Dwarf_Attribute_Name.Vtable_Elem_Location)    = "DW_AT_vtable_elem_location",
	int(Dwarf_Attribute_Name.Allocated)               = "DW_AT_allocated",
	int(Dwarf_Attribute_Name.Associated)              = "DW_AT_associated",
	int(Dwarf_Attribute_Name.Data_Location)           = "DW_AT_data_location",
	int(Dwarf_Attribute_Name.Byte_Stride)             = "DW_AT_byte_stride",
	int(Dwarf_Attribute_Name.Entry_Pc)                = "DW_AT_entry_pc",
	int(Dwarf_Attribute_Name.Use_UTF8)                = "DW_AT_use_UTF8",
	int(Dwarf_Attribute_Name.Extension)               = "DW_AT_extension",
	int(Dwarf_Attribute_Name.Ranges)                  = "DW_AT_ranges",
	int(Dwarf_Attribute_Name.Trampoline)              = "DW_AT_trampoline",
	int(Dwarf_Attribute_Name.Call_Column)             = "DW_AT_call_column",
	int(Dwarf_Attribute_Name.Call_File)               = "DW_AT_call_file",
	int(Dwarf_Attribute_Name.Call_Line)               = "DW_AT_call_line",
	int(Dwarf_Attribute_Name.Description)             = "DW_AT_description",
	int(Dwarf_Attribute_Name.Binary_Scale)            = "DW_AT_binary_scale",
	int(Dwarf_Attribute_Name.Decimal_Scale)           = "DW_AT_decimal_scale",
	int(Dwarf_Attribute_Name.Small)                   = "DW_AT_small",
	int(Dwarf_Attribute_Name.Decimal_Sign)            = "DW_AT_decimal_sign",
	int(Dwarf_Attribute_Name.Digit_Count)             = "DW_AT_digit_count",
	int(Dwarf_Attribute_Name.Picture_String)          = "DW_AT_picture_string",
	int(Dwarf_Attribute_Name.Mutable)                 = "DW_AT_mutable",
	int(Dwarf_Attribute_Name.Threads_Scaled)          = "DW_AT_threads_scaled",
	int(Dwarf_Attribute_Name.Explicit)                = "DW_AT_explicit",
	int(Dwarf_Attribute_Name.Object_Pointer)          = "DW_AT_object_pointer",
	int(Dwarf_Attribute_Name.Endianity)               = "DW_AT_endianity",
	int(Dwarf_Attribute_Name.Elemental)               = "DW_AT_elemental",
	int(Dwarf_Attribute_Name.Pure)                    = "DW_AT_pure",
	int(Dwarf_Attribute_Name.Recursive)               = "DW_AT_recursive",
	int(Dwarf_Attribute_Name.Signature)               = "DW_AT_signature",
	int(Dwarf_Attribute_Name.Main_Subprogram)         = "DW_AT_main_subprogram",
	int(Dwarf_Attribute_Name.Data_Bit_Offset)         = "DW_AT_data_bit_offset",
	int(Dwarf_Attribute_Name.Const_Expr)              = "DW_AT_const_expr",
	int(Dwarf_Attribute_Name.Enum_Class)              = "DW_AT_enum_class",
	int(Dwarf_Attribute_Name.Linkage_Name)            = "DW_AT_linkage_name",
	int(Dwarf_Attribute_Name.String_Length_Bit_Size)  = "DW_AT_string_length_bit_size",
	int(Dwarf_Attribute_Name.String_Length_Byte_Size) = "DW_AT_string_length_byte_size",
	int(Dwarf_Attribute_Name.Rank)                    = "DW_AT_rank",
	int(Dwarf_Attribute_Name.Str_Offsets_Base)        = "DW_AT_str_offsets_base",
	int(Dwarf_Attribute_Name.Addr_Base)               = "DW_AT_addr_base",
	int(Dwarf_Attribute_Name.Rnglists_Base)           = "DW_AT_rnglists_base",
	int(Dwarf_Attribute_Name.Dwo_Name)                = "DW_AT_dwo_name",
	int(Dwarf_Attribute_Name.Reference)               = "DW_AT_reference",
	int(Dwarf_Attribute_Name.Rvalue_Reference)        = "DW_AT_rvalue_reference",
	int(Dwarf_Attribute_Name.Macros)                  = "DW_AT_macros",
	int(Dwarf_Attribute_Name.Call_All_Calls)          = "DW_AT_call_all_calls",
	int(Dwarf_Attribute_Name.Call_All_Source_Calls)   = "DW_AT_call_all_source_calls",
	int(Dwarf_Attribute_Name.Call_All_Tail_Calls)     = "DW_AT_call_all_tail_calls",
	int(Dwarf_Attribute_Name.Call_Return_Pc)          = "DW_AT_call_return_pc",
	int(Dwarf_Attribute_Name.Call_Value)              = "DW_AT_call_value",
	int(Dwarf_Attribute_Name.Call_Origin)             = "DW_AT_call_origin",
	int(Dwarf_Attribute_Name.Call_Parameter)          = "DW_AT_call_parameter",
	int(Dwarf_Attribute_Name.Call_Pc)                 = "DW_AT_call_pc",
	int(Dwarf_Attribute_Name.Call_Tail_Call)          = "DW_AT_call_tail_call",
	int(Dwarf_Attribute_Name.Call_Target)             = "DW_AT_call_target",
	int(Dwarf_Attribute_Name.Call_Target_Clobbered)   = "DW_AT_call_target_clobbered",
	int(Dwarf_Attribute_Name.Call_Data_Location)      = "DW_AT_call_data_location",
	int(Dwarf_Attribute_Name.Call_Data_Value)         = "DW_AT_call_data_value",
	int(Dwarf_Attribute_Name.Noreturn)                = "DW_AT_noreturn",
	int(Dwarf_Attribute_Name.Alignment)               = "DW_AT_alignment",
	int(Dwarf_Attribute_Name.Export_Symbols)          = "DW_AT_export_symbols",
	int(Dwarf_Attribute_Name.Deleted)                 = "DW_AT_deleted",
	int(Dwarf_Attribute_Name.Defaulted)               = "DW_AT_defaulted",
	int(Dwarf_Attribute_Name.Loclists_Base)           = "DW_AT_loclists_base",
}

@(private = "file", rodata)
FORM_NAMES := [?]cstring {
	int(Dwarf_Form.Addr)           = "DW_FORM_addr",
	int(Dwarf_Form.Block2)         = "DW_FORM_block2",
	int(Dwarf_Form.Block4)         = "DW_FORM_block4",
	int(Dwarf_Form.Data2)          = "DW_FORM_data2",
	int(Dwarf_Form.Data4)          = "DW_FORM_data4",
	int(Dwarf_Form.Data8)          = "DW_FORM_data8",
	int(Dwarf_Form.String)         = "DW_FORM_string",
	int(Dwarf_Form.Block)          = "DW_FORM_block",
	int(Dwarf_Form.Block1)         = "DW_FORM_block1",
	int(Dwarf_Form.Data1)          = "DW_FORM_data1",
	int(Dwarf_Form.Flag)           = "DW_FORM_flag",
	int(Dwarf_Form.Sdata)          = "DW_FORM_sdata",
	int(Dwarf_Form.Strp)           = "DW_FORM_strp",
	int(Dwarf_Form.Udata)          = "DW_FORM_udata",
	int(Dwarf_Form.Ref_Addr)       = "DW_FORM_ref_addr",
	int(Dwarf_Form.Ref1)           = "DW_FORM_ref1",
	int(Dwarf_Form.Ref2)           = "DW_FORM_ref2",
	int(Dwarf_Form.Ref4)           = "DW_FORM_ref4",
	int(Dwarf_Form.Ref8)           = "DW_FORM_ref8",
	int(Dwarf_Form.Ref_Udata)      = "DW_FORM_ref_udata",
	int(Dwarf_Form.Indirect)       = "DW_FORM_indirect",
	int(Dwarf_Form.Sec_Offset)     = "DW_FORM_sec_offset",
	int(Dwarf_Form.Exprloc)        = "DW_FORM_exprloc",
	int(Dwarf_Form.Flag_Present)   = "DW_FORM_flag_present",
	int(Dwarf_Form.Strx)           = "DW_FORM_strx",
	int(Dwarf_Form.Addrx)          = "DW_FORM_addrx",
	int(Dwarf_Form.Ref_Sup4)       = "DW_FORM_ref_sup4",
	int(Dwarf_Form.Strp_Sup)       = "DW_FORM_strp_sup",
	int(Dwarf_Form.Data16)         = "DW_FORM_data16",
	int(Dwarf_Form.Line_Ptr)       = "DW_FORM_line_ptr",
	int(Dwarf_Form.Ref_Sig8)       = "DW_FORM_ref_sig8",
	int(Dwarf_Form.Implicit_Const) = "DW_FORM_implicit_const",
	int(Dwarf_Form.Loclistx)       = "DW_FORM_loclistx",
	int(Dwarf_Form.Rnglistx)       = "DW_FORM_rnglistx",
	int(Dwarf_Form.Ref_Sup8)       = "DW_FORM_ref_sup8",
	int(Dwarf_Form.Strx1)          = "DW_FORM_strx1",
	int(Dwarf_Form.Strx2)          = "DW_FORM_strx2",
	int(Dwarf_Form.Strx3)          = "DW_FORM_strx3",
	int(Dwarf_Form.Strx4)          = "DW_FORM_strx4",
	int(Dwarf_Form.Addrx1)         = "DW_FORM_addrx1",
	int(Dwarf_Form.Addrx2)         = "DW_FORM_addrx2",
	int(Dwarf_Form.Addrx3)         = "DW_FORM_addrx3",
	int(Dwarf_Form.Addrx4)         = "DW_FORM_addrx4",
	int(Dwarf_Form.GNU_Addr_Index) = "DW_FORM_GNU_addr_index",
	int(Dwarf_Form.GNU_Str_Index)  = "DW_FORM_GNU_str_index",
	int(Dwarf_Form.GNU_Ref_Alt)    = "DW_FORM_GNU_ref_alt",
	int(Dwarf_Form.GNU_Strp_Alt)   = "DW_FORM_GNU_strp_alt",
}

@(private = "file", rodata)
LANGUAGE_NAMES := [?]cstring {
	int(Dwarf_Language.C89)            = "C89",
	int(Dwarf_Language.C)              = "C",
	int(Dwarf_Language.Ada83)          = "Ada83",
	int(Dwarf_Language.C_Plus_Plus)    = "C++",
	int(Dwarf_Language.Cobol74)        = "Cobol74",
	int(Dwarf_Language.Cobol85)        = "Cobol85",
	int(Dwarf_Language.Fortran77)      = "Fortran77",
	int(Dwarf_Language.Fortran90)      = "Fortran90",
	int(Dwarf_Language.Pascal83)       = "Pascal83",
	int(Dwarf_Language.Modula2)        = "Modula2",
	int(Dwarf_Language.Java)           = "Java",
	int(Dwarf_Language.C99)            = "C99",
	int(Dwarf_Language.Ada95)          = "Ada95",
	int(Dwarf_Language.Fortran95)      = "Fortran95",
	int(Dwarf_Language.PLI)            = "PLI",
	int(Dwarf_Language.ObjC)           = "ObjC",
	int(Dwarf_Language.ObjC_Plus_Plus) = "ObjC_plus_plus",
	int(Dwarf_Language.UPC)            = "UPC",
	int(Dwarf_Language.D)              = "D",
	int(Dwarf_Language.Python)         = "Python",
	int(Dwarf_Language.Rust)           = "Rust",
	int(Dwarf_Language.C11)            = "C11",
	int(Dwarf_Language.Swift)          = "Swift",
	int(Dwarf_Language.Julia)          = "Julia",
	int(Dwarf_Language.Dylan)          = "Dylan",
	int(Dwarf_Language.C_Plus_Plus_14) = "C++14",
	int(Dwarf_Language.Fortran03)      = "Fortran03",
	int(Dwarf_Language.Fortran08)      = "Fortran08",
	int(Dwarf_Language.RenderScript)   = "RenderScript",
	int(Dwarf_Language.BLISS)          = "BLISS",
	int(Dwarf_Language.Kotlin)         = "Kotlin",
	int(Dwarf_Language.Zig)            = "Zig",
	int(Dwarf_Language.Crystal)        = "Crystal",
	int(Dwarf_Language.C_Plus_Plus_17) = "C_plus_plus_17",
	int(Dwarf_Language.C_Plus_Plus_20) = "C_plus_plus_20",
	int(Dwarf_Language.C17)            = "C17",
	int(Dwarf_Language.Fortran18)      = "Fortran18",
	int(Dwarf_Language.Ada2005)        = "Ada2005",
	int(Dwarf_Language.Ada2012)        = "Ada2012",
	int(Dwarf_Language.HIP)            = "HIP",
	int(Dwarf_Language.Assembly)       = "Assembly",
	int(Dwarf_Language.C_Sharp)        = "C_sharp",
	int(Dwarf_Language.Mojo)           = "Mojo",
}

@(private = "file", rodata)
DEMANGLER_LANGUAGES := [?]cstring {
	int(Dwarf_Language.C89)            = "c",
	int(Dwarf_Language.C)              = "c",
	int(Dwarf_Language.Ada83)          = "ada",
	int(Dwarf_Language.C_Plus_Plus)    = "cxx",
	int(Dwarf_Language.Cobol74)        = "cobol",
	int(Dwarf_Language.Cobol85)        = "cobol",
	int(Dwarf_Language.Fortran77)      = "fortran",
	int(Dwarf_Language.Fortran90)      = "fortran",
	int(Dwarf_Language.Pascal83)       = "pascal",
	int(Dwarf_Language.Modula2)        = "modula2",
	int(Dwarf_Language.Java)           = "java",
	int(Dwarf_Language.C99)            = "c",
	int(Dwarf_Language.Ada95)          = "ada",
	int(Dwarf_Language.Fortran95)      = "fortran",
	int(Dwarf_Language.PLI)            = "PLI",
	int(Dwarf_Language.ObjC)           = "ObjC",
	int(Dwarf_Language.ObjC_Plus_Plus) = "ObjC_plus_plus",
	int(Dwarf_Language.UPC)            = "UPC",
	int(Dwarf_Language.D)              = "dlang",
	int(Dwarf_Language.Python)         = "python",
	int(Dwarf_Language.Rust)           = "rust",
	int(Dwarf_Language.C11)            = "cxx",
	int(Dwarf_Language.Swift)          = "swift",
	int(Dwarf_Language.Julia)          = "julia",
	int(Dwarf_Language.Dylan)          = "Dylan",
	int(Dwarf_Language.C_Plus_Plus_14) = "cxx",
	int(Dwarf_Language.Fortran03)      = "fortran",
	int(Dwarf_Language.Fortran08)      = "fortran",
	int(Dwarf_Language.RenderScript)   = "RenderScript",
	int(Dwarf_Language.BLISS)          = "BLISS",
	int(Dwarf_Language.Kotlin)         = "kotlin",
	int(Dwarf_Language.Zig)            = "zig",
	int(Dwarf_Language.Crystal)        = "crystal",
	int(Dwarf_Language.C_Plus_Plus_17) = "cxx",
	int(Dwarf_Language.C_Plus_Plus_20) = "cxx",
	int(Dwarf_Language.C17)            = "c",
	int(Dwarf_Language.Fortran18)      = "fortran",
	int(Dwarf_Language.Ada2005)        = "ada",
	int(Dwarf_Language.Ada2012)        = "ada",
	int(Dwarf_Language.HIP)            = "HIP",
	int(Dwarf_Language.Assembly)       = "assembly",
	int(Dwarf_Language.C_Sharp)        = "csharp",
	int(Dwarf_Language.Mojo)           = "mojo",
}

@(private = "file", rodata)
UNIT_TYPE_NAMES := [?]cstring {
	int(Dwarf_Unit_Type.Compile)       = "DW_UT_compile",
	int(Dwarf_Unit_Type.Type)          = "DW_UT_type",
	int(Dwarf_Unit_Type.Partial)       = "DW_UT_partial",
	int(Dwarf_Unit_Type.Skeleton)      = "DW_UT_skeleton",
	int(Dwarf_Unit_Type.Split_Compile) = "DW_UT_split_compile",
	int(Dwarf_Unit_Type.Split_Type)    = "DW_UT_split_type",
}

@(private = "file", rodata)
CHILDREN_NAMES := [?]cstring {
	int(Dwarf_Children.Yes) = "DW_CHILDREN_yes",
	int(Dwarf_Children.No)  = "DW_CHILDREN_no",
}

@(private = "file", rodata)
LINE_STANDARD_OP_NAMES := [?]cstring {
	int(Dwarf_Line_Standard_Op.Copy)               = "DW_LNS_copy",
	int(Dwarf_Line_Standard_Op.Advance_Pc)         = "DW_LNS_advance_pc",
	int(Dwarf_Line_Standard_Op.Advance_Line)       = "DW_LNS_advance_line",
	int(Dwarf_Line_Standard_Op.Set_File)           = "DW_LNS_set_file",
	int(Dwarf_Line_Standard_Op.Set_Column)         = "DW_LNS_set_column",
	int(Dwarf_Line_Standard_Op.Negate_Stmt)        = "DW_LNS_negate_stmt",
	int(Dwarf_Line_Standard_Op.Set_Basic_Block)    = "DW_LNS_set_basic_block",
	int(Dwarf_Line_Standard_Op.Const_Add_Pc)       = "DW_LNS_const_add_pc",
	int(Dwarf_Line_Standard_Op.Fixed_Advance_Pc)   = "DW_LNS_fixed_advance_pc",
	int(Dwarf_Line_Standard_Op.Set_Prologue_End)   = "DW_LNS_set_prologue_end",
	int(Dwarf_Line_Standard_Op.Set_Epilogue_Begin) = "DW_LNS_set_epilogue_begin",
	int(Dwarf_Line_Standard_Op.Set_Isa)            = "DW_LNS_set_isa",
}

@(private = "file", rodata)
LINE_EXTENDED_OP_NAMES := [?]cstring {
	int(Dwarf_Line_Extended_Op.End_Sequence)      = "DW_LNE_end_sequence",
	int(Dwarf_Line_Extended_Op.Set_Address)       = "DW_LNE_set_address",
	int(Dwarf_Line_Extended_Op.Define_File)       = "DW_LNE_define_file",
	int(Dwarf_Line_Extended_Op.Set_Discriminator) = "DW_LNE_set_discriminator",
}

@(private = "file", rodata)
LINE_CONTENT_TYPE_NAMES := [?]cstring {
	int(Dwarf_Line_Content_Type.Path)            = "DW_LNCT_path",
	int(Dwarf_Line_Content_Type.Directory_Index) = "DW_LNCT_directory_index",
	int(Dwarf_Line_Content_Type.Timestamp)       = "DW_LNCT_timestamp",
	int(Dwarf_Line_Content_Type.Size)            = "DW_LNCT_size",
	int(Dwarf_Line_Content_Type.MD5)             = "DW_LNCT_MD5",
}

@(private = "file", rodata)
BASE_TYPE_ENCODING_NAMES := [?]cstring {
	int(Dwarf_Base_Type_Encoding.Address)         = "DW_ATE_address",
	int(Dwarf_Base_Type_Encoding.Boolean)         = "DW_ATE_boolean",
	int(Dwarf_Base_Type_Encoding.Complex_Float)   = "DW_ATE_complex_float",
	int(Dwarf_Base_Type_Encoding.Float)           = "DW_ATE_float",
	int(Dwarf_Base_Type_Encoding.Signed)          = "DW_ATE_signed",
	int(Dwarf_Base_Type_Encoding.Signed_Char)     = "DW_ATE_signed_char",
	int(Dwarf_Base_Type_Encoding.Unsigned)        = "DW_ATE_unsigned",
	int(Dwarf_Base_Type_Encoding.Unsigned_Char)   = "DW_ATE_unsigned_char",
	int(Dwarf_Base_Type_Encoding.Imaginary_Float) = "DW_ATE_imaginary_float",
	int(Dwarf_Base_Type_Encoding.Packed_Decimal)  = "DW_ATE_packed_decimal",
	int(Dwarf_Base_Type_Encoding.Numeric_String)  = "DW_ATE_numeric_string",
	int(Dwarf_Base_Type_Encoding.Edited)          = "DW_ATE_edited",
	int(Dwarf_Base_Type_Encoding.Signed_Fixed)    = "DW_ATE_signed_fixed",
	int(Dwarf_Base_Type_Encoding.Unsigned_Fixed)  = "DW_ATE_unsigned_fixed",
	int(Dwarf_Base_Type_Encoding.Decimal_Float)   = "DW_ATE_decimal_float",
	int(Dwarf_Base_Type_Encoding.UTF)             = "DW_ATE_UTF",
}

@(private = "file", rodata)
OP_NAMES := [?]cstring {
	int(Dwarf_Op.Addr)                 = "DW_OP_addr",
	int(Dwarf_Op.Deref)                = "DW_OP_deref",
	int(Dwarf_Op.Const1u)              = "DW_OP_const1u",
	int(Dwarf_Op.Const1s)              = "DW_OP_const1s",
	int(Dwarf_Op.Const2u)              = "DW_OP_const2u",
	int(Dwarf_Op.Const2s)              = "DW_OP_const2s",
	int(Dwarf_Op.Const4u)              = "DW_OP_const4u",
	int(Dwarf_Op.Const4s)              = "DW_OP_const4s",
	int(Dwarf_Op.Const8u)              = "DW_OP_const8u",
	int(Dwarf_Op.Const8s)              = "DW_OP_const8s",
	int(Dwarf_Op.Constu)               = "DW_OP_constu",
	int(Dwarf_Op.Consts)               = "DW_OP_consts",
	int(Dwarf_Op.Dup)                  = "DW_OP_dup",
	int(Dwarf_Op.Drop)                 = "DW_OP_drop",
	int(Dwarf_Op.Over)                 = "DW_OP_over",
	int(Dwarf_Op.Pick)                 = "DW_OP_pick",
	int(Dwarf_Op.Swap)                 = "DW_OP_swap",
	int(Dwarf_Op.Rot)                  = "DW_OP_rot",
	int(Dwarf_Op.Xderef)               = "DW_OP_xderef",
	int(Dwarf_Op.Abs)                  = "DW_OP_abs",
	int(Dwarf_Op.And)                  = "DW_OP_and",
	int(Dwarf_Op.Div)                  = "DW_OP_div",
	int(Dwarf_Op.Minus)                = "DW_OP_minus",
	int(Dwarf_Op.Mod)                  = "DW_OP_mod",
	int(Dwarf_Op.Mul)                  = "DW_OP_mul",
	int(Dwarf_Op.Neg)                  = "DW_OP_neg",
	int(Dwarf_Op.Not)                  = "DW_OP_not",
	int(Dwarf_Op.Or)                   = "DW_OP_or",
	int(Dwarf_Op.Plus)                 = "DW_OP_plus",
	int(Dwarf_Op.Plus_Uconst)          = "DW_OP_plus_uconst",
	int(Dwarf_Op.Shl)                  = "DW_OP_shl",
	int(Dwarf_Op.Shr)                  = "DW_OP_shr",
	int(Dwarf_Op.Shra)                 = "DW_OP_shra",
	int(Dwarf_Op.Xor)                  = "DW_OP_xor",
	int(Dwarf_Op.Skip)                 = "DW_OP_skip",
	int(Dwarf_Op.Bra)                  = "DW_OP_bra",
	int(Dwarf_Op.Eq)                   = "DW_OP_eq",
	int(Dwarf_Op.Ge)                   = "DW_OP_ge",
	int(Dwarf_Op.Gt)                   = "DW_OP_gt",
	int(Dwarf_Op.Le)                   = "DW_OP_le",
	int(Dwarf_Op.Lt)                   = "DW_OP_lt",
	int(Dwarf_Op.Ne)                   = "DW_OP_ne",
	int(Dwarf_Op.Lit0)                 = "DW_OP_lit0",
	int(Dwarf_Op.Lit1)                 = "DW_OP_lit1",
	int(Dwarf_Op.Lit2)                 = "DW_OP_lit2",
	int(Dwarf_Op.Lit3)                 = "DW_OP_lit3",
	int(Dwarf_Op.Lit4)                 = "DW_OP_lit4",
	int(Dwarf_Op.Lit5)                 = "DW_OP_lit5",
	int(Dwarf_Op.Lit6)                 = "DW_OP_lit6",
	int(Dwarf_Op.Lit7)                 = "DW_OP_lit7",
	int(Dwarf_Op.Lit8)                 = "DW_OP_lit8",
	int(Dwarf_Op.Lit9)                 = "DW_OP_lit9",
	int(Dwarf_Op.Lit10)                = "DW_OP_lit10",
	int(Dwarf_Op.Lit11)                = "DW_OP_lit11",
	int(Dwarf_Op.Lit12)                = "DW_OP_lit12",
	int(Dwarf_Op.Lit13)                = "DW_OP_lit13",
	int(Dwarf_Op.Lit14)                = "DW_OP_lit14",
	int(Dwarf_Op.Lit15)                = "DW_OP_lit15",
	int(Dwarf_Op.Lit16)                = "DW_OP_lit16",
	int(Dwarf_Op.Lit17)                = "DW_OP_lit17",
	int(Dwarf_Op.Lit18)                = "DW_OP_lit18",
	int(Dwarf_Op.Lit19)                = "DW_OP_lit19",
	int(Dwarf_Op.Lit20)                = "DW_OP_lit20",
	int(Dwarf_Op.Lit21)                = "DW_OP_lit21",
	int(Dwarf_Op.Lit22)                = "DW_OP_lit22",
	int(Dwarf_Op.Lit23)                = "DW_OP_lit23",
	int(Dwarf_Op.Lit24)                = "DW_OP_lit24",
	int(Dwarf_Op.Lit25)                = "DW_OP_lit25",
	int(Dwarf_Op.Lit26)                = "DW_OP_lit26",
	int(Dwarf_Op.Lit27)                = "DW_OP_lit27",
	int(Dwarf_Op.Lit28)                = "DW_OP_lit28",
	int(Dwarf_Op.Lit29)                = "DW_OP_lit29",
	int(Dwarf_Op.Lit30)                = "DW_OP_lit30",
	int(Dwarf_Op.Lit31)                = "DW_OP_lit31",
	int(Dwarf_Op.Reg0)                 = "DW_OP_reg0",
	int(Dwarf_Op.Reg1)                 = "DW_OP_reg1",
	int(Dwarf_Op.Reg2)                 = "DW_OP_reg2",
	int(Dwarf_Op.Reg3)                 = "DW_OP_reg3",
	int(Dwarf_Op.Reg4)                 = "DW_OP_reg4",
	int(Dwarf_Op.Reg5)                 = "DW_OP_reg5",
	int(Dwarf_Op.Reg6)                 = "DW_OP_reg6",
	int(Dwarf_Op.Reg7)                 = "DW_OP_reg7",
	int(Dwarf_Op.Reg8)                 = "DW_OP_reg8",
	int(Dwarf_Op.Reg9)                 = "DW_OP_reg9",
	int(Dwarf_Op.Reg10)                = "DW_OP_reg10",
	int(Dwarf_Op.Reg11)                = "DW_OP_reg11",
	int(Dwarf_Op.Reg12)                = "DW_OP_reg12",
	int(Dwarf_Op.Reg13)                = "DW_OP_reg13",
	int(Dwarf_Op.Reg14)                = "DW_OP_reg14",
	int(Dwarf_Op.Reg15)                = "DW_OP_reg15",
	int(Dwarf_Op.Reg16)                = "DW_OP_reg16",
	int(Dwarf_Op.Reg17)                = "DW_OP_reg17",
	int(Dwarf_Op.Reg18)                = "DW_OP_reg18",
	int(Dwarf_Op.Reg19)                = "DW_OP_reg19",
	int(Dwarf_Op.Reg20)                = "DW_OP_reg20",
	int(Dwarf_Op.Reg21)                = "DW_OP_reg21",
	int(Dwarf_Op.Reg22)                = "DW_OP_reg22",
	int(Dwarf_Op.Reg23)                = "DW_OP_reg23",
	int(Dwarf_Op.Reg24)                = "DW_OP_reg24",
	int(Dwarf_Op.Reg25)                = "DW_OP_reg25",
	int(Dwarf_Op.Reg26)                = "DW_OP_reg26",
	int(Dwarf_Op.Reg27)                = "DW_OP_reg27",
	int(Dwarf_Op.Reg28)                = "DW_OP_reg28",
	int(Dwarf_Op.Reg29)                = "DW_OP_reg29",
	int(Dwarf_Op.Reg30)                = "DW_OP_reg30",
	int(Dwarf_Op.Reg31)                = "DW_OP_reg31",
	int(Dwarf_Op.Breg0)                = "DW_OP_breg0",
	int(Dwarf_Op.Breg1)                = "DW_OP_breg1",
	int(Dwarf_Op.Breg2)                = "DW_OP_breg2",
	int(Dwarf_Op.Breg3)                = "DW_OP_breg3",
	int(Dwarf_Op.Breg4)                = "DW_OP_breg4",
	int(Dwarf_Op.Breg5)                = "DW_OP_breg5",
	int(Dwarf_Op.Breg6)                = "DW_OP_breg6",
	int(Dwarf_Op.Breg7)                = "DW_OP_breg7",
	int(Dwarf_Op.Breg8)                = "DW_OP_breg8",
	int(Dwarf_Op.Breg9)                = "DW_OP_breg9",
	int(Dwarf_Op.Breg10)               = "DW_OP_breg10",
	int(Dwarf_Op.Breg11)               = "DW_OP_breg11",
	int(Dwarf_Op.Breg12)               = "DW_OP_breg12",
	int(Dwarf_Op.Breg13)               = "DW_OP_breg13",
	int(Dwarf_Op.Breg14)               = "DW_OP_breg14",
	int(Dwarf_Op.Breg15)               = "DW_OP_breg15",
	int(Dwarf_Op.Breg16)               = "DW_OP_breg16",
	int(Dwarf_Op.Breg17)               = "DW_OP_breg17",
	int(Dwarf_Op.Breg18)               = "DW_OP_breg18",
	int(Dwarf_Op.Breg19)               = "DW_OP_breg19",
	int(Dwarf_Op.Breg20)               = "DW_OP_breg20",
	int(Dwarf_Op.Breg21)               = "DW_OP_breg21",
	int(Dwarf_Op.Breg22)               = "DW_OP_breg22",
	int(Dwarf_Op.Breg23)               = "DW_OP_breg23",
	int(Dwarf_Op.Breg24)               = "DW_OP_breg24",
	int(Dwarf_Op.Breg25)               = "DW_OP_breg25",
	int(Dwarf_Op.Breg26)               = "DW_OP_breg26",
	int(Dwarf_Op.Breg27)               = "DW_OP_breg27",
	int(Dwarf_Op.Breg28)               = "DW_OP_breg28",
	int(Dwarf_Op.Breg29)               = "DW_OP_breg29",
	int(Dwarf_Op.Breg30)               = "DW_OP_breg30",
	int(Dwarf_Op.Breg31)               = "DW_OP_breg31",
	int(Dwarf_Op.Regx)                 = "DW_OP_regx",
	int(Dwarf_Op.Fbreg)                = "DW_OP_fbreg",
	int(Dwarf_Op.Bregx)                = "DW_OP_bregx",
	int(Dwarf_Op.Piece)                = "DW_OP_piece",
	int(Dwarf_Op.Deref_Size)           = "DW_OP_deref_size",
	int(Dwarf_Op.Xderef_Size)          = "DW_OP_xderef_size",
	int(Dwarf_Op.Nop)                  = "DW_OP_nop",
	int(Dwarf_Op.Push_Object_Address)  = "DW_OP_push_object_address",
	int(Dwarf_Op.Call2)                = "DW_OP_call2",
	int(Dwarf_Op.Call4)                = "DW_OP_call4",
	int(Dwarf_Op.Call_Ref)             = "DW_OP_call_ref",
	int(Dwarf_Op.Form_Tls_Address)     = "DW_OP_form_tls_address",
	int(Dwarf_Op.Call_Frame_Cfa)       = "DW_OP_call_frame_cfa",
	int(Dwarf_Op.Bit_Piece)            = "DW_OP_bit_piece",
	int(Dwarf_Op.Implicit_Value)       = "DW_OP_implicit_value",
	int(Dwarf_Op.Stack_Value)          = "DW_OP_stack_value",
	int(Dwarf_Op.Implicit_Pointer)     = "DW_OP_implicit_pointer",
	int(Dwarf_Op.Addrx)                = "DW_OP_addrx",
	int(Dwarf_Op.Constx)               = "DW_OP_constx",
	int(Dwarf_Op.Entry_Value)          = "DW_OP_entry_value",
	int(Dwarf_Op.Const_Type)           = "DW_OP_const_type",
	int(Dwarf_Op.Regval_Type)          = "DW_OP_regval_type",
	int(Dwarf_Op.Deref_Type)           = "DW_OP_deref_type",
	int(Dwarf_Op.Xderef_Type)          = "DW_OP_xderef_type",
	int(Dwarf_Op.Convert)              = "DW_OP_convert",
	int(Dwarf_Op.Reinterpret)          = "DW_OP_reinterpret",
	int(Dwarf_Op.GNU_Uninit)           = "DW_OP_GNU_uninit",
	int(Dwarf_Op.GNU_Encoded_Addr)     = "DW_OP_GNU_encoded_addr",
	int(Dwarf_Op.GNU_Push_Tls_Address) = "DW_OP_GNU_push_tls_address",
	int(Dwarf_Op.GNU_Implicit_Pointer) = "DW_OP_GNU_implicit_pointer",
	int(Dwarf_Op.GNU_Entry_Value)      = "DW_OP_GNU_entry_value",
	int(Dwarf_Op.GNU_Const_Type)       = "DW_OP_GNU_const_type",
	int(Dwarf_Op.GNU_Regval_Type)      = "DW_OP_GNU_regval_type",
	int(Dwarf_Op.GNU_Deref_Type)       = "DW_OP_GNU_deref_type",
	int(Dwarf_Op.GNU_Convert)          = "DW_OP_GNU_convert",
	int(Dwarf_Op.GNU_Reinterpret)      = "DW_OP_GNU_reinterpret",
	int(Dwarf_Op.GNU_Parameter_Ref)    = "DW_OP_GNU_parameter_ref",
	int(Dwarf_Op.GNU_Addr_Index)       = "DW_OP_GNU_addr_index",
	int(Dwarf_Op.GNU_Const_Index)      = "DW_OP_GNU_const_index",
	int(Dwarf_Op.WASM_Location)        = "DW_OP_WASM_location",
}

@(private = "file")
name_at :: #force_inline proc "contextless" (names: []cstring, value: u32) -> cstring {
	return names[value] if int(value) < len(names) else nil
}

@(export)
rz_bin_dwarf_unit_type :: proc "c" (unit_type: Dwarf_Unit_Type) -> cstring {
	return name_at(UNIT_TYPE_NAMES[:], u32(unit_type))
}

// Returns the name of the language which rz_demangler_plugin_get() expects.
@(export)
rz_bin_dwarf_lang_for_demangle :: proc "c" (language: Dwarf_Language) -> cstring {
	return name_at(DEMANGLER_LANGUAGES[:], u32(language))
}

@(export)
rz_bin_dwarf_children :: proc "c" (children: Dwarf_Children) -> cstring {
	return name_at(CHILDREN_NAMES[:], u32(children))
}

@(export)
rz_bin_dwarf_lns :: proc "c" (op: Dwarf_Line_Standard_Op) -> cstring {
	return name_at(LINE_STANDARD_OP_NAMES[:], u32(op))
}

@(export)
rz_bin_dwarf_lne :: proc "c" (op: Dwarf_Line_Extended_Op) -> cstring {
	return name_at(LINE_EXTENDED_OP_NAMES[:], u32(op))
}

@(export)
rz_bin_dwarf_lnct :: proc "c" (type: Dwarf_Line_Content_Type) -> cstring {
	return name_at(LINE_CONTENT_TYPE_NAMES[:], u32(type))
}

@(export)
rz_bin_dwarf_op :: proc "c" (op: Dwarf_Op) -> cstring {
	return name_at(OP_NAMES[:], u32(op))
}

@(export)
rz_bin_dwarf_ate :: proc "c" (encoding: Dwarf_Base_Type_Encoding) -> cstring {
	return name_at(BASE_TYPE_ENCODING_NAMES[:], u32(encoding))
}

@(export)
rz_bin_dwarf_tag :: proc "c" (tag: Dwarf_Tag) -> cstring {
	if name := name_at(TAG_NAMES[:], u32(tag)); name != nil {
		return name
	}
	// The table would need much space for these values.
	#partial switch tag {
	case .MIPS_Loop:
		return "DW_TAG_MIPS_loop"
	case .HP_Array_Descriptor:
		return "DW_TAG_HP_array_descriptor"
	case .HP_Bliss_Field:
		return "DW_TAG_HP_Bliss_field"
	case .HP_Bliss_Field_Set:
		return "DW_TAG_HP_Bliss_field_set"
	case .Format_Label:
		return "DW_TAG_format_label"
	case .Function_Template:
		return "DW_TAG_function_template"
	case .Class_Template:
		return "DW_TAG_class_template"
	case .GNU_BINCL:
		return "DW_TAG_GNU_BINCL"
	case .GNU_EINCL:
		return "DW_TAG_GNU_EINCL"
	case .GNU_Template_Template_Param:
		return "DW_TAG_GNU_template_template_param"
	case .GNU_Template_Parameter_Pack:
		return "DW_TAG_GNU_template_parameter_pack"
	case .GNU_Formal_Parameter_Pack:
		return "DW_TAG_GNU_formal_parameter_pack"
	case .GNU_Call_Site:
		return "DW_TAG_GNU_call_site"
	case .GNU_Call_Site_Parameter:
		return "DW_TAG_GNU_call_site_parameter"
	case .APPLE_Property:
		return "DW_TAG_APPLE_property"
	case .SUN_Function_Template:
		return "DW_TAG_SUN_function_template"
	case .SUN_Class_Template:
		return "DW_TAG_SUN_class_template"
	case .SUN_Struct_Template:
		return "DW_TAG_SUN_struct_template"
	case .SUN_Union_Template:
		return "DW_TAG_SUN_union_template"
	case .SUN_Indirect_Inheritance:
		return "DW_TAG_SUN_indirect_inheritance"
	case .SUN_Codeflags:
		return "DW_TAG_SUN_codeflags"
	case .SUN_Memop_Info:
		return "DW_TAG_SUN_memop_info"
	case .SUN_Omp_Child_Func:
		return "DW_TAG_SUN_omp_child_func"
	case .SUN_Rtti_Descriptor:
		return "DW_TAG_SUN_rtti_descriptor"
	case .SUN_Dtor_Info:
		return "DW_TAG_SUN_dtor_info"
	case .SUN_Dtor:
		return "DW_TAG_SUN_dtor"
	case .SUN_F90_Interface:
		return "DW_TAG_SUN_f90_interface"
	case .SUN_Fortran_Vax_Structure:
		return "DW_TAG_SUN_fortran_vax_structure"
	case .ALTIUM_Circ_Type:
		return "DW_TAG_ALTIUM_circ_type"
	case .ALTIUM_Mwa_Circ_Type:
		return "DW_TAG_ALTIUM_mwa_circ_type"
	case .ALTIUM_Rev_Carry_Type:
		return "DW_TAG_ALTIUM_rev_carry_type"
	case .ALTIUM_Rom:
		return "DW_TAG_ALTIUM_rom"
	case .Upc_Shared_Type:
		return "DW_TAG_upc_shared_type"
	case .Upc_Strict_Type:
		return "DW_TAG_upc_strict_type"
	case .Upc_Relaxed_Type:
		return "DW_TAG_upc_relaxed_type"
	case .PGI_Kanji_Type:
		return "DW_TAG_PGI_kanji_type"
	case .PGI_Interface_Block:
		return "DW_TAG_PGI_interface_block"
	case .BORLAND_Property:
		return "DW_TAG_BORLAND_property"
	case .BORLAND_Delphi_String:
		return "DW_TAG_BORLAND_Delphi_string"
	case .BORLAND_Delphi_Dynamic_Array:
		return "DW_TAG_BORLAND_Delphi_dynamic_array"
	case .BORLAND_Delphi_Set:
		return "DW_TAG_BORLAND_Delphi_set"
	case .BORLAND_Delphi_Variant:
		return "DW_TAG_BORLAND_Delphi_variant"
	}
	return nil
}

@(export)
rz_bin_dwarf_attr :: proc "c" (attribute: Dwarf_Attribute_Name) -> cstring {
	if name := name_at(ATTRIBUTE_NAMES[:], u32(attribute)); name != nil {
		return name
	}
	// The table would need much space for these values.
	#partial switch attribute {
	case .MIPS_Fde:
		return "DW_AT_MIPS_fde"
	case .MIPS_Loop_Begin:
		return "DW_AT_MIPS_loop_begin"
	case .MIPS_Tail_Loop_Begin:
		return "DW_AT_MIPS_tail_loop_begin"
	case .MIPS_Epilog_Begin:
		return "DW_AT_MIPS_epilog_begin"
	case .MIPS_Loop_Unroll_Factor:
		return "DW_AT_MIPS_loop_unroll_factor"
	case .MIPS_Software_Pipeline_Depth:
		return "DW_AT_MIPS_software_pipeline_depth"
	case .MIPS_Linkage_Name:
		return "DW_AT_MIPS_linkage_name"
	case .MIPS_Stride:
		return "DW_AT_MIPS_stride"
	case .MIPS_Abstract_Name:
		return "DW_AT_MIPS_abstract_name"
	case .MIPS_Clone_Origin:
		return "DW_AT_MIPS_clone_origin"
	case .MIPS_Has_Inlines:
		return "DW_AT_MIPS_has_inlines"
	case .MIPS_Stride_Byte:
		return "DW_AT_MIPS_stride_byte"
	case .MIPS_Stride_Elem:
		return "DW_AT_MIPS_stride_elem"
	case .MIPS_Ptr_Dopetype:
		return "DW_AT_MIPS_ptr_dopetype"
	case .MIPS_Allocatable_Dopetype:
		return "DW_AT_MIPS_allocatable_dopetype"
	case .MIPS_Assumed_Shape_Dopetype:
		return "DW_AT_MIPS_assumed_shape_dopetype"
	case .MIPS_Assumed_Size:
		return "DW_AT_MIPS_assumed_size"
	case .Sf_Names:
		return "DW_AT_sf_names"
	case .Src_Info:
		return "DW_AT_src_info"
	case .Mac_Info:
		return "DW_AT_mac_info"
	case .Src_Coords:
		return "DW_AT_src_coords"
	case .Body_Begin:
		return "DW_AT_body_begin"
	case .Body_End:
		return "DW_AT_body_end"
	case .GNU_Vector:
		return "DW_AT_GNU_vector"
	case .GNU_Guarded_By:
		return "DW_AT_GNU_guarded_by"
	case .GNU_Pt_Guarded_By:
		return "DW_AT_GNU_pt_guarded_by"
	case .GNU_Guarded:
		return "DW_AT_GNU_guarded"
	case .GNU_Pt_Guarded:
		return "DW_AT_GNU_pt_guarded"
	case .GNU_Locks_Excluded:
		return "DW_AT_GNU_locks_excluded"
	case .GNU_Exclusive_Locks_Required:
		return "DW_AT_GNU_exclusive_locks_required"
	case .GNU_Shared_Locks_Required:
		return "DW_AT_GNU_shared_locks_required"
	case .GNU_Odr_Signature:
		return "DW_AT_GNU_odr_signature"
	case .GNU_Template_Name:
		return "DW_AT_GNU_template_name"
	case .GNU_Call_Site_Value:
		return "DW_AT_GNU_call_site_value"
	case .GNU_Call_Site_Data_Value:
		return "DW_AT_GNU_call_site_data_value"
	case .GNU_Call_Site_Target:
		return "DW_AT_GNU_call_site_target"
	case .GNU_Call_Site_Target_Clobbered:
		return "DW_AT_GNU_call_site_target_clobbered"
	case .GNU_Tail_Call:
		return "DW_AT_GNU_tail_call"
	case .GNU_All_Tail_Call_Sites:
		return "DW_AT_GNU_all_tail_call_sites"
	case .GNU_All_Call_Sites:
		return "DW_AT_GNU_all_call_sites"
	case .GNU_All_Source_Call_Sites:
		return "DW_AT_GNU_all_source_call_sites"
	case .GNU_Macros:
		return "DW_AT_GNU_macros"
	case .GNU_Deleted:
		return "DW_AT_GNU_deleted"
	case .GNU_Dwo_Name:
		return "DW_AT_GNU_dwo_name"
	case .GNU_Dwo_Id:
		return "DW_AT_GNU_dwo_id"
	case .GNU_Ranges_Base:
		return "DW_AT_GNU_ranges_base"
	case .GNU_Addr_Base:
		return "DW_AT_GNU_addr_base"
	case .GNU_Pubnames:
		return "DW_AT_GNU_pubnames"
	case .GNU_Pubtypes:
		return "DW_AT_GNU_pubtypes"
	case .GNU_Discriminator:
		return "DW_AT_GNU_discriminator"
	case .GNU_Locviews:
		return "DW_AT_GNU_locviews"
	case .GNU_Entry_View:
		return "DW_AT_GNU_entry_view"
	case .SUN_Template:
		return "DW_AT_SUN_template"
	case .SUN_Alignment:
		return "DW_AT_SUN_alignment"
	case .SUN_Vtable:
		return "DW_AT_SUN_vtable"
	case .SUN_Count_Guarantee:
		return "DW_AT_SUN_count_guarantee"
	case .SUN_Command_Line:
		return "DW_AT_SUN_command_line"
	case .SUN_Vbase:
		return "DW_AT_SUN_vbase"
	case .SUN_Compile_Options:
		return "DW_AT_SUN_compile_options"
	case .SUN_Language:
		return "DW_AT_SUN_language"
	case .SUN_Browser_File:
		return "DW_AT_SUN_browser_file"
	case .SUN_Vtable_Abi:
		return "DW_AT_SUN_vtable_abi"
	case .SUN_Func_Offsets:
		return "DW_AT_SUN_func_offsets"
	case .SUN_Cf_Kind:
		return "DW_AT_SUN_cf_kind"
	case .SUN_Vtable_Index:
		return "DW_AT_SUN_vtable_index"
	case .SUN_Omp_Tpriv_Addr:
		return "DW_AT_SUN_omp_tpriv_addr"
	case .SUN_Omp_Child_Func:
		return "DW_AT_SUN_omp_child_func"
	case .SUN_Func_Offset:
		return "DW_AT_SUN_func_offset"
	case .SUN_Memop_Type_Ref:
		return "DW_AT_SUN_memop_type_ref"
	case .SUN_Profile_Id:
		return "DW_AT_SUN_profile_id"
	case .SUN_Memop_Signature:
		return "DW_AT_SUN_memop_signature"
	case .SUN_Obj_Dir:
		return "DW_AT_SUN_obj_dir"
	case .SUN_Obj_File:
		return "DW_AT_SUN_obj_file"
	case .SUN_Original_Name:
		return "DW_AT_SUN_original_name"
	case .SUN_Hwcprof_Signature:
		return "DW_AT_SUN_hwcprof_signature"
	case .SUN_Amd64_Parmdump:
		return "DW_AT_SUN_amd64_parmdump"
	case .SUN_Part_Link_Name:
		return "DW_AT_SUN_part_link_name"
	case .SUN_Link_Name:
		return "DW_AT_SUN_link_name"
	case .SUN_Pass_With_Const:
		return "DW_AT_SUN_pass_with_const"
	case .SUN_Return_With_Const:
		return "DW_AT_SUN_return_with_const"
	case .SUN_Import_By_Name:
		return "DW_AT_SUN_import_by_name"
	case .SUN_F90_Pointer:
		return "DW_AT_SUN_f90_pointer"
	case .SUN_Pass_By_Ref:
		return "DW_AT_SUN_pass_by_ref"
	case .SUN_F90_Allocatable:
		return "DW_AT_SUN_f90_allocatable"
	case .SUN_F90_Assumed_Shape_Array:
		return "DW_AT_SUN_f90_assumed_shape_array"
	case .SUN_C_Vla:
		return "DW_AT_SUN_c_vla"
	case .SUN_Return_Value_Ptr:
		return "DW_AT_SUN_return_value_ptr"
	case .SUN_Dtor_Start:
		return "DW_AT_SUN_dtor_start"
	case .SUN_Dtor_Length:
		return "DW_AT_SUN_dtor_length"
	case .SUN_Dtor_State_Initial:
		return "DW_AT_SUN_dtor_state_initial"
	case .SUN_Dtor_State_Final:
		return "DW_AT_SUN_dtor_state_final"
	case .SUN_Dtor_State_Deltas:
		return "DW_AT_SUN_dtor_state_deltas"
	case .SUN_Import_By_Lname:
		return "DW_AT_SUN_import_by_lname"
	case .SUN_F90_Use_Only:
		return "DW_AT_SUN_f90_use_only"
	case .SUN_Namelist_Spec:
		return "DW_AT_SUN_namelist_spec"
	case .SUN_Is_Omp_Child_Func:
		return "DW_AT_SUN_is_omp_child_func"
	case .SUN_Fortran_Main_Alias:
		return "DW_AT_SUN_fortran_main_alias"
	case .SUN_Fortran_Based:
		return "DW_AT_SUN_fortran_based"
	case .ALTIUM_Loclist:
		return "DW_AT_ALTIUM_loclist"
	case .Use_GNAT_Descriptive_Type:
		return "DW_AT_use_GNAT_descriptive_type"
	case .GNAT_Descriptive_Type:
		return "DW_AT_GNAT_descriptive_type"
	case .GNU_Numerator:
		return "DW_AT_GNU_numerator"
	case .GNU_Denominator:
		return "DW_AT_GNU_denominator"
	case .GNU_Bias:
		return "DW_AT_GNU_bias"
	case .Upc_Threads_Scaled:
		return "DW_AT_upc_threads_scaled"
	case .PGI_Lbase:
		return "DW_AT_PGI_lbase"
	case .PGI_Soffset:
		return "DW_AT_PGI_soffset"
	case .PGI_Lstride:
		return "DW_AT_PGI_lstride"
	case .BORLAND_Property_Read:
		return "DW_AT_BORLAND_property_read"
	case .BORLAND_Property_Write:
		return "DW_AT_BORLAND_property_write"
	case .BORLAND_Property_Implements:
		return "DW_AT_BORLAND_property_implements"
	case .BORLAND_Property_Index:
		return "DW_AT_BORLAND_property_index"
	case .BORLAND_Property_Default:
		return "DW_AT_BORLAND_property_default"
	case .BORLAND_Delphi_Unit:
		return "DW_AT_BORLAND_Delphi_unit"
	case .BORLAND_Delphi_Class:
		return "DW_AT_BORLAND_Delphi_class"
	case .BORLAND_Delphi_Record:
		return "DW_AT_BORLAND_Delphi_record"
	case .BORLAND_Delphi_Metaclass:
		return "DW_AT_BORLAND_Delphi_metaclass"
	case .BORLAND_Delphi_Constructor:
		return "DW_AT_BORLAND_Delphi_constructor"
	case .BORLAND_Delphi_Destructor:
		return "DW_AT_BORLAND_Delphi_destructor"
	case .BORLAND_Delphi_Anonymous_Method:
		return "DW_AT_BORLAND_Delphi_anonymous_method"
	case .BORLAND_Delphi_Interface:
		return "DW_AT_BORLAND_Delphi_interface"
	case .BORLAND_Delphi_ABI:
		return "DW_AT_BORLAND_Delphi_ABI"
	case .BORLAND_Delphi_Return:
		return "DW_AT_BORLAND_Delphi_return"
	case .BORLAND_Delphi_Frameptr:
		return "DW_AT_BORLAND_Delphi_frameptr"
	case .BORLAND_Closure:
		return "DW_AT_BORLAND_closure"
	case .LLVM_Include_Path:
		return "DW_AT_LLVM_include_path"
	case .LLVM_Config_Macros:
		return "DW_AT_LLVM_config_macros"
	case .LLVM_Isysroot:
		return "DW_AT_LLVM_isysroot"
	case .LLVM_Tag_Offset:
		return "DW_AT_LLVM_tag_offset"
	case .LLVM_Ptrauth_Key:
		return "DW_AT_LLVM_ptrauth_key"
	case .LLVM_Ptrauth_Address_Discriminated:
		return "DW_AT_LLVM_ptrauth_address_discriminated"
	case .LLVM_Ptrauth_Extra_Discriminator:
		return "DW_AT_LLVM_ptrauth_extra_discriminator"
	case .LLVM_Apinotes:
		return "DW_AT_LLVM_apinotes"
	case .LLVM_Ptrauth_Isa_Pointer:
		return "DW_AT_LLVM_ptrauth_isa_pointer"
	case .LLVM_Ptrauth_Authenticates_Null_Values:
		return "DW_AT_LLVM_ptrauth_authenticates_null_values"
	case .APPLE_Optimized:
		return "DW_AT_APPLE_optimized"
	case .APPLE_Flags:
		return "DW_AT_APPLE_flags"
	case .APPLE_Isa:
		return "DW_AT_APPLE_isa"
	case .APPLE_Block:
		return "DW_AT_APPLE_block"
	case .APPLE_Major_Runtime_Vers:
		return "DW_AT_APPLE_major_runtime_vers"
	case .APPLE_Runtime_Class:
		return "DW_AT_APPLE_runtime_class"
	case .APPLE_Omit_Frame_Ptr:
		return "DW_AT_APPLE_omit_frame_ptr"
	case .APPLE_Property_Name:
		return "DW_AT_APPLE_property_name"
	case .APPLE_Property_Getter:
		return "DW_AT_APPLE_property_getter"
	case .APPLE_Property_Setter:
		return "DW_AT_APPLE_property_setter"
	case .APPLE_Property_Attribute:
		return "DW_AT_APPLE_property_attribute"
	case .APPLE_Objc_Complete_Type:
		return "DW_AT_APPLE_objc_complete_type"
	case .APPLE_Property:
		return "DW_AT_APPLE_property"
	case .APPLE_Objc_Direct:
		return "DW_AT_APPLE_objc_direct"
	case .APPLE_Sdk:
		return "DW_AT_APPLE_sdk"
	case .APPLE_Origin:
		return "DW_AT_APPLE_origin"
	}
	return nil
}

@(export)
rz_bin_dwarf_form :: proc "c" (form: Dwarf_Form) -> cstring {
	if name := name_at(FORM_NAMES[:], u32(form)); name != nil {
		return name
	}
	// The table would need much space for these values.
	#partial switch form {
	case .GNU_Addr_Index:
		return "DW_FORM_GNU_addr_index"
	case .GNU_Str_Index:
		return "DW_FORM_GNU_str_index"
	case .GNU_Ref_Alt:
		return "DW_FORM_GNU_ref_alt"
	case .GNU_Strp_Alt:
		return "DW_FORM_GNU_strp_alt"
	}
	return nil
}

@(export)
rz_bin_dwarf_lang :: proc "c" (language: Dwarf_Language) -> cstring {
	if name := name_at(LANGUAGE_NAMES[:], u32(language)); name != nil {
		return name
	}
	// The table would need much space for these values.
	#partial switch language {
	case .Mips_Assembler:
		return "DW_LANG_Mips_Assembler"
	case .GOOGLE_RenderScript:
		return "DW_LANG_GOOGLE_RenderScript"
	case .SUN_Assembler:
		return "DW_LANG_SUN_Assembler"
	case .ALTIUM_Assembler:
		return "DW_LANG_ALTIUM_Assembler"
	case .BORLAND_Delphi:
		return "DW_LANG_BORLAND_Delphi"
	}
	return nil
}
