// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util.h>
#include <rz_type.h>
#include <rz_analysis.h>
#include <analysis_private.h>
#include <string.h>
#include "omf/omf96.h"
#include "omf/omf166.h"
#include "omf/omf51.h"
#include "omf/omf_common.h"

bool set_reg_val2(RzReg *areg, const char *name, const ut16 value) {
	RzRegItem *r = rz_reg_get(areg, name, RZ_REG_TYPE_GPR);
	return rz_reg_set_value(areg, r, (ut64)value);
}

ut64 get_flg_val(RzReg *areg, const char *name) {
	const ut64 value = rz_reg_getv(areg, name);
	return value;
}

ut64 get_reg_val2(RzReg *areg, const char *name) {
	RzRegItem *reg = rz_reg_get(areg, name, RZ_REG_TYPE_GPR);
	const ut64 value = rz_reg_get_value(areg, reg);
	return value;
}

#define SET_CPUCON1(analysis, val) set_reg_val2(rz_analysis_get_reg(analysis), CPUCON1_NAME, val)
#define SET_SP(analysis, val)      set_reg_val2(rz_analysis_get_reg(analysis), "SP", val)
#define SET_CSP(analysis, val)     set_reg_val2(rz_analysis_get_reg(analysis), "CSP", val)
#define SET_SGTDIS(analysis, val)  set_reg_val2(rz_analysis_get_reg(analysis), CPUCON1_NAME, (CPUCON1_RESET_VALUE | (val << 3)))

#define GET_SGTDIS(analysis)  get_flg_val(rz_analysis_get_reg(analysis), "SGTDIS")
#define GET_CPUCON1(analysis) get_reg_val2(rz_analysis_get_reg(analysis), "CPUCON1")
#define GET_SP(analysis)      get_reg_val2(rz_analysis_get_reg(analysis), "SP")

static OMF_components *get_component_by_ti(const rz_bin_omf166_obj *omf_obj, ut16 ti) {
	bool found = false;
	OMF_type *type = ht_up_find(omf_obj->ht_types, ti, &found);
	if (!found) {
		return NULL;
	}
	if (type->descr_type == COMPONENT_LIST_DESCRIPTOR) {
		return (OMF_components *)&type->descriptor.components;
	}
	return NULL;
}

/** A type with a name which does not have to be in the database (yet) */
static RzType *identifier_type(RzTypeIdentifierKind kind, const char *name) {
	RzType *type = RZ_NEW0(RzType);
	if (!type) {
		return NULL;
	}
	type->kind = RZ_TYPE_KIND_IDENTIFIER;
	type->identifier.kind = kind;
	type->identifier.name = rz_str_dup(name);
	return type;
}

/**
 * \brief Resolve the type index \p ti
 *
 * The order in which the types are imported does not depend on their references,
 * so a type can refer to one which is not in the database yet.
 */
static RzType *type_of_index(const rz_bin_omf166_obj *omf_obj, ut16 ti) {
	const RzTypeDB *typedb = omf_obj->typedb;
	const OMF_type *type = ht_up_find(omf_obj->ht_types, ti, NULL);
	if (!type) {
		return identifier_type(RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, "unknown_t");
	}
	switch (type->descr_type) {
	case ARRAY_DESCRIPTOR: {
		RzType *subtype = type_of_index(omf_obj, type->descriptor.array.ti);
		const ut32 count = type->descriptor.array.dimsz == UT32_MAX ? 0 : type->descriptor.array.dimsz;
		RzType *array = subtype ? rz_type_array_of_type(typedb, subtype, count) : NULL;
		if (!array) {
			rz_type_free(subtype);
		}
		return array;
	}
	case POINTER_DESCRIPTOR: {
		RzType *subtype = type_of_index(omf_obj, type->descriptor.pointer.ti);
		RzType *pointer = subtype ? rz_type_pointer_of_type(typedb, subtype, true) : NULL;
		if (!pointer) {
			rz_type_free(subtype);
		}
		return pointer;
	}
	default:
		break;
	}

	RzType *known = type->label ? rz_type_identifier_of_base_type_str(typedb, type->label) : NULL;
	if (known) {
		return known;
	}
	switch (type->descr_type) {
	case FINAL_TYPE:
		return identifier_type(RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, type->label);
	case STRUCT_UNION_DESCRIPTOR:
		return identifier_type(
			type->descriptor.struct_union.is_struct ? RZ_TYPE_IDENTIFIER_KIND_STRUCT : RZ_TYPE_IDENTIFIER_KIND_UNION,
			type->descriptor.struct_union.tagname);
	default:
		return identifier_type(RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, "unknown_t");
	}
}

static RzBaseType *create_new_primitive_type(const RzTypeDB *typedb, const char *name, ut16 size) {
	RzBaseType *bt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	bt->name = rz_str_dup(name);
	bt->size = size;
	const bool result = rz_type_db_save_base_type(typedb, bt);
	if (!result) {
		RZ_LOG_WARN("Not found: `%s`\n", name);
		return NULL;
	}
	return bt;
}

static void import_composite(const rz_bin_omf166_obj *omf_obj, const OMF_type *type) {
	const OMF_components *components = get_component_by_ti(omf_obj, type->descriptor.struct_union.member_ti);
	if (!components) {
		return;
	}
	const bool is_struct = type->descriptor.struct_union.is_struct;
	RzBaseType *bt = rz_type_base_type_new(is_struct ? RZ_BASE_TYPE_KIND_STRUCT : RZ_BASE_TYPE_KIND_UNION);
	if (!bt) {
		return;
	}
	bt->name = rz_str_dup(type->descriptor.struct_union.tagname);
	bt->size = type->descriptor.struct_union.size;
	for (ut16 i = 0; i < components->count; i++) {
		const OMF_component *component = components->comp + i;
		RzType *member_type = type_of_index(omf_obj, component->ti);
		if (!member_type) {
			continue;
		}
		if (is_struct) {
			RzTypeStructMember member = {
				.name = rz_str_dup(component->name),
				.type = member_type,
				.offset = component->offset
			};
			rz_vector_push(&bt->struct_data.members, &member);
		} else {
			RzTypeUnionMember member = {
				.name = rz_str_dup(component->name),
				.type = member_type,
				.offset = component->offset
			};
			rz_vector_push(&bt->union_data.members, &member);
		}
	}
	rz_type_db_save_base_type(omf_obj->typedb, bt);
}

/**
 * \brief Import a function type as the type "some"
 *
 * The descriptors have no names, only the first one is imported. The database owns
 * the callable, because the types can be used longer than the file.
 */
static void import_function(const rz_bin_omf166_obj *omf_obj, const OMF_type *type) {
	if (rz_type_db_get_base_type(omf_obj->typedb, "some")) {
		return;
	}
	RzCallable *callable = rz_type_callable_new("function");
	if (!callable) {
		return;
	}
	callable->ret = type_of_index(omf_obj, type->descriptor.function.rtype_ti);
	// Functions without parameters have the type void instead of a list
	const OMF_components *components = get_component_by_ti(omf_obj, type->descriptor.function.parmlist_ti);
	for (ut16 i = 0; components && i < components->count; i++) {
		const OMF_component *component = components->comp + i;
		RzType *arg_type = type_of_index(omf_obj, component->ti);
		RzCallableArg *arg = arg_type ? rz_type_callable_arg_new(omf_obj->typedb, component->name, arg_type) : NULL;
		if (arg) {
			rz_pvector_push(callable->args, arg);
		}
	}
	if (!rz_type_func_save(omf_obj->typedb, callable)) {
		rz_type_callable_free(callable);
		return;
	}
	RzBaseType *bt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	if (!bt) {
		return;
	}
	bt->name = rz_str_dup("some");
	bt->type = rz_type_callable(callable);
	rz_type_db_save_base_type(omf_obj->typedb, bt);
}

static bool types_cb(void *user, const ut64 k, const void *v) {
	OMF_type *type = (OMF_type *)v;
	rz_bin_omf166_obj *omf_obj = (rz_bin_omf166_obj *)user;
	switch (type->descr_type) {
	case FINAL_TYPE: {
		RzType *ret = rz_type_identifier_of_base_type_str(omf_obj->typedb, type->label);
		if (ret) {
			rz_type_free(ret);
			return true;
		}
		create_new_primitive_type(
			omf_obj->typedb,
			type->label,
			type->descriptor.final_types.size);
	} break;
	case STRUCT_UNION_DESCRIPTOR:
		import_composite(omf_obj, type);
		break;
	case FUNCTION_DESCRIPTOR:
		import_function(omf_obj, type);
		break;
	default:
		break;
	}
	return true;
}

/** Create the functions of all blocks which describe a procedure */
static void create_functions(RzAnalysis *analysis, const RzPVector /*<OMF_blocks *>*/ *blocks) {
	void **it;
	rz_pvector_foreach (blocks, it) {
		const OMF_blocks *block = *it;
		// OMF scope blocks may be nested, but only the procedure's BLKDEF
		// defines the function range. Nested BLKDEFs describe symbol lifetimes,
		// not separate analysis basic blocks.
		if (!block->PInfoProcedure) {
			continue;
		}
		const ut64 addr = (ut64)block->FrameNumber << 16 | block->BlockOffset16;
		if (rz_analysis_get_function_at(analysis, addr)) {
			continue;
		}
		RzAnalysisFunction *fcn = rz_analysis_create_function_with_free_name(analysis, block->name, addr, RZ_ANALYSIS_FCN_TYPE_FCN);
		if (!fcn) {
			RZ_LOG_WARN("Can`t create function %s on 0x%08" PFMT64x "\n", block->name, addr);
			continue;
		}
		RzAnalysisBlock *bb = rz_analysis_create_block(analysis, addr, block->BlockLength16);
		if (bb) {
			bb->fail = UT64_MAX;
			rz_analysis_function_add_block(fcn, bb);
			rz_analysis_block_unref(bb);
			continue;
		}
		// Another function has a block at this address
		bb = rz_analysis_get_block_at(analysis, addr);
		if (bb) {
			rz_analysis_function_add_block(fcn, bb);
		}
	}
}

static bool rz_c166_process(RzAnalysis *analysis, const RzBinFile *binfile) {
	SET_SP(analysis, SP_RESET_VALUE);

	const rz_bin_omf_base_obj *base_obj = (rz_bin_omf_base_obj *)binfile->o->bin_obj;
	rz_bin_omf166_obj *omf_obj = (rz_bin_omf166_obj *)base_obj->target_obj;
#ifdef RZ_BUILD_DEBUG
	const char *mm_string = c166_get_memory_model(omf_obj->modinfo);
	RZ_LOG_DEBUG("OMF166 Memory Model: %s\n", mm_string);
	RZ_LOG_DEBUG("Segmentation Disable/Enable Control: %s\n", (omf_obj->modinfo & 0x01) ? "Segmentation enabled" : "Segmentation disabled");
	RZ_FREE(mm_string);
#endif

	const ut8 mm = c166_memory_model_type(omf_obj->modinfo);
	if (mm == OMF166_MEMORY_MODEL_TINY && !(omf_obj->modinfo & 0x01)) {
		RZ_LOG_WARN("Wrong memory model type, segmentation cannot be enabled, if mm is TINY\n");
		return false;
	}

	SET_SGTDIS(analysis, !(omf_obj->modinfo & 0x01));

	void **it;
	rz_pvector_foreach (omf_obj->sections_vec, it) {
		const OMF_sections *section = (OMF_sections *)*it;
		if (section->class_index == C166_CLASS_FCONST ||
			section->class_index == C166_CLASS_HCONST ||
			section->class_index == C166_CLASS_XCONST ||
			section->class_index == C166_CLASS_NCONST ||
			section->Type != 2) {
			ut64 vaddr = (section->SegmentNumber8 << 16) + section->offset;
			rz_meta_set(analysis, RZ_META_TYPE_DATA, vaddr, section->Seclen, "CONST");
		}
	}

	omf_obj->typedb = analysis->typedb;

	ht_up_foreach(omf_obj->ht_types, (HtUPForeachCallback)types_cb, (void *)omf_obj);

	create_functions(analysis, omf_obj->blocks_vec);
	return true;
}

static bool rz_c51_process(RzAnalysis *analysis, const RzBinFile *binfile) {
	const rz_bin_omf_base_obj *base_obj = (const rz_bin_omf_base_obj *)binfile->o->bin_obj;
	rz_bin_omf51_obj *omf_obj = (rz_bin_omf51_obj *)base_obj->target_obj;
	void **it;
	rz_pvector_foreach (omf_obj->sections_vec, it) {
		const OMF_sections *section = (OMF_sections *)*it;
		if (section->Type == 5) {
			rz_meta_set(analysis, RZ_META_TYPE_DATA, section->offset, section->Seclen, "CONST");
		}
	}
	omf_obj->typedb = analysis->typedb;

	create_functions(analysis, omf_obj->blocks_vec);
	return true;
}

static bool rz_x86_process(RzAnalysis *analysis, const RzBinFile *binfile) {
	const rz_bin_omf_base_obj *base_obj = (const rz_bin_omf_base_obj *)binfile->o->bin_obj;
	const rz_bin_omf96_obj *omf_obj = (rz_bin_omf96_obj *)base_obj->target_obj;
	void **it;
	rz_pvector_foreach (omf_obj->sections_vec, it) {
		const OMF1_1_sections *section = (OMF1_1_sections *)*it;
		const OMF_lnames *c_lname = (OMF_lnames *)rz_pvector_at(omf_obj->lnames_vec, section->class_name_idx);
		if (!c_lname) {
			rz_warn_if_reached();
		}
		if (c_lname && RZ_STR_EQ(c_lname->name, "DWARF")) {
			rz_meta_set(analysis, RZ_META_TYPE_DATA, section->vaddr, section->seg_length, "DATA");
		}
	}
	return true;
}

static void apply_omf_lines(RzBinObject *o, const RzPVector /*<OMF_linnums *>*/ *linnums) {
	if (o->lines) {
		return;
	}
	const size_t count = rz_pvector_len(linnums);
	RzBinSourceLineInfo *lines = RZ_NEW0(RzBinSourceLineInfo);
	RzBinSourceLineSample *samples = RZ_NEWS0(RzBinSourceLineSample, count);
	if (!lines || !samples || !rz_str_constpool_init(&lines->filename_pool)) {
		free(samples);
		free(lines);
		return;
	}
	for (size_t i = 0; i < count; i++) {
		const OMF_linnums *linnum = rz_pvector_at(linnums, i);
		samples[i].address = linnum->address;
		samples[i].line = linnum->LineNumber;
		samples[i].file = rz_str_dup(linnum->filename); // freed by the bin plugin
	}
	lines->samples = samples;
	lines->samples_count = count;
	o->lines = lines;
}

/**
 * Apply OMF debug information to the current analysis.
 *
 * Imports source line information, function ranges, type information, and
 * format-specific data metadata from OMF166, OMF51, or OMF96 objects.
 *
 * \param core The current core.
 * \param binfile The OMF binary file to process.
 * \return True when the file's debug information was applied successfully.
 */
RZ_API bool rz_core_bin_apply_omf_debug(const RzCore *core, const RzBinFile *binfile) {
	if (!core || !binfile) {
		return false;
	}

	const char *arch = rz_config_get(core->config, "asm.arch");
	if (!strstr(arch, "c166") &&
		!strstr(arch, "8051") &&
		!strstr(arch, "x86")) {
		return false;
	}

	const RzBinInfo *info = binfile->o ? binfile->o->info : NULL;
	if (!info) {
		return false;
	}
	if (!info->rclass) {
		return false;
	}
	if (RZ_STR_NE(info->rclass, "OMF166") &&
		RZ_STR_NE(info->rclass, "OMF51") &&
		RZ_STR_NE(info->rclass, "OMF96")) {
		return false;
	}

	rz_type_db_purge(core->analysis->typedb);
	char *types_dir = rz_path_system(core->sys_path, RZ_SDB_TYPES);
	if (!types_dir) {
		return false;
	}
	rz_type_db_reload(core->analysis->typedb, types_dir);
	free(types_dir);

	rz_bin_omf_base_obj *base_obj = (rz_bin_omf_base_obj *)binfile->o->bin_obj;
	if (RZ_STR_EQ(info->rclass, "OMF166")) {

		rz_bin_omf166_obj *omf_obj = (rz_bin_omf166_obj *)base_obj->target_obj;
		base_obj->bits = base_obj->get_bits(base_obj->target_obj);
		omf_obj->bits = base_obj->get_bits(base_obj->target_obj);
		const RzPVector *ls = omf_obj->linnums_vec;
		apply_omf_lines(binfile->o, ls);
		return rz_c166_process(core->analysis, binfile);
	}

	if (RZ_STR_EQ(info->rclass, "OMF51")) {
		const rz_bin_omf51_obj *omf_obj = (const rz_bin_omf51_obj *)base_obj->target_obj;
		const RzPVector *ls = omf_obj->linnums_vec;
		apply_omf_lines(binfile->o, ls);
		return rz_c51_process(core->analysis, binfile);
	}

	if (RZ_STR_EQ(info->rclass, "OMF96")) {
		rz_bin_omf96_obj *omf_obj = (rz_bin_omf96_obj *)base_obj->target_obj;
		omf_obj->bits = base_obj->bits;
		const RzPVector *ls = omf_obj->linnums_vec;
		apply_omf_lines(binfile->o, ls);

		bool autoseg = omf_obj->bits == 16 && RZ_STR_EQ(arch, "x86");
		rz_config_set_b(core->config, "asm.segoff", autoseg);
		rz_config_set_i(core->config, "asm.seggrn", 4);

		return rz_x86_process(core->analysis, binfile);
	}
	return true;
}
