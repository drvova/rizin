// SPDX-FileCopyrightText: 2026 Rizin Contributors
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_TYPE_INTERNAL_H
#define RZ_TYPE_INTERNAL_H

#include <rz_type.h>

RZ_IPI void rz_type_parser_set_typedb(RZ_NONNULL RzTypeParser *parser, RZ_NULLABLE RzTypeDB *typedb);
RZ_IPI RZ_BORROW char *rz_type_serialized_split(RZ_NONNULL char *value, RZ_NONNULL RZ_OUT char **rest);

#endif
