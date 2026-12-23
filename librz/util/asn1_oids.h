// SPDX-FileCopyrightText: 2017-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_ASN1_OIDS_H
#define RZ_ASN1_OIDS_H

#include <rz_types.h>

typedef struct asn1_oid_list_entry_t {
	const char *oid;
	size_t length; ///< Length of oid
	const char *name;
} ASN1OidListEntry;

/**
 * Shared by the C and the Odin version of the ASN.1 module.
 */
extern RZ_IPI const ASN1OidListEntry rz_asn1_known_oids[];
extern RZ_IPI const size_t rz_asn1_known_oids_count;

#endif /* RZ_ASN1_OIDS_H */
