// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

// A v3 certificate for CN=a whose issuerUniqueID, subjectUniqueID and extensions occur twice
static const ut8 certificate_with_repeated_fields[] = {
	0x30, 0x81, 0xa5, 0x30, 0x81, 0x91, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02,
	0x01, 0x01, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
	0x01, 0x01, 0x0b, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55,
	0x04, 0x03, 0x0c, 0x01, 0x61, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30,
	0x31, 0x30, 0x32, 0x30, 0x33, 0x30, 0x34, 0x30, 0x35, 0x5a, 0x18, 0x0f,
	0x32, 0x30, 0x36, 0x30, 0x30, 0x31, 0x30, 0x32, 0x30, 0x33, 0x30, 0x34,
	0x30, 0x35, 0x5a, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55,
	0x04, 0x03, 0x0c, 0x01, 0x61, 0x30, 0x12, 0x30, 0x0b, 0x06, 0x09, 0x2a,
	0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x03, 0x03, 0x00, 0x05,
	0x06, 0x81, 0x01, 0x11, 0x81, 0x01, 0x12, 0x82, 0x01, 0x21, 0x82, 0x01,
	0x22, 0xa3, 0x0d, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03,
	0x04, 0x02, 0x01, 0x02, 0xa3, 0x0d, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x03,
	0x55, 0x04, 0x03, 0x04, 0x02, 0x03, 0x04, 0x30, 0x0b, 0x06, 0x09, 0x2a,
	0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x03, 0x02, 0x00, 0xaa
};

// An Authenticode message with a revocation list and a signer that has both kinds of attributes
static const ut8 cms_message[] = {
	0x30, 0x81, 0xfa, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
	0x07, 0x02, 0xa0, 0x81, 0xec, 0x30, 0x81, 0xe9, 0x02, 0x01, 0x01, 0x31,
	0x09, 0x30, 0x07, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x30, 0x31,
	0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04,
	0xa0, 0x23, 0x30, 0x21, 0x30, 0x10, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04,
	0x01, 0x82, 0x37, 0x02, 0x01, 0x04, 0x0c, 0x02, 0x68, 0x69, 0x30, 0x0d,
	0x30, 0x07, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x04, 0x02, 0xde,
	0xad, 0xa1, 0x56, 0x30, 0x54, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48,
	0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08,
	0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x61, 0x17, 0x0d, 0x32, 0x30,
	0x30, 0x31, 0x30, 0x32, 0x30, 0x33, 0x30, 0x34, 0x30, 0x35, 0x5a, 0x17,
	0x0d, 0x32, 0x31, 0x30, 0x31, 0x30, 0x32, 0x30, 0x33, 0x30, 0x34, 0x30,
	0x35, 0x5a, 0x30, 0x19, 0x30, 0x12, 0x02, 0x01, 0x09, 0x17, 0x0d, 0x32,
	0x30, 0x30, 0x33, 0x30, 0x32, 0x30, 0x33, 0x30, 0x34, 0x30, 0x35, 0x5a,
	0x30, 0x03, 0x02, 0x01, 0x0a, 0x31, 0x4e, 0x30, 0x4c, 0x02, 0x01, 0x01,
	0x30, 0x11, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04,
	0x03, 0x0c, 0x01, 0x61, 0x02, 0x01, 0x07, 0x30, 0x07, 0x06, 0x05, 0x2b,
	0x0e, 0x03, 0x02, 0x1a, 0xa0, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04,
	0x03, 0x31, 0x03, 0x04, 0x01, 0x01, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86,
	0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x04, 0x02, 0xbe, 0xef, 0xa1,
	0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x31, 0x03, 0x04, 0x01,
	0x02
};

// A PKCS#8 v2 key for prime256v1 with empty attributes and a public key
static const ut8 ec_key_with_curve[] = {
	0x30, 0x25, 0x02, 0x01, 0x01, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
	0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
	0x01, 0x07, 0x04, 0x02, 0x01, 0x02, 0xa0, 0x02, 0x00, 0x00, 0x03, 0x03,
	0x00, 0x03, 0x04
};

// The algorithm of this PKCS#8 key is ecPublicKey without parameters
static const ut8 ec_key_without_curve[] = {
	0x30, 0x12, 0x02, 0x01, 0x00, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48,
	0xce, 0x3d, 0x02, 0x01, 0x04, 0x02, 0x01, 0x02
};

#define mu_assert_structure(sd, expected, message) \
	do { \
		RzStructuredData *_sd = (sd); \
		char *_json = rz_structured_data_to_json(_sd); \
		rz_structured_data_free(_sd); \
		mu_assert_streq_free(_json, expected, message); \
	} while (0)

// The Odin version relies on these layouts, see librz/util/odin/x509.odin.
bool test_x509_layout(void) {
	if (sizeof(void *) != 8) {
		mu_end;
	}
	mu_assert_eq(rz_offsetof(RzASN1String, string), 8, "string");
	mu_assert_eq(rz_offsetof(RzASN1String, allocated), 16, "allocated");
	mu_assert_eq(sizeof(RzASN1String), 24, "RzASN1String");
	mu_assert_eq(rz_offsetof(RzASN1Binary, binary), 8, "binary");
	mu_assert_eq(sizeof(RzASN1Binary), 16, "RzASN1Binary");
	mu_assert_eq(rz_offsetof(RzASN1Object, tag), 2, "tag");
	mu_assert_eq(rz_offsetof(RzASN1Object, sector), 8, "sector");
	mu_assert_eq(rz_offsetof(RzASN1Object, length), 16, "length");
	mu_assert_eq(rz_offsetof(RzASN1Object, offset), 24, "offset");
	mu_assert_eq(rz_offsetof(RzASN1Object, total_size), 32, "total_size");
	mu_assert_eq(rz_offsetof(RzASN1Object, list), 40, "list");
	mu_assert_eq(rz_offsetof(RzASN1List, objects), 8, "objects");
	mu_assert_eq(sizeof(RzASN1Object), 56, "RzASN1Object");

	mu_assert_eq(rz_offsetof(RzX509Validity, notAfter), 8, "notAfter");
	mu_assert_eq(rz_offsetof(RzX509Name, oids), 8, "oids");
	mu_assert_eq(rz_offsetof(RzX509Name, names), 16, "names");
	mu_assert_eq(sizeof(RzX509Name), 24, "RzX509Name");
	mu_assert_eq(rz_offsetof(RzX509AlgorithmIdentifier, parameters), 8, "parameters");
	mu_assert_eq(sizeof(RzX509AlgorithmIdentifier), 16, "RzX509AlgorithmIdentifier");
	mu_assert_eq(rz_offsetof(RzX509SubjectPublicKeyInfo, subjectPublicKey), 16, "subjectPublicKey");
	mu_assert_eq(rz_offsetof(RzX509SubjectPublicKeyInfo, subjectPublicKeyExponent), 24, "exponent");
	mu_assert_eq(rz_offsetof(RzX509SubjectPublicKeyInfo, subjectPublicKeyModule), 32, "module");
	mu_assert_eq(rz_offsetof(RzX509Extension, critical), 8, "critical");
	mu_assert_eq(rz_offsetof(RzX509Extension, extnValue), 16, "extnValue");
	mu_assert_eq(sizeof(RzX509Extension), 24, "RzX509Extension");
	mu_assert_eq(rz_offsetof(RzX509Extensions, extensions), 8, "extensions");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, serialNumber), 8, "serialNumber");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, signature), 16, "signature");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, issuer), 32, "issuer");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, validity), 56, "validity");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, subject), 72, "subject");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, subjectPublicKeyInfo), 96, "subjectPublicKeyInfo");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, issuerUniqueID), 136, "issuerUniqueID");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, subjectUniqueID), 144, "subjectUniqueID");
	mu_assert_eq(rz_offsetof(RzX509TBSCertificate, extensions), 152, "extensions");
	mu_assert_eq(rz_offsetof(RzX509Certificate, algorithmIdentifier), 168, "algorithmIdentifier");
	mu_assert_eq(rz_offsetof(RzX509Certificate, signature), 184, "signature");
	mu_assert_eq(sizeof(RzX509Certificate), 192, "RzX509Certificate");
	mu_assert_eq(rz_offsetof(RzX509CRLEntry, revocationDate), 8, "revocationDate");
	mu_assert_eq(sizeof(RzX509CRLEntry), 16, "RzX509CRLEntry");
	mu_assert_eq(rz_offsetof(RzX509CertificateRevocationList, issuer), 16, "issuer");
	mu_assert_eq(rz_offsetof(RzX509CertificateRevocationList, lastUpdate), 40, "lastUpdate");
	mu_assert_eq(rz_offsetof(RzX509CertificateRevocationList, nextUpdate), 48, "nextUpdate");
	mu_assert_eq(rz_offsetof(RzX509CertificateRevocationList, length), 56, "length");
	mu_assert_eq(rz_offsetof(RzX509CertificateRevocationList, revokedCertificates), 64, "revokedCertificates");
	mu_assert_eq(sizeof(RzX509CertificateRevocationList), 72, "RzX509CertificateRevocationList");
	mu_end;
}

// See librz/util/odin/pkcs7.odin.
bool test_pkcs7_layout(void) {
	if (sizeof(void *) != 8) {
		mu_end;
	}
	mu_assert_eq(rz_offsetof(RzPKCS7Attributes, elements), 8, "attributes");
	mu_assert_eq(sizeof(RzPKCS7Attributes), 16, "RzPKCS7Attributes");
	mu_assert_eq(rz_offsetof(RzPKCS7CertificateRevocationLists, elements), 8, "crls");
	mu_assert_eq(rz_offsetof(RzPKCS7ExtendedCertificatesAndCertificates, elements), 8, "certificates");
	mu_assert_eq(rz_offsetof(RzPKCS7DigestAlgorithmIdentifiers, elements), 8, "digestAlgorithms");
	mu_assert_eq(rz_offsetof(RzPKCS7SignerInfos, elements), 8, "signerinfos");
	mu_assert_eq(rz_offsetof(RzPKCS7Attribute, data), 8, "data");
	mu_assert_eq(rz_offsetof(RzPKCS7SignerInfo, issuerAndSerialNumber), 8, "issuerAndSerialNumber");
	mu_assert_eq(rz_offsetof(RzPKCS7IssuerAndSerialNumber, serialNumber), 24, "serialNumber");
	mu_assert_eq(rz_offsetof(RzPKCS7SignerInfo, digestAlgorithm), 40, "digestAlgorithm");
	mu_assert_eq(rz_offsetof(RzPKCS7SignerInfo, authenticatedAttributes), 56, "authenticatedAttributes");
	mu_assert_eq(rz_offsetof(RzPKCS7SignerInfo, digestEncryptionAlgorithm), 72, "digestEncryptionAlgorithm");
	mu_assert_eq(rz_offsetof(RzPKCS7SignerInfo, encryptedDigest), 88, "encryptedDigest");
	mu_assert_eq(rz_offsetof(RzPKCS7SignerInfo, unauthenticatedAttributes), 96, "unauthenticatedAttributes");
	mu_assert_eq(sizeof(RzPKCS7SignerInfo), 112, "RzPKCS7SignerInfo");
	mu_assert_eq(rz_offsetof(RzPKCS7SignedData, digestAlgorithms), 8, "digestAlgorithms");
	mu_assert_eq(rz_offsetof(RzPKCS7SignedData, contentInfo), 24, "contentInfo");
	mu_assert_eq(rz_offsetof(RzPKCS7ContentInfo, content), 8, "content");
	mu_assert_eq(rz_offsetof(RzPKCS7SignedData, certificates), 40, "certificates");
	mu_assert_eq(rz_offsetof(RzPKCS7SignedData, crls), 56, "crls");
	mu_assert_eq(rz_offsetof(RzPKCS7SignedData, signerinfos), 72, "signerinfos");
	mu_assert_eq(rz_offsetof(RzCMS, signedData), 8, "signedData");
	mu_assert_eq(sizeof(RzCMS), 96, "RzCMS");
	mu_assert_eq(rz_offsetof(RzSpcAttributeTypeAndOptionalValue, data), 8, "data");
	mu_assert_eq(rz_offsetof(RzSpcIndirectDataContent, messageDigest), 16, "messageDigest");
	mu_assert_eq(rz_offsetof(RzSpcDigestInfo, digest), 16, "digest");
	mu_assert_eq(sizeof(RzSpcIndirectDataContent), 40, "RzSpcIndirectDataContent");
	mu_end;
}

// See librz/util/odin/pkcs8.odin.
bool test_pkcs8_layout(void) {
	if (sizeof(void *) != 8) {
		mu_end;
	}
	mu_assert_eq(rz_offsetof(RzPKCS8PrivateKeyAlgorithm, parameters), 8, "parameters");
	mu_assert_eq(rz_offsetof(RzPrivateKeyInfo, private_key_algorithm), 8, "private_key_algorithm");
	mu_assert_eq(rz_offsetof(RzPrivateKeyInfo, private_key), 24, "private_key");
	mu_assert_eq(rz_offsetof(RzPrivateKeyInfo, public_key), 32, "public_key");
	mu_assert_eq(sizeof(RzPrivateKeyInfo), 40, "RzPrivateKeyInfo");
	mu_end;
}

// The first values were leaked, which only a leak checker reports.
bool test_x509_repeated_fields(void) {
	RzX509Certificate *cert = rz_x509_certificate_parse2(certificate_with_repeated_fields, sizeof(certificate_with_repeated_fields));
	mu_assert_notnull(cert, "parse");
	const RzX509TBSCertificate *tbs = &cert->tbsCertificate;
	mu_assert_eq(tbs->version, 2, "version");
	mu_assert_memeq(tbs->issuerUniqueID->binary, (const ut8 *)"\x12", 1, "last issuerUniqueID");
	mu_assert_memeq(tbs->subjectUniqueID->binary, (const ut8 *)"\x22", 1, "last subjectUniqueID");
	mu_assert_eq(tbs->extensions.length, 1, "extensions");
	mu_assert_memeq(tbs->extensions.extensions[0]->extnValue->binary, (const ut8 *)"\x03\x04", 2, "last extensions");
	mu_assert_structure(rz_x509_certificate_to_structure(cert), "{\"tbsCertificate\":{\"version\":3,\"serialNumber\":\"01\",\"signature\":{\"algorithm\":\"sha256WithRSAEncryption (1.2.840.113549.1.1.11)\"},\"issuer\":[{\"oid\":\"commonName (2.5.4.3)\",\"value\":\"a\"}],\"validity\":{\"notBefore\":\"02/01/2020 03:04:05 GMT\",\"notAfter\":\"02/01/2060 03:04:05 GMT\"},\"subject\":[{\"oid\":\"commonName (2.5.4.3)\",\"value\":\"a\"}],\"subjectPublicKeyInfo\":{\"algorithm\":\"sha256WithRSAEncryption (1.2.840.113549.1.1.11)\",\"subjectPublicKey\":\"05 06                                           ..\"},\"issuerUniqueID\":\"12\",\"subjectUniqueID\":\"22\",\"extensions\":[{\"extnID\":\"commonName (2.5.4.3)\",\"extnValue\":\"03:04\"}]},\"algorithmIdentifier\":{\"algorithm\":\"sha256WithRSAEncryption (1.2.840.113549.1.1.11)\"},\"signature\":\"aa                                              .\"}", "certificate");
	rz_x509_certificate_free(cert);
	mu_end;
}

bool test_pkcs7_cms(void) {
	RzCMS *cms = rz_pkcs7_cms_parse(cms_message, sizeof(cms_message));
	mu_assert_notnull(cms, "parse");
	mu_assert_structure(rz_pkcs7_cms_to_structure(cms), "{\"signedData\":{\"version\":1,\"digestAlgorithms\":[{\"algorithm\":\"sha1 (1.3.14.3.2.26)\"}],\"crls\":[{\"signature\":{\"algorithm\":\"sha256WithRSAEncryption (1.2.840.113549.1.1.11)\"},\"issuer\":[{\"oid\":\"commonName (2.5.4.3)\",\"value\":\"a\"}],\"lastUpdate\":\"02/01/2020 03:04:05 GMT\",\"nextUpdate\":\"02/01/2021 03:04:05 GMT\",\"revokedCertificates\":[{\"userCertificate\":\"09\",\"revocationDate\":\"02/03/2020 03:04:05 GMT\"},{}]}],\"signerInfos\":[{\"version\":2,\"issuer\":[{\"oid\":\"commonName (2.5.4.3)\",\"value\":\"a\"}],\"serialNumber\":\"07\",\"digestAlgorithm\":{\"algorithm\":\"sha1 (1.3.14.3.2.26)\"},\"authenticatedAttributes\":[{\"commonName (2.5.4.3)\":\"04 01 01                                        ...\"}],\"digestEncryptionAlgorithm\":{\"algorithm\":\"sha256WithRSAEncryption (1.2.840.113549.1.1.11)\"},\"encryptedDigest\":\"be ef                                           ..\",\"unauthenticatedAttributes\":[{\"commonName (2.5.4.3)\":\"04 01 02                                        ...\"}]}]}}", "message");

	RzSpcIndirectDataContent *spc = rz_pkcs7_spcinfo_parse(cms);
	mu_assert_notnull(spc, "parse content");
	mu_assert_structure(rz_pkcs7_spcinfo_to_structure(spc), "{\"spcAttribute\":{\"type\":\"spcIndirectDataContext (1.3.6.1.4.1.311.2.1.4)\",\"data\":\"hi\"},\"messageDigest\":{\"digestAlgorithm\":{\"algorithm\":\"sha1 (1.3.14.3.2.26)\"},\"digest\":\"de ad                                           ..\"}}", "content");
	rz_pkcs7_spcinfo_free(spc);
	rz_pkcs7_cms_free(cms);

	for (ut32 i = 0; i < sizeof(cms_message); i++) {
		mu_assert_null(rz_pkcs7_cms_parse(cms_message, i), "truncated");
	}
	mu_assert_null(rz_pkcs7_cms_parse(NULL, 1), "NULL");
	mu_end;
}

bool test_pkcs8_key(void) {
	RzPrivateKeyInfo *pki = rz_pkcs8_private_key_info_parse(ec_key_with_curve, sizeof(ec_key_with_curve));
	mu_assert_notnull(pki, "parse");
	mu_assert_streq_free(rz_pkcs8_private_key_algorithm(pki), "prime256v1", "curve");
	mu_assert_structure(rz_pkcs8_private_key_info_to_structure(pki), "{\"PrivateKeyInfo\":{\"privateKeyAlgorithm\":{\"algorithm\":\"ecPublicKey (1.2.840.10045.2.1)\",\"parameters\":\"prime256v1 (1.2.840.10045.3.1.7)\"},\"privateKey\":\"01 02                                           ..\",\"publicKey\":\"03 04                                           ..\"}}", "key");
	rz_pkcs8_private_key_info_free(pki);
	for (ut32 i = 0; i < sizeof(ec_key_with_curve); i++) {
		mu_assert_null(rz_pkcs8_private_key_info_parse(ec_key_with_curve, i), "truncated");
	}
	mu_end;
}

// This dereferenced the missing parameters.
bool test_pkcs8_ec_key_without_curve(void) {
	RzPrivateKeyInfo *pki = rz_pkcs8_private_key_info_parse(ec_key_without_curve, sizeof(ec_key_without_curve));
	mu_assert_notnull(pki, "parse");
	mu_assert_null(pki->private_key_algorithm.parameters, "no parameters");
	mu_assert_streq_free(rz_pkcs8_private_key_algorithm(pki), "ecPublicKey", "name of the algorithm");
	rz_pkcs8_private_key_info_free(pki);
	mu_end;
}

int all_tests() {
	mu_run_test(test_x509_layout);
	mu_run_test(test_pkcs7_layout);
	mu_run_test(test_pkcs8_layout);
	mu_run_test(test_x509_repeated_fields);
	mu_run_test(test_pkcs7_cms);
	mu_run_test(test_pkcs8_key);
	mu_run_test(test_pkcs8_ec_key_without_curve);
	return tests_passed != tests_run;
}

mu_main(all_tests)
