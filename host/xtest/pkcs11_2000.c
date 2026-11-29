// SPDX-License-Identifier: BSD-2-Clause
/*
 * PKCS#11 v3.2 profiles (pkcs11-profiles-v3.2): the CKO_PROFILE objects of
 * the PKCS#11 TA, the profiles' mandatory test cases BL-M-1-32,
 * EXT-M-1-32, AUTH-M-1-32 and CERT-M-1-32 as far as a token can replay them,
 * CKA_UNIQUE_ID, and C_LoginUser.
 *
 * The OASIS test cases are call traces with illustrative values;
 * pkcs11-profiles-v3.2 section 3.1 lists what may vary (provider
 * information, handles, key and data values, list order). AUTH-M-1-32
 * signs with an RSA key whose private part is not published, so the
 * signature is checked with C_Verify instead of against the trace.
 */

#include <ck_debug.h>
#include <inttypes.h>
#include <pkcs11.h>
#include <stdlib.h>
#include <string.h>
#include <util.h>

#include "pkcs11_helpers.h"
#include "xtest_test.h"
#include "xtest_helpers.h"

/* CERT-M-1-32: GlobalSign Root CA, 889 bytes */
static const uint8_t cert_m_1_32_value[] = {
	0x30, 0x82, 0x03, 0x75, 0x30, 0x82, 0x02, 0x5d, 0xa0, 0x03, 0x02, 0x01,
	0x02, 0x02, 0x0b, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01, 0x15, 0x4b, 0x5a,
	0xc3, 0x94, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
	0x01, 0x01, 0x05, 0x05, 0x00, 0x30, 0x57, 0x31, 0x0b, 0x30, 0x09, 0x06,
	0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x42, 0x45, 0x31, 0x19, 0x30, 0x17,
	0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x10, 0x47, 0x6c, 0x6f, 0x62, 0x61,
	0x6c, 0x53, 0x69, 0x67, 0x6e, 0x20, 0x6e, 0x76, 0x2d, 0x73, 0x61, 0x31,
	0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x13, 0x07, 0x52, 0x6f,
	0x6f, 0x74, 0x20, 0x43, 0x41, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55,
	0x04, 0x03, 0x13, 0x12, 0x47, 0x6c, 0x6f, 0x62, 0x61, 0x6c, 0x53, 0x69,
	0x67, 0x6e, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e,
	0x17, 0x0d, 0x39, 0x38, 0x30, 0x39, 0x30, 0x31, 0x31, 0x32, 0x30, 0x30,
	0x30, 0x30, 0x5a, 0x17, 0x0d, 0x32, 0x38, 0x30, 0x31, 0x32, 0x38, 0x31,
	0x32, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x57, 0x31, 0x0b, 0x30, 0x09,
	0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x42, 0x45, 0x31, 0x19, 0x30,
	0x17, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x10, 0x47, 0x6c, 0x6f, 0x62,
	0x61, 0x6c, 0x53, 0x69, 0x67, 0x6e, 0x20, 0x6e, 0x76, 0x2d, 0x73, 0x61,
	0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x13, 0x07, 0x52,
	0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03,
	0x55, 0x04, 0x03, 0x13, 0x12, 0x47, 0x6c, 0x6f, 0x62, 0x61, 0x6c, 0x53,
	0x69, 0x67, 0x6e, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30,
	0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
	0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30,
	0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xda, 0x0e, 0xe6, 0x99,
	0x8d, 0xce, 0xa3, 0xe3, 0x4f, 0x8a, 0x7e, 0xfb, 0xf1, 0x8b, 0x83, 0x25,
	0x6b, 0xea, 0x48, 0x1f, 0xf1, 0x2a, 0xb0, 0xb9, 0x95, 0x11, 0x04, 0xbd,
	0xf0, 0x63, 0xd1, 0xe2, 0x67, 0x66, 0xcf, 0x1c, 0xdd, 0xcf, 0x1b, 0x48,
	0x2b, 0xee, 0x8d, 0x89, 0x8e, 0x9a, 0xaf, 0x29, 0x80, 0x65, 0xab, 0xe9,
	0xc7, 0x2d, 0x12, 0xcb, 0xab, 0x1c, 0x4c, 0x70, 0x07, 0xa1, 0x3d, 0x0a,
	0x30, 0xcd, 0x15, 0x8d, 0x4f, 0xf8, 0xdd, 0xd4, 0x8c, 0x50, 0x15, 0x1c,
	0xef, 0x50, 0xee, 0xc4, 0x2e, 0xf7, 0xfc, 0xe9, 0x52, 0xf2, 0x91, 0x7d,
	0xe0, 0x6d, 0xd5, 0x35, 0x30, 0x8e, 0x5e, 0x43, 0x73, 0xf2, 0x41, 0xe9,
	0xd5, 0x6a, 0xe3, 0xb2, 0x89, 0x3a, 0x56, 0x39, 0x38, 0x6f, 0x06, 0x3c,
	0x88, 0x69, 0x5b, 0x2a, 0x4d, 0xc5, 0xa7, 0x54, 0xb8, 0x6c, 0x89, 0xcc,
	0x9b, 0xf9, 0x3c, 0xca, 0xe5, 0xfd, 0x89, 0xf5, 0x12, 0x3c, 0x92, 0x78,
	0x96, 0xd6, 0xdc, 0x74, 0x6e, 0x93, 0x44, 0x61, 0xd1, 0x8d, 0xc7, 0x46,
	0xb2, 0x75, 0x0e, 0x86, 0xe8, 0x19, 0x8a, 0xd5, 0x6d, 0x6c, 0xd5, 0x78,
	0x16, 0x95, 0xa2, 0xe9, 0xc8, 0x0a, 0x38, 0xeb, 0xf2, 0x24, 0x13, 0x4f,
	0x73, 0x54, 0x93, 0x13, 0x85, 0x3a, 0x1b, 0xbc, 0x1e, 0x34, 0xb5, 0x8b,
	0x05, 0x8c, 0xb9, 0x77, 0x8b, 0xb1, 0xdb, 0x1f, 0x20, 0x91, 0xab, 0x09,
	0x53, 0x6e, 0x90, 0xce, 0x7b, 0x37, 0x74, 0xb9, 0x70, 0x47, 0x91, 0x22,
	0x51, 0x63, 0x16, 0x79, 0xae, 0xb1, 0xae, 0x41, 0x26, 0x08, 0xc8, 0x19,
	0x2b, 0xd1, 0x46, 0xaa, 0x48, 0xd6, 0x64, 0x2a, 0xd7, 0x83, 0x34, 0xff,
	0x2c, 0x2a, 0xc1, 0x6c, 0x19, 0x43, 0x4a, 0x07, 0x85, 0xe7, 0xd3, 0x7c,
	0xf6, 0x21, 0x68, 0xef, 0xea, 0xf2, 0x52, 0x9f, 0x7f, 0x93, 0x90, 0xcf,
	0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x42, 0x30, 0x40, 0x30, 0x0e, 0x06,
	0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01,
	0x06, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04,
	0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
	0x0e, 0x04, 0x16, 0x04, 0x14, 0x60, 0x7b, 0x66, 0x1a, 0x45, 0x0d, 0x97,
	0xca, 0x89, 0x50, 0x2f, 0x7d, 0x04, 0xcd, 0x34, 0xa8, 0xff, 0xfc, 0xfd,
	0x4b, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
	0x01, 0x05, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0xd6, 0x73, 0xe7,
	0x7c, 0x4f, 0x76, 0xd0, 0x8d, 0xbf, 0xec, 0xba, 0xa2, 0xbe, 0x34, 0xc5,
	0x28, 0x32, 0xb5, 0x7c, 0xfc, 0x6c, 0x9c, 0x2c, 0x2b, 0xbd, 0x09, 0x9e,
	0x53, 0xbf, 0x6b, 0x5e, 0xaa, 0x11, 0x48, 0xb6, 0xe5, 0x08, 0xa3, 0xb3,
	0xca, 0x3d, 0x61, 0x4d, 0xd3, 0x46, 0x09, 0xb3, 0x3e, 0xc3, 0xa0, 0xe3,
	0x63, 0x55, 0x1b, 0xf2, 0xba, 0xef, 0xad, 0x39, 0xe1, 0x43, 0xb9, 0x38,
	0xa3, 0xe6, 0x2f, 0x8a, 0x26, 0x3b, 0xef, 0xa0, 0x50, 0x56, 0xf9, 0xc6,
	0x0a, 0xfd, 0x38, 0xcd, 0xc4, 0x0b, 0x70, 0x51, 0x94, 0x97, 0x98, 0x04,
	0xdf, 0xc3, 0x5f, 0x94, 0xd5, 0x15, 0xc9, 0x14, 0x41, 0x9c, 0xc4, 0x5d,
	0x75, 0x64, 0x15, 0x0d, 0xff, 0x55, 0x30, 0xec, 0x86, 0x8f, 0xff, 0x0d,
	0xef, 0x2c, 0xb9, 0x63, 0x46, 0xf6, 0xaa, 0xfc, 0xdf, 0xbc, 0x69, 0xfd,
	0x2e, 0x12, 0x48, 0x64, 0x9a, 0xe0, 0x95, 0xf0, 0xa6, 0xef, 0x29, 0x8f,
	0x01, 0xb1, 0x15, 0xb5, 0x0c, 0x1d, 0xa5, 0xfe, 0x69, 0x2c, 0x69, 0x24,
	0x78, 0x1e, 0xb3, 0xa7, 0x1c, 0x71, 0x62, 0xee, 0xca, 0xc8, 0x97, 0xac,
	0x17, 0x5d, 0x8a, 0xc2, 0xf8, 0x47, 0x86, 0x6e, 0x2a, 0xc4, 0x56, 0x31,
	0x95, 0xd0, 0x67, 0x89, 0x85, 0x2b, 0xf9, 0x6c, 0xa6, 0x5d, 0x46, 0x9d,
	0x0c, 0xaa, 0x82, 0xe4, 0x99, 0x51, 0xdd, 0x70, 0xb7, 0xdb, 0x56, 0x3d,
	0x61, 0xe4, 0x6a, 0xe1, 0x5c, 0xd6, 0xf6, 0xfe, 0x3d, 0xde, 0x41, 0xcc,
	0x07, 0xae, 0x63, 0x52, 0xbf, 0x53, 0x53, 0xf4, 0x2b, 0xe9, 0xc7, 0xfd,
	0xb6, 0xf7, 0x82, 0x5f, 0x85, 0xd2, 0x41, 0x18, 0xdb, 0x81, 0xb3, 0x04,
	0x1c, 0xc5, 0x1f, 0xa4, 0x80, 0x6f, 0x15, 0x20, 0xc9, 0xde, 0x0c, 0x88,
	0x0a, 0x1d, 0xd6, 0x66, 0x55, 0xe2, 0xfc, 0x48, 0xc9, 0x29, 0x26, 0x69,
	0xe0,
};

#define UNIQUE_ID_LEN		36	/* RFC 9562 UUID text form */

static CK_BBOOL ck_true = CK_TRUE;
static CK_BBOOL ck_false = CK_FALSE;

/* Find the objects matching a template; returns the count in *count */
static CK_RV find_all(CK_SESSION_HANDLE session, CK_ATTRIBUTE *attrs,
		      CK_ULONG attr_count, CK_OBJECT_HANDLE *objs,
		      CK_ULONG max, CK_ULONG *count)
{
	CK_RV rv = C_FindObjectsInit(session, attrs, attr_count);

	if (rv)
		return rv;
	rv = C_FindObjects(session, objs, max, count);
	if (rv) {
		C_FindObjectsFinal(session);
		return rv;
	}
	return C_FindObjectsFinal(session);
}

static CK_RV get_ulong(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
		       CK_ATTRIBUTE_TYPE type, CK_ULONG *val)
{
	CK_ATTRIBUTE a = { type, val, sizeof(*val) };

	return C_GetAttributeValue(session, obj, &a, 1);
}

static CK_RV get_bool(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
		      CK_ATTRIBUTE_TYPE type, CK_BBOOL *val)
{
	CK_ATTRIBUTE a = { type, val, sizeof(*val) };

	return C_GetAttributeValue(session, obj, &a, 1);
}

static CK_RV get_unique_id(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
			   char id[UNIQUE_ID_LEN + 1], CK_ULONG *len)
{
	CK_ATTRIBUTE a = { CKA_UNIQUE_ID, id, UNIQUE_ID_LEN };
	CK_RV rv = C_GetAttributeValue(session, obj, &a, 1);

	*len = a.ulValueLen;
	if (!rv && a.ulValueLen <= UNIQUE_ID_LEN)
		id[a.ulValueLen] = 0;
	return rv;
}

/* The token's CKO_PROFILE objects, found without login */
static void test_profile_objects(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_OBJECT_CLASS class = CKO_PROFILE;
	CK_ATTRIBUTE find[] = {
		{ CKA_CLASS, &class, sizeof(class) },
	};
	CK_ATTRIBUTE label = { CKA_LABEL, (void *)"x", 1 };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE objs[8] = { };
	CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
	char id[UNIQUE_ID_LEN + 1] = { };
	bool baseline = false;
	bool certs = false;
	CK_ULONG count = 0;
	CK_ULONG profile = 0;
	CK_ULONG len = 0;
	CK_BBOOL b = CK_FALSE;
	size_t i = 0;

	/* R/W, so that the refusals below are about the objects */
	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, 0,
						&session)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, find_all(session, find, ARRAY_SIZE(find),
					   objs, ARRAY_SIZE(objs), &count)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, count, >=, 2))
		goto out;

	for (i = 0; i < count; i++) {
		if (!ADBG_EXPECT_CK_OK(c, get_ulong(session, objs[i],
						    CKA_PROFILE_ID, &profile)))
			goto out;
		if (profile == CKP_BASELINE_PROVIDER)
			baseline = true;
		if (profile == CKP_PUBLIC_CERTIFICATES_TOKEN)
			certs = true;

		/* Public, read-only token objects with a unique ID */
		ADBG_EXPECT_CK_OK(c, get_bool(session, objs[i], CKA_TOKEN, &b));
		ADBG_EXPECT_TRUE(c, b);
		ADBG_EXPECT_CK_OK(c, get_bool(session, objs[i], CKA_PRIVATE,
					      &b));
		ADBG_EXPECT_TRUE(c, !b);
		ADBG_EXPECT_CK_OK(c, get_bool(session, objs[i], CKA_MODIFIABLE,
					      &b));
		ADBG_EXPECT_TRUE(c, !b);
		ADBG_EXPECT_CK_OK(c, get_bool(session, objs[i],
					      CKA_DESTROYABLE, &b));
		ADBG_EXPECT_TRUE(c, !b);
		ADBG_EXPECT_CK_OK(c, get_unique_id(session, objs[i], id,
						   &len));
		ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, UNIQUE_ID_LEN);
		/* Stable: a name-based (version 5) UUID, RFC 9562 variant */
		ADBG_EXPECT_COMPARE_SIGNED(c, id[14], ==, '5');
		ADBG_EXPECT_TRUE(c, strchr("89ab", id[19]) != NULL);
		Do_ADBG_Log("slot %lu profile %lu unique id %s",
			    (unsigned long)slot, (unsigned long)profile, id);

		ADBG_EXPECT_CK_RESULT(c, CKR_ACTION_PROHIBITED,
				      C_SetAttributeValue(session, objs[i],
							  &label, 1));
		ADBG_EXPECT_CK_RESULT(c, CKR_ACTION_PROHIBITED,
				      C_CopyObject(session, objs[i], NULL, 0,
						   &copy));
		ADBG_EXPECT_CK_RESULT(c, CKR_ACTION_PROHIBITED,
				      C_DestroyObject(session, objs[i]));
	}
	ADBG_EXPECT_TRUE(c, baseline);
	ADBG_EXPECT_TRUE(c, certs);
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
}

/* BL-M-1-32: library, slot and token information, token objects */
static void test_bl_m_1_32(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_ATTRIBUTE find[] = {
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_INFO slot_info = { };
	CK_TOKEN_INFO token_info = { };
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	CK_SLOT_ID slots[8] = { };
	CK_INFO info = { };
	CK_ULONG count = 0;

	if (!ADBG_EXPECT_CK_OK(c, C_GetInfo(&info)))
		return;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.cryptokiVersion.major, ==, 3);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.cryptokiVersion.minor, ==, 2);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags, ==, 0);

	count = 0;
	if (!ADBG_EXPECT_CK_OK(c, C_GetSlotList(CK_TRUE, NULL, &count)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, count, >=, 1))
		return;
	count = ARRAY_SIZE(slots);
	if (!ADBG_EXPECT_CK_OK(c, C_GetSlotList(CK_TRUE, slots, &count)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_GetSlotInfo(slot, &slot_info)) ||
	    !ADBG_EXPECT_CK_OK(c, C_GetTokenInfo(slot, &token_info)))
		return;
	ADBG_EXPECT_TRUE(c, (slot_info.flags & CKF_TOKEN_PRESENT) != 0);
	ADBG_EXPECT_TRUE(c, (token_info.flags & CKF_TOKEN_INITIALIZED) != 0);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION, NULL,
						0, &session)))
		return;
	/* At least one token object: the profile objects */
	if (ADBG_EXPECT_CK_OK(c, find_all(session, find, ARRAY_SIZE(find),
					  &obj, 1, &count)))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, count, ==, 1);
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
	ADBG_EXPECT_CK_OK(c, C_CloseAllSessions(slot));
}

/* EXT-M-1-32: login, mechanism list and information */
static void test_ext_m_1_32(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_ATTRIBUTE find[] = {
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_TYPE_PTR mechs = NULL;
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO mi = { };
	const CK_UTF8CHAR *pin = NULL;
	CK_ULONG pin_len = 0;
	CK_ULONG count = 0;
	bool sha512 = false;
	size_t i = 0;

	pin = test_token_user_pin;
	pin_len = sizeof(test_token_user_pin);

	if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismList(slot, NULL, &count)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, count, >, 0))
		return;
	mechs = calloc(count, sizeof(*mechs));
	if (!ADBG_EXPECT_NOT_NULL(c, mechs))
		return;
	if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismList(slot, mechs, &count)))
		goto out_free;
	for (i = 0; i < count; i++)
		if (mechs[i] == CKM_SHA512)
			sha512 = true;
	if (ADBG_EXPECT_TRUE(c, sha512) &&
	    ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_SHA512, &mi)))
		ADBG_EXPECT_TRUE(c, (mi.flags & CKF_DIGEST) != 0);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, 0,
						&session)))
		goto out_free;
	if (ADBG_EXPECT_CK_OK(c, C_Login(session, CKU_USER,
					 (CK_UTF8CHAR_PTR)pin, pin_len))) {
		if (ADBG_EXPECT_CK_OK(c, find_all(session, find,
						  ARRAY_SIZE(find), &obj, 1,
						  &count)))
			ADBG_EXPECT_COMPARE_UNSIGNED(c, count, ==, 1);
		ADBG_EXPECT_CK_OK(c, C_Logout(session));
	}
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_free:
	free(mechs);
}

/*
 * AUTH-M-1-32: find the RSA key pair "testrsa-pub" / "testrsa-pri", read
 * the public key, sign with CKM_SHA256_RSA_PKCS. The fixture key is
 * generated here.
 */
static void test_auth_m_1_32(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	static const uint8_t data[] = "AUTH-M-1-32 data to be signed";
	CK_MECHANISM gen = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
	CK_MECHANISM sign = { CKM_SHA256_RSA_PKCS, NULL, 0 };
	CK_ULONG bits = 2048;
	CK_BYTE exponent[] = { 0x01, 0x00, 0x01 };
	CK_OBJECT_CLASS pub_class = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY;
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
		{ CKA_LABEL, (void *)"testrsa-pub", 11 },
		{ CKA_ID, (void *)"\x01", 1 },
		{ CKA_VERIFY, &ck_true, sizeof(ck_true) },
		{ CKA_MODULUS_BITS, &bits, sizeof(bits) },
		{ CKA_PUBLIC_EXPONENT, exponent, sizeof(exponent) },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
		{ CKA_LABEL, (void *)"testrsa-pri", 11 },
		{ CKA_ID, (void *)"\x01", 1 },
		{ CKA_SIGN, &ck_true, sizeof(ck_true) },
		{ CKA_PRIVATE, &ck_true, sizeof(ck_true) },
	};
	CK_ATTRIBUTE find_pub[] = {
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
		{ CKA_LABEL, (void *)"testrsa-pub", 11 },
		{ CKA_CLASS, &pub_class, sizeof(pub_class) },
	};
	CK_ATTRIBUTE find_priv[] = {
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
		{ CKA_LABEL, (void *)"testrsa-pri", 11 },
		{ CKA_CLASS, &priv_class, sizeof(priv_class) },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	uint8_t modulus[1024] = { };
	uint8_t pubexp[1024] = { };
	CK_ATTRIBUTE get[] = {
		{ CKA_MODULUS, modulus, sizeof(modulus) },
		{ CKA_PUBLIC_EXPONENT, pubexp, sizeof(pubexp) },
	};
	uint8_t sig[512] = { };
	CK_ULONG sig_len = sizeof(sig);
	const CK_UTF8CHAR *pin = NULL;
	CK_ULONG pin_len = 0;
	CK_ULONG count = 0;

	pin = test_token_user_pin;
	pin_len = sizeof(test_token_user_pin);
	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, 0,
						&session)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, C_Login(session, CKU_USER,
					  (CK_UTF8CHAR_PTR)pin, pin_len)))
		goto out;
	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKeyPair(session, &gen, pub_tmpl,
						    ARRAY_SIZE(pub_tmpl),
						    priv_tmpl,
						    ARRAY_SIZE(priv_tmpl), &pub,
						    &priv)))
		goto logout;

	/* The trace from here */
	if (!ADBG_EXPECT_CK_OK(c, find_all(session, find_pub,
					   ARRAY_SIZE(find_pub), &obj, 1,
					   &count)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, count, ==, 1) ||
	    !ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, obj, get,
						      ARRAY_SIZE(get))))
		goto destroy;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, get[0].ulValueLen, ==, bits / 8);
	ADBG_EXPECT_BUFFER(c, exponent, sizeof(exponent), pubexp,
			   get[1].ulValueLen);

	if (!ADBG_EXPECT_CK_OK(c, find_all(session, find_priv,
					   ARRAY_SIZE(find_priv), &obj, 1,
					   &count)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, count, ==, 1) ||
	    !ADBG_EXPECT_CK_OK(c, C_SignInit(session, &sign, obj)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)data,
					 sizeof(data), sig, &sig_len)))
		goto destroy;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, bits / 8);

	/* The trace compares with a signature of its own key: verify */
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &sign, pub)))
		ADBG_EXPECT_CK_OK(c, C_Verify(session, (CK_BYTE_PTR)data,
					      sizeof(data), sig, sig_len));
destroy:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
logout:
	ADBG_EXPECT_CK_OK(c, C_Logout(session));
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
}

/*
 * CERT-M-1-32: a certificate on the token, found and read without login.
 * The trace comes from a token whose first object is labelled "Mozilla
 * Builtin Roots" (22 bytes there, with a NUL); here the certificate object
 * carries that label.
 */
static void test_cert_m_1_32(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	static const char label[] = "Mozilla Builtin Roots";
	CK_OBJECT_CLASS class = CKO_CERTIFICATE;
	CK_CERTIFICATE_TYPE type = CKC_X_509;
	CK_ATTRIBUTE cert_tmpl[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_CERTIFICATE_TYPE, &type, sizeof(type) },
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
		{ CKA_PRIVATE, &ck_false, sizeof(ck_false) },
		{ CKA_LABEL, (void *)label, sizeof(label) - 1 },
		{ CKA_SUBJECT, (void *)"", 0 },
		{ CKA_VALUE, (void *)cert_m_1_32_value,
			sizeof(cert_m_1_32_value) },
	};
	CK_ATTRIBUTE find[] = {
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
	};
	CK_SESSION_HANDLE rw = CK_INVALID_HANDLE;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE cert = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE objs[16] = { };
	char got_label[64] = { };
	static uint8_t value[1024];
	CK_ATTRIBUTE get_label = { CKA_LABEL, NULL, 0 };
	CK_ATTRIBUTE get_value = { CKA_VALUE, NULL, 0 };
	const CK_UTF8CHAR *pin = NULL;
	CK_ULONG pin_len = 0;
	CK_ULONG count = 0;
	bool found = false;
	size_t i = 0;

	/* Provision the certificate as the user */
	pin = test_token_user_pin;
	pin_len = sizeof(test_token_user_pin);
	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, 0, &rw)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, C_Login(rw, CKU_USER, (CK_UTF8CHAR_PTR)pin,
					  pin_len)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(rw, cert_tmpl,
						 ARRAY_SIZE(cert_tmpl),
						 &cert)))
		goto out_rw;
	ADBG_EXPECT_CK_OK(c, C_Logout(rw));

	/* The trace: no login */
	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION, NULL,
						0, &session)))
		goto destroy;
	if (!ADBG_EXPECT_CK_OK(c, find_all(session, find, ARRAY_SIZE(find),
					   objs, ARRAY_SIZE(objs), &count)))
		goto close;
	for (i = 0; i < count; i++) {
		get_label.pValue = NULL;
		get_label.ulValueLen = 0;
		if (!ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, objs[i],
							      &get_label, 1)))
			goto close;
		if (get_label.ulValueLen != sizeof(label) - 1)
			continue;
		get_label.pValue = got_label;
		if (!ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, objs[i],
							      &get_label, 1)))
			goto close;
		if (memcmp(got_label, label, sizeof(label) - 1))
			continue;
		found = true;

		get_value.pValue = NULL;
		get_value.ulValueLen = 0;
		if (!ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, objs[i],
							      &get_value, 1)) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, get_value.ulValueLen, ==,
						  sizeof(cert_m_1_32_value)))
			goto close;
		get_value.pValue = value;
		if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, objs[i],
							     &get_value, 1)))
			ADBG_EXPECT_BUFFER(c, cert_m_1_32_value,
					   sizeof(cert_m_1_32_value), value,
					   get_value.ulValueLen);
	}
	ADBG_EXPECT_TRUE(c, found);
close:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
destroy:
	if (ADBG_EXPECT_CK_OK(c, C_Login(rw, CKU_USER, (CK_UTF8CHAR_PTR)pin,
					 pin_len))) {
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(rw, cert));
		ADBG_EXPECT_CK_OK(c, C_Logout(rw));
	}
out_rw:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(rw));
}

/* Initialize the test token and its user PIN */
static CK_RV init_test_token(CK_SLOT_ID slot)
{
	CK_RV rv = init_test_token_pin_auth(slot);

	if (rv)
		return rv;

	return init_user_test_token_pin_auth(slot);
}

static void xtest_pkcs11_test_2000(ADBG_Case_t *c)
{
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c,
			init_lib_and_find_token_slot(&slot, PIN_AUTH)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, init_test_token(slot)))
		goto out;

	Do_ADBG_BeginSubCase(c, "CKO_PROFILE objects");
	test_profile_objects(c, slot);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "BL-M-1-32");
	test_bl_m_1_32(c, slot);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "EXT-M-1-32");
	test_ext_m_1_32(c, slot);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "AUTH-M-1-32");
	test_auth_m_1_32(c, slot);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "CERT-M-1-32");
	test_cert_m_1_32(c, slot);
	Do_ADBG_EndSubCase(c, NULL);
out:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 2000, xtest_pkcs11_test_2000,
		 "PKCS11: PKCS#11 v3.2 profile objects and test cases");

/* CKA_UNIQUE_ID (PKCS#11 v3.2 section 4.4.1) */
static void xtest_pkcs11_test_2001(ADBG_Case_t *c)
{
	CK_OBJECT_CLASS class = CKO_DATA;
	CK_ATTRIBUTE data_tmpl[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_TOKEN, &ck_false, sizeof(ck_false) },
		{ CKA_VALUE, (void *)"data", 4 },
	};
	CK_ATTRIBUTE token_tmpl[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
		{ CKA_VALUE, (void *)"data", 4 },
	};
	CK_ATTRIBUTE with_id[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_UNIQUE_ID, (void *)"0123", 4 },
	};
	CK_ATTRIBUTE set_id = { CKA_UNIQUE_ID, (void *)"0123", 4 };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj[3] = { };
	CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE found = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE bad = CK_INVALID_HANDLE;
	char id[4][UNIQUE_ID_LEN + 1] = { };
	CK_ATTRIBUTE find = { CKA_UNIQUE_ID, NULL, UNIQUE_ID_LEN };
	CK_SLOT_ID slot = 0;
	CK_ULONG count = 0;
	CK_ULONG len = 0;
	size_t i = 0;
	size_t j = 0;

	if (!ADBG_EXPECT_CK_OK(c,
			init_lib_and_find_token_slot(&slot, PIN_AUTH)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, init_test_token(slot)) ||
	    !ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, 0,
						&session)))
		goto out_lib;

	/* Each new object, session or token, gets its own identifier */
	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, data_tmpl,
						 ARRAY_SIZE(data_tmpl),
						 obj)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, data_tmpl,
						 ARRAY_SIZE(data_tmpl),
						 obj + 1)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, token_tmpl,
						 ARRAY_SIZE(token_tmpl),
						 obj + 2)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CopyObject(session, obj[0], NULL, 0,
					       &copy)))
		goto out;
	for (i = 0; i < 3; i++)
		if (!ADBG_EXPECT_CK_OK(c, get_unique_id(session, obj[i], id[i],
							&len)) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, UNIQUE_ID_LEN))
			goto out;
	if (!ADBG_EXPECT_CK_OK(c, get_unique_id(session, copy, id[3], &len)))
		goto out;
	for (i = 0; i < 4; i++)
		for (j = i + 1; j < 4; j++)
			ADBG_EXPECT_TRUE(c, strcmp(id[i], id[j]) != 0);

	/* Found by its identifier */
	find.pValue = id[2];
	if (ADBG_EXPECT_CK_OK(c, find_all(session, &find, 1, &found, 1,
					  &count)) &&
	    ADBG_EXPECT_COMPARE_UNSIGNED(c, count, ==, 1))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, found, ==, obj[2]);

	/* Read-only: not in a template, not changed */
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_READ_ONLY,
			      C_CreateObject(session, with_id,
					     ARRAY_SIZE(with_id), &bad));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_READ_ONLY,
			      C_SetAttributeValue(session, obj[0], &set_id, 1));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_READ_ONLY,
			      C_CopyObject(session, obj[0], &set_id, 1, &bad));
out:
	for (i = 0; i < 3; i++)
		if (obj[i])
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj[i]));
	if (copy)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, copy));
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 2001, xtest_pkcs11_test_2001,
		 "PKCS11: CKA_UNIQUE_ID");

/* C_LoginUser: no named users, so any user name is refused */
static void xtest_pkcs11_test_2002(ADBG_Case_t *c)
{
	static CK_UTF8CHAR user[] = "user";
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	const CK_UTF8CHAR *pin = NULL;
	CK_ULONG pin_len = 0;
	CK_SLOT_ID slot = 0;

	pin = test_token_user_pin;
	pin_len = sizeof(test_token_user_pin);
	if (!ADBG_EXPECT_CK_OK(c,
			init_lib_and_find_token_slot(&slot, PIN_AUTH)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, init_test_token(slot)) ||
	    !ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION, NULL,
						0, &session)))
		goto out;

	ADBG_EXPECT_CK_RESULT(c, CKR_PIN_INCORRECT,
			      C_LoginUser(session, CKU_USER,
					  (CK_UTF8CHAR_PTR)pin, pin_len, user,
					  sizeof(user) - 1));
	ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID,
			      C_LoginUser(session + 1000, CKU_USER,
					  (CK_UTF8CHAR_PTR)pin, pin_len, user,
					  sizeof(user) - 1));
	ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD,
			      C_LoginUser(session, CKU_USER, NULL, 4, user,
					  sizeof(user) - 1));
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 2002, xtest_pkcs11_test_2002,
		 "PKCS11: C_LoginUser without named users");
