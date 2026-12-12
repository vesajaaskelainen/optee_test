// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2018, Linaro Limited
 */

#include <assert.h>
#include <ck_debug.h>
#include <inttypes.h>
#ifdef OPENSSL_FOUND
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#endif
#include <pkcs11.h>
#include <pkcs11_optee.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <utee_defines.h>
#include <util.h>

#include "pkcs11_1000.h"
#include "pkcs11_helpers.h"
#include "xtest_test.h"
#include "xtest_helpers.h"
#include "xtest_uuid_helpers.h"

#include <regression_4000_data.h>

/* AES GCM tag size in bytes */
#define AES_GCM_TAG_SIZE 16

/*
 * Some PKCS#11 object resources used in the tests
 */
static const CK_BYTE cktest_aes128_key[16];

static const CK_BYTE cktest_aes128_iv[16];

static const CK_AES_CTR_PARAMS cktest_aes_ctr_params = {
	.ulCounterBits = 1,
};
static const CK_GCM_PARAMS cktest_aes_gcm_params = {
	.pIv = (CK_BYTE_PTR)cktest_aes128_iv,
	.ulIvLen = sizeof(cktest_aes128_iv),
	.ulTagBits = AES_GCM_TAG_SIZE * 8,
};
static CK_MECHANISM cktest_aes_ecb_mechanism = {
	CKM_AES_ECB,
	NULL, 0,
};
static CK_MECHANISM cktest_aes_cbc_mechanism = {
	CKM_AES_CBC,
	(CK_BYTE_PTR)cktest_aes128_iv, sizeof(cktest_aes128_iv),
};
static CK_MECHANISM cktest_aes_ctr_mechanism = {
	CKM_AES_CTR,
	(CK_BYTE_PTR)&cktest_aes_ctr_params, sizeof(cktest_aes_ctr_params),
};
static CK_MECHANISM cktest_aes_cts_mechanism = {
	CKM_AES_CTS,
	(CK_BYTE_PTR)cktest_aes128_iv, sizeof(cktest_aes128_iv),
};
static CK_MECHANISM cktest_aes_gcm_mechanism = {
	CKM_AES_GCM,
	(CK_BYTE_PTR)&cktest_aes_gcm_params, sizeof(cktest_aes_gcm_params),
};
static CK_MECHANISM cktest_aes_cmac_mechanism = {
	CKM_AES_CMAC, NULL, 0,
};
static CK_MECHANISM cktest_hmac_md5_mechanism = {
	CKM_MD5_HMAC, NULL, 0,
};
static CK_MECHANISM cktest_hmac_sha1_mechanism = {
	CKM_SHA_1_HMAC, NULL, 0,
};
static CK_MECHANISM cktest_hmac_sha224_mechanism = {
	CKM_SHA224_HMAC, NULL, 0,
};
static CK_MECHANISM cktest_hmac_sha256_mechanism = {
	CKM_SHA256_HMAC, NULL, 0,
};
static CK_MECHANISM cktest_hmac_sha384_mechanism = {
	CKM_SHA384_HMAC, NULL, 0,
};
static CK_MECHANISM cktest_hmac_sha512_mechanism = {
	CKM_SHA512_HMAC, NULL, 0,
};

static const CK_ULONG cktest_general_mechanism_hmac_len = 8;

static CK_MECHANISM cktest_aes_cmac_general_mechanism = {
	CKM_AES_CMAC_GENERAL,
	(CK_VOID_PTR)&cktest_general_mechanism_hmac_len,
	sizeof(CK_ULONG),
};
static CK_MECHANISM cktest_hmac_general_md5_mechanism = {
	CKM_MD5_HMAC_GENERAL,
	(CK_VOID_PTR)&cktest_general_mechanism_hmac_len,
	sizeof(CK_ULONG),
};
static CK_MECHANISM cktest_hmac_general_sha1_mechanism = {
	CKM_SHA_1_HMAC_GENERAL,
	(CK_VOID_PTR)&cktest_general_mechanism_hmac_len,
	sizeof(CK_ULONG),
};
static CK_MECHANISM cktest_hmac_general_sha224_mechanism = {
	CKM_SHA224_HMAC_GENERAL,
	(CK_VOID_PTR)&cktest_general_mechanism_hmac_len,
	sizeof(CK_ULONG),
};
static CK_MECHANISM cktest_hmac_general_sha256_mechanism = {
	CKM_SHA256_HMAC_GENERAL,
	(CK_VOID_PTR)&cktest_general_mechanism_hmac_len,
	sizeof(CK_ULONG),
};
static CK_MECHANISM cktest_hmac_general_sha384_mechanism = {
	CKM_SHA384_HMAC_GENERAL,
	(CK_VOID_PTR)&cktest_general_mechanism_hmac_len,
	sizeof(CK_ULONG),
};
static CK_MECHANISM cktest_hmac_general_sha512_mechanism = {
	CKM_SHA512_HMAC_GENERAL,
	(CK_VOID_PTR)&cktest_general_mechanism_hmac_len,
	sizeof(CK_ULONG),
};

static CK_MECHANISM cktest_gensecret_keygen_mechanism = {
	CKM_GENERIC_SECRET_KEY_GEN, NULL, 0,
};
static CK_MECHANISM cktest_aes_keygen_mechanism = {
	CKM_AES_KEY_GEN, NULL, 0,
};

static void xtest_pkcs11_test_1000(ADBG_Case_t *c)
{
	CK_RV rv;

	rv = C_Initialize(NULL);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_Finalize(NULL);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_Initialize(NULL);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_Initialize(NULL);
	ADBG_EXPECT_CK_RESULT(c, CKR_CRYPTOKI_ALREADY_INITIALIZED, rv);

	rv = C_Finalize(NULL);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = C_Finalize(NULL);
	ADBG_EXPECT_CK_RESULT(c, CKR_CRYPTOKI_NOT_INITIALIZED, rv);
}
ADBG_CASE_DEFINE(pkcs11, 1000, xtest_pkcs11_test_1000,
		 "Initialize and close Cryptoki library");

static void xtest_pkcs11_test_1001(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID_PTR slot_ids = NULL;
	CK_ULONG slot_count = 0;
	CK_ULONG present_slot_count = 0;
	CK_INFO lib_info = { };
	CK_SLOT_INFO slot_info = { };
	CK_TOKEN_INFO token_info = { };
	CK_FUNCTION_LIST_PTR ckfunc_list = NULL;
	size_t i = 0;
	CK_SLOT_ID max_slot_id = 0;
	CK_MECHANISM_TYPE_PTR mecha_types = NULL;
	CK_ULONG mecha_count = 0;
	CK_MECHANISM_INFO mecha_info = { };

	rv = C_Initialize(NULL);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	Do_ADBG_BeginSubCase(c, "Test C_GetFunctionList()");

	rv = C_GetFunctionList(&ckfunc_list);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_GetInfo) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_GetSlotList) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_GetSlotInfo) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_GetTokenInfo) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_GetMechanismList) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_GetMechanismInfo))
		goto out;

	Do_ADBG_EndSubCase(c, "Test C_GetFunctionList()");
	Do_ADBG_BeginSubCase(c, "Test C_GetInfo()");

	rv = C_GetInfo(&lib_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, "Test C_GetInfo()");
	Do_ADBG_BeginSubCase(c, "Test C_GetSlotList()");

	rv = C_GetSlotList(0, NULL, &slot_count);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, slot_count, !=, 0))
		goto out;

	if (slot_count > 1) {
		/* Ensure case non-NULL-buffer and zero-count is tested */
		CK_SLOT_ID id = 0;

		slot_count = 0;
		rv = C_GetSlotList(0, &id, &slot_count);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
			goto out;
	}

	rv = C_GetSlotList(1, NULL, &present_slot_count);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, slot_count, ==,
					  present_slot_count))
		goto out;

	slot_ids = calloc(slot_count, sizeof(*slot_ids));
	if (!ADBG_EXPECT_NOT_NULL(c, slot_ids))
		goto out;

	slot_count--;
	rv = C_GetSlotList(1, slot_ids, &slot_count);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
		goto out;

	rv = C_GetSlotList(1, slot_ids, &slot_count);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, "Test C_GetSlotList()");
	Do_ADBG_BeginSubCase(c, "Test C_Get{Slot|Token}Info()");

	for (i = 0; i < slot_count; i++) {
		CK_SLOT_ID slot = slot_ids[i];

		rv = C_GetSlotInfo(slot, &slot_info);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		rv = C_GetTokenInfo(slot, &token_info);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		/**
		 * OP-TEE's PKCS#11 implementaion always responds with
		 * CK_UNAVAILABLE_INFORMATION for fields:
		 *
		 * - ulMaxSessionCount
		 * - ulMaxRwSessionCount
		 *
		 * Verify that CK_UNAVAILABLE_INFORMATION is correctly
		 * translated (32 bit vs 64 bit difference).
		 *
		 * It reports the memory for objects as a fill level, the
		 * same for public and private objects (see test 1067).
		 */

		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
				token_info.ulMaxSessionCount, ==,
				CK_UNAVAILABLE_INFORMATION))
			goto out;
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
				token_info.ulMaxRwSessionCount, ==,
				CK_UNAVAILABLE_INFORMATION))
			goto out;
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
				token_info.ulTotalPublicMemory, !=,
				CK_UNAVAILABLE_INFORMATION) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c,
				token_info.ulFreePublicMemory, <=,
				token_info.ulTotalPublicMemory) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c,
				token_info.ulTotalPrivateMemory, ==,
				token_info.ulTotalPublicMemory) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c,
				token_info.ulFreePrivateMemory, ==,
				token_info.ulFreePublicMemory))
			goto out;

		if (max_slot_id < slot)
			max_slot_id = slot;
	}

	Do_ADBG_EndSubCase(c, "Test C_Get{Slot|Token}Info()");
	Do_ADBG_BeginSubCase(c, "Test C_GetMechanism{List|Info}()");

	for (i = 0; i < slot_count; i++) {
		CK_SLOT_ID slot = slot_ids[i];
		size_t j = 0;

		mecha_count = 0;
		rv = C_GetMechanismList(slot, NULL, &mecha_count);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		if (mecha_count == 0)
			continue;

		free(mecha_types);
		mecha_types = calloc(mecha_count, sizeof(*mecha_types));
		if (!ADBG_EXPECT_NOT_NULL(c, mecha_types))
			goto out;

		/* Test specific case: valid buffer reference with 0 count */
		mecha_count = 0;
		rv = C_GetMechanismList(slot, mecha_types, &mecha_count);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
			goto out;

		rv = C_GetMechanismList(slot, mecha_types, &mecha_count);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		for (j = 0; j < mecha_count; j++) {
			rv = C_GetMechanismInfo(slot, mecha_types[j],
						&mecha_info);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto out;
		}
	}

	Do_ADBG_EndSubCase(c, "Test C_GetMechanism{List|Info}()");
	Do_ADBG_BeginSubCase(c, "Test C_GetMechanismList() with larger result buffer");

	for (i = 0; i < slot_count; i++) {
		CK_SLOT_ID slot = slot_ids[i];
		CK_ULONG real_mecha_count = 0;
		CK_ULONG alloc_mecha_count = 0;
		uint8_t *data_ptr = NULL;
		size_t j = 0;

		rv = C_GetMechanismList(slot, NULL, &real_mecha_count);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		if (real_mecha_count == 0)
			continue;

		/* Allocate more memory for mechanisms than required */
		alloc_mecha_count = real_mecha_count + 16;
		mecha_count = alloc_mecha_count;

		free(mecha_types);
		mecha_types = calloc(mecha_count, sizeof(*mecha_types));
		if (!ADBG_EXPECT_NOT_NULL(c, mecha_types))
			goto out;
		memset(mecha_types, 0xCC,
		       alloc_mecha_count * sizeof(*mecha_types));

		rv = C_GetMechanismList(slot, mecha_types, &mecha_count);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, mecha_count, ==,
						  real_mecha_count))
			goto out;

		data_ptr = (uint8_t *)mecha_types;
		for (j = real_mecha_count * sizeof(*mecha_types);
		     j < alloc_mecha_count * sizeof(*mecha_types); j++)
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, data_ptr[j], ==,
							  0xCC))
				break;
	}

	Do_ADBG_EndSubCase(c, "Test C_GetMechanismList() with larger result buffer");
	Do_ADBG_BeginSubCase(c, "Test C_Get*Info() with invalid reference");

	rv = C_GetSlotInfo(max_slot_id + 1, &slot_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

	rv = C_GetTokenInfo(max_slot_id + 1, &token_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

	mecha_count = 1;
	if (!mecha_types)
		mecha_types = malloc(sizeof(*mecha_types));
	if (!ADBG_EXPECT_NOT_NULL(c, mecha_types))
		goto out;

	rv = C_GetMechanismList(max_slot_id + 1, mecha_types, &mecha_count);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

	rv = C_GetMechanismInfo(max_slot_id + 1, CKM_AES_KEY_GEN, &mecha_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

	rv = C_GetSlotInfo(ULONG_MAX, &slot_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

	rv = C_GetTokenInfo(ULONG_MAX, &token_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

	mecha_count = 1;
	rv = C_GetMechanismList(ULONG_MAX, mecha_types, &mecha_count);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

	rv = C_GetMechanismInfo(ULONG_MAX, CKM_AES_KEY_GEN, &mecha_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID, rv))
		goto out;

out:
	Do_ADBG_EndSubCase(c, NULL);
	free(slot_ids);
	free(mecha_types);

	rv = C_Finalize(NULL);
	ADBG_EXPECT_CK_OK(c, rv);
}
ADBG_CASE_DEFINE(pkcs11, 1001, xtest_pkcs11_test_1001,
		 "PKCS11: List PKCS#11 slots and get information from");

static void xtest_pkcs11_test_1002(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session[3] = { 0 };
	CK_FLAGS session_flags = 0;
	CK_SESSION_INFO session_info = { };
	CK_FUNCTION_LIST_PTR ckfunc_list = NULL;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_GetFunctionList(&ckfunc_list);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_OpenSession) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_CloseSession) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_CloseAllSessions) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_GetSessionInfo))
		goto bail;

	Do_ADBG_BeginSubCase(c, "Test C_OpenSession()/C_GetSessionInfo()");

	session_flags = CKF_RW_SESSION;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session[0]);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_PARALLEL_NOT_SUPPORTED, rv))
		goto bail;

	/* PKCS#11 v3.2: the token has no asynchronous sessions */
	session_flags = CKF_SERIAL_SESSION | CKF_ASYNC_SESSION;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session[0]);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_ASYNC_NOT_SUPPORTED, rv))
		goto bail;

	session_flags = CKF_SERIAL_SESSION;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session[0]);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	rv = C_GetSessionInfo(session[0], &session_info);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.slotID, ==, slot) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.flags, ==,
					  session_flags) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.state, ==,
					  CKS_RO_PUBLIC_SESSION) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.ulDeviceError, ==, 0))
		goto bail;

	session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session[1]);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	rv = C_GetSessionInfo(session[1], &session_info);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.slotID, ==, slot) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.flags, ==,
					  session_flags) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.state, ==,
					  CKS_RW_PUBLIC_SESSION) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.ulDeviceError, ==, 0))
		goto bail;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session[2]);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	rv = C_GetSessionInfo(session[2], &session_info);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.slotID, ==, slot) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.flags, ==,
					  session_flags) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.state, ==,
					  CKS_RW_PUBLIC_SESSION) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.ulDeviceError, ==, 0))
		goto bail;

	Do_ADBG_EndSubCase(c, "Test C_OpenSession()/C_GetSessionInfo()");
	Do_ADBG_BeginSubCase(c, "Test C_CloseSession()");

	/* Close 2 of them */
	rv = C_CloseSession(session[0]);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	rv = C_GetSessionInfo(session[0], &session_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv))
		goto bail;

	rv = C_GetSessionInfo(session[1], &session_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	rv = C_GetSessionInfo(session[2], &session_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	/* Close all remaining sessions, later calls should failed on session */
	rv = C_CloseAllSessions(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	rv = C_CloseSession(session[1]);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv))
		goto bail;

	rv = C_CloseSession(session[2]);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv))
		goto bail;

	rv = C_GetSessionInfo(session[1], &session_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv))
		goto bail;

	rv = C_GetSessionInfo(session[2], &session_info);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv))
		goto bail;

	/* Open a session, should be closed from library closure */
	rv = C_OpenSession(slot, session_flags, NULL, 0, &session[0]);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

bail:
	Do_ADBG_EndSubCase(c, NULL);
	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}
ADBG_CASE_DEFINE(pkcs11, 1002, xtest_pkcs11_test_1002,
		 "PKCS11: Open and close PKCS#11 sessions");

#ifdef OPENSSL_FOUND
/*
 * User PIN not yet set: C_Login() as user reports it, C_SetPIN() refuses
 * the old PIN, as no PIN can match one never set
 */
static CK_RV test_user_pin_not_initialized(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_RV rv = CKR_GENERAL_ERROR;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return rv;

	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_PIN_NOT_INITIALIZED, rv))
		goto out;

	rv = C_SetPIN(session, test_token_user_pin,
		      sizeof(test_token_user_pin), test_token_user_pin,
		      sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_PIN_INCORRECT, rv))
		goto out;

	rv = CKR_OK;
out:
	if (rv != CKR_OK)
		rv = CKR_GENERAL_ERROR;
	C_CloseSession(session);
	return rv;
}

static CK_RV test_already_initialized_token(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_TOKEN_INFO token_info = { };
	/* Same content as test_token_so_pin[] but 1 more byte */
	CK_UTF8CHAR pin1[] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
	/* Same content as test_token_so_pin[] but 1 different byte */
	CK_UTF8CHAR pin2[] = { '1', '2', '3', '4', '5', '5', '7', '8' };
	CK_FLAGS flags = 0;

	Do_ADBG_BeginSubCase(c, "C_InitToken() on initialized token");

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_InitToken(slot, test_token_so_pin,
			 sizeof(test_token_so_pin) - 1, test_token_label);
	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, rv, !=, CKR_OK))
		goto out;

	rv = C_InitToken(slot, pin1, sizeof(pin1), test_token_label);
	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, rv, !=, CKR_OK))
		goto out;

	rv = C_InitToken(slot, pin2, sizeof(pin2), test_token_label);
	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, rv, !=, CKR_OK))
		goto out;

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	flags = token_info.flags;

	/* Token should have set CKF_SO_PIN_COUNT_LOW to 1 */
	if (!ADBG_EXPECT_TRUE(c, !!(flags & CKF_SO_PIN_COUNT_LOW))) {
		rv = CKR_GENERAL_ERROR;
		goto out;
	}

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	flags = token_info.flags;

	/*
	 * Token should have reset CKF_SO_PIN_COUNT_LOW to 0.
	 * Other flags should show a sane initialized state.
	 */
	if (!ADBG_EXPECT_TRUE(c, !(flags & CKF_SO_PIN_COUNT_LOW)) ||
	    !ADBG_EXPECT_TRUE(c, !!(flags & CKF_TOKEN_INITIALIZED)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_ERROR_STATE)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_INITIALIZED))) {
		rv = CKR_GENERAL_ERROR;
		goto out;
	}

	rv = test_user_pin_not_initialized(c, slot);
	if (rv != CKR_OK)
		goto out;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	flags = token_info.flags;

	if (!ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_COUNT_LOW)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_FINAL_TRY)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_LOCKED)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_TO_BE_CHANGED)) ||
	    !ADBG_EXPECT_TRUE(c, !!(flags & CKF_USER_PIN_INITIALIZED)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_ERROR_STATE))) {
		rv = CKR_GENERAL_ERROR;
		goto out;
	}

out:
	Do_ADBG_EndSubCase(c, "C_InitToken() on initialized token");

	return rv;
}

static CK_UTF8CHAR test_acl_auth_token_label[] = "PKCS11 TA test token for ACL based authentication";

static CK_RV init_test_token_acl_auth(CK_SLOT_ID slot)
{
	return C_InitToken(slot, NULL, 0, test_acl_auth_token_label);
}

#define TEE_UUID_NS_NAME_SIZE  128
#define ACL_PIN_LEN  43

/*
 * TEE client UUID name space identifier
 * Client UUIDs are derived from this UUID (which is defined in the Linux
 * kernel) using the UUIDv5 scheme.
 */
static const char *client_uuid_linux_ns = "58ac9ca0-2086-4683-a1b8-ec4bc08e01b6";

static CK_RV init_user_test_token_acl_auth(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_RV rv = CKR_GENERAL_ERROR;
	TEEC_Result result = TEEC_ERROR_GENERIC;
	TEEC_UUID expected_client_uuid = { 0 };
	TEEC_UUID uuid_ns = { 0 };
	char uuid_name[TEE_UUID_NS_NAME_SIZE] = { 0 };
	char test_token_acl_auth_pin[ACL_PIN_LEN] = { 0 };
	char *client_id_s = NULL;
	int str_len = 0;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (rv)
		return rv;

	rv = C_Login(session, CKU_USER, NULL, 0);
	if (rv == CKR_OK) {
		C_Logout(session);
		C_CloseSession(session);
		return CKR_OK;
	}

	rv = C_Login(session, CKU_SO, NULL, 0);
	if (rv) {
		C_CloseSession(session);

		rv = init_test_token_acl_auth(slot);
		if (rv)
			return rv;

		rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
		if (rv)
			return rv;

		rv = C_Login(session, CKU_SO, NULL, 0);
		if (rv) {
			C_CloseSession(session);
			return rv;
		}
	}

	rv = CKR_GENERAL_ERROR;

	result = xtest_uuid_from_str(&uuid_ns, client_uuid_linux_ns);
	if (!ADBG_EXPECT_TEEC_SUCCESS(c, result))
		goto out;

	str_len = snprintf(uuid_name, sizeof(uuid_name), "gid=%x", getegid());
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, str_len, >=, 0))
		goto out;
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, str_len, <, (int)sizeof(uuid_name)))
		goto out;

	result = xtest_uuid_v5(&expected_client_uuid, &uuid_ns, uuid_name,
			       strlen(uuid_name));
	if (!ADBG_EXPECT_TEEC_SUCCESS(c, result))
		goto out;

	client_id_s = xtest_uuid_to_allocated_str(&expected_client_uuid);
	if (!ADBG_EXPECT_NOT_NULL(c, client_id_s)) {
		rv = CKR_HOST_MEMORY;
		goto out;
	}

	str_len = snprintf(test_token_acl_auth_pin, sizeof(test_token_acl_auth_pin), "group:%s", client_id_s);
	free(client_id_s);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, str_len, >=, 0))
		goto out;
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, str_len, <, (int)sizeof(test_token_acl_auth_pin)))
		goto out;

	rv = C_InitPIN(session, (CK_UTF8CHAR_PTR)test_token_acl_auth_pin,
		       (CK_ULONG)strlen(test_token_acl_auth_pin));
	ADBG_EXPECT_CK_OK(c, rv);

out:
	C_Logout(session);
	C_CloseSession(session);

	return rv;
}

static CK_RV test_uninitialized_token(ADBG_Case_t *c, CK_SLOT_ID slot, enum auth_type at)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_TOKEN_INFO token_info = { };
	CK_FLAGS flags = 0;

	Do_ADBG_BeginSubCase(c, "C_InitToken() on uninitialized token");

	if (at == PIN_AUTH)
		rv = init_test_token_pin_auth(slot);
	else /* ACL_AUTH */
		rv = init_test_token_acl_auth(slot);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	flags = token_info.flags;

	if (!ADBG_EXPECT_TRUE(c, !!(flags & CKF_TOKEN_INITIALIZED)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_ERROR_STATE)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_INITIALIZED))) {
		rv = CKR_GENERAL_ERROR;
		goto out;
	}

	if (at == PIN_AUTH)
		rv = init_user_test_token_pin_auth(slot);
	else /* ACL_AUTH */
		rv = init_user_test_token_acl_auth(c, slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	flags = token_info.flags;

	if (!ADBG_EXPECT_TRUE(c, !!(flags & CKF_TOKEN_INITIALIZED)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_COUNT_LOW)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_FINAL_TRY)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_LOCKED)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_USER_PIN_TO_BE_CHANGED)) ||
	    !ADBG_EXPECT_TRUE(c, !!(flags & CKF_USER_PIN_INITIALIZED)) ||
	    !ADBG_EXPECT_TRUE(c, !(flags & CKF_ERROR_STATE)))
		rv = CKR_GENERAL_ERROR;

out:
	Do_ADBG_EndSubCase(c, "C_InitToken() on uninitialized token");

	return rv;
}

static CK_RV test_login_logout_pin_auth(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_RV rv = CKR_GENERAL_ERROR;

	Do_ADBG_BeginSubCase(c, "Test C_Login()/C_Logout() with PIN based authentication");

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Logout: should fail as we did not log in yet */
	rv = C_Logout(session);
	ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv);

	/* Login/re-log/logout user */
	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	ADBG_EXPECT_CK_RESULT(c, CKR_USER_ALREADY_LOGGED_IN, rv);

	rv = C_Logout(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Login/re-log/logout security officer */
	rv = C_Login(session, CKU_SO, test_token_so_pin,
		     sizeof(test_token_so_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Login(session, CKU_SO, test_token_so_pin,
		     sizeof(test_token_so_pin));
	ADBG_EXPECT_CK_RESULT(c, CKR_USER_ALREADY_LOGGED_IN, rv);

	rv = C_Logout(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Login user then SO and reverse */
	rv = C_Login(session, CKU_SO, test_token_so_pin,
		     sizeof(test_token_so_pin));
	ADBG_EXPECT_CK_OK(c, rv);

	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	ADBG_EXPECT_CK_RESULT(c, CKR_USER_ANOTHER_ALREADY_LOGGED_IN, rv);

	rv = C_Logout(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	ADBG_EXPECT_CK_OK(c, rv);

	rv = C_Login(session, CKU_SO, test_token_so_pin,
		     sizeof(test_token_so_pin));
	ADBG_EXPECT_CK_RESULT(c, CKR_USER_ANOTHER_ALREADY_LOGGED_IN, rv);

	rv = C_Logout(session);
	ADBG_EXPECT_CK_OK(c, rv);

	/* Login context specifc, in an invalid case (need an operation) */
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, test_token_user_pin,
		     sizeof(test_token_user_pin));
	ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv);

	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);

out:
	Do_ADBG_EndSubCase(c, "Test C_Login()/C_Logout() with PIN based authentication");
	return rv;
}

static CK_RV test_set_pin(ADBG_Case_t *c, CK_SLOT_ID slot,
			  CK_USER_TYPE user_type)
{
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_UTF8CHAR some_pin[] = { '1', '2', '3', '3', '2', '1' };
	CK_UTF8CHAR_PTR old_pin = NULL;
	CK_USER_TYPE ut = user_type;
	size_t old_pin_sz = 0;
	CK_RV rv2 = CKR_OK;
	CK_RV rv = CKR_OK;

	Do_ADBG_BeginSubCase(c, "Test C_SetPIN() user_type %lu", user_type);

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (user_type == CKU_SO) {
		old_pin = (CK_UTF8CHAR_PTR)test_token_so_pin;
		old_pin_sz = sizeof(test_token_so_pin);
	} else {
		old_pin = (CK_UTF8CHAR_PTR)test_token_user_pin;
		old_pin_sz = sizeof(test_token_user_pin);
		ut = CKU_USER;
	}

	if (ut == user_type) {
		rv = C_Login(session, ut, old_pin, old_pin_sz);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out_session;
	}

	rv = C_SetPIN(session, old_pin, old_pin_sz, some_pin, sizeof(some_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv)) {
		if (ut == user_type)
			goto out_logout;
		else
			goto out_session;
	}

	if (ut == user_type) {
		rv = C_Logout(session);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out_session;
	}

	rv = C_Login(session, ut, some_pin, sizeof(some_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_session;

	rv = C_SetPIN(session, some_pin, sizeof(some_pin), old_pin, old_pin_sz);
	ADBG_EXPECT_CK_OK(c, rv);

out_logout:
	rv2 = C_Logout(session);
	if (!ADBG_EXPECT_CK_OK(c, rv2) && !rv)
		rv = rv2;
out_session:
	rv2 = C_CloseSession(session);
	if (!ADBG_EXPECT_CK_OK(c, rv2) && !rv)
		rv = rv2;
out:
	Do_ADBG_EndSubCase(c, "Test C_SetPIN() user_type %lu", user_type);

	return rv;
}
#endif /*OPENSSL_FOUND*/

static void xtest_pkcs11_test_1003(ADBG_Case_t *c)
{
#ifdef OPENSSL_FOUND
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_FUNCTION_LIST_PTR ckfunc_list = NULL;
	CK_SLOT_ID slot = 0;
	CK_TOKEN_INFO token_info = { };

	rv = C_GetFunctionList(&ckfunc_list);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_InitToken) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_InitPIN) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_SetPIN) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_Login) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_Logout))
		return;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Abort test if token is about to lock */
	if (!ADBG_EXPECT_TRUE(c, !(token_info.flags & CKF_SO_PIN_FINAL_TRY)))
		goto out;

	if (!(token_info.flags & CKF_TOKEN_INITIALIZED)) {
		rv = test_uninitialized_token(c, slot, PIN_AUTH);
		if (rv != CKR_OK)
			goto out;
	}

	rv = test_already_initialized_token(c, slot);
	if (rv != CKR_OK)
		goto out;

	rv = test_login_logout_pin_auth(c, slot);
	if (rv != CKR_OK)
		goto out;

	rv = test_set_pin(c, slot, CKU_USER);
	if (rv != CKR_OK)
		goto out;

	rv = test_set_pin(c, slot, CKU_SO);
	if (rv != CKR_OK)
		goto out;

	/*
	 * CKU_CONTEXT_SPECIFIC is anything not CKU_USER or CKU_SO in order
	 * to skip the initial login.
	 */
	test_set_pin(c, slot, CKU_CONTEXT_SPECIFIC);
out:
	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
#else /*!OPENSSL_FOUND*/
	UNUSED(c);
	/* xtest_uuid_v5() depends on OpenSSL */
	Do_ADBG_Log("OpenSSL not available, skipping test 1003");
#endif /*OPENSSL_FOUND*/
}
ADBG_CASE_DEFINE(pkcs11, 1003, xtest_pkcs11_test_1003,
		 "PKCS11: Login to PKCS#11 token with PIN based authentication");

static CK_ATTRIBUTE cktest_token_object[] = {
	{ CKA_DECRYPT,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	{ CKA_TOKEN,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	{ CKA_MODIFIABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	{ CKA_CLASS,	&(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
	{ CKA_VALUE,	(void *)cktest_aes128_key, sizeof(cktest_aes128_key) },
};

static const CK_BBOOL ck_true = CK_TRUE;
static const CK_BBOOL ck_false = CK_FALSE;
static const CK_OBJECT_CLASS secret_key_class = CKO_SECRET_KEY;
static const CK_KEY_TYPE aes_key_type = CKK_AES;

static CK_ATTRIBUTE cktest_session_object[] = {
	{ CKA_DECRYPT,	  (void *)&ck_true,         sizeof(CK_BBOOL) },
	{ CKA_TOKEN,	  (void *)&ck_false,        sizeof(CK_BBOOL) },
	{ CKA_MODIFIABLE, (void *)&ck_true,         sizeof(CK_BBOOL) },
	{ CKA_KEY_TYPE,	  (void *)&aes_key_type,    sizeof(CK_KEY_TYPE) },
	{ CKA_CLASS,	  (void *)&secret_key_class, sizeof(CK_OBJECT_CLASS) },
	{ CKA_VALUE,	  (void *)cktest_aes128_key, sizeof(cktest_aes128_key) },
};

/* Create session object and token object from a session */
static void test_create_destroy_single_object(ADBG_Case_t *c, bool persistent)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_hdl = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (persistent) {
		rv = C_CreateObject(session, cktest_token_object,
				    ARRAY_SIZE(cktest_token_object),
				    &obj_hdl);
	} else {
		rv = C_CreateObject(session, cktest_session_object,
				    ARRAY_SIZE(cktest_session_object),
				    &obj_hdl);
	}

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DestroyObject(session, obj_hdl);
	ADBG_EXPECT_CK_OK(c, rv);
out:
	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}

static void test_create_destroy_session_objects(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_hdl[512] = { 0 };
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(obj_hdl); n++)
		obj_hdl[n] = CK_INVALID_HANDLE;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	for (n = 0; n < ARRAY_SIZE(obj_hdl); n++) {
		rv = C_CreateObject(session, cktest_session_object,
				    ARRAY_SIZE(cktest_session_object),
				    obj_hdl + n);

		if (rv == CKR_DEVICE_MEMORY || rv == CKR_HOST_MEMORY ||
		    !ADBG_EXPECT_CK_OK(c, rv))
			break;
	}

	Do_ADBG_Log("    created object count: %zu", n);

	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CreateObject(session, cktest_session_object,
			    ARRAY_SIZE(cktest_session_object),
			    obj_hdl);

	ADBG_EXPECT_CK_OK(c, rv);

out:
	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}

/* Create session object and token object from a session */
static void test_create_objects_in_session(ADBG_Case_t *c, bool readwrite)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE token_obj_hld = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE session_obj_hld = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	if (readwrite)
		session_flags |= CKF_RW_SESSION;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CreateObject(session, cktest_token_object,
			    ARRAY_SIZE(cktest_token_object),
			    &token_obj_hld);

	if (readwrite) {
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
	} else {
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_READ_ONLY, rv))
			goto out;
	}

	rv = C_CreateObject(session, cktest_session_object,
			    ARRAY_SIZE(cktest_session_object),
			    &session_obj_hld);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_tobj;

	rv = C_DestroyObject(session, session_obj_hld);
	ADBG_EXPECT_CK_OK(c, rv);

out_tobj:
	if (readwrite) {
		rv = C_DestroyObject(session, token_obj_hld);
		ADBG_EXPECT_CK_OK(c, rv);
	}
out:
	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}

static void xtest_pkcs11_test_1004(ADBG_Case_t *c)
{
	Do_ADBG_BeginSubCase(c, "Create and destroy a volatile object");
	test_create_destroy_single_object(c, false /*!persistent*/);
	Do_ADBG_EndSubCase(c, "Create and destroy a volatile object");

	Do_ADBG_BeginSubCase(c, "Create and destroy a persistent object");
	test_create_destroy_single_object(c, true /*persistent*/);
	Do_ADBG_EndSubCase(c, "Create and destroy a persistent object");

	Do_ADBG_BeginSubCase(c, "Create and destroy many session objects");
	test_create_destroy_session_objects(c);
	Do_ADBG_EndSubCase(c, "Create and destroy many session objects");

	Do_ADBG_BeginSubCase(c, "Create objects in a read-only session");
	test_create_objects_in_session(c, false /*!readwrite*/);
	Do_ADBG_EndSubCase(c, "Create objects in a read-only session");

	Do_ADBG_BeginSubCase(c, "Create objects in a read/write session");
	test_create_objects_in_session(c, true /*readwrite*/);
	Do_ADBG_EndSubCase(c, "Create objects in a read/write session");
}
ADBG_CASE_DEFINE(pkcs11, 1004, xtest_pkcs11_test_1004,
		 "PKCS11: create/destroy PKCS#11 simple objects");

static const CK_MECHANISM_TYPE allowed_only_aes_ecb[] = {
	CKM_AES_ECB,
};
static const CK_MECHANISM_TYPE allowed_not_aes_ecb[] = {
	CKM_AES_CBC, CKM_AES_CBC_PAD, CKM_AES_CTR, CKM_AES_CTS,
	CKM_AES_GCM, CKM_AES_CCM,
};
static const CK_MECHANISM_TYPE allowed_only_aes_cbcnopad[] = {
	CKM_AES_CBC,
};
static const CK_MECHANISM_TYPE allowed_not_aes_cbcnopad[] = {
	CKM_AES_ECB, CKM_AES_CBC_PAD, CKM_AES_CTR, CKM_AES_CTS,
	CKM_AES_GCM, CKM_AES_CCM,
};
static const CK_MECHANISM_TYPE allowed_only_aes_ctr[] = {
	CKM_AES_CTR,
};
static const CK_MECHANISM_TYPE allowed_not_aes_ctr[] = {
	CKM_AES_ECB, CKM_AES_CBC, CKM_AES_CBC_PAD, CKM_AES_CTS,
	CKM_AES_GCM, CKM_AES_CCM,
};
static const CK_MECHANISM_TYPE allowed_only_aes_cts[] = {
	CKM_AES_CTS,
};
static const CK_MECHANISM_TYPE allowed_not_aes_cts[] = {
	CKM_AES_ECB, CKM_AES_CBC, CKM_AES_CBC_PAD, CKM_AES_CTR,
	CKM_AES_GCM, CKM_AES_CCM,
};
static const CK_MECHANISM_TYPE allowed_only_aes_gcm[] = {
	CKM_AES_GCM,
};
static const CK_MECHANISM_TYPE allowed_not_aes_gcm[] = {
	CKM_AES_ECB, CKM_AES_CBC, CKM_AES_CBC_PAD, CKM_AES_CTS,
	CKM_AES_CTR, CKM_AES_CCM,
};

#define CKTEST_AES_KEY \
	{ CKA_CLASS,	&(CK_OBJECT_CLASS){CKO_SECRET_KEY},	\
			sizeof(CK_OBJECT_CLASS) },		\
	{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){CKK_AES},		\
			sizeof(CK_KEY_TYPE) },			\
	{ CKA_VALUE,	(void *)cktest_aes128_key,		\
			sizeof(cktest_aes128_key) }

#define CKTEST_AES_ALLOWED_KEY(_allowed) \
	{ CKA_ALLOWED_MECHANISMS, (void *)_allowed, sizeof(_allowed), }

#define CK_KEY_ALLOWED_AES_TEST(_label, _allowed) \
	static CK_ATTRIBUTE _label[] = {				\
		CKTEST_AES_KEY,						\
		{ CKA_ENCRYPT,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) }, \
		{ CKA_DECRYPT,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) }, \
		CKTEST_AES_ALLOWED_KEY(_allowed),			\
	}

#define CK_KEY_ALLOWED_AES_ENC_TEST(_label, _allowed) \
	static CK_ATTRIBUTE _label[] = {				\
		CKTEST_AES_KEY,						\
		{ CKA_ENCRYPT,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) }, \
		CKTEST_AES_ALLOWED_KEY(_allowed),			\
	}
#define CK_KEY_ALLOWED_AES_DEC_TEST(_label, _allowed) \
	static CK_ATTRIBUTE _label[] = {				\
		CKTEST_AES_KEY,						\
		{ CKA_DECRYPT,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) }, \
		CKTEST_AES_ALLOWED_KEY(_allowed),			\
	}

CK_KEY_ALLOWED_AES_TEST(cktest_aes_only_ecb, allowed_only_aes_ecb);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_not_ecb, allowed_not_aes_ecb);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_only_cbcnopad, allowed_only_aes_cbcnopad);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_not_cbcnopad, allowed_not_aes_cbcnopad);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_only_cts, allowed_only_aes_cts);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_not_cts, allowed_not_aes_cts);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_only_ctr, allowed_only_aes_ctr);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_not_ctr, allowed_not_aes_ctr);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_only_gcm, allowed_only_aes_gcm);
CK_KEY_ALLOWED_AES_TEST(cktest_aes_not_gcm, allowed_not_aes_gcm);

struct cktest_allowed_test {
	CK_ATTRIBUTE_PTR attr_key;
	CK_ULONG attr_count;
	CK_MECHANISM_PTR mechanism;
};

#define CKTEST_KEY_MECHA(key, mecha) {	\
		.attr_key = key,		\
		.attr_count = ARRAY_SIZE(key),	\
		.mechanism = mecha,		\
	}

static const struct cktest_allowed_test cktest_allowed_valid[] = {
	CKTEST_KEY_MECHA(cktest_aes_only_ecb, &cktest_aes_ecb_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_only_cbcnopad, &cktest_aes_cbc_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_only_cts, &cktest_aes_cts_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_only_ctr, &cktest_aes_ctr_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_only_gcm, &cktest_aes_gcm_mechanism),
};

static const struct cktest_allowed_test cktest_allowed_invalid[] = {
	CKTEST_KEY_MECHA(cktest_aes_not_ecb, &cktest_aes_ecb_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_not_cbcnopad, &cktest_aes_cbc_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_not_cts, &cktest_aes_cts_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_not_ctr, &cktest_aes_ctr_mechanism),
	CKTEST_KEY_MECHA(cktest_aes_not_gcm, &cktest_aes_gcm_mechanism),
};

/* Create session object and token object from a session */
static CK_RV cipher_init_final(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				CK_ATTRIBUTE_PTR attr_key, CK_ULONG attr_count,
				CK_MECHANISM_PTR mechanism, uint32_t mode,
				CK_RV expected_rc)
{
	CK_RV rv2 = CKR_GENERAL_ERROR;
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_OBJECT_HANDLE object = CK_INVALID_HANDLE;

	switch (mode) {
	case TEE_MODE_ENCRYPT:
	case TEE_MODE_DECRYPT:
		break;
	default:
		ADBG_EXPECT_TRUE(c, false);
	}

	rv = C_CreateObject(session, attr_key, attr_count, &object);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return rv;

	if (mode == TEE_MODE_ENCRYPT)
		rv = C_EncryptInit(session, mechanism, object);
	if (mode == TEE_MODE_DECRYPT)
		rv = C_DecryptInit(session, mechanism, object);

	if (!ADBG_EXPECT_CK_RESULT(c, expected_rc, rv)) {
		rv = CKR_GENERAL_ERROR;
		goto out;
	}

	if (rv) {
		/*
		 * If we're here it was the expected error code above and
		 * we're supposed to return OK below.
		 */
		rv = CKR_OK;
	} else {
		if (mode == TEE_MODE_ENCRYPT)
			rv = C_EncryptFinal(session, NULL, NULL);
		if (mode == TEE_MODE_DECRYPT)
			rv = C_DecryptFinal(session, NULL, NULL);

		/*
		 * Check that return value is expected so that operation is
		 * released
		 */
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv)) {
			rv = CKR_GENERAL_ERROR;
			goto out;
		}

		rv = CKR_OK;
	}

out:
	rv2 = C_DestroyObject(session, object);
	ADBG_EXPECT_CK_OK(c, rv2);

	if (rv)
		return rv;
	else
		return rv2;
}

CK_KEY_ALLOWED_AES_ENC_TEST(cktest_aes_enc_only_cts, allowed_only_aes_cts);

CK_KEY_ALLOWED_AES_DEC_TEST(cktest_aes_dec_only_ctr, allowed_only_aes_ctr);

CK_KEY_ALLOWED_AES_ENC_TEST(cktest_aes_enc_only_gcm, allowed_only_aes_gcm);

static void xtest_pkcs11_test_1005(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION;
	size_t n = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	for (n = 0; n < ARRAY_SIZE(cktest_allowed_valid); n++) {

		Do_ADBG_BeginSubCase(c, "valid usage #%zu", n);

		rv = cipher_init_final(c, session,
					cktest_allowed_valid[n].attr_key,
					cktest_allowed_valid[n].attr_count,
					cktest_allowed_valid[n].mechanism,
					TEE_MODE_ENCRYPT,
					CKR_OK);

		ADBG_EXPECT_CK_OK(c, rv);

		Do_ADBG_EndSubCase(c, NULL);
		if (rv)
			goto out;

	}

	for (n = 0; n < ARRAY_SIZE(cktest_allowed_invalid); n++) {
		Do_ADBG_BeginSubCase(c, "invalid usage #%zu", n);

		rv = cipher_init_final(c, session,
					cktest_allowed_invalid[n].attr_key,
					cktest_allowed_invalid[n].attr_count,
					cktest_allowed_invalid[n].mechanism,
					TEE_MODE_ENCRYPT,
					CKR_KEY_FUNCTION_NOT_PERMITTED);

		ADBG_EXPECT_CK_OK(c, rv);

		Do_ADBG_EndSubCase(c, NULL);
		if (rv)
			goto out;

	}

out:
	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}
ADBG_CASE_DEFINE(pkcs11, 1005, xtest_pkcs11_test_1005,
		"PKCS11: Check ciphering with valid and invalid keys #1");

static void xtest_pkcs11_test_1006(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Encrypt only AES CTS key */
	rv = cipher_init_final(c, session,
				cktest_aes_enc_only_cts,
				ARRAY_SIZE(cktest_aes_enc_only_cts),
				&cktest_aes_cts_mechanism,
				TEE_MODE_ENCRYPT,
				CKR_OK);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = cipher_init_final(c, session,
				cktest_aes_enc_only_cts,
				ARRAY_SIZE(cktest_aes_enc_only_cts),
				&cktest_aes_cts_mechanism,
				TEE_MODE_DECRYPT,
				CKR_KEY_FUNCTION_NOT_PERMITTED);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Decrypt only AES CTR key */
	rv = cipher_init_final(c, session,
				cktest_aes_dec_only_ctr,
				ARRAY_SIZE(cktest_aes_dec_only_ctr),
				&cktest_aes_ctr_mechanism,
				TEE_MODE_ENCRYPT,
				CKR_KEY_FUNCTION_NOT_PERMITTED);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = cipher_init_final(c, session,
				cktest_aes_dec_only_ctr,
				ARRAY_SIZE(cktest_aes_dec_only_ctr),
				&cktest_aes_ctr_mechanism,
				TEE_MODE_ENCRYPT,
				CKR_KEY_FUNCTION_NOT_PERMITTED);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Encrypt only AES GCM key */
	rv = cipher_init_final(c, session,
				cktest_aes_enc_only_gcm,
				ARRAY_SIZE(cktest_aes_enc_only_gcm),
				&cktest_aes_gcm_mechanism,
				TEE_MODE_ENCRYPT,
				CKR_OK);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = cipher_init_final(c, session,
				cktest_aes_enc_only_gcm,
				ARRAY_SIZE(cktest_aes_enc_only_gcm),
				&cktest_aes_gcm_mechanism,
				TEE_MODE_DECRYPT,
				CKR_KEY_FUNCTION_NOT_PERMITTED);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

out:
	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}
ADBG_CASE_DEFINE(pkcs11, 1006, xtest_pkcs11_test_1006,
		"PKCS11: Check ciphering with valid and invalid keys #2");

static CK_RV open_cipher_session(ADBG_Case_t *c,
				 CK_SLOT_ID slot, CK_SESSION_HANDLE_PTR session,
				 CK_ATTRIBUTE_PTR attr_key, CK_ULONG attr_count,
				 CK_MECHANISM_PTR mechanism, uint32_t mode)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_OBJECT_HANDLE object = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION;

	switch (mode) {
	case TEE_MODE_ENCRYPT:
	case TEE_MODE_DECRYPT:
		break;
	default:
		ADBG_EXPECT_TRUE(c, false);
		return CKR_GENERAL_ERROR;
	}

	rv = C_OpenSession(slot, session_flags, NULL, 0, session);
	if (rv == CKR_DEVICE_MEMORY || rv == CKR_HOST_MEMORY)
		return rv;
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return rv;

	rv = C_CreateObject(*session, attr_key, attr_count, &object);
	if (rv == CKR_DEVICE_MEMORY || rv == CKR_HOST_MEMORY)
		return rv;
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return rv;

	if (mode == TEE_MODE_ENCRYPT)
		rv = C_EncryptInit(*session, mechanism, object);
	if (mode == TEE_MODE_DECRYPT)
		rv = C_DecryptInit(*session, mechanism, object);

	if (rv == CKR_DEVICE_MEMORY || rv == CKR_HOST_MEMORY)
		return rv;
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return CKR_GENERAL_ERROR;

	return rv;
}

/*
 * PKCS#11 v3.0: C_*Init() with a NULL mechanism and C_SessionCancel()
 * terminate the active operation; nothing happens for other operations.
 */
static void test_terminate_operation(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_MECHANISM mechanism = { CKM_SHA256, NULL, 0 };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_BYTE data[] = { 1, 2, 3 };
	CK_RV rv = CKR_GENERAL_ERROR;

	Do_ADBG_BeginSubCase(c, "Terminate an active operation");

	rv = C_OpenSession(slot, CKF_SERIAL_SESSION, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* NULL mechanism */
	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_EncryptInit(session, NULL, CK_INVALID_HANDLE);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_ACTIVE, rv))
		goto out;

	rv = C_DigestInit(session, NULL);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, sizeof(data));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	/* Nothing active: no effect */
	rv = C_SignInit(session, NULL, CK_INVALID_HANDLE);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* C_SessionCancel() */
	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SessionCancel(session, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SessionCancel(session, CKF_ENCRYPT | CKF_SIGN);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, sizeof(data));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SessionCancel(session, CKF_DIGEST | CKF_VERIFY);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, sizeof(data));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	/* Object search */
	rv = C_FindObjectsInit(session, NULL, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SessionCancel(session, CKF_FIND_OBJECTS);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_FindObjectsFinal(session);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	rv = C_SessionCancel(session, CKF_FIND_OBJECTS);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SessionCancel(CK_INVALID_HANDLE, CKF_DIGEST);
	ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv);
out:
	if (session != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1007(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE sessions[128];
	CK_SESSION_HANDLE session_saved = 0;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(sessions); n++)
		sessions[n] = CK_INVALID_HANDLE;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	for (n = 0; n < ARRAY_SIZE(sessions); n++) {

		rv = open_cipher_session(c, slot, &sessions[n],
					 cktest_allowed_valid[0].attr_key,
					 cktest_allowed_valid[0].attr_count,
					 cktest_allowed_valid[0].mechanism,
					 TEE_MODE_ENCRYPT);

		/* Failure due to memory allocation is not a error case */
		if (rv == CKR_DEVICE_MEMORY || rv == CKR_HOST_MEMORY)
			break;

		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
	}

	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, n, >, 0))
		goto out;

	Do_ADBG_Log("    created sessions count: %zu", n);

	/* Closing each session: all related resources shall be free */
	session_saved = sessions[n - 1];
	for (n = 0; n < ARRAY_SIZE(sessions); n++) {
		if (sessions[n] == CK_INVALID_HANDLE)
			continue;

		rv = C_CloseSession(sessions[n]);
		ADBG_EXPECT_CK_OK(c, rv);
		sessions[n] = CK_INVALID_HANDLE;
	}

	/* Closing session with out bound and invalid IDs (or negative ID) */
	rv = C_CloseSession(session_saved);
	ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv);
	rv = C_CloseSession(CK_INVALID_HANDLE);
	ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv);
	rv = C_CloseSession(~0);
	ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_HANDLE_INVALID, rv);

	/* Open and close another session */
	rv = open_cipher_session(c, slot, &sessions[0],
				 cktest_allowed_valid[0].attr_key,
				 cktest_allowed_valid[0].attr_count,
				 cktest_allowed_valid[0].mechanism,
				 TEE_MODE_ENCRYPT);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CloseSession(sessions[0]);
	ADBG_EXPECT_CK_OK(c, rv);
	sessions[0] = CK_INVALID_HANDLE;

	test_terminate_operation(c, slot);
out:
	for (n = 0; n < ARRAY_SIZE(sessions); n++) {
		if (sessions[n] == CK_INVALID_HANDLE)
			continue;

		rv = C_CloseSession(sessions[n]);
		ADBG_EXPECT_CK_OK(c, rv);
	}

	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}
ADBG_CASE_DEFINE(pkcs11, 1007, xtest_pkcs11_test_1007,
		"PKCS11: Check operations release at session closure");

#define CK_MAC_KEY_AES(_key_array) \
	{								\
		{ CKA_SIGN,	&(CK_BBOOL){CK_TRUE},			\
				sizeof(CK_BBOOL) },			\
		{ CKA_VERIFY,	&(CK_BBOOL){CK_TRUE},			\
				sizeof(CK_BBOOL) },			\
		{ CKA_CLASS,	&(CK_OBJECT_CLASS){CKO_SECRET_KEY},	\
				sizeof(CK_OBJECT_CLASS) },		\
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){CKK_AES},		\
				sizeof(CK_KEY_TYPE) },			\
		{ CKA_VALUE,	(void *)(_key_array),			\
				sizeof(_key_array) },			\
	}

static CK_ATTRIBUTE cktest_aes_cmac_key1[] =
	CK_MAC_KEY_AES(mac_cmac_vect1_key);

static CK_ATTRIBUTE cktest_aes_cmac_key2[] =
	CK_MAC_KEY_AES(mac_cmac_vect5_key);

static CK_ATTRIBUTE cktest_aes_cmac_key3[] =
	CK_MAC_KEY_AES(mac_cmac_vect9_key);

#define CK_MAC_KEY_HMAC(_type, _key_array) \
	{								\
		{ CKA_SIGN, 	&(CK_BBOOL){CK_TRUE},			\
				sizeof(CK_BBOOL) },			\
		{ CKA_VERIFY, 	&(CK_BBOOL){CK_TRUE},			\
				sizeof(CK_BBOOL) },			\
		{ CKA_CLASS,	&(CK_OBJECT_CLASS){CKO_SECRET_KEY},	\
				sizeof(CK_OBJECT_CLASS) },		\
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){_type},			\
				sizeof(CK_KEY_TYPE) },			\
		{ CKA_VALUE,	(void *)(_key_array),			\
				sizeof(_key_array) },			\
	}

static CK_ATTRIBUTE cktest_hmac_md5_key[] =
	CK_MAC_KEY_HMAC(CKK_MD5_HMAC, mac_data_md5_key1);

static CK_ATTRIBUTE cktest_hmac_sha1_key[] =
	CK_MAC_KEY_HMAC(CKK_SHA_1_HMAC, mac_data_sha1_key1);

static CK_ATTRIBUTE cktest_hmac_sha224_key[] =
	CK_MAC_KEY_HMAC(CKK_SHA224_HMAC, mac_data_sha224_key1);

static CK_ATTRIBUTE cktest_hmac_sha256_key1[] =
	CK_MAC_KEY_HMAC(CKK_SHA256_HMAC, mac_data_sha256_key1);

static CK_ATTRIBUTE cktest_hmac_sha256_key2[] =
	CK_MAC_KEY_HMAC(CKK_SHA256_HMAC, mac_data_sha256_key2);

static CK_ATTRIBUTE cktest_hmac_sha384_key[] =
	CK_MAC_KEY_HMAC(CKK_SHA384_HMAC, mac_data_sha384_key1);

static CK_ATTRIBUTE cktest_hmac_sha512_key[] =
	CK_MAC_KEY_HMAC(CKK_SHA512_HMAC, mac_data_sha512_key1);

struct mac_test {
	CK_ATTRIBUTE_PTR attr_key;
	CK_ULONG attr_count;
	CK_MECHANISM_PTR mechanism;
	size_t in_incr;
	const uint8_t *in;
	size_t in_len;
	const uint8_t *out;
	size_t out_len;
	bool multiple_incr;
};

#define CKTEST_MAC_TEST(key, mecha, input_incr, input, output, incr) {	\
		.attr_key = key,		\
		.attr_count = ARRAY_SIZE(key),	\
		.mechanism = mecha,		\
		.in_incr = input_incr,		\
		.in = input,				\
		.in_len = ARRAY_SIZE(input),		\
		.out = output,				\
		.out_len = ARRAY_SIZE(output),		\
		.multiple_incr = incr,			\
	}

#define CKTEST_CMAC_TEST(key, mecha, input_incr, input, output, incr) {	\
		.attr_key = key,		\
		.attr_count = ARRAY_SIZE(key),	\
		.mechanism = mecha,		\
		.in_incr = input_incr,		\
		.in = input,				\
		.in_len = 0,				\
		.out = output,				\
		.out_len = ARRAY_SIZE(output),		\
		.multiple_incr = incr,			\
	}

static const struct mac_test cktest_mac_cases[] = {
	CKTEST_CMAC_TEST(cktest_aes_cmac_key1, &cktest_aes_cmac_mechanism,
			 0, NULL, mac_cmac_vect1_out, false),
	CKTEST_CMAC_TEST(cktest_aes_cmac_key2, &cktest_aes_cmac_mechanism,
			 0, NULL, mac_cmac_vect5_out, false),
	CKTEST_CMAC_TEST(cktest_aes_cmac_key3, &cktest_aes_cmac_mechanism,
			 0, NULL, mac_cmac_vect9_out, false),
	CKTEST_MAC_TEST(cktest_hmac_md5_key, &cktest_hmac_md5_mechanism,
			4, mac_data_md5_in1, mac_data_md5_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha1_key, &cktest_hmac_sha1_mechanism,
			5, mac_data_sha1_in1, mac_data_sha1_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha224_key, &cktest_hmac_sha224_mechanism,
			8, mac_data_sha224_in1, mac_data_sha224_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha256_key1, &cktest_hmac_sha256_mechanism,
			1, mac_data_sha256_in1, mac_data_sha256_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha256_key2, &cktest_hmac_sha256_mechanism,
			7, mac_data_sha256_in2, mac_data_sha256_out2, false),
	CKTEST_MAC_TEST(cktest_hmac_sha384_key, &cktest_hmac_sha384_mechanism,
			11, mac_data_sha384_in1, mac_data_sha384_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha512_key, &cktest_hmac_sha512_mechanism,
			13, mac_data_sha512_in1, mac_data_sha512_out1, false),
	CKTEST_CMAC_TEST(cktest_aes_cmac_key1,
			 &cktest_aes_cmac_general_mechanism, 0, NULL,
			 mac_cmac_vect1_out, false),
	CKTEST_CMAC_TEST(cktest_aes_cmac_key2,
			 &cktest_aes_cmac_general_mechanism, 0, NULL,
			 mac_cmac_vect5_out, false),
	CKTEST_CMAC_TEST(cktest_aes_cmac_key3,
			 &cktest_aes_cmac_general_mechanism, 0, NULL,
			 mac_cmac_vect9_out, false),
	CKTEST_MAC_TEST(cktest_hmac_md5_key,
			&cktest_hmac_general_md5_mechanism, 4,
			mac_data_md5_in1, mac_data_md5_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha1_key,
			&cktest_hmac_general_sha1_mechanism, 5,
			mac_data_sha1_in1, mac_data_sha1_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha224_key,
			&cktest_hmac_general_sha224_mechanism, 8,
			mac_data_sha224_in1, mac_data_sha224_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha256_key1,
			&cktest_hmac_general_sha256_mechanism, 1,
			mac_data_sha256_in1, mac_data_sha256_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha256_key2,
			&cktest_hmac_general_sha256_mechanism, 7,
			mac_data_sha256_in2, mac_data_sha256_out2, false),
	CKTEST_MAC_TEST(cktest_hmac_sha384_key,
			&cktest_hmac_general_sha384_mechanism, 11,
			mac_data_sha384_in1, mac_data_sha384_out1, false),
	CKTEST_MAC_TEST(cktest_hmac_sha512_key,
			&cktest_hmac_general_sha512_mechanism, 13,
			mac_data_sha512_in1, mac_data_sha512_out1, false),
};

/*
 * The token offers the MD5 mechanisms only with the legacy algorithms
 * (CFG_PKCS11_TA_LEGACY_CRYPTO): skip their cases when it does not.
 */
static bool cktest_skip_md5(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE type)
{
	CK_SESSION_INFO session_info = { };
	CK_MECHANISM_INFO info = { };

	switch (type) {
	case CKM_MD5:
	case CKM_MD5_HMAC:
	case CKM_MD5_HMAC_GENERAL:
	case CKM_MD5_RSA_PKCS:
		break;
	default:
		return false;
	}

	if (C_GetSessionInfo(session, &session_info) != CKR_OK ||
	    C_GetMechanismInfo(session_info.slotID, type, &info) !=
	    CKR_MECHANISM_INVALID)
		return false;

	Do_ADBG_Log("%s not offered by the token: skip", ckm2str(type));
	return true;
}

static bool ckm_is_hmac_general(struct mac_test const *test)
{
	switch (test->mechanism->mechanism) {
	case CKM_AES_CMAC_GENERAL:
	case CKM_MD5_HMAC_GENERAL:
	case CKM_SHA_1_HMAC_GENERAL:
	case CKM_SHA224_HMAC_GENERAL:
	case CKM_SHA256_HMAC_GENERAL:
	case CKM_SHA384_HMAC_GENERAL:
	case CKM_SHA512_HMAC_GENERAL:
		return true;
	default:
		return false;
	}
}

static size_t get_mac_test_len(struct mac_test const *test)
{
	if (ckm_is_hmac_general(test))
		return (size_t)cktest_general_mechanism_hmac_len;

	return test->out_len;
}

static void xtest_pkcs11_test_1008(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION;
	CK_OBJECT_HANDLE key_handle = CK_INVALID_HANDLE;
	uint8_t out[512] = { 0 };
	CK_ULONG out_size = 0;
	struct mac_test const *test = NULL;
	size_t n = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_close_lib;

	for (n = 0; n < ARRAY_SIZE(cktest_mac_cases); n++) {

		test = &cktest_mac_cases[n];
		if (cktest_skip_md5(session, test->mechanism->mechanism))
			continue;

		Do_ADBG_BeginSubCase(c, "Sign case %zu algo (%s)", n,
				     ckm2str(test->mechanism->mechanism));

		rv = C_CreateObject(session, test->attr_key, test->attr_count,
				    &key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err;

		/* Test signature in 1 step */
		if (test->in != NULL) {
			rv = C_SignInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Pass input buffer of size 0 */
			rv = C_SignUpdate(session,
					  (void *)test->in, 0);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_SignUpdate(session,
					  (void *)test->in, test->in_len);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Test too short buffer case */
			out_size = 1;
			rv = C_SignFinal(session, out, &out_size);
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
				goto err_destr_obj;

			/*
			 * Test NULL buffer case with size as 0
			 * to get the out_size
			 */
			out_size = 0;
			rv = C_SignFinal(session, NULL, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/*
			 * Test NULL buffer case with size as non-zero
			 * to get the out_size
			 */
			out_size = 42;
			rv = C_SignFinal(session, NULL, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Get to full output */
			memset(out, 0, out_size);
			rv = C_SignFinal(session, out, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			(void)ADBG_EXPECT_BUFFER(c, test->out,
						 get_mac_test_len(test),
						 out, out_size);
		}

		/* Test 2 step update signature */
		rv = C_SignInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		if (test->in != NULL) {
			rv = C_SignUpdate(session,
					  (void *)test->in, test->in_incr);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_SignUpdate(session,
					  (void *)(test->in + test->in_incr),
					  test->in_len - test->in_incr);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
		}

		out_size = sizeof(out);
		memset(out, 0, sizeof(out));

		rv = C_SignFinal(session, out, &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		(void)ADBG_EXPECT_BUFFER(c, test->out,
					 get_mac_test_len(test), out,
					 out_size);

		/* Test 3 signature in one shot */
		if (test->in != NULL) {
			rv = C_SignInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Test too short buffer case */
			out_size = 1;
			rv = C_Sign(session,(void *)test->in, test->in_len,
				    out, &out_size);
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
				goto err_destr_obj;

			/*
			 * Test NULL buffer case with size as 0
			 * to get the out_size
			 */
			out_size = 0;
			rv = C_Sign(session, (void *)test->in, test->in_len,
				    NULL, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/*
			 * Test NULL buffer case with size as non-zero
			 * to get the out_size
			 */
			out_size = 42;
			rv = C_Sign(session, (void *)test->in, test->in_len,
				    NULL, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Get to full output */
			memset(out, 0, out_size);
			rv = C_Sign(session,(void *)test->in, test->in_len,
				    out, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			(void)ADBG_EXPECT_BUFFER(c, test->out,
						 get_mac_test_len(test),
						 out, out_size);
		}

		rv = C_DestroyObject(session, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err;

		Do_ADBG_EndSubCase(c, NULL);
	}
	goto out;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
err:
	Do_ADBG_EndSubCase(c, NULL);
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
err_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1008, xtest_pkcs11_test_1008,
		 "PKCS11: Check Compliance of C_Sign - HMAC algorithms");

static void xtest_pkcs11_test_1009(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION;
	CK_OBJECT_HANDLE key_handle = CK_INVALID_HANDLE;
	struct mac_test const *test = NULL;
	size_t n = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_close_lib;

	for (n = 0; n < ARRAY_SIZE(cktest_mac_cases); n++) {

		test = &cktest_mac_cases[n];
		if (cktest_skip_md5(session, test->mechanism->mechanism))
			continue;

		Do_ADBG_BeginSubCase(c, "Verify case %zu algo (%s)", n,
				     ckm2str(test->mechanism->mechanism));

		rv = C_CreateObject(session, test->attr_key, test->attr_count,
				    &key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err;

		/* Test Verification in 1 step */
		if (test->in != NULL) {
			rv = C_VerifyInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Pass input buffer with size 0 - No affect */
			rv = C_VerifyUpdate(session, (void *)test->in, 0);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_VerifyUpdate(session, (void *)test->in,
					    test->in_len);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_VerifyFinal(session,
					   (void *)test->out,
					   get_mac_test_len(test));
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

		}

		/* Test 2 step update verification*/
		rv = C_VerifyInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		if (test->in != NULL) {
			rv = C_VerifyUpdate(session,
					    (void *)test->in, test->in_incr);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_VerifyUpdate(session,
					    (void *)(test->in + test->in_incr),
					    test->in_len - test->in_incr);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
		}

		rv = C_VerifyFinal(session, (void *)test->out,
				   get_mac_test_len(test));
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		/* Error as Operation has already completed */
		rv = C_Verify(session,
			      (void *)test->in, test->in_len,
			      (void *)test->out, get_mac_test_len(test));
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED,
					   rv))
			goto err_destr_obj;

		/* Test 3 verification in one shot */
		if (test->in != NULL) {
			rv = C_VerifyInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_Verify(session,
				      (void *)test->in, test->in_len,
				      (void *)test->out,
				      get_mac_test_len(test));
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Try calling Verify again */
			rv = C_Verify(session,
				      (void *)test->in, test->in_len,
				      (void *)test->out,
				      get_mac_test_len(test));
			if (!ADBG_EXPECT_CK_RESULT(c,
						  CKR_OPERATION_NOT_INITIALIZED,
						  rv))
				goto err_destr_obj;
		}

		/*
		 * Test 4 verification
		 * Error - Signature Length Range with C_VerifyFinal
		 */
		if (test->in != NULL) {
			rv = C_VerifyInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_VerifyUpdate(session, (void *)test->in,
					    test->in_len);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_VerifyFinal(session, (void *)test->out, 3);
			if (!ADBG_EXPECT_CK_RESULT(c,
						   ckm_is_hmac_general(test) ?
						   CKR_OK :
						   CKR_SIGNATURE_LEN_RANGE,
						   rv))
				goto err_destr_obj;
		}

		/*
		 * Test 5 verification
		 * Error - Signature Length Range with C_Verify
		 */
		if (test->in != NULL) {
			rv = C_VerifyInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_Verify(session,
				      (void *)test->in, test->in_len,
				      (void *)test->out, 0);
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_LEN_RANGE,
						   rv))
				goto err_destr_obj;

			rv = C_VerifyInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_Verify(session,
				      (void *)test->in, test->in_len,
				      (void *)test->out,
				      TEE_MAX_HASH_SIZE + 1);
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_LEN_RANGE,
						   rv))
				goto err_destr_obj;
		}

		/* Test 6 verification - Invalid Operation sequence */
		if (test->in != NULL) {
			rv = C_VerifyInit(session, test->mechanism, key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			rv = C_Verify(session,
				      (void *)test->in, test->in_len,
				      (void *)test->out,
				      get_mac_test_len(test));
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Init session has already terminated with C_Verify */
			rv = C_VerifyUpdate(session, (void *)test->in,
					    test->in_len);
			if (!ADBG_EXPECT_CK_RESULT(c,
						  CKR_OPERATION_NOT_INITIALIZED,
						  rv))
				goto err_destr_obj;
		}

		rv = C_DestroyObject(session, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err;

		Do_ADBG_EndSubCase(c, NULL);
	}
	goto out;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
err:
	Do_ADBG_EndSubCase(c, NULL);
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
err_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1009, xtest_pkcs11_test_1009,
		 "PKCS11: Check Compliance of C_Verify - HMAC Algorithms");

/* Bad key type */
static CK_ATTRIBUTE cktest_generate_gensecret_object_error1[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
	{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
};

/* Missing VALUE_LEN */
static CK_ATTRIBUTE cktest_generate_gensecret_object_error2[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_GENERIC_SECRET},
						sizeof(CK_KEY_TYPE) },
};

/* Bad object class */
static CK_ATTRIBUTE cktest_generate_gensecret_object_error3[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_DATA}, sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_GENERIC_SECRET},
						sizeof(CK_KEY_TYPE) },
	{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
};

/* Invalid template with CKA_LOCAL */
static CK_ATTRIBUTE cktest_generate_gensecret_object_error4[] = {
	{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
	{ CKA_LOCAL, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
};

/* Valid template to generate a generic secret */
static CK_ATTRIBUTE cktest_generate_gensecret_object_valid1[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_GENERIC_SECRET},
						sizeof(CK_KEY_TYPE) },
	{ CKA_SIGN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	{ CKA_VERIFY, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
};

/* Valid template to generate a generic secret with only VALUE_LEN */
static CK_ATTRIBUTE cktest_generate_gensecret_object_valid2[] = {
	{ CKA_VALUE_LEN, &(CK_ULONG){32}, sizeof(CK_ULONG) },
	{ CKA_SIGN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
};


/* Valid template to generate an all AES purpose key */
static CK_ATTRIBUTE cktest_generate_aes_object[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
	{ CKA_ENCRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	{ CKA_DECRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
};

static void xtest_pkcs11_test_1010(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE key_handle = CK_INVALID_HANDLE;
	struct mac_test test_sign = CKTEST_MAC_TEST(cktest_hmac_sha256_key1,
						    &cktest_hmac_sha256_mechanism,
						    1, mac_data_sha256_in1,
						    mac_data_sha256_out1, false);
	uint8_t out[512] = { 0 };
	CK_ULONG out_len = 512;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/*
	 * Generate Generic Secret key using invalid templates
	 */
	Do_ADBG_BeginSubCase(c, "Generate Secret Key with Invalid Templates");

	/* NULL Template with !null template length */
	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism, NULL,
			   3, &key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto err;

	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   cktest_generate_gensecret_object_error1,
			   ARRAY_SIZE(cktest_generate_gensecret_object_error1),
			   &key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT, rv))
		goto err;

	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   cktest_generate_gensecret_object_error2,
			   ARRAY_SIZE(cktest_generate_gensecret_object_error2),
			   &key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE, rv))
		goto err;

	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   cktest_generate_gensecret_object_error3,
			   ARRAY_SIZE(cktest_generate_gensecret_object_error3),
			   &key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT, rv))
		goto err;

	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   cktest_generate_gensecret_object_error4,
			   ARRAY_SIZE(cktest_generate_gensecret_object_error4),
			   &key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Generate a Generic Secret object.
	 * Try to encrypt with, it should fail...
	 */
	Do_ADBG_BeginSubCase(c, "Generate Generic Secret Key - Try Encrypting");

	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   cktest_generate_gensecret_object_valid1,
			   ARRAY_SIZE(cktest_generate_gensecret_object_valid1),
			   &key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	rv = C_EncryptInit(session, &cktest_aes_cbc_mechanism, key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_FUNCTION_NOT_PERMITTED, rv))
		goto err_destr_obj;

	rv = C_DestroyObject(session, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Generate a Generic Secret object.
	 * Try to sign with it, it should pass...
	 */
	Do_ADBG_BeginSubCase(c, "Generate Generic Secret Key - Try Signing");
	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   cktest_generate_gensecret_object_valid2,
			   ARRAY_SIZE(cktest_generate_gensecret_object_valid2),
			   &key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	rv = C_SignInit(session, test_sign.mechanism, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_Sign(session, (void *)test_sign.in, test_sign.in_len,
		    (void *)out, &out_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_DestroyObject(session, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Generate a 128 bit AES Secret Key.
	 * Try to encrypt with, it should pass...
	 */
	Do_ADBG_BeginSubCase(c, "Generate AES Key - Try Encrypting");

	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   cktest_generate_aes_object,
			   ARRAY_SIZE(cktest_generate_aes_object),
			   &key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	rv = C_EncryptInit(session, &cktest_aes_cbc_mechanism, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_EncryptFinal(session, NULL, NULL);
	/* Only check that the operation is no more active */
	if (!ADBG_EXPECT_TRUE(c, rv != CKR_BUFFER_TOO_SMALL))
		goto err;

	rv = C_DestroyObject(session, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	goto out;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
err:
	Do_ADBG_EndSubCase(c, NULL);
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1010, xtest_pkcs11_test_1010,
		 "PKCS11: Key Generation");

static CK_RV create_data_object(CK_SESSION_HANDLE session,
				CK_OBJECT_HANDLE *obj_handle,
				CK_BBOOL token, CK_BBOOL private,
				const char *label)
{
	CK_OBJECT_CLASS class = CKO_DATA;
	CK_ATTRIBUTE object_template[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_TOKEN, &token, sizeof(token) },
		{ CKA_PRIVATE, &private, sizeof(private) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
	};

	return C_CreateObject(session, object_template,
			      ARRAY_SIZE(object_template), obj_handle);
}

static CK_RV test_find_objects(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       CK_ATTRIBUTE_PTR find_template,
			       CK_ULONG attr_count,
			       CK_OBJECT_HANDLE_PTR obj_found,
			       CK_ULONG obj_count,
			       CK_ULONG expected_cnt)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_RV rv2 = CKR_GENERAL_ERROR;
	CK_ULONG hdl_count = 0;

	rv = C_FindObjectsInit(session, find_template, attr_count);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return rv;

	rv2 = C_FindObjects(session, obj_found, obj_count, &hdl_count);
	if (ADBG_EXPECT_CK_OK(c, rv2)) {
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, hdl_count, ==,
						  expected_cnt))
			rv2 = CKR_GENERAL_ERROR;
	}

	rv = C_FindObjectsFinal(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return rv;

	return rv2;
}

/* Number of CKO_PROFILE objects the token presents (PKCS#11 v3.2) */
static CK_ULONG count_profile_objects(CK_SESSION_HANDLE session)
{
	CK_OBJECT_CLASS class = CKO_PROFILE;
	CK_ATTRIBUTE find[] = {
		{ CKA_CLASS, &class, sizeof(class) },
	};
	CK_OBJECT_HANDLE objs[16] = { };
	CK_ULONG count = 0;

	if (C_FindObjectsInit(session, find, ARRAY_SIZE(find)))
		return 0;
	if (C_FindObjects(session, objs, ARRAY_SIZE(objs), &count))
		count = 0;
	C_FindObjectsFinal(session);
	return count;
}

static void destroy_persistent_objects(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	uint32_t rv = CKR_GENERAL_ERROR;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE obj_hdl = CK_INVALID_HANDLE;
	CK_ULONG count = 1;
	CK_ATTRIBUTE cktest_find_all_token_objs[] = {
		{ CKA_TOKEN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};
	CK_BBOOL destroyable_val = CK_FALSE;
	CK_ATTRIBUTE destroyable = {
		CKA_DESTROYABLE, &destroyable_val, sizeof(destroyable_val)
	};

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	/* Login to destroy private objects */
	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	rv = C_FindObjectsInit(session, cktest_find_all_token_objs,
			       ARRAY_SIZE(cktest_find_all_token_objs));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto bail;

	while (1) {
		rv = C_FindObjects(session, &obj_hdl, 1, &count);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto bail;
		if (!count)
			break;

		/* Skip read-only objects such as the CKO_PROFILE ones */
		rv = C_GetAttributeValue(session, obj_hdl, &destroyable, 1);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto bail;
		if (!destroyable_val)
			continue;

		rv = C_DestroyObject(session, obj_hdl);
		ADBG_EXPECT_CK_OK(c, rv);
	}

	rv = C_FindObjectsFinal(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = C_Logout(session);
	ADBG_EXPECT_CK_OK(c, rv);

bail:
	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);
}

/*
 * A released object handle is not given out again: after C_DestroyObject()
 * and for token private objects after C_Logout(), the former handle stays
 * invalid and the object found again gets a new handle.
 */
static void test_handles_not_reused(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE first = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE second = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE found = CK_INVALID_HANDLE;
	const char *label = "Handle reuse";
	CK_ATTRIBUTE find_template[] = {
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
	};
	CK_BBOOL token = CK_FALSE;
	CK_ATTRIBUTE get_template[] = {
		{ CKA_TOKEN, &token, sizeof(token) },
	};
	bool logged_in = false;
	CK_RV rv = CKR_GENERAL_ERROR;

	Do_ADBG_BeginSubCase(c, "Released object handles are not reused");

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Destroyed session object */
	rv = create_data_object(session, &first, CK_FALSE, CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DestroyObject(session, first);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = create_data_object(session, &second, CK_FALSE, CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, second, !=, first);

	rv = C_GetAttributeValue(session, first, get_template,
				 ARRAY_SIZE(get_template));
	ADBG_EXPECT_CK_RESULT(c, CKR_OBJECT_HANDLE_INVALID, rv);

	rv = C_DestroyObject(session, second);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Token private object across a logout */
	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	logged_in = true;

	rv = create_data_object(session, &first, CK_TRUE, CK_TRUE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Logout(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	logged_in = false;

	rv = C_GetAttributeValue(session, first, get_template,
				 ARRAY_SIZE(get_template));
	ADBG_EXPECT_CK_RESULT(c, CKR_OBJECT_HANDLE_INVALID, rv);

	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	logged_in = true;

	rv = test_find_objects(c, session, find_template,
			       ARRAY_SIZE(find_template), &found, 1, 1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, found, !=, first);

	rv = C_GetAttributeValue(session, first, get_template,
				 ARRAY_SIZE(get_template));
	ADBG_EXPECT_CK_RESULT(c, CKR_OBJECT_HANDLE_INVALID, rv);

	rv = C_GetAttributeValue(session, found, get_template,
				 ARRAY_SIZE(get_template));
	if (ADBG_EXPECT_CK_OK(c, rv))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, token, ==, CK_TRUE);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, found));
out:
	if (logged_in)
		ADBG_EXPECT_CK_OK(c, C_Logout(session));

	if (session != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1011(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE obj_hdl[10] = { };
	CK_OBJECT_HANDLE obj_found[10] = { };
	const char *label = "Common Label";
	CK_ULONG hdl_count = 0;
	size_t n = 0;
	uint32_t i = 0;
	uint32_t object_id = 0;
	bool logged_in = false;
	CK_ATTRIBUTE find_template[] = {
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
	};
	CK_ATTRIBUTE find_token_template[] = {
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_TOKEN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE find_session_template[] = {
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_TOKEN, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
	};
	CK_BBOOL bToken = CK_FALSE;
	CK_ATTRIBUTE get_attr_template[] = {
		{ CKA_TOKEN, &bToken, sizeof(bToken) },
	};
	CK_OBJECT_CLASS other_classes[] = {
		CKO_HW_FEATURE, CKO_MECHANISM, CKO_VENDOR_DEFINED,
	};

	for (n = 0; n < ARRAY_SIZE(obj_hdl); n++)
		obj_hdl[n] = CK_INVALID_HANDLE;
	for (n = 0; n < ARRAY_SIZE(obj_found); n++)
		obj_found[n] = CK_INVALID_HANDLE;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/*
	 * Sub test: Create Session Public/Private,
	 * Token Public/Private objects and find them
	 */
	Do_ADBG_BeginSubCase(c, "Find created Data objects when logged in");

	/* Session Public Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(session, &obj_hdl[object_id++], CK_FALSE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Token Public Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(session, &obj_hdl[object_id++], CK_TRUE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Token Private Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_TRUE
	 * Expected error as User not logged in
	 */
	rv = create_data_object(session, &obj_hdl[object_id], CK_TRUE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto out;

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	logged_in = true;

	/* Token Private Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(session, &obj_hdl[object_id++], CK_TRUE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Session Private Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(session, &obj_hdl[object_id++], CK_FALSE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = test_find_objects(c, session, find_template,
			       ARRAY_SIZE(find_template),
			       obj_found, ARRAY_SIZE(obj_found), 4);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Check if object handles returned when creating objects with this
	 * session are still valid
	 */
	for (i = 0; i < object_id; i++) {
		rv = C_GetAttributeValue(session, obj_hdl[i], get_attr_template,
					 ARRAY_SIZE(get_attr_template));
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
	}

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Pass NULL template with count as 0. All objects should
	 * get returned
	 */
	Do_ADBG_BeginSubCase(c, "Find all objects by passing NULL template");

	/* All objects include the token's CKO_PROFILE objects */
	rv = test_find_objects(c, session, NULL, 0, obj_found,
			       ARRAY_SIZE(obj_found),
			       4 + count_profile_objects(session));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: finalize search without getting the handles found
	 */
	Do_ADBG_BeginSubCase(c, "Initiate and finalize straight a search");

	rv = C_FindObjectsInit(session, find_template,
			       ARRAY_SIZE(find_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_FindObjectsFinal(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Check if object handles returned when creating objects with this
	 * session are still valid
	 */
	for (i = 0; i < object_id; i++) {
		rv = C_GetAttributeValue(session, obj_hdl[i], get_attr_template,
					 ARRAY_SIZE(get_attr_template));
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
	}
	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Logout and find objects. We will find only public
	 * objects (2)
	 */
	Do_ADBG_BeginSubCase(c, "Find created Data objects when logged out");

	rv = C_Logout(session);
	ADBG_EXPECT_CK_OK(c, rv);

	logged_in = false;

	rv = test_find_objects(c, session, find_template,
			       ARRAY_SIZE(find_template),
			       obj_found, ARRAY_SIZE(obj_found), 2);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test
	 */
	Do_ADBG_BeginSubCase(c, "Find objects 1 by 1 and match handles");

	for (n = 0; n < ARRAY_SIZE(obj_found); n++)
		obj_found[n] = CK_INVALID_HANDLE;

	rv = C_FindObjectsInit(session, find_template,
			       ARRAY_SIZE(find_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_FindObjects(session, obj_found, 1, &hdl_count);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, hdl_count, ==, 1) ||
	    !ADBG_EXPECT_TRUE(c, (obj_found[0] == obj_hdl[0]) ||
				 (obj_found[0] == obj_hdl[1])))
		goto out;

	rv = C_FindObjects(session, &obj_found[1], 1, &hdl_count);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, hdl_count, ==, 1) ||
	    !ADBG_EXPECT_TRUE(c, (obj_found[1] == obj_hdl[0]) ||
				 (obj_found[1] == obj_hdl[1])) ||
	    !ADBG_EXPECT_TRUE(c, (obj_found[1] != obj_found[0])))
		goto out;

	rv = C_FindObjects(session, obj_found, 1, &hdl_count);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, hdl_count, ==, 0))
		goto out;

	rv = C_FindObjectsFinal(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Find objects with CKA_TOKEN=TRUE
	 */
	Do_ADBG_BeginSubCase(c, "Find persistent objects");

	rv = test_find_objects(c, session, find_token_template,
			       ARRAY_SIZE(find_token_template),
			       obj_found, ARRAY_SIZE(obj_found), 1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Find only session objects
	 */
	Do_ADBG_BeginSubCase(c, "Find session objects");

	rv = test_find_objects(c, session, find_session_template,
			       ARRAY_SIZE(find_session_template),
			       obj_found, ARRAY_SIZE(obj_found), 1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test:
	 */
	Do_ADBG_BeginSubCase(c, "Login again and find Data objects");

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	logged_in = true;

	rv = test_find_objects(c, session, find_template,
			       ARRAY_SIZE(find_template),
			       obj_found, ARRAY_SIZE(obj_found), 3);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Logout(session);
	ADBG_EXPECT_CK_OK(c, rv);

	logged_in = false;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Close session and open new session, find objects
	 * without logging and after logging
	 */
	Do_ADBG_BeginSubCase(c, "Find objects from brand new session");

	rv = C_CloseSession(session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto destr_obj;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto destr_obj;

	rv = test_find_objects(c, session, find_template,
			       ARRAY_SIZE(find_template),
			       obj_found, ARRAY_SIZE(obj_found), 1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	logged_in = true;

	rv = test_find_objects(c, session, find_template,
			       ARRAY_SIZE(find_template),
			       obj_found, ARRAY_SIZE(obj_found), 2);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Logout(session);
	ADBG_EXPECT_CK_OK(c, rv);

	logged_in = false;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: a class the token does not hold is a search that finds
	 * nothing, not an error
	 */
	Do_ADBG_BeginSubCase(c, "Find objects of classes the token lacks");

	for (n = 0; n < ARRAY_SIZE(other_classes); n++) {
		CK_ATTRIBUTE find_class[] = {
			{ CKA_CLASS, &other_classes[n],
			  sizeof(other_classes[n]) },
		};

		rv = test_find_objects(c, session, find_class,
				       ARRAY_SIZE(find_class), obj_found,
				       ARRAY_SIZE(obj_found), 0);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
	}

	Do_ADBG_EndSubCase(c, NULL);

	test_handles_not_reused(c, slot);

	/*
	 * Sub test: invalid call cases
	 */
	Do_ADBG_BeginSubCase(c, "Invalid cases");

	rv = C_FindObjectsFinal(session);
	ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv);

	rv = C_FindObjects(session,
			   obj_found, ARRAY_SIZE(obj_found), &hdl_count);
	ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv);

	rv = C_FindObjectsInit(session, find_template,
			       ARRAY_SIZE(find_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_FindObjectsInit(session, find_template,
			       ARRAY_SIZE(find_template));
	ADBG_EXPECT_COMPARE_UNSIGNED(c, rv, !=, CKR_OK);

	rv = C_FindObjectsFinal(session);
	ADBG_EXPECT_CK_OK(c, rv);

	rv = C_FindObjectsInit(session, find_template,
			       ARRAY_SIZE(find_template));
	ADBG_EXPECT_CK_OK(c, rv);

	/*
	 * Intentionally do not finalize the active object search. It should be
	 * released together with the session closure.
	 */
	Do_ADBG_EndSubCase(c, NULL);

out:
	if (logged_in)
		ADBG_EXPECT_CK_OK(c, C_Logout(session));

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

destr_obj:
	destroy_persistent_objects(c, slot);
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1011, xtest_pkcs11_test_1011,
		 "PKCS11: Test Find Objects");

static void xtest_pkcs11_test_1012(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE obj_hdl = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key_hdl = CK_INVALID_HANDLE;
	size_t i = 0;

	CK_OBJECT_CLASS obj_class = CKO_DATA;
	CK_BBOOL obj_token = CK_FALSE;
	CK_BBOOL obj_private = CK_FALSE;
	uint8_t obj_value[5] = { 1, 2, 3, 4, 5 };
	const char *obj_label = "Label";

	CK_ATTRIBUTE object_template[] = {
		{ CKA_CLASS, &obj_class, sizeof(obj_class) },
		{ CKA_TOKEN, &obj_token, sizeof(obj_token) },
		{ CKA_PRIVATE, &obj_private, sizeof(obj_private) },
		{ CKA_VALUE, obj_value, sizeof(obj_value) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)obj_label, strlen(obj_label) },
	};

	CK_OBJECT_CLASS secret_class = CKO_SECRET_KEY;
	CK_BBOOL secret_token = CK_FALSE;
	CK_BBOOL secret_private = CK_FALSE;
	CK_KEY_TYPE secret_key_type = CKK_GENERIC_SECRET;
	CK_ULONG secret_len = 32;
	CK_MECHANISM_TYPE secret_allowed_mecha[] = { CKM_SHA_1_HMAC,
						     CKM_SHA224_HMAC,
						     CKM_SHA256_HMAC };

	CK_ATTRIBUTE secret_template[] = {
		{ CKA_CLASS, &secret_class, sizeof(secret_class) },
		{ CKA_TOKEN, &secret_token, sizeof(secret_token) },
		{ CKA_PRIVATE, &secret_private, sizeof(secret_private) },
		{ CKA_KEY_TYPE, &secret_key_type, sizeof(secret_key_type) },
		{ CKA_VALUE_LEN, &secret_len, sizeof(secret_len) },
		{ CKA_ALLOWED_MECHANISMS, secret_allowed_mecha,
		  sizeof(secret_allowed_mecha) }
	};

	CK_BBOOL g_token = CK_TRUE;
	CK_BBOOL g_private = CK_TRUE;
	CK_OBJECT_CLASS g_class = ~0;
	uint8_t g_value[128] = { 0 };
	CK_MECHANISM_TYPE g_mecha_list[10] = { 0 };
	CK_ATTRIBUTE get_mecha_query = { CKA_ALLOWED_MECHANISMS, NULL, 0 };

	uint8_t *data_ptr = NULL;

	CK_ATTRIBUTE get_attr_template_bc[] = {
		{ CKA_TOKEN, &g_token, sizeof(g_token) },
		{ CKA_CLASS, &g_class, sizeof(g_class) },
	};

	CK_ATTRIBUTE get_attr_template_cb[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_TOKEN, &g_token, sizeof(g_token) },
	};

	CK_ATTRIBUTE get_attr_template_query_bc[] = {
		{ CKA_TOKEN, NULL, 0 },
		{ CKA_CLASS, NULL, 0 },
	};

	CK_ATTRIBUTE get_attr_template_query_cb[] = {
		{ CKA_CLASS, NULL, 0 },
		{ CKA_TOKEN, NULL, 0 },
	};

	CK_ATTRIBUTE get_attr_template_ve[] = {
		{ CKA_VALUE, &g_value, sizeof(obj_value) },
	};

	CK_ATTRIBUTE get_attr_template_vl[] = {
		{ CKA_VALUE, &g_value, sizeof(g_value) },
	};

	CK_ATTRIBUTE get_attr_template_bvecb[] = {
		{ CKA_TOKEN, &g_token, sizeof(g_token) },
		{ CKA_VALUE, &g_value, sizeof(obj_value) },
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_TOKEN, &g_private, sizeof(g_private) },
	};

	CK_ATTRIBUTE get_attr_template_bvlcb[] = {
		{ CKA_TOKEN, &g_token, sizeof(g_token) },
		{ CKA_VALUE, &g_value, sizeof(g_value) },
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_TOKEN, &g_private, sizeof(g_private) },
	};

	CK_ATTRIBUTE get_attr_template_am[] = {
		{ CKA_ALLOWED_MECHANISMS, &g_mecha_list, sizeof(g_mecha_list) },
	};

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Session Public Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_FALSE */
	rv = C_CreateObject(session, object_template,
			    ARRAY_SIZE(object_template), &obj_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Sub test: Test Boolean (1 byte) + object class (CK_ULONG)
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - boolean + class");
	g_token = CK_TRUE;
	g_class = ~0;

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_bc,
				 ARRAY_SIZE(get_attr_template_bc));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_DATA);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_FALSE);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: object class (CK_ULONG) + Test Boolean (1 byte)
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - class + boolean");
	g_token = CK_TRUE;
	g_class = ~0;

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_cb,
				 ARRAY_SIZE(get_attr_template_cb));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_DATA);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_FALSE);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Query size boolean (1 byte) + object class (CK_ULONG)
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - query size boolean + class");
	g_token = CK_TRUE;
	g_class = ~0;

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_query_bc,
				 ARRAY_SIZE(get_attr_template_query_bc));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c,
		get_attr_template_query_bc[0].ulValueLen, ==, 1);
	ADBG_EXPECT_COMPARE_UNSIGNED(c,
		get_attr_template_query_bc[1].ulValueLen, ==, sizeof(CK_ULONG));

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Query size object class (CK_ULONG) + boolean (1 byte)
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - query size class + boolean");
	g_token = CK_TRUE;
	g_class = ~0;

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_query_cb,
				 ARRAY_SIZE(get_attr_template_query_cb));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c,
		get_attr_template_query_cb[0].ulValueLen, ==, sizeof(CK_ULONG));
	ADBG_EXPECT_COMPARE_UNSIGNED(c,
		get_attr_template_query_cb[1].ulValueLen, ==, 1);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: value with exact size
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - value with exact size buffer");
	memset(g_value, 0xCC, sizeof(g_value));

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_ve,
				 ARRAY_SIZE(get_attr_template_ve));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, get_attr_template_ve[0].ulValueLen, ==, sizeof(obj_value));
	ADBG_EXPECT_EQUAL(c, g_value, obj_value, sizeof(obj_value));
	for (i = sizeof(obj_value); i < sizeof(g_value); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, g_value[i], ==, 0xCC))
			break;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: value with larger buffer
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - value with larger buffer");
	memset(g_value, 0xCC, sizeof(g_value));

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_vl,
				 ARRAY_SIZE(get_attr_template_vl));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, get_attr_template_vl[0].ulValueLen, ==, sizeof(obj_value));
	ADBG_EXPECT_EQUAL(c, g_value, obj_value, sizeof(obj_value));
	for (i = sizeof(obj_value); i < sizeof(g_value); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, g_value[i], ==, 0xCC))
			break;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: bool + value with exact size + class + bool
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - bool + value with exact size + class + bool");
	memset(g_value, 0xCC, sizeof(g_value));
	g_token = CK_TRUE;
	g_private = CK_TRUE;
	g_class = ~0;

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_bvecb,
				 ARRAY_SIZE(get_attr_template_bvecb));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, get_attr_template_bvecb[1].ulValueLen,
				     ==, sizeof(obj_value));
	ADBG_EXPECT_EQUAL(c, g_value, obj_value, sizeof(obj_value));
	for (i = sizeof(obj_value); i < sizeof(g_value); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, g_value[i], ==, 0xCC))
			break;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_DATA);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_FALSE);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_private, ==, CK_FALSE);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: bool + value with larger buffer + class + bool
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - bool + value with larger buffer + class + bool");
	memset(g_value, 0xCC, sizeof(g_value));
	g_token = CK_TRUE;
	g_private = CK_TRUE;
	g_class = ~0;

	rv = C_GetAttributeValue(session, obj_hdl, get_attr_template_bvlcb,
				 ARRAY_SIZE(get_attr_template_bvlcb));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, get_attr_template_bvlcb[1].ulValueLen,
				     ==, sizeof(obj_value));
	ADBG_EXPECT_EQUAL(c, g_value, obj_value, sizeof(obj_value));
	for (i = sizeof(obj_value); i < sizeof(g_value); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, g_value[i], ==, 0xCC))
			break;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_DATA);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_FALSE);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, g_private, ==, CK_FALSE);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: allowed mechanism list
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - allowed mechanism list");
	memset(g_mecha_list, 0xCC, sizeof(g_mecha_list));

	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   secret_template, ARRAY_SIZE(secret_template),
			   &key_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, key_hdl, get_attr_template_am,
				 ARRAY_SIZE(get_attr_template_am));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, get_attr_template_am[0].ulValueLen, ==,
				     sizeof(secret_allowed_mecha));

	for (i = 0; i < sizeof(secret_allowed_mecha) / sizeof(*secret_allowed_mecha); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, g_mecha_list[i], ==, secret_allowed_mecha[i]))
			break;

	data_ptr = (uint8_t *)g_mecha_list;
	for (i = sizeof(secret_allowed_mecha); i < sizeof(g_mecha_list); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, data_ptr[i], ==, 0xCC))
			break;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: size query of the allowed mechanisms, with a length but
	 * no buffer
	 */
	Do_ADBG_BeginSubCase(c, "Get Attribute - query size of allowed mechanisms");
	get_mecha_query.pValue = NULL;
	get_mecha_query.ulValueLen = sizeof(g_mecha_list);
	rv = C_GetAttributeValue(session, key_hdl, &get_mecha_query, 1);
	if (ADBG_EXPECT_CK_OK(c, rv))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, get_mecha_query.ulValueLen, ==,
					     sizeof(secret_allowed_mecha));
	Do_ADBG_EndSubCase(c, NULL);

out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1012, xtest_pkcs11_test_1012,
		 "PKCS11: Serializer tests");

static void xtest_pkcs11_test_1013(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE rw_session = CK_INVALID_HANDLE;
	CK_SESSION_HANDLE ro_session = CK_INVALID_HANDLE;
	CK_FLAGS rw_session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_FLAGS ro_session_flags = CKF_SERIAL_SESSION;
	CK_OBJECT_HANDLE obj_hdl = CK_INVALID_HANDLE;
	const char *label = "Dummy Objects";
	bool ro_logged_in = false;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Open a RW session */
	rv = C_OpenSession(slot, rw_session_flags, NULL, 0, &rw_session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Open a RO session */
	rv = C_OpenSession(slot, ro_session_flags, NULL, 0, &ro_session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/*
	 * Sub test: Check object creation from a R/O Public session
	 */
	Do_ADBG_BeginSubCase(c, "Create objects in R/O Public Session");

	/* Session Public Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(ro_session, &obj_hdl, CK_FALSE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Session Private Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(ro_session, &obj_hdl, CK_FALSE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto out;

	/* Token Public Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(ro_session, &obj_hdl, CK_TRUE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_READ_ONLY, rv))
		goto out;

	/* Token Private Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(ro_session, &obj_hdl, CK_TRUE,
				CK_TRUE, label);
	/* For Token object creation, SESSION_READ_ONLY will take priority */
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_READ_ONLY, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Check access for a R/W Public session
	 */
	Do_ADBG_BeginSubCase(c, "Create objects in R/O Public Session");

	/* Session Public Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(rw_session, &obj_hdl, CK_FALSE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Session Private Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(rw_session, &obj_hdl, CK_FALSE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto out;

	/* Token Public Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(rw_session, &obj_hdl, CK_TRUE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Token Private Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(rw_session, &obj_hdl, CK_TRUE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Check access for a R/O User session
	 */
	Do_ADBG_BeginSubCase(c, "Create objects in R/O User Session");

	/* Login to Test Token */
	rv = C_Login(ro_session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ro_logged_in = true;

	/* Session Public Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(ro_session, &obj_hdl, CK_FALSE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Session Private Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(ro_session, &obj_hdl, CK_FALSE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Token Public Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(ro_session, &obj_hdl, CK_TRUE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_READ_ONLY, rv))
		goto out;

	/* Token Private Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(ro_session, &obj_hdl, CK_TRUE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_READ_ONLY, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Check access for a R/W User session
	 */
	Do_ADBG_BeginSubCase(c, "Create objects in R/W User Session");

	/* Session Public Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(rw_session, &obj_hdl, CK_FALSE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Session Private Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(rw_session, &obj_hdl, CK_FALSE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Token Public Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(rw_session, &obj_hdl, CK_TRUE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Token Private Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(rw_session, &obj_hdl, CK_TRUE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Log out */
	ADBG_EXPECT_CK_OK(c, C_Logout(ro_session));
	ro_logged_in = false;

	/* Close RO session */
	ADBG_EXPECT_CK_OK(c, C_CloseSession(ro_session));
	ro_session = CK_INVALID_HANDLE;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Sub test: Check access for a R/W SO session
	 */
	Do_ADBG_BeginSubCase(c, "Create objects in R/W SO Session");

	/* Login as security officer in RW session */
	rv = C_Login(rw_session, CKU_SO, test_token_so_pin,
		     sizeof(test_token_so_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Session Public Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(rw_session, &obj_hdl, CK_FALSE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto logout;

	/* Session Private Obj CKA_TOKEN = CK_FALSE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(rw_session, &obj_hdl, CK_FALSE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto logout;

	/* Token Public Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_FALSE */
	rv = create_data_object(rw_session, &obj_hdl, CK_TRUE,
				CK_FALSE, label);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto logout;

	/* Token Private Obj CKA_TOKEN = CK_TRUE, CKA_PRIVATE = CK_TRUE */
	rv = create_data_object(rw_session, &obj_hdl, CK_TRUE,
				CK_TRUE, label);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto logout;

logout:
	ADBG_EXPECT_CK_OK(c, C_Logout(rw_session));
out:
	if (ro_logged_in)
		ADBG_EXPECT_CK_OK(c, C_Logout(ro_session));

	if (ro_session != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_CloseSession(ro_session));

	ADBG_EXPECT_CK_OK(c, C_CloseSession(rw_session));

	Do_ADBG_EndSubCase(c, NULL);

	destroy_persistent_objects(c, slot);
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());

}
ADBG_CASE_DEFINE(pkcs11, 1013, xtest_pkcs11_test_1013,
		 "PKCS11: Object creation upon session type");

static void xtest_pkcs11_test_1014(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE obj_hdl = CK_INVALID_HANDLE;
	const char *id = "1";
	const char *label = "Dummy Objects";
	const char *new_label = "New Object lable";
	size_t n = 0;
	char *g_label[100] = { };
	char *g_id[100] = { };
	CK_MECHANISM_TYPE secret_allowed_mecha[] = { CKM_SHA_1_HMAC,
						     CKM_SHA224_HMAC,
						     CKM_SHA256_HMAC };
	CK_ATTRIBUTE secret_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
		{ CKA_TOKEN, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_MODIFIABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_COPYABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_DESTROYABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_GENERIC_SECRET},
						sizeof(CK_KEY_TYPE) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_VALUE,	(void *)cktest_aes128_key, sizeof(cktest_aes128_key) },
		{ CKA_SIGN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_ALLOWED_MECHANISMS, secret_allowed_mecha,
		  sizeof(secret_allowed_mecha) },
	};
	CK_BBOOL g_derive = CK_FALSE;
	CK_BBOOL g_sign = CK_FALSE;
	CK_BBOOL g_verify = CK_FALSE;
	CK_BBOOL g_encrypt = CK_FALSE;
	CK_BBOOL g_decrypt = CK_FALSE;
	CK_BBOOL g_wrap = CK_FALSE;
	CK_BBOOL g_unwrap = CK_FALSE;
	CK_ULONG g_len = 0;
	CK_ATTRIBUTE get_template[] = {
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)g_label, sizeof(g_label) },
		{ CKA_ID, (CK_BYTE_PTR)g_id, sizeof(g_id) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_SIGN, &g_sign, sizeof(g_sign) },
		{ CKA_VERIFY, &g_verify, sizeof(g_verify) },
		{ CKA_ENCRYPT, &g_encrypt, sizeof(g_encrypt) },
		{ CKA_DECRYPT, &g_decrypt, sizeof(g_decrypt) },
		{ CKA_WRAP, &g_wrap, sizeof(g_wrap) },
		{ CKA_UNWRAP, &g_unwrap, sizeof(g_unwrap) },
		{ CKA_VALUE_LEN, &g_len, sizeof(g_len) },
	};
	CK_ATTRIBUTE set_template[] = {
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)new_label, strlen(new_label) },
		{ CKA_ID, (CK_BYTE_PTR)id, strlen(id) },
		{ CKA_DERIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		/* CKA_SENSITIVE -> CK_FALSE to CK_TRUE is allowed */
		{ CKA_SENSITIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		/* CKA_EXTRACTABLE -> CK_TRUE to CK_FALSE is allowed */
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		/* CKA_COPYABLE -> CK_TRUE to CK_FALSE is allowed */
		{ CKA_COPYABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE set_inv_template1[] = {
		/* Attributes Not Modifiable */
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_DATA},
						sizeof(CK_OBJECT_CLASS) },
		{ CKA_LOCAL, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_ALWAYS_SENSITIVE, &(CK_BBOOL){CK_FALSE},
							sizeof(CK_BBOOL) },
		{ CKA_NEVER_EXTRACTABLE, &(CK_BBOOL){CK_FALSE},
							sizeof(CK_BBOOL) },
		{ CKA_TOKEN,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE,	&(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_MODIFIABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DESTROYABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		/* Change not allowed from CK_TRUE -> CK_FALSE */
		{ CKA_SENSITIVE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		/* Change not allowed from CK_FALSE -> CK_TRUE */
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_COPYABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE set_inv_template2[] = {
		{ CKA_APPLICATION, (CK_UTF8CHAR_PTR)label, sizeof(label) },
	};
	CK_ATTRIBUTE set_trusted_template[] = {
		{ CKA_TRUSTED, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Open a RW session */
	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Create a secret key object */
	rv = C_CreateObject(session, secret_key_template,
			    ARRAY_SIZE(secret_key_template), &obj_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	Do_ADBG_BeginSubCase(c, "Set attributes on secret key object");

	rv = C_GetAttributeValue(session, obj_hdl, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, label, strlen(label), g_label,
				get_template[0].ulValueLen) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_unwrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_encrypt, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_decrypt, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_len, ==, 16) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, get_template[1].ulValueLen, ==, 0))
		goto out;

	rv = C_SetAttributeValue(session, obj_hdl, set_template,
				 ARRAY_SIZE(set_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	get_template[0].ulValueLen = sizeof(g_label);
	get_template[1].ulValueLen = sizeof(g_id);
	rv = C_GetAttributeValue(session, obj_hdl, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, new_label, strlen(new_label), g_label,
				get_template[0].ulValueLen) ||
	    !ADBG_EXPECT_BUFFER(c, id, strlen(id), g_id,
				get_template[1].ulValueLen) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_unwrap, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_encrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_decrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify, ==, CK_FALSE))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test Invalid template with R/O Attributes");

	for (n = 0; n < ARRAY_SIZE(set_inv_template1); n++) {
		rv = C_SetAttributeValue(session, obj_hdl,
					 &set_inv_template1[n], 1);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_READ_ONLY, rv))
			goto out;
	}

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test Invalid template with Invalid Attribute");

	rv = C_SetAttributeValue(session, obj_hdl, set_inv_template2,
				 ARRAY_SIZE(set_inv_template2));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_TYPE_INVALID, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Set CKA_TRUSTED with and w/o SO Login");

	rv = C_SetAttributeValue(session, obj_hdl, set_trusted_template,
				 ARRAY_SIZE(set_trusted_template));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_READ_ONLY, rv))
		goto out;

	/* Login as SO in RW session */
	rv = C_Login(session, CKU_SO, test_token_so_pin,
		     sizeof(test_token_so_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SetAttributeValue(session, obj_hdl, set_trusted_template,
				 ARRAY_SIZE(set_trusted_template));
	ADBG_EXPECT_CK_OK(c, rv);

	ADBG_EXPECT_CK_OK(c, C_Logout(session));
out:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj_hdl));

	Do_ADBG_EndSubCase(c, NULL);

close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1014, xtest_pkcs11_test_1014,
		 "PKCS11: Test C_SetAttributeValue()");

static void xtest_pkcs11_test_1015(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE rw_session = CK_INVALID_HANDLE;
	CK_SESSION_HANDLE ro_session = CK_INVALID_HANDLE;
	CK_FLAGS rw_session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_FLAGS ro_session_flags = CKF_SERIAL_SESSION;
	CK_OBJECT_HANDLE obj_hdl = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_hdl_ro = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_hdl_cp = CK_INVALID_HANDLE;
	const char *label = "Dummy Objects";
	CK_ATTRIBUTE secret_key_create_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_MODIFIABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_COPYABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_DESTROYABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE,	(void *)cktest_aes128_key, sizeof(cktest_aes128_key) },
	};
	CK_ATTRIBUTE secret_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
						sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_MODIFIABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_COPYABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_DESTROYABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
	};
	CK_BBOOL g_token = CK_FALSE;
	CK_BBOOL g_private = CK_FALSE;
	CK_BBOOL g_modify = CK_FALSE;
	CK_BBOOL g_copy = CK_FALSE;
	CK_BBOOL g_destroy = CK_FALSE;
	CK_BBOOL g_extract = CK_FALSE;
	CK_BBOOL g_sensitive = CK_FALSE;
	CK_BBOOL g_nextract = CK_FALSE;
	CK_BBOOL g_asensitive = CK_FALSE;
	CK_BBOOL g_local =  CK_FALSE;
	CK_BYTE g_value[16] = { };
	CK_ATTRIBUTE get_template[] = {
		{ CKA_TOKEN, &g_token, sizeof(g_token) },
		{ CKA_PRIVATE, &g_private, sizeof(g_private) },
		{ CKA_MODIFIABLE, &g_modify, sizeof(g_modify) },
		{ CKA_COPYABLE, &g_copy, sizeof(g_copy) },
		{ CKA_DESTROYABLE, &g_destroy, sizeof(g_destroy) },
		{ CKA_EXTRACTABLE, &g_extract, sizeof(g_extract) },
		{ CKA_SENSITIVE, &g_sensitive, sizeof(g_sensitive) },
		{ CKA_NEVER_EXTRACTABLE, &g_nextract, sizeof(g_nextract) },
		{ CKA_ALWAYS_SENSITIVE, &g_asensitive, sizeof(g_asensitive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
	};
	CK_ATTRIBUTE get_value_template[] = {
		{ CKA_VALUE, &g_value, sizeof(g_value) }
	};
	CK_ATTRIBUTE copy_template[] = {
		{ CKA_TOKEN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_MODIFIABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE copy_template_inv[] = {
		{ CKA_APPLICATION, (CK_UTF8CHAR_PTR)label, sizeof(label) },
	};
	CK_ATTRIBUTE copy_template_priv[] = {
		{ CKA_PRIVATE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE set_template[] = {
		{ CKA_COPYABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
	};

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Open a RW session */
	rv = C_OpenSession(slot, rw_session_flags, NULL, 0, &rw_session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Open a RO session */
	rv = C_OpenSession(slot, ro_session_flags, NULL, 0, &ro_session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	/*
	 * All objects in this test are session objects hence released at
	 * session closure on test completion.
	 */

	/* Generate a secret key object in rw session */
	rv = C_GenerateKey(rw_session, &cktest_aes_keygen_mechanism,
			   secret_key_template,
			   ARRAY_SIZE(secret_key_template), &obj_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	/* Check its attribute values */
	rv = C_GetAttributeValue(rw_session, obj_hdl, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_private, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_modify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_copy, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_destroy, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE))
		goto close_session;

	/* Check that we can get (secret) CKA_VALUE */
	get_value_template[0].ulValueLen = sizeof(g_value);
	rv = C_GetAttributeValue(rw_session, obj_hdl, get_value_template,
				 ARRAY_SIZE(get_value_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, get_value_template[0].ulValueLen,
					  ==, sizeof(g_value)))
		goto close_session;

	/* Create a secret key object in ro session*/
	rv = C_CreateObject(ro_session, secret_key_create_template,
			    ARRAY_SIZE(secret_key_create_template), &obj_hdl_ro);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	/*
	 * Duplicate the object generated in RW session using C_GenerateKey() to
	 * another object. Pass Template as NULL and test the attributes of
	 * new created object.
	 */
	Do_ADBG_BeginSubCase(c, "Copy Local Obj with NULL Template");
	rv = C_CopyObject(rw_session, obj_hdl, NULL, 0, &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Check its attribute values, should match the original object.
	 * CKA_LOCAL shall be TRUE even in copied object as original object
	 * was generated using C_GenerateKey()
	 */
	rv = C_GetAttributeValue(rw_session, obj_hdl_cp, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_private, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_modify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_copy, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_destroy, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE))
		goto out;

	rv = C_DestroyObject(rw_session, obj_hdl_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	obj_hdl_cp = CK_INVALID_HANDLE;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Duplicate the object generated in RO session using C_CreateObject()
	 * to another object. Pass Template as NULL and test the attributes of
	 * new created object.
	 */
	Do_ADBG_BeginSubCase(c, "Copy a non-local object with NULL Template");

	/* Copy ro session object */
	rv = C_CopyObject(ro_session, obj_hdl_ro, NULL, 0, &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Check its attribute values, should match the original object.
	 * CKA_LOCAL shall be FALSE even in copied object as original object
	 * was generated using C_CreateObject()
	 */
	rv = C_GetAttributeValue(ro_session, obj_hdl_cp, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_private, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_modify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_copy, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_destroy, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE))
		goto out;

	rv = C_DestroyObject(ro_session, obj_hdl_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	obj_hdl_cp = CK_INVALID_HANDLE;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Test copying object with a valid template and check if attributes
	 * get modified as indicated in the template. Checks modification of
	 * attributes like CKA_TOKEN, CKA_MODIFIABLE which were not modifiable
	 * via C_SetAttributeValue(). Also modifies the CKA_SENSITIVE,
	 * CKA_EXTRACTABLE and checks corresponding values of RO attributes
	 * CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE.
	 */
	Do_ADBG_BeginSubCase(c, "Copy Object with Valid Template");

	/*
	 * Copy Session Object as a Token object
	 * Properties CKA_MODIFIABLE turned to FALSE
	 * CKA_EXTRACTABLE changed from TRUE to FALSE
	 * CKA_NEVER_EXTRACTABLE should be FALSE.
	 * CKA_SENSITIVE set to TRUE
	 * However CKA_ALWAYS_SENSITIVE should be FALSE
	 */
	rv = C_CopyObject(rw_session, obj_hdl, copy_template,
			  ARRAY_SIZE(copy_template), &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Check the changed attribute values */
	rv = C_GetAttributeValue(rw_session, obj_hdl_cp, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_modify, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE))
		goto out;

	/* Check that we cannot anymore get (secret) CKA_VALUE */
	get_value_template[0].ulValueLen = sizeof(g_value);
	rv = C_GetAttributeValue(rw_session, obj_hdl_cp, get_value_template,
				 ARRAY_SIZE(get_value_template));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_SENSITIVE, rv) ||
	    !(get_value_template[0].ulValueLen == CK_UNAVAILABLE_INFORMATION))
		goto close_session;

	/*
	 * The copied object has CKA_MODIFIABLE set to FALSE. Check if
	 * call to C_SetAttributeValue() returns CKR_ACTION_PROHIBITED
	 */
	rv = C_SetAttributeValue(rw_session, obj_hdl_cp, set_template,
				 ARRAY_SIZE(set_template));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ACTION_PROHIBITED, rv))
		goto out;

	rv = C_DestroyObject(rw_session, obj_hdl_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	obj_hdl_cp = CK_INVALID_HANDLE;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Test changing the CKA_PRIVATE to TRUE when copying object.
	 * Fails when user is not logged in. Passes after user logs in
	 */
	Do_ADBG_BeginSubCase(c, "Copy Object as a Private Object");

	/* The first attempt will fail as user is not logged in */
	rv = C_CopyObject(rw_session, obj_hdl, copy_template_priv,
			  ARRAY_SIZE(copy_template_priv), &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto out;

	/* Login to Test Token and repeat*/
	rv = C_Login(rw_session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Try copying a public object to a private object - should pass */
	rv = C_CopyObject(rw_session, obj_hdl, copy_template_priv,
			  ARRAY_SIZE(copy_template_priv), &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv)) {
		ADBG_EXPECT_CK_OK(c, C_Logout(rw_session));
		goto out;
	}

	if (!ADBG_EXPECT_CK_OK(c, C_Logout(rw_session)))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Copy Object with Invalid Template");

	rv = C_CopyObject(rw_session, obj_hdl, copy_template_inv,
			  ARRAY_SIZE(copy_template_inv), &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_TYPE_INVALID, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Copy Object with COPYABLE false");

	rv = C_SetAttributeValue(rw_session, obj_hdl, set_template,
				 ARRAY_SIZE(set_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CopyObject(rw_session, obj_hdl, copy_template,
			  ARRAY_SIZE(copy_template), &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ACTION_PROHIBITED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Copy session object to token in RO session");

	rv = C_CopyObject(ro_session, obj_hdl_ro, copy_template,
			  ARRAY_SIZE(copy_template), &obj_hdl_cp);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SESSION_READ_ONLY, rv))
		goto out;

out:
	Do_ADBG_EndSubCase(c, NULL);

	/* Destroy any token objects which may have been created */
	destroy_persistent_objects(c, slot);

close_session:
	/* Closing session will also destroy all session objects */
	if (ro_session != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_CloseSession(ro_session));

	ADBG_EXPECT_CK_OK(c, C_CloseSession(rw_session));

close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1015, xtest_pkcs11_test_1015,
		 "PKCS11: Test C_CopyObject()");

static void xtest_pkcs11_test_1016(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	uint8_t buffer[64] = { 0 };
	size_t i = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	Do_ADBG_BeginSubCase(c, "Seed random bytes");

	memset(buffer, 0xCC, sizeof(buffer));

	rv = C_SeedRandom(session, buffer, sizeof(buffer));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Seed random bytes with zero length buffer");

	rv = C_SeedRandom(session, buffer, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SeedRandom(session, NULL, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Generate random bytes");

	memset(buffer, 0xCC, sizeof(buffer));

	rv = C_GenerateRandom(session, buffer, 61);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Verify that end of buffer is still 0xCC */
	for (i = 61; i < sizeof(buffer); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, buffer[i], ==, 0xCC))
			break;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Generate random bytes with zero length buffer");

	memset(buffer, 0xCC, sizeof(buffer));

	rv = C_GenerateRandom(session, buffer, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Verify that whole buffer is still 0xCC */
	for (i = 0; i < sizeof(buffer); i++)
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, buffer[i], ==, 0xCC))
			break;

	rv = C_GenerateRandom(session, NULL, 0);
	ADBG_EXPECT_CK_OK(c, rv);

out:
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1016, xtest_pkcs11_test_1016,
		 "PKCS11: Random number generator tests");

static CK_RV derive_sym_key(CK_SESSION_HANDLE session,
			    CK_OBJECT_HANDLE parent_key,
			    CK_MECHANISM_TYPE mechanism, size_t data_len,
			    CK_OBJECT_HANDLE_PTR derv_key_hdl, size_t key_len,
			    CK_OBJECT_CLASS key_class, CK_KEY_TYPE key_type,
			    CK_BBOOL sensitive, CK_BBOOL extble)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	uint8_t buffer[512] = { 0 };
	uint8_t iv[16] = { 0 };
	CK_MECHANISM mech_derive = { 0 };
	CK_KEY_DERIVATION_STRING_DATA key_derv_param = { 0 };
	CK_AES_CBC_ENCRYPT_DATA_PARAMS aes_cbc_param = { };
	CK_ATTRIBUTE derived_key_template[] = {
		{ CKA_CLASS, &key_class, sizeof(key_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &sensitive, sizeof(sensitive) },
		{ CKA_EXTRACTABLE, &extble, sizeof(extble) },
		{ CKA_VALUE_LEN, &key_len, sizeof(key_len) }
	};

	if (data_len > sizeof(buffer))
		return rv;

	switch (mechanism) {
	case CKM_AES_ECB_ENCRYPT_DATA:
		key_derv_param.pData = buffer;
		key_derv_param.ulLen = data_len;
		mech_derive.mechanism = mechanism;
		mech_derive.pParameter = &key_derv_param;
		mech_derive.ulParameterLen = sizeof(key_derv_param);
		break;
	case CKM_AES_CBC_ENCRYPT_DATA:
		memcpy(aes_cbc_param.iv, iv, 16);
		aes_cbc_param.pData = buffer;
		aes_cbc_param.length = data_len;
		mech_derive.mechanism = mechanism;
		mech_derive.pParameter = &aes_cbc_param;
		mech_derive.ulParameterLen = sizeof(aes_cbc_param);
		break;
	case CKM_AES_ECB:
		/* Not a derivation algorithm */
		mech_derive.mechanism = mechanism;
		mech_derive.pParameter = NULL;
		mech_derive.ulParameterLen = 0;
		break;
	default:
		return rv;
	}

	/* Don't use VALUE_LEN parameter if key_len passed is 0 */
	if (key_len)
		rv = C_DeriveKey(session, &mech_derive, parent_key,
				 derived_key_template,
				 ARRAY_SIZE(derived_key_template),
				 derv_key_hdl);
	else
		/* last attribute in template is the derived key size */
		rv = C_DeriveKey(session, &mech_derive, parent_key,
				 derived_key_template,
				 ARRAY_SIZE(derived_key_template) - 1,
				 derv_key_hdl);
	return rv;
}

static void xtest_pkcs11_test_1017(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE derv_key_hdl = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE aes_key1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE aes_key2 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE aes_key_enc = CK_INVALID_HANDLE;
	size_t data_len = 0;
	size_t key_len = 0;
	CK_BBOOL g_extract = CK_FALSE;
	CK_BBOOL g_sensitive = CK_FALSE;
	CK_BBOOL g_nextract = CK_FALSE;
	CK_BBOOL g_asensitive = CK_FALSE;
	CK_BBOOL g_local =  CK_FALSE;
	CK_OBJECT_CLASS g_class = CKO_VENDOR_DEFINED;
	CK_KEY_TYPE g_key_type = CKK_VENDOR_DEFINED;
	uint8_t g_val[516] = { 0 };
	CK_ULONG secret_len = 0;
	CK_ATTRIBUTE get_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_EXTRACTABLE, &g_extract, sizeof(g_extract) },
		{ CKA_SENSITIVE, &g_sensitive, sizeof(g_sensitive) },
		{ CKA_NEVER_EXTRACTABLE, &g_nextract, sizeof(g_nextract) },
		{ CKA_ALWAYS_SENSITIVE, &g_asensitive, sizeof(g_asensitive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_VALUE_LEN, &secret_len, sizeof(secret_len) },
		/*
		 * CKA_VALUE should remain last attribute in template,
		 * in this test case as we check the length returned
		 * from last index of the get_template in this test.
		 */
		{ CKA_VALUE, g_val, sizeof(g_val) },
	};
	uint32_t idx = ARRAY_SIZE(get_template) - 1;
	CK_ATTRIBUTE parent_template1[] = {
		{ CKA_SENSITIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
		{ CKA_DERIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE parent_template2[] = {
		{ CKA_SENSITIVE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DERIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE parent_template_wo_derive[] = {
		{ CKA_SENSITIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
	};
	CK_ATTRIBUTE parent_template_w_enc_der[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_DERIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
	};

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/*
	 * Parent AES Key 1
	 * SENSITIVE = TRUE, EXTRACTABLE = FALSE
	 * ALWAYS_SENSITIVE = TRUE, NEVER_EXTRACTABLE = TRUE
	 */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   parent_template1, ARRAY_SIZE(parent_template1),
			   &aes_key1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	/*
	 * Parent AES Key 2
	 * SENSITIVE = FALSE, EXTRACTABLE = TRUE
	 * ALWAYS_SENSITIVE = FALSE, NEVER_EXTRACTABLE = FALSE
	 */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   parent_template2, ARRAY_SIZE(parent_template2),
			   &aes_key2);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	Do_ADBG_BeginSubCase(c, "Derive Generic secret - AES-ECB Mechanism");

	/*
	 * Use AES key 1 as Parent key
	 * 1. VALUE_LEN attribute not given in derivation template. Length
	 * of key should be same as that of data length.
	 * 2. Derivation template has SENSITIVE = TRUE, EXTRACTABLE = FALSE
	 * Parent key has ALWAYS_SENSITIVE = TRUE, NEVER_EXTRACTABLE = TRUE
	 * So derived key, ALWAYS_SENSITIVE will be same as SENSITIVE and
	 * NEVER_EXTRACTABLE will be opposite of EXTRACTABLE
	 * 3. LOCAL should be false
	 */
	data_len = 512;
	key_len = 0;
	rv = derive_sym_key(session, aes_key1, CKM_AES_ECB_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_GENERIC_SECRET, CK_TRUE, CK_FALSE);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, derv_key_hdl, get_template,
				 ARRAY_SIZE(get_template) - 1);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, secret_len, ==, data_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==,
					  CKK_GENERIC_SECRET) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_TRUE))
		goto out;

	rv = C_DestroyObject(session, derv_key_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Derive AES key using AES-EBC");

	/*
	 * Use AES key 2 as Parent key
	 * 1. VALUE_LEN < DATA_LEN, Derived key should have VALUE_LEN key size
	 * 2. Derivation template has SENSITIVE = TRUE, EXTRACTABLE = FALSE
	 * Parent key has ALWAYS_SENSITIVE = FALSE, NEVER_EXTRACTABLE = FALSE
	 * So derived key, ALWAYS_SENSITIVE will be FALSE and
	 * NEVER_EXTRACTABLE will be FALSE
	 * 3. LOCAL should be false
	 */
	data_len = 32;
	key_len = 16;
	rv = derive_sym_key(session, aes_key2, CKM_AES_ECB_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_TRUE, CK_FALSE);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* This being a SENSITIVE object, we can't get the VALUE */
	rv = C_GetAttributeValue(session, derv_key_hdl, get_template,
				 ARRAY_SIZE(get_template) - 1);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, secret_len, ==, key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_AES) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE))
		goto out;

	rv = C_DestroyObject(session, derv_key_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Derive AES key using AES-CBC");

	/*
	 * Use AES key 1 as Parent key
	 * 1. VALUE_LEN = DATA_LEN, Derived key should have VALUE_LEN key size
	 * 2. Derivation template has SENSITIVE = FALSE, EXTRACTABLE = FALSE
	 * Parent key has ALWAYS_SENSITIVE = TRUE, NEVER_EXTRACTABLE = TRUE
	 * So derived key, ALWAYS_SENSITIVE will be same as SENSITIVE and
	 * NEVER_EXTRACTABLE will be opposite of EXTRACTABLE
	 * 3. LOCAL should be false
	 */
	data_len = 32;
	key_len = 32;
	rv = derive_sym_key(session, aes_key1, CKM_AES_CBC_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_FALSE, CK_FALSE);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, derv_key_hdl, get_template,
				 ARRAY_SIZE(get_template) - 1);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, secret_len, ==, key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_AES) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_TRUE))
		goto out;

	rv = C_DestroyObject(session, derv_key_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Derive Generic secret key using AES-CBC");
	/*
	 * Use AES key 2 as Parent key
	 * 1. VALUE_LEN < DATA_LEN, Derived key should have VALUE_LEN key size
	 * 2. Derivation template has SENSITIVE = FALSE, EXTRACTABLE = TRUE
	 * Parent key has ALWAYS_SENSITIVE = TRUE, NEVER_EXTRACTABLE = TRUE
	 * So derived key, ALWAYS_SENSITIVE will be same as SENSITIVE and
	 * NEVER_EXTRACTABLE will be opposite of EXTRACTABLE
	 * 3. LOCAL should be false
	 */
	data_len = 512;
	key_len = 256;
	rv = derive_sym_key(session, aes_key2, CKM_AES_CBC_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_GENERIC_SECRET, CK_FALSE, CK_TRUE);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, derv_key_hdl, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, get_template[idx].ulValueLen, ==,
					  key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, secret_len, ==, key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==,
					  CKK_GENERIC_SECRET) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE))
		goto out;

	rv = C_DestroyObject(session, derv_key_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Invalid parameters during derivation");

	/* Length of data used for derivation < key length */
	data_len = 16;
	key_len = 32;
	rv = derive_sym_key(session, aes_key1, CKM_AES_ECB_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_FALSE, CK_TRUE);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE, rv))
		goto out;

	/* Data is not multiple of 16 */
	data_len = 18;
	key_len = 32;
	rv = derive_sym_key(session, aes_key1, CKM_AES_ECB_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_FALSE, CK_TRUE);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE, rv))
		goto out;

	/* Wrong Mechanism */
	rv = derive_sym_key(session, aes_key1, CKM_AES_ECB,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_FALSE, CK_TRUE);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_INVALID, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Failure if operation already active");

	/* Generate an AES key which can perform Encryption */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   parent_template_w_enc_der,
			   ARRAY_SIZE(parent_template_w_enc_der),
			   &aes_key_enc);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_EncryptInit(session, &cktest_aes_cbc_mechanism, aes_key_enc);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Initializing the encryption operation again should not alter or
	 * terminate already started operation.
	 */
	rv = C_EncryptInit(session, &cktest_aes_cbc_mechanism, aes_key_enc);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_ACTIVE, rv))
		goto out;

	data_len = 32;
	key_len = 32;
	rv = derive_sym_key(session, aes_key2, CKM_AES_ECB_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_FALSE, CK_TRUE);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_ACTIVE, rv))
		goto out;

	rv = C_EncryptFinal(session, NULL, NULL);
	/* Only check that the operation is no more active */
	if (!ADBG_EXPECT_TRUE(c, rv != CKR_BUFFER_TOO_SMALL))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Failure if parent key CKA_ENCRYPT is TRUE");

	data_len = 32;
	key_len = 32;
	rv = derive_sym_key(session, aes_key_enc, CKM_AES_ECB_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_FALSE, CK_TRUE);
	/*
	 * Not strictly expecting FUNCTION_FAILED but expecting a failure
	 * as we have added a restriction that keys with attribute CKA_ENCRYPT
	 * set can't be used for derivation.
	 */
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_FUNCTION_FAILED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Failure if parent key CKA_DERIVE is FALSE");

	rv = C_DestroyObject(session, aes_key1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   parent_template_wo_derive,
			   ARRAY_SIZE(parent_template_wo_derive),
			   &aes_key1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	data_len = 32;
	key_len = 32;
	rv = derive_sym_key(session, aes_key1, CKM_AES_ECB_ENCRYPT_DATA,
			    data_len, &derv_key_hdl, key_len, CKO_SECRET_KEY,
			    CKK_AES, CK_FALSE, CK_TRUE);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT, rv))
		goto out;

out:
	Do_ADBG_EndSubCase(c, NULL);

close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1017, xtest_pkcs11_test_1017,
		 "PKCS11: AES Key Derivation tests");

/* Digest test patterns */
static const char digest_test_pattern[] = "The quick brown fox jumps over the lazy dog";
static const char digest_test_pattern_empty[] = "";

/* MD5 checksums for digest test patterns */
static const uint8_t digest_test_pattern_md5[] = {
	0x9e, 0x10, 0x7d, 0x9d, 0x37, 0x2b, 0xb6, 0x82, 0x6b, 0xd8, 0x1d, 0x35,
	0x42, 0xa4, 0x19, 0xd6
};
static const uint8_t digest_test_pattern_empty_md5[] = {
	0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98,
	0xec, 0xf8, 0x42, 0x7e
};

/* SHA-1 checksums for digest test patterns */
static const uint8_t digest_test_pattern_sha1[] = {
	0x2f, 0xd4, 0xe1, 0xc6, 0x7a, 0x2d, 0x28, 0xfc, 0xed, 0x84, 0x9e, 0xe1,
	0xbb, 0x76, 0xe7, 0x39, 0x1b, 0x93, 0xeb, 0x12
};
static const uint8_t digest_test_pattern_empty_sha1[] = {
	0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef,
	0x95, 0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09
};

/* SHA-224 checksums for digest test patterns */
static const uint8_t digest_test_pattern_sha224[] = {
	0x73, 0x0e, 0x10, 0x9b, 0xd7, 0xa8, 0xa3, 0x2b, 0x1c, 0xb9, 0xd9, 0xa0,
	0x9a, 0xa2, 0x32, 0x5d, 0x24, 0x30, 0x58, 0x7d, 0xdb, 0xc0, 0xc3, 0x8b,
	0xad, 0x91, 0x15, 0x25
};
static const uint8_t digest_test_pattern_empty_sha224[] = {
	0xd1, 0x4a, 0x02, 0x8c, 0x2a, 0x3a, 0x2b, 0xc9, 0x47, 0x61, 0x02, 0xbb,
	0x28, 0x82, 0x34, 0xc4, 0x15, 0xa2, 0xb0, 0x1f, 0x82, 0x8e, 0xa6, 0x2a,
	0xc5, 0xb3, 0xe4, 0x2f
};

/* SHA-256 checksums for digest test patterns */
static const uint8_t digest_test_pattern_sha256[] = {
	0xd7, 0xa8, 0xfb, 0xb3, 0x07, 0xd7, 0x80, 0x94, 0x69, 0xca, 0x9a, 0xbc,
	0xb0, 0x08, 0x2e, 0x4f, 0x8d, 0x56, 0x51, 0xe4, 0x6d, 0x3c, 0xdb, 0x76,
	0x2d, 0x02, 0xd0, 0xbf, 0x37, 0xc9, 0xe5, 0x92
};
static const uint8_t digest_test_pattern_empty_sha256[] = {
	0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8,
	0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
	0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
};

/* SHA-384 checksums for digest test patterns */
static const uint8_t digest_test_pattern_sha384[] = {
	0xca, 0x73, 0x7f, 0x10, 0x14, 0xa4, 0x8f, 0x4c, 0x0b, 0x6d, 0xd4, 0x3c,
	0xb1, 0x77, 0xb0, 0xaf, 0xd9, 0xe5, 0x16, 0x93, 0x67, 0x54, 0x4c, 0x49,
	0x40, 0x11, 0xe3, 0x31, 0x7d, 0xbf, 0x9a, 0x50, 0x9c, 0xb1, 0xe5, 0xdc,
	0x1e, 0x85, 0xa9, 0x41, 0xbb, 0xee, 0x3d, 0x7f, 0x2a, 0xfb, 0xc9, 0xb1
};
static const uint8_t digest_test_pattern_empty_sha384[] = {
	0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e,
	0xb1, 0xb1, 0xe3, 0x6a, 0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43,
	0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda, 0x27, 0x4e, 0xde, 0xbf,
	0xe7, 0x6f, 0x65, 0xfb, 0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b
};

/* SHA-512 checksums for digest test patterns */
static const uint8_t digest_test_pattern_sha512[] = {
	0x07, 0xe5, 0x47, 0xd9, 0x58, 0x6f, 0x6a, 0x73, 0xf7, 0x3f, 0xba, 0xc0,
	0x43, 0x5e, 0xd7, 0x69, 0x51, 0x21, 0x8f, 0xb7, 0xd0, 0xc8, 0xd7, 0x88,
	0xa3, 0x09, 0xd7, 0x85, 0x43, 0x6b, 0xbb, 0x64, 0x2e, 0x93, 0xa2, 0x52,
	0xa9, 0x54, 0xf2, 0x39, 0x12, 0x54, 0x7d, 0x1e, 0x8a, 0x3b, 0x5e, 0xd6,
	0xe1, 0xbf, 0xd7, 0x09, 0x78, 0x21, 0x23, 0x3f, 0xa0, 0x53, 0x8f, 0x3d,
	0xb8, 0x54, 0xfe, 0xe6
};
static const uint8_t digest_test_pattern_empty_sha512[] = {
	0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd, 0xf1, 0x54, 0x28, 0x50,
	0xd6, 0x6d, 0x80, 0x07, 0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc,
	0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce, 0x47, 0xd0, 0xd1, 0x3c,
	0x5d, 0x85, 0xf2, 0xb0, 0xff, 0x83, 0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f,
	0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81, 0xa5, 0x38, 0x32, 0x7a,
	0xf9, 0x27, 0xda, 0x3e
};

#define DIGEST_TEST(_test_name, _mecha, _data, _digest) \
	{ \
		.test_name = _test_name, \
		.mecha = _mecha, \
		.data = _data, \
		.data_size = sizeof(_data) - 1, \
		.digest = _digest, \
		.digest_size = sizeof(_digest) \
	}

/* Digest simple test suite */
static struct {
	const char *test_name;
	CK_MECHANISM_TYPE mecha;
	const void *data;
	CK_ULONG data_size;
	const uint8_t *digest;
	CK_ULONG digest_size;
} digest_test_patterns[] = {
	DIGEST_TEST("CKM_SHA_1/empty", CKM_SHA_1, digest_test_pattern_empty,
		    digest_test_pattern_empty_sha1),
	DIGEST_TEST("CKM_SHA_1/test pattern", CKM_SHA_1, digest_test_pattern,
		    digest_test_pattern_sha1),
	DIGEST_TEST("CKM_SHA224/empty", CKM_SHA224, digest_test_pattern_empty,
		    digest_test_pattern_empty_sha224),
	DIGEST_TEST("CKM_SHA224/test pattern", CKM_SHA224, digest_test_pattern,
		    digest_test_pattern_sha224),
	DIGEST_TEST("CKM_SHA256/empty", CKM_SHA256, digest_test_pattern_empty,
		    digest_test_pattern_empty_sha256),
	DIGEST_TEST("CKM_SHA256/test pattern", CKM_SHA256, digest_test_pattern,
		    digest_test_pattern_sha256),
	DIGEST_TEST("CKM_SHA384/empty", CKM_SHA384, digest_test_pattern_empty,
		    digest_test_pattern_empty_sha384),
	DIGEST_TEST("CKM_SHA384/test pattern", CKM_SHA384, digest_test_pattern,
		    digest_test_pattern_sha384),
	DIGEST_TEST("CKM_SHA512/empty", CKM_SHA512, digest_test_pattern_empty,
		    digest_test_pattern_empty_sha512),
	DIGEST_TEST("CKM_SHA512/test pattern", CKM_SHA512, digest_test_pattern,
		    digest_test_pattern_sha512),
	/* Last: the token may not offer MD5, see cktest_skip_md5() */
	DIGEST_TEST("CKM_MD5/empty", CKM_MD5, digest_test_pattern_empty,
		    digest_test_pattern_empty_md5),
	DIGEST_TEST("CKM_MD5/test pattern", CKM_MD5, digest_test_pattern,
		    digest_test_pattern_md5),
};

static CK_ATTRIBUTE digest_generate_aes_object[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
	  sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &(CK_KEY_TYPE){ CKK_AES }, sizeof(CK_KEY_TYPE) },
	{ CKA_TOKEN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	{ CKA_PRIVATE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
};

static CK_ATTRIBUTE digest_generate_gensecret_object[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
	  sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &(CK_KEY_TYPE){ CKK_GENERIC_SECRET },
	  sizeof(CK_KEY_TYPE) },
	{ CKA_TOKEN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	{ CKA_PRIVATE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	{ CKA_VALUE_LEN, &(CK_ULONG){ 32 }, sizeof(CK_ULONG) },
};

static CK_ATTRIBUTE digest_data_object[] = {
	{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_DATA },
	  sizeof(CK_OBJECT_CLASS) },
	{ CKA_TOKEN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	{ CKA_PRIVATE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
};

static void xtest_pkcs11_test_1018(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	bool logged_in = false;
	uint8_t data[128] = { 0 };
	CK_ULONG data_size = 0;
	uint8_t digest[64] = { 0 };
	CK_ULONG digest_size = 0;
	const uint8_t *expect_digest = NULL;
	CK_ULONG expect_digest_size = 0;
	CK_MECHANISM mechanism = { CKM_MD5, NULL, 0 };
	uint8_t secret_data[128] = { 0 };
	CK_ULONG secret_data_size __maybe_unused = 0;
	CK_ATTRIBUTE digest_get_secret_value[] = {
		{ CKA_VALUE, &secret_data, sizeof(secret_data) },
	};
	CK_OBJECT_HANDLE key_handle = CK_INVALID_HANDLE;
#ifdef OPENSSL_FOUND
	EVP_MD_CTX *mdctx = NULL;
	unsigned char hash[EVP_MAX_MD_SIZE] = { 0 };
	unsigned int md_len = 0;
	int ret = 0;
#endif
	size_t i = 0;
	size_t n = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Test out simple successful cases with init+update+final*/
	for (i = 0; i < ARRAY_SIZE(digest_test_patterns); i++) {
		if (cktest_skip_md5(session, digest_test_patterns[i].mecha))
			continue;

		Do_ADBG_BeginSubCase(c, "Simple digest tests - update - %s",
				     digest_test_patterns[i].test_name);

		mechanism.mechanism = digest_test_patterns[i].mecha;
		memset(data, 0xCC, sizeof(data));
		memset(digest, 0xCC, sizeof(digest));
		digest_size = sizeof(digest);

		memcpy(data, digest_test_patterns[i].data,
		       digest_test_patterns[i].data_size);
		data_size = digest_test_patterns[i].data_size;

		expect_digest = digest_test_patterns[i].digest;
		expect_digest_size = digest_test_patterns[i].digest_size;

		rv = C_DigestInit(session, &mechanism);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		rv = C_DigestUpdate(session, data, data_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		rv = C_DigestFinal(session, digest, &digest_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		if (!ADBG_EXPECT_BUFFER(c, expect_digest, expect_digest_size,
					digest,	digest_size))
			goto out;

		/* Verify that end of buffer is still 0xCC */
		for (n = expect_digest_size; n < sizeof(digest); n++)
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, digest[n], ==,
							  0xCC))
				goto out;

		Do_ADBG_EndSubCase(c, NULL);
	}

	/* Test out simple successful cases */
	for (i = 0; i < ARRAY_SIZE(digest_test_patterns); i++) {
		if (cktest_skip_md5(session, digest_test_patterns[i].mecha))
			continue;

		Do_ADBG_BeginSubCase(c, "Simple digest tests - oneshot - %s",
				     digest_test_patterns[i].test_name);

		mechanism.mechanism = digest_test_patterns[i].mecha;
		memset(data, 0xCC, sizeof(data));
		memset(digest, 0xCC, sizeof(digest));
		digest_size = sizeof(digest);

		memcpy(data, digest_test_patterns[i].data,
		       digest_test_patterns[i].data_size);
		data_size = digest_test_patterns[i].data_size;

		expect_digest = digest_test_patterns[i].digest;
		expect_digest_size = digest_test_patterns[i].digest_size;

		rv = C_DigestInit(session, &mechanism);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		rv = C_Digest(session, data, data_size, digest, &digest_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		if (!ADBG_EXPECT_BUFFER(c, expect_digest, expect_digest_size,
					digest,	digest_size))
			goto out;

		/* Verify that end of buffer is still 0xCC */
		for (n = expect_digest_size; n < sizeof(digest); n++)
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, digest[n], ==,
							  0xCC))
				goto out;

		Do_ADBG_EndSubCase(c, NULL);
	}

	/* Test out key updates */

	Do_ADBG_BeginSubCase(c, "Simple digest tests - AES key update - SHA-256");

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	logged_in = true;

	/* Generate AES key */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   digest_generate_aes_object,
			   ARRAY_SIZE(digest_generate_aes_object),
			   &key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	memset(secret_data, 0xCC, sizeof(data));
	digest_get_secret_value[0].ulValueLen = sizeof(secret_data);

	/* Get value of generated secret for verification purposes */
	rv = C_GetAttributeValue(session, key_handle, digest_get_secret_value,
				 ARRAY_SIZE(digest_get_secret_value));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	secret_data_size = digest_get_secret_value[0].ulValueLen;

	/* Calculate digest with PKCS11 */
	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, data_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestKey(session, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestFinal(session, digest, &digest_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Verify digest with openssl */
#ifdef OPENSSL_FOUND
	mdctx = EVP_MD_CTX_create();
	if (!ADBG_EXPECT_NOT_NULL(c, mdctx))
		goto out;
	ret = EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	ret = EVP_DigestUpdate(mdctx, data, data_size);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	ret = EVP_DigestUpdate(mdctx, secret_data, secret_data_size);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	ret = EVP_DigestFinal_ex(mdctx, hash, &md_len);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	EVP_MD_CTX_destroy(mdctx);
	mdctx = NULL;

	if (!ADBG_EXPECT_BUFFER(c, hash, md_len, digest, digest_size))
		goto out;
#else
	Do_ADBG_Log("OpenSSL not available, skipping C_DigestKey verification");
#endif

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
	key_handle = CK_INVALID_HANDLE;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Simple digest tests - generic secret key update - SHA-256");

	/* Generate generic secret key */
	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   digest_generate_gensecret_object,
			   ARRAY_SIZE(digest_generate_gensecret_object),
			   &key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	memset(secret_data, 0xCC, sizeof(data));
	digest_get_secret_value[0].ulValueLen = sizeof(secret_data);

	/* Get value of generated secret for verification purposes */
	rv = C_GetAttributeValue(session, key_handle, digest_get_secret_value,
				 ARRAY_SIZE(digest_get_secret_value));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	secret_data_size = digest_get_secret_value[0].ulValueLen;

	/* Calculate digest with PKCS11 */
	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, data_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestKey(session, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestFinal(session, digest, &digest_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Verify digest with openssl */
#ifdef OPENSSL_FOUND
	mdctx = EVP_MD_CTX_create();
	if (!ADBG_EXPECT_NOT_NULL(c, mdctx))
		goto out;
	ret = EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	ret = EVP_DigestUpdate(mdctx, data, data_size);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	ret = EVP_DigestUpdate(mdctx, secret_data, secret_data_size);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	ret = EVP_DigestFinal_ex(mdctx, hash, &md_len);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, ret, ==, 1))
		goto out;
	EVP_MD_CTX_destroy(mdctx);
	mdctx = NULL;

	if (!ADBG_EXPECT_BUFFER(c, hash, md_len, digest, digest_size))
		goto out;
#else
	Do_ADBG_Log("OpenSSL not available, skipping C_DigestKey verification");
#endif

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
	key_handle = CK_INVALID_HANDLE;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Query digest size - C_DigestFinal");

	mechanism.mechanism = digest_test_patterns[0].mecha;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = 0;

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	expect_digest = digest_test_patterns[0].digest;
	expect_digest_size = digest_test_patterns[0].digest_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, data_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestFinal(session, NULL, &digest_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, digest_size, ==,
					  expect_digest_size))
		goto out;

	rv = C_DigestFinal(session, digest, &digest_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_BUFFER(c, expect_digest, expect_digest_size,
				digest,	digest_size))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Query digest size - C_Digest");

	mechanism.mechanism = digest_test_patterns[0].mecha;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = 0;

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	expect_digest = digest_test_patterns[0].digest;
	expect_digest_size = digest_test_patterns[0].digest_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Digest(session, data, data_size, NULL, &digest_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, digest_size, ==,
					  expect_digest_size))
		goto out;

	rv = C_Digest(session, data, data_size, digest, &digest_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_BUFFER(c, expect_digest, expect_digest_size,
				digest,	digest_size))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Query digest size - buffer too small");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = 0;

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, data_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestFinal(session, digest, &digest_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
		goto out;

	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, digest_size, ==, 32))
		goto out;

	rv = C_DigestFinal(session, digest, &digest_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	/* Test bad arguments & operation terminations */

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_DigestUpdate");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, NULL, 10);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto out;

	rv = C_DigestUpdate(session, data, data_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_DigestFinal with NULL digest");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, data_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestFinal(session, NULL, NULL);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto out;

	rv = C_DigestFinal(session, digest, &digest_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_DigestFinal with digest but NULL size");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestUpdate(session, data, data_size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestFinal(session, digest, NULL);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto out;

	rv = C_DigestFinal(session, digest, &digest_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_Digest with NULL data but non-zero size");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Digest(session, NULL, 10, digest, &digest_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto out;

	rv = C_Digest(session, data, data_size, digest, &digest_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_Digest with NULL digest");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Digest(session, data, data_size, NULL, NULL);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto out;

	rv = C_Digest(session, data, data_size, digest, &digest_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_DigestFinal with digest but NULL size");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Digest(session, data, data_size, digest, NULL);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto out;

	rv = C_Digest(session, data, data_size, digest, &digest_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_DigestKey with invalid key handle");

	rv = C_CreateObject(session, digest_data_object,
			    ARRAY_SIZE(digest_data_object), &key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestKey(session, 9999);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_HANDLE_INVALID, rv))
		goto out;

	rv = C_DigestKey(session, key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test bad arguments - C_DigestKey with non-secret key type");

	mechanism.mechanism = CKM_SHA256;

	memset(data, 0xCC, sizeof(data));
	memset(digest, 0xCC, sizeof(digest));
	digest_size = sizeof(digest);

	memcpy(data, digest_test_patterns[0].data,
	       digest_test_patterns[0].data_size);
	data_size = digest_test_patterns[0].data_size;

	rv = C_DigestInit(session, &mechanism);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DigestKey(session, key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_INDIGESTIBLE, rv))
		goto out;

	rv = C_DigestKey(session, key_handle);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out;

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
	key_handle = CK_INVALID_HANDLE;

out:
#ifdef OPENSSL_FOUND
	if (!ADBG_EXPECT_POINTER(c, NULL, mdctx)) {
		Do_ADBG_Log("Unexpected failure in openssl functions: %d",
			    ret);
		EVP_MD_CTX_destroy(mdctx);
	}
#endif

	Do_ADBG_EndSubCase(c, NULL);

	if (logged_in)
		ADBG_EXPECT_CK_OK(c, C_Logout(session));

	if (key_handle != CK_INVALID_HANDLE) {
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
		key_handle = CK_INVALID_HANDLE;
	}

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1018, xtest_pkcs11_test_1018,
		 "PKCS11: Digest tests");

/**
 *    0:d=0  hl=2 l=  22 cons: SEQUENCE
 *    2:d=1  hl=2 l=  20 cons:  SET
 *    4:d=2  hl=2 l=  18 cons:   SEQUENCE
 *    6:d=3  hl=2 l=   3 prim:    OBJECT            :commonName
 *   11:d=3  hl=2 l=  11 prim:    UTF8STRING        :common name
 */
static uint8_t subject_common_name[] = {
	0x30, 0x16, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
	0x0b, 0x63, 0x6f, 0x6d, 0x6d, 0x6f, 0x6e, 0x20, 0x6e, 0x61, 0x6d, 0x65
};

/**
 *    0:d=0  hl=2 l=   8 prim: OBJECT            :prime256v1
 */
static uint8_t ecdsa_nist_p256[] = {
	0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
	0x01, 0x07
};

/**
 *    0:d=0  hl=2 l=   5 prim: OBJECT            :secp384r1
 */
static uint8_t ecdsa_nist_p384[] = {
	0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22
};

/**
 *    0:d=0  hl=2 l=   5 prim: OBJECT            :secp521r1
 */
static uint8_t ecdsa_nist_p521[] = {
	0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23
};

#define EC_SIGN_TEST(_test_name, _mecha, _data) \
	{ \
		.test_name = _test_name, \
		.mecha = _mecha, \
		.data = _data, \
		.data_size = sizeof(_data) - 1, \
	}

/* List of elliptic curve signing multi stage digest mechas */
static struct {
	const char *test_name;
	CK_MECHANISM_TYPE mecha;
	const void *data;
	CK_ULONG data_size;
} ec_sign_tests[] = {
	EC_SIGN_TEST("CKM_ECDSA_SHA1", CKM_ECDSA_SHA1, digest_test_pattern),
	EC_SIGN_TEST("CKM_ECDSA_SHA224", CKM_ECDSA_SHA224, digest_test_pattern),
	EC_SIGN_TEST("CKM_ECDSA_SHA256", CKM_ECDSA_SHA256, digest_test_pattern),
	EC_SIGN_TEST("CKM_ECDSA_SHA384", CKM_ECDSA_SHA384, digest_test_pattern),
	EC_SIGN_TEST("CKM_ECDSA_SHA512", CKM_ECDSA_SHA512, digest_test_pattern),
};

static int test_ec_operations(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			      const char *curve_name, uint8_t *curve,
			      size_t curve_size)
{
	CK_RV rv = CKR_GENERAL_ERROR;

	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;

	CK_MECHANISM mechanism = {
		CKM_EC_KEY_PAIR_GEN, NULL, 0
	};
	CK_MECHANISM sign_mechanism = {
		CKM_ECDSA, NULL, 0
	};
	CK_BYTE id[] = { 123 };

	CK_ATTRIBUTE public_key_template[] = {
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, ecdsa_nist_p256, sizeof(ecdsa_nist_p256) }
	};

	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_TOKEN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SUBJECT, subject_common_name,
		  sizeof(subject_common_name) },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) }
	};

	CK_OBJECT_CLASS g_class = 0;
	CK_KEY_TYPE g_key_type = 0;
	CK_BYTE g_id[32] = { 0 };
	CK_DATE g_start_date = { 0 };
	CK_DATE g_end_date = { 0 };
	CK_BBOOL g_derive = CK_FALSE;
	CK_BBOOL g_local = CK_FALSE;
	CK_MECHANISM_TYPE g_keygen_mecha = 0;
	CK_BYTE g_subject[64] = { 0 };
	CK_BBOOL g_encrypt = CK_FALSE;
	CK_BBOOL g_verify = CK_FALSE;
	CK_BBOOL g_verify_recover = CK_FALSE;
	CK_BBOOL g_wrap = CK_FALSE;
	CK_BBOOL g_trusted = CK_FALSE;
	CK_BYTE g_public_key_info[1024] = { 0 };
	CK_BBOOL g_sensitive = CK_FALSE;
	CK_BBOOL g_decrypt = CK_FALSE;
	CK_BBOOL g_sign = CK_FALSE;
	CK_BBOOL g_sign_recover = CK_FALSE;
	CK_BBOOL g_unwrap = CK_FALSE;
	CK_BBOOL g_extract = CK_FALSE;
	CK_BBOOL g_asensitive = CK_FALSE;
	CK_BBOOL g_nextract = CK_FALSE;
	CK_BBOOL g_wrap_with_trusted = CK_FALSE;
	CK_BBOOL g_always_authenticate = CK_FALSE;

	CK_ATTRIBUTE get_public_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_ENCRYPT, &g_encrypt, sizeof(g_encrypt) },
		{ CKA_VERIFY, &g_verify, sizeof(g_verify) },
		{ CKA_VERIFY_RECOVER, &g_verify_recover, sizeof(g_verify_recover) },
		{ CKA_WRAP, &g_wrap, sizeof(g_wrap) },
		{ CKA_TRUSTED, &g_trusted, sizeof(g_trusted) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};

	CK_ATTRIBUTE get_private_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_SENSITIVE, &g_sensitive, sizeof(g_sensitive) },
		{ CKA_DECRYPT, &g_decrypt, sizeof(g_decrypt) },
		{ CKA_SIGN, &g_sign, sizeof(g_sign) },
		{ CKA_SIGN_RECOVER, &g_sign_recover, sizeof(g_sign_recover) },
		{ CKA_UNWRAP, &g_unwrap, sizeof(g_unwrap) },
		{ CKA_EXTRACTABLE, &g_extract, sizeof(g_extract) },
		{ CKA_ALWAYS_SENSITIVE, &g_asensitive, sizeof(g_asensitive) },
		{ CKA_NEVER_EXTRACTABLE, &g_nextract, sizeof(g_nextract) },
		{ CKA_WRAP_WITH_TRUSTED, &g_wrap_with_trusted, sizeof(g_wrap_with_trusted) },
		{ CKA_ALWAYS_AUTHENTICATE, &g_always_authenticate, sizeof(g_always_authenticate) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};

	uint8_t signature[512] = { 0 };
	CK_ULONG signature_len = 0;

	size_t i = 0;

	Do_ADBG_BeginSubCase(c, "%s: Generate key pair",
			     curve_name);

	public_key_template[3].pValue = curve;
	public_key_template[3].ulValueLen = curve_size;

	rv = C_GenerateKeyPair(session, &mechanism, public_key_template,
			       ARRAY_SIZE(public_key_template),
			       private_key_template,
			       ARRAY_SIZE(private_key_template),
			       &public_key, &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	/* reset get public key template */
	memset(g_id, 0, sizeof(g_id));
	memset(g_subject, 0, sizeof(g_subject));
	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	get_public_template[2].ulValueLen = sizeof(g_id);
	get_public_template[8].ulValueLen = sizeof(g_subject);
	get_public_template[14].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, public_key, get_public_template,
				 ARRAY_SIZE(get_public_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PUBLIC_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_EC) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_EC_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_encrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_trusted, ==, CK_FALSE))
		goto err_destr_obj;

	/* reset get private key template */
	memset(g_id, 0, sizeof(g_id));
	memset(g_subject, 0, sizeof(g_subject));
	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	get_private_template[2].ulValueLen = sizeof(g_id);
	get_private_template[8].ulValueLen = sizeof(g_subject);
	get_private_template[19].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, private_key, get_private_template,
				 ARRAY_SIZE(get_private_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PRIVATE_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_EC) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_EC_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_decrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_unwrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap_with_trusted, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_always_authenticate, ==, CK_FALSE))
		goto err_destr_obj;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c,
			     "%s: Sign & verify tests - oneshot - CKM_ECDSA",
			     curve_name);

	sign_mechanism.mechanism = CKM_ECDSA;
	memset(signature, 0, sizeof(signature));
	signature_len = sizeof(signature);

	rv = C_SignInit(session, &sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_Sign(session, (void *)digest_test_pattern_sha256,
		    sizeof(digest_test_pattern_sha256), (void *)signature,
		    &signature_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_VerifyInit(session, &sign_mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_Verify(session, (void *)digest_test_pattern_sha256,
		    sizeof(digest_test_pattern_sha256), (void *)signature,
		    signature_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	Do_ADBG_EndSubCase(c, NULL);

	for (i = 0; i < ARRAY_SIZE(ec_sign_tests); i++) {
		Do_ADBG_BeginSubCase(c, "%s: Sign & verify - oneshot - %s",
				     curve_name, ec_sign_tests[i].test_name);

		sign_mechanism.mechanism = ec_sign_tests[i].mecha;
		memset(signature, 0, sizeof(signature));
		signature_len = sizeof(signature);

		rv = C_SignInit(session, &sign_mechanism, private_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Sign(session, (void *)ec_sign_tests[i].data,
			    ec_sign_tests[i].data_size,
			    (void *)signature, &signature_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_VerifyInit(session, &sign_mechanism, public_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Verify(session, (void *)ec_sign_tests[i].data,
			      ec_sign_tests[i].data_size,
			      (void *)signature, signature_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		Do_ADBG_EndSubCase(c, NULL);
	}

	Do_ADBG_BeginSubCase(c, "%s: Destroy keys", curve_name);

	rv = C_DestroyObject(session, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_DestroyObject(session, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	return 1;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));
err:
	Do_ADBG_EndSubCase(c, NULL);

	return 0;
}

/* CK_MECHANISM_INFO key sizes: EC and EdDSA give the field size in bits */
static bool check_mechanism_key_sizes(ADBG_Case_t *c, CK_SLOT_ID slot,
				      CK_MECHANISM_TYPE type, CK_ULONG min,
				      CK_ULONG max)
{
	CK_MECHANISM_INFO info = { };
	CK_RV rv = CKR_GENERAL_ERROR;

	rv = C_GetMechanismInfo(slot, type, &info);

	return ADBG_EXPECT_CK_OK(c, rv) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, min) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, max);
}

/* The field size of EdDSA is 255 bits, Ed25519, to 448 with Ed448 */
static bool check_eddsa_key_sizes(ADBG_Case_t *c, CK_SLOT_ID slot,
				  CK_MECHANISM_TYPE type)
{
	CK_MECHANISM_INFO info = { };
	CK_RV rv = CKR_GENERAL_ERROR;

	rv = C_GetMechanismInfo(slot, type, &info);

	return ADBG_EXPECT_CK_OK(c, rv) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 255) &&
	       ADBG_EXPECT_TRUE(c, info.ulMaxKeySize == 255 ||
				   info.ulMaxKeySize == 448);
}

static void xtest_pkcs11_test_1019(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	int ret = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	/* P-192 to P-521 */
	if (!check_mechanism_key_sizes(c, slot, CKM_EC_KEY_PAIR_GEN, 192,
				       521) ||
	    !check_mechanism_key_sizes(c, slot, CKM_ECDSA, 192, 521))
		goto close_lib;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ret = test_ec_operations(c, session, "P-256", ecdsa_nist_p256,
				 sizeof(ecdsa_nist_p256));
	if (!ret)
		goto out;
	ret = test_ec_operations(c, session, "P-384", ecdsa_nist_p384,
				 sizeof(ecdsa_nist_p384));
	if (!ret)
		goto out;

	if (level > 0) {
		ret = test_ec_operations(c, session, "P-521", ecdsa_nist_p521,
					 sizeof(ecdsa_nist_p521));
		if (!ret)
			goto out;
	}
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1019, xtest_pkcs11_test_1019,
		 "PKCS11: Elliptic Curve key generation and signing");

#define WRAPPED_TEST_KEY_SIZE	48

/*
 * The token does not return attribute arrays (CKA_WRAP_TEMPLATE and
 * others): they read as unavailable, and the other attributes of the same
 * request, before and after them, are still returned.
 */
static bool get_template_attributes(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				    CK_OBJECT_HANDLE key)
{
	CK_BBOOL sensitive = CK_FALSE;
	CK_ATTRIBUTE nested[] = {
		{ CKA_SENSITIVE, &sensitive, sizeof(sensitive) },
	};
	CK_ULONG value_len = 0;
	CK_BBOOL wrap = CK_FALSE;
	CK_ATTRIBUTE get[] = {
		{ CKA_WRAP_TEMPLATE, NULL, 0 },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
		{ CKA_UNWRAP_TEMPLATE, nested, sizeof(nested) },
		{ CKA_WRAP, &wrap, sizeof(wrap) },
	};
	CK_RV rv = CKR_GENERAL_ERROR;

	rv = C_GetAttributeValue(session, key, get, ARRAY_SIZE(get));

	return ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_TYPE_INVALID, rv) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, get[0].ulValueLen, ==,
					    CK_UNAVAILABLE_INFORMATION) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, get[2].ulValueLen, ==,
					    CK_UNAVAILABLE_INFORMATION) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, get[1].ulValueLen, ==,
					    sizeof(value_len)) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, value_len, ==, 16) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, get[3].ulValueLen, ==,
					    sizeof(wrap)) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, wrap, ==, CK_TRUE);
}

static void xtest_pkcs11_test_1020(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE wrapping_key1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE wrapping_key2 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE wrapping_key_inv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key_sz24 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key_sens = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key_inv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped_key = CK_INVALID_HANDLE;
	CK_ATTRIBUTE set_w_unw_template[] = {
		{ CKA_WRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE set_wwt_template[] = {
		{ CKA_WRAP_WITH_TRUSTED, &(CK_BBOOL){ CK_TRUE },
		  sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE set_trusted_template[] = {
		{ CKA_TRUSTED, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE wrap_template[] = {
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE unwrap_template[] = {
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE wrapping_key_template[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE wrapping_key_temp_w_indirect[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_WRAP_TEMPLATE, &wrap_template, sizeof(wrap_template) },
		{ CKA_UNWRAP_TEMPLATE, &unwrap_template,
		  sizeof(unwrap_template) },
	};
	CK_ATTRIBUTE unwrap_template2[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_AES }, sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
	};
	CK_ATTRIBUTE wrapping_key_temp_w_indirect2[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP_TEMPLATE, &unwrap_template2,
		  sizeof(unwrap_template2) },
	};
	CK_ATTRIBUTE wrapping_key_template_inv1[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE key_template[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE key_template_sens[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE key_template_inv1[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE key_sz24_template[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 24 }, sizeof(CK_ULONG) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE new_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_GENERIC_SECRET },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE}, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE new_key_template_sens[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_AES }, sizeof(CK_KEY_TYPE) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE new_key_template2[] = {
		{ CKA_DERIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE new_key_template3[] = {
		{ CKA_VALUE_LEN, &(CK_ULONG){ 16 }, sizeof(CK_ULONG) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE new_key_template4[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_GENERIC_SECRET },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_BBOOL g_extract = CK_FALSE;
	CK_BBOOL g_sensitive = CK_TRUE;
	CK_BBOOL g_nextract = CK_TRUE;
	CK_BBOOL g_asensitive = CK_TRUE;
	CK_BBOOL g_local = CK_TRUE;
	CK_BBOOL g_token = CK_FALSE;
	CK_BBOOL g_derive = CK_FALSE;
	CK_OBJECT_CLASS g_class = CKO_VENDOR_DEFINED;
	CK_KEY_TYPE g_key_type = CKK_VENDOR_DEFINED;
	uint8_t g_val[WRAPPED_TEST_KEY_SIZE] = { 0 };
	CK_ULONG key_len = 0;
	uint8_t g_unwrapped_val[WRAPPED_TEST_KEY_SIZE] = { 0 };
	CK_ULONG unwrapped_key_len = 0;
	/* Keep last attribute as CKA_VALUE */
	CK_ATTRIBUTE get_template_unwrapped[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_EXTRACTABLE, &g_extract, sizeof(g_extract) },
		{ CKA_SENSITIVE, &g_sensitive, sizeof(g_sensitive) },
		{ CKA_NEVER_EXTRACTABLE, &g_nextract, sizeof(g_nextract) },
		{ CKA_ALWAYS_SENSITIVE, &g_asensitive, sizeof(g_asensitive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_TOKEN, &g_token, sizeof(g_token) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_VALUE_LEN, &unwrapped_key_len, sizeof(unwrapped_key_len) },
		{ CKA_VALUE, g_unwrapped_val, sizeof(g_unwrapped_val) },
	};
	CK_ATTRIBUTE get_template[] = {
		{ CKA_VALUE_LEN, &key_len, sizeof(key_len) },
		{ CKA_VALUE, g_val, sizeof(g_val) },
	};
	uint8_t buf[WRAPPED_TEST_KEY_SIZE] = { 0 };
	CK_ULONG size = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Wrapping Key - AES Key */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   wrapping_key_template,
			   ARRAY_SIZE(wrapping_key_template), &wrapping_key1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	/* Key to be wrapped - AES key */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   key_template, ARRAY_SIZE(key_template),
			   &key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	Do_ADBG_BeginSubCase(c, "Test key wrap with AES ECB");

	/*
	 * Test NULL buffer and NULL out_size to verify bad argument processing
	 */
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       NULL, NULL);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD, rv))
		goto out;

	/*
	 * Test NULL buffer case with size as 0 to get the out_size
	 */
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       NULL, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, <=, sizeof(buf)))
		goto out;

	/*
	 * Test NULL buffer case with size non zero size to get the out_size
	 */
	size = 1;
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       NULL, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, <=, sizeof(buf)))
		goto out;

	/* Test short buffer */
	size = 12;
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, <=, sizeof(buf)))
		goto out;

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Get the size of the original key which was wrapped in key_len.
	 * This will be compared to the length of the key after unwrapping.
	 */
	rv = C_GetAttributeValue(session, key, get_template,
				 ARRAY_SIZE(get_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test key unwrap with AES ECB");

	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, buf,
			 size, new_key_template, ARRAY_SIZE(new_key_template),
			 &unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * The key created after unwrapping should have CKA_LOCAL = FALSE,
	 * CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE as FALSE.
	 * Default value of CKA_EXTRACTABLE if not specified in the template
	 * is TRUE. We have deliberately set CKA_SENSITIVE to false for
	 * both original key and unwrapped_key. This is done to be able to
	 * extract the value of keys and compare them. This is done mainly
	 * for testing. In actual examples, we expect CKA_SENSITIVE of keys
	 * to be wrapped to be TRUE.
	 */
	rv = C_GetAttributeValue(session, unwrapped_key, get_template_unwrapped,
				 ARRAY_SIZE(get_template_unwrapped));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, g_unwrapped_val, unwrapped_key_len, g_val,
				key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==,
					  CKK_GENERIC_SECRET) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE))
		goto out;

	rv = C_DestroyObject(session, unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Invalid UnWrap cases");

	/* Failure when unwrapping as a private session key */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, buf,
			 size, new_key_template4, ARRAY_SIZE(new_key_template4),
			 &unwrapped_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto out;

	/* Provide incomplete template */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, buf,
			 size, new_key_template2, ARRAY_SIZE(new_key_template2),
			 &unwrapped_key);

	/*
	 * The error code can also be CKR_TEMPLATE_INCOMPLETE. The
	 * current implementation returns CKR_TEMPLATE_INCONSISTENT
	 */
	if (!ADBG_EXPECT_TRUE(c, rv == CKR_TEMPLATE_INCOMPLETE ||
				 rv == CKR_TEMPLATE_INCONSISTENT))
		goto out;

	/* Try unwrapping with a key without CKA_UNWRAP */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, key, buf, size,
			 new_key_template, ARRAY_SIZE(new_key_template),
			 &unwrapped_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Invalid Wrap cases");

	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   wrapping_key_template_inv1,
			   ARRAY_SIZE(wrapping_key_template_inv1),
			   &wrapping_key_inv);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Wrapping key used without CKA_WRAP set */
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key_inv,
		       key, buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPING_KEY_TYPE_INCONSISTENT, rv))
		goto out;

	rv = C_DestroyObject(session, wrapping_key_inv);
	ADBG_EXPECT_CK_OK(c, rv);

	/* Use invalid wrapping key handle */
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key_inv,
		       key, buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPING_KEY_HANDLE_INVALID, rv))
		goto out;

	/* CKA_EXTRACTABLE attribute of the key to be wrapped is CKA_FALSE */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   key_template_inv1, ARRAY_SIZE(key_template_inv1),
			   &key_inv);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1,
		       key_inv, buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_UNEXTRACTABLE, rv))
		goto out;

	rv = C_DestroyObject(session, key_inv);
	ADBG_EXPECT_CK_OK(c, rv);

	/* Use invalid key handle */
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1,
		       key_inv, buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_HANDLE_INVALID, rv))
		goto out;

	/* Try wrapping the wrapping key */
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1,
		       wrapping_key1, buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPING_KEY_HANDLE_INVALID, rv))
		goto out;

	/* Use invalid mechanism */
	rv = C_WrapKey(session, &cktest_hmac_md5_mechanism, wrapping_key1, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_INVALID, rv))
		goto out;

	/* Try wrapping when an operation is already active */
	rv = C_EncryptInit(session, &cktest_aes_cbc_mechanism, key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_ACTIVE, rv))
		goto out;

	rv = C_EncryptFinal(session, NULL, NULL);
	/* Only check that the operation is no more active */
	if (!ADBG_EXPECT_TRUE(c, rv != CKR_BUFFER_TOO_SMALL))
		goto out;

	/*
	 * Try wrapping using CKK_GENERIC_SECRET when mechanism used is
	 * AES_ECB. Generate a secret key object in rw session.
	 */
	rv = C_GenerateKey(session, &cktest_gensecret_keygen_mechanism,
			   cktest_generate_gensecret_object_valid1,
			   ARRAY_SIZE(cktest_generate_gensecret_object_valid1),
			   &key_inv);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Make the Generic secret key wrapping/unwrapping key */
	rv = C_SetAttributeValue(session, key_inv, set_w_unw_template,
				 ARRAY_SIZE(set_w_unw_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, key_inv, key, buf,
		       &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPING_KEY_TYPE_INCONSISTENT, rv))
		goto out;

	rv = C_DestroyObject(session, key_inv);
	ADBG_EXPECT_CK_OK(c, rv);

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Wrap with different length key");

	/* Generate Key of size 192 bits */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   key_sz24_template, ARRAY_SIZE(key_sz24_template),
			   &key_sz24);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	size = 0;
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1,
		       key_sz24, buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, ==, 32))
		goto out;

	size = 24;
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1,
		       key_sz24, buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, ==, 32))
		goto out;

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1,
		       key_sz24, buf, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, ==, 32))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test Wrap/Unwrap with indirect template");

	/* Wrapping Key with indirect templates - AES Key */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   wrapping_key_temp_w_indirect,
			   ARRAY_SIZE(wrapping_key_temp_w_indirect),
			   &wrapping_key2);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (!ADBG_EXPECT_TRUE(c, get_template_attributes(c, session,
							 wrapping_key2)))
		goto out;

	/*
	 * Attribute mismatch with CKA_WRAP_TEMPLATE.
	 * Error expected when wrapping a key whose template doesn't match with
	 * the CKA_WRAP_TEMPLATE in the wrapping_key. In this example, the
	 * CKA_WRAP_TEMPLATE expects CKA_SENSITIVE of the key to be wrapped to
	 * be TRUE which is not the case here.
	 */
	size = sizeof(buf);
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_HANDLE_INVALID, rv))
		goto out;

	/* Generate SENSITIVE Key */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   key_template_sens, ARRAY_SIZE(key_template_sens),
			   &key_sens);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2,
		       key_sens, buf, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Unwrap to create key with SENSITIVE set as FALSE.
	 * This should fail as indirect attribute CKA_UNWRAP_TEMPLATE restricts
	 * creation of key with CKA_SENSITIVE as FALSE.
	 */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2, buf,
			 size, new_key_template, ARRAY_SIZE(new_key_template),
			 &unwrapped_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT, rv))
		goto out;

	/* Unwrap a wrapped sensitive key to create a SENSITIVE key */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2, buf,
			 size, new_key_template_sens,
			 ARRAY_SIZE(new_key_template_sens), &unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Get the attributes of created. Skip last attribute in
	 * get_template_wrapped as that is CKA_VALUE which would give an
	 * error for a sensitive key
	 */
	rv = C_GetAttributeValue(session, unwrapped_key, get_template_unwrapped,
				 ARRAY_SIZE(get_template_unwrapped) - 1);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, unwrapped_key_len, ==, key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_AES) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE))
		goto out;

	if (!ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped_key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, wrapping_key2)) ||
	    !ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_sens)))
		goto out;

	/* Create wrapping key with indirect template specifying class & key */
	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   wrapping_key_temp_w_indirect2,
			   ARRAY_SIZE(wrapping_key_temp_w_indirect2),
			   &wrapping_key2);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	size = sizeof(buf);
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Use minimal new key template just specifying attribute of key */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2, buf,
			 size, new_key_template2, ARRAY_SIZE(new_key_template2),
			 &unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, unwrapped_key, get_template_unwrapped,
				 ARRAY_SIZE(get_template_unwrapped) - 1);

	/* Destroy created token object */
	if (!ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped_key)))
		goto out;

	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, unwrapped_key_len, ==, key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_AES) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE))
		goto out;

	/*
	 * Unwrap with NULL template when CKA_UNWRAP_TEMPLATE has all
	 * attributes to generate a key
	 */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2, buf,
			 size, NULL, 0, &unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, unwrapped_key, get_template_unwrapped,
				 ARRAY_SIZE(get_template_unwrapped) - 1);

	/* Destroy created token object */
	if (!ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped_key)))
		goto out;

	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, unwrapped_key_len, ==, key_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_SECRET_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_AES) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_token, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_FALSE)) {
		goto out;
	}

	/* Unwrap and try create a Private token object */
	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key2, buf,
			 size, new_key_template3, ARRAY_SIZE(new_key_template3),
			 &unwrapped_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Test usage of CKA_WRAP_WITH_TRUSTED");

	/* Set Attribute WRAP_WITH_TRUSTED on the key */
	rv = C_SetAttributeValue(session, key, set_wwt_template,
				 ARRAY_SIZE(set_wwt_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/*
	 * Try wrapping the key with attribute CKA_WRAP_WITH_TRUSTED with
	 * normal wrapping key
	 */
	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_NOT_WRAPPABLE, rv))
		goto out;

	/* Login as SO in RW session */
	rv = C_Login(session, CKU_SO, test_token_so_pin,
		     sizeof(test_token_so_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_SetAttributeValue(session, wrapping_key1, set_trusted_template,
				 ARRAY_SIZE(set_trusted_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_CK_OK(c, C_Logout(session)))
		goto out;

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, wrapping_key1, key,
		       buf, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

out:
	Do_ADBG_EndSubCase(c, NULL);
close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));

close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1020, xtest_pkcs11_test_1020,
		 "PKCS11: AES Key Wrap/UnWrap tests");

#define RSA_SIGN_TEST(_test_name, _mecha, _data) \
	{ \
		.test_name = _test_name, \
		.mecha = _mecha, \
		.data = _data, \
		.data_size = sizeof(_data) - 1, \
	}

/* List of RSA PKCS signing multi stage digest mechanisms */
static struct {
	const char *test_name;
	CK_MECHANISM_TYPE mecha;
	const void *data;
	CK_ULONG data_size;
} rsa_pkcs_sign_tests[] = {
#ifndef CFG_CRYPTO_SE05X
	RSA_SIGN_TEST("CKM_MD5_RSA_PKCS", CKM_MD5_RSA_PKCS,
		      digest_test_pattern),
#endif
	RSA_SIGN_TEST("CKM_SHA1_RSA_PKCS", CKM_SHA1_RSA_PKCS,
		      digest_test_pattern),
	RSA_SIGN_TEST("CKM_SHA224_RSA_PKCS", CKM_SHA224_RSA_PKCS,
		      digest_test_pattern),
	RSA_SIGN_TEST("CKM_SHA256_RSA_PKCS", CKM_SHA256_RSA_PKCS,
		      digest_test_pattern),
	RSA_SIGN_TEST("CKM_SHA384_RSA_PKCS", CKM_SHA384_RSA_PKCS,
		      digest_test_pattern),
	RSA_SIGN_TEST("CKM_SHA512_RSA_PKCS", CKM_SHA512_RSA_PKCS,
		      digest_test_pattern),
};

static int test_rsa_pkcs_operations(ADBG_Case_t *c,
				    CK_SESSION_HANDLE session,
				    const char *rsa_name, uint32_t rsa_bits)
{
	CK_RV rv = CKR_GENERAL_ERROR;

	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;

	CK_MECHANISM mechanism = {
		CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0
	};
	CK_MECHANISM sign_mechanism = {
		CKM_RSA_PKCS, NULL, 0
	};
	CK_ULONG modulus_bits = 0;
	CK_BYTE public_exponent[] = { 1, 0, 1 };
	CK_BYTE id[] = { 123 };

	CK_ATTRIBUTE public_key_template[] = {
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS_BITS, &modulus_bits, sizeof(CK_ULONG) },
		{ CKA_PUBLIC_EXPONENT, public_exponent,
		  sizeof(public_exponent) }
	};

	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_TOKEN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SUBJECT, subject_common_name,
		  sizeof(subject_common_name) },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) }
	};

	CK_OBJECT_CLASS g_class = 0;
	CK_KEY_TYPE g_key_type = 0;
	CK_BYTE g_id[32] = { 0 };
	CK_DATE g_start_date = { 0 };
	CK_DATE g_end_date = { 0 };
	CK_BBOOL g_derive = CK_FALSE;
	CK_BBOOL g_local = CK_FALSE;
	CK_MECHANISM_TYPE g_keygen_mecha = 0;
	CK_BYTE g_subject[64] = { 0 };
	CK_BBOOL g_encrypt = CK_FALSE;
	CK_BBOOL g_verify = CK_FALSE;
	CK_BBOOL g_verify_recover = CK_FALSE;
	CK_BBOOL g_wrap = CK_FALSE;
	CK_BBOOL g_trusted = CK_FALSE;
	CK_BYTE g_public_key_info[1024] = { 0 };
	CK_BBOOL g_sensitive = CK_FALSE;
	CK_BBOOL g_decrypt = CK_FALSE;
	CK_BBOOL g_sign = CK_FALSE;
	CK_BBOOL g_sign_recover = CK_FALSE;
	CK_BBOOL g_unwrap = CK_FALSE;
	CK_BBOOL g_extract = CK_FALSE;
	CK_BBOOL g_asensitive = CK_FALSE;
	CK_BBOOL g_nextract = CK_FALSE;
	CK_BBOOL g_wrap_with_trusted = CK_FALSE;
	CK_BBOOL g_always_authenticate = CK_FALSE;

	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE get_public_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_ENCRYPT, &g_encrypt, sizeof(g_encrypt) },
		{ CKA_VERIFY, &g_verify, sizeof(g_verify) },
		{ CKA_VERIFY_RECOVER, &g_verify_recover, sizeof(g_verify_recover) },
		{ CKA_WRAP, &g_wrap, sizeof(g_wrap) },
		{ CKA_TRUSTED, &g_trusted, sizeof(g_trusted) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};

	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE get_private_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_SENSITIVE, &g_sensitive, sizeof(g_sensitive) },
		{ CKA_DECRYPT, &g_decrypt, sizeof(g_decrypt) },
		{ CKA_SIGN, &g_sign, sizeof(g_sign) },
		{ CKA_SIGN_RECOVER, &g_sign_recover, sizeof(g_sign_recover) },
		{ CKA_UNWRAP, &g_unwrap, sizeof(g_unwrap) },
		{ CKA_EXTRACTABLE, &g_extract, sizeof(g_extract) },
		{ CKA_ALWAYS_SENSITIVE, &g_asensitive, sizeof(g_asensitive) },
		{ CKA_NEVER_EXTRACTABLE, &g_nextract, sizeof(g_nextract) },
		{ CKA_WRAP_WITH_TRUSTED, &g_wrap_with_trusted, sizeof(g_wrap_with_trusted) },
		{ CKA_ALWAYS_AUTHENTICATE, &g_always_authenticate, sizeof(g_always_authenticate) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};

	uint8_t signature[512] = { 0 };
	CK_ULONG signature_len = 0;

	size_t i = 0;

	Do_ADBG_BeginSubCase(c, "%s: Generate key pair", rsa_name);

	modulus_bits = rsa_bits;

	rv = C_GenerateKeyPair(session, &mechanism, public_key_template,
			       ARRAY_SIZE(public_key_template),
			       private_key_template,
			       ARRAY_SIZE(private_key_template),
			       &public_key, &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	/* reset get public key template */
	memset(g_id, 0, sizeof(g_id));
	assert(get_public_template[2].type == CKA_ID);
	get_public_template[2].ulValueLen = sizeof(g_id);

	memset(g_subject, 0, sizeof(g_subject));
	assert(get_public_template[8].type == CKA_SUBJECT);
	get_public_template[8].ulValueLen = sizeof(g_subject);

	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	assert(get_public_template[14].type == CKA_PUBLIC_KEY_INFO);
	get_public_template[14].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, public_key, get_public_template,
				 ARRAY_SIZE(get_public_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PUBLIC_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_RSA) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_RSA_PKCS_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_encrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_trusted, ==, CK_FALSE))
		goto err_destr_obj;

	/* reset get private key template */
	memset(g_id, 0, sizeof(g_id));
	assert(get_private_template[2].type == CKA_ID);
	get_private_template[2].ulValueLen = sizeof(g_id);

	memset(g_subject, 0, sizeof(g_subject));
	assert(get_private_template[8].type == CKA_SUBJECT);
	get_private_template[8].ulValueLen = sizeof(g_subject);

	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	assert(get_private_template[19].type == CKA_PUBLIC_KEY_INFO);
	get_private_template[19].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, private_key, get_private_template,
				 ARRAY_SIZE(get_private_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PRIVATE_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_RSA) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_RSA_PKCS_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_decrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_unwrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap_with_trusted, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_always_authenticate, ==, CK_FALSE))
		goto err_destr_obj;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c,
			     "%s: Sign & verify tests - oneshot - CKM_RSA_PKCS",
			     rsa_name);

	sign_mechanism.mechanism = CKM_RSA_PKCS;
	memset(signature, 0, sizeof(signature));
	signature_len = sizeof(signature);

	rv = C_SignInit(session, &sign_mechanism, private_key);
	if (rv == CKR_MECHANISM_INVALID) {
		Do_ADBG_Log("CKM_RSA_PKCS is not supported (CFG_CRYPTO_RSASSA_NA1 maybe disabled), skip test");
		goto non_prehashed_rsa_tests;
	}
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_Sign(session, (void *)digest_test_pattern_sha256,
		    sizeof(digest_test_pattern_sha256), (void *)signature,
		    &signature_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_VerifyInit(session, &sign_mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_Verify(session, (void *)digest_test_pattern_sha256,
		      sizeof(digest_test_pattern_sha256), (void *)signature,
		      signature_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	rv = C_VerifyInit(session, &sign_mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_obj;

	/*
	 * Use decreased length to represent "corrupted" message
	 * of a different length
	 */
	rv = C_Verify(session, (void *)digest_test_pattern_sha256,
		      sizeof(digest_test_pattern_sha256) - 1, (void *)signature,
		      signature_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID, rv))
		goto err_destr_obj;

non_prehashed_rsa_tests:

	for (i = 0; i < ARRAY_SIZE(rsa_pkcs_sign_tests); i++) {
		if (cktest_skip_md5(session, rsa_pkcs_sign_tests[i].mecha))
			continue;

		/*
		 * Note: this order of end/begin here is just to get ADBG
		 * SubCases in sync with error handling.
		 */
		Do_ADBG_EndSubCase(c, NULL);

		Do_ADBG_BeginSubCase(c, "%s: Sign & verify - oneshot - %s",
				     rsa_name,
				     rsa_pkcs_sign_tests[i].test_name);

		sign_mechanism.mechanism = rsa_pkcs_sign_tests[i].mecha;
		memset(signature, 0, sizeof(signature));
		signature_len = sizeof(signature);

		rv = C_SignInit(session, &sign_mechanism, private_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Sign(session, (void *)rsa_pkcs_sign_tests[i].data,
			    rsa_pkcs_sign_tests[i].data_size,
			    (void *)signature, &signature_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_VerifyInit(session, &sign_mechanism, public_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Verify(session, (void *)rsa_pkcs_sign_tests[i].data,
			      rsa_pkcs_sign_tests[i].data_size,
			      (void *)signature, signature_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_VerifyInit(session, &sign_mechanism, public_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		/*
		* Use decreased length to represent "corrupted" message
		* of a different length
		*/
		rv = C_Verify(session, (void *)rsa_pkcs_sign_tests[i].data,
			      rsa_pkcs_sign_tests[i].data_size - 1,
			      (void *)signature, signature_len);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID, rv))
			goto err_destr_obj;
	}

	rv = C_DestroyObject(session, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_pub_obj;

	rv = C_DestroyObject(session, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	return 1;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
err_destr_pub_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));
err:
	Do_ADBG_EndSubCase(c, NULL);

	return 0;
}

static void xtest_pkcs11_test_1021(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	int ret = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ret = test_rsa_pkcs_operations(c, session, "RSA-1024", 1024);
	if (!ret)
		goto out;
	ret = test_rsa_pkcs_operations(c, session, "RSA-2048", 2048);
	if (!ret)
		goto out;
	if (level > 0) {
		ret = test_rsa_pkcs_operations(c, session, "RSA-3072", 3072);
		if (!ret)
			goto out;
		ret = test_rsa_pkcs_operations(c, session, "RSA-4096", 4096);
		if (!ret)
			goto out;
	}
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1021, xtest_pkcs11_test_1021,
		 "PKCS11: RSA PKCS key generation and signing");

#define RSA_PSS_HASH_SIGN_TEST(_test_name, _min_rsa_bits, _mecha, _hash_algo, _mgf_algo, \
			       _salt_len, _data) \
	{ \
		.test_name = _test_name, \
		.min_rsa_bits = _min_rsa_bits, \
		.mecha = _mecha, \
		.hash_algo = _hash_algo, \
		.mgf_algo = _mgf_algo, \
		.salt_len = _salt_len, \
		.data = _data, \
		.data_size = sizeof(_data), \
	}

#define RSA_PSS_CSTR_SIGN_TEST(_test_name, _min_rsa_bits, _mecha, _hash_algo, \
			       _mgf_algo, _salt_len, _data) \
	{ \
		.test_name = _test_name, \
		.min_rsa_bits = _min_rsa_bits, \
		.mecha = _mecha, \
		.hash_algo = _hash_algo, \
		.mgf_algo = _mgf_algo, \
		.salt_len = _salt_len, \
		.data = _data, \
		.data_size = sizeof(_data) - 1, \
	}

/* List of RSA PSS signing multi stage digest mechanisms */
static struct {
	const char *test_name;
	uint32_t min_rsa_bits;
	CK_MECHANISM_TYPE mecha;
	CK_MECHANISM_TYPE hash_algo;
	CK_RSA_PKCS_MGF_TYPE mgf_algo;
	CK_ULONG salt_len;
	const void *data;
	CK_ULONG data_size;
} rsa_pss_sign_tests[] = {
	RSA_PSS_HASH_SIGN_TEST("RSA-PSS/SHA1", 1024, CKM_RSA_PKCS_PSS,
			       CKM_SHA_1, CKG_MGF1_SHA1, 20,
			       digest_test_pattern_sha1),
	RSA_PSS_CSTR_SIGN_TEST("RSA-PSS/SHA1/mech", 1024,
			       CKM_SHA1_RSA_PKCS_PSS, CKM_SHA_1, CKG_MGF1_SHA1,
			       20, digest_test_pattern),
	RSA_PSS_HASH_SIGN_TEST("RSA-PSS/SHA224", 1024, CKM_RSA_PKCS_PSS,
			       CKM_SHA224, CKG_MGF1_SHA224, 28,
			       digest_test_pattern_sha224),
	RSA_PSS_CSTR_SIGN_TEST("RSA-PSS/SHA224/mech", 1024,
			       CKM_SHA224_RSA_PKCS_PSS, CKM_SHA224,
			       CKG_MGF1_SHA224, 28, digest_test_pattern),
	RSA_PSS_HASH_SIGN_TEST("RSA-PSS/SHA256", 1024, CKM_RSA_PKCS_PSS,
			       CKM_SHA256, CKG_MGF1_SHA256, 32,
			       digest_test_pattern_sha256),
	RSA_PSS_CSTR_SIGN_TEST("RSA-PSS/SHA256/mech", 1024,
			       CKM_SHA256_RSA_PKCS_PSS, CKM_SHA256,
			       CKG_MGF1_SHA256, 32, digest_test_pattern),
	RSA_PSS_HASH_SIGN_TEST("RSA-PSS/SHA384", 1024, CKM_RSA_PKCS_PSS,
			       CKM_SHA384, CKG_MGF1_SHA384, 48,
			       digest_test_pattern_sha384),
	RSA_PSS_CSTR_SIGN_TEST("RSA-PSS/SHA384/mech", 1024,
			       CKM_SHA384_RSA_PKCS_PSS, CKM_SHA384,
			       CKG_MGF1_SHA384, 48, digest_test_pattern),
	RSA_PSS_HASH_SIGN_TEST("RSA-PSS/SHA512", 2048, CKM_RSA_PKCS_PSS,
			       CKM_SHA512, CKG_MGF1_SHA512, 64,
			       digest_test_pattern_sha512),
	RSA_PSS_CSTR_SIGN_TEST("RSA-PSS/SHA512/mech", 2048,
			       CKM_SHA512_RSA_PKCS_PSS, CKM_SHA512,
			       CKG_MGF1_SHA512, 64, digest_test_pattern),
};

static int test_rsa_pss_operations(ADBG_Case_t *c,
				    CK_SESSION_HANDLE session,
				    const char *rsa_name, uint32_t rsa_bits)
{
	CK_RV rv = CKR_GENERAL_ERROR;

	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;

	CK_MECHANISM mechanism = {
		CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0
	};
	CK_MECHANISM sign_mechanism = {
		CKM_RSA_PKCS_PSS, NULL, 0
	};
	CK_RSA_PKCS_PSS_PARAMS pss_params = {
		CKM_SHA256, CKG_MGF1_SHA256, 32,
	};
	CK_ULONG modulus_bits = 0;
	CK_BYTE public_exponent[] = { 1, 0, 1 };
	CK_BYTE id[] = { 123 };

	CK_ATTRIBUTE public_key_template[] = {
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS_BITS, &modulus_bits, sizeof(modulus_bits) },
		{ CKA_PUBLIC_EXPONENT, public_exponent,
		  sizeof(public_exponent) }
	};

	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_TOKEN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SUBJECT, subject_common_name,
		  sizeof(subject_common_name) },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) }
	};

	CK_OBJECT_CLASS g_class = 0;
	CK_KEY_TYPE g_key_type = 0;
	CK_BYTE g_id[32] = { 0 };
	CK_DATE g_start_date = { 0 };
	CK_DATE g_end_date = { 0 };
	CK_BBOOL g_derive = CK_FALSE;
	CK_BBOOL g_local = CK_FALSE;
	CK_MECHANISM_TYPE g_keygen_mecha = 0;
	CK_BYTE g_subject[64] = { 0 };
	CK_BBOOL g_encrypt = CK_FALSE;
	CK_BBOOL g_verify = CK_FALSE;
	CK_BBOOL g_verify_recover = CK_FALSE;
	CK_BBOOL g_wrap = CK_FALSE;
	CK_BBOOL g_trusted = CK_FALSE;
	CK_BYTE g_public_key_info[1024] = { 0 };
	CK_BBOOL g_sensitive = CK_FALSE;
	CK_BBOOL g_decrypt = CK_FALSE;
	CK_BBOOL g_sign = CK_FALSE;
	CK_BBOOL g_sign_recover = CK_FALSE;
	CK_BBOOL g_unwrap = CK_FALSE;
	CK_BBOOL g_extract = CK_FALSE;
	CK_BBOOL g_asensitive = CK_FALSE;
	CK_BBOOL g_nextract = CK_FALSE;
	CK_BBOOL g_wrap_with_trusted = CK_FALSE;
	CK_BBOOL g_always_authenticate = CK_FALSE;

	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE get_public_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_ENCRYPT, &g_encrypt, sizeof(g_encrypt) },
		{ CKA_VERIFY, &g_verify, sizeof(g_verify) },
		{ CKA_VERIFY_RECOVER, &g_verify_recover, sizeof(g_verify_recover) },
		{ CKA_WRAP, &g_wrap, sizeof(g_wrap) },
		{ CKA_TRUSTED, &g_trusted, sizeof(g_trusted) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};

	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE get_private_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_SENSITIVE, &g_sensitive, sizeof(g_sensitive) },
		{ CKA_DECRYPT, &g_decrypt, sizeof(g_decrypt) },
		{ CKA_SIGN, &g_sign, sizeof(g_sign) },
		{ CKA_SIGN_RECOVER, &g_sign_recover, sizeof(g_sign_recover) },
		{ CKA_UNWRAP, &g_unwrap, sizeof(g_unwrap) },
		{ CKA_EXTRACTABLE, &g_extract, sizeof(g_extract) },
		{ CKA_ALWAYS_SENSITIVE, &g_asensitive, sizeof(g_asensitive) },
		{ CKA_NEVER_EXTRACTABLE, &g_nextract, sizeof(g_nextract) },
		{ CKA_WRAP_WITH_TRUSTED, &g_wrap_with_trusted, sizeof(g_wrap_with_trusted) },
		{ CKA_ALWAYS_AUTHENTICATE, &g_always_authenticate, sizeof(g_always_authenticate) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};

	uint8_t signature[512] = { 0 };
	CK_ULONG signature_len = 0;

	size_t i = 0;

	Do_ADBG_BeginSubCase(c, "%s: Generate key pair", rsa_name);

	modulus_bits = rsa_bits;

	rv = C_GenerateKeyPair(session, &mechanism, public_key_template,
			       ARRAY_SIZE(public_key_template),
			       private_key_template,
			       ARRAY_SIZE(private_key_template),
			       &public_key, &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	/* reset get public key template */
	memset(g_id, 0, sizeof(g_id));
	assert(get_public_template[2].type == CKA_ID);
	get_public_template[2].ulValueLen = sizeof(g_id);

	memset(g_subject, 0, sizeof(g_subject));
	assert(get_public_template[8].type == CKA_SUBJECT);
	get_public_template[8].ulValueLen = sizeof(g_subject);

	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	assert(get_public_template[14].type == CKA_PUBLIC_KEY_INFO);
	get_public_template[14].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, public_key, get_public_template,
				 ARRAY_SIZE(get_public_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PUBLIC_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_RSA) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_RSA_PKCS_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_encrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_trusted, ==, CK_FALSE))
		goto err_destr_obj;

	/* reset get private key template */
	memset(g_id, 0, sizeof(g_id));
	assert(get_private_template[2].type == CKA_ID);
	get_private_template[2].ulValueLen = sizeof(g_id);

	memset(g_subject, 0, sizeof(g_subject));
	assert(get_private_template[8].type == CKA_SUBJECT);
	get_private_template[8].ulValueLen = sizeof(g_subject);

	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	assert(get_private_template[19].type == CKA_PUBLIC_KEY_INFO);
	get_private_template[19].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, private_key, get_private_template,
				 ARRAY_SIZE(get_private_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PRIVATE_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_RSA) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_RSA_PKCS_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_decrypt, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_unwrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap_with_trusted, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_always_authenticate, ==, CK_FALSE))
		goto err_destr_obj;

	for (i = 0; i < ARRAY_SIZE(rsa_pss_sign_tests); i++) {
		/*
		 * Note: this order of end/begin here is just to get ADBG
		 * SubCases in sync with error handling.
		 */
		Do_ADBG_EndSubCase(c, NULL);

		Do_ADBG_BeginSubCase(c, "%s: Sign & verify - oneshot - %s",
				     rsa_name,
				     rsa_pss_sign_tests[i].test_name);

		sign_mechanism.mechanism = rsa_pss_sign_tests[i].mecha;
		sign_mechanism.pParameter = &pss_params;
		sign_mechanism.ulParameterLen = sizeof(pss_params);
		pss_params.hashAlg = rsa_pss_sign_tests[i].hash_algo;
		pss_params.mgf = rsa_pss_sign_tests[i].mgf_algo;
		pss_params.sLen = rsa_pss_sign_tests[i].salt_len;

		memset(signature, 0, sizeof(signature));
		signature_len = sizeof(signature);

		rv = C_SignInit(session, &sign_mechanism, private_key);
		if (rsa_bits >= rsa_pss_sign_tests[i].min_rsa_bits) {
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
		} else {
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_KEY_SIZE_RANGE, rv))
				goto err_destr_obj;
			continue;
		}

		rv = C_Sign(session, (void *)rsa_pss_sign_tests[i].data,
			    rsa_pss_sign_tests[i].data_size,
			    (void *)signature, &signature_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_VerifyInit(session, &sign_mechanism, public_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Verify(session, (void *)rsa_pss_sign_tests[i].data,
			      rsa_pss_sign_tests[i].data_size,
			      (void *)signature, signature_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;
	}

	rv = C_DestroyObject(session, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_pub_obj;

	rv = C_DestroyObject(session, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	return 1;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
err_destr_pub_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));
err:
	Do_ADBG_EndSubCase(c, NULL);

	return 0;
}

static void xtest_pkcs11_test_1022(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	int ret = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	ret = test_rsa_pss_operations(c, session, "RSA-1024", 1024);
	if (!ret)
		goto out;
	ret = test_rsa_pss_operations(c, session, "RSA-2048", 2048);
	if (!ret)
		goto out;
	if (level > 0) {
		ret = test_rsa_pss_operations(c, session, "RSA-3072", 3072);
		if (!ret)
			goto out;
		ret = test_rsa_pss_operations(c, session, "RSA-4096", 4096);
		if (!ret)
			goto out;
	}
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1022, xtest_pkcs11_test_1022,
		 "PKCS11: RSA PSS key generation and signing");

static const char rsa_oaep_message[] = "Hello World";
static char rsa_oaep_label[] = "TestLabel";

#define RSA_OAEP_CRYPT_TEST(_test_name, _min_rsa_bits, _hash_algo, _mgf_algo, \
			    _source_data, _source_data_len) \
	{ \
		.test_name = _test_name, \
		.min_rsa_bits = _min_rsa_bits, \
		.hash_algo = _hash_algo, \
		.mgf_algo = _mgf_algo, \
		.source_data = _source_data, \
		.source_data_len = _source_data_len, \
	}

/* List of RSA OAEP crypto params to test out */
static struct {
	const char *test_name;
	uint32_t min_rsa_bits;
	CK_MECHANISM_TYPE hash_algo;
	CK_RSA_PKCS_MGF_TYPE mgf_algo;
	void *source_data;
	size_t source_data_len;
} rsa_oaep_crypt_tests[] = {
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA1", 1024, CKM_SHA_1, CKG_MGF1_SHA1,
			    NULL, 0),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA1/label", 1024, CKM_SHA_1,
			    CKG_MGF1_SHA1, rsa_oaep_label,
			    sizeof(rsa_oaep_label)),
#ifndef CFG_CRYPTO_SE05X
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA224", 1024, CKM_SHA224,
			    CKG_MGF1_SHA224, NULL, 0),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA224/label", 1024, CKM_SHA224,
			    CKG_MGF1_SHA224, rsa_oaep_label,
			    sizeof(rsa_oaep_label)),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA256", 1024, CKM_SHA256,
			    CKG_MGF1_SHA256, NULL, 0),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA256/label", 1024, CKM_SHA256,
			    CKG_MGF1_SHA256, rsa_oaep_label,
			    sizeof(rsa_oaep_label)),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA384", 1024, CKM_SHA384,
			    CKG_MGF1_SHA384, NULL, 0),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA384/label", 1024, CKM_SHA384,
			    CKG_MGF1_SHA384, rsa_oaep_label,
			    sizeof(rsa_oaep_label)),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA512", 2048, CKM_SHA512,
			    CKG_MGF1_SHA512, NULL, 0),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA512/label", 2048, CKM_SHA512,
			    CKG_MGF1_SHA512, rsa_oaep_label,
			    sizeof(rsa_oaep_label)),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA256/MGF1-SHA1", 1024, CKM_SHA256,
			    CKG_MGF1_SHA1, NULL, 0),
	RSA_OAEP_CRYPT_TEST("RSA-OAEP/SHA1/MGF1-SHA512/label", 1024,
			    CKM_SHA_1, CKG_MGF1_SHA512, rsa_oaep_label,
			    sizeof(rsa_oaep_label)),
#endif
};

static int test_rsa_oaep_operations(ADBG_Case_t *c,
				    CK_SESSION_HANDLE session,
				    const char *rsa_name, uint32_t rsa_bits)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;

	CK_MECHANISM mechanism = {
		CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0
	};
	CK_MECHANISM crypt_mechanism = {
		CKM_RSA_PKCS_OAEP, NULL, 0
	};
	CK_RSA_PKCS_OAEP_PARAMS oaep_params = {
		CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, NULL, 0
	};
	CK_BYTE public_exponent[] = { 1, 0, 1 };
	CK_BYTE id[] = { 123 };
	CK_ULONG modulus_bits = 0;
	CK_ATTRIBUTE public_key_template[] = {
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS_BITS, &modulus_bits, sizeof(modulus_bits) },
		{ CKA_PUBLIC_EXPONENT, public_exponent,
		  sizeof(public_exponent) }
	};
	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_TOKEN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SUBJECT, subject_common_name,
		  sizeof(subject_common_name) },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) }
	};

	CK_OBJECT_CLASS g_class = 0;
	CK_KEY_TYPE g_key_type = 0;
	CK_BYTE g_id[32] = { 0 };
	CK_DATE g_start_date = { 0 };
	CK_DATE g_end_date = { 0 };
	CK_BBOOL g_derive = CK_FALSE;
	CK_BBOOL g_local = CK_FALSE;
	CK_MECHANISM_TYPE g_keygen_mecha = 0;
	CK_BYTE g_subject[64] = { 0 };
	CK_BBOOL g_encrypt = CK_FALSE;
	CK_BBOOL g_verify = CK_FALSE;
	CK_BBOOL g_verify_recover = CK_FALSE;
	CK_BBOOL g_wrap = CK_FALSE;
	CK_BBOOL g_trusted = CK_FALSE;
	CK_BYTE g_public_key_info[1024] = { 0 };
	CK_BBOOL g_sensitive = CK_FALSE;
	CK_BBOOL g_decrypt = CK_FALSE;
	CK_BBOOL g_sign = CK_FALSE;
	CK_BBOOL g_sign_recover = CK_FALSE;
	CK_BBOOL g_unwrap = CK_FALSE;
	CK_BBOOL g_extract = CK_FALSE;
	CK_BBOOL g_asensitive = CK_FALSE;
	CK_BBOOL g_nextract = CK_FALSE;
	CK_BBOOL g_wrap_with_trusted = CK_FALSE;
	CK_BBOOL g_always_authenticate = CK_FALSE;

	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE get_public_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_ENCRYPT, &g_encrypt, sizeof(g_encrypt) },
		{ CKA_VERIFY, &g_verify, sizeof(g_verify) },
		{ CKA_VERIFY_RECOVER, &g_verify_recover, sizeof(g_verify_recover) },
		{ CKA_WRAP, &g_wrap, sizeof(g_wrap) },
		{ CKA_TRUSTED, &g_trusted, sizeof(g_trusted) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};

	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE get_private_template[] = {
		{ CKA_CLASS, &g_class, sizeof(g_class) },
		{ CKA_KEY_TYPE,	&g_key_type, sizeof(g_key_type) },
		{ CKA_ID, g_id, sizeof(g_id) },
		{ CKA_START_DATE, &g_start_date, sizeof(g_start_date) },
		{ CKA_END_DATE, &g_end_date, sizeof(g_end_date) },
		{ CKA_DERIVE, &g_derive, sizeof(g_derive) },
		{ CKA_LOCAL, &g_local, sizeof(g_local) },
		{ CKA_KEY_GEN_MECHANISM, &g_keygen_mecha, sizeof(g_keygen_mecha) },
		{ CKA_SUBJECT, g_subject, sizeof(g_subject) },
		{ CKA_SENSITIVE, &g_sensitive, sizeof(g_sensitive) },
		{ CKA_DECRYPT, &g_decrypt, sizeof(g_decrypt) },
		{ CKA_SIGN, &g_sign, sizeof(g_sign) },
		{ CKA_SIGN_RECOVER, &g_sign_recover, sizeof(g_sign_recover) },
		{ CKA_UNWRAP, &g_unwrap, sizeof(g_unwrap) },
		{ CKA_EXTRACTABLE, &g_extract, sizeof(g_extract) },
		{ CKA_ALWAYS_SENSITIVE, &g_asensitive, sizeof(g_asensitive) },
		{ CKA_NEVER_EXTRACTABLE, &g_nextract, sizeof(g_nextract) },
		{ CKA_WRAP_WITH_TRUSTED, &g_wrap_with_trusted, sizeof(g_wrap_with_trusted) },
		{ CKA_ALWAYS_AUTHENTICATE, &g_always_authenticate, sizeof(g_always_authenticate) },
		{ CKA_PUBLIC_KEY_INFO, g_public_key_info, sizeof(g_public_key_info) },
	};
	uint8_t ciphertext[512] = { 0 };
	CK_ULONG ciphertext_len = 0;
	uint8_t plaintext[512] = { 0 };
	CK_ULONG plaintext_len = 0;
	size_t i = 0;

	Do_ADBG_BeginSubCase(c, "%s: Generate key pair", rsa_name);

	modulus_bits = rsa_bits;

	rv = C_GenerateKeyPair(session, &mechanism, public_key_template,
			       ARRAY_SIZE(public_key_template),
			       private_key_template,
			       ARRAY_SIZE(private_key_template),
			       &public_key, &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	/* reset get public key template */
	memset(g_id, 0, sizeof(g_id));
	assert(get_public_template[2].type == CKA_ID);
	get_public_template[2].ulValueLen = sizeof(g_id);

	memset(g_subject, 0, sizeof(g_subject));
	assert(get_public_template[8].type == CKA_SUBJECT);
	get_public_template[8].ulValueLen = sizeof(g_subject);

	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	assert(get_public_template[14].type == CKA_PUBLIC_KEY_INFO);
	get_public_template[14].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, public_key,
				 get_public_template,
				 ARRAY_SIZE(get_public_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PUBLIC_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_RSA) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_RSA_PKCS_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_encrypt, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_verify_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_trusted, ==, CK_FALSE))
		goto err_destr_obj;

	/* reset get private key template */
	memset(g_id, 0, sizeof(g_id));
	assert(get_private_template[2].type == CKA_ID);
	get_private_template[2].ulValueLen = sizeof(g_id);

	memset(g_subject, 0, sizeof(g_subject));
	assert(get_private_template[8].type == CKA_SUBJECT);
	get_private_template[8].ulValueLen = sizeof(g_subject);

	memset(g_public_key_info, 0, sizeof(g_public_key_info));
	assert(get_private_template[19].type == CKA_PUBLIC_KEY_INFO);
	get_private_template[19].ulValueLen = sizeof(g_public_key_info);

	rv = C_GetAttributeValue(session, private_key,
				 get_private_template,
				 ARRAY_SIZE(get_private_template));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_class, ==, CKO_PRIVATE_KEY) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_key_type, ==, CKK_RSA) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_derive, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_local, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_keygen_mecha, ==,
					  CKM_RSA_PKCS_KEY_PAIR_GEN) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_decrypt, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_sign_recover, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_unwrap, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_extract, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_asensitive, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_nextract, ==, CK_TRUE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_wrap_with_trusted, ==, CK_FALSE) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, g_always_authenticate, ==, CK_FALSE))
		goto err_destr_obj;

	for (i = 0; i < ARRAY_SIZE(rsa_oaep_crypt_tests); i++) {
		/*
		 * Note: this order of end/begin here is just to get ADBG
		 * SubCases in sync with error handling.
		 */
		Do_ADBG_EndSubCase(c, NULL);

		Do_ADBG_BeginSubCase(c, "%s: Encrypt & decrypt - oneshot - %s",
				     rsa_name,
				     rsa_oaep_crypt_tests[i].test_name);

		crypt_mechanism.mechanism = CKM_RSA_PKCS_OAEP;
		crypt_mechanism.pParameter = &oaep_params;
		crypt_mechanism.ulParameterLen = sizeof(oaep_params);
		oaep_params.hashAlg = rsa_oaep_crypt_tests[i].hash_algo;
		oaep_params.mgf = rsa_oaep_crypt_tests[i].mgf_algo;
		oaep_params.pSourceData = rsa_oaep_crypt_tests[i].source_data;
		oaep_params.ulSourceDataLen = rsa_oaep_crypt_tests[i].source_data_len;

		memset(ciphertext, 0, sizeof(ciphertext));
		memset(plaintext, 0, sizeof(plaintext));

		ciphertext_len = 0;

		memcpy(plaintext, rsa_oaep_message, sizeof(rsa_oaep_message));
		plaintext_len = sizeof(rsa_oaep_message);

		rv = C_EncryptInit(session, &crypt_mechanism, public_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Encrypt(session, plaintext, plaintext_len, NULL,
			       &ciphertext_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Encrypt(session, plaintext, plaintext_len, ciphertext,
			       &ciphertext_len);
		if (rsa_bits >= rsa_oaep_crypt_tests[i].min_rsa_bits) {
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
		} else {
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE, rv))
				goto err_destr_obj;
			continue;
		}

		memset(plaintext, 0, sizeof(plaintext));
		plaintext_len = 0;

		rv = C_DecryptInit(session, &crypt_mechanism, private_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Decrypt(session, ciphertext, ciphertext_len, NULL,
			       &plaintext_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		rv = C_Decrypt(session, ciphertext, ciphertext_len, plaintext,
			       &plaintext_len);
		if (!ADBG_EXPECT_CK_OK(c, rv) ||
		    !ADBG_EXPECT_BUFFER(c, rsa_oaep_message,
					sizeof(rsa_oaep_message), plaintext,
					plaintext_len))
			goto err_destr_obj;
	}

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "%s: unsupported OAEP hash", rsa_name);

	/* A hash the token does not offer for OAEP is a parameter error */
	oaep_params.hashAlg = CKM_MD5;
	oaep_params.mgf = CKG_MGF1_SHA256;
	oaep_params.pSourceData = NULL;
	oaep_params.ulSourceDataLen = 0;

	rv = C_EncryptInit(session, &crypt_mechanism, public_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID, rv))
		goto err_destr_obj;

	rv = C_DecryptInit(session, &crypt_mechanism, private_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID, rv))
		goto err_destr_obj;

	/* So is an unknown mask generation function */
	oaep_params.hashAlg = CKM_SHA256;
	oaep_params.mgf = 0x100;

	rv = C_EncryptInit(session, &crypt_mechanism, public_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID, rv))
		goto err_destr_obj;

	rv = C_DecryptInit(session, &crypt_mechanism, private_key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID, rv))
		goto err_destr_obj;

	rv = C_DestroyObject(session, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_destr_pub_obj;

	rv = C_DestroyObject(session, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	return 1;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
err_destr_pub_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));
err:
	Do_ADBG_EndSubCase(c, NULL);

	return 0;
}

#ifndef CFG_CRYPTO_SE05X
/*
 * OAEP with SHA-256 and MGF1 SHA-1: decrypt a known answer vector, check
 * that the MGF1 hash is not replaced by the OAEP hash, and decrypt what
 * the token encrypts with the same parameters.
 */
static int test_rsa_oaep_mgf1_kat(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	CK_RSA_PKCS_OAEP_PARAMS oaep_params = {
		CKM_SHA256, CKG_MGF1_SHA1, CKZ_DATA_SPECIFIED, NULL, 0
	};
	CK_MECHANISM mechanism = {
		CKM_RSA_PKCS_OAEP, &oaep_params, sizeof(oaep_params)
	};
	CK_MECHANISM pkcs1_mechanism = { CKM_RSA_PKCS, NULL, 0 };
	CK_ATTRIBUTE public_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PUBLIC_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_RSA }, sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsaes_oaep_vect3_modulus,
		  sizeof(ac_rsaes_oaep_vect3_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsaes_oaep_vect3_pub_exp,
		  sizeof(ac_rsaes_oaep_vect3_pub_exp) },
	};
	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PRIVATE_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_RSA }, sizeof(CK_KEY_TYPE) },
		{ CKA_DECRYPT, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsaes_oaep_vect3_modulus,
		  sizeof(ac_rsaes_oaep_vect3_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsaes_oaep_vect3_pub_exp,
		  sizeof(ac_rsaes_oaep_vect3_pub_exp) },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)ac_rsaes_oaep_vect3_priv_exp,
		  sizeof(ac_rsaes_oaep_vect3_priv_exp) },
		{ CKA_PRIME_1, (CK_VOID_PTR)ac_rsaes_oaep_vect3_prime1,
		  sizeof(ac_rsaes_oaep_vect3_prime1) },
		{ CKA_PRIME_2, (CK_VOID_PTR)ac_rsaes_oaep_vect3_prime2,
		  sizeof(ac_rsaes_oaep_vect3_prime2) },
		{ CKA_EXPONENT_1, (CK_VOID_PTR)ac_rsaes_oaep_vect3_exp1,
		  sizeof(ac_rsaes_oaep_vect3_exp1) },
		{ CKA_EXPONENT_2, (CK_VOID_PTR)ac_rsaes_oaep_vect3_exp2,
		  sizeof(ac_rsaes_oaep_vect3_exp2) },
		{ CKA_COEFFICIENT, (CK_VOID_PTR)ac_rsaes_oaep_vect3_coeff,
		  sizeof(ac_rsaes_oaep_vect3_coeff) },
	};
	uint8_t ciphertext[sizeof(ac_rsaes_oaep_vect3_modulus) + 1] = { };
	CK_ULONG ciphertext_len = sizeof(ciphertext);
	uint8_t plaintext[sizeof(ac_rsaes_oaep_vect3_modulus)] = { };
	CK_ULONG plaintext_len = sizeof(plaintext);
	int ret = 0;

	Do_ADBG_BeginSubCase(c, "RSA-OAEP/SHA256/MGF1-SHA1 known answer");

	rv = C_CreateObject(session, public_key_template,
			    ARRAY_SIZE(public_key_template), &public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CreateObject(session, private_key_template,
			    ARRAY_SIZE(private_key_template), &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DecryptInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Decrypt(session, (CK_BYTE_PTR)ac_rsaes_oaep_vect3_out,
		       sizeof(ac_rsaes_oaep_vect3_out), plaintext,
		       &plaintext_len);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, ac_rsaes_oaep_vect3_ptx,
				sizeof(ac_rsaes_oaep_vect3_ptx), plaintext,
				plaintext_len))
		goto out;

	/* The vector does not decrypt with MGF1 SHA-256 */
	oaep_params.mgf = CKG_MGF1_SHA256;
	plaintext_len = sizeof(plaintext);

	rv = C_DecryptInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Decrypt(session, (CK_BYTE_PTR)ac_rsaes_oaep_vect3_out,
		       sizeof(ac_rsaes_oaep_vect3_out), plaintext,
		       &plaintext_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID, rv))
		goto out;

	/* A ciphertext is exactly the size of the modulus */
	oaep_params.mgf = CKG_MGF1_SHA1;
	plaintext_len = sizeof(plaintext);

	rv = C_DecryptInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Decrypt(session, (CK_BYTE_PTR)ac_rsaes_oaep_vect3_out,
		       sizeof(ac_rsaes_oaep_vect3_out) - 1, plaintext,
		       &plaintext_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE, rv))
		goto out;

	memcpy(ciphertext, ac_rsaes_oaep_vect3_out,
	       sizeof(ac_rsaes_oaep_vect3_out));
	ciphertext[sizeof(ac_rsaes_oaep_vect3_out)] = 0;
	plaintext_len = sizeof(plaintext);

	rv = C_DecryptInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Decrypt(session, ciphertext, sizeof(ciphertext), plaintext,
		       &plaintext_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE, rv))
		goto out;

	/* Nor is the OAEP vector a valid PKCS #1 v1.5 ciphertext */
	plaintext_len = sizeof(plaintext);

	rv = C_DecryptInit(session, &pkcs1_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Decrypt(session, (CK_BYTE_PTR)ac_rsaes_oaep_vect3_out,
		       sizeof(ac_rsaes_oaep_vect3_out), plaintext,
		       &plaintext_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID, rv))
		goto out;

	/* What the token encrypts decrypts with the checked parameters */
	oaep_params.mgf = CKG_MGF1_SHA1;
	plaintext_len = sizeof(plaintext);

	rv = C_EncryptInit(session, &mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Encrypt(session, (CK_BYTE_PTR)ac_rsaes_oaep_vect3_ptx,
		       sizeof(ac_rsaes_oaep_vect3_ptx), ciphertext,
		       &ciphertext_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DecryptInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_Decrypt(session, ciphertext, ciphertext_len, plaintext,
		       &plaintext_len);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, ac_rsaes_oaep_vect3_ptx,
				sizeof(ac_rsaes_oaep_vect3_ptx), plaintext,
				plaintext_len))
		goto out;

	ret = 1;
out:
	if (private_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
	if (public_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));
	Do_ADBG_EndSubCase(c, NULL);

	return ret;
}
#endif

static void xtest_pkcs11_test_1023(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	int ret = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

#ifndef CFG_CRYPTO_SE05X
	ret = test_rsa_oaep_mgf1_kat(c, session);
	if (!ret)
		goto out;
#endif
	ret = test_rsa_oaep_operations(c, session, "RSA-1024", 1024);
	if (!ret)
		goto out;
	ret = test_rsa_oaep_operations(c, session, "RSA-2048", 2048);
	if (!ret)
		goto out;
	if (level > 0) {
		ret = test_rsa_oaep_operations(c, session, "RSA-3072", 3072);
		if (!ret)
			goto out;
		ret = test_rsa_oaep_operations(c, session, "RSA-4096", 4096);
		if (!ret)
			goto out;
	}
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1023, xtest_pkcs11_test_1023,
		 "PKCS11: RSA OAEP key generation and crypto operations");

#ifdef OPENSSL_FOUND
static const char x509_example_root_ca[] =
	"-----BEGIN CERTIFICATE-----\n"
	"MIICDTCCAZOgAwIBAgIBATAKBggqhkjOPQQDAzA+MQswCQYDVQQGEwJGSTEVMBMG\n"
	"A1UECgwMTWFudWZhY3R1cmVyMRgwFgYDVQQDDA9FeGFtcGxlIFJvb3QgQ0EwIBcN\n"
	"MjEwODE0MDc1NTU1WhgPOTk5OTEyMzEyMzU5NTlaMD4xCzAJBgNVBAYTAkZJMRUw\n"
	"EwYDVQQKDAxNYW51ZmFjdHVyZXIxGDAWBgNVBAMMD0V4YW1wbGUgUm9vdCBDQTB2\n"
	"MBAGByqGSM49AgEGBSuBBAAiA2IABP6jFf4PuIo0t78AeONf2ENbip4GdG9rfstp\n"
	"bWMvH/0BIn2ioMbapYSK1WcVlOKUaZRrbRzoYWD7ZpwSYFwtd1XmMQkLJ1baIdrt\n"
	"jibL9yBCYRJJLsmTHn5UiLCoA2EiFaNjMGEwHQYDVR0OBBYEFApC6125F2th+ujZ\n"
	"PVxTtsI8llA1MB8GA1UdIwQYMBaAFApC6125F2th+ujZPVxTtsI8llA1MA8GA1Ud\n"
	"EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMACW\n"
	"r0/EpTD1uJ9JLsyC8aGP2rSr44J50K6fT0h3LZWMhL5fGkkNTCdmuWbWZznTswIx\n"
	"APjyNm4f///vWUN3XFd+BRhS2YHR43c0K4oNVyLqigoMoSqu0zXt9Xm+Lsu5iqgJ\n"
	"NQ==\n"
	"-----END CERTIFICATE-----\n";
#endif

static void xtest_pkcs11_test_1024(ADBG_Case_t *c)
{
#ifndef OPENSSL_FOUND
	(void)c;
	Do_ADBG_Log("OpenSSL not available, skipping X.509 Certificate tests");
#else
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	BIO *x509_bio = NULL;
	X509 *x509_cert = NULL;
	uint8_t *x509_cert_der = NULL;
	int x509_cert_der_size = 0;
	const X509_NAME *x509_subject_name = NULL;
	uint8_t *x509_subject_name_der = NULL;
	int x509_subject_name_der_size = 0;
	const X509_NAME *x509_issuer_name = NULL;
	uint8_t *x509_issuer_name_der = NULL;
	int x509_issuer_name_der_size = 0;
	ASN1_INTEGER *x509_serial_number = NULL;
	uint8_t *x509_serial_number_der = NULL;
	int x509_serial_number_der_size = 0;
	uint8_t *p = NULL;
	CK_BYTE id[] = { 123 };
	const char *label = "example-root-ca";
	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE certificate_object[] = {
		{ CKA_TOKEN,	&(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS,	&(CK_OBJECT_CLASS){ CKO_CERTIFICATE },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_CERTIFICATE_TYPE, &(CK_CERTIFICATE_TYPE){ CKC_X_509 },
		  sizeof(CK_CERTIFICATE_TYPE) },
		{ CKA_CERTIFICATE_CATEGORY,
		  &(CK_ULONG){ CK_CERTIFICATE_CATEGORY_UNSPECIFIED },
		  sizeof(CK_ULONG) },
		{ CKA_NAME_HASH_ALGORITHM, &(CK_MECHANISM_TYPE){ CKM_SHA_1 },
		  sizeof(CK_MECHANISM_TYPE) },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_VALUE,	NULL, 0 },
		{ CKA_ISSUER,	NULL, 0 },
		{ CKA_SUBJECT,	NULL, 0 },
		{ CKA_SERIAL_NUMBER,	NULL, 0 },
	};
	/* Note: Tests below expects specific order of elements */
	CK_ATTRIBUTE certificate_object2[] = {
		{ CKA_TOKEN,	&(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS,	&(CK_OBJECT_CLASS){ CKO_CERTIFICATE },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_CERTIFICATE_TYPE, &(CK_CERTIFICATE_TYPE){ CKC_X_509 },
		  sizeof(CK_CERTIFICATE_TYPE) },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_VALUE,	NULL, 0 },
		{ CKA_ISSUER,	NULL, 0 },
		{ CKA_SUBJECT,	NULL, 0 },
		{ CKA_SERIAL_NUMBER,	NULL, 0 },
	};
	/* Note: Tests below expects specific order of elements */
	/* CKA_CERTIFICATE_CATEGORY is specified below with invalid ID */
	CK_ATTRIBUTE invalid_category_object[] = {
		{ CKA_TOKEN,	&(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS,	&(CK_OBJECT_CLASS){ CKO_CERTIFICATE },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_CERTIFICATE_TYPE, &(CK_CERTIFICATE_TYPE){ CKC_X_509 },
		  sizeof(CK_CERTIFICATE_TYPE) },
		{ CKA_CERTIFICATE_CATEGORY, &(CK_ULONG){ -1 },
		  sizeof(CK_ULONG) },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_VALUE,	NULL, 0 },
		{ CKA_ISSUER,	NULL, 0 },
		{ CKA_SUBJECT,	NULL, 0 },
		{ CKA_SERIAL_NUMBER,	NULL, 0 },
	};
	/* Note: Tests below expects specific order of elements */
	/* CKA_CERTIFICATE_CATEGORY is specified below with invalid size */
	CK_ATTRIBUTE invalid_category_object2[] = {
		{ CKA_TOKEN,	&(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS,	&(CK_OBJECT_CLASS){ CKO_CERTIFICATE },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_CERTIFICATE_TYPE, &(CK_CERTIFICATE_TYPE){ CKC_X_509 },
		  sizeof(CK_CERTIFICATE_TYPE) },
		{ CKA_CERTIFICATE_CATEGORY,
		  &(CK_ULONG){ CK_CERTIFICATE_CATEGORY_UNSPECIFIED }, 0 },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_VALUE,	NULL, 0 },
		{ CKA_ISSUER,	NULL, 0 },
		{ CKA_SUBJECT,	NULL, 0 },
		{ CKA_SERIAL_NUMBER,	NULL, 0 },
	};
	/* Note: Tests below expects specific order of elements */
	/* CKA_NAME_HASH_ALGORITHM is specified below with invalid size */
	CK_ATTRIBUTE invalid_name_hash_alg_size[] = {
		{ CKA_TOKEN,	&(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS,	&(CK_OBJECT_CLASS){ CKO_CERTIFICATE },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_CERTIFICATE_TYPE, &(CK_CERTIFICATE_TYPE){ CKC_X_509 },
		  sizeof(CK_CERTIFICATE_TYPE) },
		{ CKA_NAME_HASH_ALGORITHM, &(CK_MECHANISM_TYPE){ CKM_SHA_1 },
		  sizeof(CK_MECHANISM_TYPE) - 1 },
		{ CKA_ID, id, sizeof(id) },
		{ CKA_LABEL, (CK_UTF8CHAR_PTR)label, strlen(label) },
		{ CKA_VALUE,	NULL, 0 },
		{ CKA_ISSUER,	NULL, 0 },
		{ CKA_SUBJECT,	NULL, 0 },
		{ CKA_SERIAL_NUMBER,	NULL, 0 },
	};
	CK_OBJECT_HANDLE obj_hdl = CK_INVALID_HANDLE;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	/* Login to Test Token */
	rv = C_Login(session, CKU_USER,	test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_session;

	Do_ADBG_BeginSubCase(c, "Import X.509 Certificate");

	/* Parse PEM to OpenSSL's internal X509 format */
	x509_bio = BIO_new_mem_buf(x509_example_root_ca, -1);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_bio))
		goto out;

	x509_cert = PEM_read_bio_X509(x509_bio, NULL, 0, NULL);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_cert))
		goto out;

	BIO_free(x509_bio);
	x509_bio = NULL;

	/* Make DER version for storing it in token */
	x509_cert_der_size = i2d_X509(x509_cert, NULL);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_cert_der_size, >, 0))
		goto out;

	x509_cert_der = OPENSSL_malloc(x509_cert_der_size);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_cert_der))
		goto out;

	p = x509_cert_der;
	x509_cert_der_size = i2d_X509(x509_cert, &p);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_cert_der_size, >, 0))
		goto out;

	/* Extract needed details from certificate */

	/* Extract subject name */
	x509_subject_name = X509_get_subject_name(x509_cert);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_subject_name))
		goto out;

	x509_subject_name_der_size = i2d_X509_NAME(x509_subject_name, NULL);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_subject_name_der_size, >, 0))
		goto out;

	x509_subject_name_der = OPENSSL_malloc(x509_subject_name_der_size);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_subject_name_der))
		goto out;

	p = x509_subject_name_der;
	x509_subject_name_der_size = i2d_X509_NAME(x509_subject_name, &p);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_subject_name_der_size, >, 0))
		goto out;

	/* Extract issuer's name */
	x509_issuer_name = X509_get_issuer_name(x509_cert);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_issuer_name))
		goto out;

	x509_issuer_name_der_size = i2d_X509_NAME(x509_issuer_name, NULL);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_issuer_name_der_size, >, 0))
		goto out;

	x509_issuer_name_der = OPENSSL_malloc(x509_issuer_name_der_size);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_issuer_name_der))
		goto out;

	p = x509_issuer_name_der;
	x509_issuer_name_der_size = i2d_X509_NAME(x509_issuer_name, &p);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_issuer_name_der_size, >, 0))
		goto out;

	/* Extract certificate's serial number */
	x509_serial_number = X509_get_serialNumber(x509_cert);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_serial_number))
		goto out;

	x509_serial_number_der_size = i2d_ASN1_INTEGER(x509_serial_number, NULL);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_serial_number_der_size, >, 0))
		goto out;

	x509_serial_number_der = OPENSSL_malloc(x509_serial_number_der_size);
	if (!ADBG_EXPECT_NOT_NULL(c, x509_serial_number_der))
		goto out;

	p = x509_serial_number_der;
	x509_serial_number_der_size = i2d_ASN1_INTEGER(x509_serial_number, &p);
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, x509_serial_number_der_size, >, 0))
		goto out;

	/* Create the actual object in session */
	assert(certificate_object[7].type == CKA_VALUE);
	certificate_object[7].pValue = x509_cert_der;
	certificate_object[7].ulValueLen = x509_cert_der_size;

	assert(certificate_object[8].type == CKA_ISSUER);
	certificate_object[8].pValue = x509_issuer_name_der;
	certificate_object[8].ulValueLen = x509_issuer_name_der_size;

	assert(certificate_object[9].type == CKA_SUBJECT);
	certificate_object[9].pValue = x509_subject_name_der;
	certificate_object[9].ulValueLen = x509_subject_name_der_size;

	assert(certificate_object[10].type == CKA_SERIAL_NUMBER);
	certificate_object[10].pValue = x509_serial_number_der;
	certificate_object[10].ulValueLen = x509_serial_number_der_size;

	rv = C_CreateObject(session, certificate_object,
			    ARRAY_SIZE(certificate_object), &obj_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DestroyObject(session, obj_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Import X.509 Certificate with default values");

	/* Create the actual object in session */
	assert(certificate_object2[5].type == CKA_VALUE);
	certificate_object2[5].pValue = x509_cert_der;
	certificate_object2[5].ulValueLen = x509_cert_der_size;

	assert(certificate_object2[6].type == CKA_ISSUER);
	certificate_object2[6].pValue = x509_issuer_name_der;
	certificate_object2[6].ulValueLen = x509_issuer_name_der_size;

	assert(certificate_object2[7].type == CKA_SUBJECT);
	certificate_object2[7].pValue = x509_subject_name_der;
	certificate_object2[7].ulValueLen = x509_subject_name_der_size;

	assert(certificate_object2[8].type == CKA_SERIAL_NUMBER);
	certificate_object2[8].pValue = x509_serial_number_der;
	certificate_object2[8].ulValueLen = x509_serial_number_der_size;

	rv = C_CreateObject(session, certificate_object2,
			    ARRAY_SIZE(certificate_object2), &obj_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_DestroyObject(session, obj_hdl);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Try import with invalid category");

	/* Create the actual object in session */
	assert(invalid_category_object[6].type == CKA_VALUE);
	invalid_category_object[6].pValue = x509_cert_der;
	invalid_category_object[6].ulValueLen = x509_cert_der_size;

	assert(invalid_category_object[7].type == CKA_ISSUER);
	invalid_category_object[7].pValue = x509_issuer_name_der;
	invalid_category_object[7].ulValueLen = x509_issuer_name_der_size;

	assert(invalid_category_object[8].type == CKA_SUBJECT);
	invalid_category_object[8].pValue = x509_subject_name_der;
	invalid_category_object[8].ulValueLen = x509_subject_name_der_size;

	assert(invalid_category_object[9].type == CKA_SERIAL_NUMBER);
	invalid_category_object[9].pValue = x509_serial_number_der;
	invalid_category_object[9].ulValueLen = x509_serial_number_der_size;

	rv = C_CreateObject(session, invalid_category_object,
			    ARRAY_SIZE(invalid_category_object), &obj_hdl);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Try import with invalid category size");

	/* Create the actual object in session */
	assert(invalid_category_object2[6].type == CKA_VALUE);
	invalid_category_object2[6].pValue = x509_cert_der;
	invalid_category_object2[6].ulValueLen = x509_cert_der_size;

	assert(invalid_category_object2[7].type == CKA_ISSUER);
	invalid_category_object2[7].pValue = x509_issuer_name_der;
	invalid_category_object2[7].ulValueLen = x509_issuer_name_der_size;

	assert(invalid_category_object2[8].type == CKA_SUBJECT);
	invalid_category_object2[8].pValue = x509_subject_name_der;
	invalid_category_object2[8].ulValueLen = x509_subject_name_der_size;

	assert(invalid_category_object2[9].type == CKA_SERIAL_NUMBER);
	invalid_category_object2[9].pValue = x509_serial_number_der;
	invalid_category_object2[9].ulValueLen = x509_serial_number_der_size;

	rv = C_CreateObject(session, invalid_category_object2,
			    ARRAY_SIZE(invalid_category_object2), &obj_hdl);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID, rv))
		goto out;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Try import with invalid name hash alg size");

	/* Create the actual object in session */
	assert(invalid_name_hash_alg_size[6].type == CKA_VALUE);
	invalid_name_hash_alg_size[6].pValue = x509_cert_der;
	invalid_name_hash_alg_size[6].ulValueLen = x509_cert_der_size;

	assert(invalid_name_hash_alg_size[7].type == CKA_ISSUER);
	invalid_name_hash_alg_size[7].pValue = x509_issuer_name_der;
	invalid_name_hash_alg_size[7].ulValueLen = x509_issuer_name_der_size;

	assert(invalid_name_hash_alg_size[8].type == CKA_SUBJECT);
	invalid_name_hash_alg_size[8].pValue = x509_subject_name_der;
	invalid_name_hash_alg_size[8].ulValueLen = x509_subject_name_der_size;

	assert(invalid_name_hash_alg_size[9].type == CKA_SERIAL_NUMBER);
	invalid_name_hash_alg_size[9].pValue = x509_serial_number_der;
	invalid_name_hash_alg_size[9].ulValueLen = x509_serial_number_der_size;

	rv = C_CreateObject(session, invalid_name_hash_alg_size,
			    ARRAY_SIZE(invalid_name_hash_alg_size), &obj_hdl);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID, rv))
		goto out;

out:
	OPENSSL_free(x509_serial_number_der);
	OPENSSL_free(x509_issuer_name_der);
	OPENSSL_free(x509_subject_name_der);
	OPENSSL_free(x509_cert_der);
	X509_free(x509_cert);
	BIO_free(x509_bio);

	Do_ADBG_EndSubCase(c, NULL);
close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
#endif
}
ADBG_CASE_DEFINE(pkcs11, 1024, xtest_pkcs11_test_1024,
		 "PKCS11: X509 Certificate operations");

#define CKTEST_EDDSA_CTX_TEST(_ec_params, _vect, _flag) { \
	.ec_params = _ec_params, \
	.ec_params_len = ARRAY_SIZE(_ec_params), \
	.message = _vect ##_ptx, \
	.message_len = ARRAY_SIZE(_vect ##_ptx), \
	.private = _vect ##_private, \
	.private_len = ARRAY_SIZE(_vect ##_private), \
	.public = _vect ##_public, \
	.public_len = ARRAY_SIZE(_vect ##_public), \
	.ph_flag = _flag, \
	.context = _vect ## _context, \
	.context_len = ARRAY_SIZE(_vect ##_context), \
	.signature = _vect ##_out, \
	.signature_len = ARRAY_SIZE(_vect ##_out), \
	}

#define CKTEST_EDDSA_TEST(_ec_params, _vect, _flag) { \
	.ec_params = _ec_params, \
	.ec_params_len = ARRAY_SIZE(_ec_params), \
	.message = _vect ##_ptx, \
	.message_len = ARRAY_SIZE(_vect ##_ptx), \
	.private = _vect ##_private, \
	.private_len = ARRAY_SIZE(_vect ##_private), \
	.public = _vect ##_public, \
	.public_len = ARRAY_SIZE(_vect ##_public), \
	.ph_flag = _flag, \
	.signature = _vect ##_out, \
	.signature_len = ARRAY_SIZE(_vect ##_out), \
	}

#define CKTEST_EDDSA_KEY_GEN_TEST(_ec_params, _msg, _context, _flag) { \
	.ec_params = _ec_params, \
	.ec_params_len = ARRAY_SIZE(_ec_params), \
	.message = (const uint8_t *)_msg, \
	.message_len = strlen(_msg), \
	.context = (const uint8_t *)_context, \
	.context_len = strlen(_context), \
	} \

struct eddsa_test {
	CK_BYTE *ec_params;
	size_t ec_params_len;
	const uint8_t *message;
	size_t message_len;
	const uint8_t *private;
	size_t private_len;
	const uint8_t *public;
	size_t public_len;
	const bool ph_flag;
	const uint8_t *context;
	size_t context_len;
	/* The expected signature of a test vector, Ed25519 is deterministic */
	const uint8_t *signature;
	size_t signature_len;
};

static CK_BYTE ed25519_params[] = {
	0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda,
	0x47, 0x0f, 0x01,
};

static struct eddsa_test eddsa_sign_tests[] = {
	CKTEST_EDDSA_KEY_GEN_TEST(ed25519_params,
				  "Ed25519 test message", "", 0),
	CKTEST_EDDSA_KEY_GEN_TEST(ed25519_params,
				  "Ed25519ctx test message",
				  "Ed25519 context", 0),
	CKTEST_EDDSA_KEY_GEN_TEST(ed25519_params,
				  "Ed25519ph test message", "", 1),
	CKTEST_EDDSA_TEST(ed25519_params, ed25519_rfc_8032_7_1, 0),
	CKTEST_EDDSA_CTX_TEST(ed25519_params, ed25519ctx_rfc_8032_7_2, 0),
	CKTEST_EDDSA_TEST(ed25519_params, ed25519ph_rfc_8032_7_3, 1),
};

static void xtest_pkcs11_test_1025(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	size_t i = 0;
	struct eddsa_test *test = NULL;
	char sign[128] = { };
	CK_EDDSA_PARAMS eddsa_params = { };
	CK_ULONG sign_len = ARRAY_SIZE(sign);

	CK_MECHANISM gen_mechanism = {
		.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN,
		.pParameter = NULL,
		.ulParameterLen = 0,
	};

	CK_MECHANISM sign_mechanism = {
		CKM_EDDSA,
		&eddsa_params,
		sizeof(eddsa_params),
	};

	CK_ATTRIBUTE public_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_PUBLIC_KEY },
			sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_EC_EDWARDS },
			sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, NULL, 0 },
		{ CKA_EC_POINT, NULL, 0 },
	};

	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_PRIVATE_KEY },
			sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE){ CKK_EC_EDWARDS },
			sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DERIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_VALUE, NULL, 0 },
		{ CKA_EC_POINT, NULL, 0 },
	};

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	/* Field size 255 bits for Ed25519, 448 with Ed448 (test 1058) */
	if (!check_eddsa_key_sizes(c, slot, CKM_EC_EDWARDS_KEY_PAIR_GEN) ||
	    !check_eddsa_key_sizes(c, slot, CKM_EDDSA))
		goto err_close_lib;

	rv = C_OpenSession(slot,
			   CKF_SERIAL_SESSION | CKF_RW_SESSION,
			   NULL, NULL, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err_close_lib;

	for (i = 0; i < ARRAY_SIZE(eddsa_sign_tests); i++) {
		test = &eddsa_sign_tests[i];

		eddsa_params.phFlag = test->ph_flag;
		eddsa_params.pContextData = (uint8_t *)test->context;
		eddsa_params.ulContextDataLen = test->context_len;

		assert(public_key_template[4].type == CKA_EC_PARAMS);
		public_key_template[4].pValue = test->ec_params;
		public_key_template[4].ulValueLen = test->ec_params_len;

		if (test->private) {
			assert(public_key_template[5].type == CKA_EC_POINT);
			public_key_template[5].pValue =
				(CK_VOID_PTR)test->public;
			public_key_template[5].ulValueLen = test->public_len;

			assert(private_key_template[6].type == CKA_VALUE);
			private_key_template[6].pValue =
				(CK_VOID_PTR)test->private;
			private_key_template[6].ulValueLen = test->private_len;

			assert(private_key_template[7].type == CKA_EC_POINT);
			private_key_template[7].pValue =
				(CK_VOID_PTR)test->public;
			private_key_template[7].ulValueLen = test->public_len;

			rv = C_CreateObject(session, public_key_template,
					    ARRAY_SIZE(public_key_template),
					    &public_key);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_close_sess;

			rv = C_CreateObject(session, private_key_template,
					    ARRAY_SIZE(private_key_template),
					    &private_key);
			if (!ADBG_EXPECT_CK_OK(c, rv)) {
				C_DestroyObject(session, public_key);
				goto err_close_sess;
			}

		} else {
			rv = C_GenerateKeyPair(session, &gen_mechanism,
					       public_key_template,
					       ARRAY_SIZE(public_key_template),
					       private_key_template,
					       ARRAY_SIZE(private_key_template),
					       &public_key, &private_key);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_close_sess;
		}

		rv = C_SignInit(session, &sign_mechanism, private_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destroy_keys;

		/* Query signature size providing a 0 size value */
		sign_len = 0;
		rv = C_Sign(session, (CK_BYTE_PTR)test->message,
			    test->message_len, NULL, &sign_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destroy_keys;

		/* Query signature size providing a size value too small */
		sign_len--;
		rv = C_Sign(session, (CK_BYTE_PTR)test->message,
			    test->message_len,
			    (CK_BYTE_PTR)sign, &sign_len);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
			goto err_destroy_keys;

		/* Effective signature computation */
		sign_len = ARRAY_SIZE(sign);
		rv = C_Sign(session, (CK_BYTE_PTR)test->message,
			    test->message_len,
			    (CK_BYTE_PTR)sign, &sign_len);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destroy_keys;

		/* Check size of the signature */
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, sign_len, ==, 64))
			goto err_destroy_keys;

		if (test->signature &&
		    !ADBG_EXPECT_BUFFER(c, test->signature, test->signature_len,
					sign, sign_len))
			goto err_destroy_keys;

		/* A signature of the wrong length is refused by its length */
		rv = C_VerifyInit(session, &sign_mechanism, public_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destroy_keys;

		rv = C_Verify(session, (CK_BYTE_PTR)test->message,
			      test->message_len,
			      (CK_BYTE_PTR)sign, sign_len - 1);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_LEN_RANGE, rv))
			goto err_destroy_keys;

		rv = C_VerifyInit(session, &sign_mechanism, public_key);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destroy_keys;

		rv = C_Verify(session, (CK_BYTE_PTR)test->message,
			      test->message_len,
			      (CK_BYTE_PTR)sign, sign_len);

		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));

		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_close_sess;
	}

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
	ADBG_EXPECT_CK_OK(c, close_lib());
	return;

err_destroy_keys:
	C_DestroyObject(session, private_key);
	C_DestroyObject(session, public_key);
err_close_sess:
	C_CloseSession(session);
err_close_lib:
	close_lib();
}
ADBG_CASE_DEFINE(pkcs11, 1025, xtest_pkcs11_test_1025,
		 "PKCS11: EDDSA key generation and signing");

#define RSA_AES_MAX_KEY_SIZE 32

#define RSA_AES_WRAP_KEY(vect) \
	{ \
		.modulus	= vect ## _modulus, \
		.modulus_len	= ARRAY_SIZE(vect ## _modulus), \
		.pub_exp	= vect ## _pub_exp, \
		.pub_exp_len	= ARRAY_SIZE(vect ## _pub_exp), \
		.priv_exp	= vect ## _priv_exp, \
		.priv_exp_len	= ARRAY_SIZE(vect ## _priv_exp), \
		.prime1		= vect ## _prime1, \
		.prime1_len	= ARRAY_SIZE(vect ## _prime1), \
		.prime2		= vect ## _prime2, \
		.prime2_len	= ARRAY_SIZE(vect ## _prime2), \
	}

#define RSA_AES_WRAP_RSA(vect) \
	{ .rsa = RSA_AES_WRAP_KEY(vect) }

#define RSA_AES_WRAP_SECRET(_size) { .secret_size = (_size) }

static struct rsa_aes_wrap_test {
	CK_KEY_TYPE target_type;
	union {
		struct {
			const uint8_t *modulus;
			size_t modulus_len;

			const uint8_t *pub_exp;
			size_t pub_exp_len;

			const uint8_t *priv_exp;
			size_t priv_exp_len;

			const uint8_t *prime1;
			size_t prime1_len;
			const uint8_t *prime2;
			size_t prime2_len;
		} rsa;
		CK_ULONG secret_size;
	} target;

	struct {
		const uint8_t *modulus;
		size_t modulus_len;

		const uint8_t *pub_exp;
		size_t pub_exp_len;

		const uint8_t *priv_exp;
		size_t priv_exp_len;

		const uint8_t *prime1;
		size_t prime1_len;
		const uint8_t *prime2;
		size_t prime2_len;
	} key;
	CK_ULONG wrapped_size;
} rsa_aes_wrap_tests[] = {
	{ CKK_AES, RSA_AES_WRAP_SECRET(16), RSA_AES_WRAP_KEY(ac_rsassa_vect2) },
	{ CKK_AES, RSA_AES_WRAP_SECRET(32),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect18) },
	{ CKK_AES, RSA_AES_WRAP_SECRET(24),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect19) },
	{ CKK_GENERIC_SECRET, RSA_AES_WRAP_SECRET(20),
			      RSA_AES_WRAP_KEY(ac_rsassa_vect2), 288 },
	{ CKK_GENERIC_SECRET, RSA_AES_WRAP_SECRET(33),
			      RSA_AES_WRAP_KEY(ac_rsassa_vect2), 304 },
	{ CKK_RSA, RSA_AES_WRAP_RSA(ac_rsassa_vect1),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect2) },
	{ CKK_RSA, RSA_AES_WRAP_RSA(ac_rsassa_vect1),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect19) },
	{ CKK_RSA, RSA_AES_WRAP_RSA(ac_rsassa_vect2),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect18) },
	{ CKK_RSA, RSA_AES_WRAP_RSA(ac_rsassa_vect18),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect2) },
	{ CKK_RSA, RSA_AES_WRAP_RSA(ac_rsassa_vect19),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect2) },
	{ CKK_RSA, RSA_AES_WRAP_RSA(ac_rsassa_vect19),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect18) },
	{ CKK_RSA, RSA_AES_WRAP_RSA(ac_rsassa_vect18),
		   RSA_AES_WRAP_KEY(ac_rsassa_vect19) },
};

static CK_RV test_rsa_aes_wrap(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       struct rsa_aes_wrap_test *t)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_OBJECT_HANDLE wrapping_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapping_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE target_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped_key = CK_INVALID_HANDLE;
	bool is_secret = t->target_type != CKK_RSA;
	CK_ULONG target_size = is_secret ? t->target.secret_size :
					  t->target.rsa.modulus_len;
	CK_ULONG target_bits = target_size * 8;
	const char *target_name = "RSA";
	CK_MECHANISM *keygen_mechanism = &cktest_aes_keygen_mechanism;

	CK_ATTRIBUTE wrapping_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_PUBLIC_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_RSA },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)t->key.modulus,
		  t->key.modulus_len },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)t->key.pub_exp,
		  t->key.pub_exp_len },
	};

	CK_ATTRIBUTE unwrapping_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_PRIVATE_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_RSA },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)t->key.modulus,
		  t->key.modulus_len },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)t->key.priv_exp,
		  t->key.priv_exp_len },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)t->key.pub_exp,
		  t->key.pub_exp_len },
		{ CKA_PRIME_1, (CK_VOID_PTR)t->key.prime1,
		  t->key.prime1_len },
		{ CKA_PRIME_2, (CK_VOID_PTR)t->key.prime2,
		  t->key.prime2_len },
	};

	CK_ATTRIBUTE secret_key_template[] = {
		{ CKA_VALUE_LEN, &target_size, sizeof(CK_ULONG) },
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
	};

	CK_ATTRIBUTE target_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_PRIVATE_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_RSA },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)t->target.rsa.modulus,
		  t->target.rsa.modulus_len },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)t->target.rsa.priv_exp,
		  t->target.rsa.priv_exp_len },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)t->target.rsa.pub_exp,
		  t->target.rsa.pub_exp_len },
		{ CKA_PRIME_1, (CK_VOID_PTR)t->target.rsa.prime1,
		  t->target.rsa.prime1_len },
		{ CKA_PRIME_2, (CK_VOID_PTR)t->target.rsa.prime2,
		  t->target.rsa.prime2_len },
	};

	CK_ATTRIBUTE unwrapped_secret_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_GENERIC_SECRET },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE}, sizeof(CK_BBOOL) },
	};

	CK_ATTRIBUTE unwrapped_rsa_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_PRIVATE_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_RSA },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE}, sizeof(CK_BBOOL) },
	};

	CK_ATTRIBUTE *unwrapped_key_template = is_secret ?
						unwrapped_secret_key_template :
						unwrapped_rsa_key_template;
	CK_ULONG unwrapped_key_template_size = is_secret ?
				ARRAY_SIZE(unwrapped_secret_key_template) :
				ARRAY_SIZE(unwrapped_rsa_key_template);

	CK_RSA_PKCS_OAEP_PARAMS oaep_params = {
		CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, NULL, 0,
	};
	CK_RSA_AES_KEY_WRAP_PARAMS rsa_aes_params = {
		256, &oaep_params,
	};
	CK_MECHANISM rsa_aes_key_wrap_mechanism = {
		CKM_RSA_AES_KEY_WRAP, &rsa_aes_params, sizeof(rsa_aes_params),
	};

	CK_BYTE secret_val[33] = { 0 };
	CK_ULONG key_len = 0;
	CK_ATTRIBUTE secret_get_template[] = {
		{ CKA_VALUE_LEN, &key_len, sizeof(key_len) },
		{ CKA_VALUE, secret_val, sizeof(secret_val) },
	};

	CK_BYTE unwrapped_val[sizeof(secret_val)] = { 0 };
	CK_ULONG unwrapped_key_len = 0;
	CK_ATTRIBUTE unwrapped_secret_attrs[] = {
		{ CKA_VALUE_LEN, &unwrapped_key_len,
		  sizeof(unwrapped_key_len) },
		{ CKA_VALUE, unwrapped_val, sizeof(unwrapped_val) },
	};

	CK_BYTE unwrapped_rsa_modulus[512] = { 0 };
	CK_BYTE unwrapped_rsa_private_exponent[512] = { 0 };
	CK_ATTRIBUTE rsa_template_unwrapped[] = {
		{ CKA_MODULUS, NULL, 0 },
		{ CKA_MODULUS, unwrapped_rsa_modulus,
		  sizeof(unwrapped_rsa_modulus) },
		{ CKA_PRIVATE_EXPONENT, NULL, 0 },
		{ CKA_PRIVATE_EXPONENT, unwrapped_rsa_private_exponent,
		  sizeof(unwrapped_rsa_private_exponent) },
	};
	CK_BYTE buf[5120] = { 0 };
	CK_ULONG size = 0;
	CK_ULONG expected_size = t->wrapped_size;

	assert(t != NULL);
	assert(t->target_type == CKK_RSA || t->target_type == CKK_AES ||
	       t->target_type == CKK_GENERIC_SECRET);

	if (t->target_type == CKK_GENERIC_SECRET) {
		target_name = "generic secret";
		keygen_mechanism = &cktest_gensecret_keygen_mechanism;
	} else if (t->target_type == CKK_AES) {
		target_name = "AES";
	}

	Do_ADBG_BeginSubCase(c,
			"Test RSA AES wrap/unwrap of %lu %s key with %zu RSA",
			target_bits, target_name, t->key.modulus_len * 8);

	rv = C_CreateObject(session, wrapping_key_template,
			    ARRAY_SIZE(wrapping_key_template),
			    &wrapping_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CreateObject(session, unwrapping_key_template,
			    ARRAY_SIZE(unwrapping_key_template),
			    &unwrapping_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (is_secret) {
		rv = C_GenerateKey(session, keygen_mechanism,
				   secret_key_template,
				   ARRAY_SIZE(secret_key_template),
				   &target_key);
	} else {
		rv = C_CreateObject(session, target_key_template,
				    ARRAY_SIZE(target_key_template),
				    &target_key);
	}

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (expected_size) {
		rv = C_WrapKey(session, &rsa_aes_key_wrap_mechanism,
			       wrapping_key, target_key, NULL, &size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, size, ==, expected_size)) {
			rv = CKR_ENCRYPTED_DATA_INVALID;
			goto out;
		}

		size--;
		rv = C_WrapKey(session, &rsa_aes_key_wrap_mechanism,
			       wrapping_key, target_key, buf, &size);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, ==, expected_size)) {
			rv = CKR_ENCRYPTED_DATA_INVALID;
			goto out;
		}
	} else {
		size = sizeof(buf);
	}

	rv = C_WrapKey(session, &rsa_aes_key_wrap_mechanism, wrapping_key,
		       target_key, buf, &size);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, size, <=, sizeof(buf)) ||
	    (expected_size &&
	     !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, ==, expected_size))) {
		rv = CKR_ENCRYPTED_DATA_INVALID;
		goto out;
	}

	if (is_secret) {
		rv = C_GetAttributeValue(session, target_key,
					 secret_get_template,
					 ARRAY_SIZE(secret_get_template));
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
	}

	rv = C_UnwrapKey(session, &rsa_aes_key_wrap_mechanism, unwrapping_key,
			 buf, size, unwrapped_key_template,
			 unwrapped_key_template_size, &unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	if (is_secret) {
		rv = C_GetAttributeValue(session, unwrapped_key,
					 unwrapped_secret_attrs,
					 ARRAY_SIZE(unwrapped_secret_attrs));
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, key_len, ==,
						  target_size) ||
		    !ADBG_EXPECT_BUFFER(c, unwrapped_val, unwrapped_key_len,
					secret_val, key_len)) {
			rv = CKR_DATA_INVALID;
			goto out;
		}
	} else {
		rv = C_GetAttributeValue(session, unwrapped_key,
					 rsa_template_unwrapped,
					 ARRAY_SIZE(rsa_template_unwrapped));
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;

		if (!ADBG_EXPECT_BUFFER(c, t->target.rsa.modulus,
					t->target.rsa.modulus_len,
					unwrapped_rsa_modulus,
					rsa_template_unwrapped[0].ulValueLen) ||
		    !ADBG_EXPECT_BUFFER(c, t->target.rsa.priv_exp,
					t->target.rsa.priv_exp_len,
					unwrapped_rsa_private_exponent,
					rsa_template_unwrapped[2].ulValueLen)) {
			rv = CKR_DATA_INVALID;
			goto out;
		}
	}
out:
	if (unwrapped_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped_key));
	if (target_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, target_key));
	if (unwrapping_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapping_key));
	if (wrapping_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, wrapping_key));
	Do_ADBG_EndSubCase(c, NULL);
	return rv;
}

#ifndef CFG_CRYPTO_SE05X
/*
 * RSA AES key wrap with an OAEP label and MGF1 SHA-1: unwrap a key that
 * OpenSSL wrapped, check that the label and the MGF1 hash count, and
 * that the token wraps with them too.
 */
static CK_RV test_rsa_aes_wrap_oaep_params(ADBG_Case_t *c,
					   CK_SESSION_HANDLE session)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_RSA_PKCS_OAEP_PARAMS oaep_params = {
		CKM_SHA256, CKG_MGF1_SHA1, CKZ_DATA_SPECIFIED,
		rsa_oaep_label, sizeof(rsa_oaep_label),
	};
	CK_RSA_AES_KEY_WRAP_PARAMS rsa_aes_params = { 256, &oaep_params };
	CK_MECHANISM mechanism = {
		CKM_RSA_AES_KEY_WRAP, &rsa_aes_params, sizeof(rsa_aes_params),
	};
	CK_ATTRIBUTE public_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PUBLIC_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_RSA }, sizeof(CK_KEY_TYPE) },
		{ CKA_WRAP, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsaes_oaep_vect3_modulus,
		  sizeof(ac_rsaes_oaep_vect3_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsaes_oaep_vect3_pub_exp,
		  sizeof(ac_rsaes_oaep_vect3_pub_exp) },
	};
	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PRIVATE_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_RSA }, sizeof(CK_KEY_TYPE) },
		{ CKA_UNWRAP, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsaes_oaep_vect3_modulus,
		  sizeof(ac_rsaes_oaep_vect3_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsaes_oaep_vect3_pub_exp,
		  sizeof(ac_rsaes_oaep_vect3_pub_exp) },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)ac_rsaes_oaep_vect3_priv_exp,
		  sizeof(ac_rsaes_oaep_vect3_priv_exp) },
		{ CKA_PRIME_1, (CK_VOID_PTR)ac_rsaes_oaep_vect3_prime1,
		  sizeof(ac_rsaes_oaep_vect3_prime1) },
		{ CKA_PRIME_2, (CK_VOID_PTR)ac_rsaes_oaep_vect3_prime2,
		  sizeof(ac_rsaes_oaep_vect3_prime2) },
	};
	CK_ATTRIBUTE key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_GENERIC_SECRET },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
	};
	uint8_t value[sizeof(pkcs11_rsa_aes_oaep_label_target_key)] = { };
	CK_ATTRIBUTE get_value[] = {
		{ CKA_VALUE, value, sizeof(value) },
	};
	uint8_t wrapped[sizeof(pkcs11_rsa_aes_oaep_label_wrapped_key)] = { };
	CK_ULONG wrapped_len = sizeof(wrapped);
	const size_t rsa_size = sizeof(ac_rsaes_oaep_vect3_modulus);

	Do_ADBG_BeginSubCase(c, "RSA AES key wrap with OAEP label and MGF1 SHA-1");

	rv = C_CreateObject(session, public_key_template,
			    ARRAY_SIZE(public_key_template), &public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CreateObject(session, private_key_template,
			    ARRAY_SIZE(private_key_template), &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_UnwrapKey(session, &mechanism, private_key,
			 (CK_BYTE_PTR)pkcs11_rsa_aes_oaep_label_wrapped_key,
			 sizeof(pkcs11_rsa_aes_oaep_label_wrapped_key),
			 key_template, ARRAY_SIZE(key_template),
			 &unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, unwrapped_key, get_value,
				 ARRAY_SIZE(get_value));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, pkcs11_rsa_aes_oaep_label_target_key,
				sizeof(pkcs11_rsa_aes_oaep_label_target_key),
				value, get_value[0].ulValueLen))
		goto out;

	/* Without the label, or with another MGF1 hash, it does not unwrap */
	oaep_params.pSourceData = NULL;
	oaep_params.ulSourceDataLen = 0;

	rv = C_UnwrapKey(session, &mechanism, private_key,
			 (CK_BYTE_PTR)pkcs11_rsa_aes_oaep_label_wrapped_key,
			 sizeof(pkcs11_rsa_aes_oaep_label_wrapped_key),
			 key_template, ARRAY_SIZE(key_template), &key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID, rv))
		goto out;

	oaep_params.pSourceData = rsa_oaep_label;
	oaep_params.ulSourceDataLen = sizeof(rsa_oaep_label);
	oaep_params.mgf = CKG_MGF1_SHA256;

	rv = C_UnwrapKey(session, &mechanism, private_key,
			 (CK_BYTE_PTR)pkcs11_rsa_aes_oaep_label_wrapped_key,
			 sizeof(pkcs11_rsa_aes_oaep_label_wrapped_key),
			 key_template, ARRAY_SIZE(key_template), &key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID, rv))
		goto out;

	/* Nor with another AES key size than the wrapped one */
	oaep_params.mgf = CKG_MGF1_SHA1;
	rsa_aes_params.ulAESKeyBits = 128;

	rv = C_UnwrapKey(session, &mechanism, private_key,
			 (CK_BYTE_PTR)pkcs11_rsa_aes_oaep_label_wrapped_key,
			 sizeof(pkcs11_rsa_aes_oaep_label_wrapped_key),
			 key_template, ARRAY_SIZE(key_template), &key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID, rv))
		goto out;

	rsa_aes_params.ulAESKeyBits = 256;

	/* An RSA block then at least two KWP semiblocks */
	rv = C_UnwrapKey(session, &mechanism, private_key,
			 (CK_BYTE_PTR)pkcs11_rsa_aes_oaep_label_wrapped_key,
			 rsa_size - 1, key_template, ARRAY_SIZE(key_template),
			 &key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_LEN_RANGE, rv))
		goto out;

	rv = C_UnwrapKey(session, &mechanism, private_key,
			 (CK_BYTE_PTR)pkcs11_rsa_aes_oaep_label_wrapped_key,
			 rsa_size + 8, key_template, ARRAY_SIZE(key_template),
			 &key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_LEN_RANGE, rv))
		goto out;

	rv = C_UnwrapKey(session, &mechanism, private_key,
			 (CK_BYTE_PTR)pkcs11_rsa_aes_oaep_label_wrapped_key,
			 sizeof(pkcs11_rsa_aes_oaep_label_wrapped_key) - 1,
			 key_template, ARRAY_SIZE(key_template), &key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_LEN_RANGE, rv))
		goto out;

	/* What the token wraps needs the label too */
	rv = C_WrapKey(session, &mechanism, public_key, unwrapped_key,
		       wrapped, &wrapped_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	oaep_params.pSourceData = NULL;
	oaep_params.ulSourceDataLen = 0;

	rv = C_UnwrapKey(session, &mechanism, private_key, wrapped,
			 wrapped_len, key_template, ARRAY_SIZE(key_template),
			 &key);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID, rv))
		goto out;

	oaep_params.pSourceData = rsa_oaep_label;
	oaep_params.ulSourceDataLen = sizeof(rsa_oaep_label);

	rv = C_UnwrapKey(session, &mechanism, private_key, wrapped,
			 wrapped_len, key_template, ARRAY_SIZE(key_template),
			 &key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	memset(value, 0, sizeof(value));
	get_value[0].ulValueLen = sizeof(value);
	rv = C_GetAttributeValue(session, key, get_value,
				 ARRAY_SIZE(get_value));
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, pkcs11_rsa_aes_oaep_label_target_key,
				sizeof(pkcs11_rsa_aes_oaep_label_target_key),
				value, get_value[0].ulValueLen))
		goto out;

	rv = CKR_OK;
out:
	if (key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	if (unwrapped_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped_key));
	if (private_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
	if (public_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));
	Do_ADBG_EndSubCase(c, NULL);

	return rv;
}
#endif

static void xtest_pkcs11_test_1026(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped_key = CK_INVALID_HANDLE;

	CK_ATTRIBUTE key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_GENERIC_SECRET },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE}, sizeof(CK_BBOOL) },
	};

	CK_RSA_PKCS_OAEP_PARAMS oaep_params = {
		CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, NULL, 0,
	};
	CK_RSA_AES_KEY_WRAP_PARAMS rsa_aes_params = {
		256, &oaep_params,
	};
	CK_MECHANISM rsa_aes_key_wrap_mechanism = {
		CKM_RSA_AES_KEY_WRAP, &rsa_aes_params, sizeof(rsa_aes_params),
	};

	uint8_t unwrapped_val[RSA_AES_MAX_KEY_SIZE] = { 0 };
	CK_ULONG unwrapped_key_len = 0;
	CK_ATTRIBUTE get_template_unwrapped[] = {
		{ CKA_VALUE_LEN, &unwrapped_key_len,
		  sizeof(unwrapped_key_len) },
		{ CKA_VALUE, unwrapped_val, sizeof(unwrapped_val) },
	};

	CK_ULONG i = 0;

	CK_ATTRIBUTE private_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_PRIVATE_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_RSA }, sizeof(CK_KEY_TYPE) },
		{ CKA_TOKEN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsassa_vect2_modulus,
		  sizeof(ac_rsassa_vect2_modulus) },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect2_priv_exp,
		  sizeof(ac_rsassa_vect2_priv_exp) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect2_pub_exp,
		  sizeof(ac_rsassa_vect2_pub_exp) },
		{ CKA_PRIME_1, (CK_VOID_PTR)ac_rsassa_vect2_prime1,
		  sizeof(ac_rsassa_vect2_prime1) },
		{ CKA_PRIME_2, (CK_VOID_PTR)ac_rsassa_vect2_prime2,
		  sizeof(ac_rsassa_vect2_prime2) },
	};

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	for (i = 0; i < ARRAY_SIZE(rsa_aes_wrap_tests); i++) {
		rv = test_rsa_aes_wrap(c, session, &rsa_aes_wrap_tests[i]);
		if (rv != CKR_OK)
			goto close_session;
	}

	Do_ADBG_BeginSubCase(c, "Test external key unwrap with RSA AES");
	rv = C_CreateObject(session, private_key_template,
			    ARRAY_SIZE(private_key_template), &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_UnwrapKey(session, &rsa_aes_key_wrap_mechanism, private_key,
			 (CK_VOID_PTR)pkcs11_rsa_aes_wrapped_key,
			 ARRAY_SIZE(pkcs11_rsa_aes_wrapped_key), key_template,
			 ARRAY_SIZE(key_template), &unwrapped_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_GetAttributeValue(session, unwrapped_key, get_template_unwrapped,
				 ARRAY_SIZE(get_template_unwrapped));
	ADBG_EXPECT_CK_OK(c, rv);
	ADBG_EXPECT_BUFFER(c, unwrapped_val, unwrapped_key_len,
			   pkcs11_rsa_aes_tagret_key,
			   ARRAY_SIZE(pkcs11_rsa_aes_tagret_key));
out:
	if (unwrapped_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped_key));
	if (private_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
	Do_ADBG_EndSubCase(c, NULL);

#ifndef CFG_CRYPTO_SE05X
	test_rsa_aes_wrap_oaep_params(c, session);
#endif
close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1026, xtest_pkcs11_test_1026,
		 "PKCS11: RSA AES Key Wrap/Unwrap tests");

#ifdef OPENSSL_FOUND
static CK_RV test_login_logout_acl_auth(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_RV rv = CKR_GENERAL_ERROR;

	Do_ADBG_BeginSubCase(c, "Test C_Login()/C_Logout() with ACL based authentication");

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Logout: should fail as we did not log in yet */
	rv = C_Logout(session);
	ADBG_EXPECT_CK_RESULT(c, CKR_USER_NOT_LOGGED_IN, rv);

	/* Login/re-log/logout user */
	rv = C_Login(session, CKU_USER, NULL, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_close;

	rv = C_Login(session, CKU_USER, NULL, 0);
	ADBG_EXPECT_CK_RESULT(c, CKR_USER_ALREADY_LOGGED_IN, rv);

	rv = C_Logout(session);
	ADBG_EXPECT_CK_OK(c, rv);

out_close:
	C_CloseSession(session);
out:
	Do_ADBG_EndSubCase(c, "Test C_Login()/C_Logout() with ACL based authentication");
	return rv;
}
#endif /*OPENSSL_FOUND*/

#define GID_STR_LEN  13

static void xtest_pkcs11_test_1027(ADBG_Case_t *c)
{
#ifdef OPENSSL_FOUND
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_FUNCTION_LIST_PTR ckfunc_list = NULL;
	CK_SLOT_ID slot = 0;
	CK_TOKEN_INFO token_info = { 0 };
	char gid_str[GID_STR_LEN] = { 0 };
	int str_len = 0;

	rv = C_GetFunctionList(&ckfunc_list);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_InitToken) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_InitPIN) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_Login) ||
	    !ADBG_EXPECT_NOT_NULL(c, ckfunc_list->C_Logout)) {
		Do_ADBG_Log(" - 1027 -   skip test, ckfunc_list not found");
		return;
	}

	if (!ADBG_EXPECT_TRUE(c, !setenv("CKTEEC_LOGIN_TYPE", "user", 1)))
		return;

	rv = init_lib_and_find_token_slot(&slot, ACL_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Abort test if token is about to lock */
	if (!ADBG_EXPECT_TRUE(c, !(token_info.flags & CKF_SO_PIN_FINAL_TRY)))
		goto out;

	if (!(token_info.flags & CKF_TOKEN_INITIALIZED)) {
		rv = test_uninitialized_token(c, slot, ACL_AUTH);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
	}

	/*
	 * The current connection is closed and a new CKU_USER connection will be opened.
	 */
	rv = close_lib();
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_unsetenv;

	if (!ADBG_EXPECT_TRUE(c, !setenv("CKTEEC_LOGIN_TYPE", "group", 1)))
		goto out_unsetenv;

	str_len = snprintf(gid_str, sizeof(gid_str), "%d", getegid());
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, str_len, >=, 0))
		goto out_unsetenv;
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, str_len, <, (int)sizeof(gid_str)))
		goto out_unsetenv;

	if (!ADBG_EXPECT_TRUE(c, !setenv("CKTEEC_LOGIN_GID", gid_str, 1)))
		goto out_unsetenv;

	rv = init_lib_and_find_token_slot(&slot, ACL_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_unsetenv;

	rv = test_login_logout_acl_auth(c, slot);
	ADBG_EXPECT_CK_OK(c, rv);

out:
	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);

out_unsetenv:
	ADBG_EXPECT_TRUE(c, !unsetenv("CKTEEC_LOGIN_TYPE"));
	ADBG_EXPECT_TRUE(c, !unsetenv("CKTEEC_LOGIN_GID"));
#else /*!OPENSSL_FOUND*/
	UNUSED(c);
	/* xtest_uuid_v5() depends on OpenSSL */
	Do_ADBG_Log("OpenSSL not available, skipping test 1027");
#endif /*OPENSSL_FOUND*/
}
ADBG_CASE_DEFINE(pkcs11, 1027, xtest_pkcs11_test_1027,
		 "PKCS11: Login to PKCS#11 token with ACL based authentication");

int xtest_pkcs11_1028_destroy_token_object(void)
{
	/* These attributes match cktest_token_object which is to find */
	CK_ATTRIBUTE find_token_template[] = {
		{ CKA_DECRYPT, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_TOKEN, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODIFIABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY }, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE){ CKK_AES }, sizeof(CK_KEY_TYPE) },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_handle[2] = { };
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_ULONG hdl_count = 0;
	CK_ULONG obj_size = 0;
	CK_SLOT_ID slot = 0;
	int ret = 1;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (rv != CKR_OK)
		return 1;

	rv = C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, 0, &session);
	if (rv != CKR_OK)
		goto out_lib;

	/*
	 * We expect to find a single matching object so that it is
	 * the very one we're about to destroy.
	 */
	rv = C_FindObjectsInit(session, find_token_template, ARRAY_SIZE(find_token_template));
	if (rv != CKR_OK)
		goto out_session;

	rv = C_FindObjects(session, obj_handle, ARRAY_SIZE(obj_handle), &hdl_count);
	if (rv != CKR_OK || hdl_count != 1)
		goto out_session;

	rv = C_FindObjectsFinal(session);
	if (rv != CKR_OK)
		goto out_session;

	/* Session B destroys the token object, session A shall not reach it */
	rv = C_DestroyObject(session, obj_handle[0]);
	if (rv != CKR_OK)
		goto out_session;

	rv = C_GetObjectSize(session, obj_handle[0], &obj_size);
	if (rv == CKR_OBJECT_HANDLE_INVALID)
		ret = 0;

out_session:
	C_CloseSession(session);
out_lib:
	close_lib();

	return ret;
}

/*
 * This test involves 2 client sessions towards the PKCS11 token.
 *
 * Session A (implementation below) creates a token object then executes an
 * application that opens session B to destroy the object after what session A
 * gets a invalid object handle result when reusing its object handle.
 *
 * Session B sequence is implemented by function
 * xtest_pkcs11_1028_destroy_token_object() that must be called from another
 * process so that cryptoki library sees it as a different client and
 * generates another handle for the same object.
 */
static void xtest_pkcs11_test_1028(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_handle = CK_INVALID_HANDLE;
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_ULONG obj_size = 0;
	CK_SLOT_ID slot = 0;
	char cmd_opt[] = "--pkcs11-1028-destroy-token-object";
	char *cmdline = NULL;
	int cmdline_size = 0;
	int ret = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	cmdline_size = snprintf(NULL, 0, "%s %s", xtest_progname, cmd_opt) + 1;
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, cmdline_size, >, 0))
		goto out_lib;
	cmdline = malloc(cmdline_size);
	if (!ADBG_EXPECT_NOT_NULL(c, cmdline))
		goto out_lib;
	snprintf(cmdline, cmdline_size, "%s %s", xtest_progname, cmd_opt);

	/* Session A creates a token object */
	rv = C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_lib;

	rv = C_CreateObject(session, cktest_token_object, ARRAY_SIZE(cktest_token_object),
			    &obj_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_session;

	rv = C_GetObjectSize(session, obj_handle, &obj_size);
	if (!ADBG_EXPECT_CK_OK(c, rv)) {
		rv = C_DestroyObject(session, obj_handle);
		ADBG_EXPECT_CK_OK(c, rv);
		goto out_session;
	}

	ret = system(cmdline);
	ADBG_EXPECT(c, ret, 0);

	/* Session B has deleted the object: session A handle shall no more be valid */
	rv = C_GetObjectSize(session, obj_handle, &obj_size);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OBJECT_HANDLE_INVALID, rv)) {
		rv = C_DestroyObject(session, obj_handle);
		ADBG_EXPECT_CK_OK(c, rv);
	}

out_session:
	rv = C_CloseSession(session);
	ADBG_EXPECT_CK_OK(c, rv);
out_lib:
	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);

	free(cmdline);
}
ADBG_CASE_DEFINE(pkcs11, 1028, xtest_pkcs11_test_1028,
		 "PKCS11: destroy PKCS#11 objects handled by another session");

/*
 * This test involves PKCS11_CKA_CHECK_VALUE when enabled, as per the spec,
 * the attribute can be either the legitimate value recomputed by the PKCS#11
 * token or a zero-sized value called a no-value for when client does not want
 * the attribute to set in an object. This test invokes Cryptoki API functions
 * C_GenerateKey(), C_CreateObject(), C_CopyObject(), C_SetAttributeValue(),
 * C_UnwrapKey() and C_DeriveKey() to perform check value computation and
 * This test query the value using C_GetAttributeValue().
 */
static void xtest_pkcs11_test_1029(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_OBJECT_HANDLE key_handle = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key_handle_cp = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped_key_handle = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE derived_key_handle = CK_INVALID_HANDLE;
	uint8_t ciphertext[16] = { 0 };
	CK_ULONG ciphertext_len = 0;
	uint8_t plaintext[16] = { 0 };
	CK_BYTE kcv[3] = { 0 };
	CK_BYTE import_aes128_key[] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
	};
	CK_BYTE import_aes128_kcv_valid[] = { 0x08, 0xbd, 0x28 };
	CK_BYTE import_aes128_kcv_invalid[] = { 0xba, 0xaa, 0xad };
	CK_BYTE unwrapped_key_kcv_valid[] = { 0xa2, 0x25, 0x17 };
	CK_ATTRIBUTE import_aes_key_template[] = {
		{ CKA_TOKEN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DERIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE, &import_aes128_key, sizeof(import_aes128_key) },
		{ CKA_CHECK_VALUE, &import_aes128_kcv_valid,
		  sizeof(import_aes128_kcv_valid) },
	};
	CK_ATTRIBUTE import_aes_key_template_novalue[] = {
		{ CKA_TOKEN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DERIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE, &import_aes128_key, sizeof(import_aes128_key) },
		{ CKA_CHECK_VALUE, NULL, 0 },
	};
	CK_ATTRIBUTE import_aes_key_template_invalid[] = {
		{ CKA_TOKEN, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL){CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_DERIVE, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_WRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },
		{ CKA_VALUE, &import_aes128_key, sizeof(import_aes128_key) },
		{ CKA_CHECK_VALUE, &import_aes128_kcv_invalid,
		  sizeof(import_aes128_kcv_invalid) },
	};
	CK_ATTRIBUTE kcv_attr_template[] = {
		{ CKA_CHECK_VALUE, &kcv, sizeof(kcv) },
	};
	CK_ATTRIBUTE template_kcv_no_value[] = {
		{ CKA_CHECK_VALUE, &kcv, 0 },
	};
	CK_ATTRIBUTE template_kcv_invalid[] = {
		{ CKA_CHECK_VALUE, &import_aes128_kcv_invalid,
		  sizeof(import_aes128_kcv_invalid) },
	};
	CK_KEY_DERIVATION_STRING_DATA key_derv_param = { 0 };
	uint8_t derive_buf[16] = { 0 };
	size_t derive_buf_size = sizeof(derive_buf);
	CK_MECHANISM mech_derive = { 0 };
	CK_ATTRIBUTE derived_key_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE){ CKK_GENERIC_SECRET },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_PRIVATE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &(CK_ULONG){16}, sizeof(CK_ULONG) },
		{ CKA_CHECK_VALUE, NULL, 0 },
	};
	CK_ATTRIBUTE unwrap_template[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS){ CKO_SECRET_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){ CKK_GENERIC_SECRET },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL){ CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL){ CK_FALSE}, sizeof(CK_BBOOL) },
		{ CKA_CHECK_VALUE, &unwrapped_key_kcv_valid,
		  sizeof(unwrapped_key_kcv_valid)},
	};
	uint8_t buf[WRAPPED_TEST_KEY_SIZE] = { 0 };
	CK_ULONG size = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_lib;

	/*
	 * Generate a key and get key check value attribute.
	 * If none is found, the feature is not supported: skip tests.
	 * If found, check it matches the expected value, computed from
	 * secrete key value.
	 */
	Do_ADBG_BeginSubCase(c, "Compute KCV on C_GenerateKey()");

	rv = C_GenerateKey(session, &cktest_aes_keygen_mechanism,
			   cktest_generate_aes_object,
			   ARRAY_SIZE(cktest_generate_aes_object),
			   &key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;

	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, key_handle, kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));

	if (rv == CKR_ATTRIBUTE_TYPE_INVALID) {
		Do_ADBG_Log("Skip check value attribute tests: not supported");
		goto out_destr_obj;
	}

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	/* Generate the 3 bytes KCV using key value */
	rv = C_EncryptInit(session, &cktest_aes_ecb_mechanism, key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	memset(ciphertext, 0, sizeof(ciphertext));
	memset(plaintext, 0, sizeof(plaintext));

	ciphertext_len = sizeof(ciphertext);

	rv = C_Encrypt(session, plaintext, sizeof(plaintext), ciphertext,
		       &ciphertext_len);

	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, ciphertext, sizeof(kcv),
				kcv, sizeof(kcv)))
		goto out_destr_obj;

	rv = C_DestroyObject(session, key_handle);
	key_handle = CK_INVALID_HANDLE;
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Import an object with a non-value KCV
	 */
	Do_ADBG_BeginSubCase(c, "Set no-value KCV on C_CreateObject()");

	rv = C_CreateObject(session, import_aes_key_template_novalue,
			    ARRAY_SIZE(import_aes_key_template_novalue),
			    &key_handle);

	if (ADBG_EXPECT_CK_OK(c, rv)) {
		kcv_attr_template[0].pValue = kcv;
		kcv_attr_template[0].ulValueLen = sizeof(kcv);
		rv = C_GetAttributeValue(session, key_handle, kcv_attr_template,
					 ARRAY_SIZE(kcv_attr_template));
		if (ADBG_EXPECT_CK_OK(c, rv))
			ADBG_EXPECT_COMPARE_UNSIGNED(c,
				kcv_attr_template[0].ulValueLen, ==, 0);

		rv = C_DestroyObject(session, key_handle);
		ADBG_EXPECT_CK_OK(c, rv);
		key_handle = CK_INVALID_HANDLE;
	}

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Import an object with an invalid  KCV
	 */
	Do_ADBG_BeginSubCase(c, "Set invalid KCV on C_CreateObject()");

	rv = C_CreateObject(session, import_aes_key_template_invalid,
			    ARRAY_SIZE(import_aes_key_template_invalid),
			    &key_handle);

	if (!ADBG_EXPECT_NOT(c, CKR_OK, rv)) {
		/* Unlikely the object withas created */
		rv = C_DestroyObject(session, key_handle);
		ADBG_EXPECT_CK_OK(c, rv);
		key_handle = CK_INVALID_HANDLE;
	}

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Import an object with a wellformed precomputed KCV value
	 * The object will be reused.
	 */
	Do_ADBG_BeginSubCase(c, "Set KCV on C_CreateObject()");

	rv = C_CreateObject(session, import_aes_key_template,
			    ARRAY_SIZE(import_aes_key_template), &key_handle);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, key_handle, kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));

	if (ADBG_EXPECT_CK_OK(c, rv))
		ADBG_EXPECT_BUFFER(c, import_aes128_kcv_valid,
				   sizeof(import_aes128_kcv_valid),
				   kcv, sizeof(kcv));

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Copy wellformed AES key object with its KCV value which
	 * should still match.
	 */
	Do_ADBG_BeginSubCase(c, "Copy and recompute KCV on C_CopyObject()");

	rv = C_CopyObject(session, key_handle, NULL, 0, &key_handle_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, key_handle, kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (ADBG_EXPECT_CK_OK(c, rv))
		ADBG_EXPECT_BUFFER(c, import_aes128_kcv_valid,
				   sizeof(import_aes128_kcv_valid),
				   kcv, sizeof(kcv));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle_cp));
	key_handle_cp = CK_INVALID_HANDLE;
	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Copy wellformed AES key object replacing its KCV value with
	 * a no-value value.
	 */
	Do_ADBG_BeginSubCase(c, "Set no-value KCV on C_CopyObject()");

	rv = C_CopyObject(session, key_handle, template_kcv_no_value,
			  ARRAY_SIZE(template_kcv_no_value), &key_handle_cp);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, key_handle_cp, kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (ADBG_EXPECT_CK_OK(c, rv))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, kcv_attr_template[0].ulValueLen,
					     ==, 0);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle_cp));
	key_handle_cp = CK_INVALID_HANDLE;
	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Copy wellformed AES key object replacing its KCV value with
	 * an invalid value.
	 */
	Do_ADBG_BeginSubCase(c, "Set invalid KCV on C_CopyObject()");

	rv = C_CopyObject(session, key_handle, template_kcv_invalid,
			  ARRAY_SIZE(template_kcv_invalid), &key_handle_cp);

	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID, rv))
		goto out_destr_obj;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Derive the key and check its KCV is degerated
	 */
	Do_ADBG_BeginSubCase(c, "Compute KCV on C_DeriveKey()");

	key_derv_param.pData = derive_buf;
	key_derv_param.ulLen = derive_buf_size;
	mech_derive.mechanism = CKM_AES_ECB_ENCRYPT_DATA;
	mech_derive.pParameter = &key_derv_param;
	mech_derive.ulParameterLen = sizeof(key_derv_param);

	rv = C_DeriveKey(session, &mech_derive, key_handle,
			 derived_key_template,
			 ARRAY_SIZE(derived_key_template),
			 &derived_key_handle);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, derived_key_handle, kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
		kcv_attr_template[0].ulValueLen, ==, 0))
		goto out_destr_obj;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Warp and unwrap and AES key, check its KCV value is generated.
	 */
	Do_ADBG_BeginSubCase(c, "Compute KCV on C_UnwrapKey()");

	size = sizeof(buf);

	rv = C_WrapKey(session, &cktest_aes_ecb_mechanism, key_handle,
		       derived_key_handle, buf, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, size, <=, sizeof(buf)))
		goto out_destr_obj;

	rv = C_UnwrapKey(session, &cktest_aes_ecb_mechanism, key_handle, buf,
			 size, unwrap_template, ARRAY_SIZE(unwrap_template),
			 &unwrapped_key_handle);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	/* Save KCV for later use */
	kcv_attr_template[0].pValue = &ciphertext;
	kcv_attr_template[0].ulValueLen = sizeof(ciphertext);
	rv = C_GetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Replace KCV value with no-value: should succeed
	 */
	Do_ADBG_BeginSubCase(c, "Destroy KCV using C_SetAttributeValue()");

	rv = C_SetAttributeValue(session, unwrapped_key_handle,
				 template_kcv_no_value,
				 ARRAY_SIZE(template_kcv_no_value));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = &kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, kcv_attr_template[0].ulValueLen, ==, 0);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Replace KCV value with an invalid value: should fail
	 */
	Do_ADBG_BeginSubCase(c, "Create an invalid KCV using C_SetAttributeValue()");

	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = &kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));


	rv = C_SetAttributeValue(session, unwrapped_key_handle,
				 template_kcv_invalid,
				 ARRAY_SIZE(template_kcv_invalid));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID, rv))
		goto out_destr_obj;

	/* Check object's KCV is still no-value */
	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = &kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, kcv_attr_template[0].ulValueLen, ==, 0);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Replace KCV value no-value with valid value but wrong size: should
	 * fail
	 */
	Do_ADBG_BeginSubCase(c, "Set KCV of invalid size using C_SetAttributeValue()");

	/* Valid value but bigger value size */
	kcv_attr_template[0].pValue = &ciphertext;
	kcv_attr_template[0].ulValueLen = sizeof(kcv) + 1;

	rv = C_SetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (!ADBG_EXPECT_NOT(c, CKR_OK, rv))
		goto out_destr_obj;

	/* Valid value but lower value size */
	kcv_attr_template[0].pValue = &ciphertext;
	kcv_attr_template[0].ulValueLen = sizeof(kcv) - 1;

	rv = C_SetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (!ADBG_EXPECT_NOT(c, CKR_OK, rv))
		goto out_destr_obj;

	/* Check object's KCV is still no-value */
	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = &kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));

	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, kcv_attr_template[0].ulValueLen, ==, 0);

	Do_ADBG_EndSubCase(c, NULL);

	/*
	 * Replace KCV value no-value with valid value: should succeed
	 */
	Do_ADBG_BeginSubCase(c, "Set valid KCV using C_SetAttributeValue()");

	kcv_attr_template[0].pValue = &ciphertext;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);

	rv = C_SetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_destr_obj;

	/* Check KCV is the expected one */
	memset(&kcv, 0, sizeof(kcv));
	kcv_attr_template[0].pValue = &kcv;
	kcv_attr_template[0].ulValueLen = sizeof(kcv);
	rv = C_GetAttributeValue(session, unwrapped_key_handle,
				 kcv_attr_template,
				 ARRAY_SIZE(kcv_attr_template));
	if (ADBG_EXPECT_CK_OK(c, rv))
		ADBG_EXPECT_BUFFER(c, ciphertext, sizeof(kcv),
				   kcv, sizeof(kcv));

out_destr_obj:
	if (key_handle != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
	if (key_handle_cp != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle_cp));
	if (unwrapped_key_handle != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped_key_handle));
	if (derived_key_handle != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, derived_key_handle));
out_subcase:
	Do_ADBG_EndSubCase(c, NULL);
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1029, xtest_pkcs11_test_1029,
		 "PKCS11: Test support for object checksum value computation");

struct aes_gcm_test {
	int line_id;
	CK_ATTRIBUTE_PTR attr_key;
	CK_ULONG attr_count;
	CK_MECHANISM_PTR mechanism;
	const uint8_t *ctx;
	size_t ctx_len;
	const uint8_t *ptx;
	size_t ptx_len;
	const uint8_t *tag;
	size_t tag_len;
};

#define MAKE_AES_GCM_TEST_CASE(_vect_)					\
	static CK_GCM_PARAMS cktest_aes_gcm_params##_vect_ = {		\
		.pIv = (CK_BYTE_PTR)ae_data_aes_gcm_vect##_vect_##_nonce,\
		.ulIvLen = sizeof(ae_data_aes_gcm_vect##_vect_##_nonce),\
		.ulIvBits = 0,						\
		.pAAD = (CK_BYTE_PTR)ae_data_aes_gcm_vect##_vect_##_aad,\
		.ulAADLen = (ae_data_aes_gcm_vect##_vect_##_aad == NULL) ? 0 : \
			    sizeof(ae_data_aes_gcm_vect##_vect_##_aad),	\
		.ulTagBits = AES_GCM_TAG_SIZE * 8,			\
	};								\
									\
	static CK_MECHANISM cktest_aes_gcm_mechanism##_vect_ = {	\
		.mechanism = CKM_AES_GCM,				\
		.pParameter = (CK_BYTE_PTR)&cktest_aes_gcm_params##_vect_,\
		.ulParameterLen = sizeof(cktest_aes_gcm_params##_vect_),\
	};								\
									\
	static CK_ATTRIBUTE cktest_aes_gcm_key##_vect_[] = {		\
		{ CKA_ENCRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },\
		{ CKA_DECRYPT, &(CK_BBOOL){CK_TRUE}, sizeof(CK_BBOOL) },\
		{ CKA_CLASS, &(CK_OBJECT_CLASS){CKO_SECRET_KEY},	\
		  sizeof(CK_OBJECT_CLASS) },				\
		{ CKA_KEY_TYPE,	&(CK_KEY_TYPE){CKK_AES}, sizeof(CK_KEY_TYPE) },\
		{ CKA_VALUE, (void *)(ae_data_aes_gcm_vect##_vect_##_key),\
		  sizeof(ae_data_aes_gcm_vect##_vect_##_key) },		\
	};								\
									\
	static const struct aes_gcm_test aes_gcm_test_case_##_vect_ = {	\
		.line_id = __LINE__,					\
		.attr_key = cktest_aes_gcm_key##_vect_,			\
		.attr_count = ARRAY_SIZE(cktest_aes_gcm_key##_vect_),	\
		.mechanism = &cktest_aes_gcm_mechanism##_vect_,		\
		.ctx = ae_data_aes_gcm_vect##_vect_##_ctx,		\
		.ctx_len = (ae_data_aes_gcm_vect##_vect_##_ctx == NULL) ? 0 : \
			   sizeof(ae_data_aes_gcm_vect##_vect_##_ctx),	\
		.ptx = ae_data_aes_gcm_vect##_vect_##_ptx,		\
		.ptx_len = (ae_data_aes_gcm_vect##_vect_##_ptx == NULL) ? 0 : \
			   sizeof(ae_data_aes_gcm_vect##_vect_##_ptx),	\
		.tag = ae_data_aes_gcm_vect##_vect_##_tag,		\
		.tag_len = sizeof(ae_data_aes_gcm_vect##_vect_##_tag)	\
	}

MAKE_AES_GCM_TEST_CASE(1);
MAKE_AES_GCM_TEST_CASE(2);
MAKE_AES_GCM_TEST_CASE(3);
MAKE_AES_GCM_TEST_CASE(4);
MAKE_AES_GCM_TEST_CASE(5);
MAKE_AES_GCM_TEST_CASE(6);
MAKE_AES_GCM_TEST_CASE(7);
MAKE_AES_GCM_TEST_CASE(8);
MAKE_AES_GCM_TEST_CASE(9);
MAKE_AES_GCM_TEST_CASE(10);
MAKE_AES_GCM_TEST_CASE(11);
MAKE_AES_GCM_TEST_CASE(12);
MAKE_AES_GCM_TEST_CASE(13);
MAKE_AES_GCM_TEST_CASE(14);
MAKE_AES_GCM_TEST_CASE(15);
MAKE_AES_GCM_TEST_CASE(16);
MAKE_AES_GCM_TEST_CASE(17);
MAKE_AES_GCM_TEST_CASE(18);

static const struct aes_gcm_test cktest_aes_gcm_cases[] = {
	aes_gcm_test_case_1, aes_gcm_test_case_2, aes_gcm_test_case_3,
	aes_gcm_test_case_4, aes_gcm_test_case_5, aes_gcm_test_case_6,
	aes_gcm_test_case_7, aes_gcm_test_case_8, aes_gcm_test_case_9,
	aes_gcm_test_case_10, aes_gcm_test_case_11, aes_gcm_test_case_12,
	aes_gcm_test_case_13, aes_gcm_test_case_14, aes_gcm_test_case_15,
	aes_gcm_test_case_16, aes_gcm_test_case_17, aes_gcm_test_case_18,
};

#define CHUNK_SIZE 6

static void xtest_pkcs11_test_1030(ADBG_Case_t *c)
{
	CK_RV rv = CKR_OK;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION;
	CK_OBJECT_HANDLE key_handle = CK_INVALID_HANDLE;
	const struct aes_gcm_test *test = NULL;
	size_t n = 0;
	size_t proc_len = 0;
	size_t total_len = 0;
	size_t saved_size = 0;
	uint8_t chunk[CHUNK_SIZE] = { 0 };
	uint8_t out[512] = { 0 };
	uint8_t in[512] = { 0 };
	CK_ULONG chunk_len = 0;
	CK_ULONG out_size = 0;
	CK_ULONG in_size = 0;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(cktest_aes_gcm_cases); n++) {
		test = cktest_aes_gcm_cases + n;

		Do_ADBG_BeginSubCase(c, "AES-GCM case %zu (line ID %d)", n,
				     test->line_id);

		rv = C_CreateObject(session, test->attr_key, test->attr_count,
				    &key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_subcase;

		/*
		 * Test 1: encrypt with multi stage operation C_EncryptUpdate()
		 */
		total_len = 0;
		memset(out, 0, sizeof(out));

		rv = C_EncryptInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		/* Encrypt plain text data, if any */
		if (test->ptx) {
			/* Get output buffer size for plaintext encryption */
			out_size = 0;
			rv = C_EncryptUpdate(session, (void *)test->ptx,
					     test->ptx_len, NULL, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv) ||
			    !ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, <=,
							  sizeof(out)))
				goto err_destr_obj;

			/* Encrypt plain text */
			rv = C_EncryptUpdate(session, (void *)test->ptx,
					     test->ptx_len, out, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			total_len += out_size;
		}

		/* Finalize to get the tag: 1st get tag size then get tag data */
		out_size = 0;
		rv = C_EncryptFinal(session, NULL, &out_size);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_OK, rv))
			goto err_destr_obj;
		saved_size = out_size;
		out_size = 0;
		rv = C_EncryptFinal(session, out + total_len, &out_size);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
			goto err_destr_obj;
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==, saved_size))
			goto err_destr_obj;
		rv = C_EncryptFinal(session, out + total_len, &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==, saved_size))
			goto err_destr_obj;

		total_len += out_size;

		/* Check ciphertext and tag */
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
						  test->ctx_len + test->tag_len,
						  ==, total_len))
			goto err_destr_obj;

		if (!ADBG_EXPECT_BUFFER(c, test->tag, test->tag_len,
					out + test->ctx_len, test->tag_len))
			goto err_destr_obj;

		if (!ADBG_EXPECT_BUFFER(c, test->ctx, test->ctx_len, out,
					test->ctx_len))
			goto err_destr_obj;

		/*
		 * Test 2: decrypt with multi stage operation C_DecryptUpdate()
		 */
		rv = C_DecryptInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		/* Concat ciphertext and tag */
		memcpy(in, test->ctx, test->ctx_len);
		memcpy(in + test->ctx_len, test->tag, test->tag_len);
		in_size = test->ctx_len + test->tag_len;

		/* Process decryption, when don't expect output data */
		out_size = sizeof(out);
		rv = C_DecryptUpdate(session, (void *)in, in_size, out,
				     &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==, 0))
			goto err_destr_obj;

		/* Finalize and check MAC (get size then get data) */
		out_size = 0;
		rv = C_DecryptFinal(session, NULL, &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
						  test->ptx_len))
			goto err_destr_obj;

		/* Get data only if there are plaintext data */
		if (out_size) {
			rv = C_DecryptFinal(session, out, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_BUFFER(c, test->ptx, test->ptx_len,
						out, out_size))
				goto err_destr_obj;
		}

		/*
		 * Test 3: encrypt with mult-stage opetation C_EncryptUpdate()
		 * by 6 bytes chunks of plain text.
		 */
		rv = C_EncryptInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		proc_len = 0;
		total_len = 0;
		chunk_len = 0;
		memset(chunk, 0, CHUNK_SIZE);

		while (proc_len < test->ptx_len) {
			if (test->ptx_len - proc_len > CHUNK_SIZE)
				chunk_len = CHUNK_SIZE;
			else
				chunk_len = test->ptx_len - proc_len;

			memcpy(chunk, test->ptx + proc_len, chunk_len);

			out_size = sizeof(out) - total_len;
			rv = C_EncryptUpdate(session, chunk, chunk_len,
					     out + total_len, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			proc_len += chunk_len;
			total_len += out_size;
		}

		/* Finalize tag computing, but get output size first */
		out_size = 0;
		rv = C_EncryptFinal(session, out + total_len, &out_size);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
			goto err_destr_obj;
		saved_size = out_size;
		/* Test another way to get remaining data */
		out_size = 1;
		rv = C_EncryptFinal(session, NULL, &out_size);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_OK, rv))
			goto err_destr_obj;
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==, saved_size))
			goto err_destr_obj;

		/* Now really finalize and get remaining data and tag */
		rv = C_EncryptFinal(session, out + total_len, &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		total_len += out_size;

		/* Check ciphertext and tag */
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
						  test->ctx_len + test->tag_len,
						  ==, total_len))
			goto err_destr_obj;

		if (!ADBG_EXPECT_BUFFER(c, test->tag, test->tag_len,
					out + test->ctx_len, test->tag_len))
			goto err_destr_obj;

		if (test->ctx &&
		    !ADBG_EXPECT_BUFFER(c, test->ctx, test->ctx_len, out,
					test->ctx_len))
			goto err_destr_obj;

		/*
		 * Test 4: decrypt with multi-stage operation C_DecryptUpdate()
		 * by 6 bytes chunks of plain text.
		 */
		rv = C_DecryptInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		/* Process ptx in 8-byte chunks */
		proc_len = 0;
		total_len = 0;
		chunk_len = 0;
		while (proc_len < test->ctx_len) {
			if (test->ctx_len - proc_len > CHUNK_SIZE)
				chunk_len = CHUNK_SIZE;
			else
				chunk_len = test->ctx_len - proc_len;

			memcpy(chunk, test->ctx + proc_len, chunk_len);

			/* Decrypt the chunk, no output data expected */
			out_size = 1;
			rv = C_DecryptUpdate(session, chunk, chunk_len,
					     out, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv) ||
			    !ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size,
							  ==, 0))
				goto err_destr_obj;

			proc_len += chunk_len;
		}

		/* Decrypt the tag */
		out_size = sizeof(out);
		in_size = test->tag_len;
		rv = C_DecryptUpdate(session, (void *)test->tag, in_size,
				     out, &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==, 0))
			goto err_destr_obj;

		/* Check Plaintext (get output size then the data, if any) */
		out_size = 0;
		rv = C_DecryptFinal(session, NULL, &out_size);
		if (!ADBG_EXPECT_CK_RESULT(c, CKR_OK, rv))
			goto err_destr_obj;

		if (out_size) {
			saved_size = out_size;
			out_size = 0;
			rv = C_DecryptFinal(session, out, &out_size);
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;

			rv = C_DecryptFinal(session, out, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;
		}

		/* Check output is expected plaintext */
		if (!ADBG_EXPECT_BUFFER(c, test->ptx, test->ptx_len,
					out, out_size))
			goto err_destr_obj;

		/*
		 * Test 5: encrypt with one-shot operation C_Encrypt()
		 */
		rv = C_EncryptInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		/* Get output buffer size */
		out_size = 0;
		rv = C_Encrypt(session, (void *)test->ptx, test->ptx_len, NULL,
			       &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		if (out_size) {
			saved_size = out_size;

			/* Test too short buffer case to get output data size */
			out_size = 1;
			rv = C_Encrypt(session, (void *)test->ptx,
				       test->ptx_len, out, &out_size);
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;

			/* Test NULL ref with non-zero size to get output data size */
			out_size = sizeof(out);
			rv = C_Encrypt(session, (void *)test->ptx,
				       test->ptx_len, NULL, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;

			/* Encrypt the whole plain text in one shot */
			memset(out, 0, out_size);
			rv = C_Encrypt(session, (void *)test->ptx,
				       test->ptx_len, out, &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;
		}

		/* Check Ciphertext + tag */
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
						  test->ctx_len + test->tag_len,
						  ==, out_size))
			goto err_destr_obj;

		if (!ADBG_EXPECT_BUFFER(c, test->ctx, test->ctx_len, out,
					test->ctx_len))
			goto err_destr_obj;

		if (!ADBG_EXPECT_BUFFER(c, test->tag, test->tag_len,
					out + test->ctx_len, test->tag_len))
			goto err_destr_obj;

		/*
		 * Test 6 decrypt with one shot operation C_Decrypt()
		 */
		rv = C_DecryptInit(session, test->mechanism, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		/* Concat ciphertext and tag */
		memcpy(in, test->ctx, test->ctx_len);
		memcpy(in + test->ctx_len, test->tag, test->tag_len);
		in_size = test->ctx_len + test->tag_len;

		/* Test NULL output buffer ref to get output data size */
		out_size = 0;
		rv = C_Decrypt(session, (void *)in, in_size, NULL, &out_size);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_destr_obj;

		if (out_size) {
			saved_size = out_size;

			/* Test too short buffer case to get output data size */
			out_size = 0;
			rv = C_Decrypt(session, (void *)in, in_size, out,
				       &out_size);
			if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;

			/* Test NULL ref with non-zero size to get output data size */
			out_size = 42;
			rv = C_Decrypt(session, (void *)in, in_size, NULL,
				       &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;

			/* Decrypt the whole cipher text and tag in one shot */
			memset(out, 0, out_size);
			rv = C_Decrypt(session, (void *)in, in_size, out,
				       &out_size);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;
			if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, out_size, ==,
							  saved_size))
				goto err_destr_obj;
		}

		/* Check Plaintext */
		if (!ADBG_EXPECT_BUFFER(c, test->ptx, test->ptx_len, out,
					out_size))
			goto err_destr_obj;

		/*
		 * Test 7 decrypt altered data
		 */
		if (test->ptx && test->ctx) {
			rv = C_DecryptInit(session, test->mechanism,
					   key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			/* Concat ciphertext and tag */
			memcpy(in, test->ctx, test->ctx_len);
			memcpy(in + test->ctx_len, test->tag, test->tag_len);
			in_size = test->ctx_len + test->tag_len;

			/* Alter ciphertext and try to decrypt */
			in[0] ^= 1;
			out_size = sizeof(out);
			rv = C_Decrypt(session, (void *)in, in_size, out,
				       &out_size);
			if (!ADBG_EXPECT_CK_RESULT(c,
						   CKR_ENCRYPTED_DATA_INVALID,
						   rv))
				goto err_destr_obj;

			/* Restore ciphertext, alter tag and try to decrypt */
			rv = C_DecryptInit(session, test->mechanism,
					   key_handle);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto err_destr_obj;

			in[0] ^= 1;
			in[test->ctx_len] ^= 1;
			out_size = sizeof(out);
			rv = C_Decrypt(session, (void *)in, in_size, out,
				       &out_size);
			if (!ADBG_EXPECT_CK_RESULT(c,
						   CKR_ENCRYPTED_DATA_INVALID,
						   rv))
				goto err_destr_obj;
		}

		/*
		 * We're done, release resources use by the subcase test
		 */
		rv = C_DestroyObject(session, key_handle);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto err_subcase;

		Do_ADBG_EndSubCase(c, NULL);
	}
	goto out;

err_destr_obj:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key_handle));
err_subcase:
	Do_ADBG_EndSubCase(c, NULL);
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1030, xtest_pkcs11_test_1030,
		 "PKCS11: Test AES-GCM Encryption/Decryption");

static CK_MECHANISM context_auth_sign_mechanism = {
	CKM_SHA256_RSA_PKCS, NULL, 0,
};

static CK_BYTE context_auth_message[] = "PKCS11 context authentication";

static CK_RV generate_context_auth_key(CK_SESSION_HANDLE session,
				       CK_BBOOL always_authenticate, CK_BYTE id,
				       CK_OBJECT_HANDLE *public_key,
				       CK_OBJECT_HANDLE *private_key)
{
	CK_MECHANISM mechanism = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
	CK_ULONG bits = 2048;
	CK_BYTE exponent[] = { 1, 0, 1 };
	CK_BBOOL yes = CK_TRUE;
	CK_BBOOL no = CK_FALSE;
	CK_ATTRIBUTE public_template[] = {
		{ CKA_TOKEN, &yes, sizeof(yes) },
		{ CKA_PRIVATE, &no, sizeof(no) },
		{ CKA_VERIFY, &yes, sizeof(yes) },
		{ CKA_MODULUS_BITS, &bits, sizeof(bits) },
		{ CKA_PUBLIC_EXPONENT, exponent, sizeof(exponent) },
		{ CKA_ID, &id, sizeof(id) },
	};
	CK_ATTRIBUTE private_template[] = {
		{ CKA_TOKEN, &yes, sizeof(yes) },
		{ CKA_PRIVATE, &yes, sizeof(yes) },
		{ CKA_SIGN, &yes, sizeof(yes) },
		{ CKA_SENSITIVE, &yes, sizeof(yes) },
		{ CKA_EXTRACTABLE, &no, sizeof(no) },
		{ CKA_ALWAYS_AUTHENTICATE, &always_authenticate,
		  sizeof(always_authenticate) },
		{ CKA_ID, &id, sizeof(id) },
	};

	return C_GenerateKeyPair(session, &mechanism, public_template,
				 ARRAY_SIZE(public_template), private_template,
				 ARRAY_SIZE(private_template), public_key,
				 private_key);
}

static bool context_auth_sign_and_verify(ADBG_Case_t *c,
					 CK_SESSION_HANDLE session,
					 CK_OBJECT_HANDLE public_key)
{
	CK_BYTE signature[256] = { };
	CK_ULONG size = sizeof(signature);
	CK_RV rv = CKR_GENERAL_ERROR;

	rv = C_Sign(session, context_auth_message,
		    sizeof(context_auth_message) - 1, signature, &size);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return false;

	rv = C_VerifyInit(session, &context_auth_sign_mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return false;

	rv = C_Verify(session, context_auth_message,
		      sizeof(context_auth_message) - 1, signature, size);
	return ADBG_EXPECT_CK_OK(c, rv);
}

static bool context_auth_sign_rejected(ADBG_Case_t *c,
				       CK_SESSION_HANDLE session,
				       CK_RV expected)
{
	CK_BYTE signature[256] = { };
	CK_ULONG size = sizeof(signature);
	CK_RV rv = CKR_GENERAL_ERROR;

	rv = C_Sign(session, context_auth_message,
		    sizeof(context_auth_message) - 1, signature, &size);
	if (!ADBG_EXPECT_CK_RESULT(c, expected, rv))
		return false;

	/* A failed signing operation must have been terminated. */
	size = sizeof(signature);
	rv = C_Sign(session, context_auth_message,
		    sizeof(context_auth_message) - 1, signature, &size);
	return ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv);
}

static void cleanup_context_auth_token(ADBG_Case_t *c, CK_SLOT_ID slot,
				       bool token_initialized)
{
	CK_TOKEN_INFO token_info = { };
	CK_RV rv = C_CloseAllSessions(slot);

	ADBG_EXPECT_CK_OK(c, rv);
	if (!token_initialized)
		return;

	/* Remove persistent test keys and restore the test user's PIN. */
	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;
	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;
	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;
	ADBG_EXPECT_TRUE(c, !(token_info.flags &
			      (CKF_USER_PIN_LOCKED | CKF_USER_PIN_FINAL_TRY |
			       CKF_USER_PIN_COUNT_LOW)));
	ADBG_EXPECT_TRUE(c, !!(token_info.flags & CKF_USER_PIN_INITIALIZED));
}

static void xtest_pkcs11_test_1031(ADBG_Case_t *c)
{
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SESSION_HANDLE other = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE normal_public = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE normal_private = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE other_key = CK_INVALID_HANDLE;
	CK_OBJECT_CLASS private_class = CKO_PRIVATE_KEY;
	CK_BYTE id = 0x62;
	CK_UTF8CHAR wrong_pin[] = "incorrect context PIN";
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_TOKEN_INFO token_info = { };
	bool token_initialized = false;
	CK_ATTRIBUTE find_template[] = {
		{ CKA_CLASS, &private_class, sizeof(private_class) },
		{ CKA_ID, &id, sizeof(id) },
	};
	CK_RV rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;
	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	token_initialized = true;
	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_OpenSession(slot, session_flags, NULL, NULL, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = generate_context_auth_key(session, CK_TRUE, id, &public_key,
				       &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = generate_context_auth_key(session, CK_FALSE, 0x61,
				       &normal_public, &normal_private);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_BeginSubCase(c, "Ordinary key");
	rv = C_SignInit(session, &context_auth_sign_mechanism, normal_private);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED, rv))
		goto out_subcase;
	if (!context_auth_sign_and_verify(c, session, normal_public))
		goto out_subcase;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Missing context login");
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!context_auth_sign_rejected(c, session, CKR_USER_NOT_LOGGED_IN))
		goto out_subcase;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Context login");
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!context_auth_sign_and_verify(c, session, public_key))
		goto out_subcase;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Incorrect context PIN");
	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!ADBG_EXPECT_TRUE(c, !(token_info.flags &
			      (CKF_USER_PIN_LOCKED | CKF_USER_PIN_FINAL_TRY |
			       CKF_USER_PIN_COUNT_LOW))))
		goto out_subcase;
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, wrong_pin,
		     sizeof(wrong_pin) - 1);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_PIN_INCORRECT, rv))
		goto out_subcase;
	if (!context_auth_sign_rejected(c, session, CKR_USER_NOT_LOGGED_IN))
		goto out_subcase;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Retry after incorrect PIN");
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, wrong_pin,
		     sizeof(wrong_pin) - 1);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_PIN_INCORRECT, rv))
		goto out_subcase;
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!context_auth_sign_and_verify(c, session, public_key))
		goto out_subcase;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "New operation");
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!context_auth_sign_rejected(c, session, CKR_USER_NOT_LOGGED_IN))
		goto out_subcase;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Other session");
	rv = C_OpenSession(slot, session_flags, NULL, NULL, &other);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = test_find_objects(c, other, find_template,
			       ARRAY_SIZE(find_template), &other_key, 1, 1);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_SignInit(other, &context_auth_sign_mechanism, other_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!context_auth_sign_rejected(c, other, CKR_USER_NOT_LOGGED_IN))
		goto out_subcase;
	if (!context_auth_sign_and_verify(c, session, public_key))
		goto out_subcase;

	Do_ADBG_EndSubCase(c, NULL);
	goto out;
out_subcase:
	Do_ADBG_EndSubCase(c, NULL);
out:
	cleanup_context_auth_token(c, slot, token_initialized);
	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}

ADBG_CASE_DEFINE(pkcs11, 1031, xtest_pkcs11_test_1031,
		 "PKCS11: Context authentication per operation and session");

static void xtest_pkcs11_test_1032(ADBG_Case_t *c)
{
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SESSION_HANDLE other = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	CK_SESSION_INFO session_info = { };
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_UTF8CHAR wrong_pin[] = "incorrect context PIN";
	CK_TOKEN_INFO token_info = { };
	unsigned int attempt = 0;
	bool token_initialized = false;
	CK_RV expected = CKR_GENERAL_ERROR;
	CK_RV rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;
	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	token_initialized = true;
	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_OpenSession(slot, session_flags, NULL, NULL, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_OpenSession(slot, session_flags, NULL, NULL, &other);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	if (!ADBG_EXPECT_TRUE(c, !(token_info.flags &
			      (CKF_USER_PIN_LOCKED | CKF_USER_PIN_FINAL_TRY |
			       CKF_USER_PIN_COUNT_LOW))))
		goto out;
	rv = generate_context_auth_key(session, CK_TRUE, 0x63, &public_key,
				       &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_SignInit(other, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	/* Bound retries using the token's final-try indication. */
	for (attempt = 0; attempt < 16; attempt++) {
		rv = C_GetTokenInfo(slot, &token_info);
		if (!ADBG_EXPECT_CK_OK(c, rv))
			goto out;
		expected = token_info.flags & CKF_USER_PIN_FINAL_TRY ?
			   CKR_PIN_LOCKED : CKR_PIN_INCORRECT;
		rv = C_Login(session, CKU_CONTEXT_SPECIFIC, wrong_pin,
			     sizeof(wrong_pin) - 1);
		if (!ADBG_EXPECT_CK_RESULT(c, expected, rv))
			goto out;
		if (expected == CKR_PIN_LOCKED)
			break;
	}
	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, attempt, <, 16))
		goto out;
	rv = C_GetTokenInfo(slot, &token_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	if (!ADBG_EXPECT_TRUE(c, !!(token_info.flags & CKF_USER_PIN_LOCKED)))
		goto out;
	rv = C_GetSessionInfo(session, &session_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.state, ==,
					  CKS_RW_PUBLIC_SESSION))
		goto out;
	rv = C_GetSessionInfo(other, &session_info);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	if (!ADBG_EXPECT_COMPARE_UNSIGNED(c, session_info.state, ==,
					  CKS_RW_PUBLIC_SESSION))
		goto out;
	if (!context_auth_sign_rejected(c, session,
					CKR_OPERATION_NOT_INITIALIZED))
		goto out;
	context_auth_sign_rejected(c, other, CKR_OPERATION_NOT_INITIALIZED);
out:
	cleanup_context_auth_token(c, slot, token_initialized);
	rv = close_lib();
	ADBG_EXPECT_CK_OK(c, rv);
}

ADBG_CASE_DEFINE(pkcs11, 1032, xtest_pkcs11_test_1032,
		 "PKCS11: Context PIN lockout logs out all sessions");

static bool check_context_key_attributes(ADBG_Case_t *c,
					 CK_SESSION_HANDLE session,
					 CK_OBJECT_HANDLE key,
					 CK_BBOOL always_authenticate,
					 CK_BBOOL private)
{
	CK_BBOOL actual_always = CK_FALSE;
	CK_BBOOL actual_private = CK_FALSE;
	CK_ATTRIBUTE template[] = {
		{ CKA_ALWAYS_AUTHENTICATE, &actual_always,
		  sizeof(actual_always) },
		{ CKA_PRIVATE, &actual_private, sizeof(actual_private) },
	};
	CK_RV rv = C_GetAttributeValue(session, key, template,
				     ARRAY_SIZE(template));

	return ADBG_EXPECT_CK_OK(c, rv) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, actual_always, ==,
					    always_authenticate) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, actual_private, ==, private);
}

static void xtest_pkcs11_test_1033(ADBG_Case_t *c)
{
	static const struct {
		CK_BBOOL always_authenticate;
		CK_BBOOL private;
		CK_ULONG count;
		CK_RV expected;
	} cases[] = {
		{ CK_TRUE, CK_TRUE, 2, CKR_OK },
		{ CK_TRUE, CK_FALSE, 2, CKR_TEMPLATE_INCONSISTENT },
		{ CK_FALSE, CK_TRUE, 2, CKR_OK },
		{ CK_FALSE, CK_FALSE, 2, CKR_OK },
		/* Omitted CKA_PRIVATE defaults to CK_FALSE. */
		{ CK_TRUE, CK_FALSE, 1, CKR_TEMPLATE_INCONSISTENT },
		/* Both attributes default to CK_FALSE. */
		{ CK_FALSE, CK_FALSE, 0, CKR_OK },
	};
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
	CK_MECHANISM mechanism = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
	CK_BBOOL always_authenticate = CK_FALSE;
	CK_BBOOL private = CK_FALSE;
	CK_BBOOL changed = CK_FALSE;
	CK_ULONG bits = 2048;
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_MODULUS_BITS, &bits, sizeof(bits) },
		{ CKA_PUBLIC_EXPONENT, (void *)ac_rsassa_vect2_pub_exp,
		  sizeof(ac_rsassa_vect2_pub_exp) },
	};
	CK_ATTRIBUTE gen_attrs[] = {
		{ CKA_ALWAYS_AUTHENTICATE, &always_authenticate,
		  sizeof(always_authenticate) },
		{ CKA_PRIVATE, &private, sizeof(private) },
	};
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PRIVATE_KEY },
		  sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_RSA },
		  sizeof(CK_KEY_TYPE) },
		{ CKA_MODULUS, (void *)ac_rsassa_vect2_modulus,
		  sizeof(ac_rsassa_vect2_modulus) },
		{ CKA_PUBLIC_EXPONENT, (void *)ac_rsassa_vect2_pub_exp,
		  sizeof(ac_rsassa_vect2_pub_exp) },
		{ CKA_PRIVATE_EXPONENT, (void *)ac_rsassa_vect2_priv_exp,
		  sizeof(ac_rsassa_vect2_priv_exp) },
		{ CKA_ALWAYS_AUTHENTICATE, &always_authenticate,
		  sizeof(always_authenticate) },
		{ CKA_PRIVATE, &private, sizeof(private) },
	};
	CK_ATTRIBUTE set_always = {
		CKA_ALWAYS_AUTHENTICATE, &changed, sizeof(changed),
	};
	CK_ATTRIBUTE set_private = {
		CKA_PRIVATE, &changed, sizeof(changed),
	};
	bool token_initialized = false;
	size_t api = 0;
	size_t n = 0;
	CK_RV rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);

	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;
	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	token_initialized = true;
	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
			   NULL, NULL, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;
	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	for (api = 0; api < 2; api++) {
		Do_ADBG_BeginSubCase(c, api ? "C_GenerateKeyPair()" :
					    "C_CreateObject()");
		for (n = 0; n < ARRAY_SIZE(cases); n++) {
			always_authenticate = cases[n].always_authenticate;
			private = cases[n].private;
			Do_ADBG_Log("always=%u private=%u attrs=%lu",
				    always_authenticate, private,
				    cases[n].count);
			if (api)
				rv = C_GenerateKeyPair(session, &mechanism,
						       pub_attrs,
						       ARRAY_SIZE(pub_attrs),
						       gen_attrs,
						       cases[n].count,
						       &public_key, &key);
			else
				rv = C_CreateObject(session, attrs,
						    ARRAY_SIZE(attrs) -
						    ARRAY_SIZE(gen_attrs) +
						    cases[n].count, &key);
			if (!ADBG_EXPECT_CK_RESULT(c, cases[n].expected, rv))
				goto out_subcase;
			if (rv != CKR_OK)
				continue;
			if (!check_context_key_attributes(c, session, key,
							  always_authenticate,
							  private))
				goto out_subcase;

			/* Both attributes are read-only after creation. */
			changed = !always_authenticate;
			rv = C_SetAttributeValue(session, key, &set_always, 1);
			if (!ADBG_EXPECT_CK_RESULT(c,
						   CKR_ATTRIBUTE_READ_ONLY, rv))
				goto out_subcase;
			rv = C_CopyObject(session, key, &set_always, 1, &copy);
			if (!ADBG_EXPECT_CK_RESULT(c,
						   CKR_ATTRIBUTE_READ_ONLY, rv))
				goto out_subcase;
			changed = !private;
			rv = C_SetAttributeValue(session, key, &set_private, 1);
			if (!ADBG_EXPECT_CK_RESULT(c,
						   CKR_ATTRIBUTE_READ_ONLY, rv))
				goto out_subcase;

			/* A copy preserves always-authenticate and privacy. */
			rv = C_CopyObject(session, key, NULL, 0, &copy);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto out_subcase;
			if (!check_context_key_attributes(c, session, copy,
							  always_authenticate,
							  private))
				goto out_subcase;
			rv = C_DestroyObject(session, copy);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto out_subcase;

			if (always_authenticate) {
				const CK_RV expect = CKR_TEMPLATE_INCONSISTENT;

				changed = CK_FALSE;
				rv = C_CopyObject(session, key, &set_private, 1,
						  &copy);
				if (!ADBG_EXPECT_CK_RESULT(c, expect, rv))
					goto out_subcase;
			}
			rv = C_DestroyObject(session, key);
			if (!ADBG_EXPECT_CK_OK(c, rv))
				goto out_subcase;
			if (api) {
				rv = C_DestroyObject(session, public_key);
				if (!ADBG_EXPECT_CK_OK(c, rv))
					goto out_subcase;
			}
		}
		Do_ADBG_EndSubCase(c, NULL);
	}
	goto out;
out_subcase:
	Do_ADBG_EndSubCase(c, NULL);
out:
	cleanup_context_auth_token(c, slot, token_initialized);
	ADBG_EXPECT_CK_OK(c, close_lib());
}

ADBG_CASE_DEFINE(pkcs11, 1033, xtest_pkcs11_test_1033,
		 "PKCS11: Always-authenticate requires a private object");

static void xtest_pkcs11_test_1034(ADBG_Case_t *c)
{
#ifdef OPENSSL_FOUND
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	CK_MECHANISM mechanism = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
	CK_ULONG bits = 2048;
	CK_BYTE exponent[] = { 1, 0, 1 };
	CK_BBOOL yes = CK_TRUE;
	char gid_str[GID_STR_LEN] = { };
	int len = 0;
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_MODULUS_BITS, &bits, sizeof(bits) },
		{ CKA_PUBLIC_EXPONENT, exponent, sizeof(exponent) },
		{ CKA_VERIFY, &yes, sizeof(yes) },
	};
	/* Session keys are released even if a subcase fails. */
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_PRIVATE, &yes, sizeof(yes) },
		{ CKA_SIGN, &yes, sizeof(yes) },
		{ CKA_ALWAYS_AUTHENTICATE, &yes, sizeof(yes) },
	};
	CK_RV rv = CKR_GENERAL_ERROR;

	/* Initialize the ACL token as its user-identity security officer. */
	if (!ADBG_EXPECT_TRUE(c, !setenv("CKTEEC_LOGIN_TYPE", "user", 1)))
		return;
	rv = init_lib_and_find_token_slot(&slot, ACL_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_unsetenv;
	rv = init_test_token_acl_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_lib;
	rv = init_user_test_token_acl_auth(c, slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_lib;
	rv = close_lib();
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_unsetenv;

	/* Reconnect using the group identity registered for CKU_USER. */
	if (!ADBG_EXPECT_TRUE(c, !setenv("CKTEEC_LOGIN_TYPE", "group", 1)))
		goto out_unsetenv;
	len = snprintf(gid_str, sizeof(gid_str), "%u",
		       (unsigned int)getegid());
	if (!ADBG_EXPECT_COMPARE_SIGNED(c, len, >=, 0) ||
	    !ADBG_EXPECT_COMPARE_SIGNED(c, len, <, (int)sizeof(gid_str)))
		goto out_unsetenv;
	if (!ADBG_EXPECT_TRUE(c, !setenv("CKTEEC_LOGIN_GID", gid_str, 1)))
		goto out_unsetenv;
	rv = init_lib_and_find_token_slot(&slot, ACL_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_unsetenv;
	rv = C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
			   NULL, NULL, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_lib;
	rv = C_Login(session, CKU_USER, NULL, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_session;
	rv = C_GenerateKeyPair(session, &mechanism, pub_attrs,
			       ARRAY_SIZE(pub_attrs), priv_attrs,
			       ARRAY_SIZE(priv_attrs), &public_key,
			       &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_session;

	Do_ADBG_BeginSubCase(c, "Missing context login");
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!context_auth_sign_rejected(c, session, CKR_USER_NOT_LOGGED_IN))
		goto out_subcase;
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Context login");
	rv = C_SignInit(session, &context_auth_sign_mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	rv = C_Login(session, CKU_CONTEXT_SPECIFIC, NULL, 0);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_subcase;
	if (!context_auth_sign_and_verify(c, session, public_key))
		goto out_subcase;
	Do_ADBG_EndSubCase(c, NULL);
	goto out_session;

out_subcase:
	Do_ADBG_EndSubCase(c, NULL);
out_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
out_unsetenv:
	ADBG_EXPECT_TRUE(c, !unsetenv("CKTEEC_LOGIN_TYPE"));
	ADBG_EXPECT_TRUE(c, !unsetenv("CKTEEC_LOGIN_GID"));
#else /* !OPENSSL_FOUND */
	UNUSED(c);
	Do_ADBG_Log("OpenSSL not available, skipping test 1034");
#endif /* OPENSSL_FOUND */
}

ADBG_CASE_DEFINE(pkcs11, 1034, xtest_pkcs11_test_1034,
		 "PKCS11: Context authentication with ACL identity");

#ifdef CKM_ML_DSA
#include <regression_4000_pqc_data.h>

#define MLDSA_SEED_LEN		32
#define MLDSA_PK_MAX		2592
#define MLDSA_SK_MAX		4896
#define MLDSA_SIG_MAX		4627

struct mldsa_set {
	CK_ML_DSA_PARAMETER_SET_TYPE ps;
	uint32_t n;
	size_t pk_len;
	size_t sk_len;
	size_t sig_len;
};

static const struct mldsa_set mldsa_sets[] = {
	{ CKP_ML_DSA_44, 44, 1312, 2560, 2420 },
	{ CKP_ML_DSA_65, 65, 1952, 4032, 3309 },
	{ CKP_ML_DSA_87, 87, 2592, 4896, 4627 },
};

static const struct mldsa_set *mldsa_set_of(uint32_t n)
{
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(mldsa_sets); i++)
		if (mldsa_sets[i].n == n)
			return mldsa_sets + i;
	return NULL;
}

/*
 * The hash mechanism for CK_HASH_SIGN_ADDITIONAL_CONTEXT of the hash of a
 * HashML-DSA vector, 0 if the token has none: the token offers SHA-2 for
 * CKM_HASH_ML_DSA.
 */
static CK_MECHANISM_TYPE mldsa_hash_of(uint32_t tee_alg)
{
	switch (tee_alg) {
	case TEE_ALG_SHA224:
		return CKM_SHA224;
	case TEE_ALG_SHA256:
		return CKM_SHA256;
	case TEE_ALG_SHA384:
		return CKM_SHA384;
	case TEE_ALG_SHA512:
		return CKM_SHA512;
	default:
		return 0;
	}
}

/*
 * The SHA-256 digests come from OpenSSL, a crypto library other than the
 * token's, as the reference. Without OpenSSL the comparisons that need
 * one are left out.
 */
static bool mldsa_sha256_matches(ADBG_Case_t *c, const void *buf, size_t len,
				 const uint8_t *expect, size_t expect_len)
{
#ifdef OPENSSL_FOUND
	uint8_t digest[32] = { };
	unsigned int digest_len = sizeof(digest);

	if (!ADBG_EXPECT_TRUE(c, EVP_Digest(buf, len, digest, &digest_len,
					    EVP_sha256(), NULL)))
		return false;
	return ADBG_EXPECT_BUFFER(c, expect, expect_len, digest, digest_len);
#else
	static bool logged;

	if (!logged)
		Do_ADBG_Log("No OpenSSL: signatures not compared with the vectors");
	logged = true;
	return true;
#endif
}

static CK_RV mldsa_import_pub(CK_SESSION_HANDLE session,
			      CK_ML_DSA_PARAMETER_SET_TYPE ps, const void *pk,
			      size_t pk_len, CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PUBLIC_KEY },
			sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_ML_DSA },
			sizeof(CK_KEY_TYPE) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
		{ CKA_VALUE, (void *)pk, pk_len },
	};

	return C_CreateObject(session, attrs, ARRAY_SIZE(attrs) - !pk, key);
}

/* The seed (CKA_SEED), the expanded key (CKA_VALUE) or both */
static CK_RV mldsa_import_priv(CK_SESSION_HANDLE session,
			       CK_ML_DSA_PARAMETER_SET_TYPE ps,
			       const void *seed, size_t seed_len,
			       const void *sk, size_t sk_len,
			       CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE attrs[6] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PRIVATE_KEY },
			sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_ML_DSA },
			sizeof(CK_KEY_TYPE) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_ULONG n = 4;

	if (seed)
		attrs[n++] = (CK_ATTRIBUTE) { CKA_SEED, (void *)seed, seed_len };
	if (sk)
		attrs[n++] = (CK_ATTRIBUTE) { CKA_VALUE, (void *)sk, sk_len };

	return C_CreateObject(session, attrs, n, key);
}

static CK_RV mldsa_sign(CK_SESSION_HANDLE session, CK_MECHANISM *mecha,
			CK_OBJECT_HANDLE key, const void *msg, size_t msg_len,
			uint8_t *sig, CK_ULONG *sig_len)
{
	CK_RV rv = C_SignInit(session, mecha, key);

	if (rv)
		return rv;
	return C_Sign(session, (CK_BYTE_PTR)msg, msg_len, sig, sig_len);
}

static CK_RV mldsa_verify(CK_SESSION_HANDLE session, CK_MECHANISM *mecha,
			  CK_OBJECT_HANDLE key, const void *msg,
			  size_t msg_len, const uint8_t *sig, CK_ULONG sig_len)
{
	CK_RV rv = C_VerifyInit(session, mecha, key);

	if (rv)
		return rv;
	return C_Verify(session, (CK_BYTE_PTR)msg, msg_len, (CK_BYTE_PTR)sig,
			sig_len);
}

/* The message in two parts */
static CK_RV mldsa_sign_multi(CK_SESSION_HANDLE session, CK_MECHANISM *mecha,
			      CK_OBJECT_HANDLE key, const void *msg,
			      size_t msg_len, uint8_t *sig, CK_ULONG *sig_len)
{
	CK_RV rv = C_SignInit(session, mecha, key);

	if (!rv)
		rv = C_SignUpdate(session, (CK_BYTE_PTR)msg, msg_len / 3);
	if (!rv)
		rv = C_SignUpdate(session, (CK_BYTE_PTR)msg + msg_len / 3,
				  msg_len - msg_len / 3);
	if (!rv)
		rv = C_SignFinal(session, sig, sig_len);
	return rv;
}

static CK_RV mldsa_verify_multi(CK_SESSION_HANDLE session,
				CK_MECHANISM *mecha, CK_OBJECT_HANDLE key,
				const void *msg, size_t msg_len,
				const uint8_t *sig, CK_ULONG sig_len)
{
	CK_RV rv = C_VerifyInit(session, mecha, key);

	if (!rv)
		rv = C_VerifyUpdate(session, (CK_BYTE_PTR)msg, msg_len / 2);
	if (!rv)
		rv = C_VerifyUpdate(session, (CK_BYTE_PTR)msg + msg_len / 2,
				    msg_len - msg_len / 2);
	if (!rv)
		rv = C_VerifyFinal(session, (CK_BYTE_PTR)sig, sig_len);
	return rv;
}

static CK_RV get_attr(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
		      CK_ATTRIBUTE_TYPE type, void *buf, CK_ULONG *len)
{
	CK_ATTRIBUTE attr = { type, buf, *len };
	CK_RV rv = C_GetAttributeValue(session, obj, &attr, 1);

	*len = attr.ulValueLen;
	return rv;
}

static CK_RV mldsa_generate(CK_SESSION_HANDLE session,
			    CK_ML_DSA_PARAMETER_SET_TYPE ps, bool sensitive,
			    CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv)
{
	CK_MECHANISM mecha = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
	CK_BBOOL sens = sensitive ? CK_TRUE : CK_FALSE;
	CK_BBOOL extr = sensitive ? CK_FALSE : CK_TRUE;
	/* Class and key type come from the mechanism */
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &sens, sizeof(sens) },
		{ CKA_EXTRACTABLE, &extr, sizeof(extr) },
	};

	return C_GenerateKeyPair(session, &mecha, pub_attrs,
				 ARRAY_SIZE(pub_attrs), priv_attrs,
				 ARRAY_SIZE(priv_attrs), pub, priv);
}

static void test_mldsa_mechanism_info(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	static const CK_MECHANISM_TYPE mechas[] = {
		CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA, CKM_HASH_ML_DSA,
		CKM_HASH_ML_DSA_SHA224, CKM_HASH_ML_DSA_SHA256,
		CKM_HASH_ML_DSA_SHA384, CKM_HASH_ML_DSA_SHA512,
		CKM_HASH_ML_DSA_SHA3_224, CKM_HASH_ML_DSA_SHA3_256,
		CKM_HASH_ML_DSA_SHA3_384, CKM_HASH_ML_DSA_SHA3_512,
		CKM_HASH_ML_DSA_SHAKE128, CKM_HASH_ML_DSA_SHAKE256,
	};
	CK_MECHANISM_INFO info = { };
	CK_FLAGS flags = 0;
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(mechas); i++) {
		if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, mechas[i],
							     &info)))
			return;
		/* PKCS#11 v3.2: the sizes of the public keys in bytes */
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 1312);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, 2592);
		if (mechas[i] == CKM_ML_DSA_KEY_PAIR_GEN)
			flags = CKF_GENERATE_KEY_PAIR;
		else
			flags = CKF_SIGN | CKF_VERIFY;
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & ~CKF_HW, ==,
					     flags);
	}
}

/*
 * NIST ACVP vectors: deterministic signatures of known keys. The message of
 * a HashML-DSA vector is the hash, as CKM_HASH_ML_DSA takes it.
 */
static void test_mldsa_vectors(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_SIGN_ADDITIONAL_CONTEXT params = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
	};
	CK_HASH_SIGN_ADDITIONAL_CONTEXT hash_params = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
	};
	CK_MECHANISM pure = { CKM_ML_DSA, &params, sizeof(params) };
	CK_MECHANISM prehashed = { CKM_HASH_ML_DSA, &hash_params,
				   sizeof(hash_params) };
	CK_MECHANISM mecha = { };
	const struct xtest_mldsa_sig_vector *v = NULL;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	const struct mldsa_set *set = NULL;
	static uint8_t sig[MLDSA_SIG_MAX];
	CK_ULONG sig_len = 0;
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(mldsa_sig_vectors); i++) {
		v = mldsa_sig_vectors + i;
		set = mldsa_set_of(v->ps);
		if (!ADBG_EXPECT_NOT_NULL(c, set))
			return;

		if (v->prehash) {
			hash_params.hash = mldsa_hash_of(v->prehash);
			if (!hash_params.hash) {
				Do_ADBG_Log("Vector %zu: no PKCS#11 hash, skip",
					    i);
				continue;
			}
			hash_params.pContext = (CK_BYTE_PTR)v->ctx;
			hash_params.ulContextLen = v->ctx_len;
			mecha = prehashed;
		} else {
			params.pContext = (CK_BYTE_PTR)v->ctx;
			params.ulContextLen = v->ctx_len;
			mecha = pure;
		}

		if (!ADBG_EXPECT_CK_OK(c, mldsa_import_pub(session, set->ps,
							   v->pk, v->pk_len,
							   &pub)))
			return;

		if (!v->valid) {
			ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
					      mldsa_verify(session, &mecha,
							   pub, v->msg,
							   v->msg_len, v->sig,
							   v->sig_len));
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
			continue;
		}

		if (!ADBG_EXPECT_CK_OK(c, mldsa_import_priv(session, set->ps,
							    NULL, 0, v->sk,
							    v->sk_len, &priv)))
			goto out;

		sig_len = sizeof(sig);
		if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &mecha, priv,
						     v->msg, v->msg_len, sig,
						     &sig_len)) ||
		    !mldsa_sha256_matches(c, sig, sig_len, v->sig_sha256,
					  v->sig_sha256_len))
			goto out;

		if (!ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &mecha, pub,
						       v->msg, v->msg_len, sig,
						       sig_len)))
			goto out;

		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
		priv = CK_INVALID_HANDLE;
		pub = CK_INVALID_HANDLE;
	}
	return;
out:
	if (priv != CK_INVALID_HANDLE)
		C_DestroyObject(session, priv);
	C_DestroyObject(session, pub);
}

static void test_mldsa_generated(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				 const struct mldsa_set *set)
{
	static const uint8_t msg[] = "PKCS#11 ML-DSA in OP-TEE";
	static const uint8_t ctxs[] = "xtest context";
	CK_SIGN_ADDITIONAL_CONTEXT det = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
		.pContext = (CK_BYTE_PTR)ctxs,
		.ulContextLen = sizeof(ctxs),
	};
	CK_SIGN_ADDITIONAL_CONTEXT det_noctx = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
	};
#ifdef OPENSSL_FOUND
	CK_HASH_SIGN_ADDITIONAL_CONTEXT det_hash = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
		.hash = CKM_SHA256,
	};
	CK_MECHANISM prehashed = { CKM_HASH_ML_DSA, &det_hash,
				   sizeof(det_hash) };
	CK_MECHANISM sha3_256 = { CKM_HASH_ML_DSA_SHA3_256, &det_noctx,
				  sizeof(det_noctx) };
	uint8_t digest[32] = { };
	unsigned int digest_len = sizeof(digest);
#endif
	CK_MECHANISM pure = { CKM_ML_DSA, NULL, 0 };
	CK_MECHANISM pure_det = { CKM_ML_DSA, &det, sizeof(det) };
	CK_MECHANISM sha256 = { CKM_HASH_ML_DSA_SHA256, &det_noctx,
				sizeof(det_noctx) };
	CK_MECHANISM shake256 = { CKM_HASH_ML_DSA_SHAKE256, &det_noctx,
				  sizeof(det_noctx) };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE imp[4] = { };
	CK_OBJECT_HANDLE bad = CK_INVALID_HANDLE;
	CK_ML_DSA_PARAMETER_SET_TYPE ps = 0;
	static uint8_t sig[MLDSA_SIG_MAX];
	static uint8_t sig2[MLDSA_SIG_MAX];
	static uint8_t pk[MLDSA_PK_MAX];
	static uint8_t sk[MLDSA_SK_MAX];
	uint8_t seed[MLDSA_SEED_LEN + 1] = { };
	CK_BBOOL local = CK_FALSE;
	CK_ULONG sig_len = 0;
	CK_ULONG sig2_len = 0;
	CK_ULONG len = 0;
	size_t i = 0;

	if (!ADBG_EXPECT_CK_OK(c, mldsa_generate(session, set->ps, false,
						 &pub, &priv)))
		return;

	/* Attributes of the generated keys */
	len = sizeof(ps);
	if (!ADBG_EXPECT_CK_OK(c, get_attr(session, pub, CKA_PARAMETER_SET,
					   &ps, &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, ps, ==, set->ps))
		goto out;
	len = sizeof(ps);
	if (!ADBG_EXPECT_CK_OK(c, get_attr(session, priv, CKA_PARAMETER_SET,
					   &ps, &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, ps, ==, set->ps))
		goto out;
	len = sizeof(pk);
	if (!ADBG_EXPECT_CK_OK(c, get_attr(session, pub, CKA_VALUE, pk,
					   &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, set->pk_len))
		goto out;
	len = sizeof(sk);
	if (!ADBG_EXPECT_CK_OK(c, get_attr(session, priv, CKA_VALUE, sk,
					   &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, set->sk_len))
		goto out;
	len = sizeof(seed);
	if (!ADBG_EXPECT_CK_OK(c, get_attr(session, priv, CKA_SEED, seed,
					   &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, MLDSA_SEED_LEN))
		goto out;
	len = sizeof(local);
	if (!ADBG_EXPECT_CK_OK(c, get_attr(session, priv, CKA_LOCAL, &local,
					   &len)) ||
	    !ADBG_EXPECT_TRUE(c, local))
		goto out;

	/* Hedged by default: two signatures differ, both verify */
	if (!ADBG_EXPECT_CK_OK(c, C_SignInit(session, &pure, priv)))
		goto out;
	sig_len = 0;
	if (!ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)msg,
					 sizeof(msg), NULL, &sig_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, set->sig_len))
		goto out;
	sig_len--;
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL,
				   C_Sign(session, (CK_BYTE_PTR)msg,
					  sizeof(msg), sig, &sig_len)))
		goto out;
	sig_len = sizeof(sig);
	if (!ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)msg,
					 sizeof(msg), sig, &sig_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, set->sig_len))
		goto out;
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure, priv, msg,
					     sizeof(msg), sig2, &sig2_len)) ||
	    !ADBG_EXPECT_TRUE(c, memcmp(sig, sig2, sig_len) != 0))
		goto out;
	if (!ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &pure, pub, msg,
					       sizeof(msg), sig, sig_len)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &pure, pub, msg,
					       sizeof(msg), sig2, sig2_len)))
		goto out;

	/* Signatures that must not verify */
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				   mldsa_verify(session, &pure_det, pub, msg,
						sizeof(msg), sig, sig_len)) ||
	    !ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_LEN_RANGE,
				   mldsa_verify(session, &pure, pub, msg,
						sizeof(msg), sig,
						sig_len - 1)) ||
	    !ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				   mldsa_verify(session, &pure, pub, msg,
						sizeof(msg) - 1, sig,
						sig_len)))
		goto out;
	sig[sig_len / 2] ^= 1;
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				   mldsa_verify(session, &pure, pub, msg,
						sizeof(msg), sig, sig_len)))
		goto out;

	/* Deterministic with a context: the same signature twice */
	sig_len = sizeof(sig);
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure_det, priv, msg,
					     sizeof(msg), sig, &sig_len)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure_det, priv, msg,
					     sizeof(msg), sig2, &sig2_len)) ||
	    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &pure_det, pub, msg,
					       sizeof(msg), sig, sig_len)))
		goto out;

	/*
	 * The key imported from the seed, the expanded key or both gives the
	 * same deterministic signature
	 */
	if (!ADBG_EXPECT_CK_OK(c, mldsa_import_priv(session, set->ps, seed,
						    MLDSA_SEED_LEN, NULL, 0,
						    imp)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_import_priv(session, set->ps, NULL, 0,
						    sk, set->sk_len,
						    imp + 1)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_import_priv(session, set->ps, seed,
						    MLDSA_SEED_LEN, sk,
						    set->sk_len, imp + 2)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_import_pub(session, set->ps, pk,
						   set->pk_len, imp + 3)))
		goto out;
	for (i = 0; i < 3; i++) {
		sig2_len = sizeof(sig2);
		if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure_det,
						     imp[i], msg, sizeof(msg),
						     sig2, &sig2_len)) ||
		    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len))
			goto out;
	}
	if (!ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &pure_det, imp[3],
					       msg, sizeof(msg), sig,
					       sig_len)))
		goto out;

	/* A seed that does not match the expanded key */
	seed[0] ^= 1;
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
				   mldsa_import_priv(session, set->ps, seed,
						     MLDSA_SEED_LEN, sk,
						     set->sk_len, &bad))) {
		C_DestroyObject(session, bad);
		goto out;
	}

	/*
	 * HashML-DSA: the token hashes the message, in one part or several,
	 * or signs the hash the client computed. Not valid as pure ML-DSA.
	 */
	sig_len = sizeof(sig);
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &sha256, priv, msg,
					     sizeof(msg), sig, &sig_len)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_sign_multi(session, &sha256, priv,
						   msg, sizeof(msg), sig2,
						   &sig2_len)) ||
	    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len))
		goto out;
	if (!ADBG_EXPECT_CK_OK(c, mldsa_verify_multi(session, &sha256, pub,
						     msg, sizeof(msg), sig,
						     sig_len)) ||
	    !ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				   mldsa_verify(session, &pure, pub, msg,
						sizeof(msg), sig, sig_len)))
		goto out;
#ifdef OPENSSL_FOUND
	/* The hash computed by OpenSSL, as the reference, signed as given */
	if (!ADBG_EXPECT_TRUE(c, EVP_Digest(msg, sizeof(msg), digest,
					    &digest_len, EVP_sha256(), NULL)))
		goto out;
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &prehashed, priv,
					     digest, digest_len, sig2,
					     &sig2_len)) ||
	    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &prehashed, pub,
					       digest, digest_len, sig,
					       sig_len)))
		goto out;
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				   mldsa_sign(session, &prehashed, priv,
					      digest, digest_len - 1, sig2,
					      &sig2_len)))
		goto out;

	/* The same with SHA3-256, hashed by OpenSSL or by the token */
	digest_len = sizeof(digest);
	det_hash.hash = CKM_SHA3_256;
	sig_len = sizeof(sig);
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_TRUE(c, EVP_Digest(msg, sizeof(msg), digest,
					    &digest_len, EVP_sha3_256(),
					    NULL)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &sha3_256, priv, msg,
					     sizeof(msg), sig, &sig_len)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &prehashed, priv,
					     digest, digest_len, sig2,
					     &sig2_len)) ||
	    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &prehashed, pub,
					       digest, digest_len, sig,
					       sig_len)))
		goto out;
	det_hash.hash = CKM_SHA256;
#else
	Do_ADBG_Log("No OpenSSL: CKM_HASH_ML_DSA not checked against a reference hash");
#endif

	/* SHAKE256: size query first, then the same signature in parts */
	if (!ADBG_EXPECT_CK_OK(c, C_SignInit(session, &shake256, priv)))
		goto out;
	sig_len = 0;
	if (!ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)msg,
					 sizeof(msg), NULL, &sig_len)))
		goto out;
	sig_len = sizeof(sig);
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)msg,
					 sizeof(msg), sig, &sig_len)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_sign_multi(session, &shake256, priv,
						   msg, sizeof(msg), sig2,
						   &sig2_len)) ||
	    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &shake256, pub, msg,
					       sizeof(msg), sig, sig_len)))
		goto out;

	/*
	 * A size query before the final part: the signature that follows
	 * is still the one of the whole message, with the hash computed by
	 * the token (SHA-256) and as an extendable output (SHAKE256)
	 */
	for (i = 0; i < 2; i++) {
		CK_MECHANISM *m = i ? &shake256 : &sha256;

		sig_len = sizeof(sig);
		if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, m, priv, msg,
						     sizeof(msg), sig,
						     &sig_len)) ||
		    !ADBG_EXPECT_CK_OK(c, C_SignInit(session, m, priv)) ||
		    !ADBG_EXPECT_CK_OK(c, C_SignUpdate(session,
						       (CK_BYTE_PTR)msg,
						       sizeof(msg))))
			goto out;
		sig2_len = 0;
		if (!ADBG_EXPECT_CK_OK(c, C_SignFinal(session, NULL,
						      &sig2_len)) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, sig2_len, ==,
						  set->sig_len))
			goto out;
		sig2_len = sizeof(sig2);
		if (!ADBG_EXPECT_CK_OK(c, C_SignFinal(session, sig2,
						      &sig2_len)) ||
		    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len))
			goto out;
	}

	/*
	 * Pure ML-DSA in parts: the token absorbs the parts into mu. Signed
	 * deterministically, the signature is the one-shot one, whether the
	 * key has its expanded form or only its seed.
	 */
	sig_len = sizeof(sig);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure_det, priv, msg,
					     sizeof(msg), sig, &sig_len)))
		goto out;
	for (i = 0; i < 3; i++) {
		sig2_len = sizeof(sig2);
		if (!ADBG_EXPECT_CK_OK(c, mldsa_sign_multi(session, &pure_det,
							   i ? imp[i - 1] :
							   priv, msg,
							   sizeof(msg), sig2,
							   &sig2_len)) ||
		    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len))
			goto out;
	}

	/* A size query before the final part, then the signature */
	if (!ADBG_EXPECT_CK_OK(c, C_SignInit(session, &pure_det, priv)) ||
	    !ADBG_EXPECT_CK_OK(c, C_SignUpdate(session, (CK_BYTE_PTR)msg,
					       sizeof(msg))))
		goto out;
	sig2_len = 0;
	if (!ADBG_EXPECT_CK_OK(c, C_SignFinal(session, NULL, &sig2_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, sig2_len, ==, set->sig_len))
		goto out;
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, C_SignFinal(session, sig2, &sig2_len)) ||
	    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len))
		goto out;

	/* The empty message, given as no part at all */
	sig_len = sizeof(sig);
	sig2_len = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure_det, priv, msg, 0,
					     sig, &sig_len)) ||
	    !ADBG_EXPECT_CK_OK(c, C_SignInit(session, &pure_det, priv)) ||
	    !ADBG_EXPECT_CK_OK(c, C_SignFinal(session, sig2, &sig2_len)) ||
	    !ADBG_EXPECT_BUFFER(c, sig, sig_len, sig2, sig2_len))
		goto out;

	/* Hedged in parts, verified in one part */
	sig_len = sizeof(sig);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign_multi(session, &pure, priv, msg,
						   sizeof(msg), sig,
						   &sig_len)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &pure, pub, msg,
					       sizeof(msg), sig, sig_len)))
		goto out;

	/* Verification in parts with C_VerifySignature*() (v3.2) */
	for (i = 0; i < 2; i++) {
		CK_OBJECT_HANDLE vkey = i ? imp[3] : pub;

		if (!ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, &pure,
								vkey, sig,
								sig_len)) ||
		    !ADBG_EXPECT_CK_OK(c, C_VerifySignatureUpdate(session,
						(CK_BYTE_PTR)msg, 7)) ||
		    !ADBG_EXPECT_CK_OK(c, C_VerifySignatureUpdate(session,
						(CK_BYTE_PTR)msg + 7,
						sizeof(msg) - 7)) ||
		    !ADBG_EXPECT_CK_OK(c, C_VerifySignatureFinal(session)))
			goto out;
	}
	sig[0] ^= 1;
	if (ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, &pure, pub,
						       sig, sig_len)) &&
	    ADBG_EXPECT_CK_OK(c, C_VerifySignatureUpdate(session,
							 (CK_BYTE_PTR)msg,
							 sizeof(msg))))
		ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				      C_VerifySignatureFinal(session));
	sig[0] ^= 1;

	/*
	 * v3.2 Table 280 footnote 1: C_Verify() is single part for
	 * CKM_ML_DSA (the v3.3 draft lifts this)
	 */
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &pure, pub)))
		ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_INVALID,
				      C_VerifyUpdate(session, (CK_BYTE_PTR)msg,
						     sizeof(msg)));
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &pure, pub)))
		ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_INVALID,
				      C_VerifyFinal(session, sig, sig_len));
out:
	for (i = 0; i < ARRAY_SIZE(imp); i++)
		if (imp[i])
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, imp[i]));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
}

/* Refused templates and mechanism parameters, and sensitive keys */
static void test_mldsa_invalid(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static const uint8_t msg[] = "msg";
	static uint8_t ctxs[256];
	static uint8_t sig[MLDSA_SIG_MAX];
	static uint8_t buf[MLDSA_SK_MAX];
	const struct mldsa_set *set = mldsa_sets;
	CK_ML_DSA_PARAMETER_SET_TYPE ps = set->ps;
	CK_ML_DSA_PARAMETER_SET_TYPE bad_ps = 4;
	CK_MECHANISM gen = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_SIGN_ADDITIONAL_CONTEXT params = { };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT hash_params = {
		.hash = CKM_MD5,
	};
	CK_MECHANISM mecha = { CKM_ML_DSA, &params, sizeof(params) };
	CK_MECHANISM hash_mecha = { CKM_HASH_ML_DSA, &hash_params,
				    sizeof(hash_params) };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	CK_ULONG sig_len = 0;
	CK_ULONG len = 0;

	/*
	 * The parameter set: missing, unknown, or in the private key template
	 * (PKCS#11 v3.2 table 13 footnote 4), even when it is the same
	 */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 1,
						priv_attrs, 1, &pub, &priv));
	pub_attrs[1].pValue = &bad_ps;
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 2,
						priv_attrs, 1, &pub, &priv));
	pub_attrs[1].pValue = &ps;
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 2,
						priv_attrs, 2, &pub, &priv));

	/* Imported keys: missing or wrong sized values */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      mldsa_import_pub(session, ps, NULL, 0, &obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      mldsa_import_pub(session, ps, buf,
					       set->pk_len - 1, &obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      mldsa_import_priv(session, ps, NULL, 0, NULL, 0,
						&obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      mldsa_import_priv(session, ps, buf,
						MLDSA_SEED_LEN - 1, NULL, 0,
						&obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      mldsa_import_priv(session, ps, NULL, 0, buf,
						set->sk_len + 1, &obj));

	/* A sensitive key keeps its seed and expanded key */
	if (!ADBG_EXPECT_CK_OK(c, mldsa_generate(session, ps, true, &pub,
						 &priv)))
		return;
	len = sizeof(buf);
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_SENSITIVE,
			      get_attr(session, priv, CKA_SEED, buf, &len));
	len = sizeof(buf);
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_SENSITIVE,
			      get_attr(session, priv, CKA_VALUE, buf, &len));

	/* Mechanism parameters */
	params.pContext = ctxs;
	params.ulContextLen = sizeof(ctxs);
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_SignInit(session, &mecha, priv));
	params.ulContextLen = sizeof(ctxs) - 1;
	params.hedgeVariant = CKH_DETERMINISTIC_REQUIRED + 1;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_SignInit(session, &mecha, priv));
	/* Valid parameters but for their length */
	params.hedgeVariant = CKH_HEDGE_REQUIRED;
	mecha.ulParameterLen = sizeof(params) - 1;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_SignInit(session, &mecha, priv));
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_SignInit(session, &hash_mecha, priv));

	/* The longest context is fine */
	params.hedgeVariant = CKH_HEDGE_REQUIRED;
	mecha.ulParameterLen = sizeof(params);
	sig_len = sizeof(sig);
	if (ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &mecha, priv, msg,
					    sizeof(msg), sig, &sig_len)))
		ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &mecha, pub, msg,
						  sizeof(msg), sig, sig_len));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/rand.h>

static bool ossl_mldsa_sign_verify(EVP_PKEY *pkey, const char *alg,
				   bool sign, bool deterministic,
				   const uint8_t *ctxs, size_t ctx_len,
				   const uint8_t *msg, size_t msg_len,
				   uint8_t *sig, size_t *sig_len)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(NULL, alg, NULL);
	int det = deterministic;
	OSSL_PARAM p[] = {
		OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
					(void *)ctxs, ctx_len),
		OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det),
		OSSL_PARAM_END
	};
	bool ok = false;

	if (sign)
		ok = ctx && s && EVP_PKEY_sign_message_init(ctx, s, p) > 0 &&
		     EVP_PKEY_sign(ctx, sig, sig_len, msg, msg_len) > 0;
	else
		ok = ctx && s && EVP_PKEY_verify_message_init(ctx, s, p) > 0 &&
		     EVP_PKEY_verify(ctx, sig, *sig_len, msg, msg_len) == 1;
	EVP_SIGNATURE_free(s);
	EVP_PKEY_CTX_free(ctx);
	ERR_clear_error();
	return ok;
}

/*
 * The token and OpenSSL (>= 3.5): a key from a random seed, imported in
 * the token as the seed only, gives byte-identical deterministic
 * signatures; hedged signatures of either verify on the other side.
 */
static void test_mldsa_openssl(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       const struct mldsa_set *set)
{
	static const uint8_t ctxs[] = "cross-check";
	CK_SIGN_ADDITIONAL_CONTEXT det = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
		.pContext = (CK_BYTE_PTR)ctxs,
		.ulContextLen = sizeof(ctxs),
	};
	CK_SIGN_ADDITIONAL_CONTEXT hedged = {
		.hedgeVariant = CKH_HEDGE_REQUIRED,
		.pContext = (CK_BYTE_PTR)ctxs,
		.ulContextLen = sizeof(ctxs),
	};
	CK_MECHANISM det_mecha = { CKM_ML_DSA, &det, sizeof(det) };
	CK_MECHANISM hedged_mecha = { CKM_ML_DSA, &hedged, sizeof(hedged) };
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	static uint8_t sig[MLDSA_SIG_MAX];
	static uint8_t ossl_sig[MLDSA_SIG_MAX];
	static uint8_t pk[MLDSA_PK_MAX];
	uint8_t seed[MLDSA_SEED_LEN] = { };
	uint8_t msg[100] = { };
	EVP_PKEY_CTX *kctx = NULL;
	EVP_PKEY *pkey = NULL;
	char alg[16] = { };
	size_t ossl_sig_len = 0;
	size_t pk_len = sizeof(pk);
	CK_ULONG sig_len = 0;
	OSSL_PARAM p[] = {
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed,
					sizeof(seed)),
		OSSL_PARAM_END
	};

	snprintf(alg, sizeof(alg), "ML-DSA-%"PRIu32, set->n);
	if (!ADBG_EXPECT_TRUE(c, RAND_bytes(seed, sizeof(seed)) == 1 &&
				 RAND_bytes(msg, sizeof(msg)) == 1))
		return;

	kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
	if (!ADBG_EXPECT_TRUE(c, kctx && EVP_PKEY_keygen_init(kctx) > 0 &&
				 EVP_PKEY_CTX_set_params(kctx, p) > 0 &&
				 EVP_PKEY_generate(kctx, &pkey) > 0) ||
	    !ADBG_EXPECT_TRUE(c, EVP_PKEY_get_octet_string_param(pkey,
					OSSL_PKEY_PARAM_PUB_KEY, pk,
					sizeof(pk), &pk_len) > 0))
		goto out;

	if (!ADBG_EXPECT_CK_OK(c, mldsa_import_priv(session, set->ps, seed,
						    sizeof(seed), NULL, 0,
						    &priv)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_import_pub(session, set->ps, pk,
						   pk_len, &pub)))
		goto out;

	sig_len = sizeof(sig);
	ossl_sig_len = sizeof(ossl_sig);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &det_mecha, priv, msg,
					     sizeof(msg), sig, &sig_len)) ||
	    !ADBG_EXPECT_TRUE(c, ossl_mldsa_sign_verify(pkey, alg, true, true,
							ctxs, sizeof(ctxs),
							msg, sizeof(msg),
							ossl_sig,
							&ossl_sig_len)) ||
	    !ADBG_EXPECT_BUFFER(c, ossl_sig, ossl_sig_len, sig, sig_len))
		goto out;

	sig_len = sizeof(sig);
	ossl_sig_len = sizeof(ossl_sig);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &hedged_mecha, priv,
					     msg, sizeof(msg), sig,
					     &sig_len)))
		goto out;
	ossl_sig_len = sig_len;
	if (!ADBG_EXPECT_TRUE(c, ossl_mldsa_sign_verify(pkey, alg, false,
							false, ctxs,
							sizeof(ctxs), msg,
							sizeof(msg), sig,
							&ossl_sig_len)))
		goto out;
	ossl_sig_len = sizeof(ossl_sig);
	if (ADBG_EXPECT_TRUE(c, ossl_mldsa_sign_verify(pkey, alg, true, false,
						       ctxs, sizeof(ctxs),
						       msg, sizeof(msg),
						       ossl_sig,
						       &ossl_sig_len)))
		ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &hedged_mecha, pub,
						  msg, sizeof(msg), ossl_sig,
						  ossl_sig_len));
out:
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	EVP_PKEY_free(pkey);
	EVP_PKEY_CTX_free(kctx);
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */

static void xtest_pkcs11_test_1035(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;
	size_t i = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (C_GetMechanismInfo(slot, CKM_ML_DSA, &info) ==
	    CKR_MECHANISM_INVALID) {
		Do_ADBG_Log("CKM_ML_DSA not supported: skip test");
		goto out_close_lib;
	}

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "ML-DSA mechanism info");
	test_mldsa_mechanism_info(c, slot);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "ML-DSA NIST ACVP vectors");
	test_mldsa_vectors(c, session);
	Do_ADBG_EndSubCase(c, NULL);

	for (i = 0; i < ARRAY_SIZE(mldsa_sets); i++) {
		Do_ADBG_BeginSubCase(c, "ML-DSA-%"PRIu32" generated keys",
				     mldsa_sets[i].n);
		test_mldsa_generated(c, session, mldsa_sets + i);
		Do_ADBG_EndSubCase(c, NULL);
	}

	Do_ADBG_BeginSubCase(c, "ML-DSA invalid templates and parameters");
	test_mldsa_invalid(c, session);
	Do_ADBG_EndSubCase(c, NULL);

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
	for (i = 0; i < ARRAY_SIZE(mldsa_sets); i++) {
		Do_ADBG_BeginSubCase(c, "ML-DSA-%"PRIu32" OpenSSL cross-check",
				     mldsa_sets[i].n);
		test_mldsa_openssl(c, session, mldsa_sets + i);
		Do_ADBG_EndSubCase(c, NULL);
	}
#endif

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1035, xtest_pkcs11_test_1035,
		 "PKCS11: ML-DSA signatures");
#endif /* CKM_ML_DSA */

#ifdef CKM_ML_KEM
#include <regression_4000_pqc_data.h>

#define MLKEM_SEED_LEN		64
#define MLKEM_SS_LEN		32
#define MLKEM_EK_MAX		1568
#define MLKEM_DK_MAX		3168
#define MLKEM_CT_MAX		1568

struct mlkem_set {
	CK_ML_KEM_PARAMETER_SET_TYPE ps;
	uint32_t n;
	size_t ek_len;
	size_t dk_len;
	size_t ct_len;
};

static const struct mlkem_set mlkem_sets[] = {
	{ CKP_ML_KEM_512, 512, 800, 1632, 768 },
	{ CKP_ML_KEM_768, 768, 1184, 2400, 1088 },
	{ CKP_ML_KEM_1024, 1024, 1568, 3168, 1568 },
};

static const struct mlkem_set *mlkem_set_of(uint32_t n)
{
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(mlkem_sets); i++)
		if (mlkem_sets[i].n == n)
			return mlkem_sets + i;
	return NULL;
}

static CK_RV mlkem_get_attr(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
			    CK_ATTRIBUTE_TYPE type, void *buf, CK_ULONG *len)
{
	CK_ATTRIBUTE attr = { type, buf, *len };
	CK_RV rv = C_GetAttributeValue(session, obj, &attr, 1);

	*len = attr.ulValueLen;
	return rv;
}

static CK_RV mlkem_import_pub(CK_SESSION_HANDLE session,
			      CK_ML_KEM_PARAMETER_SET_TYPE ps, const void *ek,
			      size_t ek_len, CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PUBLIC_KEY },
			sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_ML_KEM },
			sizeof(CK_KEY_TYPE) },
		{ CKA_ENCAPSULATE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
		{ CKA_VALUE, (void *)ek, ek_len },
	};

	return C_CreateObject(session, attrs, ARRAY_SIZE(attrs) - !ek, key);
}

/* The seed (CKA_SEED), the decapsulation key (CKA_VALUE) or both */
static CK_RV mlkem_import_priv(CK_SESSION_HANDLE session,
			       CK_ML_KEM_PARAMETER_SET_TYPE ps,
			       const void *seed, size_t seed_len,
			       const void *dk, size_t dk_len,
			       CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE attrs[6] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_PRIVATE_KEY },
			sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_ML_KEM },
			sizeof(CK_KEY_TYPE) },
		{ CKA_DECAPSULATE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_ULONG n = 4;

	if (seed)
		attrs[n++] = (CK_ATTRIBUTE) { CKA_SEED, (void *)seed, seed_len };
	if (dk)
		attrs[n++] = (CK_ATTRIBUTE) { CKA_VALUE, (void *)dk, dk_len };

	return C_CreateObject(session, attrs, n, key);
}

static CK_RV mlkem_generate(CK_SESSION_HANDLE session,
			    CK_ML_KEM_PARAMETER_SET_TYPE ps, bool sensitive,
			    CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv)
{
	CK_MECHANISM mecha = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
	CK_BBOOL sens = sensitive ? CK_TRUE : CK_FALSE;
	CK_BBOOL extr = sensitive ? CK_FALSE : CK_TRUE;
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
		{ CKA_ENCAPSULATE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_DECAPSULATE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &sens, sizeof(sens) },
		{ CKA_EXTRACTABLE, &extr, sizeof(extr) },
	};

	return C_GenerateKeyPair(session, &mecha, pub_attrs,
				 ARRAY_SIZE(pub_attrs), priv_attrs,
				 ARRAY_SIZE(priv_attrs), pub, priv);
}

/*
 * The template of the shared secret key: an extractable generic secret
 * unless @type says otherwise. CKA_EXTRACTABLE is left to its default,
 * CK_TRUE for these functions.
 */
#define MLKEM_SECRET_TEMPLATE(_type)					\
	{								\
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_SECRET_KEY },	\
			sizeof(CK_OBJECT_CLASS) },			\
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { _type },		\
			sizeof(CK_KEY_TYPE) },				\
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE },		\
			sizeof(CK_BBOOL) },				\
		{ CKA_ENCRYPT, &(CK_BBOOL) { CK_TRUE },			\
			sizeof(CK_BBOOL) },				\
		{ CKA_DECRYPT, &(CK_BBOOL) { CK_TRUE },			\
			sizeof(CK_BBOOL) },				\
	}

static CK_RV mlkem_encaps(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE pub,
			  CK_ATTRIBUTE *attrs, CK_ULONG count, uint8_t *ct,
			  CK_ULONG *ct_len, CK_OBJECT_HANDLE *key)
{
	CK_MECHANISM mecha = { CKM_ML_KEM, NULL, 0 };

	return C_EncapsulateKey(session, &mecha, pub, attrs, count, ct, ct_len,
				key);
}

static CK_RV mlkem_decaps(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE priv,
			  CK_ATTRIBUTE *attrs, CK_ULONG count,
			  const uint8_t *ct, CK_ULONG ct_len,
			  CK_OBJECT_HANDLE *key)
{
	CK_MECHANISM mecha = { CKM_ML_KEM, NULL, 0 };

	return C_DecapsulateKey(session, &mecha, priv, attrs, count,
				(CK_BYTE_PTR)ct, ct_len, key);
}

/* Read the value of a shared secret key and destroy the key */
static bool mlkem_take_secret(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			      CK_OBJECT_HANDLE key, uint8_t ss[MLKEM_SS_LEN])
{
	CK_ULONG len = MLKEM_SS_LEN;
	CK_RV rv = mlkem_get_attr(session, key, CKA_VALUE, ss, &len);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	return ADBG_EXPECT_CK_OK(c, rv) &&
	       ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, MLKEM_SS_LEN);
}

static void test_mlkem_mechanism_info(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	CK_MECHANISM_INFO info = { };

	if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot,
						     CKM_ML_KEM_KEY_PAIR_GEN,
						     &info)))
		return;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 800);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, 1568);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & ~CKF_HW, ==,
				     CKF_GENERATE_KEY_PAIR);

	if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_ML_KEM, &info)))
		return;
	/* PKCS#11 v3.2: the sizes of the public keys in bytes */
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 800);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, 1568);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & ~CKF_HW, ==,
				     CKF_ENCAPSULATE | CKF_DECAPSULATE);
}

/*
 * NIST ACVP vectors: decapsulation with known expanded keys, and keys that
 * fail the checks of FIPS 203 sections 7.2 and 7.3
 */
static void test_mlkem_vectors(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_ATTRIBUTE secret[] = MLKEM_SECRET_TEMPLATE(CKK_GENERIC_SECRET);
	const struct xtest_mlkem_decaps_vector *v = NULL;
	const struct xtest_mlkem_check_vector *k = NULL;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	const struct mlkem_set *set = NULL;
	static uint8_t ct[MLKEM_CT_MAX];
	uint8_t ss[MLKEM_SS_LEN] = { };
	uint8_t ss2[MLKEM_SS_LEN] = { };
	CK_ULONG ct_len = 0;
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(mlkem_decaps_vectors); i++) {
		v = mlkem_decaps_vectors + i;
		set = mlkem_set_of(v->ps);
		if (!ADBG_EXPECT_NOT_NULL(c, set))
			return;

		if (!ADBG_EXPECT_CK_OK(c, mlkem_import_priv(session, set->ps,
							    NULL, 0, v->dk,
							    v->dk_len, &priv)))
			return;
		if (!ADBG_EXPECT_CK_OK(c, mlkem_import_pub(session, set->ps,
							   v->ek, v->ek_len,
							   &pub)))
			goto out;

		if (!ADBG_EXPECT_CK_OK(c, mlkem_decaps(session, priv, secret,
						       ARRAY_SIZE(secret),
						       v->ct, v->ct_len,
						       &key)) ||
		    !mlkem_take_secret(c, session, key, ss) ||
		    !ADBG_EXPECT_BUFFER(c, v->ss, v->ss_len, ss, sizeof(ss)))
			goto out;

		/* A round trip with the public key of the vector */
		ct_len = sizeof(ct);
		if (!ADBG_EXPECT_CK_OK(c, mlkem_encaps(session, pub, secret,
						       ARRAY_SIZE(secret), ct,
						       &ct_len, &key)) ||
		    !mlkem_take_secret(c, session, key, ss) ||
		    !ADBG_EXPECT_CK_OK(c, mlkem_decaps(session, priv, secret,
						       ARRAY_SIZE(secret), ct,
						       ct_len, &key)) ||
		    !mlkem_take_secret(c, session, key, ss2) ||
		    !ADBG_EXPECT_BUFFER(c, ss, sizeof(ss), ss2, sizeof(ss2)))
			goto out;

		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
		pub = CK_INVALID_HANDLE;
		priv = CK_INVALID_HANDLE;
	}

	for (i = 0; i < ARRAY_SIZE(mlkem_check_vectors); i++) {
		k = mlkem_check_vectors + i;
		set = mlkem_set_of(k->ps);
		if (!ADBG_EXPECT_NOT_NULL(c, set))
			return;

		if (k->dk)
			ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
					      mlkem_import_priv(session,
								set->ps, NULL,
								0, k->dk,
								k->dk_len,
								&key));
		else
			ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
					      mlkem_import_pub(session,
							       set->ps, k->ek,
							       k->ek_len,
							       &key));
	}
	return;
out:
	if (pub != CK_INVALID_HANDLE)
		C_DestroyObject(session, pub);
	C_DestroyObject(session, priv);
}

static void test_mlkem_generated(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				 const struct mlkem_set *set)
{
	CK_ATTRIBUTE secret[] = MLKEM_SECRET_TEMPLATE(CKK_GENERIC_SECRET);
	CK_ATTRIBUTE aes[] = MLKEM_SECRET_TEMPLATE(CKK_AES);
	CK_MECHANISM ecb = { CKM_AES_ECB, NULL, 0 };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key2 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE imp[3] = { };
	CK_OBJECT_HANDLE bad = CK_INVALID_HANDLE;
	CK_ML_KEM_PARAMETER_SET_TYPE ps = 0;
	static uint8_t ct[MLKEM_CT_MAX + 1];
	static uint8_t ek[MLKEM_EK_MAX];
	static uint8_t dk[MLKEM_DK_MAX];
	uint8_t seed[MLKEM_SEED_LEN + 1] = { };
	uint8_t ss[MLKEM_SS_LEN] = { };
	uint8_t ss2[MLKEM_SS_LEN] = { };
	uint8_t block[16] = "ML-KEM AES test";
	uint8_t enc[16] = { };
	uint8_t dec[16] = { };
	CK_BBOOL bval = CK_FALSE;
	CK_KEY_TYPE type = 0;
	CK_ULONG value_len = 0;
	CK_ULONG ct_len = 0;
	CK_ULONG len = 0;
	size_t i = 0;

	if (!ADBG_EXPECT_CK_OK(c, mlkem_generate(session, set->ps, false,
						 &pub, &priv)))
		return;

	/* Attributes of the generated keys */
	len = sizeof(ps);
	if (!ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, priv,
						 CKA_PARAMETER_SET, &ps,
						 &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, ps, ==, set->ps))
		goto out;
	len = sizeof(ek);
	if (!ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, pub, CKA_VALUE, ek,
						 &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, set->ek_len))
		goto out;
	len = sizeof(dk);
	if (!ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, priv, CKA_VALUE, dk,
						 &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, set->dk_len))
		goto out;
	len = sizeof(seed);
	if (!ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, priv, CKA_SEED, seed,
						 &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, MLKEM_SEED_LEN))
		goto out;

	/* The ciphertext size: asked for, then a buffer too small */
	ct_len = 0;
	key = CK_INVALID_HANDLE;
	if (!ADBG_EXPECT_CK_OK(c, mlkem_encaps(session, pub, secret,
					       ARRAY_SIZE(secret), NULL,
					       &ct_len, &key)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, ct_len, ==, set->ct_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, key, ==, CK_INVALID_HANDLE))
		goto out;
	ct_len = set->ct_len - 1;
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL,
				   mlkem_encaps(session, pub, secret,
						ARRAY_SIZE(secret), ct,
						&ct_len, &key)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, ct_len, ==, set->ct_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, key, ==, CK_INVALID_HANDLE))
		goto out;

	/* Encapsulate and decapsulate an AES key, and use both sides */
	ct_len = sizeof(ct);
	if (!ADBG_EXPECT_CK_OK(c, mlkem_encaps(session, pub, aes,
					       ARRAY_SIZE(aes), ct, &ct_len,
					       &key)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, ct_len, ==, set->ct_len) ||
	    !ADBG_EXPECT_CK_OK(c, mlkem_decaps(session, priv, aes,
					       ARRAY_SIZE(aes), ct, ct_len,
					       &key2)))
		goto out;

	/* The new key, PKCS#11 v3.2 section 5.18.8 */
	len = sizeof(bval);
	ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, key, CKA_LOCAL, &bval,
					    &len));
	ADBG_EXPECT_TRUE(c, !bval);
	len = sizeof(bval);
	ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, key2,
					    CKA_ALWAYS_SENSITIVE, &bval,
					    &len));
	ADBG_EXPECT_TRUE(c, !bval);
	len = sizeof(bval);
	ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, key,
					    CKA_NEVER_EXTRACTABLE, &bval,
					    &len));
	ADBG_EXPECT_TRUE(c, !bval);
	len = sizeof(bval);
	ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, key2, CKA_EXTRACTABLE,
					    &bval, &len));
	ADBG_EXPECT_TRUE(c, bval);
	len = sizeof(type);
	ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, key, CKA_KEY_TYPE, &type,
					    &len));
	ADBG_EXPECT_COMPARE_UNSIGNED(c, type, ==, CKK_AES);
	len = sizeof(value_len);
	ADBG_EXPECT_CK_OK(c, mlkem_get_attr(session, key2, CKA_VALUE_LEN,
					    &value_len, &len));
	ADBG_EXPECT_COMPARE_UNSIGNED(c, value_len, ==, MLKEM_SS_LEN);

	len = sizeof(enc);
	if (!ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &ecb, key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Encrypt(session, block, sizeof(block),
					    enc, &len)))
		goto out;
	len = sizeof(dec);
	if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &ecb, key2)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Decrypt(session, enc, sizeof(enc), dec,
					    &len)) ||
	    !ADBG_EXPECT_BUFFER(c, block, sizeof(block), dec, len))
		goto out;
	if (!mlkem_take_secret(c, session, key, ss) ||
	    !mlkem_take_secret(c, session, key2, ss2) ||
	    !ADBG_EXPECT_BUFFER(c, ss, sizeof(ss), ss2, sizeof(ss2)))
		goto out;
	key = CK_INVALID_HANDLE;
	key2 = CK_INVALID_HANDLE;

	/* Implicit rejection: a changed ciphertext gives another secret */
	ct[ct_len / 2] ^= 1;
	if (!ADBG_EXPECT_CK_OK(c, mlkem_decaps(session, priv, secret,
					       ARRAY_SIZE(secret), ct, ct_len,
					       &key)) ||
	    !mlkem_take_secret(c, session, key, ss2) ||
	    !ADBG_EXPECT_TRUE(c, memcmp(ss, ss2, sizeof(ss)) != 0))
		goto out;
	ct[ct_len / 2] ^= 1;
	key = CK_INVALID_HANDLE;

	/* A ciphertext of the wrong size */
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_LEN_RANGE,
				   mlkem_decaps(session, priv, secret,
						ARRAY_SIZE(secret), ct,
						ct_len - 1, &key)) ||
	    !ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_LEN_RANGE,
				   mlkem_decaps(session, priv, secret,
						ARRAY_SIZE(secret), ct,
						ct_len + 1, &key)))
		goto out;

	/*
	 * The key imported from the seed, the decapsulation key or both
	 * decapsulates to the same secret
	 */
	if (!ADBG_EXPECT_CK_OK(c, mlkem_import_priv(session, set->ps, seed,
						    MLKEM_SEED_LEN, NULL, 0,
						    imp)) ||
	    !ADBG_EXPECT_CK_OK(c, mlkem_import_priv(session, set->ps, NULL, 0,
						    dk, set->dk_len,
						    imp + 1)) ||
	    !ADBG_EXPECT_CK_OK(c, mlkem_import_priv(session, set->ps, seed,
						    MLKEM_SEED_LEN, dk,
						    set->dk_len, imp + 2)))
		goto out;
	for (i = 0; i < ARRAY_SIZE(imp); i++) {
		if (!ADBG_EXPECT_CK_OK(c, mlkem_decaps(session, imp[i], secret,
						       ARRAY_SIZE(secret), ct,
						       ct_len, &key)) ||
		    !mlkem_take_secret(c, session, key, ss2) ||
		    !ADBG_EXPECT_BUFFER(c, ss, sizeof(ss), ss2, sizeof(ss2)))
			goto out;
		key = CK_INVALID_HANDLE;
	}

	/* A seed that does not match the decapsulation key */
	seed[0] ^= 1;
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
				   mlkem_import_priv(session, set->ps, seed,
						     MLKEM_SEED_LEN, dk,
						     set->dk_len, &bad))) {
		C_DestroyObject(session, bad);
		goto out;
	}

	/* Keys of the wrong class for the function */
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
			      mlkem_encaps(session, priv, secret,
					   ARRAY_SIZE(secret), ct, &ct_len,
					   &key));
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
			      mlkem_decaps(session, pub, secret,
					   ARRAY_SIZE(secret), ct, ct_len,
					   &key));
out:
	if (key != CK_INVALID_HANDLE)
		C_DestroyObject(session, key);
	if (key2 != CK_INVALID_HANDLE)
		C_DestroyObject(session, key2);
	for (i = 0; i < ARRAY_SIZE(imp); i++)
		if (imp[i])
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, imp[i]));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
}

/* Refused templates, keys and mechanism parameters, and sensitive keys */
static void test_mlkem_invalid(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_ATTRIBUTE secret[] = MLKEM_SECRET_TEMPLATE(CKK_GENERIC_SECRET);
	const struct mlkem_set *set = mlkem_sets;
	CK_ML_KEM_PARAMETER_SET_TYPE ps = set->ps;
	CK_ML_KEM_PARAMETER_SET_TYPE bad_ps = 4;
	CK_MECHANISM gen = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_ENCAPSULATE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_DECAPSULATE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_ATTRIBUTE short_secret[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_SECRET_KEY },
			sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &(CK_KEY_TYPE) { CKK_AES },
			sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE_LEN, &(CK_ULONG) { 16 }, sizeof(CK_ULONG) },
	};
	CK_ATTRIBUTE not_secret[] = {
		{ CKA_CLASS, &(CK_OBJECT_CLASS) { CKO_DATA },
			sizeof(CK_OBJECT_CLASS) },
	};
	CK_MECHANISM with_param = { CKM_ML_KEM, &ps, sizeof(ps) };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	static uint8_t buf[MLKEM_DK_MAX];
	static uint8_t ct[MLKEM_CT_MAX];
	CK_ULONG ct_len = 0;
	CK_ULONG len = 0;

	/*
	 * The parameter set: missing, unknown, or in the private key template
	 * (PKCS#11 v3.2 table 13 footnote 4)
	 */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 1,
						priv_attrs, 1, &pub, &priv));
	pub_attrs[1].pValue = &bad_ps;
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 2,
						priv_attrs, 1, &pub, &priv));
	pub_attrs[1].pValue = &ps;
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 2,
						priv_attrs, 2, &pub, &priv));

	/* Imported keys: missing or wrong sized values */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      mlkem_import_pub(session, ps, NULL, 0, &obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      mlkem_import_pub(session, ps, buf,
					       set->ek_len - 1, &obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      mlkem_import_priv(session, ps, NULL, 0, NULL, 0,
						&obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      mlkem_import_priv(session, ps, buf,
						MLKEM_SEED_LEN - 1, NULL, 0,
						&obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      mlkem_import_priv(session, ps, NULL, 0, buf,
						set->dk_len + 1, &obj));

	/* A sensitive key keeps its seed and decapsulation key */
	if (!ADBG_EXPECT_CK_OK(c, mlkem_generate(session, ps, true, &pub,
						 &priv)))
		return;
	len = sizeof(buf);
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_SENSITIVE,
			      mlkem_get_attr(session, priv, CKA_SEED, buf,
					     &len));
	len = sizeof(buf);
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_SENSITIVE,
			      mlkem_get_attr(session, priv, CKA_VALUE, buf,
					     &len));

	/* The shared secret is a 32-byte secret key */
	ct_len = sizeof(ct);
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      mlkem_encaps(session, pub, short_secret,
					   ARRAY_SIZE(short_secret), ct,
					   &ct_len, &key));
	ct_len = sizeof(ct);
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      mlkem_encaps(session, pub, not_secret,
					   ARRAY_SIZE(not_secret), ct,
					   &ct_len, &key));

	/* CKM_ML_KEM has no parameters */
	ct_len = sizeof(ct);
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncapsulateKey(session, &with_param, pub,
					       secret, ARRAY_SIZE(secret), ct,
					       &ct_len, &key));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));

	/* Keys without CKA_ENCAPSULATE or CKA_DECAPSULATE */
	pub_attrs[0].type = CKA_VERIFY;
	priv_attrs[0].type = CKA_SIGN;
	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKeyPair(session, &gen, pub_attrs,
						    2, priv_attrs, 1, &pub,
						    &priv)))
		return;
	ct_len = sizeof(ct);
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
			      mlkem_encaps(session, pub, secret,
					   ARRAY_SIZE(secret), ct, &ct_len,
					   &key));
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
			      mlkem_decaps(session, priv, secret,
					   ARRAY_SIZE(secret), ct,
					   set->ct_len, &key));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/rand.h>

/*
 * The token and OpenSSL (>= 3.5): a key from a random seed, imported in
 * the token as the seed only. OpenSSL encapsulates to the key and the
 * token decapsulates, and the other way round.
 */
static void test_mlkem_openssl(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       const struct mlkem_set *set)
{
	CK_ATTRIBUTE secret[] = MLKEM_SECRET_TEMPLATE(CKK_GENERIC_SECRET);
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	static uint8_t ct[MLKEM_CT_MAX];
	static uint8_t ek[MLKEM_EK_MAX];
	uint8_t seed[MLKEM_SEED_LEN] = { };
	uint8_t ss[MLKEM_SS_LEN] = { };
	uint8_t ossl_ss[MLKEM_SS_LEN] = { };
	EVP_PKEY_CTX *kctx = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;
	char alg[16] = { };
	size_t ek_len = sizeof(ek);
	size_t ossl_ct_len = 0;
	size_t ossl_ss_len = 0;
	CK_ULONG ct_len = 0;
	OSSL_PARAM p[] = {
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed,
					sizeof(seed)),
		OSSL_PARAM_END
	};

	snprintf(alg, sizeof(alg), "ML-KEM-%"PRIu32, set->n);
	if (!ADBG_EXPECT_TRUE(c, RAND_bytes(seed, sizeof(seed)) == 1))
		return;

	kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
	if (!ADBG_EXPECT_TRUE(c, kctx && EVP_PKEY_keygen_init(kctx) > 0 &&
				 EVP_PKEY_CTX_set_params(kctx, p) > 0 &&
				 EVP_PKEY_generate(kctx, &pkey) > 0) ||
	    !ADBG_EXPECT_TRUE(c, EVP_PKEY_get_octet_string_param(pkey,
					OSSL_PKEY_PARAM_PUB_KEY, ek,
					sizeof(ek), &ek_len) > 0))
		goto out;

	if (!ADBG_EXPECT_CK_OK(c, mlkem_import_priv(session, set->ps, seed,
						    sizeof(seed), NULL, 0,
						    &priv)) ||
	    !ADBG_EXPECT_CK_OK(c, mlkem_import_pub(session, set->ps, ek,
						   ek_len, &pub)))
		goto out;

	/* OpenSSL encapsulates, the token decapsulates */
	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	ossl_ct_len = sizeof(ct);
	ossl_ss_len = sizeof(ossl_ss);
	if (!ADBG_EXPECT_TRUE(c, ctx &&
				 EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
				 EVP_PKEY_encapsulate(ctx, ct, &ossl_ct_len,
						      ossl_ss,
						      &ossl_ss_len) > 0) ||
	    !ADBG_EXPECT_CK_OK(c, mlkem_decaps(session, priv, secret,
					       ARRAY_SIZE(secret), ct,
					       ossl_ct_len, &key)) ||
	    !mlkem_take_secret(c, session, key, ss) ||
	    !ADBG_EXPECT_BUFFER(c, ossl_ss, ossl_ss_len, ss, sizeof(ss)))
		goto out;

	/* The token encapsulates, OpenSSL decapsulates */
	ct_len = sizeof(ct);
	ossl_ss_len = sizeof(ossl_ss);
	if (!ADBG_EXPECT_CK_OK(c, mlkem_encaps(session, pub, secret,
					       ARRAY_SIZE(secret), ct,
					       &ct_len, &key)) ||
	    !mlkem_take_secret(c, session, key, ss) ||
	    !ADBG_EXPECT_TRUE(c, EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
				 EVP_PKEY_decapsulate(ctx, ossl_ss,
						      &ossl_ss_len, ct,
						      ct_len) > 0))
		goto out;
	ADBG_EXPECT_BUFFER(c, ossl_ss, ossl_ss_len, ss, sizeof(ss));
out:
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	EVP_PKEY_CTX_free(kctx);
	ERR_clear_error();
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */

static void xtest_pkcs11_test_1036(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;
	size_t i = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (C_GetMechanismInfo(slot, CKM_ML_KEM, &info) ==
	    CKR_MECHANISM_INVALID) {
		Do_ADBG_Log("CKM_ML_KEM not supported: skip test");
		goto out_close_lib;
	}

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "ML-KEM mechanism info");
	test_mlkem_mechanism_info(c, slot);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "ML-KEM NIST ACVP vectors");
	test_mlkem_vectors(c, session);
	Do_ADBG_EndSubCase(c, NULL);

	for (i = 0; i < ARRAY_SIZE(mlkem_sets); i++) {
		Do_ADBG_BeginSubCase(c, "ML-KEM-%"PRIu32" generated keys",
				     mlkem_sets[i].n);
		test_mlkem_generated(c, session, mlkem_sets + i);
		Do_ADBG_EndSubCase(c, NULL);
	}

	Do_ADBG_BeginSubCase(c, "ML-KEM invalid templates and parameters");
	test_mlkem_invalid(c, session);
	Do_ADBG_EndSubCase(c, NULL);

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
	for (i = 0; i < ARRAY_SIZE(mlkem_sets); i++) {
		Do_ADBG_BeginSubCase(c, "ML-KEM-%"PRIu32" OpenSSL cross-check",
				     mlkem_sets[i].n);
		test_mlkem_openssl(c, session, mlkem_sets + i);
		Do_ADBG_EndSubCase(c, NULL);
	}
#endif

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1036, xtest_pkcs11_test_1036,
		 "PKCS11: ML-KEM key encapsulation");
#endif /* CKM_ML_KEM */

/*
 * CKM_AES_CBC_PAD, AES-128 with the zero key and IV (cktest_aes128_key,
 * cktest_aes128_iv), expected values computed with OpenSSL 3.5.
 */
static CK_MECHANISM cktest_aes_cbc_pad_mechanism = {
	CKM_AES_CBC_PAD,
	(CK_BYTE_PTR)cktest_aes128_iv, sizeof(cktest_aes128_iv),
};

static CK_BBOOL cktest_cbc_pad_true = CK_TRUE;
static CK_BBOOL cktest_cbc_pad_false = CK_FALSE;
static CK_OBJECT_CLASS cktest_cbc_pad_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_cbc_pad_generic = CKK_GENERIC_SECRET;

/* The token keeps data and key encryption keys apart */
static CK_ATTRIBUTE cktest_aes_cbc_pad_key[] = {
	CKTEST_AES_KEY,
	{ CKA_ENCRYPT, &cktest_cbc_pad_true, sizeof(CK_BBOOL) },
	{ CKA_DECRYPT, &cktest_cbc_pad_true, sizeof(CK_BBOOL) },
};

static CK_ATTRIBUTE cktest_aes_cbc_pad_wrap_key[] = {
	CKTEST_AES_KEY,
	{ CKA_WRAP, &cktest_cbc_pad_true, sizeof(CK_BBOOL) },
	{ CKA_UNWRAP, &cktest_cbc_pad_true, sizeof(CK_BBOOL) },
};

/* Bytes 0x00 to 0x2c: the first 32 bytes are the whole block case */
static const uint8_t cbc_pad_ptx[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2a, 0x2b, 0x2c,
};

/* 45 bytes: 3 bytes of padding */
static const uint8_t cbc_pad_ctx45[] = {
	0x7a, 0xca, 0x0f, 0xd9, 0xbc, 0xd6, 0xec, 0x7c,
	0x9f, 0x97, 0x46, 0x66, 0x16, 0xe6, 0xa2, 0x82,
	0xec, 0xc9, 0xb0, 0x0f, 0xdb, 0x4e, 0x6b, 0x30,
	0xe0, 0xa7, 0xfc, 0xf1, 0xc0, 0x8a, 0x89, 0x2c,
	0x31, 0x86, 0x73, 0x39, 0xef, 0xb8, 0x68, 0x7c,
	0xc0, 0x0a, 0x4a, 0x7a, 0xf0, 0xd9, 0xb4, 0x42,
};

/* 32 bytes: a whole block of padding */
static const uint8_t cbc_pad_ctx32[] = {
	0x7a, 0xca, 0x0f, 0xd9, 0xbc, 0xd6, 0xec, 0x7c,
	0x9f, 0x97, 0x46, 0x66, 0x16, 0xe6, 0xa2, 0x82,
	0xec, 0xc9, 0xb0, 0x0f, 0xdb, 0x4e, 0x6b, 0x30,
	0xe0, 0xa7, 0xfc, 0xf1, 0xc0, 0x8a, 0x89, 0x2c,
	0xf7, 0x06, 0x7e, 0x0d, 0x72, 0x37, 0x94, 0xcf,
	0xff, 0x7c, 0x02, 0xbe, 0x3e, 0xe0, 0xea, 0x69,
};

/* Decrypts to 16 zero bytes: a padding byte of zero */
static const uint8_t cbc_pad_bad[] = {
	0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
	0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e,
};

static void cbc_pad_oneshot(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			    CK_OBJECT_HANDLE key, size_t ptx_len,
			    const uint8_t *ctx, size_t ctx_len)
{
	uint8_t out[64] = { };
	CK_ULONG len = 0;

	Do_ADBG_BeginSubCase(c, "One-shot, %zu bytes", ptx_len);

	/* The size query gives the padded length */
	if (!ADBG_EXPECT_CK_OK(c, C_EncryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)cbc_pad_ptx,
					     ptx_len, NULL, &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, ctx_len))
		goto out;
	len = sizeof(out);
	if (!ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)cbc_pad_ptx,
					     ptx_len, out, &len)) ||
	    !ADBG_EXPECT_BUFFER(c, ctx, ctx_len, out, len))
		goto out;

	/* The size query gives at most the ciphertext length minus one */
	len = 0;
	memset(out, 0, sizeof(out));
	if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Decrypt(session, (void *)ctx, ctx_len,
					     NULL, &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, >=, ptx_len) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, <, ctx_len))
		goto out;
	if (ADBG_EXPECT_CK_OK(c, C_Decrypt(session, (void *)ctx, ctx_len, out,
					    &len)))
		ADBG_EXPECT_BUFFER(c, cbc_pad_ptx, ptx_len, out, len);
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void cbc_pad_multipart(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			      CK_OBJECT_HANDLE key)
{
	/* Chunks across the block boundaries */
	static const size_t enc_chunks[] = { 7, 20, 18 };
	static const size_t dec_chunks[] = { 5, 30, 13 };
	uint8_t out[64] = { };
	size_t off = 0;
	size_t pos = 0;
	CK_ULONG len = 0;
	size_t n = 0;

	Do_ADBG_BeginSubCase(c, "Multi-part");

	if (!ADBG_EXPECT_CK_OK(c, C_EncryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)))
		goto out;
	for (n = 0; n < ARRAY_SIZE(enc_chunks); n++) {
		len = sizeof(out) - off;
		if (!ADBG_EXPECT_CK_OK(c,
			C_EncryptUpdate(session, (void *)(cbc_pad_ptx + pos),
					enc_chunks[n], out + off, &len)))
			goto out;
		pos += enc_chunks[n];
		off += len;
	}
	len = sizeof(out) - off;
	if (!ADBG_EXPECT_CK_OK(c, C_EncryptFinal(session, out + off, &len)) ||
	    !ADBG_EXPECT_BUFFER(c, cbc_pad_ctx45, sizeof(cbc_pad_ctx45), out,
				off + len))
		goto out;

	off = 0;
	pos = 0;
	memset(out, 0, sizeof(out));
	if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)))
		goto out;
	for (n = 0; n < ARRAY_SIZE(dec_chunks); n++) {
		len = sizeof(out) - off;
		if (!ADBG_EXPECT_CK_OK(c,
			C_DecryptUpdate(session,
					(void *)(cbc_pad_ctx45 + pos),
					dec_chunks[n], out + off, &len)))
			goto out;
		pos += dec_chunks[n];
		off += len;
	}
	len = sizeof(out) - off;
	if (ADBG_EXPECT_CK_OK(c, C_DecryptFinal(session, out + off, &len)))
		ADBG_EXPECT_BUFFER(c, cbc_pad_ptx, sizeof(cbc_pad_ptx), out,
				   off + len);
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void cbc_pad_invalid(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			    CK_OBJECT_HANDLE key)
{
	uint8_t out[64] = { };
	CK_ULONG len = 0;

	Do_ADBG_BeginSubCase(c, "Invalid ciphertext");

	/* Not a multiple of the block size */
	len = sizeof(out);
	if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)) ||
	    !ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
				   C_Decrypt(session, (void *)cbc_pad_ctx45,
					     sizeof(cbc_pad_ctx45) - 1, out,
					     &len)))
		goto out;

	/* A wrong padding: the TA reports it and lives on */
	len = sizeof(out);
	if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)) ||
	    !ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
				   C_Decrypt(session, (void *)cbc_pad_bad,
					     sizeof(cbc_pad_bad), out, &len)))
		goto out;

	/* A multi-part ciphertext of a wrong total length */
	len = sizeof(out);
	if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_DecryptUpdate(session,
						  (void *)cbc_pad_ctx45,
						  sizeof(cbc_pad_ctx45) - 1,
						  out, &len)))
		goto out;
	len = sizeof(out);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
				   C_DecryptFinal(session, out, &len)))
		goto out;

	/* The session still works */
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session,
					       &cktest_aes_cbc_pad_mechanism,
					       key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Decrypt(session, (void *)cbc_pad_ctx45,
					    sizeof(cbc_pad_ctx45), out, &len)))
		ADBG_EXPECT_BUFFER(c, cbc_pad_ptx, sizeof(cbc_pad_ptx), out,
				   len);
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void cbc_pad_wrap(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			 CK_OBJECT_HANDLE key)
{
	CK_OBJECT_HANDLE wrap_key = CK_INVALID_HANDLE;
	/* 20 bytes: not a multiple of the block size */
	CK_ATTRIBUTE secret_tmpl[] = {
		{ CKA_CLASS, &cktest_cbc_pad_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_cbc_pad_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)cbc_pad_ptx, 20 },
		{ CKA_EXTRACTABLE, &cktest_cbc_pad_true, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &cktest_cbc_pad_false, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE unwrap_tmpl[] = {
		{ CKA_CLASS, &cktest_cbc_pad_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_cbc_pad_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_EXTRACTABLE, &cktest_cbc_pad_true, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &cktest_cbc_pad_false, sizeof(CK_BBOOL) },
	};
	CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped = CK_INVALID_HANDLE;
	uint8_t wrapped[32] = { };
	uint8_t value[32] = { };
	CK_ATTRIBUTE get_value[] = {
		{ CKA_VALUE, value, sizeof(value) },
	};
	CK_ULONG len = 0;

	Do_ADBG_BeginSubCase(c, "Key wrap and unwrap");

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session,
					cktest_aes_cbc_pad_wrap_key,
					ARRAY_SIZE(cktest_aes_cbc_pad_wrap_key),
					&wrap_key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, secret_tmpl,
						 ARRAY_SIZE(secret_tmpl),
						 &secret)))
		goto out;

	/* The size query gives the padded length */
	if (!ADBG_EXPECT_CK_OK(c, C_WrapKey(session,
					    &cktest_aes_cbc_pad_mechanism,
					    wrap_key, secret, NULL, &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, sizeof(wrapped)))
		goto out;
	if (!ADBG_EXPECT_CK_OK(c, C_WrapKey(session,
					    &cktest_aes_cbc_pad_mechanism,
					    wrap_key, secret, wrapped, &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, sizeof(wrapped)))
		goto out;

	/*
	 * The wrapped key is the padded encryption of its value: the data
	 * key has the same value as the wrapping key.
	 */
	len = sizeof(value);
	if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session,
						&cktest_aes_cbc_pad_mechanism,
						key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Decrypt(session, wrapped, sizeof(wrapped),
					     value, &len)) ||
	    !ADBG_EXPECT_BUFFER(c, cbc_pad_ptx, 20, value, len))
		goto out;

	if (!ADBG_EXPECT_CK_OK(c, C_UnwrapKey(session,
					      &cktest_aes_cbc_pad_mechanism,
					      wrap_key, wrapped, sizeof(wrapped),
					      unwrap_tmpl,
					      ARRAY_SIZE(unwrap_tmpl),
					      &unwrapped)))
		goto out;
	memset(value, 0, sizeof(value));
	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, unwrapped,
						     get_value,
						     ARRAY_SIZE(get_value))))
		ADBG_EXPECT_BUFFER(c, cbc_pad_ptx, 20, value,
				   get_value[0].ulValueLen);

	ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID,
			      C_UnwrapKey(session,
					  &cktest_aes_cbc_pad_mechanism,
					  wrap_key,
					  (void *)cbc_pad_bad,
					  sizeof(cbc_pad_bad), unwrap_tmpl,
					  ARRAY_SIZE(unwrap_tmpl),
					  &unwrapped));
	ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_LEN_RANGE,
			      C_UnwrapKey(session,
					  &cktest_aes_cbc_pad_mechanism,
					  wrap_key,
					  wrapped, sizeof(wrapped) - 1,
					  unwrap_tmpl,
					  ARRAY_SIZE(unwrap_tmpl),
					  &unwrapped));
out:
	if (secret != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, secret));
	if (wrap_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, wrap_key));
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1037(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	Do_ADBG_BeginSubCase(c, "Mechanism info");
	if (ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_AES_CBC_PAD,
						    &info)))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags &
					     (CKF_ENCRYPT | CKF_DECRYPT |
					      CKF_WRAP | CKF_UNWRAP), ==,
					     CKF_ENCRYPT | CKF_DECRYPT |
					     CKF_WRAP | CKF_UNWRAP);
	Do_ADBG_EndSubCase(c, NULL);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session,
						 cktest_aes_cbc_pad_key,
						 ARRAY_SIZE(cktest_aes_cbc_pad_key),
						 &key)))
		goto out;

	cbc_pad_oneshot(c, session, key, sizeof(cbc_pad_ptx), cbc_pad_ctx45,
			sizeof(cbc_pad_ctx45));
	cbc_pad_oneshot(c, session, key, 32, cbc_pad_ctx32,
			sizeof(cbc_pad_ctx32));
	cbc_pad_multipart(c, session, key);
	cbc_pad_invalid(c, session, key);
	cbc_pad_wrap(c, session, key);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1037, xtest_pkcs11_test_1037,
		 "PKCS11: AES CBC with PKCS padding");

/*
 * ChaCha20, Poly1305 and ChaCha20-Poly1305. RFC 8439 2.4.2, 2.5.2 and 2.8.2
 * vectors; the original variant (64-bit counter and nonce) computed with
 * Python cryptography 46.0.5.
 */
static const uint8_t cc_key[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

static const uint8_t cc_text[] = {
	0x4c, 0x61, 0x64, 0x69, 0x65, 0x73, 0x20, 0x61,
	0x6e, 0x64, 0x20, 0x47, 0x65, 0x6e, 0x74, 0x6c,
	0x65, 0x6d, 0x65, 0x6e, 0x20, 0x6f, 0x66, 0x20,
	0x74, 0x68, 0x65, 0x20, 0x63, 0x6c, 0x61, 0x73,
	0x73, 0x20, 0x6f, 0x66, 0x20, 0x27, 0x39, 0x39,
	0x3a, 0x20, 0x49, 0x66, 0x20, 0x49, 0x20, 0x63,
	0x6f, 0x75, 0x6c, 0x64, 0x20, 0x6f, 0x66, 0x66,
	0x65, 0x72, 0x20, 0x79, 0x6f, 0x75, 0x20, 0x6f,
	0x6e, 0x6c, 0x79, 0x20, 0x6f, 0x6e, 0x65, 0x20,
	0x74, 0x69, 0x70, 0x20, 0x66, 0x6f, 0x72, 0x20,
	0x74, 0x68, 0x65, 0x20, 0x66, 0x75, 0x74, 0x75,
	0x72, 0x65, 0x2c, 0x20, 0x73, 0x75, 0x6e, 0x73,
	0x63, 0x72, 0x65, 0x65, 0x6e, 0x20, 0x77, 0x6f,
	0x75, 0x6c, 0x64, 0x20, 0x62, 0x65, 0x20, 0x69,
	0x74, 0x2e,
};

static const uint8_t cc_ietf_counter[] = {
	0x01, 0x00, 0x00, 0x00,
};

static const uint8_t cc_ietf_nonce[] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a,
	0x00, 0x00, 0x00, 0x00,
};

static const uint8_t cc_ietf_out[] = {
	0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
	0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
	0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
	0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
	0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
	0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
	0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
	0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
	0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
	0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
	0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
	0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
	0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
	0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
	0x87, 0x4d,
};

static const uint8_t cc_orig_nonce[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
};

static const uint8_t cc_orig_counter0[] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static const uint8_t cc_orig_out0[] = {
	0xbb, 0xf9, 0xc5, 0xe0, 0x94, 0xe6, 0xc6, 0x08,
	0xec, 0x74, 0x7f, 0xbc, 0x01, 0x65, 0xc3, 0x19,
	0x1a, 0x3a, 0xf8, 0xcd, 0x36, 0x6d, 0x9a, 0xb3,
	0x98, 0x69, 0xc9, 0x76, 0x9b, 0x36, 0xa2, 0xb2,
	0x47, 0x84, 0x3b, 0x1d, 0x53, 0x1c, 0x7f, 0x78,
	0x0a, 0x62, 0x80, 0x22, 0x20, 0x00, 0x37, 0x0a,
	0x6a, 0xa6, 0xd2, 0x3d, 0xca, 0x73, 0x35, 0x97,
	0x3c, 0x64, 0x35, 0x25, 0x44, 0x9d, 0x04, 0x75,
	0x56, 0x6c, 0xf2, 0xba, 0x49, 0xd2, 0x50, 0xb4,
	0x6a, 0x4d, 0x34, 0x37, 0x1a, 0xe5, 0xac, 0x46,
	0xfd, 0xb6, 0xf0, 0x06, 0x2f, 0xf3, 0xad, 0x2d,
	0xfb, 0x9e, 0x4c, 0xc8, 0x35, 0x5c, 0xa7, 0xce,
	0xf9, 0x28, 0xae, 0x79, 0xaf, 0x38, 0xc9, 0x39,
	0x4b, 0xd5, 0xd7, 0x84, 0xc6, 0x17, 0xd8, 0x47,
	0x7d, 0x89,
};

static const uint8_t cc_orig_counter5[] = {
	0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static const uint8_t cc_orig_out5[] = {
	0x1e, 0x6e, 0x2c, 0xf2, 0x1b, 0xab, 0xf2, 0x6b,
	0x8d, 0x99, 0x69, 0xae, 0x87, 0x37, 0x90, 0x2f,
	0xf2, 0x3c, 0x28, 0x0f, 0xac, 0xf9, 0xa2, 0xa4,
	0x1f, 0x8b, 0xa3, 0xa0, 0xde, 0xad, 0x7d, 0x02,
	0xaf, 0x9b, 0x8d, 0xfa, 0xef, 0xa7, 0xef, 0x13,
	0x33, 0x18, 0xb3, 0x32, 0xb3, 0xd8, 0xc6, 0x89,
	0x38, 0x99, 0xd2, 0x42, 0x26, 0x16, 0x68, 0xa7,
	0x38, 0x50, 0x04, 0xd7, 0x5f, 0x09, 0x34, 0x2d,
	0x48, 0xdb, 0xbd, 0xc8, 0xad, 0x97, 0x18, 0x0a,
	0x69, 0x0e, 0xf5, 0x0d, 0x4f, 0xd1, 0xc8, 0x31,
	0x7a, 0xb5, 0x21, 0x71, 0xf1, 0x74, 0x54, 0x17,
	0xd1, 0xf6, 0x85, 0xe9, 0x5b, 0x76, 0xc3, 0x48,
	0x2c, 0x43, 0xb2, 0xd9, 0x0e, 0x13, 0xbb, 0x98,
	0xe6, 0x40, 0x9a, 0xf3, 0x92, 0x7c, 0x24, 0x24,
	0x51, 0xbe,
};

static const uint8_t cc_poly_key[] = {
	0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
	0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
	0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
	0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b,
};

static const uint8_t cc_poly_msg[] = {
	0x43, 0x72, 0x79, 0x70, 0x74, 0x6f, 0x67, 0x72,
	0x61, 0x70, 0x68, 0x69, 0x63, 0x20, 0x46, 0x6f,
	0x72, 0x75, 0x6d, 0x20, 0x52, 0x65, 0x73, 0x65,
	0x61, 0x72, 0x63, 0x68, 0x20, 0x47, 0x72, 0x6f,
	0x75, 0x70,
};

static const uint8_t cc_poly_tag[] = {
	0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
	0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9,
};

static const uint8_t cc_aead_key[] = {
	0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
	0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
	0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
	0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
};

static const uint8_t cc_aead_nonce[] = {
	0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
	0x44, 0x45, 0x46, 0x47,
};

static const uint8_t cc_aead_aad[] = {
	0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
	0xc4, 0xc5, 0xc6, 0xc7,
};

static const uint8_t cc_aead_out[] = {
	0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb,
	0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
	0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe,
	0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
	0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12,
	0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
	0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
	0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
	0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c,
	0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
	0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94,
	0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
	0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d,
	0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
	0x61, 0x16, 0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09,
	0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
	0x06, 0x91,
};

static CK_BBOOL cktest_cc_true = CK_TRUE;
static CK_BBOOL cktest_cc_false = CK_FALSE;
static CK_OBJECT_CLASS cktest_cc_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_cc_chacha20 = CKK_CHACHA20;
static CK_KEY_TYPE cktest_cc_poly1305 = CKK_POLY1305;
static CK_KEY_TYPE cktest_cc_generic = CKK_GENERIC_SECRET;

static CK_RV cc_import_key(CK_SESSION_HANDLE session, CK_KEY_TYPE *type,
			   const uint8_t *value, size_t value_len,
			   CK_ATTRIBUTE_TYPE use1, CK_ATTRIBUTE_TYPE use2,
			   CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_cc_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, type, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)value, value_len },
		{ use1, &cktest_cc_true, sizeof(CK_BBOOL) },
		{ use2, &cktest_cc_true, sizeof(CK_BBOOL) },
	};

	return C_CreateObject(session, tmpl, ARRAY_SIZE(tmpl), key);
}

static void cc_mechanism_info(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	static const struct {
		CK_MECHANISM_TYPE type;
		CK_FLAGS flags;
	} mechs[] = {
		{ CKM_CHACHA20_KEY_GEN, CKF_GENERATE },
		{ CKM_POLY1305_KEY_GEN, CKF_GENERATE },
		{ CKM_CHACHA20,
		  CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP },
		{ CKM_POLY1305, CKF_SIGN | CKF_VERIFY },
		{ CKM_CHACHA20_POLY1305, CKF_ENCRYPT | CKF_DECRYPT },
	};
	CK_MECHANISM_INFO info = { };
	size_t n = 0;

	Do_ADBG_BeginSubCase(c, "Mechanism info");
	for (n = 0; n < ARRAY_SIZE(mechs); n++) {
		if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot,
							     mechs[n].type,
							     &info)))
			break;
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & mechs[n].flags,
					     ==, mechs[n].flags);
	}
	Do_ADBG_EndSubCase(c, NULL);
}

static void cc_key_generation(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static const struct {
		CK_MECHANISM_TYPE mech;
		CK_KEY_TYPE type;
		CK_ATTRIBUTE_TYPE use;
	} gens[] = {
		{ CKM_CHACHA20_KEY_GEN, CKK_CHACHA20, CKA_ENCRYPT },
		{ CKM_POLY1305_KEY_GEN, CKK_POLY1305, CKA_SIGN },
	};
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_MECHANISM mech = { };
	CK_KEY_TYPE type = 0;
	CK_ULONG value_len = 0;
	CK_ATTRIBUTE get[] = {
		{ CKA_KEY_TYPE, &type, sizeof(type) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
	};
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_ENCRYPT, &cktest_cc_true, sizeof(CK_BBOOL) },
	};
	size_t n = 0;

	Do_ADBG_BeginSubCase(c, "Key generation, no CKA_VALUE_LEN");
	for (n = 0; n < ARRAY_SIZE(gens); n++) {
		mech.mechanism = gens[n].mech;
		tmpl[0].type = gens[n].use;
		if (!ADBG_EXPECT_CK_OK(c, C_GenerateKey(session, &mech, tmpl,
							ARRAY_SIZE(tmpl),
							&key)))
			break;
		if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, key, get,
							     ARRAY_SIZE(get)))) {
			ADBG_EXPECT_COMPARE_UNSIGNED(c, type, ==,
						     gens[n].type);
			ADBG_EXPECT_COMPARE_UNSIGNED(c, value_len, ==, 32);
		}
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}
	Do_ADBG_EndSubCase(c, NULL);
}

static const uint8_t cc_last_counter[] = {
	0xfe, 0xff, 0xff, 0xff,
};

/*
 * The block of keystream at counter 0xfffffffe, from OpenSSL as the
 * reference: its 16-byte IV is the counter and the nonce of RFC 8439
 */
static void cc_chacha20_check_last_block(ADBG_Case_t *c, const uint8_t *out)
{
#ifdef OPENSSL_FOUND
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	uint8_t iv[16] = { };
	uint8_t ref[64] = { };
	int len = 0;

	memcpy(iv, cc_last_counter, sizeof(cc_last_counter));
	memcpy(iv + 4, cc_ietf_nonce, sizeof(cc_ietf_nonce));
	if (ADBG_EXPECT_NOT_NULL(c, ctx) &&
	    ADBG_EXPECT_TRUE(c, EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL,
						   cc_key, iv) == 1 &&
				EVP_EncryptUpdate(ctx, ref, &len, cc_text,
						  sizeof(ref)) == 1))
		ADBG_EXPECT_BUFFER(c, ref, sizeof(ref), out, sizeof(ref));
	EVP_CIPHER_CTX_free(ctx);
#else
	Do_ADBG_Log("No OpenSSL: last ChaCha20 block not compared");
#endif
}

static void cc_chacha20(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static const struct {
		const char *name;
		const uint8_t *counter;
		CK_ULONG counter_bits;
		const uint8_t *nonce;
		CK_ULONG nonce_bits;
		const uint8_t *out;
	} cases[] = {
		{ "IETF, counter 1", cc_ietf_counter, 32, cc_ietf_nonce, 96,
		  cc_ietf_out },
		{ "original, counter 0", cc_orig_counter0, 64, cc_orig_nonce, 64,
		  cc_orig_out0 },
		{ "original, counter 5", cc_orig_counter5, 64, cc_orig_nonce, 64,
		  cc_orig_out5 },
	};
	static const uint8_t xnonce[24] = { };
	CK_CHACHA20_PARAMS params = { };
	CK_MECHANISM mech = {
		CKM_CHACHA20, &params, sizeof(params),
	};
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t out[sizeof(cc_text)] = { };
	CK_ULONG len = 0;
	CK_ULONG part = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, cc_import_key(session, &cktest_cc_chacha20,
						cc_key, sizeof(cc_key),
						CKA_ENCRYPT, CKA_DECRYPT,
						&key)))
		return;

	for (n = 0; n < ARRAY_SIZE(cases); n++) {
		Do_ADBG_BeginSubCase(c, "ChaCha20 %s", cases[n].name);
		params.pBlockCounter = (CK_BYTE_PTR)cases[n].counter;
		params.blockCounterBits = cases[n].counter_bits;
		params.pNonce = (CK_BYTE_PTR)cases[n].nonce;
		params.ulNonceBits = cases[n].nonce_bits;

		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) &&
		    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)cc_text,
						    sizeof(cc_text), out,
						    &len)))
			ADBG_EXPECT_BUFFER(c, cases[n].out, sizeof(cc_text),
					   out, len);

		/* Multi-part decryption across the 64-byte blocks */
		memset(out, 0, sizeof(out));
		len = 50;
		if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)) ||
		    !ADBG_EXPECT_CK_OK(c, C_DecryptUpdate(session,
							   (void *)cases[n].out,
							   50, out, &len)))
			goto next;
		part = sizeof(out) - len;
		if (!ADBG_EXPECT_CK_OK(c,
			C_DecryptUpdate(session, (void *)(cases[n].out + 50),
					sizeof(cc_text) - 50, out + len,
					&part)))
			goto next;
		len += part;
		part = sizeof(out) - len;
		if (ADBG_EXPECT_CK_OK(c, C_DecryptFinal(session, out + len,
							&part)))
			ADBG_EXPECT_BUFFER(c, cc_text, sizeof(cc_text), out,
					   len + part);
next:
		Do_ADBG_EndSubCase(c, NULL);
	}

	/*
	 * The client sets the initial block counter: 0xfffffffe leaves one
	 * block of keystream before the 32-bit counter would wrap. More data
	 * is refused, without ending the TA for its other clients.
	 */
	Do_ADBG_BeginSubCase(c, "ChaCha20 end of the 32-bit block counter");
	params.pBlockCounter = (CK_BYTE_PTR)cc_last_counter;
	params.blockCounterBits = 32;
	params.pNonce = (CK_BYTE_PTR)cc_ietf_nonce;
	params.ulNonceBits = 96;
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)cc_text, 64, out,
					    &len)) &&
	    ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, 64))
		cc_chacha20_check_last_block(c, out);
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      C_Encrypt(session, (void *)cc_text, 65,
						out, &len));
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_EncryptUpdate(session, (void *)cc_text,
						  64, out, &len)))
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      C_EncryptUpdate(session,
						      (void *)(cc_text + 64),
						      1, out, &len));
	/* The token still serves the session */
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)cc_text, 1,
					       out, &len));
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "ChaCha20 XChaCha20 nonce refused");
	params.pBlockCounter = (CK_BYTE_PTR)cc_orig_counter0;
	params.blockCounterBits = 64;
	params.pNonce = (CK_BYTE_PTR)xnonce;
	params.ulNonceBits = 192;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
}

static void cc_poly1305(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_MECHANISM mech = { CKM_POLY1305, NULL, 0 };
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t tag[16] = { };
	CK_ULONG len = 0;

	Do_ADBG_BeginSubCase(c, "Poly1305");

	if (!ADBG_EXPECT_CK_OK(c, cc_import_key(session, &cktest_cc_poly1305,
						cc_poly_key,
						sizeof(cc_poly_key), CKA_SIGN,
						CKA_VERIFY, &key)))
		goto out;

	len = sizeof(tag);
	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Sign(session, (void *)cc_poly_msg,
					 sizeof(cc_poly_msg), tag, &len)))
		ADBG_EXPECT_BUFFER(c, cc_poly_tag, sizeof(cc_poly_tag), tag,
				   len);

	memset(tag, 0, sizeof(tag));
	len = sizeof(tag);
	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_SignUpdate(session, (void *)cc_poly_msg,
					       5)) &&
	    ADBG_EXPECT_CK_OK(c,
		C_SignUpdate(session, (void *)(cc_poly_msg + 5),
			     sizeof(cc_poly_msg) - 5)) &&
	    ADBG_EXPECT_CK_OK(c, C_SignFinal(session, tag, &len)))
		ADBG_EXPECT_BUFFER(c, cc_poly_tag, sizeof(cc_poly_tag), tag,
				   len);

	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &mech, key)))
		ADBG_EXPECT_CK_OK(c, C_Verify(session, (void *)cc_poly_msg,
					      sizeof(cc_poly_msg),
					      (void *)cc_poly_tag,
					      sizeof(cc_poly_tag)));

	memcpy(tag, cc_poly_tag, sizeof(tag));
	tag[0] ^= 1;
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				      C_Verify(session, (void *)cc_poly_msg,
					       sizeof(cc_poly_msg), tag,
					       sizeof(tag)));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void cc_chacha20_poly1305(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_SALSA20_CHACHA20_POLY1305_PARAMS params = {
		(CK_BYTE_PTR)cc_aead_nonce, 96,
		(CK_BYTE_PTR)cc_aead_aad, sizeof(cc_aead_aad),
	};
	CK_MECHANISM mech = {
		CKM_CHACHA20_POLY1305, &params, sizeof(params),
	};
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t out[sizeof(cc_aead_out)] = { };
	CK_ULONG len = 0;

	Do_ADBG_BeginSubCase(c, "ChaCha20-Poly1305");

	if (!ADBG_EXPECT_CK_OK(c, cc_import_key(session, &cktest_cc_chacha20,
						cc_aead_key,
						sizeof(cc_aead_key),
						CKA_ENCRYPT, CKA_DECRYPT,
						&key)))
		goto out;

	/* ulNonceLen in bits, as PKCS#11 3.2 says; size query first */
	len = 0;
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)cc_text,
					    sizeof(cc_text), NULL, &len)) &&
	    ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, sizeof(cc_aead_out)) &&
	    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)cc_text,
					    sizeof(cc_text), out, &len)))
		ADBG_EXPECT_BUFFER(c, cc_aead_out, sizeof(cc_aead_out), out,
				   len);

	/* ulNonceLen in bytes, as NSS, OpenSC and kryoptic give it */
	params.ulNonceLen = 12;
	memset(out, 0, sizeof(out));
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Decrypt(session, (void *)cc_aead_out,
					    sizeof(cc_aead_out), out, &len)))
		ADBG_EXPECT_BUFFER(c, cc_text, sizeof(cc_text), out, len);

	/* A modified tag */
	memcpy(out, cc_aead_out, sizeof(out));
	out[sizeof(out) - 1] ^= 1;
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
				      C_Decrypt(session, out, sizeof(out), out,
						&len));

	/* The original 64-bit nonce variant is not supported */
	params.ulNonceLen = 64;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void cc_wrap(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static const uint8_t counter[4] = { };
	CK_CHACHA20_PARAMS params = {
		(CK_BYTE_PTR)counter, 32, (CK_BYTE_PTR)cc_ietf_nonce, 96,
	};
	CK_MECHANISM mech = {
		CKM_CHACHA20, &params, sizeof(params),
	};
	CK_ATTRIBUTE secret_tmpl[] = {
		{ CKA_CLASS, &cktest_cc_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_cc_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)cc_text, 20 },
		{ CKA_EXTRACTABLE, &cktest_cc_true, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &cktest_cc_false, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE unwrap_tmpl[] = {
		{ CKA_CLASS, &cktest_cc_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_cc_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_EXTRACTABLE, &cktest_cc_true, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &cktest_cc_false, sizeof(CK_BBOOL) },
	};
	CK_OBJECT_HANDLE wrap_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
	uint8_t wrapped[32] = { };
	uint8_t value[32] = { };
	CK_ATTRIBUTE get_value[] = {
		{ CKA_VALUE, value, sizeof(value) },
	};
	CK_ULONG len = sizeof(wrapped);

	Do_ADBG_BeginSubCase(c, "ChaCha20 key wrap and unwrap");

	if (!ADBG_EXPECT_CK_OK(c, cc_import_key(session, &cktest_cc_chacha20,
						cc_key, sizeof(cc_key),
						CKA_WRAP, CKA_UNWRAP,
						&wrap_key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, secret_tmpl,
						 ARRAY_SIZE(secret_tmpl),
						 &secret)))
		goto out;

	/* A stream cipher: the wrapped key has the key length */
	if (!ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &mech, wrap_key, secret,
					    wrapped, &len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, 20) ||
	    !ADBG_EXPECT_CK_OK(c, C_UnwrapKey(session, &mech, wrap_key,
					      wrapped, len, unwrap_tmpl,
					      ARRAY_SIZE(unwrap_tmpl),
					      &unwrapped)))
		goto out;

	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, unwrapped,
						     get_value, 1)))
		ADBG_EXPECT_BUFFER(c, cc_text, 20, value,
				   get_value[0].ulValueLen);
out:
	if (secret != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, secret));
	if (wrap_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, wrap_key));
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1038(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	cc_mechanism_info(c, slot);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	cc_key_generation(c, session);
	cc_chacha20(c, session);
	cc_poly1305(c, session);
	cc_chacha20_poly1305(c, session);
	cc_wrap(c, session);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1038, xtest_pkcs11_test_1038,
		 "PKCS11: ChaCha20, Poly1305 and ChaCha20-Poly1305");

/*
 * PKCS#11 v3.2 C_VerifySignature*(): the signature given at
 * initialization, for an asymmetric (ECDSA), a symmetric (HMAC) and a
 * single-part only (EdDSA) mechanism.
 */
static CK_BBOOL cktest_vs_true = CK_TRUE;
static CK_OBJECT_CLASS cktest_vs_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_vs_generic = CKK_GENERIC_SECRET;
static const uint8_t cktest_vs_data[] = "Data whose signature is given first";

struct cktest_vs_keys {
	CK_MECHANISM_TYPE mechanism;
	CK_OBJECT_HANDLE sign_key;
	CK_OBJECT_HANDLE verify_key;
	bool multipart;
	const char *name;
};

static CK_RV cktest_vs_gen_keypair(CK_SESSION_HANDLE session,
				   CK_MECHANISM_TYPE gen, uint8_t *params,
				   size_t params_len, CK_OBJECT_HANDLE *pub,
				   CK_OBJECT_HANDLE *priv)
{
	CK_MECHANISM mechanism = { gen, NULL, 0 };
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_EC_PARAMS, params, params_len },
		{ CKA_VERIFY, &cktest_vs_true, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_SIGN, &cktest_vs_true, sizeof(CK_BBOOL) },
	};

	return C_GenerateKeyPair(session, &mechanism, pub_tmpl,
				 ARRAY_SIZE(pub_tmpl), priv_tmpl,
				 ARRAY_SIZE(priv_tmpl), pub, priv);
}

static void cktest_vs_run(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			  struct cktest_vs_keys *k)
{
	CK_MECHANISM mechanism = { k->mechanism, NULL, 0 };
	uint8_t sig[512] = { };
	CK_ULONG sig_len = sizeof(sig);
	size_t half = sizeof(cktest_vs_data) / 2;

	Do_ADBG_BeginSubCase(c, "%s", k->name);

	if (!ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mechanism,
					     k->sign_key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Sign(session, (void *)cktest_vs_data,
					 sizeof(cktest_vs_data), sig,
					 &sig_len)))
		goto out;

	/* Single part */
	if (ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, &mechanism,
						       k->verify_key, sig,
						       sig_len)))
		ADBG_EXPECT_CK_OK(c, C_VerifySignature(session,
						       (void *)cktest_vs_data,
						       sizeof(cktest_vs_data)));

	/* The operation ended with C_VerifySignature() */
	ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED,
			      C_VerifySignature(session,
						(void *)cktest_vs_data,
						sizeof(cktest_vs_data)));

	/* Multiple parts */
	if (k->multipart &&
	    ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, &mechanism,
						       k->verify_key, sig,
						       sig_len)) &&
	    ADBG_EXPECT_CK_OK(c, C_VerifySignatureUpdate(session,
						(void *)cktest_vs_data,
						half)) &&
	    ADBG_EXPECT_CK_OK(c, C_VerifySignatureUpdate(session,
						(void *)(cktest_vs_data + half),
						sizeof(cktest_vs_data) - half)))
		ADBG_EXPECT_CK_OK(c, C_VerifySignatureFinal(session));

	/* A modified signature */
	sig[sig_len - 1] ^= 1;
	if (ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, &mechanism,
						       k->verify_key, sig,
						       sig_len)))
		ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				      C_VerifySignature(session,
						(void *)cktest_vs_data,
						sizeof(cktest_vs_data)));
	sig[sig_len - 1] ^= 1;

	/* No mixing with C_Verify*(): neither finds an operation of its own */
	if (ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, &mechanism,
						       k->verify_key, sig,
						       sig_len))) {
		ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED,
				      C_Verify(session, (void *)cktest_vs_data,
					       sizeof(cktest_vs_data), sig,
					       sig_len));
		/* Still active: verify, which ends it */
		ADBG_EXPECT_CK_OK(c, C_VerifySignature(session,
						(void *)cktest_vs_data,
						sizeof(cktest_vs_data)));
	}
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &mechanism,
					      k->verify_key))) {
		ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED,
				      C_VerifySignature(session,
						(void *)cktest_vs_data,
						sizeof(cktest_vs_data)));
		ADBG_EXPECT_CK_OK(c, C_Verify(session, (void *)cktest_vs_data,
					      sizeof(cktest_vs_data), sig,
					      sig_len));
	}

	/* A NULL mechanism terminates the operation */
	if (ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, &mechanism,
						       k->verify_key, sig,
						       sig_len)) &&
	    ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, NULL,
						       CK_INVALID_HANDLE,
						       NULL, 0)))
		ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED,
				      C_VerifySignatureFinal(session));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1039(ADBG_Case_t *c)
{
	static uint8_t hmac_key[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	CK_ATTRIBUTE hmac_tmpl[] = {
		{ CKA_CLASS, &cktest_vs_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_vs_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, hmac_key, sizeof(hmac_key) },
		{ CKA_SIGN, &cktest_vs_true, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &cktest_vs_true, sizeof(CK_BBOOL) },
	};
	struct cktest_vs_keys keys[] = {
		{ .mechanism = CKM_ECDSA_SHA256, .multipart = true,
		  .name = "ECDSA P-256 with SHA-256" },
		{ .mechanism = CKM_SHA256_HMAC, .multipart = true,
		  .name = "HMAC SHA-256" },
		{ .mechanism = CKM_EDDSA, .multipart = false,
		  .name = "Ed25519 (single part)" },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hmac = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "No active operation");
	ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED,
			      C_VerifySignature(session,
						(void *)cktest_vs_data,
						sizeof(cktest_vs_data)));
	ADBG_EXPECT_CK_RESULT(c, CKR_OPERATION_NOT_INITIALIZED,
			      C_VerifySignatureFinal(session));
	/* Terminating nothing is not an error */
	ADBG_EXPECT_CK_OK(c, C_VerifySignatureInit(session, NULL,
						   CK_INVALID_HANDLE, NULL,
						   0));
	Do_ADBG_EndSubCase(c, NULL);

	if (!ADBG_EXPECT_CK_OK(c, cktest_vs_gen_keypair(session,
						CKM_EC_KEY_PAIR_GEN,
						ecdsa_nist_p256,
						sizeof(ecdsa_nist_p256),
						&keys[0].verify_key,
						&keys[0].sign_key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, hmac_tmpl,
						 ARRAY_SIZE(hmac_tmpl), &hmac)) ||
	    !ADBG_EXPECT_CK_OK(c, cktest_vs_gen_keypair(session,
						CKM_EC_EDWARDS_KEY_PAIR_GEN,
						ed25519_params,
						sizeof(ed25519_params),
						&keys[2].verify_key,
						&keys[2].sign_key)))
		goto out_close_session;
	keys[1].sign_key = hmac;
	keys[1].verify_key = hmac;

	for (n = 0; n < ARRAY_SIZE(keys); n++)
		cktest_vs_run(c, session, keys + n);

out_close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1039, xtest_pkcs11_test_1039,
		 "PKCS11: C_VerifySignature*() (PKCS#11 v3.2)");

/*
 * A generic secret used with two HMAC mechanisms, a short one and one
 * longer than the TEE takes (hashed first): values from Python's hmac.
 */
static const uint8_t gen_hmac_msg[] =
	"The quick brown fox jumps over the lazy dog";
static const uint8_t gen_sha256_short[] = {
	0xf8, 0x7a, 0xd2, 0x56, 0x15, 0x1f, 0xc7, 0xb4,
	0xc5, 0xdf, 0xfa, 0x4a, 0xdb, 0x3e, 0xbe, 0x91,
	0x1a, 0x8e, 0xeb, 0x8a, 0x8e, 0xbd, 0xee, 0x3c,
	0x2a, 0x4a, 0x8e, 0x5f, 0x5e, 0xc0, 0x2c, 0x32,
};

static const uint8_t gen_sha512_short[] = {
	0x06, 0x23, 0xd5, 0x1f, 0x88, 0x27, 0x17, 0xef,
	0xa3, 0x60, 0xaa, 0x22, 0x17, 0xd0, 0xb5, 0x54,
	0xb5, 0x7e, 0xa0, 0x18, 0xeb, 0x51, 0x81, 0x78,
	0xb2, 0x30, 0x45, 0x94, 0x1a, 0x6a, 0xe2, 0x44,
	0x50, 0xaf, 0x5c, 0x98, 0x0f, 0x6e, 0xbc, 0xa9,
	0x4c, 0xa5, 0x31, 0x4a, 0x85, 0x90, 0x99, 0x1b,
	0x4e, 0xab, 0x6d, 0xaa, 0x3f, 0x0c, 0x10, 0x93,
	0x45, 0x43, 0x3f, 0x44, 0xee, 0x23, 0x4d, 0x00,
};

static const uint8_t gen_sha256_long[] = {
	0x84, 0x4b, 0x33, 0xb7, 0x33, 0x85, 0x7d, 0x1d,
	0x5a, 0x82, 0x57, 0x95, 0x9f, 0x88, 0x8f, 0x17,
	0xc7, 0x68, 0xa3, 0x11, 0xff, 0x0a, 0x1b, 0x60,
	0xd4, 0x35, 0xad, 0xa3, 0xfa, 0x1f, 0x9c, 0x1e,
};

static const uint8_t gen_sha512_long[] = {
	0x60, 0x8e, 0x35, 0xad, 0x25, 0x46, 0xb1, 0x0b,
	0xf9, 0x1e, 0x0e, 0xe8, 0xef, 0xd6, 0x15, 0x09,
	0x47, 0x5d, 0xb2, 0xca, 0xad, 0x25, 0xf6, 0xec,
	0x9c, 0x5b, 0x86, 0xc6, 0x32, 0x0e, 0xa5, 0x6d,
	0x44, 0xd8, 0x17, 0xc2, 0x6e, 0xdd, 0x9d, 0x65,
	0x6e, 0x44, 0x5c, 0xe0, 0xcb, 0xb9, 0xde, 0x17,
	0xc0, 0x81, 0x52, 0xf8, 0x30, 0xa7, 0x91, 0x76,
	0x8c, 0xe4, 0x17, 0x29, 0x4f, 0xb7, 0xd9, 0x22,
};


static CK_BBOOL cktest_gen_true = CK_TRUE;
static CK_OBJECT_CLASS cktest_gen_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_gen_generic = CKK_GENERIC_SECRET;

static void cktest_gen_hmac(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			    CK_OBJECT_HANDLE key, CK_MECHANISM_TYPE type,
			    const uint8_t *expected, size_t expected_len)
{
	CK_MECHANISM mech = { type, NULL, 0 };
	uint8_t out[64] = { };
	CK_ULONG len = sizeof(out);

	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Sign(session, (void *)gen_hmac_msg,
					sizeof(gen_hmac_msg) - 1, out, &len)))
		ADBG_EXPECT_BUFFER(c, expected, expected_len, out, len);
}

static void xtest_pkcs11_test_1040(ADBG_Case_t *c)
{
	static uint8_t value[200];
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_gen_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_gen_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, value, 0 },
		{ CKA_SIGN, &cktest_gen_true, sizeof(CK_BBOOL) },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "Generic secret of 32 bytes, SHA-256 then SHA-512 HMAC");
	for (n = 0; n < 32; n++)
		value[n] = n;
	tmpl[2].ulValueLen = 32;
	if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, tmpl,
						ARRAY_SIZE(tmpl), &key))) {
		cktest_gen_hmac(c, session, key, CKM_SHA256_HMAC,
				gen_sha256_short, sizeof(gen_sha256_short));
		cktest_gen_hmac(c, session, key, CKM_SHA512_HMAC,
				gen_sha512_short, sizeof(gen_sha512_short));
		cktest_gen_hmac(c, session, key, CKM_SHA256_HMAC,
				gen_sha256_short, sizeof(gen_sha256_short));
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Generic secret of 200 bytes, SHA-256 then SHA-512 HMAC");
	for (n = 0; n < sizeof(value); n++)
		value[n] = 3 * n + 1;
	tmpl[2].ulValueLen = sizeof(value);
	if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, tmpl,
						ARRAY_SIZE(tmpl), &key))) {
		cktest_gen_hmac(c, session, key, CKM_SHA256_HMAC,
				gen_sha256_long, sizeof(gen_sha256_long));
		cktest_gen_hmac(c, session, key, CKM_SHA512_HMAC,
				gen_sha512_long, sizeof(gen_sha512_long));
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1040, xtest_pkcs11_test_1040,
		 "PKCS11: generic secret with several HMAC mechanisms");
/*
 * SHA-3 digests and HMAC: values computed with Python 3.14 hashlib / hmac
 * (FIPS 202 SHA-3, RFC 2104 HMAC).
 */
static const uint8_t sha3_msg[] = "The quick brown fox jumps over the lazy dog";
static const uint8_t sha3_224_digest[] = {
	0xd1, 0x5d, 0xad, 0xce, 0xaa, 0x4d, 0x5d, 0x7b,
	0xb3, 0xb4, 0x8f, 0x44, 0x64, 0x21, 0xd5, 0x42,
	0xe0, 0x8a, 0xd8, 0x88, 0x73, 0x05, 0xe2, 0x8d,
	0x58, 0x33, 0x57, 0x95,
};

static const uint8_t sha3_224_hmac[] = {
	0xc0, 0x58, 0xb4, 0xac, 0xe7, 0xa2, 0x4b, 0x83,
	0x46, 0x0c, 0x1c, 0xb5, 0x9a, 0x43, 0xc7, 0x77,
	0xa2, 0xb9, 0x27, 0xb7, 0xff, 0xb4, 0xb9, 0x76,
	0xcc, 0x26, 0x37, 0x7e,
};

static const uint8_t sha3_256_digest[] = {
	0x69, 0x07, 0x0d, 0xda, 0x01, 0x97, 0x5c, 0x8c,
	0x12, 0x0c, 0x3a, 0xad, 0xa1, 0xb2, 0x82, 0x39,
	0x4e, 0x7f, 0x03, 0x2f, 0xa9, 0xcf, 0x32, 0xf4,
	0xcb, 0x22, 0x59, 0xa0, 0x89, 0x7d, 0xfc, 0x04,
};

static const uint8_t sha3_256_hmac[] = {
	0x14, 0x7d, 0x75, 0x80, 0xb7, 0x4b, 0xe7, 0x3a,
	0x6c, 0x11, 0x7f, 0x33, 0x20, 0x56, 0x8d, 0xdf,
	0x71, 0x83, 0x48, 0x93, 0xda, 0xaa, 0x46, 0x31,
	0x89, 0x4a, 0xde, 0x39, 0xca, 0x08, 0xe7, 0x09,
};

static const uint8_t sha3_384_digest[] = {
	0x70, 0x63, 0x46, 0x5e, 0x08, 0xa9, 0x3b, 0xce,
	0x31, 0xcd, 0x89, 0xd2, 0xe3, 0xca, 0x8f, 0x60,
	0x24, 0x98, 0x69, 0x6e, 0x25, 0x35, 0x92, 0xed,
	0x26, 0xf0, 0x7b, 0xf7, 0xe7, 0x03, 0xcf, 0x32,
	0x85, 0x81, 0xe1, 0x47, 0x1a, 0x7b, 0xa7, 0xab,
	0x11, 0x9b, 0x1a, 0x9e, 0xbd, 0xf8, 0xbe, 0x41,
};

static const uint8_t sha3_384_hmac[] = {
	0xe8, 0x42, 0x27, 0xce, 0x70, 0xf5, 0xf1, 0xa9,
	0xbf, 0x77, 0xc6, 0x4d, 0x32, 0x13, 0x13, 0x38,
	0xae, 0xcb, 0x94, 0x34, 0x22, 0x32, 0xd4, 0x30,
	0x81, 0xb9, 0xfe, 0x53, 0x5a, 0x7a, 0x61, 0x1d,
	0x05, 0xf7, 0x92, 0xd5, 0x95, 0xfd, 0x4d, 0xc5,
	0xd9, 0x68, 0x98, 0x14, 0x83, 0x64, 0x1e, 0x7a,
};

static const uint8_t sha3_512_digest[] = {
	0x01, 0xde, 0xdd, 0x5d, 0xe4, 0xef, 0x14, 0x64,
	0x24, 0x45, 0xba, 0x5f, 0x5b, 0x97, 0xc1, 0x5e,
	0x47, 0xb9, 0xad, 0x93, 0x13, 0x26, 0xe4, 0xb0,
	0x72, 0x7c, 0xd9, 0x4c, 0xef, 0xc4, 0x4f, 0xff,
	0x23, 0xf0, 0x7b, 0xf5, 0x43, 0x13, 0x99, 0x39,
	0xb4, 0x91, 0x28, 0xca, 0xf4, 0x36, 0xdc, 0x1b,
	0xde, 0xe5, 0x4f, 0xcb, 0x24, 0x02, 0x3a, 0x08,
	0xd9, 0x40, 0x3f, 0x9b, 0x4b, 0xf0, 0xd4, 0x50,
};

static const uint8_t sha3_512_hmac[] = {
	0xaa, 0xfc, 0x05, 0x84, 0x7f, 0x40, 0x3a, 0x0e,
	0xdc, 0x4d, 0x2f, 0x5c, 0x07, 0x86, 0xd7, 0x05,
	0x1a, 0xb0, 0xa9, 0x09, 0x99, 0x7f, 0x7b, 0xa7,
	0xcf, 0x58, 0x95, 0xc5, 0xd4, 0x62, 0xc7, 0xd5,
	0x8a, 0x22, 0x96, 0x4d, 0x0c, 0x08, 0x4a, 0xab,
	0xbc, 0xbb, 0x8b, 0xf7, 0x13, 0xe4, 0x65, 0x94,
	0xe6, 0x6d, 0xd4, 0x88, 0x54, 0x79, 0x51, 0x54,
	0xe9, 0xc4, 0xeb, 0xb6, 0xb9, 0x37, 0xa7, 0x0a,
};

/* HMAC-SHA3-256 with a 130-byte key, value i * 5 */
static const uint8_t sha3_256_hmac_long130[] = {
	0xe5, 0xe0, 0xdf, 0x12, 0x65, 0x29, 0xd6, 0x3a,
	0xaa, 0x76, 0x7e, 0x9b, 0x23, 0x91, 0xbd, 0x09,
	0xf4, 0xe4, 0x89, 0x76, 0xbb, 0x57, 0x34, 0x76,
	0xb4, 0xb7, 0x8e, 0xd0, 0xda, 0x1d, 0x6f, 0xbd,
};

static const uint8_t sha3_256_hmac_long140[] = {
	0xd4, 0xe2, 0x5f, 0x2f, 0x07, 0x28, 0xb1, 0x49,
	0xad, 0x7d, 0x4b, 0x67, 0xff, 0xf4, 0x5b, 0x6e,
	0xc3, 0xef, 0x1e, 0x46, 0xea, 0xaa, 0xf4, 0xa2,
	0xc3, 0x13, 0x84, 0x34, 0xcb, 0x89, 0xba, 0x1f,
};

static const uint8_t sha3_512_hmac_long140[] = {
	0x28, 0xe4, 0xdf, 0xc1, 0xc5, 0xeb, 0xde, 0x7a,
	0x70, 0x17, 0x37, 0xb8, 0x02, 0x39, 0x32, 0xc2,
	0xc1, 0xbe, 0x32, 0xb3, 0xdf, 0x81, 0x43, 0x3d,
	0x52, 0x02, 0x67, 0x65, 0x9b, 0x4b, 0xee, 0x61,
	0xed, 0xcf, 0xef, 0x77, 0x9f, 0x50, 0xe5, 0xb1,
	0xf5, 0xd2, 0x29, 0xdb, 0xd4, 0xd3, 0x36, 0x7f,
	0x9c, 0xec, 0x23, 0x35, 0xe7, 0xfb, 0x2d, 0xcd,
	0xc3, 0xc9, 0xc9, 0x66, 0x42, 0x6e, 0x84, 0xca,
};

static CK_BBOOL cktest_s3_true = CK_TRUE;
static CK_OBJECT_CLASS cktest_s3_secret = CKO_SECRET_KEY;

struct cktest_sha3 {
	unsigned int bits;
	CK_MECHANISM_TYPE digest;
	CK_MECHANISM_TYPE hmac;
	CK_MECHANISM_TYPE hmac_general;
	CK_KEY_TYPE key_type;
	const uint8_t *digest_val;
	const uint8_t *hmac_val;
	size_t len;
};

static CK_RV cktest_s3_key(CK_SESSION_HANDLE session, CK_KEY_TYPE *type,
			   const uint8_t *value, size_t len,
			   CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_s3_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, type, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)value, len },
		{ CKA_SIGN, &cktest_s3_true, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &cktest_s3_true, sizeof(CK_BBOOL) },
	};

	return C_CreateObject(session, tmpl, ARRAY_SIZE(tmpl), key);
}

static CK_RV cktest_s3_hmac(CK_SESSION_HANDLE session, CK_MECHANISM *mech,
			    CK_OBJECT_HANDLE key, uint8_t *out, CK_ULONG *len)
{
	CK_RV rv = C_SignInit(session, mech, key);

	if (!rv)
		rv = C_Sign(session, (void *)sha3_msg, sizeof(sha3_msg) - 1,
			    out, len);
	return rv;
}

static void cktest_s3_run(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			  CK_SLOT_ID slot, const struct cktest_sha3 *t)
{
	static uint8_t key_value[32];
	CK_MECHANISM digest = { t->digest, NULL, 0 };
	CK_MECHANISM hmac = { t->hmac, NULL, 0 };
	CK_ULONG general_len = 16;
	CK_MECHANISM general = {
		t->hmac_general, &general_len, sizeof(general_len),
	};
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_KEY_TYPE type = t->key_type;
	uint8_t out[64] = { };
	CK_ULONG len = 0;
	size_t n = 0;

	Do_ADBG_BeginSubCase(c, "SHA3-%u digest and HMAC", t->bits);

	for (n = 0; n < sizeof(key_value); n++)
		key_value[n] = n;

	if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, t->digest,
						     &info)) ||
	    !ADBG_EXPECT_TRUE(c, !!(info.flags & CKF_DIGEST)) ||
	    !ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, t->hmac, &info)) ||
	    !ADBG_EXPECT_TRUE(c, (info.flags & (CKF_SIGN | CKF_VERIFY)) ==
				 (CKF_SIGN | CKF_VERIFY)))
		goto out;

	/* Digest in one part and in two */
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DigestInit(session, &digest)) &&
	    ADBG_EXPECT_CK_OK(c, C_Digest(session, (void *)sha3_msg,
					  sizeof(sha3_msg) - 1, out, &len)))
		ADBG_EXPECT_BUFFER(c, t->digest_val, t->len, out, len);
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DigestInit(session, &digest)) &&
	    ADBG_EXPECT_CK_OK(c, C_DigestUpdate(session, (void *)sha3_msg,
						10)) &&
	    ADBG_EXPECT_CK_OK(c, C_DigestUpdate(session,
						(void *)(sha3_msg + 10),
						sizeof(sha3_msg) - 11)) &&
	    ADBG_EXPECT_CK_OK(c, C_DigestFinal(session, out, &len)))
		ADBG_EXPECT_BUFFER(c, t->digest_val, t->len, out, len);

	/* HMAC with a key of the matching type */
	if (!ADBG_EXPECT_CK_OK(c, cktest_s3_key(session, &type, key_value,
						sizeof(key_value), &key)))
		goto out;
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, cktest_s3_hmac(session, &hmac, key, out,
						&len)))
		ADBG_EXPECT_BUFFER(c, t->hmac_val, t->len, out, len);
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &hmac, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_SignUpdate(session, (void *)sha3_msg, 3)) &&
	    ADBG_EXPECT_CK_OK(c, C_SignUpdate(session, (void *)(sha3_msg + 3),
					      sizeof(sha3_msg) - 4)) &&
	    ADBG_EXPECT_CK_OK(c, C_SignFinal(session, out, &len)))
		ADBG_EXPECT_BUFFER(c, t->hmac_val, t->len, out, len);
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &hmac, key)))
		ADBG_EXPECT_CK_OK(c, C_Verify(session, (void *)sha3_msg,
					      sizeof(sha3_msg) - 1,
					      (void *)t->hmac_val, t->len));
	memcpy(out, t->hmac_val, t->len);
	out[0] ^= 1;
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &hmac, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				      C_Verify(session, (void *)sha3_msg,
					       sizeof(sha3_msg) - 1, out,
					       t->len));

	/* HMAC_GENERAL: the first 16 bytes */
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, cktest_s3_hmac(session, &general, key, out,
						&len)))
		ADBG_EXPECT_BUFFER(c, t->hmac_val, general_len, out, len);
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &general, key)))
		ADBG_EXPECT_CK_OK(c, C_Verify(session, (void *)sha3_msg,
					      sizeof(sha3_msg) - 1,
					      (void *)t->hmac_val,
					      general_len));
out:
	if (key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	Do_ADBG_EndSubCase(c, NULL);
}

static void cktest_s3_keys(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static uint8_t long_value[140];
	CK_MECHANISM hmac256 = { CKM_SHA3_256_HMAC, NULL, 0 };
	CK_MECHANISM hmac512 = { CKM_SHA3_512_HMAC, NULL, 0 };
	CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t key_value[32] = { };
	uint8_t out[64] = { };
	CK_ULONG len = 0;
	size_t n = 0;

	Do_ADBG_BeginSubCase(c, "SHA-3 HMAC with generic and long keys");

	/* A generic secret serves any HMAC */
	for (n = 0; n < sizeof(key_value); n++)
		key_value[n] = n;
	if (ADBG_EXPECT_CK_OK(c, cktest_s3_key(session, &generic, key_value,
					       sizeof(key_value), &key))) {
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, cktest_s3_hmac(session, &hmac256,
							key, out, &len)))
			ADBG_EXPECT_BUFFER(c, sha3_256_hmac,
					   sizeof(sha3_256_hmac), out, len);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}

	/*
	 * Longer than the TEE takes and than the block (136 / 72 bytes):
	 * hashed first, as HMAC does
	 */
	for (n = 0; n < sizeof(long_value); n++)
		long_value[n] = 7 * n;
	if (ADBG_EXPECT_CK_OK(c, cktest_s3_key(session, &generic, long_value,
					       sizeof(long_value), &key))) {
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, cktest_s3_hmac(session, &hmac256,
							key, out, &len)))
			ADBG_EXPECT_BUFFER(c, sha3_256_hmac_long140,
					   sizeof(sha3_256_hmac_long140), out,
					   len);
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, cktest_s3_hmac(session, &hmac512,
							key, out, &len)))
			ADBG_EXPECT_BUFFER(c, sha3_512_hmac_long140,
					   sizeof(sha3_512_hmac_long140), out,
					   len);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}

	/*
	 * Longer than 128 bytes, the largest HMAC-SHA3-256 key of GP v1.4,
	 * not longer than the block: used as it is, the TEE takes it
	 */
	for (n = 0; n < 130; n++)
		long_value[n] = 5 * n;
	if (ADBG_EXPECT_CK_OK(c, cktest_s3_key(session, &generic, long_value,
					       130, &key))) {
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, cktest_s3_hmac(session, &hmac256,
							key, out, &len)))
			ADBG_EXPECT_BUFFER(c, sha3_256_hmac_long130,
					   sizeof(sha3_256_hmac_long130), out,
					   len);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}

	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1041(ADBG_Case_t *c)
{
	static const struct cktest_sha3 tests[] = {
		{ 224, CKM_SHA3_224, CKM_SHA3_224_HMAC,
		  CKM_SHA3_224_HMAC_GENERAL, CKK_SHA3_224_HMAC,
		  sha3_224_digest, sha3_224_hmac, 28 },
		{ 256, CKM_SHA3_256, CKM_SHA3_256_HMAC,
		  CKM_SHA3_256_HMAC_GENERAL, CKK_SHA3_256_HMAC,
		  sha3_256_digest, sha3_256_hmac, 32 },
		{ 384, CKM_SHA3_384, CKM_SHA3_384_HMAC,
		  CKM_SHA3_384_HMAC_GENERAL, CKK_SHA3_384_HMAC,
		  sha3_384_digest, sha3_384_hmac, 48 },
		{ 512, CKM_SHA3_512, CKM_SHA3_512_HMAC,
		  CKM_SHA3_512_HMAC_GENERAL, CKK_SHA3_512_HMAC,
		  sha3_512_digest, sha3_512_hmac, 64 },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(tests); n++)
		cktest_s3_run(c, session, slot, tests + n);
	cktest_s3_keys(c, session);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1041, xtest_pkcs11_test_1041,
		 "PKCS11: SHA-3 digests and HMAC");

/*
 * AES-MAC (FIPS 113 CBC-MAC, zero padding to a positive number of
 * blocks): values from Python cryptography AES-CBC with a zero IV.
 */
static const uint8_t aes_mac_key128[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

static const uint8_t aes_mac_key256[] = {
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
};

static const uint8_t aes_mac_msg[] = {
	0x03, 0x0e, 0x19, 0x24, 0x2f, 0x3a, 0x45, 0x50,
	0x5b, 0x66, 0x71, 0x7c, 0x87, 0x92, 0x9d, 0xa8,
	0xb3, 0xbe, 0xc9, 0xd4, 0xdf, 0xea, 0xf5, 0x00,
	0x0b, 0x16, 0x21, 0x2c, 0x37, 0x42, 0x4d, 0x58,
	0x63,
};

static const uint8_t aes_mac_128_0[] = {
	0xc6, 0xa1, 0x3b, 0x37, 0x87, 0x8f, 0x5b, 0x82,
	0x6f, 0x4f, 0x81, 0x62, 0xa1, 0xc8, 0xd8, 0x79,
};

static const uint8_t aes_mac_128_15[] = {
	0xe2, 0x7f, 0x22, 0xce, 0xfa, 0xc1, 0x35, 0xc2,
	0x17, 0xde, 0xfb, 0x30, 0x94, 0x3f, 0x51, 0xe2,
};

static const uint8_t aes_mac_128_16[] = {
	0x16, 0x3e, 0x6f, 0x0a, 0xf5, 0x24, 0x14, 0x34,
	0xcf, 0xd1, 0xfa, 0x36, 0x20, 0x6e, 0xb3, 0x0c,
};

static const uint8_t aes_mac_128_33[] = {
	0xac, 0xdc, 0x25, 0x0a, 0x13, 0xba, 0xd3, 0xc3,
	0xaf, 0x10, 0x74, 0x00, 0xf3, 0xbe, 0xf6, 0x03,
};

static const uint8_t aes_mac_256_0[] = {
	0xf3, 0x47, 0x44, 0xeb, 0xcd, 0x33, 0x7f, 0x20,
	0x9c, 0x19, 0xe3, 0xac, 0x13, 0xd8, 0x2d, 0xec,
};

static const uint8_t aes_mac_256_15[] = {
	0x24, 0xa5, 0x56, 0xe2, 0xba, 0xe6, 0x9e, 0xe4,
	0x64, 0x57, 0xf7, 0x31, 0xd7, 0x05, 0xba, 0x1f,
};

static const uint8_t aes_mac_256_16[] = {
	0x0e, 0x35, 0xda, 0x45, 0xc4, 0xa4, 0xbc, 0x7d,
	0x37, 0x09, 0x79, 0x5e, 0x56, 0xc1, 0x6d, 0xe1,
};

static const uint8_t aes_mac_256_33[] = {
	0xfd, 0x76, 0x17, 0xfa, 0x3f, 0xaa, 0xf9, 0x3d,
	0x3c, 0x0c, 0x1f, 0x07, 0xe2, 0x0a, 0x3f, 0x18,
};


static CK_BBOOL cktest_am_true = CK_TRUE;
static CK_OBJECT_CLASS cktest_am_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_am_aes = CKK_AES;

struct cktest_aes_mac {
	size_t len;
	const uint8_t *mac;
};

static void cktest_aes_mac_key(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       const uint8_t *key_value, size_t key_len,
			       const struct cktest_aes_mac *v, size_t count)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_am_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_am_aes, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)key_value, key_len },
		{ CKA_SIGN, &cktest_am_true, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &cktest_am_true, sizeof(CK_BBOOL) },
	};
	CK_MECHANISM mac = { CKM_AES_MAC, NULL, 0 };
	CK_ULONG general_len = 12;
	CK_MECHANISM general = {
		CKM_AES_MAC_GENERAL, &general_len, sizeof(general_len),
	};
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t out[16] = { };
	CK_ULONG len = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, tmpl,
						 ARRAY_SIZE(tmpl), &key)))
		return;

	for (n = 0; n < count; n++) {
		/* One part: half a block */
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mac, key)) &&
		    ADBG_EXPECT_CK_OK(c, C_Sign(session, (void *)aes_mac_msg,
						v[n].len, out, &len)))
			ADBG_EXPECT_BUFFER(c, v[n].mac, 8, out, len);

		/* Two parts, the first one not of whole blocks */
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mac, key)) &&
		    ADBG_EXPECT_CK_OK(c, C_SignUpdate(session,
						      (void *)aes_mac_msg,
						      v[n].len / 2)) &&
		    ADBG_EXPECT_CK_OK(c, C_SignUpdate(session,
						(void *)(aes_mac_msg +
							 v[n].len / 2),
						v[n].len - v[n].len / 2)) &&
		    ADBG_EXPECT_CK_OK(c, C_SignFinal(session, out, &len)))
			ADBG_EXPECT_BUFFER(c, v[n].mac, 8, out, len);

		/* General length, with a size query first */
		len = 0;
		if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &general,
						    key)) &&
		    ADBG_EXPECT_CK_OK(c, C_Sign(session, (void *)aes_mac_msg,
						v[n].len, NULL, &len)) &&
		    ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, general_len)) {
			len = sizeof(out);
			if (ADBG_EXPECT_CK_OK(c,
				C_Sign(session, (void *)aes_mac_msg, v[n].len,
				       out, &len)))
				ADBG_EXPECT_BUFFER(c, v[n].mac, general_len,
						   out, len);
		}

		/* Verification */
		if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &mac, key)))
			ADBG_EXPECT_CK_OK(c, C_Verify(session,
						      (void *)aes_mac_msg,
						      v[n].len,
						      (void *)v[n].mac, 8));
		if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &general,
						      key)))
			ADBG_EXPECT_CK_OK(c, C_Verify(session,
						      (void *)aes_mac_msg,
						      v[n].len,
						      (void *)v[n].mac,
						      general_len));
	}

	/* A modified MAC, a MAC of the wrong length */
	memcpy(out, v[count - 1].mac, 8);
	out[7] ^= 1;
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &mac, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				      C_Verify(session, (void *)aes_mac_msg,
					       v[count - 1].len, out, 8));
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &mac, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_LEN_RANGE,
				      C_Verify(session, (void *)aes_mac_msg,
					       v[count - 1].len,
					       (void *)v[count - 1].mac, 16));

	/* More than a block is refused */
	general_len = 17;
	ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_LEN_RANGE,
			      C_SignInit(session, &general, key));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
}

static void xtest_pkcs11_test_1042(ADBG_Case_t *c)
{
	static const struct cktest_aes_mac v128[] = {
		{ 0, aes_mac_128_0 }, { 15, aes_mac_128_15 },
		{ 16, aes_mac_128_16 }, { 33, aes_mac_128_33 },
	};
	static const struct cktest_aes_mac v256[] = {
		{ 0, aes_mac_256_0 }, { 15, aes_mac_256_15 },
		{ 16, aes_mac_256_16 }, { 33, aes_mac_256_33 },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "AES-MAC with a 128-bit key");
	cktest_aes_mac_key(c, session, aes_mac_key128, sizeof(aes_mac_key128),
			   v128, ARRAY_SIZE(v128));
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "AES-MAC with a 256-bit key");
	cktest_aes_mac_key(c, session, aes_mac_key256, sizeof(aes_mac_key256),
			   v256, ARRAY_SIZE(v256));
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1042, xtest_pkcs11_test_1042,
		 "PKCS11: AES-MAC and general-length AES-MAC");

static const uint8_t cts_key[] = {
	0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
	0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
};
static const uint8_t cts_iv[16] = { 0x01 };
static CK_BBOOL cktest_cts_true = CK_TRUE;
static CK_OBJECT_CLASS cktest_cts_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_cts_aes = CKK_AES;

/* Two update steps, of first and len - first bytes, then the final step */
static CK_RV cktest_cipher_parts(CK_SESSION_HANDLE session, bool encrypt,
				 const uint8_t *in, size_t len, size_t first,
				 uint8_t *out, CK_ULONG *out_len)
{
	CK_ULONG part = 0;
	CK_ULONG done = 0;
	CK_RV rv = CKR_OK;

	part = *out_len;
	rv = encrypt ? C_EncryptUpdate(session, (void *)in, first, out, &part) :
		       C_DecryptUpdate(session, (void *)in, first, out, &part);
	if (rv)
		return rv;
	done = part;
	part = *out_len - done;
	rv = encrypt ? C_EncryptUpdate(session, (void *)(in + first),
				       len - first, out + done, &part) :
		       C_DecryptUpdate(session, (void *)(in + first),
				       len - first, out + done, &part);
	if (rv)
		return rv;
	done += part;
	part = *out_len - done;
	rv = encrypt ? C_EncryptFinal(session, out + done, &part) :
		       C_DecryptFinal(session, out + done, &part);
	*out_len = done + part;
	return rv;
}

static void xtest_pkcs11_test_1043(ADBG_Case_t *c)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_cts_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_cts_aes, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)cts_key, sizeof(cts_key) },
		{ CKA_ENCRYPT, &cktest_cts_true, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &cktest_cts_true, sizeof(CK_BBOOL) },
	};
	CK_MECHANISM mech = {
		CKM_AES_CTS, (void *)cts_iv, sizeof(cts_iv),
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	uint8_t pt[40] = { };
	uint8_t ct[64] = { };
	uint8_t out[64] = { };
	CK_ULONG ct_len = 0;
	CK_ULONG len = 0;
	size_t n = 0;

	for (n = 0; n < sizeof(pt); n++)
		pt[n] = n * 7 + 3;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, tmpl,
						 ARRAY_SIZE(tmpl), &key)))
		goto out_close_session;

	Do_ADBG_BeginSubCase(c, "AES-CTS in parts shorter than a block");
	/* 21 bytes in one part, then in parts of 8 and 13 */
	ct_len = sizeof(ct);
	if (!ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Encrypt(session, pt, 21, ct, &ct_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, ct_len, ==, 21))
		goto out_subcase;
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, cktest_cipher_parts(session, true, pt, 21,
						     8, out, &len)))
		ADBG_EXPECT_BUFFER(c, ct, ct_len, out, len);
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, cktest_cipher_parts(session, false, ct, 21,
						     8, out, &len)))
		ADBG_EXPECT_BUFFER(c, pt, 21, out, len);

	/* Less than a block in all: refused at the final step */
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      cktest_cipher_parts(session, true, pt,
							  15, 7, out, &len));
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
				      cktest_cipher_parts(session, false, ct,
							  15, 7, out, &len));
out_subcase:
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out_close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1043, xtest_pkcs11_test_1043,
		 "PKCS11: AES-CTS in parts");

/* AES-XTS (NIST SP 800-38E): values from Python cryptography XTS mode */
static const uint8_t xts_key32[] = {
	0x01, 0x06, 0x0b, 0x10, 0x15, 0x1a, 0x1f, 0x24,
	0x29, 0x2e, 0x33, 0x38, 0x3d, 0x42, 0x47, 0x4c,
	0x51, 0x56, 0x5b, 0x60, 0x65, 0x6a, 0x6f, 0x74,
	0x79, 0x7e, 0x83, 0x88, 0x8d, 0x92, 0x97, 0x9c,
};

static const uint8_t xts_key64[] = {
	0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34,
	0x3b, 0x42, 0x49, 0x50, 0x57, 0x5e, 0x65, 0x6c,
	0x73, 0x7a, 0x81, 0x88, 0x8f, 0x96, 0x9d, 0xa4,
	0xab, 0xb2, 0xb9, 0xc0, 0xc7, 0xce, 0xd5, 0xdc,
	0xe3, 0xea, 0xf1, 0xf8, 0xff, 0x06, 0x0d, 0x14,
	0x1b, 0x22, 0x29, 0x30, 0x37, 0x3e, 0x45, 0x4c,
	0x53, 0x5a, 0x61, 0x68, 0x6f, 0x76, 0x7d, 0x84,
	0x8b, 0x92, 0x99, 0xa0, 0xa7, 0xae, 0xb5, 0xbc,
};

static const uint8_t xts_tweak[] = {
	0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
	0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
};

static const uint8_t xts_pt[] = {
	0x07, 0x14, 0x21, 0x2e, 0x3b, 0x48, 0x55, 0x62,
	0x6f, 0x7c, 0x89, 0x96, 0xa3, 0xb0, 0xbd, 0xca,
	0xd7, 0xe4, 0xf1, 0xfe, 0x0b, 0x18, 0x25, 0x32,
	0x3f, 0x4c, 0x59, 0x66, 0x73, 0x80, 0x8d, 0x9a,
	0xa7, 0xb4, 0xc1, 0xce, 0xdb, 0xe8, 0xf5, 0x02,
	0x0f, 0x1c, 0x29, 0x36, 0x43, 0x50, 0x5d, 0x6a,
	0x77, 0x84, 0x91, 0x9e, 0xab, 0xb8, 0xc5, 0xd2,
	0xdf, 0xec, 0xf9, 0x06, 0x13, 0x20, 0x2d, 0x3a,
	0x47, 0x54, 0x61, 0x6e, 0x7b, 0x88, 0x95, 0xa2,
	0xaf, 0xbc, 0xc9, 0xd6, 0xe3, 0xf0, 0xfd, 0x0a,
	0x17, 0x24, 0x31, 0x3e, 0x4b, 0x58, 0x65, 0x72,
	0x7f, 0x8c, 0x99, 0xa6, 0xb3, 0xc0, 0xcd, 0xda,
	0xe7, 0xf4, 0x01, 0x0e,
};

static const uint8_t xts_ct32_16[] = {
	0xe1, 0x3b, 0x85, 0x28, 0x21, 0xb6, 0xb4, 0xb7,
	0x3d, 0x64, 0xfb, 0x0a, 0x88, 0x9d, 0x22, 0x54,
};

static const uint8_t xts_ct32_32[] = {
	0xe1, 0x3b, 0x85, 0x28, 0x21, 0xb6, 0xb4, 0xb7,
	0x3d, 0x64, 0xfb, 0x0a, 0x88, 0x9d, 0x22, 0x54,
	0x0e, 0x57, 0x36, 0xf5, 0xb8, 0x9b, 0x28, 0xe7,
	0x31, 0xd1, 0x3d, 0x64, 0x01, 0x00, 0x43, 0x5e,
};

static const uint8_t xts_ct32_37[] = {
	0xe1, 0x3b, 0x85, 0x28, 0x21, 0xb6, 0xb4, 0xb7,
	0x3d, 0x64, 0xfb, 0x0a, 0x88, 0x9d, 0x22, 0x54,
	0x68, 0x03, 0x0f, 0xfa, 0x3e, 0x36, 0x67, 0xdb,
	0x83, 0x05, 0xad, 0xae, 0xaf, 0x4e, 0x11, 0xac,
	0x0e, 0x57, 0x36, 0xf5, 0xb8,
};

static const uint8_t xts_ct32_100[] = {
	0xe1, 0x3b, 0x85, 0x28, 0x21, 0xb6, 0xb4, 0xb7,
	0x3d, 0x64, 0xfb, 0x0a, 0x88, 0x9d, 0x22, 0x54,
	0x0e, 0x57, 0x36, 0xf5, 0xb8, 0x9b, 0x28, 0xe7,
	0x31, 0xd1, 0x3d, 0x64, 0x01, 0x00, 0x43, 0x5e,
	0x5b, 0x72, 0xe1, 0x53, 0x1a, 0x72, 0x28, 0x1c,
	0xf2, 0x43, 0x64, 0xd3, 0xb3, 0xa0, 0xe1, 0x0f,
	0xe7, 0x30, 0xe2, 0xa9, 0x89, 0x2a, 0x65, 0x8b,
	0x1f, 0x03, 0x90, 0x38, 0xb1, 0x1c, 0xca, 0x46,
	0xba, 0x27, 0x38, 0x52, 0x06, 0x04, 0x8c, 0x39,
	0xc8, 0x43, 0x58, 0x2b, 0xd4, 0xb4, 0x53, 0xa2,
	0x9e, 0xef, 0xa7, 0xe0, 0x84, 0xd7, 0xd5, 0xf0,
	0x25, 0x7e, 0xad, 0xa2, 0x5c, 0xa8, 0x24, 0xf2,
	0xea, 0x2a, 0xa9, 0x52,
};

static const uint8_t xts_ct64_16[] = {
	0x30, 0xad, 0x71, 0xbc, 0x68, 0x51, 0x62, 0x9d,
	0xd7, 0x9c, 0xdb, 0xc1, 0x41, 0x45, 0x7b, 0x3a,
};

static const uint8_t xts_ct64_32[] = {
	0x30, 0xad, 0x71, 0xbc, 0x68, 0x51, 0x62, 0x9d,
	0xd7, 0x9c, 0xdb, 0xc1, 0x41, 0x45, 0x7b, 0x3a,
	0xb5, 0xbe, 0xcb, 0xba, 0x23, 0x22, 0x89, 0x1a,
	0xec, 0xfc, 0x21, 0x0f, 0x87, 0x1f, 0x33, 0xc2,
};

static const uint8_t xts_ct64_37[] = {
	0x30, 0xad, 0x71, 0xbc, 0x68, 0x51, 0x62, 0x9d,
	0xd7, 0x9c, 0xdb, 0xc1, 0x41, 0x45, 0x7b, 0x3a,
	0xa4, 0x6d, 0x14, 0x9c, 0xad, 0x26, 0xdf, 0xe5,
	0x50, 0x9b, 0x60, 0xc2, 0x73, 0xd7, 0x77, 0x05,
	0xb5, 0xbe, 0xcb, 0xba, 0x23,
};

static const uint8_t xts_ct64_100[] = {
	0x30, 0xad, 0x71, 0xbc, 0x68, 0x51, 0x62, 0x9d,
	0xd7, 0x9c, 0xdb, 0xc1, 0x41, 0x45, 0x7b, 0x3a,
	0xb5, 0xbe, 0xcb, 0xba, 0x23, 0x22, 0x89, 0x1a,
	0xec, 0xfc, 0x21, 0x0f, 0x87, 0x1f, 0x33, 0xc2,
	0x75, 0x2f, 0x59, 0xaf, 0xc2, 0x49, 0x9b, 0x38,
	0x1e, 0x5d, 0xeb, 0x7f, 0x6e, 0x8d, 0x15, 0xef,
	0x9b, 0x3a, 0x5d, 0xbe, 0xf3, 0x48, 0x93, 0x24,
	0x6c, 0x46, 0x6a, 0x6c, 0x00, 0x2f, 0x20, 0x39,
	0xa1, 0xdd, 0x91, 0x36, 0x72, 0x26, 0x72, 0x62,
	0xa5, 0xb6, 0x71, 0x2d, 0xfe, 0x1c, 0xd6, 0x05,
	0x07, 0xd0, 0x6f, 0x26, 0xfe, 0x8a, 0x33, 0x0d,
	0x58, 0x43, 0x63, 0x4c, 0xe2, 0xe6, 0x4e, 0xd7,
	0xb5, 0x03, 0x17, 0x30,
};


static CK_BBOOL cktest_xts_true = CK_TRUE;
static CK_OBJECT_CLASS cktest_xts_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_xts_type = CKK_AES_XTS;

struct cktest_xts {
	size_t len;
	const uint8_t *ct;
};

static void cktest_xts_key(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			   const uint8_t *value, size_t value_len,
			   const struct cktest_xts *v, size_t count)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_xts_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_xts_type, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)value, value_len },
		{ CKA_ENCRYPT, &cktest_xts_true, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &cktest_xts_true, sizeof(CK_BBOOL) },
	};
	CK_MECHANISM mech = {
		CKM_AES_XTS, (void *)xts_tweak, sizeof(xts_tweak),
	};
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t out[128] = { };
	CK_ULONG len = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, tmpl,
						 ARRAY_SIZE(tmpl), &key)))
		return;

	for (n = 0; n < count; n++) {
		/* One part */
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech,
						       key)) &&
		    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)xts_pt,
						   v[n].len, out, &len)))
			ADBG_EXPECT_BUFFER(c, v[n].ct, v[n].len, out, len);

		/* Two parts and the final step, both ways */
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech,
						       key)) &&
		    ADBG_EXPECT_CK_OK(c, cktest_cipher_parts(session, true,
							     xts_pt, v[n].len,
							     v[n].len / 2, out,
							     &len)))
			ADBG_EXPECT_BUFFER(c, v[n].ct, v[n].len, out, len);
		len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech,
						       key)) &&
		    ADBG_EXPECT_CK_OK(c, cktest_cipher_parts(session, false,
							     v[n].ct, v[n].len,
							     v[n].len / 2, out,
							     &len)))
			ADBG_EXPECT_BUFFER(c, xts_pt, v[n].len, out, len);
	}

	/* Less than a block, a tweak that is not a block */
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      C_Encrypt(session, (void *)xts_pt, 15,
						out, &len));
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      cktest_cipher_parts(session, true, xts_pt,
							  15, 7, out, &len));
	mech.ulParameterLen = 8;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
}

static void cktest_xts_generate(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_MECHANISM gen = { CKM_AES_XTS_KEY_GEN, NULL, 0 };
	CK_MECHANISM mech = {
		CKM_AES_XTS, (void *)xts_tweak, sizeof(xts_tweak),
	};
	CK_ULONG value_len = 0;
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
		{ CKA_ENCRYPT, &cktest_xts_true, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &cktest_xts_true, sizeof(CK_BBOOL) },
	};
	static const CK_ULONG sizes[] = { 32, 64 };
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_KEY_TYPE type = 0;
	CK_ATTRIBUTE get_type = { CKA_KEY_TYPE, &type, sizeof(type) };
	uint8_t ct[64] = { };
	uint8_t pt[64] = { };
	CK_ULONG len = 0;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(sizes); n++) {
		value_len = sizes[n];
		if (!ADBG_EXPECT_CK_OK(c, C_GenerateKey(session, &gen, tmpl,
							ARRAY_SIZE(tmpl),
							&key)))
			continue;
		if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, key,
							     &get_type, 1)))
			ADBG_EXPECT_COMPARE_UNSIGNED(c, type, ==,
						     CKK_AES_XTS);
		len = sizeof(ct);
		if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech,
						       key)) &&
		    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)xts_pt,
						   40, ct, &len))) {
			len = sizeof(pt);
			if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech,
							       key)) &&
			    ADBG_EXPECT_CK_OK(c, C_Decrypt(session, ct, 40, pt,
							   &len)))
				ADBG_EXPECT_BUFFER(c, xts_pt, 40, pt, len);
		}
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}

	/* Not two AES-128 or two AES-256 keys */
	value_len = 48;
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_SIZE_RANGE,
			      C_GenerateKey(session, &gen, tmpl,
					    ARRAY_SIZE(tmpl), &key));
}

static void xtest_pkcs11_test_1044(ADBG_Case_t *c)
{
	static const struct cktest_xts v32[] = {
		{ 16, xts_ct32_16 }, { 32, xts_ct32_32 },
		{ 37, xts_ct32_37 }, { 100, xts_ct32_100 },
	};
	static const struct cktest_xts v64[] = {
		{ 16, xts_ct64_16 }, { 32, xts_ct64_32 },
		{ 37, xts_ct64_37 }, { 100, xts_ct64_100 },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "AES-XTS with two AES-128 keys");
	cktest_xts_key(c, session, xts_key32, sizeof(xts_key32), v32,
		       ARRAY_SIZE(v32));
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "AES-XTS with two AES-256 keys");
	cktest_xts_key(c, session, xts_key64, sizeof(xts_key64), v64,
		       ARRAY_SIZE(v64));
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "AES-XTS key generation");
	cktest_xts_generate(c, session);
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1044, xtest_pkcs11_test_1044,
		 "PKCS11: AES-XTS");

/* AES-CCM (RFC 3610): values from Python cryptography's AESCCM */
static const uint8_t ccm_key128[] = {
	0x05, 0x10, 0x1b, 0x26, 0x31, 0x3c, 0x47, 0x52,
	0x5d, 0x68, 0x73, 0x7e, 0x89, 0x94, 0x9f, 0xaa,
};

static const uint8_t ccm_key256[] = {
	0x09, 0x0c, 0x0f, 0x12, 0x15, 0x18, 0x1b, 0x1e,
	0x21, 0x24, 0x27, 0x2a, 0x2d, 0x30, 0x33, 0x36,
	0x39, 0x3c, 0x3f, 0x42, 0x45, 0x48, 0x4b, 0x4e,
	0x51, 0x54, 0x57, 0x5a, 0x5d, 0x60, 0x63, 0x66,
};

static const uint8_t ccm_nonce13[] = {
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3a, 0x3b, 0x3c,
};

static const uint8_t ccm_nonce7[] = {
	0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56,
};

static const uint8_t ccm_aad[] = {
	0x00, 0x05, 0x0a, 0x0f, 0x14, 0x19, 0x1e, 0x23,
	0x28, 0x2d, 0x32, 0x37, 0x3c, 0x41, 0x46, 0x4b,
	0x50, 0x55, 0x5a, 0x5f,
};

static const uint8_t ccm_pt[] = {
	0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
	0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0x00,
	0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10,
	0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98,
};

static const uint8_t ccm_ct_a[] = {
	0x36, 0xdc, 0xf2, 0xa9, 0x6d, 0x51, 0x37, 0x16,
	0xc5, 0xc2, 0x43, 0xab, 0x1a, 0xb3, 0x31, 0x30,
	0x28, 0xe3, 0x15, 0x3e, 0x02, 0x09, 0xb0, 0x91,
	0xf6, 0xa8, 0xc4, 0x1c, 0xcd, 0xeb, 0xe6, 0x8c,
	0xbb, 0x0a, 0x99, 0x80, 0xeb, 0x45, 0x87, 0x8d,
	0x72, 0x8f, 0xd2, 0xfe, 0xe3, 0xaf, 0xd7, 0x52,
	0x8e, 0x09, 0xec, 0xb7, 0xff, 0x62, 0x19, 0x45,
};

static const uint8_t ccm_ct_b[] = {
	0x12, 0x6d, 0x62, 0xf9, 0x20, 0x49, 0x0b, 0x7d,
	0xd1, 0x56, 0xde, 0x22, 0x81, 0xca, 0x42, 0xa0,
	0xa7, 0xba, 0xdd, 0xdd, 0xc0, 0xff, 0x29, 0xcd,
	0xf1, 0xed, 0x23, 0x57, 0x5e, 0x61, 0x70, 0x60,
	0xfc, 0xd9, 0x2b, 0x9b, 0x9f, 0xa0, 0x5b, 0x6a,
	0x48,
};

static const uint8_t ccm_ct_c[] = {
	0x7e, 0x8e, 0x81, 0xe8,
};


static CK_BBOOL cktest_ccm_true = CK_TRUE;
static CK_OBJECT_CLASS cktest_ccm_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_ccm_aes = CKK_AES;

struct cktest_ccm {
	const char *name;
	const uint8_t *key;
	size_t key_len;
	const uint8_t *nonce;
	size_t nonce_len;
	const uint8_t *aad;
	size_t aad_len;
	size_t pt_len;
	const uint8_t *ct;
	size_t mac_len;
};

static void cktest_ccm_case(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			    const struct cktest_ccm *v)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_ccm_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_ccm_aes, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)v->key, v->key_len },
		{ CKA_ENCRYPT, &cktest_ccm_true, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &cktest_ccm_true, sizeof(CK_BBOOL) },
	};
	CK_CCM_PARAMS params = {
		.ulDataLen = v->pt_len,
		.pNonce = (CK_BYTE_PTR)v->nonce,
		.ulNonceLen = v->nonce_len,
		.pAAD = (CK_BYTE_PTR)v->aad,
		.ulAADLen = v->aad_len,
		.ulMACLen = v->mac_len,
	};
	CK_MECHANISM mech = { CKM_AES_CCM, &params, sizeof(params) };
	size_t ct_len = v->pt_len + v->mac_len;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t more[sizeof(ccm_pt) + 1] = { };
	uint8_t bad[64] = { };
	uint8_t out[64] = { };
	CK_ULONG len = 0;

	Do_ADBG_BeginSubCase(c, "%s", v->name);
	memcpy(more, ccm_pt, sizeof(ccm_pt));

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, tmpl,
						 ARRAY_SIZE(tmpl), &key)))
		goto out;

	/* One part, after a size query */
	len = 0;
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)ccm_pt,
					   v->pt_len, NULL, &len)) &&
	    ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, ct_len) &&
	    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, (void *)ccm_pt,
					   v->pt_len, out, &len)))
		ADBG_EXPECT_BUFFER(c, v->ct, ct_len, out, len);

	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, C_Decrypt(session, (void *)v->ct, ct_len,
					   out, &len)))
		ADBG_EXPECT_BUFFER(c, ccm_pt, v->pt_len, out, len);

	/* Two parts and the final step, both ways */
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, cktest_cipher_parts(session, true, ccm_pt,
						     v->pt_len, v->pt_len / 2,
						     out, &len)))
		ADBG_EXPECT_BUFFER(c, v->ct, ct_len, out, len);

	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)) &&
	    ADBG_EXPECT_CK_OK(c, cktest_cipher_parts(session, false, v->ct,
						     ct_len, ct_len / 2, out,
						     &len)))
		ADBG_EXPECT_BUFFER(c, ccm_pt, v->pt_len, out, len);

	/* A changed MAC */
	memcpy(bad, v->ct, ct_len);
	bad[ct_len - 1] ^= 1;
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
				      C_Decrypt(session, bad, ct_len, out,
						&len));

	/* Not the announced data length: one byte less, one byte more */
	len = sizeof(out);
	if (v->pt_len &&
	    ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      C_Encrypt(session, (void *)ccm_pt,
						v->pt_len - 1, out, &len));
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      C_Encrypt(session, more, v->pt_len + 1,
						out, &len));
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
				      C_Decrypt(session, (void *)v->ct,
						ct_len - 1, out, &len));
	len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)))
		ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
				      cktest_cipher_parts(session, false, bad,
							  ct_len + 1, 1, out,
							  &len));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void cktest_ccm_params(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_ccm_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_ccm_aes, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE, (void *)ccm_key128, sizeof(ccm_key128) },
		{ CKA_ENCRYPT, &cktest_ccm_true, sizeof(CK_BBOOL) },
	};
	CK_CCM_PARAMS params = { };
	CK_MECHANISM mech = { CKM_AES_CCM, &params, sizeof(params) };
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;
	CK_SESSION_INFO sinfo = { };

	Do_ADBG_BeginSubCase(c, "AES-CCM parameters");

	if (ADBG_EXPECT_CK_OK(c, C_GetSessionInfo(session, &sinfo))) {
		slot = sinfo.slotID;
		if (ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_AES_CCM,
							    &info))) {
			ADBG_EXPECT_TRUE(c, !!(info.flags & CKF_ENCRYPT));
			ADBG_EXPECT_TRUE(c, !!(info.flags & CKF_DECRYPT));
			ADBG_EXPECT_TRUE(c, !(info.flags & CKF_WRAP));
		}
	}

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, tmpl,
						 ARRAY_SIZE(tmpl), &key)))
		goto out;

	params.ulDataLen = 16;
	params.pNonce = (CK_BYTE_PTR)ccm_nonce13;
	params.ulMACLen = 16;

	/* Nonce of 6 and 14 bytes */
	params.ulNonceLen = 6;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));
	params.ulNonceLen = 14;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));

	/* MAC of 5, 2 and 18 bytes */
	params.ulNonceLen = 13;
	params.ulMACLen = 5;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));
	params.ulMACLen = 2;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));
	params.ulMACLen = 18;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));

	/* 2^16 bytes do not fit the 2 bytes a 13-byte nonce leaves */
	params.ulMACLen = 16;
	params.ulDataLen = 0x10000;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &mech, key));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1045(ADBG_Case_t *c)
{
	static const struct cktest_ccm v[] = {
		{
			.name = "AES-128-CCM, 13-byte nonce, AAD, 16-byte MAC",
			.key = ccm_key128, .key_len = sizeof(ccm_key128),
			.nonce = ccm_nonce13, .nonce_len = sizeof(ccm_nonce13),
			.aad = ccm_aad, .aad_len = sizeof(ccm_aad),
			.pt_len = 40, .ct = ccm_ct_a, .mac_len = 16,
		},
		{
			.name = "AES-256-CCM, 7-byte nonce, no AAD, 8-byte MAC",
			.key = ccm_key256, .key_len = sizeof(ccm_key256),
			.nonce = ccm_nonce7, .nonce_len = sizeof(ccm_nonce7),
			.pt_len = 33, .ct = ccm_ct_b, .mac_len = 8,
		},
		{
			.name = "AES-128-CCM, no data, 4-byte MAC",
			.key = ccm_key128, .key_len = sizeof(ccm_key128),
			.nonce = ccm_nonce13, .nonce_len = sizeof(ccm_nonce13),
			.aad = ccm_aad, .aad_len = sizeof(ccm_aad),
			.pt_len = 0, .ct = ccm_ct_c, .mac_len = 4,
		},
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(v); n++)
		cktest_ccm_case(c, session, v + n);

	cktest_ccm_params(c, session);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1045, xtest_pkcs11_test_1045,
		 "PKCS11: AES-CCM");

/*
 * PKCS #5 PBKDF2: RFC 6070 values for HMAC-SHA-1, the others computed with
 * Python 3.14 hashlib.pbkdf2_hmac()
 */
static uint8_t pbkdf2_password[] = "password";
static uint8_t pbkdf2_salt[] = "salt";
static uint8_t pbkdf2_password_long[] = "passwordPASSWORDpassword";
static uint8_t pbkdf2_salt_long[] = "saltSALTsaltSALTsaltSALTsaltSALTsalt";
static uint8_t pbkdf2_password_nul[] = { 'p', 'a', 's', 's', 0, 'w', 'o', 'r',
					 'd' };
static uint8_t pbkdf2_salt_nul[] = { 's', 'a', 0, 'l', 't' };

static const uint8_t pbkdf2_sha1_c1[] = {
	0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9,
	0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6,
};

static const uint8_t pbkdf2_sha1_c2[] = {
	0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e,
	0xd9, 0x2a, 0xce, 0x1d, 0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57,
};

static const uint8_t pbkdf2_sha1_c4096[] = {
	0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad,
	0x49, 0xd9, 0x26, 0xf7, 0x21, 0xd0, 0x65, 0xa4, 0x29, 0xc1,
};

static const uint8_t pbkdf2_sha1_long[] = {
	0x3d, 0x2e, 0xec, 0x4f, 0xe4, 0x1c, 0x84, 0x9b, 0x80, 0xc8,
	0xd8, 0x36, 0x62, 0xc0, 0xe4, 0x4a, 0x8b, 0x29, 0x1a, 0x96,
	0x4c, 0xf2, 0xf0, 0x70, 0x38,
};

static const uint8_t pbkdf2_sha1_nul[] = {
	0x56, 0xfa, 0x6a, 0xa7, 0x55, 0x48, 0x09, 0x9d,
	0xcc, 0x37, 0xd7, 0xf0, 0x34, 0x25, 0xe0, 0xc3,
};

static const uint8_t pbkdf2_sha224[] = {
	0xd3, 0xbc, 0xf3, 0x20, 0xfd, 0x91, 0x89, 0x08, 0xea, 0xfc,
	0xaa, 0x46, 0x0f, 0xaf, 0x40, 0xe2, 0x01, 0xf6, 0x50, 0x8d,
	0x4e, 0x6f, 0x3d, 0x9c, 0x1c, 0x0a, 0xbd, 0x30,
};

static const uint8_t pbkdf2_sha256[] = {
	0x63, 0x2c, 0x28, 0x12, 0xe4, 0x6d, 0x46, 0x04,
	0x10, 0x2b, 0xa7, 0x61, 0x8e, 0x9d, 0x6d, 0x7d,
	0x2f, 0x81, 0x28, 0xf6, 0x26, 0x6b, 0x4a, 0x03,
	0x26, 0x4d, 0x2a, 0x04, 0x60, 0xb7, 0xdc, 0xb3,
};

static const uint8_t pbkdf2_sha384[] = {
	0x3b, 0xd3, 0x7e, 0x22, 0x36, 0x94, 0x1d, 0x4a,
	0x77, 0xb1, 0xb5, 0xb7, 0x14, 0xc6, 0xf9, 0x13,
	0xfa, 0xbb, 0x6b, 0x08, 0x41, 0xa6, 0xd7, 0xd8,
	0x65, 0x6b, 0x99, 0xd6, 0x11, 0xe9, 0x00, 0xfe,
	0x06, 0xed, 0xb9, 0x3b, 0x5b, 0x80, 0x9e, 0xfa,
	0xa9, 0x67, 0x8b, 0x63, 0x5c, 0xe5, 0x13, 0xe0,
};

static const uint8_t pbkdf2_sha512[] = {
	0xaf, 0xe6, 0xc5, 0x53, 0x07, 0x85, 0xb6, 0xcc,
	0x6b, 0x1c, 0x64, 0x53, 0x38, 0x47, 0x31, 0xbd,
	0x5e, 0xe4, 0x32, 0xee, 0x54, 0x9f, 0xd4, 0x2f,
	0xb6, 0x69, 0x57, 0x79, 0xad, 0x8a, 0x1c, 0x5b,
	0xf5, 0x9d, 0xe6, 0x9c, 0x48, 0xf7, 0x74, 0xef,
	0xc4, 0x00, 0x7d, 0x52, 0x98, 0xf9, 0x03, 0x3c,
	0x02, 0x41, 0xd5, 0xab, 0x69, 0x30, 0x5e, 0x7b,
	0x64, 0xec, 0xee, 0xb8, 0xd8, 0x34, 0xcf, 0xec,
};

static const uint8_t pbkdf2_sha256_no_password[] = {
	0x94, 0xfb, 0x56, 0xaf, 0x3e, 0xa2, 0x2e, 0x5d,
	0x3e, 0xd1, 0xb0, 0x54, 0x08, 0x5b, 0x13, 0x6c,
	0xa3, 0x01, 0xb7, 0x5d, 0x8b, 0x40, 0x6c, 0x80,
	0x2c, 0x48, 0x94, 0x79, 0xf2, 0x73, 0x87, 0xc6,
};

static const uint8_t pbkdf2_sha256_no_salt[] = {
	0x26, 0x93, 0x96, 0x81, 0xd1, 0x99, 0x95, 0xa2,
	0xce, 0xfb, 0x7b, 0x90, 0xd1, 0x3e, 0x13, 0x43,
	0xf0, 0x9b, 0x30, 0xf0, 0xab, 0xbd, 0x07, 0x41,
	0x6a, 0x23, 0xb9, 0xbc, 0x3c, 0x5b, 0x35, 0x36,
};

struct cktest_pbkdf2 {
	const char *name;
	CK_ULONG prf;
	uint8_t *password;
	size_t password_len;
	uint8_t *salt;
	size_t salt_len;
	CK_ULONG iterations;
	const uint8_t *dk;
	size_t dk_len;
};

static CK_BBOOL cktest_pbkdf2_true = CK_TRUE;
static CK_BBOOL cktest_pbkdf2_false = CK_FALSE;
static CK_OBJECT_CLASS cktest_pbkdf2_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_pbkdf2_generic = CKK_GENERIC_SECRET;

static void cktest_pbkdf2_params_init(CK_PKCS5_PBKD2_PARAMS2 *params,
				      const struct cktest_pbkdf2 *v)
{
	params->saltSource = CKZ_SALT_SPECIFIED;
	params->pSaltSourceData = v->salt;
	params->ulSaltSourceDataLen = v->salt_len;
	params->iterations = v->iterations;
	params->prf = v->prf;
	params->pPrfData = NULL;
	params->ulPrfDataLen = 0;
	params->pPassword = v->password;
	params->ulPasswordLen = v->password_len;
}

static void cktest_pbkdf2_case(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       const struct cktest_pbkdf2 *v)
{
	CK_ULONG value_len = v->dk_len;
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_pbkdf2_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_pbkdf2_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
		{ CKA_SENSITIVE, &cktest_pbkdf2_false, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &cktest_pbkdf2_true, sizeof(CK_BBOOL) },
	};
	CK_PKCS5_PBKD2_PARAMS2 params = { };
	CK_MECHANISM mech = { CKM_PKCS5_PBKD2, &params, sizeof(params) };
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t value[64] = { };
	CK_ATTRIBUTE get = { CKA_VALUE, value, sizeof(value) };

	Do_ADBG_BeginSubCase(c, "%s", v->name);
	cktest_pbkdf2_params_init(&params, v);

	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKey(session, &mech, tmpl,
						ARRAY_SIZE(tmpl), &key)))
		goto out;

	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, key, &get, 1)))
		ADBG_EXPECT_BUFFER(c, v->dk, v->dk_len, value,
				   get.ulValueLen);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

/* An AES key and a ChaCha20 key, which takes no CKA_VALUE_LEN */
static void cktest_pbkdf2_key_types(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				    const struct cktest_pbkdf2 *v)
{
	CK_KEY_TYPE aes = CKK_AES;
	CK_KEY_TYPE chacha20 = CKK_CHACHA20;
	CK_ULONG value_len = 32;
	CK_ATTRIBUTE aes_tmpl[] = {
		{ CKA_KEY_TYPE, &aes, sizeof(aes) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
		{ CKA_EXTRACTABLE, &cktest_pbkdf2_true, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &cktest_pbkdf2_false, sizeof(CK_BBOOL) },
		{ CKA_ENCRYPT, &cktest_pbkdf2_true, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE chacha20_tmpl[] = {
		{ CKA_KEY_TYPE, &chacha20, sizeof(chacha20) },
		{ CKA_EXTRACTABLE, &cktest_pbkdf2_true, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &cktest_pbkdf2_false, sizeof(CK_BBOOL) },
	};
	CK_PKCS5_PBKD2_PARAMS2 params = { };
	CK_MECHANISM mech = { CKM_PKCS5_PBKD2, &params, sizeof(params) };
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_MECHANISM_TYPE gen_mech = CKM_VENDOR_DEFINED;
	CK_BBOOL local = CK_FALSE;
	uint8_t value[64] = { };
	CK_ATTRIBUTE get[] = {
		{ CKA_VALUE, value, sizeof(value) },
		{ CKA_KEY_GEN_MECHANISM, &gen_mech, sizeof(gen_mech) },
		{ CKA_LOCAL, &local, sizeof(local) },
	};

	Do_ADBG_BeginSubCase(c, "AES and ChaCha20 keys");
	cktest_pbkdf2_params_init(&params, v);

	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKey(session, &mech, aes_tmpl,
						ARRAY_SIZE(aes_tmpl), &key)))
		goto out;

	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, key, get,
						     ARRAY_SIZE(get)))) {
		ADBG_EXPECT_BUFFER(c, v->dk, v->dk_len, value,
				   get[0].ulValueLen);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, gen_mech, ==, CKM_PKCS5_PBKD2);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, local, ==, CK_TRUE);
	}
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));

	get[0].ulValueLen = sizeof(value);
	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKey(session, &mech, chacha20_tmpl,
						ARRAY_SIZE(chacha20_tmpl),
						&key)))
		goto out;

	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, key, get, 1)))
		ADBG_EXPECT_BUFFER(c, v->dk, v->dk_len, value,
				   get[0].ulValueLen);
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void cktest_pbkdf2_errors(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				 const struct cktest_pbkdf2 *v)
{
	CK_KEY_TYPE aes = CKK_AES;
	CK_OBJECT_CLASS data = CKO_DATA;
	CK_ULONG value_len = 20;
	CK_ATTRIBUTE aes_tmpl[] = {
		{ CKA_KEY_TYPE, &aes, sizeof(aes) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
	};
	CK_ATTRIBUTE no_len_tmpl[] = {
		{ CKA_KEY_TYPE, &cktest_pbkdf2_generic, sizeof(CK_KEY_TYPE) },
	};
	CK_ATTRIBUTE no_type_tmpl[] = {
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
	};
	CK_ATTRIBUTE data_tmpl[] = {
		{ CKA_CLASS, &data, sizeof(data) },
		{ CKA_KEY_TYPE, &cktest_pbkdf2_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
	};
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_KEY_TYPE, &cktest_pbkdf2_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
	};
	CK_PKCS5_PBKD2_PARAMS2 params = { };
	CK_MECHANISM mech = { CKM_PKCS5_PBKD2, &params, sizeof(params) };
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t prf_data[] = { 0x06, 0x00 };

	Do_ADBG_BeginSubCase(c, "Bad templates and parameters");
	cktest_pbkdf2_params_init(&params, v);

	/* A 20-byte AES key */
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_SIZE_RANGE,
			      C_GenerateKey(session, &mech, aes_tmpl,
					    ARRAY_SIZE(aes_tmpl), &key));
	/* No length for a generic secret, no key type, not a key */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      C_GenerateKey(session, &mech, no_len_tmpl,
					    ARRAY_SIZE(no_len_tmpl), &key));
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      C_GenerateKey(session, &mech, no_type_tmpl,
					    ARRAY_SIZE(no_type_tmpl), &key));
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      C_GenerateKey(session, &mech, data_tmpl,
					    ARRAY_SIZE(data_tmpl), &key));

	/* No iteration */
	params.iterations = 0;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_GenerateKey(session, &mech, tmpl,
					    ARRAY_SIZE(tmpl), &key));
	params.iterations = v->iterations;

	/* PRFs not offered, data for a PRF that takes none */
	params.prf = CKP_PKCS5_PBKD2_HMAC_SHA512_224;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_GenerateKey(session, &mech, tmpl,
					    ARRAY_SIZE(tmpl), &key));
	params.prf = CKP_PKCS5_PBKD2_HMAC_GOSTR3411;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_GenerateKey(session, &mech, tmpl,
					    ARRAY_SIZE(tmpl), &key));
	params.prf = v->prf;
	params.pPrfData = prf_data;
	params.ulPrfDataLen = sizeof(prf_data);
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_GenerateKey(session, &mech, tmpl,
					    ARRAY_SIZE(tmpl), &key));
	params.pPrfData = NULL;
	params.ulPrfDataLen = 0;

	/* CKZ_SALT_SPECIFIED is the only salt source */
	params.saltSource = CKZ_SALT_SPECIFIED + 1;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_GenerateKey(session, &mech, tmpl,
					    ARRAY_SIZE(tmpl), &key));
	params.saltSource = CKZ_SALT_SPECIFIED;

	/* Sanity: the restored parameters work */
	if (ADBG_EXPECT_CK_OK(c, C_GenerateKey(session, &mech, tmpl,
					       ARRAY_SIZE(tmpl), &key)))
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));

	Do_ADBG_EndSubCase(c, NULL);
}

/*
 * A salt longer than the 4 KiB bounce buffer the core copied it through.
 * The key comes from OpenSSL, the reference.
 */
static void cktest_pbkdf2_long_salt(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
#ifdef OPENSSL_FOUND
	static uint8_t salt[5000];
	static uint8_t dk[32];
	const struct cktest_pbkdf2 v = {
		.name = "HMAC-SHA-256, 5000-byte salt",
		.prf = CKP_PKCS5_PBKD2_HMAC_SHA256,
		.password = pbkdf2_password, .password_len = 8,
		.salt = salt, .salt_len = sizeof(salt),
		.iterations = 1000,
		.dk = dk, .dk_len = sizeof(dk),
	};

	memset(salt, 0x5a, sizeof(salt));
	if (ADBG_EXPECT_TRUE(c, PKCS5_PBKDF2_HMAC((const char *)v.password,
						  v.password_len, salt,
						  sizeof(salt), v.iterations,
						  EVP_sha256(), sizeof(dk),
						  dk) == 1))
		cktest_pbkdf2_case(c, session, &v);
#else
	(void)c;
	(void)session;
	Do_ADBG_Log("No OpenSSL: PBKDF2 with a 5000-byte salt not checked");
#endif
}

static void xtest_pkcs11_test_1046(ADBG_Case_t *c)
{
	static const struct cktest_pbkdf2 v[] = {
		{
			.name = "HMAC-SHA-1, 1 iteration (RFC 6070)",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA1,
			.password = pbkdf2_password, .password_len = 8,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 1,
			.dk = pbkdf2_sha1_c1, .dk_len = sizeof(pbkdf2_sha1_c1),
		},
		{
			.name = "HMAC-SHA-1, 2 iterations (RFC 6070)",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA1,
			.password = pbkdf2_password, .password_len = 8,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 2,
			.dk = pbkdf2_sha1_c2, .dk_len = sizeof(pbkdf2_sha1_c2),
		},
		{
			.name = "HMAC-SHA-1, 4096 iterations (RFC 6070)",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA1,
			.password = pbkdf2_password, .password_len = 8,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 4096,
			.dk = pbkdf2_sha1_c4096,
			.dk_len = sizeof(pbkdf2_sha1_c4096),
		},
		{
			.name = "HMAC-SHA-1, 25-byte key (RFC 6070)",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA1,
			.password = pbkdf2_password_long,
			.password_len = sizeof(pbkdf2_password_long) - 1,
			.salt = pbkdf2_salt_long,
			.salt_len = sizeof(pbkdf2_salt_long) - 1,
			.iterations = 4096,
			.dk = pbkdf2_sha1_long,
			.dk_len = sizeof(pbkdf2_sha1_long),
		},
		{
			.name = "HMAC-SHA-1, NUL in password and salt (RFC 6070)",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA1,
			.password = pbkdf2_password_nul,
			.password_len = sizeof(pbkdf2_password_nul),
			.salt = pbkdf2_salt_nul,
			.salt_len = sizeof(pbkdf2_salt_nul),
			.iterations = 4096,
			.dk = pbkdf2_sha1_nul, .dk_len = sizeof(pbkdf2_sha1_nul),
		},
		{
			.name = "HMAC-SHA-224",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA224,
			.password = pbkdf2_password, .password_len = 8,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 1000,
			.dk = pbkdf2_sha224, .dk_len = sizeof(pbkdf2_sha224),
		},
		{
			.name = "HMAC-SHA-256",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA256,
			.password = pbkdf2_password, .password_len = 8,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 1000,
			.dk = pbkdf2_sha256, .dk_len = sizeof(pbkdf2_sha256),
		},
		{
			.name = "HMAC-SHA-384",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA384,
			.password = pbkdf2_password, .password_len = 8,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 1000,
			.dk = pbkdf2_sha384, .dk_len = sizeof(pbkdf2_sha384),
		},
		{
			.name = "HMAC-SHA-512",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA512,
			.password = pbkdf2_password, .password_len = 8,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 1000,
			.dk = pbkdf2_sha512, .dk_len = sizeof(pbkdf2_sha512),
		},
		{
			.name = "HMAC-SHA-256, empty password",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA256,
			.salt = pbkdf2_salt, .salt_len = 4,
			.iterations = 1000,
			.dk = pbkdf2_sha256_no_password,
			.dk_len = sizeof(pbkdf2_sha256_no_password),
		},
		{
			.name = "HMAC-SHA-256, empty salt",
			.prf = CKP_PKCS5_PBKD2_HMAC_SHA256,
			.password = pbkdf2_password, .password_len = 8,
			.iterations = 1000,
			.dk = pbkdf2_sha256_no_salt,
			.dk_len = sizeof(pbkdf2_sha256_no_salt),
		},
	};
	const struct cktest_pbkdf2 *sha256 = v + 6;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_PKCS5_PBKD2,
						    &info)))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags, ==, CKF_GENERATE);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(v); n++)
		cktest_pbkdf2_case(c, session, v + n);

	cktest_pbkdf2_long_salt(c, session);
	cktest_pbkdf2_key_types(c, session, sha256);
	cktest_pbkdf2_errors(c, session, sha256);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1046, xtest_pkcs11_test_1046,
		 "PKCS11: PKCS #5 PBKDF2 key generation");

/* ECDH on P-256: values computed with Python cryptography 46 */
static uint8_t ecdh_p256_params[] = {
	0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
};

static uint8_t ecdh_p256_a_priv[] = {
	0x1d, 0x7e, 0x3c, 0x9b, 0x5a, 0x0f, 0x2e, 0x4d,
	0x6c, 0x8b, 0x1a, 0x3f, 0x5e, 0x7d, 0x9c, 0x0b,
	0x2a, 0x4f, 0x6e, 0x8d, 0x1c, 0x3b, 0x5a, 0x7f,
	0x9e, 0x0d, 0x2c, 0x4b, 0x6a, 0x8f, 0x1e, 0x3d,
};

/* Uncompressed point of the other party, raw as ANSI X9.62 A.5.2 */
static uint8_t ecdh_p256_b_pub[] = {
	0x04, 0x90, 0xd6, 0xec, 0x11, 0x06, 0xbd, 0x29,
	0xb9, 0xf7, 0x97, 0xf3, 0xa4, 0xdd, 0x56, 0xe3,
	0x0d, 0x0f, 0x55, 0xcb, 0x4b, 0x00, 0x3b, 0x27,
	0x21, 0xa5, 0xb4, 0xe8, 0x1c, 0x5f, 0x77, 0x8c,
	0xef, 0xe9, 0xb2, 0xe1, 0x2d, 0xec, 0x51, 0x0a,
	0x76, 0xa8, 0x95, 0x1b, 0x01, 0x2f, 0x4a, 0xea,
	0xe1, 0x64, 0xf5, 0x1f, 0x4c, 0xce, 0x00, 0xac,
	0x1c, 0x68, 0x43, 0x25, 0xcb, 0x27, 0x4d, 0x74,
	0xa5,
};

static const uint8_t ecdh_p256_secret[] = {
	0xc9, 0xa5, 0xc0, 0x47, 0xea, 0x87, 0x28, 0x37,
	0xe3, 0xa5, 0x5e, 0xda, 0x35, 0x56, 0xf7, 0x58,
	0xe3, 0x79, 0x41, 0x31, 0x84, 0x07, 0xfc, 0x59,
	0x98, 0xbc, 0x5a, 0x96, 0x20, 0x10, 0xf9, 0xf1,
};

static CK_BBOOL cktest_ecdh_true = CK_TRUE;
static CK_BBOOL cktest_ecdh_false = CK_FALSE;
static CK_OBJECT_CLASS cktest_ecdh_private = CKO_PRIVATE_KEY;
static CK_OBJECT_CLASS cktest_ecdh_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_ecdh_generic = CKK_GENERIC_SECRET;
static CK_ULONG cktest_ecdh_secret_len = 32;

static CK_ATTRIBUTE cktest_ecdh_derived_tmpl[] = {
	{ CKA_CLASS, &cktest_ecdh_secret, sizeof(CK_OBJECT_CLASS) },
	{ CKA_KEY_TYPE, &cktest_ecdh_generic, sizeof(CK_KEY_TYPE) },
	{ CKA_VALUE_LEN, &cktest_ecdh_secret_len, sizeof(CK_ULONG) },
	{ CKA_SENSITIVE, &cktest_ecdh_false, sizeof(CK_BBOOL) },
	{ CKA_EXTRACTABLE, &cktest_ecdh_true, sizeof(CK_BBOOL) },
};

/* Derive a 32-byte secret and compare it, if @secret, to the expected */
static void cktest_ecdh_derive(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       CK_OBJECT_HANDLE key, CK_ECDH1_DERIVE_PARAMS *p,
			       CK_RV expected_rv, const uint8_t *secret)
{
	CK_MECHANISM mech = { CKM_ECDH1_DERIVE, p, sizeof(*p) };
	CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
	uint8_t value[32] = { };
	CK_ATTRIBUTE get = { CKA_VALUE, value, sizeof(value) };

	if (!ADBG_EXPECT_CK_RESULT(c, expected_rv,
				   C_DeriveKey(session, &mech, key,
					       cktest_ecdh_derived_tmpl,
					       ARRAY_SIZE(cktest_ecdh_derived_tmpl),
					       &derived)) ||
	    expected_rv != CKR_OK)
		return;

	if (secret &&
	    ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, derived, &get,
						     1)))
		ADBG_EXPECT_BUFFER(c, secret, 32, value, get.ulValueLen);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, derived));
}

static void xtest_pkcs11_test_1047(ADBG_Case_t *c)
{
	CK_KEY_TYPE ec = CKK_EC;
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_CLASS, &cktest_ecdh_private, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &ec, sizeof(ec) },
		{ CKA_EC_PARAMS, ecdh_p256_params, sizeof(ecdh_p256_params) },
		{ CKA_VALUE, ecdh_p256_a_priv, sizeof(ecdh_p256_a_priv) },
		{ CKA_DERIVE, &cktest_ecdh_true, sizeof(CK_BBOOL) },
	};
	uint8_t shared[] = { 0x01, 0x02, 0x03, 0x04 };
	CK_ECDH1_DERIVE_PARAMS params = { };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, priv_tmpl,
						 ARRAY_SIZE(priv_tmpl), &key)))
		goto out_close_session;

	params.kdf = CKD_NULL;
	params.pPublicData = ecdh_p256_b_pub;
	params.ulPublicDataLen = sizeof(ecdh_p256_b_pub);

	Do_ADBG_BeginSubCase(c, "ECDH P-256 with CKD_NULL");
	cktest_ecdh_derive(c, session, key, &params, CKR_OK, ecdh_p256_secret);
	Do_ADBG_EndSubCase(c, NULL);

	/* Both are refused, and a derivation works after them */
	Do_ADBG_BeginSubCase(c, "Shared data with CKD_NULL, no public data");
	params.pSharedData = shared;
	params.ulSharedDataLen = sizeof(shared);
	cktest_ecdh_derive(c, session, key, &params,
			   CKR_MECHANISM_PARAM_INVALID, NULL);
	params.pSharedData = NULL;
	params.ulSharedDataLen = 0;
	params.pPublicData = NULL;
	params.ulPublicDataLen = 0;
	cktest_ecdh_derive(c, session, key, &params,
			   CKR_MECHANISM_PARAM_INVALID, NULL);
	params.pPublicData = ecdh_p256_b_pub;
	params.ulPublicDataLen = sizeof(ecdh_p256_b_pub);
	cktest_ecdh_derive(c, session, key, &params, CKR_OK, ecdh_p256_secret);
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out_close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1047, xtest_pkcs11_test_1047,
		 "PKCS11: ECDH key derivation on P-256");

/* X25519: RFC 7748 section 6.1 */
static uint8_t x25519_name_params[] = {
	0x13, 0x0a, 'c', 'u', 'r', 'v', 'e', '2', '5', '5', '1', '9',
};

static uint8_t x25519_oid_params[] = {
	0x06, 0x03, 0x2b, 0x65, 0x6e,
};

static uint8_t x25519_ed25519_params[] = {
	0x13, 0x0c, 'e', 'd', 'w', 'a', 'r', 'd', 's',
	'2', '5', '5', '1', '9',
};

static uint8_t x25519_alice_priv[] = {
	0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
	0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
	0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
	0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
};

static uint8_t x25519_alice_pub[] = {
	0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
	0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
	0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
	0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
};

static uint8_t x25519_bob_priv[] = {
	0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
	0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
	0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
	0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
};

static uint8_t x25519_bob_pub[] = {
	0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
	0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
	0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
	0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
};

static const uint8_t x25519_secret[] = {
	0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
	0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
	0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
	0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
};

static CK_KEY_TYPE cktest_x25519_type = CKK_EC_MONTGOMERY;

/* Import a Montgomery private key, with no public value */
static CK_RV cktest_x25519_import(CK_SESSION_HANDLE session, uint8_t *params,
				  size_t params_len, uint8_t *value,
				  size_t value_len, CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_ecdh_private, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_x25519_type, sizeof(CK_KEY_TYPE) },
		{ CKA_EC_PARAMS, params, params_len },
		{ CKA_VALUE, value, value_len },
		{ CKA_DERIVE, &cktest_ecdh_true, sizeof(CK_BBOOL) },
	};

	return C_CreateObject(session, tmpl, ARRAY_SIZE(tmpl), key);
}

static void cktest_x25519_rfc7748(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_OBJECT_CLASS pub_class = CKO_PUBLIC_KEY;
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_CLASS, &pub_class, sizeof(pub_class) },
		{ CKA_KEY_TYPE, &cktest_x25519_type, sizeof(CK_KEY_TYPE) },
		{ CKA_EC_PARAMS, x25519_name_params,
		  sizeof(x25519_name_params) },
		{ CKA_EC_POINT, x25519_alice_pub, sizeof(x25519_alice_pub) },
	};
	CK_ECDH1_DERIVE_PARAMS params = { };
	CK_OBJECT_HANDLE alice = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE bob = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	uint8_t point[33] = { };
	CK_ATTRIBUTE get = { CKA_EC_POINT, point, sizeof(point) };

	Do_ADBG_BeginSubCase(c, "RFC 7748 6.1, curve by name and by OID");

	if (!ADBG_EXPECT_CK_OK(c, cktest_x25519_import(session,
				x25519_name_params, sizeof(x25519_name_params),
				x25519_alice_priv, sizeof(x25519_alice_priv),
				&alice)) ||
	    !ADBG_EXPECT_CK_OK(c, cktest_x25519_import(session,
				x25519_oid_params, sizeof(x25519_oid_params),
				x25519_bob_priv, sizeof(x25519_bob_priv),
				&bob)))
		goto out;

	params.kdf = CKD_NULL;
	params.pPublicData = x25519_bob_pub;
	params.ulPublicDataLen = sizeof(x25519_bob_pub);
	cktest_ecdh_derive(c, session, alice, &params, CKR_OK, x25519_secret);

	params.pPublicData = x25519_alice_pub;
	params.ulPublicDataLen = sizeof(x25519_alice_pub);
	cktest_ecdh_derive(c, session, bob, &params, CKR_OK, x25519_secret);

	/* A private key has no CKA_EC_POINT, a public key has it raw */
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_TYPE_INVALID,
			      C_GetAttributeValue(session, alice, &get, 1));

	get.ulValueLen = sizeof(point);
	if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, pub_tmpl,
						ARRAY_SIZE(pub_tmpl), &pub))) {
		if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, pub,
							     &get, 1)))
			ADBG_EXPECT_BUFFER(c, x25519_alice_pub,
					   sizeof(x25519_alice_pub), point,
					   get.ulValueLen);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	}
out:
	if (bob != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, bob));
	if (alice != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, alice));
	Do_ADBG_EndSubCase(c, NULL);
}

/* A generated key pair agrees with Alice of RFC 7748 */
static void cktest_x25519_generate(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL, 0 };
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_EC_PARAMS, x25519_name_params,
		  sizeof(x25519_name_params) },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_DERIVE, &cktest_ecdh_true, sizeof(CK_BBOOL) },
	};
	CK_ECDH1_DERIVE_PARAMS params = { };
	CK_MECHANISM mech = { CKM_ECDH1_DERIVE, &params, sizeof(params) };
	CK_OBJECT_HANDLE alice = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE k1 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE k2 = CK_INVALID_HANDLE;
	CK_KEY_TYPE type = CKK_VENDOR_DEFINED;
	uint8_t ec_params[16] = { };
	uint8_t point[32] = { };
	uint8_t s1[32] = { };
	uint8_t s2[32] = { };
	CK_ATTRIBUTE get_pub[] = {
		{ CKA_EC_POINT, point, sizeof(point) },
		{ CKA_KEY_TYPE, &type, sizeof(type) },
	};
	CK_ATTRIBUTE get_params = { CKA_EC_PARAMS, ec_params,
				    sizeof(ec_params) };
	CK_ATTRIBUTE get_s1 = { CKA_VALUE, s1, sizeof(s1) };
	CK_ATTRIBUTE get_s2 = { CKA_VALUE, s2, sizeof(s2) };

	Do_ADBG_BeginSubCase(c, "Generated key pair");

	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKeyPair(session, &gen, pub_tmpl,
						    ARRAY_SIZE(pub_tmpl),
						    priv_tmpl,
						    ARRAY_SIZE(priv_tmpl),
						    &pub, &priv)))
		goto out;

	if (!ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, pub, get_pub,
						      ARRAY_SIZE(get_pub))) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, get_pub[0].ulValueLen, ==, 32) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, type, ==, CKK_EC_MONTGOMERY))
		goto out;

	/* The private key takes the curve of the public key */
	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, priv,
						     &get_params, 1)))
		ADBG_EXPECT_BUFFER(c, x25519_name_params,
				   sizeof(x25519_name_params), ec_params,
				   get_params.ulValueLen);

	if (!ADBG_EXPECT_CK_OK(c, cktest_x25519_import(session,
				x25519_name_params, sizeof(x25519_name_params),
				x25519_alice_priv, sizeof(x25519_alice_priv),
				&alice)))
		goto out;

	params.kdf = CKD_NULL;
	params.pPublicData = x25519_alice_pub;
	params.ulPublicDataLen = sizeof(x25519_alice_pub);
	if (!ADBG_EXPECT_CK_OK(c, C_DeriveKey(session, &mech, priv,
					      cktest_ecdh_derived_tmpl,
					      ARRAY_SIZE(cktest_ecdh_derived_tmpl),
					      &k1)))
		goto out;

	params.pPublicData = point;
	params.ulPublicDataLen = sizeof(point);
	if (!ADBG_EXPECT_CK_OK(c, C_DeriveKey(session, &mech, alice,
					      cktest_ecdh_derived_tmpl,
					      ARRAY_SIZE(cktest_ecdh_derived_tmpl),
					      &k2)))
		goto out;

	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, k1, &get_s1,
						     1)) &&
	    ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, k2, &get_s2,
						     1)))
		ADBG_EXPECT_BUFFER(c, s1, get_s1.ulValueLen, s2,
				   get_s2.ulValueLen);
out:
	if (k2 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, k2));
	if (k1 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, k1));
	if (alice != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, alice));
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	Do_ADBG_EndSubCase(c, NULL);
}

static void cktest_x25519_errors(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL, 0 };
	CK_MECHANISM ed_gen = { CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL, 0 };
	CK_MECHANISM ecdsa = { CKM_ECDSA, NULL, 0 };
	CK_ATTRIBUTE ed_tmpl[] = {
		{ CKA_EC_PARAMS, x25519_ed25519_params,
		  sizeof(x25519_ed25519_params) },
	};
	CK_ATTRIBUTE x_tmpl[] = {
		{ CKA_EC_PARAMS, x25519_name_params,
		  sizeof(x25519_name_params) },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_DERIVE, &cktest_ecdh_true, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE sign_tmpl[] = {
		{ CKA_CLASS, &cktest_ecdh_private, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_x25519_type, sizeof(CK_KEY_TYPE) },
		{ CKA_EC_PARAMS, x25519_name_params,
		  sizeof(x25519_name_params) },
		{ CKA_VALUE, x25519_alice_priv, sizeof(x25519_alice_priv) },
		{ CKA_SIGN, &cktest_ecdh_true, sizeof(CK_BBOOL) },
	};
	CK_OBJECT_HANDLE signer = CK_INVALID_HANDLE;
	uint8_t shared[] = { 0x01 };
	uint8_t long_pub[33] = { };
	CK_ECDH1_DERIVE_PARAMS params = { };
	CK_OBJECT_HANDLE alice = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

	Do_ADBG_BeginSubCase(c, "Bad curves, sizes and parameters");

	/* Each curve with its own mechanism only */
	ADBG_EXPECT_CK_RESULT(c, CKR_CURVE_NOT_SUPPORTED,
			      C_GenerateKeyPair(session, &gen, ed_tmpl,
						ARRAY_SIZE(ed_tmpl), priv_tmpl,
						ARRAY_SIZE(priv_tmpl), &pub,
						&priv));
	ADBG_EXPECT_CK_RESULT(c, CKR_CURVE_NOT_SUPPORTED,
			      C_GenerateKeyPair(session, &ed_gen, x_tmpl,
						ARRAY_SIZE(x_tmpl), priv_tmpl,
						ARRAY_SIZE(priv_tmpl), &pub,
						&priv));

	/* A 31-byte private value */
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      cktest_x25519_import(session, x25519_name_params,
						   sizeof(x25519_name_params),
						   x25519_alice_priv, 31,
						   &alice));
	/* The curve of an Edwards key */
	ADBG_EXPECT_CK_RESULT(c, CKR_CURVE_NOT_SUPPORTED,
			      cktest_x25519_import(session,
						   x25519_ed25519_params,
						   sizeof(x25519_ed25519_params),
						   x25519_alice_priv,
						   sizeof(x25519_alice_priv),
						   &alice));

	if (!ADBG_EXPECT_CK_OK(c, cktest_x25519_import(session,
				x25519_name_params, sizeof(x25519_name_params),
				x25519_alice_priv, sizeof(x25519_alice_priv),
				&alice)))
		goto out;

	/* Not an ECDSA key, even with CKA_SIGN */
	if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, sign_tmpl,
						ARRAY_SIZE(sign_tmpl),
						&signer))) {
		ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
				      C_SignInit(session, &ecdsa, signer));
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, signer));
	}

	params.kdf = CKD_NULL;
	params.pPublicData = long_pub;
	params.ulPublicDataLen = sizeof(long_pub);
	cktest_ecdh_derive(c, session, alice, &params,
			   CKR_MECHANISM_PARAM_INVALID, NULL);

	params.pPublicData = x25519_bob_pub;
	params.ulPublicDataLen = sizeof(x25519_bob_pub);
	params.pSharedData = shared;
	params.ulSharedDataLen = sizeof(shared);
	cktest_ecdh_derive(c, session, alice, &params,
			   CKR_MECHANISM_PARAM_INVALID, NULL);

	params.pSharedData = NULL;
	params.ulSharedDataLen = 0;
	params.kdf = CKD_SHA256_KDF;
	cktest_ecdh_derive(c, session, alice, &params,
			   CKR_MECHANISM_PARAM_INVALID, NULL);

	/* Sanity: the restored parameters work */
	params.kdf = CKD_NULL;
	cktest_ecdh_derive(c, session, alice, &params, CKR_OK, x25519_secret);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, alice));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1048(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot,
					CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
					&info))) {
		/* The CKF_EC_* flags are checked in test 1064 */
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags &
					     ~(CK_FLAGS)(CKF_EC_F_P |
							 CKF_EC_OID |
							 CKF_EC_CURVENAME |
							 CKF_EC_COMPRESS), ==,
					     CKF_GENERATE_KEY_PAIR);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 255);
		/* 448 with X448, test 1057 */
		ADBG_EXPECT_TRUE(c, info.ulMaxKeySize == 255 ||
				    info.ulMaxKeySize == 448);
	}

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	cktest_x25519_rfc7748(c, session);
	cktest_x25519_generate(c, session);
	cktest_x25519_errors(c, session);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1048, xtest_pkcs11_test_1048,
		 "PKCS11: X25519 key pairs and derivation");

/*
 * RFC 5869 test vector A.1 (basic SHA-256, with salt and info).
 * IKM  = 22 * 0x0b
 * salt = 0x000102...0c (13 octets)
 * info = 0xf0f1...f9 (10 octets)
 * L    = 42
 */
static const uint8_t hkdf_rfc5869_a1_ikm[] = {
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
};
static const uint8_t hkdf_rfc5869_a1_salt[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c,
};
static const uint8_t hkdf_rfc5869_a1_info[] = {
	0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
	0xf8, 0xf9,
};
static const uint8_t hkdf_rfc5869_a1_okm[] = {
	0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
	0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
	0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
	0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
	0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
	0x58, 0x65,
};

/*
 * RFC 5869 test vector A.2 (longer inputs/outputs, SHA-256).
 * IKM  = 0x00..0x4f (80 octets)
 * salt = 0x60..0xaf (80 octets)
 * info = 0xb0..0xff (80 octets)
 * L    = 82
 */
static const uint8_t hkdf_rfc5869_a2_ikm[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
	0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
	0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
};
static const uint8_t hkdf_rfc5869_a2_salt[] = {
	0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
	0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
	0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
	0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
	0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
	0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
	0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
	0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
	0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
	0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
};
static const uint8_t hkdf_rfc5869_a2_info[] = {
	0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
	0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
	0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
	0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
	0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
	0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
	0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
	0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
	0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
	0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
};
static const uint8_t hkdf_rfc5869_a2_okm[] = {
	0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1,
	0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a, 0x49, 0x34,
	0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8,
	0xa0, 0x50, 0xcc, 0x4c, 0x19, 0xaf, 0xa9, 0x7c,
	0x59, 0x04, 0x5a, 0x99, 0xca, 0xc7, 0x82, 0x72,
	0x71, 0xcb, 0x41, 0xc6, 0x5e, 0x59, 0x0e, 0x09,
	0xda, 0x32, 0x75, 0x60, 0x0c, 0x2f, 0x09, 0xb8,
	0x36, 0x77, 0x93, 0xa9, 0xac, 0xa3, 0xdb, 0x71,
	0xcc, 0x30, 0xc5, 0x81, 0x79, 0xec, 0x3e, 0x87,
	0xc1, 0x4c, 0x01, 0xd5, 0xc1, 0xf3, 0x43, 0x4f,
	0x1d, 0x87,
};

/*
 * RFC 5869 test vector A.3 (SHA-256, zero-length salt and info).
 * IKM  = 22 * 0x0b
 * salt = empty
 * info = empty
 * L    = 42
 */
static const uint8_t hkdf_rfc5869_a3_ikm[] = {
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
};
static const uint8_t hkdf_rfc5869_a3_okm[] = {
	0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f,
	0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c, 0x5a, 0x31,
	0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e,
	0xc3, 0x45, 0x4e, 0x5f, 0x3c, 0x73, 0x8d, 0x2d,
	0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a,
	0x96, 0xc8,
};

/* RFC 5869 A.1 PRK (= HMAC-SHA-256(salt, IKM)), used for extract/expand subcases. */
static const uint8_t hkdf_rfc5869_a1_prk[] = {
	0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf,
	0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
	0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
	0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5,
};

/*
 * RFC 5869 test vector A.4 (basic SHA-1).
 * IKM  = 11 * 0x0b
 * salt = 0x000102...0c (13 octets)
 * info = 0xf0f1...f9 (10 octets)
 * L    = 42
 */
static const uint8_t hkdf_rfc5869_a4_ikm[] = {
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
	0x0b, 0x0b, 0x0b,
};
static const uint8_t hkdf_rfc5869_a4_okm[] = {
	0x08, 0x5a, 0x01, 0xea, 0x1b, 0x10, 0xf3, 0x69,
	0x33, 0x06, 0x8b, 0x56, 0xef, 0xa5, 0xad, 0x81,
	0xa4, 0xf1, 0x4b, 0x82, 0x2f, 0x5b, 0x09, 0x15,
	0x68, 0xa9, 0xcd, 0xd4, 0xf1, 0x55, 0xfd, 0xa2,
	0xc2, 0x2e, 0x42, 0x24, 0x78, 0xd3, 0x05, 0xf3,
	0xf8, 0x96,
};

/*
 * Drive one HKDF derive: create a generic-secret base key holding @ikm,
 * call C_DeriveKey with @params, read CKA_VALUE of the derived key into
 * @okm_out. Returns the first non-OK CK_RV encountered, or CKR_OK on
 * success. Any base/derived key objects created are destroyed before
 * returning.
 */
static CK_RV hkdf_derive_and_get(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				 const uint8_t *ikm, CK_ULONG ikm_len,
				 CK_HKDF_PARAMS *params,
				 CK_ULONG okm_len,
				 uint8_t *okm_out)
{
	CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
	CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
	CK_ATTRIBUTE base_template[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &generic, sizeof(generic) },
		{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_VALUE, (void *)ikm, ikm_len },
	};
	CK_ATTRIBUTE derived_template[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &generic, sizeof(generic) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &okm_len, sizeof(okm_len) },
	};
	CK_MECHANISM mech = {
		.mechanism = CKM_HKDF_DERIVE,
		.pParameter = params,
		.ulParameterLen = sizeof(*params),
	};
	CK_ATTRIBUTE get_value[] = {
		{ CKA_VALUE, okm_out, okm_len },
	};
	CK_OBJECT_HANDLE base_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE derived_key = CK_INVALID_HANDLE;
	CK_RV rv = CKR_GENERAL_ERROR;

	rv = C_CreateObject(session, base_template, ARRAY_SIZE(base_template),
			    &base_key);
	if (rv)
		goto out;

	rv = C_DeriveKey(session, &mech, base_key, derived_template,
			 ARRAY_SIZE(derived_template), &derived_key);
	if (rv)
		goto out;

	rv = C_GetAttributeValue(session, derived_key, get_value,
				 ARRAY_SIZE(get_value));
out:
	if (derived_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, derived_key));
	if (base_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, base_key));
	return rv;
}

static void xtest_pkcs11_test_1049(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE salt_key = CK_INVALID_HANDLE;
	CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
	CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
	CK_KEY_TYPE aes_type = CKK_AES;

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_close_lib;

	rv = C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
			   NULL, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.1 - SHA-256, salt+info");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a1_okm)] = { 0 };
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a1_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a1_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};

		rv = hkdf_derive_and_get(c, session, hkdf_rfc5869_a1_ikm,
					 sizeof(hkdf_rfc5869_a1_ikm), &params,
					 sizeof(okm), okm);
		if (ADBG_EXPECT_CK_OK(c, rv))
			ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a1_okm,
					   sizeof(hkdf_rfc5869_a1_okm),
					   okm, sizeof(okm));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.2 - SHA-256, long inputs");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a2_okm)] = { 0 };
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a2_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a2_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a2_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a2_info),
		};

		rv = hkdf_derive_and_get(c, session, hkdf_rfc5869_a2_ikm,
					 sizeof(hkdf_rfc5869_a2_ikm), &params,
					 sizeof(okm), okm);
		if (ADBG_EXPECT_CK_OK(c, rv))
			ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a2_okm,
					   sizeof(hkdf_rfc5869_a2_okm),
					   okm, sizeof(okm));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.3 - SHA-256, null salt, no info");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a3_okm)] = { 0 };
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_NULL,
			.pSalt = NULL,
			.ulSaltLen = 0,
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = NULL,
			.ulInfoLen = 0,
		};

		rv = hkdf_derive_and_get(c, session, hkdf_rfc5869_a3_ikm,
					 sizeof(hkdf_rfc5869_a3_ikm), &params,
					 sizeof(okm), okm);
		if (ADBG_EXPECT_CK_OK(c, rv))
			ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a3_okm,
					   sizeof(hkdf_rfc5869_a3_okm),
					   okm, sizeof(okm));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.1 - salt supplied as key object");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a1_okm)] = { 0 };
		CK_ATTRIBUTE salt_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &generic, sizeof(generic) },
			{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE, (void *)hkdf_rfc5869_a1_salt,
			  sizeof(hkdf_rfc5869_a1_salt) },
		};
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_KEY,
			.pSalt = NULL,
			.ulSaltLen = 0,
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};

		rv = C_CreateObject(session, salt_template,
				    ARRAY_SIZE(salt_template), &salt_key);
		if (ADBG_EXPECT_CK_OK(c, rv)) {
			params.hSaltKey = salt_key;
			rv = hkdf_derive_and_get(c, session,
						 hkdf_rfc5869_a1_ikm,
						 sizeof(hkdf_rfc5869_a1_ikm),
						 &params, sizeof(okm), okm);
			if (ADBG_EXPECT_CK_OK(c, rv))
				ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a1_okm,
						   sizeof(hkdf_rfc5869_a1_okm),
						   okm, sizeof(okm));
		}
	}
	if (salt_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, salt_key));
	salt_key = CK_INVALID_HANDLE;
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.1 - extract-only");
	{
		uint8_t prk[sizeof(hkdf_rfc5869_a1_prk)] = { 0 };
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_FALSE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a1_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a1_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = NULL,
			.ulInfoLen = 0,
		};

		rv = hkdf_derive_and_get(c, session, hkdf_rfc5869_a1_ikm,
					 sizeof(hkdf_rfc5869_a1_ikm), &params,
					 sizeof(prk), prk);
		if (ADBG_EXPECT_CK_OK(c, rv))
			ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a1_prk,
					   sizeof(hkdf_rfc5869_a1_prk),
					   prk, sizeof(prk));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.1 - expand-only (PRK as base key)");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a1_okm)] = { 0 };
		CK_HKDF_PARAMS params = {
			.bExtract = CK_FALSE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_NULL,
			.pSalt = NULL,
			.ulSaltLen = 0,
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};

		rv = hkdf_derive_and_get(c, session, hkdf_rfc5869_a1_prk,
					 sizeof(hkdf_rfc5869_a1_prk), &params,
					 sizeof(okm), okm);
		if (ADBG_EXPECT_CK_OK(c, rv))
			ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a1_okm,
					   sizeof(hkdf_rfc5869_a1_okm),
					   okm, sizeof(okm));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.4 - SHA-1, salt+info");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a4_okm)] = { 0 };
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA_1,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a1_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a1_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};

		rv = hkdf_derive_and_get(c, session, hkdf_rfc5869_a4_ikm,
					 sizeof(hkdf_rfc5869_a4_ikm), &params,
					 sizeof(okm), okm);
		if (ADBG_EXPECT_CK_OK(c, rv))
			ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a4_okm,
					   sizeof(hkdf_rfc5869_a4_okm),
					   okm, sizeof(okm));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Negative: base key without CKA_DERIVE");
	{
		CK_OBJECT_HANDLE base_key = CK_INVALID_HANDLE;
		CK_OBJECT_HANDLE derived_key = CK_INVALID_HANDLE;
		CK_ATTRIBUTE base_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &generic, sizeof(generic) },
			{ CKA_DERIVE, &(CK_BBOOL) { CK_FALSE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE, (void *)hkdf_rfc5869_a1_ikm,
			  sizeof(hkdf_rfc5869_a1_ikm) },
		};
		CK_ULONG okm_len = sizeof(hkdf_rfc5869_a1_okm);
		CK_ATTRIBUTE derived_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &generic, sizeof(generic) },
			{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE_LEN, &okm_len, sizeof(okm_len) },
		};
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a1_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a1_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};
		CK_MECHANISM mech = {
			.mechanism = CKM_HKDF_DERIVE,
			.pParameter = &params,
			.ulParameterLen = sizeof(params),
		};

		rv = C_CreateObject(session, base_template,
				    ARRAY_SIZE(base_template), &base_key);
		if (ADBG_EXPECT_CK_OK(c, rv)) {
			rv = C_DeriveKey(session, &mech, base_key,
					 derived_template,
					 ARRAY_SIZE(derived_template),
					 &derived_key);
			ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
					      rv);
		}
		if (derived_key != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c,
					  C_DestroyObject(session,
							  derived_key));
		if (base_key != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c,
					  C_DestroyObject(session, base_key));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Negative: AES base key with CKA_DERIVE");
	{
		CK_OBJECT_HANDLE base_key = CK_INVALID_HANDLE;
		CK_OBJECT_HANDLE derived_key = CK_INVALID_HANDLE;
		CK_ULONG aes_value_len = 16;
		CK_ATTRIBUTE base_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &aes_type, sizeof(aes_type) },
			{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE_LEN, &aes_value_len,
			  sizeof(aes_value_len) },
		};
		CK_MECHANISM aes_keygen = {
			.mechanism = CKM_AES_KEY_GEN,
			.pParameter = NULL,
			.ulParameterLen = 0,
		};
		CK_ULONG okm_len = sizeof(hkdf_rfc5869_a1_okm);
		CK_ATTRIBUTE derived_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &generic, sizeof(generic) },
			{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE_LEN, &okm_len, sizeof(okm_len) },
		};
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a1_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a1_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};
		CK_MECHANISM mech = {
			.mechanism = CKM_HKDF_DERIVE,
			.pParameter = &params,
			.ulParameterLen = sizeof(params),
		};

		rv = C_GenerateKey(session, &aes_keygen, base_template,
				   ARRAY_SIZE(base_template), &base_key);
		if (ADBG_EXPECT_CK_OK(c, rv)) {
			rv = C_DeriveKey(session, &mech, base_key,
					 derived_template,
					 ARRAY_SIZE(derived_template),
					 &derived_key);
			ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
					      rv);
		}
		if (derived_key != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c,
					  C_DestroyObject(session,
							  derived_key));
		if (base_key != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c,
					  C_DestroyObject(session, base_key));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Negative: neither extract nor expand");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a1_okm)] = { 0 };
		CK_HKDF_PARAMS params = {
			.bExtract = CK_FALSE,
			.bExpand = CK_FALSE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a1_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a1_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};

		rv = hkdf_derive_and_get(c, session, hkdf_rfc5869_a1_ikm,
					 sizeof(hkdf_rfc5869_a1_ikm), &params,
					 sizeof(okm), okm);
		ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID, rv);
	}
	Do_ADBG_EndSubCase(c, NULL);

	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out_close_session;

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.1 - private base key (User session)");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a1_okm)] = { 0 };
		CK_ATTRIBUTE base_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &generic, sizeof(generic) },
			{ CKA_PRIVATE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE, (void *)hkdf_rfc5869_a1_ikm,
			  sizeof(hkdf_rfc5869_a1_ikm) },
		};
		CK_ULONG okm_len = sizeof(okm);
		CK_ATTRIBUTE derived_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &generic, sizeof(generic) },
			{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE_LEN, &okm_len, sizeof(okm_len) },
		};
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_DATA,
			.pSalt = (CK_BYTE_PTR)hkdf_rfc5869_a1_salt,
			.ulSaltLen = sizeof(hkdf_rfc5869_a1_salt),
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};
		CK_MECHANISM mech = {
			.mechanism = CKM_HKDF_DERIVE,
			.pParameter = &params,
			.ulParameterLen = sizeof(params),
		};
		CK_ATTRIBUTE get_value[] = {
			{ CKA_VALUE, okm, okm_len },
		};
		CK_OBJECT_HANDLE base_key = CK_INVALID_HANDLE;
		CK_OBJECT_HANDLE derived_key = CK_INVALID_HANDLE;

		rv = C_CreateObject(session, base_template,
				    ARRAY_SIZE(base_template), &base_key);
		if (ADBG_EXPECT_CK_OK(c, rv)) {
			rv = C_DeriveKey(session, &mech, base_key,
					 derived_template,
					 ARRAY_SIZE(derived_template),
					 &derived_key);
			if (ADBG_EXPECT_CK_OK(c, rv)) {
				rv = C_GetAttributeValue(session, derived_key,
							 get_value,
							 ARRAY_SIZE(get_value));
				if (ADBG_EXPECT_CK_OK(c, rv))
					ADBG_EXPECT_BUFFER(c,
							   hkdf_rfc5869_a1_okm,
							   sizeof(hkdf_rfc5869_a1_okm),
							   okm, sizeof(okm));
			}
		}
		if (derived_key != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c,
					  C_DestroyObject(session,
							  derived_key));
		if (base_key != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c,
					  C_DestroyObject(session, base_key));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.1 - private salt key (User session)");
	{
		uint8_t okm[sizeof(hkdf_rfc5869_a1_okm)] = { 0 };
		CK_ATTRIBUTE salt_template[] = {
			{ CKA_CLASS, &secret, sizeof(secret) },
			{ CKA_KEY_TYPE, &generic, sizeof(generic) },
			{ CKA_PRIVATE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE },
			  sizeof(CK_BBOOL) },
			{ CKA_VALUE, (void *)hkdf_rfc5869_a1_salt,
			  sizeof(hkdf_rfc5869_a1_salt) },
		};
		CK_HKDF_PARAMS params = {
			.bExtract = CK_TRUE,
			.bExpand = CK_TRUE,
			.prfHashMechanism = CKM_SHA256,
			.ulSaltType = CKF_HKDF_SALT_KEY,
			.pSalt = NULL,
			.ulSaltLen = 0,
			.hSaltKey = CK_INVALID_HANDLE,
			.pInfo = (CK_BYTE_PTR)hkdf_rfc5869_a1_info,
			.ulInfoLen = sizeof(hkdf_rfc5869_a1_info),
		};

		rv = C_CreateObject(session, salt_template,
				    ARRAY_SIZE(salt_template), &salt_key);
		if (ADBG_EXPECT_CK_OK(c, rv)) {
			params.hSaltKey = salt_key;
			rv = hkdf_derive_and_get(c, session,
						 hkdf_rfc5869_a1_ikm,
						 sizeof(hkdf_rfc5869_a1_ikm),
						 &params, sizeof(okm), okm);
			if (ADBG_EXPECT_CK_OK(c, rv))
				ADBG_EXPECT_BUFFER(c, hkdf_rfc5869_a1_okm,
						   sizeof(hkdf_rfc5869_a1_okm),
						   okm, sizeof(okm));
		}
	}
	if (salt_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, salt_key));
	salt_key = CK_INVALID_HANDLE;
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_Logout(session));

out_close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1049, xtest_pkcs11_test_1049,
		 "PKCS11: HKDF derive (RFC 5869 test vectors based and negative tests)");

/*
 * More HKDF: RFC 5869 A.5 to A.7 (HMAC-SHA-1), a salt longer than the
 * TEE HMAC keys, a derived AES key, the template and the salt key. Values
 * computed with Python 3.14 hmac and checked against RFC 5869.
 */
static uint8_t hkdf_a5_ikm[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
	0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
	0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
};

static uint8_t hkdf_a5_salt[] = {
	0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
	0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
	0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
	0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
	0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
	0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
	0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
	0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
	0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
	0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
};

static uint8_t hkdf_a5_info[] = {
	0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
	0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
	0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
	0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
	0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
	0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
	0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
	0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
	0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
	0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
};

static uint8_t hkdf_a5_okm[] = {
	0x0b, 0xd7, 0x70, 0xa7, 0x4d, 0x11, 0x60, 0xf7,
	0xc9, 0xf1, 0x2c, 0xd5, 0x91, 0x2a, 0x06, 0xeb,
	0xff, 0x6a, 0xdc, 0xae, 0x89, 0x9d, 0x92, 0x19,
	0x1f, 0xe4, 0x30, 0x56, 0x73, 0xba, 0x2f, 0xfe,
	0x8f, 0xa3, 0xf1, 0xa4, 0xe5, 0xad, 0x79, 0xf3,
	0xf3, 0x34, 0xb3, 0xb2, 0x02, 0xb2, 0x17, 0x3c,
	0x48, 0x6e, 0xa3, 0x7c, 0xe3, 0xd3, 0x97, 0xed,
	0x03, 0x4c, 0x7f, 0x9d, 0xfe, 0xb1, 0x5c, 0x5e,
	0x92, 0x73, 0x36, 0xd0, 0x44, 0x1f, 0x4c, 0x43,
	0x00, 0xe2, 0xcf, 0xf0, 0xd0, 0x90, 0x0b, 0x52,
	0xd3, 0xb4,
};

static uint8_t hkdf_a6_okm[] = {
	0x0a, 0xc1, 0xaf, 0x70, 0x02, 0xb3, 0xd7, 0x61,
	0xd1, 0xe5, 0x52, 0x98, 0xda, 0x9d, 0x05, 0x06,
	0xb9, 0xae, 0x52, 0x05, 0x72, 0x20, 0xa3, 0x06,
	0xe0, 0x7b, 0x6b, 0x87, 0xe8, 0xdf, 0x21, 0xd0,
	0xea, 0x00, 0x03, 0x3d, 0xe0, 0x39, 0x84, 0xd3,
	0x49, 0x18,
};

static uint8_t hkdf_a7_okm[] = {
	0x2c, 0x91, 0x11, 0x72, 0x04, 0xd7, 0x45, 0xf3,
	0x50, 0x0d, 0x63, 0x6a, 0x62, 0xf6, 0x4f, 0x0a,
	0xb3, 0xba, 0xe5, 0x48, 0xaa, 0x53, 0xd4, 0x23,
	0xb0, 0xd1, 0xf2, 0x7e, 0xbb, 0xa6, 0xf5, 0xe5,
	0x67, 0x3a, 0x08, 0x1d, 0x70, 0xcc, 0xe7, 0xac,
	0xfc, 0x48,
};

static uint8_t hkdf_long_salt[] = {
	0x00, 0x07, 0x0e, 0x15, 0x1c, 0x23, 0x2a, 0x31,
	0x38, 0x3f, 0x46, 0x4d, 0x54, 0x5b, 0x62, 0x69,
	0x70, 0x77, 0x7e, 0x85, 0x8c, 0x93, 0x9a, 0xa1,
	0xa8, 0xaf, 0xb6, 0xbd, 0xc4, 0xcb, 0xd2, 0xd9,
	0xe0, 0xe7, 0xee, 0xf5, 0xfc, 0x03, 0x0a, 0x11,
	0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42, 0x49,
	0x50, 0x57, 0x5e, 0x65, 0x6c, 0x73, 0x7a, 0x81,
	0x88, 0x8f, 0x96, 0x9d, 0xa4, 0xab, 0xb2, 0xb9,
	0xc0, 0xc7, 0xce, 0xd5, 0xdc, 0xe3, 0xea, 0xf1,
	0xf8, 0xff, 0x06, 0x0d, 0x14, 0x1b, 0x22, 0x29,
	0x30, 0x37, 0x3e, 0x45, 0x4c, 0x53, 0x5a, 0x61,
	0x68, 0x6f, 0x76, 0x7d, 0x84, 0x8b, 0x92, 0x99,
	0xa0, 0xa7, 0xae, 0xb5, 0xbc, 0xc3, 0xca, 0xd1,
	0xd8, 0xdf, 0xe6, 0xed, 0xf4, 0xfb, 0x02, 0x09,
	0x10, 0x17, 0x1e, 0x25, 0x2c, 0x33, 0x3a, 0x41,
	0x48, 0x4f, 0x56, 0x5d, 0x64, 0x6b, 0x72, 0x79,
	0x80, 0x87, 0x8e, 0x95, 0x9c, 0xa3, 0xaa, 0xb1,
	0xb8, 0xbf, 0xc6, 0xcd, 0xd4, 0xdb, 0xe2, 0xe9,
	0xf0, 0xf7, 0xfe, 0x05, 0x0c, 0x13, 0x1a, 0x21,
	0x28, 0x2f, 0x36, 0x3d, 0x44, 0x4b, 0x52, 0x59,
	0x60, 0x67, 0x6e, 0x75, 0x7c, 0x83, 0x8a, 0x91,
	0x98, 0x9f, 0xa6, 0xad, 0xb4, 0xbb, 0xc2, 0xc9,
	0xd0, 0xd7, 0xde, 0xe5, 0xec, 0xf3, 0xfa, 0x01,
	0x08, 0x0f, 0x16, 0x1d, 0x24, 0x2b, 0x32, 0x39,
	0x40, 0x47, 0x4e, 0x55, 0x5c, 0x63, 0x6a, 0x71,
};

static uint8_t hkdf_long_salt_okm[] = {
	0x51, 0x09, 0xab, 0xf6, 0xa8, 0xc6, 0xd3, 0xb8,
	0xb5, 0x02, 0x9f, 0xc0, 0x32, 0x85, 0xca, 0x2a,
	0x98, 0x3b, 0x31, 0x71, 0xaf, 0xfd, 0x86, 0xc5,
	0x02, 0xf5, 0x68, 0xa3, 0xb6, 0xa3, 0x58, 0x28,
};

static uint8_t hkdf_ikm_0b[22] = {
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
	0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
};

static uint8_t hkdf_ikm_0c[22] = {
	0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c,
	0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c,
};

static uint8_t hkdf_a1_salt[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
	0x0b, 0x0c,
};

static uint8_t hkdf_a1_info[] = {
	0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
};

/* The first 16 bytes of the RFC 5869 A.1 OKM */
static const uint8_t hkdf_a1_okm16[] = {
	0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
	0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
};

static uint8_t hkdf_info[] = { 'i', 'n', 'f', 'o' };

static CK_BBOOL cktest_hkdf_true = CK_TRUE;
static CK_BBOOL cktest_hkdf_false = CK_FALSE;
static CK_OBJECT_CLASS cktest_hkdf_secret = CKO_SECRET_KEY;
static CK_KEY_TYPE cktest_hkdf_generic = CKK_GENERIC_SECRET;

static CK_RV cktest_hkdf_key(CK_SESSION_HANDLE session, CK_KEY_TYPE type,
			     CK_BBOOL derive, uint8_t *value, size_t len,
			     CK_OBJECT_HANDLE *key)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_hkdf_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &type, sizeof(type) },
		{ CKA_DERIVE, &derive, sizeof(derive) },
		{ CKA_VALUE, value, len },
	};

	return C_CreateObject(session, tmpl, ARRAY_SIZE(tmpl), key);
}

/*
 * Derive a key of @type and @len bytes, or with no CKA_VALUE_LEN if @len
 * is 0, from a generic secret @ikm. Compare its value to @okm if the
 * result is CKR_OK.
 */
static void cktest_hkdf_case(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			     uint8_t *ikm, size_t ikm_len,
			     CK_HKDF_PARAMS *params, CK_KEY_TYPE type,
			     CK_ULONG len, CK_RV expected_rv,
			     const uint8_t *okm)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_hkdf_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &type, sizeof(type) },
		{ CKA_SENSITIVE, &cktest_hkdf_false, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &cktest_hkdf_true, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &len, sizeof(len) },
	};
	CK_MECHANISM mech = { CKM_HKDF_DERIVE, params, sizeof(*params) };
	CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t value[128] = { };
	CK_ATTRIBUTE get = { CKA_VALUE, value, sizeof(value) };

	if (!ADBG_EXPECT_CK_OK(c, cktest_hkdf_key(session,
						  cktest_hkdf_generic,
						  CK_TRUE, ikm, ikm_len,
						  &base)))
		return;

	if (ADBG_EXPECT_CK_RESULT(c, expected_rv,
				  C_DeriveKey(session, &mech, base, tmpl,
					      ARRAY_SIZE(tmpl) - !len,
					      &key)) &&
	    expected_rv == CKR_OK) {
		if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, key,
							     &get, 1)))
			ADBG_EXPECT_BUFFER(c, okm, len, value,
					   get.ulValueLen);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
	}

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, base));
}

static void cktest_hkdf_rfc5869(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_HKDF_PARAMS params = {
		.bExtract = CK_TRUE,
		.bExpand = CK_TRUE,
		.prfHashMechanism = CKM_SHA_1,
		.ulSaltType = CKF_HKDF_SALT_DATA,
	};

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.5, SHA-1 and 80-byte inputs");
	params.pSalt = hkdf_a5_salt;
	params.ulSaltLen = sizeof(hkdf_a5_salt);
	params.pInfo = hkdf_a5_info;
	params.ulInfoLen = sizeof(hkdf_a5_info);
	cktest_hkdf_case(c, session, hkdf_a5_ikm, sizeof(hkdf_a5_ikm), &params,
			 CKK_GENERIC_SECRET, sizeof(hkdf_a5_okm), CKR_OK,
			 hkdf_a5_okm);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.6, SHA-1, empty salt and info");
	params.pSalt = NULL;
	params.ulSaltLen = 0;
	params.pInfo = NULL;
	params.ulInfoLen = 0;
	cktest_hkdf_case(c, session, hkdf_ikm_0b, sizeof(hkdf_ikm_0b), &params,
			 CKK_GENERIC_SECRET, sizeof(hkdf_a6_okm), CKR_OK,
			 hkdf_a6_okm);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "RFC 5869 A.7, SHA-1, no salt");
	params.ulSaltType = CKF_HKDF_SALT_NULL;
	cktest_hkdf_case(c, session, hkdf_ikm_0c, sizeof(hkdf_ikm_0c), &params,
			 CKK_GENERIC_SECRET, sizeof(hkdf_a7_okm), CKR_OK,
			 hkdf_a7_okm);
	Do_ADBG_EndSubCase(c, NULL);
}

static void cktest_hkdf_template(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_HKDF_PARAMS params = {
		.bExtract = CK_TRUE,
		.bExpand = CK_TRUE,
		.prfHashMechanism = CKM_SHA256,
		.ulSaltType = CKF_HKDF_SALT_DATA,
		.pSalt = hkdf_long_salt,
		.ulSaltLen = sizeof(hkdf_long_salt),
		.pInfo = hkdf_info,
		.ulInfoLen = sizeof(hkdf_info),
	};

	/* RFC 2104 hashes a key longer than the block, as the salt is */
	Do_ADBG_BeginSubCase(c, "SHA-256, a 200-byte salt");
	cktest_hkdf_case(c, session, hkdf_ikm_0b, sizeof(hkdf_ikm_0b), &params,
			 CKK_GENERIC_SECRET, sizeof(hkdf_long_salt_okm),
			 CKR_OK, hkdf_long_salt_okm);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "An AES key, and no length to expand to");
	params.pSalt = hkdf_a1_salt;
	params.ulSaltLen = sizeof(hkdf_a1_salt);
	params.pInfo = hkdf_a1_info;
	params.ulInfoLen = sizeof(hkdf_a1_info);
	cktest_hkdf_case(c, session, hkdf_ikm_0b, sizeof(hkdf_ikm_0b), &params,
			 CKK_AES, sizeof(hkdf_a1_okm16), CKR_OK,
			 hkdf_a1_okm16);
	cktest_hkdf_case(c, session, hkdf_ikm_0b, sizeof(hkdf_ikm_0b), &params,
			 CKK_GENERIC_SECRET, 0, CKR_TEMPLATE_INCOMPLETE, NULL);
	Do_ADBG_EndSubCase(c, NULL);
}

/* The salt key must be a secret for derivation, as the base key */
static void cktest_hkdf_salt_key(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_HKDF_PARAMS params = {
		.bExtract = CK_TRUE,
		.bExpand = CK_TRUE,
		.prfHashMechanism = CKM_SHA256,
		.ulSaltType = CKF_HKDF_SALT_KEY,
		.pInfo = hkdf_a1_info,
		.ulInfoLen = sizeof(hkdf_a1_info),
	};
	uint8_t aes_value[16] = { };
	CK_OBJECT_HANDLE salt = CK_INVALID_HANDLE;

	Do_ADBG_BeginSubCase(c, "Salt key types and CKA_DERIVE");
	memcpy(aes_value, hkdf_a1_salt, sizeof(hkdf_a1_salt));

	/* A generic secret for derivation */
	if (ADBG_EXPECT_CK_OK(c, cktest_hkdf_key(session, CKK_GENERIC_SECRET,
						 CK_TRUE, hkdf_a1_salt,
						 sizeof(hkdf_a1_salt),
						 &salt))) {
		params.hSaltKey = salt;
		cktest_hkdf_case(c, session, hkdf_ikm_0b, sizeof(hkdf_ikm_0b),
				 &params, CKK_AES, sizeof(hkdf_a1_okm16),
				 CKR_OK, hkdf_a1_okm16);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, salt));
	}

	/* A generic secret not for derivation, an AES key for derivation */
	if (ADBG_EXPECT_CK_OK(c, cktest_hkdf_key(session, CKK_GENERIC_SECRET,
						 CK_FALSE, hkdf_a1_salt,
						 sizeof(hkdf_a1_salt),
						 &salt))) {
		params.hSaltKey = salt;
		cktest_hkdf_case(c, session, hkdf_ikm_0b, sizeof(hkdf_ikm_0b),
				 &params, CKK_AES, sizeof(hkdf_a1_okm16),
				 CKR_MECHANISM_PARAM_INVALID, NULL);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, salt));
	}

	if (ADBG_EXPECT_CK_OK(c, cktest_hkdf_key(session, CKK_AES, CK_TRUE,
						 aes_value, sizeof(aes_value),
						 &salt))) {
		params.hSaltKey = salt;
		cktest_hkdf_case(c, session, hkdf_ikm_0b, sizeof(hkdf_ikm_0b),
				 &params, CKK_AES, sizeof(hkdf_a1_okm16),
				 CKR_MECHANISM_PARAM_INVALID, NULL);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, salt));
	}

	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1050(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	cktest_hkdf_rfc5869(c, session);
	cktest_hkdf_template(c, session);
	cktest_hkdf_salt_key(c, session);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1050, xtest_pkcs11_test_1050,
		 "PKCS11: HKDF derive, more RFC 5869 values and checks");

/* HKDF with SHA-3, RFC 5869 A.1 inputs: Python 3.14 hmac / hashlib */
static const uint8_t hkdf_sha3_224_okm[] = {
	0x50, 0x58, 0x86, 0x7f, 0xc7, 0xbd, 0xb1, 0x18,
	0xce, 0x6a, 0x70, 0x3a, 0xdd, 0x6e, 0xdb, 0xf8,
	0xe2, 0xce, 0x21, 0xf5, 0x76, 0x6c, 0xfc, 0x2e,
	0x66, 0x2e, 0x1a, 0x36, 0xff, 0x69, 0x22, 0xfa,
	0x96, 0xfc, 0x14, 0x95, 0x17, 0xcf, 0x1e, 0x45,
	0x1f, 0xe6,
};

static const uint8_t hkdf_sha3_256_okm[] = {
	0x0c, 0x51, 0x60, 0x50, 0x1d, 0x65, 0x02, 0x1d,
	0xea, 0xf2, 0xc1, 0x4f, 0x5a, 0xbc, 0xe0, 0x4c,
	0x5b, 0xd2, 0x63, 0x5a, 0xbc, 0xee, 0xba, 0x61,
	0xc2, 0xed, 0xb6, 0xe8, 0xed, 0x72, 0x67, 0x49,
	0x00, 0x55, 0x77, 0x28, 0xf2, 0xc9, 0xf2, 0xc4,
	0xc1, 0x79,
};

static const uint8_t hkdf_sha3_384_okm[] = {
	0x13, 0x8d, 0x85, 0x21, 0xe5, 0xa3, 0x46, 0xa9,
	0xcb, 0x77, 0x0f, 0x76, 0x2b, 0x9c, 0x04, 0xd9,
	0xca, 0x31, 0x74, 0x09, 0xfb, 0x6a, 0x3e, 0xf9,
	0xcb, 0x90, 0x52, 0x28, 0x38, 0x55, 0x89, 0xae,
	0x88, 0x3b, 0xbe, 0x8b, 0x07, 0xb0, 0x09, 0xf0,
	0xe0, 0x8b,
};

static const uint8_t hkdf_sha3_512_okm[] = {
	0x40, 0xe9, 0xf1, 0x7e, 0x9b, 0xf2, 0xef, 0x99,
	0x42, 0x5c, 0x2b, 0x23, 0xcc, 0xdf, 0x20, 0xa0,
	0x18, 0xea, 0x55, 0x13, 0xf9, 0xae, 0x68, 0xe1,
	0xea, 0x8c, 0x62, 0x6d, 0xeb, 0x57, 0xdf, 0xa4,
	0xd5, 0x6c, 0x27, 0xcc, 0xf2, 0xa2, 0xa2, 0x44,
	0x88, 0xa5,
};

/* A CKK_HKDF base key, SHA-3 pseudo-random functions */
static void cktest_hkdf_sha3(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static const struct {
		const char *name;
		CK_MECHANISM_TYPE prf;
		const uint8_t *okm;
	} v[] = {
		{ "SHA3-224", CKM_SHA3_224, hkdf_sha3_224_okm },
		{ "SHA3-256", CKM_SHA3_256, hkdf_sha3_256_okm },
		{ "SHA3-384", CKM_SHA3_384, hkdf_sha3_384_okm },
		{ "SHA3-512", CKM_SHA3_512, hkdf_sha3_512_okm },
	};
	CK_HKDF_PARAMS params = {
		.bExtract = CK_TRUE,
		.bExpand = CK_TRUE,
		.ulSaltType = CKF_HKDF_SALT_DATA,
		.pSalt = hkdf_a1_salt,
		.ulSaltLen = sizeof(hkdf_a1_salt),
		.pInfo = hkdf_a1_info,
		.ulInfoLen = sizeof(hkdf_a1_info),
	};
	CK_ULONG len = sizeof(hkdf_sha3_224_okm);
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &cktest_hkdf_secret, sizeof(CK_OBJECT_CLASS) },
		{ CKA_KEY_TYPE, &cktest_hkdf_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_SENSITIVE, &cktest_hkdf_false, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &cktest_hkdf_true, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &len, sizeof(len) },
	};
	CK_MECHANISM mech = { CKM_HKDF_DERIVE, &params, sizeof(params) };
	CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t value[64] = { };
	CK_ATTRIBUTE get = { CKA_VALUE, value, sizeof(value) };
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, cktest_hkdf_key(session, CKK_HKDF, CK_TRUE,
						  hkdf_ikm_0b,
						  sizeof(hkdf_ikm_0b), &base)))
		return;

	for (n = 0; n < ARRAY_SIZE(v); n++) {
		Do_ADBG_BeginSubCase(c, "CKK_HKDF base key, %s", v[n].name);
		params.prfHashMechanism = v[n].prf;
		get.ulValueLen = sizeof(value);
		if (ADBG_EXPECT_CK_OK(c, C_DeriveKey(session, &mech, base,
						     tmpl, ARRAY_SIZE(tmpl),
						     &key))) {
			if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session,
								     key,
								     &get, 1)))
				ADBG_EXPECT_BUFFER(c, v[n].okm, len, value,
						   get.ulValueLen);
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
		}
		Do_ADBG_EndSubCase(c, NULL);
	}

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, base));
}

/* CKM_HKDF_KEY_GEN: a random CKK_HKDF key for derivation only */
static void cktest_hkdf_key_gen(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_ULONG len = 32;
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_VALUE_LEN, &len, sizeof(len) },
		{ CKA_DERIVE, &cktest_hkdf_true, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &cktest_hkdf_true, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE no_len_tmpl[] = {
		{ CKA_DERIVE, &cktest_hkdf_true, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE generic_tmpl[] = {
		{ CKA_KEY_TYPE, &cktest_hkdf_generic, sizeof(CK_KEY_TYPE) },
		{ CKA_VALUE_LEN, &len, sizeof(len) },
	};
	CK_HKDF_PARAMS params = {
		.bExtract = CK_TRUE,
		.bExpand = CK_TRUE,
		.prfHashMechanism = CKM_SHA256,
		.ulSaltType = CKF_HKDF_SALT_NULL,
	};
	CK_MECHANISM gen = { CKM_HKDF_KEY_GEN, NULL, 0 };
	CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
	CK_MECHANISM derive = { CKM_HKDF_DERIVE, &params, sizeof(params) };
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
	CK_KEY_TYPE type = CKK_VENDOR_DEFINED;
	CK_ULONG value_len = 0;
	CK_BBOOL local = CK_FALSE;
	CK_ATTRIBUTE get[] = {
		{ CKA_KEY_TYPE, &type, sizeof(type) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
		{ CKA_LOCAL, &local, sizeof(local) },
	};

	Do_ADBG_BeginSubCase(c, "CKM_HKDF_KEY_GEN");

	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKey(session, &gen, tmpl,
						ARRAY_SIZE(tmpl), &key)))
		goto out;

	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, key, get,
						     ARRAY_SIZE(get)))) {
		ADBG_EXPECT_COMPARE_UNSIGNED(c, type, ==, CKK_HKDF);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, value_len, ==, len);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, local, ==, CK_TRUE);
	}

	/* A key of HKDF, not of HMAC */
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_FUNCTION_NOT_PERMITTED,
			      C_SignInit(session, &hmac, key));

	/* The template need not give the class of the derived key */
	if (ADBG_EXPECT_CK_OK(c, C_DeriveKey(session, &derive, key, generic_tmpl,
					     ARRAY_SIZE(generic_tmpl), &derived)))
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, derived));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));

	/* No length, another key type */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      C_GenerateKey(session, &gen, no_len_tmpl,
					    ARRAY_SIZE(no_len_tmpl), &key));
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      C_GenerateKey(session, &gen, generic_tmpl,
					    ARRAY_SIZE(generic_tmpl), &key));
out:
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1051(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_HKDF_KEY_GEN,
						    &info))) {
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags, ==, CKF_GENERATE);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 1);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, 512);
	}

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	cktest_hkdf_sha3(c, session);
	cktest_hkdf_key_gen(c, session);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1051, xtest_pkcs11_test_1051,
		 "PKCS11: HKDF keys and SHA-3 pseudo-random functions");

/*
 * A derivation creates a secret key: a data object would hold the derived
 * value with no CKA_SENSITIVE / CKA_EXTRACTABLE and readable by anyone,
 * whatever the base key and its CKA_DERIVE_TEMPLATE allow.
 */
static void xtest_pkcs11_test_1052(ADBG_Case_t *c)
{
	CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
	CK_OBJECT_CLASS data = CKO_DATA;
	CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
	CK_KEY_TYPE aes = CKK_AES;
	uint8_t value[32] = { };
	CK_ATTRIBUTE hkdf_base_tmpl[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &generic, sizeof(generic) },
		{ CKA_VALUE, value, sizeof(value) },
		{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE aes_base_tmpl[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &aes, sizeof(aes) },
		{ CKA_VALUE, value, 16 },
		{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE data_tmpl[] = {
		{ CKA_CLASS, &data, sizeof(data) },
	};
	CK_HKDF_PARAMS hkdf_params = {
		.bExtract = CK_TRUE,
		.bExpand = CK_FALSE,
		.prfHashMechanism = CKM_SHA256,
		.ulSaltType = CKF_HKDF_SALT_NULL,
	};
	uint8_t aes_data[16] = { };
	CK_KEY_DERIVATION_STRING_DATA aes_params = {
		.pData = aes_data,
		.ulLen = sizeof(aes_data),
	};
	CK_MECHANISM hkdf = { CKM_HKDF_DERIVE, &hkdf_params,
			      sizeof(hkdf_params) };
	CK_MECHANISM aes_ecb = { CKM_AES_ECB_ENCRYPT_DATA, &aes_params,
				 sizeof(aes_params) };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE out = CK_INVALID_HANDLE;
	uint8_t leaked[64] = { };
	CK_ATTRIBUTE get = { CKA_VALUE, leaked, sizeof(leaked) };
	CK_SLOT_ID slot = 0;
	CK_RV rv = CKR_GENERAL_ERROR;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "HKDF of a sensitive key into a data object");
	if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, hkdf_base_tmpl,
						ARRAY_SIZE(hkdf_base_tmpl),
						&base))) {
		rv = C_DeriveKey(session, &hkdf, base, data_tmpl,
				 ARRAY_SIZE(data_tmpl), &out);
		if (rv == CKR_OK) {
			if (C_GetAttributeValue(session, out, &get, 1) ==
			    CKR_OK)
				Do_ADBG_Log("data object holds %lu derived bytes",
					    get.ulValueLen);
			C_DestroyObject(session, out);
		}
		ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT, rv);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, base));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "AES-ECB-ENCRYPT-DATA into a data object");
	get.ulValueLen = sizeof(leaked);
	if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, aes_base_tmpl,
						ARRAY_SIZE(aes_base_tmpl),
						&base))) {
		rv = C_DeriveKey(session, &aes_ecb, base, data_tmpl,
				 ARRAY_SIZE(data_tmpl), &out);
		if (rv == CKR_OK) {
			if (C_GetAttributeValue(session, out, &get, 1) ==
			    CKR_OK)
				Do_ADBG_Log("data object holds %lu derived bytes",
					    get.ulValueLen);
			C_DestroyObject(session, out);
		}
		ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT, rv);
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, base));
	}
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1052, xtest_pkcs11_test_1052,
		 "PKCS11: a derivation creates a secret key");

/*
 * CKM_HKDF_DATA: values computed with Python 3.14 hmac, expand only from
 * a 32-byte PRK 0x20..0x3f, or extract and expand with salt "salt"
 */
static uint8_t hkdf_data_prk[32] = {
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
};

/* RFC 8446 HkdfLabel: length 12, "tls13 iv", no context */
static uint8_t hkdf_data_tls13_iv_info[] = {
	0x00, 0x0c, 0x08, 't', 'l', 's', '1', '3', ' ', 'i', 'v', 0x00,
};

static const uint8_t hkdf_data_tls13_iv[] = {
	0xe0, 0xa1, 0x9f, 0x74, 0x44, 0x4f, 0x6a, 0xd9,
	0xab, 0x16, 0x0d, 0x17,
};

/* The HKDF TLS Token profile writing: length 12, "tls iv", a zero */
static uint8_t hkdf_data_profile_iv_info[] = {
	0x00, 0x0c, 't', 'l', 's', ' ', 'i', 'v', 0x00,
};

static const uint8_t hkdf_data_profile_iv[] = {
	0x32, 0x88, 0x56, 0x7d, 0xb4, 0x4c, 0x2d, 0xce,
	0x58, 0xe9, 0x18, 0xf4,
};

/* "tls13 iv" with a length 16 that is not the data length 12 */
static uint8_t hkdf_data_wrong_len_info[] = {
	0x00, 0x10, 0x08, 't', 'l', 's', '1', '3', ' ', 'i', 'v', 0x00,
};

static uint8_t hkdf_data_salt[] = { 's', 'a', 'l', 't' };
static uint8_t hkdf_data_app_info[] = { 'a', 'p', 'p' };

static const uint8_t hkdf_data_readable_okm[] = {
	0x43, 0x0f, 0x5c, 0x90, 0x62, 0x48, 0xae, 0xc0,
	0x94, 0x22, 0x8a, 0x8a, 0x55, 0xc6, 0xc3, 0x63,
};

static CK_RV cktest_hkdf_data_key(CK_SESSION_HANDLE session, CK_BBOOL readable,
				  CK_OBJECT_HANDLE *key)
{
	CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
	CK_KEY_TYPE generic = CKK_GENERIC_SECRET;
	CK_BBOOL sensitive = !readable;
	CK_BBOOL extractable = readable;
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &generic, sizeof(generic) },
		{ CKA_VALUE, hkdf_data_prk, sizeof(hkdf_data_prk) },
		{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &sensitive, sizeof(sensitive) },
		{ CKA_EXTRACTABLE, &extractable, sizeof(extractable) },
	};

	return C_CreateObject(session, tmpl, ARRAY_SIZE(tmpl), key);
}

/* Derive a data object of @len bytes; compare its value if @expected */
static void cktest_hkdf_data(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			     CK_OBJECT_HANDLE base, CK_HKDF_PARAMS *params,
			     CK_OBJECT_CLASS class, CK_ULONG len,
			     CK_RV expected_rv, const uint8_t *expected)
{
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_VALUE_LEN, &len, sizeof(len) },
	};
	CK_MECHANISM mech = { CKM_HKDF_DATA, params, sizeof(*params) };
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	CK_OBJECT_CLASS got_class = CKO_VENDOR_DEFINED;
	CK_ULONG value_len = 0;
	uint8_t value[64] = { };
	CK_ATTRIBUTE get[] = {
		{ CKA_CLASS, &got_class, sizeof(got_class) },
		{ CKA_VALUE, value, sizeof(value) },
	};
	CK_ATTRIBUTE get_len = { CKA_VALUE_LEN, &value_len,
				 sizeof(value_len) };

	if (!ADBG_EXPECT_CK_RESULT(c, expected_rv,
				   C_DeriveKey(session, &mech, base, tmpl,
					       ARRAY_SIZE(tmpl), &obj)) ||
	    expected_rv != CKR_OK)
		return;

	if (ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, obj, get,
						     ARRAY_SIZE(get)))) {
		ADBG_EXPECT_COMPARE_UNSIGNED(c, got_class, ==, CKO_DATA);
		ADBG_EXPECT_BUFFER(c, expected, len, value, get[1].ulValueLen);
	}
	/* A data object has no CKA_VALUE_LEN */
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_TYPE_INVALID,
			      C_GetAttributeValue(session, obj, &get_len, 1));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj));
}

static void xtest_pkcs11_test_1053(ADBG_Case_t *c)
{
	CK_HKDF_PARAMS expand = {
		.bExtract = CK_FALSE,
		.bExpand = CK_TRUE,
		.prfHashMechanism = CKM_SHA256,
		.ulSaltType = CKF_HKDF_SALT_NULL,
	};
	CK_HKDF_PARAMS both = {
		.bExtract = CK_TRUE,
		.bExpand = CK_TRUE,
		.prfHashMechanism = CKM_SHA256,
		.ulSaltType = CKF_HKDF_SALT_DATA,
		.pSalt = hkdf_data_salt,
		.ulSaltLen = sizeof(hkdf_data_salt),
		.pInfo = hkdf_data_app_info,
		.ulInfoLen = sizeof(hkdf_data_app_info),
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE sensitive = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE readable = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_HKDF_DATA,
						    &info)))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags, ==, CKF_DERIVE);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	if (!ADBG_EXPECT_CK_OK(c, cktest_hkdf_data_key(session, CK_FALSE,
						       &sensitive)) ||
	    !ADBG_EXPECT_CK_OK(c, cktest_hkdf_data_key(session, CK_TRUE,
						       &readable)))
		goto out_close_session;

	Do_ADBG_BeginSubCase(c, "TLS IVs from a sensitive key");
	expand.pInfo = hkdf_data_tls13_iv_info;
	expand.ulInfoLen = sizeof(hkdf_data_tls13_iv_info);
	cktest_hkdf_data(c, session, sensitive, &expand, CKO_DATA, 12, CKR_OK,
			 hkdf_data_tls13_iv);
	expand.pInfo = hkdf_data_profile_iv_info;
	expand.ulInfoLen = sizeof(hkdf_data_profile_iv_info);
	cktest_hkdf_data(c, session, sensitive, &expand, CKO_DATA, 12, CKR_OK,
			 hkdf_data_profile_iv);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Other requests on a sensitive key");
	/* The length in the label is not the data length */
	expand.pInfo = hkdf_data_wrong_len_info;
	expand.ulInfoLen = sizeof(hkdf_data_wrong_len_info);
	cktest_hkdf_data(c, session, sensitive, &expand, CKO_DATA, 12,
			 CKR_MECHANISM_PARAM_INVALID, NULL);
	/* Another label */
	expand.pInfo = hkdf_data_app_info;
	expand.ulInfoLen = sizeof(hkdf_data_app_info);
	cktest_hkdf_data(c, session, sensitive, &expand, CKO_DATA, 12,
			 CKR_MECHANISM_PARAM_INVALID, NULL);
	/* An IV label, but extract first: the PRK of the key */
	both.pInfo = hkdf_data_tls13_iv_info;
	both.ulInfoLen = sizeof(hkdf_data_tls13_iv_info);
	cktest_hkdf_data(c, session, sensitive, &both, CKO_DATA, 12,
			 CKR_MECHANISM_PARAM_INVALID, NULL);
	both.pInfo = hkdf_data_app_info;
	both.ulInfoLen = sizeof(hkdf_data_app_info);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Any request on a readable key");
	cktest_hkdf_data(c, session, readable, &both, CKO_DATA,
			 sizeof(hkdf_data_readable_okm), CKR_OK,
			 hkdf_data_readable_okm);
	/* A sensitive salt key */
	both.ulSaltType = CKF_HKDF_SALT_KEY;
	both.pSalt = NULL;
	both.ulSaltLen = 0;
	both.hSaltKey = sensitive;
	cktest_hkdf_data(c, session, readable, &both, CKO_DATA,
			 sizeof(hkdf_data_readable_okm),
			 CKR_MECHANISM_PARAM_INVALID, NULL);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "A data object only");
	expand.pInfo = hkdf_data_tls13_iv_info;
	expand.ulInfoLen = sizeof(hkdf_data_tls13_iv_info);
	cktest_hkdf_data(c, session, sensitive, &expand, CKO_SECRET_KEY, 12,
			 CKR_TEMPLATE_INCONSISTENT, NULL);
	Do_ADBG_EndSubCase(c, NULL);

out_close_session:
	if (readable != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, readable));
	if (sensitive != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, sensitive));
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1053, xtest_pkcs11_test_1053,
		 "PKCS11: CKM_HKDF_DATA for TLS IVs and readable keys");

/*
 * A sensitive value reaches no one: not through a search template, nor
 * through an unwrapped data object
 */
static void xtest_pkcs11_test_1054(ADBG_Case_t *c)
{
	CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
	CK_OBJECT_CLASS data = CKO_DATA;
	CK_KEY_TYPE aes = CKK_AES;
	uint8_t value[16] = {
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	};
	uint8_t plain[16] = {
		'n', 'o', 't', ' ', 'f', 'o', 'r', ' ',
		'y', 'o', 'u', 'r', ' ', 'e', 'y', 'e',
	};
	CK_ATTRIBUTE key_tmpl[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &aes, sizeof(aes) },
		{ CKA_VALUE, value, sizeof(value) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_UNWRAP, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	/* The same value, readable, to encrypt the data to unwrap */
	CK_ATTRIBUTE enc_tmpl[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &aes, sizeof(aes) },
		{ CKA_VALUE, value, sizeof(value) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_ENCRYPT, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE find_tmpl[] = {
		{ CKA_VALUE, value, sizeof(value) },
	};
	CK_ATTRIBUTE data_tmpl[] = {
		{ CKA_CLASS, &data, sizeof(data) },
	};
	CK_MECHANISM ecb = { CKM_AES_ECB, NULL, 0 };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE enc = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE found[2] = { CK_INVALID_HANDLE, CK_INVALID_HANDLE };
	CK_OBJECT_HANDLE out = CK_INVALID_HANDLE;
	CK_ULONG count = 0;
	uint8_t wrapped[16] = { };
	CK_ULONG wrapped_len = sizeof(wrapped);
	uint8_t leaked[32] = { };
	CK_ATTRIBUTE get = { CKA_VALUE, leaked, sizeof(leaked) };
	CK_SLOT_ID slot = 0;
	CK_RV rv = CKR_GENERAL_ERROR;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, key_tmpl,
						 ARRAY_SIZE(key_tmpl), &key)))
		goto out_close_session;
	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, enc_tmpl,
						 ARRAY_SIZE(enc_tmpl), &enc)))
		goto out_destroy;

	Do_ADBG_BeginSubCase(c, "Search with the value of a sensitive key");
	/* Only the non-sensitive key, of the same value, matches */
	if (ADBG_EXPECT_CK_OK(c, C_FindObjectsInit(session, find_tmpl,
						   ARRAY_SIZE(find_tmpl)))) {
		ADBG_EXPECT_CK_OK(c, C_FindObjects(session, found,
						   ARRAY_SIZE(found), &count));
		ADBG_EXPECT_COMPARE_UNSIGNED(c, count, ==, 1);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, found[0], ==, enc);
		ADBG_EXPECT_CK_OK(c, C_FindObjectsFinal(session));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Unwrap into a data object");
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &ecb, enc)) &&
	    ADBG_EXPECT_CK_OK(c, C_Encrypt(session, plain, sizeof(plain),
					   wrapped, &wrapped_len))) {
		rv = C_UnwrapKey(session, &ecb, key, wrapped, wrapped_len,
				 data_tmpl, ARRAY_SIZE(data_tmpl), &out);
		if (rv == CKR_OK) {
			if (C_GetAttributeValue(session, out, &get, 1) ==
			    CKR_OK)
				Do_ADBG_Log("data object holds %lu decrypted bytes",
					    get.ulValueLen);
			C_DestroyObject(session, out);
		}
		ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT, rv);
	}
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, enc));
out_destroy:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
out_close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1054, xtest_pkcs11_test_1054,
		 "PKCS11: no sensitive value through search or unwrap");

/*
 * curve448 of PKCS#11 v3.2 section 6.3: X448 (CKK_EC_MONTGOMERY) and
 * Ed448 (CKK_EC_EDWARDS), with the RFC 7748 and RFC 8032 vectors of
 * regression_4000_data.h. CKA_EC_PARAMS names a curve by the printable
 * string of RFC 7748 / RFC 8032 or by the object identifier of RFC 8410.
 */
static uint8_t cktest_curve448_name[] = {
	0x13, 0x08, 'c', 'u', 'r', 'v', 'e', '4', '4', '8',
};

static uint8_t cktest_x448_oid[] = { 0x06, 0x03, 0x2b, 0x65, 0x6f };

static uint8_t cktest_edwards448_name[] = {
	0x13, 0x0a, 'e', 'd', 'w', 'a', 'r', 'd', 's', '4', '4', '8',
};

static uint8_t cktest_ed448_oid[] = { 0x06, 0x03, 0x2b, 0x65, 0x71 };

static uint8_t cktest_ed25519_oid[] = { 0x06, 0x03, 0x2b, 0x65, 0x70 };

#define CKTEST_X448_SIZE	56
#define CKTEST_ED448_KEY_SIZE	57
#define CKTEST_ED448_SIG_SIZE	114

/* Whether the token offers curve448 for @mech: a largest field of 448 */
static bool cktest_curve448_offered(ADBG_Case_t *c, CK_SLOT_ID slot,
				    CK_MECHANISM_TYPE mech)
{
	CK_MECHANISM_INFO info = { };

	if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, mech, &info)))
		return false;

	ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 255);
	if (info.ulMaxKeySize != 448) {
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, 255);
		Do_ADBG_Log("curve448 not supported: skip test");
		return false;
	}

	return true;
}

/*
 * Derive the 56-byte X448 secret of @key and @peer: expect @expected_rv,
 * and on success return the secret in @secret, of CKTEST_X448_SIZE bytes.
 */
static bool cktest_x448_derive(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       CK_OBJECT_HANDLE key, const uint8_t *peer,
			       size_t peer_len, CK_RV expected_rv,
			       uint8_t *secret)
{
	CK_OBJECT_CLASS secret_class = CKO_SECRET_KEY;
	CK_KEY_TYPE secret_type = CKK_GENERIC_SECRET;
	CK_ULONG secret_len = CKTEST_X448_SIZE;
	CK_ATTRIBUTE tmpl[] = {
		{ CKA_CLASS, &secret_class, sizeof(secret_class) },
		{ CKA_KEY_TYPE, &secret_type, sizeof(secret_type) },
		{ CKA_VALUE_LEN, &secret_len, sizeof(secret_len) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ECDH1_DERIVE_PARAMS params = { };
	CK_MECHANISM mech = { CKM_ECDH1_DERIVE, &params, sizeof(params) };
	CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
	CK_ATTRIBUTE get = { CKA_VALUE, secret, CKTEST_X448_SIZE };
	bool ret = false;

	params.kdf = CKD_NULL;
	params.pPublicData = (CK_BYTE_PTR)peer;
	params.ulPublicDataLen = peer_len;

	if (!ADBG_EXPECT_CK_RESULT(c, expected_rv,
				   C_DeriveKey(session, &mech, key, tmpl,
					       ARRAY_SIZE(tmpl), &derived)))
		return false;
	if (expected_rv != CKR_OK)
		return true;

	ret = ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, derived, &get,
						       1)) &&
	      ADBG_EXPECT_COMPARE_UNSIGNED(c, get.ulValueLen, ==,
					   CKTEST_X448_SIZE);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, derived));

	return ret;
}

static void xtest_pkcs11_test_1057(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	CK_MECHANISM gen = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, NULL, 0 };
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_EC_PARAMS, cktest_x448_oid, sizeof(cktest_x448_oid) },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	uint8_t point[CKTEST_X448_SIZE + 1] = { };
	CK_ATTRIBUTE get_point = { CKA_EC_POINT, point, sizeof(point) };
	CK_OBJECT_HANDLE alice = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE bob = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	uint8_t secret1[CKTEST_X448_SIZE] = { };
	uint8_t secret2[CKTEST_X448_SIZE] = { };

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!cktest_curve448_offered(c, slot, CKM_EC_MONTGOMERY_KEY_PAIR_GEN))
		goto out_close_lib;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "X448 of RFC 7748 section 6.2");

	/* Alice's key by the name of the curve, Bob's by its identifier */
	if (!ADBG_EXPECT_CK_OK(c, cktest_x25519_import(session,
				cktest_curve448_name,
				sizeof(cktest_curve448_name),
				(uint8_t *)x448_rfc_7748_6_2_alice_private,
				CKTEST_X448_SIZE, &alice)) ||
	    !ADBG_EXPECT_CK_OK(c, cktest_x25519_import(session,
				cktest_x448_oid, sizeof(cktest_x448_oid),
				(uint8_t *)x448_rfc_7748_6_2_bob_private,
				CKTEST_X448_SIZE, &bob)))
		goto out_sub;

	if (cktest_x448_derive(c, session, alice, x448_rfc_7748_6_2_alice_peer,
			       CKTEST_X448_SIZE, CKR_OK, secret1))
		ADBG_EXPECT_BUFFER(c, x448_rfc_7748_6_2_alice_secret,
				   CKTEST_X448_SIZE, secret1,
				   CKTEST_X448_SIZE);
	if (cktest_x448_derive(c, session, bob, x448_rfc_7748_6_2_bob_peer,
			       CKTEST_X448_SIZE, CKR_OK, secret2))
		ADBG_EXPECT_BUFFER(c, x448_rfc_7748_6_2_bob_secret,
				   CKTEST_X448_SIZE, secret2,
				   CKTEST_X448_SIZE);

	/* A public value of the size of X25519 is not one of X448 */
	cktest_x448_derive(c, session, alice, x448_rfc_7748_6_2_alice_peer,
			   32, CKR_MECHANISM_PARAM_INVALID, NULL);

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Generated X448 key pair");

	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKeyPair(session, &gen, pub_tmpl,
						    ARRAY_SIZE(pub_tmpl),
						    priv_tmpl,
						    ARRAY_SIZE(priv_tmpl),
						    &pub, &priv)) ||
	    !ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, pub,
						      &get_point, 1)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, get_point.ulValueLen, ==,
					  CKTEST_X448_SIZE))
		goto out_sub;

	/* The generated key and Alice's agree on a secret */
	if (cktest_x448_derive(c, session, alice, point, CKTEST_X448_SIZE,
			       CKR_OK, secret1) &&
	    cktest_x448_derive(c, session, priv,
			       x448_rfc_7748_6_2_alice_public,
			       CKTEST_X448_SIZE, CKR_OK, secret2))
		ADBG_EXPECT_BUFFER(c, secret1, CKTEST_X448_SIZE, secret2,
				   CKTEST_X448_SIZE);
out_sub:
	Do_ADBG_EndSubCase(c, NULL);
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	if (bob != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, bob));
	if (alice != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, alice));
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1057, xtest_pkcs11_test_1057,
		 "PKCS11: X448 key pairs and ECDH");

struct cktest_ed448_vect {
	const uint8_t *private;
	const uint8_t *public;
	const uint8_t *msg;
	size_t msg_len;
	const uint8_t *context;
	size_t context_len;
	CK_BBOOL prehash;
	const uint8_t *sig;
};

static const struct cktest_ed448_vect cktest_ed448_vects[] = {
	{
		.private = ed448_rfc_8032_7_4_1_private,
		.public = ed448_rfc_8032_7_4_1_public,
		.msg = ed448_rfc_8032_7_4_1_msg,
		.msg_len = 0,
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_1_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_2_private,
		.public = ed448_rfc_8032_7_4_2_public,
		.msg = ed448_rfc_8032_7_4_2_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_2_msg),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_2_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_3_private,
		.public = ed448_rfc_8032_7_4_3_public,
		.msg = ed448_rfc_8032_7_4_3_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_3_msg),
		.context = ed448_rfc_8032_7_4_3_context,
		.context_len = sizeof(ed448_rfc_8032_7_4_3_context),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_3_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_4_private,
		.public = ed448_rfc_8032_7_4_4_public,
		.msg = ed448_rfc_8032_7_4_4_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_4_msg),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_4_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_5_private,
		.public = ed448_rfc_8032_7_4_5_public,
		.msg = ed448_rfc_8032_7_4_5_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_5_msg),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_5_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_6_private,
		.public = ed448_rfc_8032_7_4_6_public,
		.msg = ed448_rfc_8032_7_4_6_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_6_msg),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_6_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_7_private,
		.public = ed448_rfc_8032_7_4_7_public,
		.msg = ed448_rfc_8032_7_4_7_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_7_msg),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_7_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_8_private,
		.public = ed448_rfc_8032_7_4_8_public,
		.msg = ed448_rfc_8032_7_4_8_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_8_msg),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_8_sig,
	},
	{
		.private = ed448_rfc_8032_7_4_9_private,
		.public = ed448_rfc_8032_7_4_9_public,
		.msg = ed448_rfc_8032_7_4_9_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_4_9_msg),
		.prehash = CK_FALSE,
		.sig = ed448_rfc_8032_7_4_9_sig,
	},
	{
		.private = ed448_rfc_8032_7_5_1_private,
		.public = ed448_rfc_8032_7_5_1_public,
		.msg = ed448_rfc_8032_7_5_1_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_5_1_msg),
		.prehash = CK_TRUE,
		.sig = ed448_rfc_8032_7_5_1_sig,
	},
	{
		.private = ed448_rfc_8032_7_5_2_private,
		.public = ed448_rfc_8032_7_5_2_public,
		.msg = ed448_rfc_8032_7_5_2_msg,
		.msg_len = sizeof(ed448_rfc_8032_7_5_2_msg),
		.context = ed448_rfc_8032_7_5_2_context,
		.context_len = sizeof(ed448_rfc_8032_7_5_2_context),
		.prehash = CK_TRUE,
		.sig = ed448_rfc_8032_7_5_2_sig,
	},
};

/* Import an Ed448 key pair named by @params, the TA way: the private key
 * also holds the public value in CKA_EC_POINT
 */
static bool cktest_ed448_import(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				const struct cktest_ed448_vect *v,
				uint8_t *params, size_t params_len,
				CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv)
{
	CK_OBJECT_CLASS pub_class = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY;
	CK_KEY_TYPE key_type = CKK_EC_EDWARDS;
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_CLASS, &pub_class, sizeof(pub_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, params, params_len },
		{ CKA_EC_POINT, (CK_VOID_PTR)v->public, CKTEST_ED448_KEY_SIZE },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_CLASS, &priv_class, sizeof(priv_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, params, params_len },
		{ CKA_VALUE, (CK_VOID_PTR)v->private, CKTEST_ED448_KEY_SIZE },
		{ CKA_EC_POINT, (CK_VOID_PTR)v->public, CKTEST_ED448_KEY_SIZE },
	};

	return ADBG_EXPECT_CK_OK(c, C_CreateObject(session, pub_tmpl,
						   ARRAY_SIZE(pub_tmpl), pub)) &&
	       ADBG_EXPECT_CK_OK(c, C_CreateObject(session, priv_tmpl,
						   ARRAY_SIZE(priv_tmpl),
						   priv));
}

/* Sign @msg with @priv, verify with @pub; compare with @expected if set */
static bool cktest_eddsa_sign_verify(ADBG_Case_t *c,
				     CK_SESSION_HANDLE session,
				     CK_MECHANISM *mech, CK_OBJECT_HANDLE pub,
				     CK_OBJECT_HANDLE priv, const uint8_t *msg,
				     size_t msg_len, size_t sig_size,
				     const uint8_t *expected)
{
	uint8_t sig[CKTEST_ED448_SIG_SIZE] = { };
	CK_ULONG sig_len = sizeof(sig);

	if (!ADBG_EXPECT_CK_OK(c, C_SignInit(session, mech, priv)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)msg, msg_len,
					 sig, &sig_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, sig_size))
		return false;

	if (expected && !ADBG_EXPECT_BUFFER(c, expected, sig_size, sig,
					    sig_len))
		return false;

	if (!ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, mech, pub)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Verify(session, (CK_BYTE_PTR)msg,
					   msg_len, sig, sig_len)))
		return false;

	/* A changed signature does not verify */
	sig[sig_len - 2] ^= 0x01;
	return ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, mech, pub)) &&
	       ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
				     C_Verify(session, (CK_BYTE_PTR)msg,
					      msg_len, sig, sig_len));
}

/* Generate a key pair named by @params and sign and verify with it */
static void cktest_eddsa_generated(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				   uint8_t *params, size_t params_len,
				   size_t sig_size)
{
	CK_MECHANISM gen = { CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL, 0 };
	CK_MECHANISM pure = { CKM_EDDSA, NULL, 0 };
	CK_EDDSA_PARAMS ph_params = { };
	CK_MECHANISM ph = { CKM_EDDSA, &ph_params, sizeof(ph_params) };
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_EC_PARAMS, params, params_len },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	static const uint8_t msg[] = { 'p', 'k', 'c', 's', '1', '1' };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKeyPair(session, &gen, pub_tmpl,
						    ARRAY_SIZE(pub_tmpl),
						    priv_tmpl,
						    ARRAY_SIZE(priv_tmpl),
						    &pub, &priv)))
		return;

	/* Without a parameter: pure EdDSA */
	cktest_eddsa_sign_verify(c, session, &pure, pub, priv, msg,
				 sizeof(msg), sig_size, NULL);

	/* A curve of RFC 8410 is pure EdDSA only (PKCS#11 3.2 6.3.14) */
	ph_params.phFlag = CK_TRUE;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_SignInit(session, &ph, priv));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
}

/*
 * Import an Edwards key with values of @value_len and @point_len bytes
 * (0: no such attribute), which does not fit the curve of @params: the
 * TA refuses it with CKR_ATTRIBUTE_VALUE_INVALID.
 */
static void cktest_edwards_bad_size(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				    uint8_t *params, size_t params_len,
				    CK_OBJECT_CLASS cls, size_t value_len,
				    size_t point_len)
{
	CK_KEY_TYPE key_type = CKK_EC_EDWARDS;
	CK_ATTRIBUTE_TYPE usage = CKA_VERIFY;
	CK_BBOOL t = CK_TRUE;
	uint8_t value[64] = { 1 };
	uint8_t point[64] = { 2 };
	CK_ATTRIBUTE tmpl[6] = {
		{ CKA_CLASS, &cls, sizeof(cls) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_EC_PARAMS, params, params_len },
		{ usage, &t, sizeof(t) },
	};
	CK_ULONG count = 4;
	CK_OBJECT_HANDLE hdl = CK_INVALID_HANDLE;
	CK_RV rv = CKR_GENERAL_ERROR;

	if (cls == CKO_PRIVATE_KEY)
		tmpl[3].type = CKA_SIGN;
	if (value_len) {
		tmpl[count].type = CKA_VALUE;
		tmpl[count].pValue = value;
		tmpl[count].ulValueLen = value_len;
		count++;
	}
	if (point_len) {
		tmpl[count].type = CKA_EC_POINT;
		tmpl[count].pValue = point;
		tmpl[count].ulValueLen = point_len;
		count++;
	}

	Do_ADBG_Log("%s key, CKA_VALUE %zu, CKA_EC_POINT %zu bytes",
		    cls == CKO_PRIVATE_KEY ? "private" : "public", value_len,
		    point_len);
	rv = C_CreateObject(session, tmpl, count, &hdl);
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID, rv);
	if (rv == CKR_OK)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, hdl));
}

static void xtest_pkcs11_test_1058(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	CK_EDDSA_PARAMS params = { };
	CK_MECHANISM mech = { CKM_EDDSA, &params, sizeof(params) };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!cktest_curve448_offered(c, slot, CKM_EC_EDWARDS_KEY_PAIR_GEN) ||
	    !cktest_curve448_offered(c, slot, CKM_EDDSA))
		goto out_close_lib;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot,
						CKF_SERIAL_SESSION |
						CKF_RW_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(cktest_ed448_vects); n++) {
		const struct cktest_ed448_vect *v = cktest_ed448_vects + n;
		bool ok = false;

		Do_ADBG_BeginSubCase(c, "Ed448 of RFC 8032, vector %zu", n);

		params.phFlag = v->prehash;
		params.pContextData = (CK_BYTE_PTR)v->context;
		params.ulContextDataLen = v->context_len;

		if (cktest_ed448_import(c, session, v, cktest_edwards448_name,
					sizeof(cktest_edwards448_name), &pub,
					&priv))
			ok = cktest_eddsa_sign_verify(c, session, &mech, pub,
						      priv, v->msg, v->msg_len,
						      CKTEST_ED448_SIG_SIZE,
						      v->sig);

		if (priv != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
		if (pub != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
		priv = CK_INVALID_HANDLE;
		pub = CK_INVALID_HANDLE;

		Do_ADBG_EndSubCase(c, NULL);
		if (!ok)
			goto out;
	}

	Do_ADBG_BeginSubCase(c, "Generated id-Ed448 key pair");
	cktest_eddsa_generated(c, session, cktest_ed448_oid,
			       sizeof(cktest_ed448_oid), CKTEST_ED448_SIG_SIZE);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Generated id-Ed25519 key pair");
	cktest_eddsa_generated(c, session, cktest_ed25519_oid,
			       sizeof(cktest_ed25519_oid), 64);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Edwards keys of sizes not of their curve");
	/* Ed25519: 32 bytes; a public value in a DER OCTET STRING is 34 */
	cktest_edwards_bad_size(c, session, cktest_ed25519_oid,
				sizeof(cktest_ed25519_oid), CKO_PRIVATE_KEY,
				31, 32);
	cktest_edwards_bad_size(c, session, cktest_ed25519_oid,
				sizeof(cktest_ed25519_oid), CKO_PRIVATE_KEY,
				32, 33);
	cktest_edwards_bad_size(c, session, cktest_ed25519_oid,
				sizeof(cktest_ed25519_oid), CKO_PUBLIC_KEY,
				0, 31);
	cktest_edwards_bad_size(c, session, cktest_ed25519_oid,
				sizeof(cktest_ed25519_oid), CKO_PUBLIC_KEY,
				0, 34);
	/* Ed448: 57 bytes */
	cktest_edwards_bad_size(c, session, cktest_ed448_oid,
				sizeof(cktest_ed448_oid), CKO_PRIVATE_KEY,
				56, 57);
	cktest_edwards_bad_size(c, session, cktest_ed448_oid,
				sizeof(cktest_ed448_oid), CKO_PUBLIC_KEY,
				0, 58);
	Do_ADBG_EndSubCase(c, NULL);
out:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1058, xtest_pkcs11_test_1058,
		 "PKCS11: Ed448 and EdDSA curves of RFC 8410");

/*
 * CKM_RSA_X_509, raw RSA: the key ac_rsassa_vect2 (2048 bits, e = 65537),
 * the message below padded on the left with zeros to the modulus size.
 * The signature is m^d mod n and the ciphertext m^e mod n, computed with
 * Python and checked by the inverse exponentiation.
 */
static const uint8_t rsa_x_509_message[] = {
	'R', 'a', 'w', ' ', 'R', 'S', 'A', ' ', 'f', 'o', 'r', ' ',
	'C', 'K', 'M', '_', 'R', 'S', 'A', '_', 'X', '_', '5', '0', '9',
};

static const uint8_t rsa_x_509_signature[] = {
	0x67, 0xf4, 0x1f, 0x0f, 0xdd, 0x33, 0xc2, 0xaa,
	0x93, 0xe4, 0x5e, 0xb1, 0x9f, 0xea, 0xcc, 0x55,
	0xfa, 0x2a, 0x04, 0x51, 0xbc, 0xb5, 0xc7, 0x58,
	0x21, 0xac, 0x45, 0x9d, 0xf3, 0x38, 0x2e, 0x62,
	0x42, 0xec, 0x34, 0xd8, 0x0a, 0x14, 0xfc, 0x9b,
	0x92, 0x60, 0x2b, 0xa8, 0x3c, 0x62, 0x4c, 0xae,
	0x0a, 0x12, 0xda, 0x46, 0x68, 0x66, 0xe9, 0xf2,
	0xac, 0xb2, 0x6d, 0x56, 0xbe, 0x51, 0xb6, 0x93,
	0xe9, 0x3f, 0x69, 0xae, 0x92, 0x68, 0xca, 0x3f,
	0x55, 0xc3, 0x99, 0xaa, 0x4f, 0x88, 0x0c, 0xb6,
	0x79, 0x75, 0x0f, 0xdf, 0x45, 0x6a, 0x4f, 0x71,
	0xcf, 0x84, 0x96, 0xcf, 0x49, 0x01, 0xcc, 0x2a,
	0xc1, 0x59, 0x63, 0xd4, 0xd1, 0xfd, 0x12, 0x23,
	0x80, 0xee, 0x45, 0x60, 0x21, 0x1f, 0x84, 0x43,
	0x98, 0xa0, 0x0b, 0xce, 0x17, 0x98, 0x87, 0x9a,
	0x9b, 0xd6, 0xe9, 0x29, 0xd2, 0x5c, 0x60, 0x68,
	0x52, 0xc7, 0x7d, 0x74, 0x14, 0x9a, 0x8a, 0xc4,
	0x65, 0xa6, 0x7d, 0x2a, 0x16, 0x36, 0x6d, 0xa0,
	0x9a, 0xc5, 0xbb, 0xda, 0x8c, 0xe4, 0xf8, 0x4e,
	0x81, 0xa6, 0x81, 0x4d, 0xc8, 0xa6, 0xb6, 0x36,
	0x7a, 0x0f, 0x69, 0x96, 0x96, 0x7f, 0x2a, 0xad,
	0xe9, 0xbf, 0xad, 0x34, 0xd5, 0x15, 0x22, 0xef,
	0x54, 0x17, 0x47, 0x9e, 0x09, 0xec, 0xb8, 0xe4,
	0x00, 0x46, 0x85, 0xbd, 0xfc, 0x67, 0x9f, 0x8e,
	0x5a, 0x36, 0x31, 0xb3, 0x78, 0x3f, 0xa9, 0xb7,
	0xa3, 0x1b, 0x8c, 0xfa, 0x2b, 0x8f, 0xab, 0x59,
	0xf5, 0x69, 0x0c, 0xf3, 0x69, 0x99, 0xaf, 0xee,
	0x6b, 0xac, 0xfd, 0x93, 0xe0, 0x96, 0x61, 0x85,
	0xce, 0xa5, 0x34, 0xaf, 0x38, 0x7b, 0xd8, 0x1d,
	0x89, 0x26, 0x95, 0x66, 0x08, 0xb8, 0xe5, 0x4f,
	0x52, 0x31, 0x36, 0xc7, 0x75, 0x25, 0xee, 0xce,
	0x19, 0x12, 0xce, 0x5e, 0x77, 0xd0, 0xfd, 0xf6
};

static const uint8_t rsa_x_509_ciphertext[] = {
	0x2f, 0xe1, 0xc7, 0xac, 0xfe, 0xe1, 0xcd, 0x42,
	0x44, 0x8c, 0x0c, 0xc8, 0xae, 0x0b, 0xdf, 0x0c,
	0xd2, 0x4f, 0xd6, 0x13, 0xb3, 0xc9, 0x72, 0x55,
	0x0f, 0x97, 0x81, 0x92, 0x6c, 0x9a, 0x32, 0x95,
	0x54, 0x80, 0xa6, 0xeb, 0x1a, 0xf1, 0xe6, 0x80,
	0x98, 0x81, 0xe4, 0xdb, 0x13, 0xab, 0x3b, 0xc6,
	0x1f, 0x34, 0xef, 0xfd, 0xe4, 0x79, 0xd8, 0x45,
	0xff, 0x21, 0x79, 0xa1, 0xeb, 0x6a, 0xdb, 0x06,
	0x1c, 0x76, 0x90, 0x3c, 0xf8, 0xb5, 0x3d, 0xd5,
	0xb1, 0x4f, 0x9b, 0xc0, 0x1f, 0xf7, 0x9c, 0xfa,
	0x40, 0x14, 0xb3, 0xac, 0xf9, 0xdb, 0xdb, 0x56,
	0x5e, 0x5e, 0x1b, 0x35, 0x8d, 0x71, 0xf1, 0x33,
	0x75, 0xf0, 0x7e, 0x39, 0xd5, 0x0a, 0x3a, 0x78,
	0x6e, 0x91, 0x1f, 0x87, 0x9c, 0x24, 0xdc, 0x52,
	0x0d, 0x2a, 0x10, 0x92, 0xb7, 0x68, 0x58, 0xfd,
	0x52, 0x7a, 0x93, 0xbc, 0x91, 0xed, 0x50, 0x78,
	0x83, 0x8d, 0xdd, 0x6d, 0x22, 0xac, 0xca, 0xbf,
	0x72, 0xa4, 0x94, 0xb0, 0xca, 0x78, 0xd5, 0x6a,
	0x8d, 0x6d, 0x46, 0x61, 0x07, 0xac, 0xae, 0x31,
	0x58, 0xdd, 0x7a, 0x8b, 0xdb, 0x77, 0xad, 0xc4,
	0x8d, 0x0f, 0x7b, 0x6e, 0x9d, 0x96, 0x85, 0x13,
	0x33, 0x92, 0xf8, 0x59, 0x2c, 0xda, 0x85, 0x0f,
	0x3a, 0x4f, 0x19, 0x94, 0xa7, 0x70, 0x62, 0x90,
	0xef, 0x5c, 0x3e, 0xe8, 0x2d, 0x2c, 0x87, 0x95,
	0xf7, 0x2d, 0x8e, 0xda, 0xb2, 0xf3, 0x25, 0xcd,
	0x2d, 0xe5, 0xe4, 0x8d, 0x94, 0xa8, 0x6c, 0xe8,
	0x53, 0xbf, 0xac, 0xd6, 0xf1, 0x1e, 0x3c, 0x28,
	0x32, 0x53, 0xaa, 0xb8, 0x67, 0xc4, 0x84, 0x57,
	0xe4, 0xb0, 0xf5, 0xac, 0xac, 0x46, 0x91, 0x17,
	0x5a, 0x10, 0x60, 0xde, 0x97, 0xd9, 0x53, 0x08,
	0x67, 0x43, 0xa3, 0x31, 0xde, 0x12, 0xba, 0xfd,
	0xe5, 0xd9, 0x88, 0x0c, 0x56, 0xd8, 0xeb, 0xd4
};

/*
 * Messages "Leading zero 195" and "Leading zero 1" whose signature and
 * ciphertext with ac_rsassa_vect2 start with a zero byte: the output is
 * still the size of the modulus.
 */
static const uint8_t rsa_x_509_zero_sig_message[] = {
	0x4c, 0x65, 0x61, 0x64, 0x69, 0x6e, 0x67, 0x20,
	0x7a, 0x65, 0x72, 0x6f, 0x20, 0x31, 0x39, 0x35
};

static const uint8_t rsa_x_509_zero_signature[] = {
	0x00, 0x9f, 0x43, 0x8e, 0x97, 0xc6, 0x3b, 0xe6,
	0x6e, 0x0d, 0x12, 0xa2, 0x45, 0x2e, 0x7e, 0x40,
	0x35, 0xa8, 0x90, 0x33, 0x38, 0x18, 0xf9, 0x37,
	0x60, 0xc1, 0x8b, 0x59, 0x23, 0xac, 0xfa, 0x87,
	0xcf, 0x78, 0xec, 0x6b, 0xb2, 0x73, 0x1b, 0x22,
	0xe3, 0x6b, 0x77, 0xe3, 0x93, 0x53, 0x78, 0x3c,
	0xf5, 0xb8, 0x52, 0x13, 0x8d, 0x64, 0xc6, 0x8a,
	0x2d, 0xff, 0x40, 0x90, 0x06, 0xee, 0x83, 0x10,
	0xc9, 0x11, 0xa4, 0xb8, 0x92, 0x52, 0x36, 0x10,
	0xd9, 0x1a, 0xc4, 0x86, 0xb2, 0x6d, 0x15, 0x6f,
	0xe7, 0x07, 0xc5, 0x3d, 0x74, 0x5f, 0xd8, 0xcc,
	0xdb, 0x0c, 0x0b, 0x47, 0xb2, 0x2e, 0x2d, 0xe3,
	0x8f, 0xb5, 0xd6, 0x2e, 0x5a, 0x33, 0xf2, 0x58,
	0xd4, 0xfe, 0x01, 0x51, 0xd9, 0xf2, 0xb1, 0x25,
	0x5f, 0x25, 0xe5, 0x52, 0xf4, 0xe4, 0x02, 0x21,
	0x31, 0x9e, 0xb0, 0x35, 0x1a, 0x2c, 0x9d, 0x7a,
	0x90, 0x75, 0x7f, 0xd7, 0xdc, 0x46, 0x8a, 0xdb,
	0xdc, 0x39, 0x5c, 0x95, 0x6a, 0x65, 0x30, 0x03,
	0x49, 0xcf, 0x3e, 0x6e, 0xd5, 0xbe, 0x16, 0x32,
	0x7a, 0xb9, 0x20, 0x51, 0x19, 0xf9, 0x1e, 0x6a,
	0x47, 0xe7, 0x3c, 0xaa, 0x54, 0xf4, 0x3a, 0x78,
	0xa0, 0x15, 0xc4, 0x72, 0x43, 0x9a, 0x01, 0xf9,
	0x38, 0xfa, 0xd5, 0x5d, 0xea, 0xcf, 0x37, 0x39,
	0x0b, 0xcb, 0x1a, 0x1c, 0xf5, 0xf2, 0x66, 0x8c,
	0xab, 0x8b, 0x88, 0x01, 0xaa, 0x1f, 0x0e, 0x2f,
	0x64, 0xd8, 0xc4, 0x2a, 0x30, 0xa7, 0x07, 0xcf,
	0x05, 0x4f, 0x0c, 0xad, 0x74, 0x68, 0x5b, 0x8a,
	0x2f, 0x90, 0xdf, 0xab, 0xfb, 0xb4, 0xc6, 0x21,
	0xf1, 0x98, 0x2b, 0x9b, 0xae, 0x2f, 0x31, 0x6b,
	0x03, 0xae, 0x0a, 0xed, 0xe6, 0x66, 0xcf, 0xa6,
	0x27, 0x84, 0x11, 0x58, 0xbb, 0x78, 0x52, 0x35,
	0x5b, 0x99, 0x97, 0x49, 0xbe, 0xe5, 0xe7, 0x23
};

static const uint8_t rsa_x_509_zero_ct_message[] = {
	0x4c, 0x65, 0x61, 0x64, 0x69, 0x6e, 0x67, 0x20,
	0x7a, 0x65, 0x72, 0x6f, 0x20, 0x31
};

static const uint8_t rsa_x_509_zero_ciphertext[] = {
	0x00, 0x6a, 0x8a, 0x68, 0xd4, 0x9e, 0x86, 0x83,
	0x86, 0x75, 0x3e, 0xcd, 0xf2, 0x85, 0x65, 0xa8,
	0x35, 0x3c, 0x3e, 0x21, 0xe9, 0x44, 0x50, 0xb9,
	0xfd, 0xde, 0x11, 0x0a, 0x54, 0x8c, 0x77, 0xb5,
	0x90, 0x17, 0xd8, 0x0f, 0x9a, 0x49, 0x93, 0xf6,
	0xa2, 0x70, 0xc3, 0xe7, 0x8f, 0x9e, 0xd0, 0x0e,
	0xc8, 0x42, 0xdf, 0xbc, 0x38, 0xcb, 0xa9, 0x74,
	0x37, 0xcc, 0x02, 0x54, 0xd4, 0x66, 0x31, 0x4a,
	0x26, 0xf4, 0x82, 0xc9, 0xa4, 0x71, 0xbb, 0x32,
	0x26, 0x5a, 0xb9, 0x28, 0x53, 0xbe, 0x77, 0xec,
	0xe5, 0xf2, 0xc2, 0x64, 0x67, 0x7c, 0x0d, 0xef,
	0xd1, 0x17, 0xc1, 0x60, 0x78, 0x45, 0xb9, 0x3d,
	0xc6, 0x0d, 0x5b, 0x4f, 0xb3, 0x86, 0xdb, 0xd8,
	0x20, 0x0a, 0xf3, 0xc8, 0xd4, 0x68, 0xfb, 0x48,
	0x79, 0xb7, 0xa5, 0xbe, 0x6d, 0xed, 0xbe, 0x8b,
	0x4f, 0xf3, 0x79, 0xc9, 0x1f, 0x1c, 0xc5, 0x47,
	0x85, 0x61, 0x76, 0x41, 0x75, 0x9f, 0x85, 0x47,
	0xdd, 0x52, 0x8f, 0xed, 0xa3, 0xb2, 0x99, 0xcf,
	0xa0, 0x02, 0x4e, 0xe9, 0xbb, 0xa1, 0xb9, 0x0a,
	0x36, 0xdd, 0x56, 0x6e, 0xee, 0x27, 0x63, 0xa5,
	0xb3, 0x30, 0x74, 0x7b, 0x93, 0xde, 0xc4, 0xed,
	0xc3, 0xf7, 0xa1, 0x54, 0x4a, 0xf2, 0x2d, 0x84,
	0xf6, 0x13, 0x9a, 0x8d, 0xc8, 0x94, 0xa2, 0x76,
	0x73, 0xe6, 0xce, 0xc8, 0x9f, 0x68, 0x69, 0xde,
	0xba, 0x0e, 0x07, 0xc7, 0x8e, 0x14, 0x53, 0x5e,
	0x05, 0x8b, 0x8d, 0xe5, 0xfb, 0x89, 0x47, 0x16,
	0x2c, 0x03, 0x2b, 0x88, 0x2d, 0x88, 0xfc, 0x5e,
	0x39, 0xf9, 0xf4, 0xcf, 0x2e, 0x91, 0xa9, 0x52,
	0xbf, 0xd9, 0xb3, 0x1d, 0xf8, 0x59, 0x77, 0xab,
	0x32, 0x28, 0xbd, 0xe0, 0x2f, 0x03, 0x19, 0xdd,
	0xf2, 0x85, 0x48, 0xdf, 0x61, 0xfa, 0x4f, 0x79,
	0x69, 0x28, 0x94, 0xa2, 0xe9, 0x91, 0x29, 0x10
};

static void xtest_pkcs11_test_1056(ADBG_Case_t *c)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_FLAGS session_flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
	CK_MECHANISM_INFO info = { };
	CK_MECHANISM mechanism = { CKM_RSA_X_509, NULL, 0 };
	CK_OBJECT_HANDLE public_key = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE private_key = CK_INVALID_HANDLE;
	CK_OBJECT_CLASS public_class = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS private_class = CKO_PRIVATE_KEY;
	CK_KEY_TYPE key_type = CKK_RSA;
	CK_ATTRIBUTE public_template[] = {
		{ CKA_CLASS, &public_class, sizeof(public_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_TOKEN, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_ENCRYPT, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsassa_vect2_modulus,
		  sizeof(ac_rsassa_vect2_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect2_pub_exp,
		  sizeof(ac_rsassa_vect2_pub_exp) },
	};
	CK_ATTRIBUTE private_template[] = {
		{ CKA_CLASS, &private_class, sizeof(private_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_TOKEN, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DECRYPT, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsassa_vect2_modulus,
		  sizeof(ac_rsassa_vect2_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect2_pub_exp,
		  sizeof(ac_rsassa_vect2_pub_exp) },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect2_priv_exp,
		  sizeof(ac_rsassa_vect2_priv_exp) },
		{ CKA_PRIME_1, (CK_VOID_PTR)ac_rsassa_vect2_prime1,
		  sizeof(ac_rsassa_vect2_prime1) },
		{ CKA_PRIME_2, (CK_VOID_PTR)ac_rsassa_vect2_prime2,
		  sizeof(ac_rsassa_vect2_prime2) },
	};
	uint8_t out[sizeof(ac_rsassa_vect2_modulus)] = { };
	uint8_t data[sizeof(ac_rsassa_vect2_modulus)] = { };
	uint8_t padded[sizeof(ac_rsassa_vect2_modulus)] = { };
	CK_ULONG out_len = 0;

	/* The message, padded on the left with zeros to the modulus size */
	memcpy(padded + sizeof(padded) - sizeof(rsa_x_509_message),
	       rsa_x_509_message, sizeof(rsa_x_509_message));

	rv = init_lib_and_find_token_slot(&slot, PIN_AUTH);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		return;

	/* The TA offers raw RSA only with CFG_PKCS11_TA_RSA_X_509=y */
	rv = C_GetMechanismInfo(slot, CKM_RSA_X_509, &info);
	if (rv == CKR_MECHANISM_INVALID) {
		Do_ADBG_Log("CKM_RSA_X_509 not supported: skip test");
		goto close_lib;
	}
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = init_user_test_token_pin_auth(slot);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_OpenSession(slot, session_flags, NULL, 0, &session);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto close_lib;

	rv = C_Login(session, CKU_USER, test_token_user_pin,
		     sizeof(test_token_user_pin));
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CreateObject(session, public_template,
			    ARRAY_SIZE(public_template), &public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	rv = C_CreateObject(session, private_template,
			    ARRAY_SIZE(private_template), &private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto out;

	Do_ADBG_BeginSubCase(c, "CKM_RSA_X_509 sign and verify");

	rv = C_SignInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	out_len = sizeof(out);
	rv = C_Sign(session, (CK_BYTE_PTR)rsa_x_509_message,
		    sizeof(rsa_x_509_message), out, &out_len);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, rsa_x_509_signature,
				sizeof(rsa_x_509_signature), out, out_len))
		goto err;

	rv = C_VerifyInit(session, &mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	rv = C_Verify(session, (CK_BYTE_PTR)rsa_x_509_message,
		      sizeof(rsa_x_509_message), out, out_len);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	/* A changed signature does not verify */
	out[out_len - 1] ^= 0x01;
	rv = C_VerifyInit(session, &mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	rv = C_Verify(session, (CK_BYTE_PTR)rsa_x_509_message,
		      sizeof(rsa_x_509_message), out, out_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "CKM_RSA_X_509 encrypt and decrypt");

	rv = C_EncryptInit(session, &mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	out_len = sizeof(out);
	rv = C_Encrypt(session, (CK_BYTE_PTR)rsa_x_509_message,
		       sizeof(rsa_x_509_message), out, &out_len);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, rsa_x_509_ciphertext,
				sizeof(rsa_x_509_ciphertext), out, out_len))
		goto err;

	/* Decryption returns exactly k bytes, the padded message */
	rv = C_DecryptInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	out_len = sizeof(out);
	rv = C_Decrypt(session, (CK_BYTE_PTR)rsa_x_509_ciphertext,
		       sizeof(rsa_x_509_ciphertext), out, &out_len);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, padded, sizeof(padded), out, out_len))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "CKM_RSA_X_509 output with a leading zero");

	rv = C_SignInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	out_len = sizeof(out);
	rv = C_Sign(session, (CK_BYTE_PTR)rsa_x_509_zero_sig_message,
		    sizeof(rsa_x_509_zero_sig_message), out, &out_len);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, rsa_x_509_zero_signature,
				sizeof(rsa_x_509_zero_signature), out,
				out_len))
		goto err;

	rv = C_EncryptInit(session, &mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	out_len = sizeof(out);
	rv = C_Encrypt(session, (CK_BYTE_PTR)rsa_x_509_zero_ct_message,
		       sizeof(rsa_x_509_zero_ct_message), out, &out_len);
	if (!ADBG_EXPECT_CK_OK(c, rv) ||
	    !ADBG_EXPECT_BUFFER(c, rsa_x_509_zero_ciphertext,
				sizeof(rsa_x_509_zero_ciphertext), out,
				out_len))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "CKM_RSA_X_509 input not below the modulus");

	/* k bytes of 0xff are larger than any k-byte modulus */
	memset(data, 0xff, sizeof(data));

	rv = C_EncryptInit(session, &mechanism, public_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	out_len = sizeof(out);
	rv = C_Encrypt(session, data, sizeof(data), out, &out_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_DATA_INVALID, rv))
		goto err;

	rv = C_DecryptInit(session, &mechanism, private_key);
	if (!ADBG_EXPECT_CK_OK(c, rv))
		goto err;

	out_len = sizeof(out);
	rv = C_Decrypt(session, data, sizeof(data), out, &out_len);
	if (!ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID, rv))
		goto err;

	Do_ADBG_EndSubCase(c, NULL);
	goto out;
err:
	Do_ADBG_EndSubCase(c, NULL);
out:
	if (private_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, private_key));
	if (public_key != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, public_key));
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1056, xtest_pkcs11_test_1056,
		 "PKCS11: CKM_RSA_X_509 (raw RSA)");

/* prime256v1 and secp384r1 (RFC 5480), the curves of test 4031 */
static uint8_t cktest_p256_oid[] = {
	0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
};

static uint8_t cktest_p384_oid[] = { 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22 };

struct cktest_ecdsa_any {
	const char *name;
	CK_MECHANISM_TYPE mech;
	uint8_t *params;
	size_t params_len;
	const uint8_t *private;
	const uint8_t *public_x;
	const uint8_t *public_y;
	size_t size;
	const uint8_t *digest;
	size_t digest_len;
	const uint8_t *sig;
};

static const struct cktest_ecdsa_any cktest_ecdsa_any_cases[] = {
	{
		.name = "CKM_ECDSA_SHA384 with P-256",
		.mech = CKM_ECDSA_SHA384,
		.params = cktest_p256_oid,
		.params_len = sizeof(cktest_p256_oid),
		.private = ecdsa_any_p256_sha384_private,
		.public_x = ecdsa_any_p256_sha384_public_x,
		.public_y = ecdsa_any_p256_sha384_public_y,
		.size = 32,
		.digest = ecdsa_any_p256_sha384_digest,
		.digest_len = sizeof(ecdsa_any_p256_sha384_digest),
		.sig = ecdsa_any_p256_sha384_sig,
	},
	{
		.name = "CKM_ECDSA_SHA256 with P-384",
		.mech = CKM_ECDSA_SHA256,
		.params = cktest_p384_oid,
		.params_len = sizeof(cktest_p384_oid),
		.private = ecdsa_any_p384_sha256_private,
		.public_x = ecdsa_any_p384_sha256_public_x,
		.public_y = ecdsa_any_p384_sha256_public_y,
		.size = 48,
		.digest = ecdsa_any_p384_sha256_digest,
		.digest_len = sizeof(ecdsa_any_p384_sha256_digest),
		.sig = ecdsa_any_p384_sha256_sig,
	},
};

/* Verify @sig of @data with @key, expect @expected_rv */
static void cktest_ecdsa_verify(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				CK_MECHANISM *mech, CK_OBJECT_HANDLE key,
				const uint8_t *data, size_t data_len,
				const uint8_t *sig, size_t sig_len,
				CK_RV expected_rv)
{
	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, mech, key)))
		ADBG_EXPECT_CK_RESULT(c, expected_rv,
				      C_Verify(session, (CK_BYTE_PTR)data,
					       data_len, (CK_BYTE_PTR)sig,
					       sig_len));
}

static void cktest_ecdsa_any(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			     const struct cktest_ecdsa_any *t)
{
	CK_OBJECT_CLASS pub_class = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY;
	CK_KEY_TYPE key_type = CKK_EC;
	/* DER OCTET STRING of the uncompressed point 04 || X || Y */
	uint8_t point[3 + 2 * 48] = { };
	size_t point_len = 3 + 2 * t->size;
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_CLASS, &pub_class, sizeof(pub_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, t->params, t->params_len },
		{ CKA_EC_POINT, point, point_len },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_CLASS, &priv_class, sizeof(priv_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, t->params, t->params_len },
		{ CKA_VALUE, (CK_VOID_PTR)t->private, t->size },
	};
	CK_MECHANISM mech = { t->mech, NULL, 0 };
	CK_MECHANISM raw = { CKM_ECDSA, NULL, 0 };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	uint8_t sig[2 * 48] = { };
	CK_ULONG sig_len = sizeof(sig);

	point[0] = 0x04;
	point[1] = 1 + 2 * t->size;
	point[2] = 0x04;
	memcpy(point + 3, t->public_x, t->size);
	memcpy(point + 3 + t->size, t->public_y, t->size);

	Do_ADBG_BeginSubCase(c, "%s", t->name);

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, pub_tmpl,
						 ARRAY_SIZE(pub_tmpl), &pub)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, priv_tmpl,
						 ARRAY_SIZE(priv_tmpl),
						 &priv)))
		goto out;

	/* The signature of Python cryptography, of the message and digest */
	cktest_ecdsa_verify(c, session, &mech, pub, ecdsa_any_msg,
			    sizeof(ecdsa_any_msg), t->sig, 2 * t->size,
			    CKR_OK);
	cktest_ecdsa_verify(c, session, &raw, pub, t->digest, t->digest_len,
			    t->sig, 2 * t->size, CKR_OK);

	/* A signature of the token, both ways */
	if (!ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mech, priv)) ||
	    !ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)ecdsa_any_msg,
					 sizeof(ecdsa_any_msg), sig,
					 &sig_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, 2 * t->size))
		goto out;
	cktest_ecdsa_verify(c, session, &raw, pub, t->digest, t->digest_len,
			    sig, sig_len, CKR_OK);

	/* Another message does not verify */
	cktest_ecdsa_verify(c, session, &mech, pub, ecdsa_any_msg,
			    sizeof(ecdsa_any_msg) - 1, sig, sig_len,
			    CKR_SIGNATURE_INVALID);
out:
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1059(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot,
						CKF_SERIAL_SESSION |
						CKF_RW_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(cktest_ecdsa_any_cases); n++)
		cktest_ecdsa_any(c, session, cktest_ecdsa_any_cases + n);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1059, xtest_pkcs11_test_1059,
		 "PKCS11: ECDSA with a hash of another size than the curve");

/* Named curves: brainpool (RFC 5639), secp256k1, secp521r1 (SEC 2) */
static uint8_t cktest_bp256r1_oid[] = {
	0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07,
};

static uint8_t cktest_bp384r1_oid[] = {
	0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b,
};

static uint8_t cktest_bp512r1_oid[] = {
	0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d,
};

static uint8_t cktest_secp256k1_oid[] = {
	0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a,
};

static uint8_t cktest_p521_oid[] = {
	0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23,
};

struct cktest_ec_curve {
	const char *name;
	uint8_t *params;
	size_t params_len;
	size_t size;
	const uint8_t *a_private;
	const uint8_t *a_x;
	const uint8_t *a_y;
	const uint8_t *b_x;
	const uint8_t *b_y;
	const uint8_t *shared;
	const uint8_t *sig;
};

#define CKTEST_EC_CURVE(_name, _oid, _size, _v) { \
		.name = (_name), \
		.params = (_oid), \
		.params_len = sizeof(_oid), \
		.size = (_size), \
		.a_private = _v ## _a_private, \
		.a_x = _v ## _a_x, \
		.a_y = _v ## _a_y, \
		.b_x = _v ## _b_x, \
		.b_y = _v ## _b_y, \
		.shared = _v ## _shared, \
		.sig = _v ## _sig, \
	}

static const struct cktest_ec_curve cktest_ec_curves[] = {
	CKTEST_EC_CURVE("brainpoolP256r1", cktest_bp256r1_oid, 32,
			ecc_curves_bp256r1),
	CKTEST_EC_CURVE("brainpoolP384r1", cktest_bp384r1_oid, 48,
			ecc_curves_bp384r1),
	CKTEST_EC_CURVE("brainpoolP512r1", cktest_bp512r1_oid, 64,
			ecc_curves_bp512r1),
	CKTEST_EC_CURVE("secp256k1", cktest_secp256k1_oid, 32,
			ecc_curves_secp256k1),
	CKTEST_EC_CURVE("P-521", cktest_p521_oid, 66, ecc_curves_p521),
};

/* CKA_EC_POINT: the DER OCTET STRING of 04 || X || Y */
static size_t cktest_ec_point(uint8_t *point, const uint8_t *x,
			      const uint8_t *y, size_t size)
{
	size_t len = 1 + 2 * size;
	size_t h = 0;

	point[h++] = 0x04;
	if (len > 0x7f)
		point[h++] = 0x81;
	point[h++] = len;
	point[h++] = 0x04;
	memcpy(point + h, x, size);
	memcpy(point + h + size, y, size);

	return h + 2 * size;
}

static void cktest_ec_curve_run(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				const struct cktest_ec_curve *t)
{
	CK_OBJECT_CLASS pub_class = CKO_PUBLIC_KEY;
	CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY;
	CK_OBJECT_CLASS secret_class = CKO_SECRET_KEY;
	CK_KEY_TYPE key_type = CKK_EC;
	CK_KEY_TYPE secret_type = CKK_GENERIC_SECRET;
	CK_ULONG secret_len = t->size;
	uint8_t point[4 + 2 * 66] = { };
	size_t point_len = cktest_ec_point(point, t->a_x, t->a_y, t->size);
	uint8_t peer[1 + 2 * 66] = { };
	CK_ATTRIBUTE pub_tmpl[] = {
		{ CKA_CLASS, &pub_class, sizeof(pub_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, t->params, t->params_len },
		{ CKA_EC_POINT, point, point_len },
	};
	CK_ATTRIBUTE priv_tmpl[] = {
		{ CKA_CLASS, &priv_class, sizeof(priv_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_DERIVE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EC_PARAMS, t->params, t->params_len },
		{ CKA_VALUE, (CK_VOID_PTR)t->a_private, t->size },
	};
	CK_ATTRIBUTE secret_tmpl[] = {
		{ CKA_CLASS, &secret_class, sizeof(secret_class) },
		{ CKA_KEY_TYPE, &secret_type, sizeof(secret_type) },
		{ CKA_VALUE_LEN, &secret_len, sizeof(secret_len) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE gen_pub_tmpl[] = {
		{ CKA_EC_PARAMS, t->params, t->params_len },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE gen_priv_tmpl[] = {
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_MECHANISM sign_mech = { CKM_ECDSA_SHA256, NULL, 0 };
	CK_MECHANISM gen_mech = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
	CK_ECDH1_DERIVE_PARAMS ecdh = { };
	CK_MECHANISM ecdh_mech = { CKM_ECDH1_DERIVE, &ecdh, sizeof(ecdh) };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE gen_pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE gen_priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
	uint8_t value[66] = { };
	CK_ATTRIBUTE get_value = { CKA_VALUE, value, sizeof(value) };
	uint8_t sig[2 * 66] = { };
	CK_ULONG sig_len = sizeof(sig);

	Do_ADBG_BeginSubCase(c, "ECDSA and ECDH on %s", t->name);

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, pub_tmpl,
						 ARRAY_SIZE(pub_tmpl), &pub)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, priv_tmpl,
						 ARRAY_SIZE(priv_tmpl),
						 &priv)))
		goto out;

	/* The signature of Python cryptography */
	cktest_ecdsa_verify(c, session, &sign_mech, pub, ecc_curves_msg,
			    sizeof(ecc_curves_msg), t->sig, 2 * t->size,
			    CKR_OK);

	/* One of the token */
	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &sign_mech, priv)) &&
	    ADBG_EXPECT_CK_OK(c, C_Sign(session, (CK_BYTE_PTR)ecc_curves_msg,
					sizeof(ecc_curves_msg), sig,
					&sig_len)) &&
	    ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, 2 * t->size))
		cktest_ecdsa_verify(c, session, &sign_mech, pub,
				    ecc_curves_msg, sizeof(ecc_curves_msg),
				    sig, sig_len, CKR_OK);

	/* ECDH with the point of key B, 04 || X || Y */
	peer[0] = 0x04;
	memcpy(peer + 1, t->b_x, t->size);
	memcpy(peer + 1 + t->size, t->b_y, t->size);
	ecdh.kdf = CKD_NULL;
	ecdh.pPublicData = peer;
	ecdh.ulPublicDataLen = 1 + 2 * t->size;
	if (ADBG_EXPECT_CK_OK(c, C_DeriveKey(session, &ecdh_mech, priv,
					     secret_tmpl,
					     ARRAY_SIZE(secret_tmpl),
					     &secret)) &&
	    ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, secret,
						     &get_value, 1)))
		ADBG_EXPECT_BUFFER(c, t->shared, t->size, value,
				   get_value.ulValueLen);

	/* A key pair generated on the curve */
	if (ADBG_EXPECT_CK_OK(c, C_GenerateKeyPair(session, &gen_mech,
						   gen_pub_tmpl,
						   ARRAY_SIZE(gen_pub_tmpl),
						   gen_priv_tmpl,
						   ARRAY_SIZE(gen_priv_tmpl),
						   &gen_pub, &gen_priv))) {
		sig_len = sizeof(sig);
		if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &sign_mech,
						    gen_priv)) &&
		    ADBG_EXPECT_CK_OK(c, C_Sign(session,
						(CK_BYTE_PTR)ecc_curves_msg,
						sizeof(ecc_curves_msg), sig,
						&sig_len)))
			cktest_ecdsa_verify(c, session, &sign_mech, gen_pub,
					    ecc_curves_msg,
					    sizeof(ecc_curves_msg), sig,
					    sig_len, CKR_OK);
	}
out:
	if (gen_priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, gen_priv));
	if (gen_pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, gen_pub));
	if (secret != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, secret));
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1060(ADBG_Case_t *c)
{
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot,
						CKF_SERIAL_SESSION |
						CKF_RW_SESSION,
						NULL, 0, &session)))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(cktest_ec_curves); n++)
		cktest_ec_curve_run(c, session, cktest_ec_curves + n);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1060, xtest_pkcs11_test_1060,
		 "PKCS11: EC keys on Brainpool, secp256k1 and P-521 ECDH");

#if defined(CKM_SLH_DSA) && defined(CKM_ML_DSA)
#include <regression_4000_slhdsa_data.h>

/* The longest message the TEE signs with pure SLH-DSA, if configured */
#if __has_include(<conf.h>)
#include <conf.h>
#endif

/* SLH-DSA (FIPS 205), PKCS#11 v3.2 section 6.69 */

#define SLHDSA_SIG_MAX		49856

static size_t slhdsa_n(CK_SLH_DSA_PARAMETER_SET_TYPE ps)
{
	return 16 + 8 * ((ps - 1) / 4);
}

static CK_RV slhdsa_import(CK_SESSION_HANDLE session, CK_OBJECT_CLASS class,
			   CK_SLH_DSA_PARAMETER_SET_TYPE ps, const void *value,
			   size_t value_len, CK_OBJECT_HANDLE *key)
{
	CK_KEY_TYPE key_type = CKK_SLH_DSA;
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ class == CKO_PRIVATE_KEY ? CKA_SIGN : CKA_VERIFY,
		  &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
		{ CKA_VALUE, (void *)value, value_len },
	};

	return C_CreateObject(session, attrs, ARRAY_SIZE(attrs), key);
}

static CK_RV slhdsa_generate(CK_SESSION_HANDLE session,
			     CK_SLH_DSA_PARAMETER_SET_TYPE ps, bool sensitive,
			     CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv)
{
	CK_MECHANISM mecha = { CKM_SLH_DSA_KEY_PAIR_GEN, NULL, 0 };
	CK_BBOOL sens = sensitive ? CK_TRUE : CK_FALSE;
	CK_BBOOL extr = sensitive ? CK_FALSE : CK_TRUE;
	/* Class and key type come from the mechanism */
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &sens, sizeof(sens) },
		{ CKA_EXTRACTABLE, &extr, sizeof(extr) },
	};

	return C_GenerateKeyPair(session, &mecha, pub_attrs,
				 ARRAY_SIZE(pub_attrs), priv_attrs,
				 ARRAY_SIZE(priv_attrs), pub, priv);
}

/* The SHA-256 of a buffer, computed by the token */
static void test_slhdsa_mechanism_info(ADBG_Case_t *c, CK_SLOT_ID slot)
{
	static const CK_MECHANISM_TYPE mechas[] = {
		CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKM_HASH_SLH_DSA,
		CKM_HASH_SLH_DSA_SHA224, CKM_HASH_SLH_DSA_SHA256,
		CKM_HASH_SLH_DSA_SHA384, CKM_HASH_SLH_DSA_SHA512,
		CKM_HASH_SLH_DSA_SHA3_224, CKM_HASH_SLH_DSA_SHA3_256,
		CKM_HASH_SLH_DSA_SHA3_384, CKM_HASH_SLH_DSA_SHA3_512,
		CKM_HASH_SLH_DSA_SHAKE128, CKM_HASH_SLH_DSA_SHAKE256,
	};
	CK_MECHANISM_INFO info = { };
	CK_FLAGS flags = 0;
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(mechas); i++) {
		if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, mechas[i],
							     &info)))
			return;
		/* PKCS#11 v3.2: the sizes of the public keys in bytes */
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 32);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, 64);
		if (mechas[i] == CKM_SLH_DSA_KEY_PAIR_GEN)
			flags = CKF_GENERATE_KEY_PAIR;
		else
			flags = CKF_SIGN | CKF_VERIFY;
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & ~CKF_HW, ==,
					     flags);
	}
}

/* NIST ACVP key pairs: imported, and refused with a wrong root */
static void test_slhdsa_keys(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	uint8_t bad[128] = { };
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(slhdsa_keygen_vectors); i++) {
		const struct xtest_slhdsa_keygen_vector *v =
			slhdsa_keygen_vectors + i;

		if (ADBG_EXPECT_CK_OK(c, slhdsa_import(session,
						       CKO_PRIVATE_KEY, v->ps,
						       v->sk, v->sk_len,
						       &obj)))
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj));
		if (ADBG_EXPECT_CK_OK(c, slhdsa_import(session,
						       CKO_PUBLIC_KEY, v->ps,
						       v->pk, v->pk_len,
						       &obj)))
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj));

		memcpy(bad, v->sk, v->sk_len);
		bad[v->sk_len - 1] ^= 1;
		ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
				      slhdsa_import(session, CKO_PRIVATE_KEY,
						    v->ps, bad, v->sk_len,
						    &obj));
		ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
				      slhdsa_import(session, CKO_PUBLIC_KEY,
						    v->ps, v->pk,
						    v->pk_len - 1, &obj));
	}
}

/* The hash mechanism of CK_HASH_SIGN_ADDITIONAL_CONTEXT, 0 if none */
static CK_MECHANISM_TYPE slhdsa_hash_of(uint32_t tee_alg)
{
	switch (tee_alg) {
	case TEE_ALG_SHA224:
		return CKM_SHA224;
	case TEE_ALG_SHA256:
		return CKM_SHA256;
	case TEE_ALG_SHA384:
		return CKM_SHA384;
	case TEE_ALG_SHA512:
		return CKM_SHA512;
	case TEE_ALG_SHA3_224:
		return CKM_SHA3_224;
	case TEE_ALG_SHA3_256:
		return CKM_SHA3_256;
	case TEE_ALG_SHA3_384:
		return CKM_SHA3_384;
	case TEE_ALG_SHA3_512:
		return CKM_SHA3_512;
	default:
		return 0;
	}
}

/*
 * NIST ACVP signatures: deterministic signatures of known keys, with a
 * context; the message of a HashSLH-DSA vector is the hash, as
 * CKM_HASH_SLH_DSA takes it.
 */
static void test_slhdsa_vectors(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static uint8_t sig[SLHDSA_SIG_MAX];
	CK_SIGN_ADDITIONAL_CONTEXT params = { };
	CK_HASH_SIGN_ADDITIONAL_CONTEXT hash_params = { };
	CK_MECHANISM pure = { CKM_SLH_DSA, &params, sizeof(params) };
	CK_MECHANISM prehashed = { CKM_HASH_SLH_DSA, &hash_params,
				   sizeof(hash_params) };
	CK_MECHANISM *mecha = NULL;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_ULONG sig_len = 0;
	size_t skipped = 0;
	size_t i = 0;

	for (i = 0; i < ARRAY_SIZE(slhdsa_sig_vectors); i++) {
		const struct xtest_slhdsa_sig_vector *v =
			slhdsa_sig_vectors + i;

		if (v->prehash) {
			hash_params.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
			hash_params.pContext = (CK_BYTE_PTR)v->ctx;
			hash_params.ulContextLen = v->ctx_len;
			hash_params.hash = slhdsa_hash_of(v->prehash);
			/* PKCS#11 has no digest mechanism for SHAKE */
			if (!hash_params.hash) {
				skipped++;
				continue;
			}
			mecha = &prehashed;
		} else {
			params.hedgeVariant = CKH_DETERMINISTIC_REQUIRED;
			params.pContext = (CK_BYTE_PTR)v->ctx;
			params.ulContextLen = v->ctx_len;
			mecha = &pure;
		}

		if (!ADBG_EXPECT_CK_OK(c, slhdsa_import(session,
							CKO_PUBLIC_KEY, v->ps,
							v->pk, v->pk_len,
							&pub)))
			continue;

		if (!v->sign) {
			ADBG_EXPECT_CK_RESULT(c,
				v->valid ? CKR_OK :
				v->sig_len == 7856 ? CKR_SIGNATURE_INVALID :
						     CKR_SIGNATURE_LEN_RANGE,
				mldsa_verify(session, mecha, pub, v->msg,
					     v->msg_len, v->sig, v->sig_len));
			goto next;
		}

		if (!ADBG_EXPECT_CK_OK(c, slhdsa_import(session,
							CKO_PRIVATE_KEY, v->ps,
							v->sk, v->sk_len,
							&priv)))
			goto next;
		sig_len = sizeof(sig);
		if (ADBG_EXPECT_CK_OK(c, mldsa_sign(session, mecha, priv,
						    v->msg, v->msg_len, sig,
						    &sig_len)) &&
		    ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, v->sig_len) &&
		    mldsa_sha256_matches(c, sig, sig_len, v->sig_sha256,
					 v->sig_sha256_len))
			ADBG_EXPECT_CK_OK(c, mldsa_verify(session, mecha, pub,
							  v->msg, v->msg_len,
							  sig, sig_len));
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
next:
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	}

	if (skipped)
		Do_ADBG_Log("%zu HashSLH-DSA vectors skipped: their pre-hash is SHAKE",
			    skipped);
}

static void test_slhdsa_generated(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				  CK_SLH_DSA_PARAMETER_SET_TYPE ps)
{
	static const uint8_t ctx[] = "xtest SLH-DSA context";
	static const uint8_t msg[] = "xtest SLH-DSA message signed in parts";
	static uint8_t sig1[SLHDSA_SIG_MAX];
	static uint8_t sig2[SLHDSA_SIG_MAX];
	size_t n = slhdsa_n(ps);
	CK_SIGN_ADDITIONAL_CONTEXT det = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
		.pContext = (CK_BYTE_PTR)ctx,
		.ulContextLen = sizeof(ctx),
	};
	CK_HASH_SIGN_ADDITIONAL_CONTEXT det_hash = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
		.hash = CKM_SHA256,
	};
	CK_SIGN_ADDITIONAL_CONTEXT det_noctx = {
		.hedgeVariant = CKH_DETERMINISTIC_REQUIRED,
	};
	CK_MECHANISM hedged = { CKM_SLH_DSA, NULL, 0 };
	CK_MECHANISM pure_det = { CKM_SLH_DSA, &det, sizeof(det) };
	CK_MECHANISM sha256 = { CKM_HASH_SLH_DSA_SHA256, &det_noctx,
				sizeof(det_noctx) };
	CK_MECHANISM prehashed = { CKM_HASH_SLH_DSA, &det_hash,
				   sizeof(det_hash) };
	CK_MECHANISM shake = { CKM_HASH_SLH_DSA_SHAKE256, NULL, 0 };
	CK_MECHANISM digest = { CKM_SHA256, NULL, 0 };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_SLH_DSA_PARAMETER_SET_TYPE got_ps = 0;
	uint8_t pk[64] = { };
	uint8_t sk[128] = { };
	uint8_t hash[32] = { };
	CK_ULONG hash_len = sizeof(hash);
	uint8_t *big = NULL;
	CK_ULONG len1 = 0;
	CK_ULONG len2 = 0;
	CK_ULONG len = 0;

	if (!ADBG_EXPECT_CK_OK(c, slhdsa_generate(session, ps, false, &pub,
						  &priv)))
		return;

	/* The values: the public key is the second half of the private */
	len = sizeof(pk);
	if (ADBG_EXPECT_CK_OK(c, get_attr(session, pub, CKA_VALUE, pk, &len)))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, 2 * n);
	len = sizeof(sk);
	if (ADBG_EXPECT_CK_OK(c, get_attr(session, priv, CKA_VALUE, sk,
					  &len)) &&
	    ADBG_EXPECT_COMPARE_UNSIGNED(c, len, ==, 4 * n))
		ADBG_EXPECT_BUFFER(c, pk, 2 * n, sk + 2 * n, 2 * n);
	len = sizeof(got_ps);
	if (ADBG_EXPECT_CK_OK(c, get_attr(session, priv, CKA_PARAMETER_SET,
					  &got_ps, &len)))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, got_ps, ==, ps);

	/* Hedged by default: two signatures of a message differ */
	len1 = sizeof(sig1);
	len2 = sizeof(sig2);
	if (!ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &hedged, priv, msg,
					     sizeof(msg), sig1, &len1)) ||
	    !ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &hedged, priv, msg,
					     sizeof(msg), sig2, &len2)))
		goto out;
	ADBG_EXPECT_TRUE(c, len1 == len2 && memcmp(sig1, sig2, len1));
	ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &hedged, pub, msg,
					  sizeof(msg), sig1, len1));

	/* Deterministic with a context: twice the same signature */
	len1 = sizeof(sig1);
	len2 = sizeof(sig2);
	if (ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure_det, priv, msg,
					    sizeof(msg), sig1, &len1)) &&
	    ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &pure_det, priv, msg,
					    sizeof(msg), sig2, &len2)))
		ADBG_EXPECT_BUFFER(c, sig1, len1, sig2, len2);
	ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &pure_det, pub, msg,
					  sizeof(msg), sig1, len1));
	ADBG_EXPECT_CK_RESULT(c, CKR_SIGNATURE_INVALID,
			      mldsa_verify(session, &hedged, pub, msg,
					   sizeof(msg), sig1, len1));

	/* CKM_SLH_DSA is single part: SLH-DSA reads the message twice */
	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &hedged, priv))) {
		ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_INVALID,
				      C_SignUpdate(session, (CK_BYTE_PTR)msg,
						   sizeof(msg)));
		C_SignInit(session, NULL, priv);
	}

	/*
	 * HashSLH-DSA with SHA-256: signed in parts by the token, the same
	 * as signing the hash with CKM_HASH_SLH_DSA, and verified in parts
	 */
	len1 = sizeof(sig1);
	len2 = sizeof(sig2);
	if (ADBG_EXPECT_CK_OK(c, mldsa_sign_multi(session, &sha256, priv, msg,
						  sizeof(msg), sig1, &len1)) &&
	    ADBG_EXPECT_CK_OK(c, C_DigestInit(session, &digest)) &&
	    ADBG_EXPECT_CK_OK(c, C_Digest(session, (CK_BYTE_PTR)msg,
					  sizeof(msg), hash, &hash_len)) &&
	    ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &prehashed, priv, hash,
					    hash_len, sig2, &len2)))
		ADBG_EXPECT_BUFFER(c, sig1, len1, sig2, len2);
	ADBG_EXPECT_CK_OK(c, mldsa_verify_multi(session, &sha256, pub, msg,
						sizeof(msg), sig1, len1));
	ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &prehashed, pub, hash,
					  hash_len, sig1, len1));
	ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
			      mldsa_verify(session, &prehashed, pub, hash,
					   hash_len - 1, sig1, len1));

	/* HashSLH-DSA with SHAKE256, hedged */
	len1 = sizeof(sig1);
	if (ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &shake, priv, msg,
					    sizeof(msg), sig1, &len1)))
		ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &shake, pub, msg,
						  sizeof(msg), sig1, len1));

#ifdef CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE
	/*
	 * The token signs pure SLH-DSA messages up to the TEE's configured
	 * limit; longer ones need HashSLH-DSA
	 */
	big = calloc(1, CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE + 1);
	if (ADBG_EXPECT_NOT_NULL(c, big)) {
		len1 = sizeof(sig1);
		ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
				      mldsa_sign(session, &hedged, priv, big,
						 CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE +
						 1, sig1, &len1));
		len1 = sizeof(sig1);
		if (ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &hedged, priv,
						    big,
						    CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE,
						    sig1, &len1)))
			ADBG_EXPECT_CK_OK(c, mldsa_verify(session, &hedged, pub,
							  big,
							  CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE,
							  sig1, len1));
		len1 = sizeof(sig1);
		ADBG_EXPECT_CK_OK(c, mldsa_sign(session, &shake, priv, big,
						CFG_CRYPTO_SLHDSA_MAX_MSG_SIZE +
						1, sig1, &len1));
		free(big);
	}
#endif

	/* A short buffer reports the size of the signature */
	len1 = 16;
	ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL,
			      mldsa_sign(session, &hedged, priv, msg,
					 sizeof(msg), sig1, &len1));
	ADBG_EXPECT_COMPARE_UNSIGNED(c, len1, ==, len2);
	C_SignInit(session, NULL, priv);
out:
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
}

static void test_slhdsa_invalid(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	static uint8_t ctxs[256];
	static uint8_t buf[128];
	CK_SLH_DSA_PARAMETER_SET_TYPE ps = CKP_SLH_DSA_SHA2_128F;
	CK_SLH_DSA_PARAMETER_SET_TYPE bad_ps = 13;
	CK_MECHANISM gen = { CKM_SLH_DSA_KEY_PAIR_GEN, NULL, 0 };
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_PARAMETER_SET, &ps, sizeof(ps) },
	};
	CK_SIGN_ADDITIONAL_CONTEXT params = { };
	CK_MECHANISM mecha = { CKM_SLH_DSA, &params, sizeof(params) };
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
	CK_ULONG len = 0;

	/*
	 * The parameter set: missing, unknown, or in the private key template
	 * (PKCS#11 v3.2 table 13 footnote 4)
	 */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 1,
						priv_attrs, 1, &pub, &priv));
	pub_attrs[1].pValue = &bad_ps;
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 2,
						priv_attrs, 1, &pub, &priv));
	pub_attrs[1].pValue = &ps;
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      C_GenerateKeyPair(session, &gen, pub_attrs, 2,
						priv_attrs, 2, &pub, &priv));

	/* Imported keys: missing or wrong sized values, no seed */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCOMPLETE,
			      slhdsa_import(session, CKO_PUBLIC_KEY, ps, NULL,
					    0, &obj));
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_VALUE_INVALID,
			      slhdsa_import(session, CKO_PRIVATE_KEY, ps, buf,
					    65, &obj));

	/* A sensitive key keeps its value */
	if (!ADBG_EXPECT_CK_OK(c, slhdsa_generate(session, ps, true, &pub,
						  &priv)))
		return;
	len = sizeof(buf);
	ADBG_EXPECT_CK_RESULT(c, CKR_ATTRIBUTE_SENSITIVE,
			      get_attr(session, priv, CKA_VALUE, buf, &len));

	/* Mechanism parameters */
	params.pContext = ctxs;
	params.ulContextLen = sizeof(ctxs);
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_SignInit(session, &mecha, priv));
	params.ulContextLen = 0;
	params.hedgeVariant = CKH_DETERMINISTIC_REQUIRED + 1;
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_SignInit(session, &mecha, priv));

	/* A key of another type */
	params.hedgeVariant = CKH_HEDGE_PREFERRED;
	mecha.mechanism = CKM_ML_DSA;
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_TYPE_INCONSISTENT,
			      C_SignInit(session, &mecha, priv));

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
}

static void xtest_pkcs11_test_1061(ADBG_Case_t *c)
{
	static const CK_SLH_DSA_PARAMETER_SET_TYPE gen_sets[] = {
		CKP_SLH_DSA_SHAKE_128F, CKP_SLH_DSA_SHA2_192F,
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;
	size_t i = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	if (C_GetMechanismInfo(slot, CKM_SLH_DSA, &info) ==
	    CKR_MECHANISM_INVALID) {
		Do_ADBG_Log("CKM_SLH_DSA not supported: skip test");
		goto out_close_lib;
	}

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "SLH-DSA mechanism info");
	test_slhdsa_mechanism_info(c, slot);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "SLH-DSA NIST ACVP key pairs");
	test_slhdsa_keys(c, session);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "SLH-DSA NIST ACVP signatures");
	test_slhdsa_vectors(c, session);
	Do_ADBG_EndSubCase(c, NULL);

	for (i = 0; i < ARRAY_SIZE(gen_sets); i++) {
		Do_ADBG_BeginSubCase(c, "SLH-DSA parameter set %lu generated "
				     "keys", gen_sets[i]);
		test_slhdsa_generated(c, session, gen_sets[i]);
		Do_ADBG_EndSubCase(c, NULL);
	}

	Do_ADBG_BeginSubCase(c, "SLH-DSA invalid templates and parameters");
	test_slhdsa_invalid(c, session);
	Do_ADBG_EndSubCase(c, NULL);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1061, xtest_pkcs11_test_1061,
		 "PKCS11: SLH-DSA (FIPS 205) keys and signatures");
#endif /* CKM_SLH_DSA && CKM_ML_DSA */

/*
 * RSA keys up to the TEE core's limit, 8192 bits since GP TEE Internal
 * Core API v1.4 makes 6144 to 8192 mandatory: the mechanism info, and
 * the 8192-bit key of ac_rsassa_vect26 imported, signing as OpenSSL did.
 */
#if __has_include(<conf.h>)
#include <conf.h>
#endif

static void xtest_pkcs11_test_1062(ADBG_Case_t *c)
{
	static const CK_MECHANISM_TYPE mechas[] = {
		CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS, CKM_SHA256_RSA_PKCS,
		CKM_RSA_PKCS_OAEP, CKM_SHA256_RSA_PKCS_PSS,
	};
	static uint8_t sig[1024];
	CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY;
	CK_OBJECT_CLASS pub_class = CKO_PUBLIC_KEY;
	CK_KEY_TYPE key_type = CKK_RSA;
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_CLASS, &priv_class, sizeof(priv_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsassa_vect26_modulus,
		  sizeof(ac_rsassa_vect26_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect26_pub_exp,
		  sizeof(ac_rsassa_vect26_pub_exp) },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect26_priv_exp,
		  sizeof(ac_rsassa_vect26_priv_exp) },
		{ CKA_PRIME_1, (CK_VOID_PTR)ac_rsassa_vect26_prime1,
		  sizeof(ac_rsassa_vect26_prime1) },
		{ CKA_PRIME_2, (CK_VOID_PTR)ac_rsassa_vect26_prime2,
		  sizeof(ac_rsassa_vect26_prime2) },
		{ CKA_EXPONENT_1, (CK_VOID_PTR)ac_rsassa_vect26_exp1,
		  sizeof(ac_rsassa_vect26_exp1) },
		{ CKA_EXPONENT_2, (CK_VOID_PTR)ac_rsassa_vect26_exp2,
		  sizeof(ac_rsassa_vect26_exp2) },
		{ CKA_COEFFICIENT, (CK_VOID_PTR)ac_rsassa_vect26_coeff,
		  sizeof(ac_rsassa_vect26_coeff) },
	};
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_CLASS, &pub_class, sizeof(pub_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsassa_vect26_modulus,
		  sizeof(ac_rsassa_vect26_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect26_pub_exp,
		  sizeof(ac_rsassa_vect26_pub_exp) },
	};
	CK_MECHANISM mecha = { CKM_SHA256_RSA_PKCS, NULL, 0 };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_ULONG sig_len = 0;
	CK_SLOT_ID slot = 0;
	size_t i = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	Do_ADBG_BeginSubCase(c, "RSA mechanism info: the TEE core's limit");
	for (i = 0; i < ARRAY_SIZE(mechas); i++) {
		if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, mechas[i],
							     &info)))
			break;
#ifdef CFG_CORE_BIGNUM_MAX_BITS
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==,
					     CFG_CORE_BIGNUM_MAX_BITS);
#else
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, >=, 4096);
#endif
	}
	Do_ADBG_EndSubCase(c, NULL);

	if (info.ulMaxKeySize < 8192) {
		Do_ADBG_Log("RSA keys up to %lu bits: skip the 8192-bit key",
			    info.ulMaxKeySize);
		goto out_close_lib;
	}

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "RSA 8192-bit key: import, sign, verify");
	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, priv_attrs,
						 ARRAY_SIZE(priv_attrs),
						 &priv)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, pub_attrs,
						 ARRAY_SIZE(pub_attrs), &pub)))
		goto out;

	/* RSASSA-PKCS1-v1_5 is deterministic: OpenSSL's signature */
	sig_len = sizeof(sig);
	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &mecha, priv)) &&
	    ADBG_EXPECT_CK_OK(c, C_Sign(session,
					(CK_BYTE_PTR)ac_rsassa_vect26_ptx,
					sizeof(ac_rsassa_vect26_ptx), sig,
					&sig_len)))
		ADBG_EXPECT_BUFFER(c, ac_rsassa_vect26_out,
				   sizeof(ac_rsassa_vect26_out), sig, sig_len);

	if (ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &mecha, pub)))
		ADBG_EXPECT_CK_OK(c, C_Verify(session,
					      (CK_BYTE_PTR)ac_rsassa_vect26_ptx,
					      sizeof(ac_rsassa_vect26_ptx),
					      (CK_BYTE_PTR)ac_rsassa_vect26_out,
					      sizeof(ac_rsassa_vect26_out)));
out:
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	Do_ADBG_EndSubCase(c, NULL);
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1062, xtest_pkcs11_test_1062,
		 "PKCS11: RSA keys up to the TEE core's limit (8192 bits)");

/*
 * PKCS#11 v3.2 section 6.16, AES key wrap of NIST SP 800-38F:
 * CKM_AES_KEY_WRAP (RFC 3394), CKM_AES_KEY_WRAP_KWP (RFC 5649) and
 * CKM_AES_KEY_WRAP_PKCS7. The RFC vectors, and the custom initial values
 * checked with OpenSSL's AES wrap ciphers.
 */
static const uint8_t aes_kw_key128[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

static const uint8_t aes_kw_key192[] = {
	0x58, 0x40, 0xdf, 0x6e, 0x29, 0xb0, 0x2a, 0xf1,
	0xab, 0x49, 0x3b, 0x70, 0x5b, 0xf1, 0x6e, 0xa1,
	0xae, 0x83, 0x38, 0xf4, 0xdc, 0xc1, 0x76, 0xa8,
};

static const uint8_t aes_kw_key256[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

static const uint8_t aes_kw_iv8[] = {
	0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
};

static const uint8_t aes_kw_iv4[] = {
	0x01, 0x02, 0x03, 0x04,
};

static const uint8_t aes_kw_data7[] = {
	0x46, 0x6f, 0x72, 0x50, 0x61, 0x73, 0x69,
};

static const uint8_t aes_kw_data9[] = {
	0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
	0x88,
};

static const uint8_t aes_kw_data13[] = {
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2a, 0x2b, 0x2c,
};

static const uint8_t aes_kw_data16[] = {
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
};

static const uint8_t aes_kw_data20[] = {
	0xc3, 0x7b, 0x7e, 0x64, 0x92, 0x58, 0x43, 0x40,
	0xbe, 0xd1, 0x22, 0x07, 0x80, 0x89, 0x41, 0x15,
	0x50, 0x68, 0xf7, 0x38,
};

static const uint8_t aes_kw_data24[] = {
	0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
	0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
	0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
};

static const uint8_t aes_kw_data32[] = {
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

static const uint8_t aes_kw_kw_rfc3394_4_1[] = {
	0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
	0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
	0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
};

static const uint8_t aes_kw_kw_rfc3394_4_6[] = {
	0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4,
	0xcb, 0xcc, 0xb3, 0x5c, 0xfb, 0x87, 0xf8, 0x26,
	0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26,
	0xcb, 0xc7, 0xf0, 0xe7, 0x1a, 0x99, 0xf4, 0x3b,
	0xfb, 0x98, 0x8b, 0x9b, 0x7a, 0x02, 0xdd, 0x21,
};

static const uint8_t aes_kw_kw_iv[] = {
	0x53, 0x9c, 0xce, 0x6d, 0xfd, 0x9d, 0xb4, 0x5b,
	0xe5, 0x9c, 0x3e, 0x44, 0x67, 0x1e, 0x4e, 0x8b,
	0x46, 0x9e, 0x78, 0x38, 0x24, 0xb2, 0x7b, 0x9f,
	0xeb, 0x13, 0xe0, 0xa0, 0x52, 0xc9, 0x6d, 0xc1,
};

static const uint8_t aes_kw_kwp_rfc5649_20[] = {
	0x13, 0x8b, 0xde, 0xaa, 0x9b, 0x8f, 0xa7, 0xfc,
	0x61, 0xf9, 0x77, 0x42, 0xe7, 0x22, 0x48, 0xee,
	0x5a, 0xe6, 0xae, 0x53, 0x60, 0xd1, 0xae, 0x6a,
	0x5f, 0x54, 0xf3, 0x73, 0xfa, 0x54, 0x3b, 0x6a,
};

static const uint8_t aes_kw_kwp_rfc5649_7[] = {
	0xaf, 0xbe, 0xb0, 0xf0, 0x7d, 0xfb, 0xf5, 0x41,
	0x92, 0x00, 0xf2, 0xcc, 0xb5, 0x0b, 0xb2, 0x4f,
};

static const uint8_t aes_kw_kwp_iv[] = {
	0x05, 0xe6, 0xa5, 0xe6, 0xa0, 0xb1, 0xb2, 0x79,
	0xcb, 0x0d, 0x58, 0x45, 0xd9, 0x13, 0x19, 0x47,
	0x9b, 0x47, 0x38, 0x99, 0x4a, 0x6e, 0xe5, 0xd9,
};

static const uint8_t aes_kw_pkcs7_13[] = {
	0x06, 0xd6, 0x94, 0x1c, 0xc8, 0x14, 0x5a, 0xe5,
	0x97, 0x18, 0x5f, 0x7a, 0xd8, 0xf2, 0xde, 0x80,
	0x95, 0x3b, 0xce, 0x90, 0xb0, 0x2d, 0x5f, 0x40,
};

static const uint8_t aes_kw_pkcs7_16[] = {
	0x34, 0x26, 0xb1, 0x38, 0x62, 0xb5, 0xbf, 0x25,
	0xad, 0xf3, 0xf8, 0xc8, 0xf7, 0x4b, 0x35, 0xf8,
	0x18, 0x29, 0x22, 0x4d, 0x8e, 0x74, 0x6e, 0xb7,
	0xc5, 0xda, 0xba, 0xc1, 0xd4, 0x72, 0xe2, 0x14,
};

static const uint8_t aes_kw_kw_wrap_20[] = {
	0x7e, 0xad, 0x59, 0xb4, 0x76, 0xb3, 0x1c, 0xf9,
	0x28, 0x1d, 0x26, 0xe6, 0xd5, 0x1b, 0x31, 0xef,
	0x0c, 0x66, 0x6f, 0xae, 0x93, 0x15, 0xa1, 0x82,
	0x2f, 0x38, 0xea, 0x98, 0x0c, 0xc9, 0xd6, 0xc9,
};

struct aes_kw_kat {
	const char *name;
	CK_MECHANISM_TYPE mech;
	const uint8_t *key;
	size_t key_len;
	const uint8_t *iv;
	size_t iv_len;
	const uint8_t *data;
	size_t data_len;
	const uint8_t *wrapped;
	size_t wrapped_len;
};

#define AES_KW_KAT(_name, _mech, _key, _iv, _iv_len, _data, _wrapped) { \
		.name = (_name), .mech = (_mech), \
		.key = (_key), .key_len = sizeof(_key), \
		.iv = (_iv), .iv_len = (_iv_len), \
		.data = (_data), .data_len = sizeof(_data), \
		.wrapped = (_wrapped), .wrapped_len = sizeof(_wrapped), \
	}

static const struct aes_kw_kat aes_kw_kats[] = {
	AES_KW_KAT("KW RFC 3394 4.1", CKM_AES_KEY_WRAP, aes_kw_key128, NULL,
		   0, aes_kw_data16, aes_kw_kw_rfc3394_4_1),
	AES_KW_KAT("KW RFC 3394 4.6", CKM_AES_KEY_WRAP, aes_kw_key256, NULL,
		   0, aes_kw_data32, aes_kw_kw_rfc3394_4_6),
	AES_KW_KAT("KW initial value", CKM_AES_KEY_WRAP, aes_kw_key128,
		   aes_kw_iv8, sizeof(aes_kw_iv8), aes_kw_data24,
		   aes_kw_kw_iv),
	AES_KW_KAT("KWP RFC 5649 20 bytes", CKM_AES_KEY_WRAP_KWP,
		   aes_kw_key192, NULL, 0, aes_kw_data20,
		   aes_kw_kwp_rfc5649_20),
	AES_KW_KAT("KWP RFC 5649 7 bytes", CKM_AES_KEY_WRAP_KWP,
		   aes_kw_key192, NULL, 0, aes_kw_data7,
		   aes_kw_kwp_rfc5649_7),
	AES_KW_KAT("KWP initial value", CKM_AES_KEY_WRAP_KWP, aes_kw_key128,
		   aes_kw_iv4, sizeof(aes_kw_iv4), aes_kw_data9,
		   aes_kw_kwp_iv),
	AES_KW_KAT("PKCS #7 13 bytes", CKM_AES_KEY_WRAP_PKCS7, aes_kw_key256,
		   NULL, 0, aes_kw_data13, aes_kw_pkcs7_13),
	AES_KW_KAT("PKCS #7 16 bytes", CKM_AES_KEY_WRAP_PKCS7, aes_kw_key256,
		   NULL, 0, aes_kw_data16, aes_kw_pkcs7_16),
};

/* An AES key for encryption, or for wrapping if @wrap */
static CK_RV aes_kw_import_key(CK_SESSION_HANDLE session, const uint8_t *key,
			       size_t key_len, bool wrap,
			       CK_OBJECT_HANDLE *handle)
{
	CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
	CK_KEY_TYPE key_type = CKK_AES;
	CK_BBOOL cipher = wrap ? CK_FALSE : CK_TRUE;
	CK_BBOOL wrapping = wrap ? CK_TRUE : CK_FALSE;
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, &key_class, sizeof(key_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_ENCRYPT, &cipher, sizeof(cipher) },
		{ CKA_DECRYPT, &cipher, sizeof(cipher) },
		{ CKA_WRAP, &wrapping, sizeof(wrapping) },
		{ CKA_UNWRAP, &wrapping, sizeof(wrapping) },
		{ CKA_VALUE, (CK_VOID_PTR)key, key_len },
	};

	return C_CreateObject(session, attrs, ARRAY_SIZE(attrs), handle);
}

/* A secret key that can be wrapped and read back */
static CK_RV aes_kw_import_secret(CK_SESSION_HANDLE session,
				  CK_KEY_TYPE key_type, const uint8_t *value,
				  size_t value_len, CK_OBJECT_HANDLE *handle)
{
	CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, &key_class, sizeof(key_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VALUE, (CK_VOID_PTR)value, value_len },
	};

	return C_CreateObject(session, attrs, ARRAY_SIZE(attrs), handle);
}

/*
 * Unwrap a readable secret key of @key_type, of @value_len bytes in the
 * template unless 0, and compare its value with @expect
 */
static CK_RV aes_kw_unwrap_secret(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				  CK_MECHANISM_PTR mech,
				  CK_OBJECT_HANDLE unwrapping_key,
				  const uint8_t *wrapped, size_t wrapped_len,
				  CK_KEY_TYPE key_type, CK_ULONG value_len,
				  const uint8_t *expect, size_t expect_len)
{
	CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
	CK_ATTRIBUTE attrs[] = {
		{ CKA_CLASS, &key_class, sizeof(key_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_VALUE_LEN, &value_len, sizeof(value_len) },
	};
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	uint8_t value[64] = { };
	CK_ULONG len = sizeof(value);
	CK_ULONG attr_count = ARRAY_SIZE(attrs);
	CK_RV rv = CKR_GENERAL_ERROR;

	if (!value_len)
		attr_count--;

	rv = C_UnwrapKey(session, mech, unwrapping_key, (CK_BYTE_PTR)wrapped,
			 wrapped_len, attrs, attr_count, &key);
	if (rv || !expect)
		return rv;

	rv = get_attr(session, key, CKA_VALUE, value, &len);
	if (ADBG_EXPECT_CK_OK(c, rv))
		ADBG_EXPECT_BUFFER(c, expect, expect_len, value, len);

	ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));

	return rv;
}

static void aes_kw_test_kats(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	const struct aes_kw_kat *kat = NULL;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
	CK_MECHANISM mech = { };
	uint8_t out[64] = { };
	CK_ULONG out_len = 0;
	size_t n = 0;

	for (n = 0; n < ARRAY_SIZE(aes_kw_kats); n++) {
		kat = aes_kw_kats + n;
		Do_ADBG_BeginSubCase(c, "AES key wrap: %s", kat->name);

		if (!ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, kat->key,
							    kat->key_len,
							    false, &key)))
			goto next;

		mech.mechanism = kat->mech;
		mech.pParameter = (CK_VOID_PTR)kat->iv;
		mech.ulParameterLen = kat->iv_len;

		/* The size, then the wrapped data */
		out_len = 0;
		if (!ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &mech, key)) ||
		    !ADBG_EXPECT_CK_OK(c, C_Encrypt(session,
						    (CK_BYTE_PTR)kat->data,
						    kat->data_len, NULL,
						    &out_len)) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, out_len, ==,
						  kat->wrapped_len) ||
		    !ADBG_EXPECT_CK_OK(c, C_Encrypt(session,
						    (CK_BYTE_PTR)kat->data,
						    kat->data_len, out,
						    &out_len)) ||
		    !ADBG_EXPECT_BUFFER(c, kat->wrapped, kat->wrapped_len,
					out, out_len))
			goto next;

		/* A short buffer gets the exact size of the data */
		out_len = kat->data_len - 1;
		if (!ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &mech, key)) ||
		    !ADBG_EXPECT_CK_RESULT(c, CKR_BUFFER_TOO_SMALL,
					   C_Decrypt(session,
						     (CK_BYTE_PTR)kat->wrapped,
						     kat->wrapped_len, out,
						     &out_len)) ||
		    !ADBG_EXPECT_COMPARE_UNSIGNED(c, out_len, ==,
						  kat->data_len))
			goto next;

		out_len = sizeof(out);
		if (ADBG_EXPECT_CK_OK(c, C_Decrypt(session,
						   (CK_BYTE_PTR)kat->wrapped,
						   kat->wrapped_len, out,
						   &out_len)))
			ADBG_EXPECT_BUFFER(c, kat->data, kat->data_len, out,
					   out_len);
next:
		if (key != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key));
		key = CK_INVALID_HANDLE;
		Do_ADBG_EndSubCase(c, NULL);
	}
}

static CK_RV aes_kw_encrypt(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mech,
			    CK_OBJECT_HANDLE key, const uint8_t *in,
			    size_t in_len)
{
	uint8_t out[64] = { };
	CK_ULONG out_len = sizeof(out);
	CK_RV rv = C_EncryptInit(session, mech, key);

	if (rv)
		return rv;

	return C_Encrypt(session, (CK_BYTE_PTR)in, in_len, out, &out_len);
}

static CK_RV aes_kw_decrypt(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mech,
			    CK_OBJECT_HANDLE key, const uint8_t *in,
			    size_t in_len)
{
	uint8_t out[64] = { };
	CK_ULONG out_len = sizeof(out);
	CK_RV rv = C_DecryptInit(session, mech, key);

	if (rv)
		return rv;

	return C_Decrypt(session, (CK_BYTE_PTR)in, in_len, out, &out_len);
}

static void aes_kw_test_refused(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_MECHANISM kw = { CKM_AES_KEY_WRAP, NULL, 0 };
	CK_MECHANISM kwp = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
	CK_MECHANISM pkcs7 = { CKM_AES_KEY_WRAP_PKCS7, NULL, 0 };
	CK_MECHANISM kw_iv = {
		CKM_AES_KEY_WRAP, (CK_VOID_PTR)aes_kw_iv4, sizeof(aes_kw_iv4)
	};
	CK_MECHANISM kwp_iv = {
		CKM_AES_KEY_WRAP_KWP, (CK_VOID_PTR)aes_kw_iv8,
		sizeof(aes_kw_iv8)
	};
	CK_OBJECT_HANDLE key128 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key192 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key256 = CK_INVALID_HANDLE;
	uint8_t bad[sizeof(aes_kw_kw_rfc3394_4_1)] = { };
	uint8_t bad_kwp[sizeof(aes_kw_kwp_rfc5649_20)] = { };
	uint8_t bad_pkcs7[sizeof(aes_kw_pkcs7_13)] = { };
	uint8_t out[64] = { };
	CK_ULONG out_len = sizeof(out);

	Do_ADBG_BeginSubCase(c, "AES key wrap: refused lengths, data, values");

	if (!ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, aes_kw_key128,
						    sizeof(aes_kw_key128),
						    false, &key128)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, aes_kw_key192,
						    sizeof(aes_kw_key192),
						    false, &key192)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, aes_kw_key256,
						    sizeof(aes_kw_key256),
						    false, &key256)))
		goto out;

	/* KW: whole semiblocks, at least 2; KWP 1 byte; PKCS #7 8 bytes */
	ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
			      aes_kw_encrypt(session, &kw, key128,
					     aes_kw_data20, 12));
	ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
			      aes_kw_encrypt(session, &kw, key128,
					     aes_kw_data20, 8));
	ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
			      aes_kw_encrypt(session, &kwp, key128,
					     aes_kw_data20, 0));
	ADBG_EXPECT_CK_RESULT(c, CKR_DATA_LEN_RANGE,
			      aes_kw_encrypt(session, &pkcs7, key128,
					     aes_kw_data20, 7));

	/* Wrapped data of whole semiblocks, 3 for KW, 2 for KWP */
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
			      aes_kw_decrypt(session, &kw, key128,
					     aes_kw_kw_rfc3394_4_1,
					     sizeof(aes_kw_kw_rfc3394_4_1) - 1));
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
			      aes_kw_decrypt(session, &kw, key128,
					     aes_kw_kw_rfc3394_4_1, 16));
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_LEN_RANGE,
			      aes_kw_decrypt(session, &kwp, key192,
					     aes_kw_kwp_rfc5649_7, 8));

	/* A changed bit, or another initial value, fails the check */
	memcpy(bad, aes_kw_kw_rfc3394_4_1, sizeof(bad));
	bad[sizeof(bad) - 1] ^= 1;
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
			      aes_kw_decrypt(session, &kw, key128, bad,
					     sizeof(bad)));
	memcpy(bad_kwp, aes_kw_kwp_rfc5649_20, sizeof(bad_kwp));
	bad_kwp[0] ^= 0x80;
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
			      aes_kw_decrypt(session, &kwp, key192, bad_kwp,
					     sizeof(bad_kwp)));
	memcpy(bad_pkcs7, aes_kw_pkcs7_13, sizeof(bad_pkcs7));
	bad_pkcs7[8] ^= 4;
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
			      aes_kw_decrypt(session, &pkcs7, key256, bad_pkcs7,
					     sizeof(bad_pkcs7)));
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
			      aes_kw_decrypt(session, &kw, key128,
					     aes_kw_kw_iv,
					     sizeof(aes_kw_kw_iv)));
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
			      aes_kw_decrypt(session, &kwp, key128,
					     aes_kw_kwp_iv,
					     sizeof(aes_kw_kwp_iv)));

	/* PKCS #7 padding bytes that are not the padding length */
	ADBG_EXPECT_CK_RESULT(c, CKR_ENCRYPTED_DATA_INVALID,
			      aes_kw_decrypt(session, &pkcs7, key256,
					     aes_kw_kw_rfc3394_4_6,
					     sizeof(aes_kw_kw_rfc3394_4_6)));

	/* An initial value of 8 bytes, of 4 for KWP */
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &kw_iv, key128));
	ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_PARAM_INVALID,
			      C_EncryptInit(session, &kwp_iv, key128));

	/* Single part only */
	if (ADBG_EXPECT_CK_OK(c, C_EncryptInit(session, &kw, key128)))
		ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_INVALID,
				      C_EncryptUpdate(session,
						      (CK_BYTE_PTR)aes_kw_data16,
						      sizeof(aes_kw_data16),
						      out, &out_len));
	out_len = sizeof(out);
	if (ADBG_EXPECT_CK_OK(c, C_DecryptInit(session, &kwp, key192)))
		ADBG_EXPECT_CK_RESULT(c, CKR_MECHANISM_INVALID,
				      C_DecryptFinal(session, out, &out_len));

	/* The operations ended: they start again */
	ADBG_EXPECT_CK_OK(c, aes_kw_encrypt(session, &kw, key128,
					    aes_kw_data16,
					    sizeof(aes_kw_data16)));
	ADBG_EXPECT_CK_OK(c, aes_kw_decrypt(session, &kwp, key192,
					    aes_kw_kwp_rfc5649_7,
					    sizeof(aes_kw_kwp_rfc5649_7)));
out:
	if (key128 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key128));
	if (key192 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key192));
	if (key256 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, key256));
	Do_ADBG_EndSubCase(c, NULL);
}

static void aes_kw_test_wrap_secret(ADBG_Case_t *c, CK_SESSION_HANDLE session)
{
	CK_MECHANISM kw = { CKM_AES_KEY_WRAP, NULL, 0 };
	CK_MECHANISM kwp = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
	CK_MECHANISM pkcs7 = { CKM_AES_KEY_WRAP_PKCS7, NULL, 0 };
	CK_OBJECT_HANDLE kek128 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE kek192 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE kek256 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE secret20 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE secret24 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE secret7 = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE aes16 = CK_INVALID_HANDLE;
	uint8_t padded20[24] = { };
	uint8_t wrapped[64] = { };
	uint8_t wrapped24[32] = { };
	CK_ULONG wrapped_len = 0;
	CK_ULONG wrapped24_len = sizeof(wrapped24);

	Do_ADBG_BeginSubCase(c, "AES key wrap: wrap and unwrap secret keys");

	if (!ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, aes_kw_key128,
						    sizeof(aes_kw_key128),
						    true, &kek128)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, aes_kw_key192,
						    sizeof(aes_kw_key192),
						    true, &kek192)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, aes_kw_key256,
						    sizeof(aes_kw_key256),
						    true, &kek256)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_secret(session,
						       CKK_GENERIC_SECRET,
						       aes_kw_data20,
						       sizeof(aes_kw_data20),
						       &secret20)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_secret(session,
						       CKK_GENERIC_SECRET,
						       aes_kw_data24,
						       sizeof(aes_kw_data24),
						       &secret24)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_secret(session,
						       CKK_GENERIC_SECRET,
						       aes_kw_data7,
						       sizeof(aes_kw_data7),
						       &secret7)) ||
	    !ADBG_EXPECT_CK_OK(c, aes_kw_import_secret(session, CKK_AES,
						       aes_kw_data16,
						       sizeof(aes_kw_data16),
						       &aes16)))
		goto out;

	/* KW pads a 20-byte key with zeros: the size, then the key */
	wrapped_len = 0;
	if (!ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &kw, kek128, secret20,
					    NULL, &wrapped_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, wrapped_len, ==,
					  sizeof(aes_kw_kw_wrap_20)) ||
	    !ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &kw, kek128, secret20,
					    wrapped, &wrapped_len)) ||
	    !ADBG_EXPECT_BUFFER(c, aes_kw_kw_wrap_20,
				sizeof(aes_kw_kw_wrap_20), wrapped,
				wrapped_len))
		goto out;

	/* Cut to CKA_VALUE_LEN, else whole */
	memcpy(padded20, aes_kw_data20, sizeof(aes_kw_data20));
	ADBG_EXPECT_CK_OK(c, aes_kw_unwrap_secret(c, session, &kw, kek128,
						  wrapped, wrapped_len,
						  CKK_GENERIC_SECRET, 20,
						  aes_kw_data20,
						  sizeof(aes_kw_data20)));
	ADBG_EXPECT_CK_OK(c, aes_kw_unwrap_secret(c, session, &kw, kek128,
						  wrapped, wrapped_len,
						  CKK_GENERIC_SECRET, 0,
						  padded20, sizeof(padded20)));

	/* No more than 7 bytes cut, nor more than the data */
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      aes_kw_unwrap_secret(c, session, &kw, kek128,
						   wrapped, wrapped_len,
						   CKK_GENERIC_SECRET, 16,
						   NULL, 0));
	ADBG_EXPECT_CK_RESULT(c, CKR_TEMPLATE_INCONSISTENT,
			      aes_kw_unwrap_secret(c, session, &kw, kek128,
						   wrapped, wrapped_len,
						   CKK_GENERIC_SECRET, 25,
						   NULL, 0));

	/* The bytes cut must be the zeros of the padding */
	if (ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &kw, kek128, secret24,
					   wrapped24, &wrapped24_len)))
		ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID,
				      aes_kw_unwrap_secret(c, session, &kw,
							   kek128, wrapped24,
							   wrapped24_len,
							   CKK_GENERIC_SECRET,
							   20, NULL, 0));

	/* Changed, cut short */
	wrapped[3] ^= 1;
	ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID,
			      aes_kw_unwrap_secret(c, session, &kw, kek128,
						   wrapped, wrapped_len,
						   CKK_GENERIC_SECRET, 20,
						   NULL, 0));
	ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_LEN_RANGE,
			      aes_kw_unwrap_secret(c, session, &kw, kek128,
						   aes_kw_kw_wrap_20,
						   sizeof(aes_kw_kw_wrap_20) - 1,
						   CKK_GENERIC_SECRET, 20,
						   NULL, 0));

	/* KW wraps two semiblocks or more */
	wrapped_len = sizeof(wrapped);
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_SIZE_RANGE,
			      C_WrapKey(session, &kw, kek128, secret7, wrapped,
					&wrapped_len));

	/* KWP: RFC 5649 section 6, the length restored */
	wrapped_len = sizeof(wrapped);
	if (ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &kwp, kek192, secret20,
					   wrapped, &wrapped_len)) &&
	    ADBG_EXPECT_BUFFER(c, aes_kw_kwp_rfc5649_20,
			       sizeof(aes_kw_kwp_rfc5649_20), wrapped,
			       wrapped_len))
		ADBG_EXPECT_CK_OK(c,
				  aes_kw_unwrap_secret(c, session, &kwp,
						       kek192, wrapped,
						       wrapped_len,
						       CKK_GENERIC_SECRET, 0,
						       aes_kw_data20,
						       sizeof(aes_kw_data20)));

	wrapped_len = sizeof(wrapped);
	if (ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &kwp, kek192, secret7,
					   wrapped, &wrapped_len)) &&
	    ADBG_EXPECT_BUFFER(c, aes_kw_kwp_rfc5649_7,
			       sizeof(aes_kw_kwp_rfc5649_7), wrapped,
			       wrapped_len)) {
		ADBG_EXPECT_CK_OK(c,
				  aes_kw_unwrap_secret(c, session, &kwp,
						       kek192, wrapped,
						       wrapped_len,
						       CKK_GENERIC_SECRET, 0,
						       aes_kw_data7,
						       sizeof(aes_kw_data7)));
		wrapped[15] ^= 1;
		ADBG_EXPECT_CK_RESULT(c, CKR_WRAPPED_KEY_INVALID,
				      aes_kw_unwrap_secret(c, session, &kwp,
							   kek192, wrapped,
							   wrapped_len,
							   CKK_GENERIC_SECRET,
							   0, NULL, 0));
	}

	/* PKCS #7: an AES key, and a key too short to pad to 2 semiblocks */
	wrapped_len = sizeof(wrapped);
	if (ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &pkcs7, kek256, aes16,
					   wrapped, &wrapped_len)) &&
	    ADBG_EXPECT_BUFFER(c, aes_kw_pkcs7_16, sizeof(aes_kw_pkcs7_16),
			       wrapped, wrapped_len))
		ADBG_EXPECT_CK_OK(c,
				  aes_kw_unwrap_secret(c, session, &pkcs7,
						       kek256, wrapped,
						       wrapped_len, CKK_AES, 0,
						       aes_kw_data16,
						       sizeof(aes_kw_data16)));

	wrapped_len = sizeof(wrapped);
	ADBG_EXPECT_CK_RESULT(c, CKR_KEY_SIZE_RANGE,
			      C_WrapKey(session, &pkcs7, kek256, secret7,
					wrapped, &wrapped_len));
out:
	if (kek128 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, kek128));
	if (kek192 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, kek192));
	if (kek256 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, kek256));
	if (secret20 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, secret20));
	if (secret24 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, secret24));
	if (secret7 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, secret7));
	if (aes16 != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, aes16));
	Do_ADBG_EndSubCase(c, NULL);
}

/*
 * An RSA private key, its DER encoding of 1193 bytes padded with 7 zeros
 * by KW, and without padding by KWP
 */
static void aes_kw_test_wrap_rsa(ADBG_Case_t *c, CK_SESSION_HANDLE session,
				 CK_MECHANISM_TYPE mech_type)
{
	CK_MECHANISM mech = { mech_type, NULL, 0 };
	CK_OBJECT_CLASS priv_class = CKO_PRIVATE_KEY;
	CK_KEY_TYPE key_type = CKK_RSA;
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_CLASS, &priv_class, sizeof(priv_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
		{ CKA_MODULUS, (CK_VOID_PTR)ac_rsassa_vect2_modulus,
		  sizeof(ac_rsassa_vect2_modulus) },
		{ CKA_PUBLIC_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect2_pub_exp,
		  sizeof(ac_rsassa_vect2_pub_exp) },
		{ CKA_PRIVATE_EXPONENT, (CK_VOID_PTR)ac_rsassa_vect2_priv_exp,
		  sizeof(ac_rsassa_vect2_priv_exp) },
		{ CKA_PRIME_1, (CK_VOID_PTR)ac_rsassa_vect2_prime1,
		  sizeof(ac_rsassa_vect2_prime1) },
		{ CKA_PRIME_2, (CK_VOID_PTR)ac_rsassa_vect2_prime2,
		  sizeof(ac_rsassa_vect2_prime2) },
	};
	CK_ATTRIBUTE unwrap_attrs[] = {
		{ CKA_CLASS, &priv_class, sizeof(priv_class) },
		{ CKA_KEY_TYPE, &key_type, sizeof(key_type) },
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_EXTRACTABLE, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
		{ CKA_SENSITIVE, &(CK_BBOOL) { CK_FALSE }, sizeof(CK_BBOOL) },
	};
	CK_OBJECT_HANDLE kek = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE unwrapped = CK_INVALID_HANDLE;
	static uint8_t wrapped[1300];
	static uint8_t value[512];
	CK_ULONG wrapped_len = 0;
	CK_ULONG len = 0;

	Do_ADBG_BeginSubCase(c, "AES key wrap: RSA private key, %s",
			     ckm2str(mech_type));

	if (!ADBG_EXPECT_CK_OK(c, aes_kw_import_key(session, aes_kw_key256,
						    sizeof(aes_kw_key256),
						    true, &kek)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, priv_attrs,
						 ARRAY_SIZE(priv_attrs),
						 &priv)))
		goto out;

	/* 1193 bytes to 151 semiblocks, and the integrity check value */
	wrapped_len = 0;
	if (!ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &mech, kek, priv, NULL,
					    &wrapped_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, wrapped_len, ==, 1208) ||
	    !ADBG_EXPECT_CK_OK(c, C_WrapKey(session, &mech, kek, priv,
					    wrapped, &wrapped_len)) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, wrapped_len, ==, 1208) ||
	    !ADBG_EXPECT_CK_OK(c, C_UnwrapKey(session, &mech, kek, wrapped,
					      wrapped_len, unwrap_attrs,
					      ARRAY_SIZE(unwrap_attrs),
					      &unwrapped)))
		goto out;

	len = sizeof(value);
	if (ADBG_EXPECT_CK_OK(c, get_attr(session, unwrapped, CKA_MODULUS,
					  value, &len)))
		ADBG_EXPECT_BUFFER(c, ac_rsassa_vect2_modulus,
				   sizeof(ac_rsassa_vect2_modulus), value, len);
	len = sizeof(value);
	if (ADBG_EXPECT_CK_OK(c, get_attr(session, unwrapped,
					  CKA_PRIVATE_EXPONENT, value, &len)))
		ADBG_EXPECT_BUFFER(c, ac_rsassa_vect2_priv_exp,
				   sizeof(ac_rsassa_vect2_priv_exp), value,
				   len);
out:
	if (kek != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, kek));
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	if (unwrapped != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, unwrapped));
	Do_ADBG_EndSubCase(c, NULL);
}

static void xtest_pkcs11_test_1063(ADBG_Case_t *c)
{
	static const CK_MECHANISM_TYPE mechas[] = {
		CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_KWP, CKM_AES_KEY_WRAP_PKCS7,
	};
	const CK_FLAGS flags = CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP |
			       CKF_UNWRAP;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	CK_SLOT_ID slot = 0;
	size_t i = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	Do_ADBG_BeginSubCase(c, "AES key wrap: mechanism info");
	for (i = 0; i < ARRAY_SIZE(mechas); i++) {
		if (!ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, mechas[i],
							     &info)))
			break;
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & flags, ==, flags);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMinKeySize, ==, 16);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.ulMaxKeySize, ==, 32);
	}
	Do_ADBG_EndSubCase(c, NULL);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	aes_kw_test_kats(c, session);
	aes_kw_test_refused(c, session);
	aes_kw_test_wrap_secret(c, session);
	aes_kw_test_wrap_rsa(c, session, CKM_AES_KEY_WRAP);
	aes_kw_test_wrap_rsa(c, session, CKM_AES_KEY_WRAP_KWP);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1063, xtest_pkcs11_test_1063,
		 "PKCS11: AES key wrap (KW, KWP, PKCS #7)");

/*
 * PKCS#11 v3.2 section 6.3.1: the CK_MECHANISM_INFO flags of the EC
 * mechanisms, and a key pair generated from explicit ecParameters, which
 * CKF_EC_ECPARAMETERS claims: those of prime256v1, as OpenSSL writes them
 * ("openssl ecparam -name prime256v1 -param_enc explicit -outform DER").
 */
static const uint8_t ec_explicit_p256_params[] = {
	0x30, 0x81, 0xf7, 0x02, 0x01, 0x01, 0x30, 0x2c,
	0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01,
	0x01, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0x30, 0x5b, 0x04, 0x20,
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc,
	0x04, 0x20, 0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a,
	0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98,
	0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53,
	0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2,
	0x60, 0x4b, 0x03, 0x15, 0x00, 0xc4, 0x9d, 0x36,
	0x08, 0x86, 0xe7, 0x04, 0x93, 0x6a, 0x66, 0x78,
	0xe1, 0x13, 0x9d, 0x26, 0xb7, 0x81, 0x9f, 0x7e,
	0x90, 0x04, 0x41, 0x04, 0x6b, 0x17, 0xd1, 0xf2,
	0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5,
	0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81,
	0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
	0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2,
	0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
	0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57,
	0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
	0x37, 0xbf, 0x51, 0xf5, 0x02, 0x21, 0x00, 0xff,
	0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc,
	0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3,
	0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51, 0x02,
	0x01, 0x01
};

struct ec_mecha_flags {
	CK_MECHANISM_TYPE mecha;
	CK_FLAGS flags;
};

#define EC_FLAGS_WEIERSTRASS	(CKF_EC_F_P | CKF_EC_ECPARAMETERS | \
				 CKF_EC_OID | CKF_EC_UNCOMPRESS)
#define EC_FLAGS_RFC_CURVES	(CKF_EC_F_P | CKF_EC_OID | CKF_EC_CURVENAME | \
				 CKF_EC_COMPRESS)

static const struct ec_mecha_flags ec_mecha_flags[] = {
	{ CKM_EC_KEY_PAIR_GEN, EC_FLAGS_WEIERSTRASS },
	{ CKM_ECDSA, EC_FLAGS_WEIERSTRASS },
	{ CKM_ECDSA_SHA1, EC_FLAGS_WEIERSTRASS },
	{ CKM_ECDSA_SHA224, EC_FLAGS_WEIERSTRASS },
	{ CKM_ECDSA_SHA256, EC_FLAGS_WEIERSTRASS },
	{ CKM_ECDSA_SHA384, EC_FLAGS_WEIERSTRASS },
	{ CKM_ECDSA_SHA512, EC_FLAGS_WEIERSTRASS },
	{ CKM_ECDH1_DERIVE, EC_FLAGS_WEIERSTRASS | CKF_EC_CURVENAME },
	{ CKM_EC_EDWARDS_KEY_PAIR_GEN, EC_FLAGS_RFC_CURVES },
	{ CKM_EDDSA, EC_FLAGS_RFC_CURVES },
	{ CKM_EC_MONTGOMERY_KEY_PAIR_GEN, EC_FLAGS_RFC_CURVES },
};

static void xtest_pkcs11_test_1064(ADBG_Case_t *c)
{
	const CK_FLAGS ec_flags = CKF_EC_F_P | CKF_EC_F_2M |
				  CKF_EC_ECPARAMETERS | CKF_EC_OID |
				  CKF_EC_UNCOMPRESS | CKF_EC_COMPRESS |
				  CKF_EC_CURVENAME;
	CK_MECHANISM gen = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
	CK_MECHANISM sign = { CKM_ECDSA_SHA256, NULL, 0 };
	CK_ATTRIBUTE pub_attrs[] = {
		{ CKA_EC_PARAMS, (CK_VOID_PTR)ec_explicit_p256_params,
		  sizeof(ec_explicit_p256_params) },
		{ CKA_VERIFY, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_ATTRIBUTE priv_attrs[] = {
		{ CKA_SIGN, &(CK_BBOOL) { CK_TRUE }, sizeof(CK_BBOOL) },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
	CK_MECHANISM_INFO info = { };
	uint8_t msg[] = "explicit ecParameters";
	uint8_t sig[64] = { };
	CK_ULONG sig_len = sizeof(sig);
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;

	Do_ADBG_BeginSubCase(c, "EC mechanism information flags");
	for (n = 0; n < ARRAY_SIZE(ec_mecha_flags); n++) {
		Do_ADBG_Log("%s", ckm2str(ec_mecha_flags[n].mecha));
		if (!ADBG_EXPECT_CK_OK(c,
				C_GetMechanismInfo(slot,
						   ec_mecha_flags[n].mecha,
						   &info)))
			continue;
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & ec_flags, ==,
					     ec_mecha_flags[n].flags);
	}
	/* Not an EC mechanism: no EC flags */
	if (ADBG_EXPECT_CK_OK(c, C_GetMechanismInfo(slot, CKM_RSA_PKCS,
						    &info)))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info.flags & ec_flags, ==, 0);
	Do_ADBG_EndSubCase(c, NULL);

	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "EC key pair from explicit ecParameters");
	if (!ADBG_EXPECT_CK_OK(c, C_GenerateKeyPair(session, &gen, pub_attrs,
						    ARRAY_SIZE(pub_attrs),
						    priv_attrs,
						    ARRAY_SIZE(priv_attrs),
						    &pub, &priv)))
		goto out;

	if (ADBG_EXPECT_CK_OK(c, C_SignInit(session, &sign, priv)) &&
	    ADBG_EXPECT_CK_OK(c, C_Sign(session, msg, sizeof(msg), sig,
					&sig_len)) &&
	    ADBG_EXPECT_COMPARE_UNSIGNED(c, sig_len, ==, 64) &&
	    ADBG_EXPECT_CK_OK(c, C_VerifyInit(session, &sign, pub)))
		ADBG_EXPECT_CK_OK(c, C_Verify(session, msg, sizeof(msg), sig,
					      sig_len));
out:
	if (pub != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, pub));
	if (priv != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, priv));
	Do_ADBG_EndSubCase(c, NULL);
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1064, xtest_pkcs11_test_1064,
		 "PKCS11: EC mechanism information flags");

/*
 * Run a search for @tmpl and return the number of objects found; if
 * @expected is valid, check that it is the one found.
 */
static CK_ULONG search_count(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			     CK_ATTRIBUTE *tmpl, CK_ULONG tmpl_count,
			     CK_OBJECT_HANDLE expected)
{
	CK_OBJECT_HANDLE found[4] = { };
	CK_ULONG count = 0;

	if (!ADBG_EXPECT_CK_OK(c, C_FindObjectsInit(session, tmpl,
						    tmpl_count)))
		return ~0UL;
	if (!ADBG_EXPECT_CK_OK(c, C_FindObjects(session, found,
						ARRAY_SIZE(found), &count)))
		count = ~0UL;
	ADBG_EXPECT_CK_OK(c, C_FindObjectsFinal(session));

	if (count == 1 && expected != CK_INVALID_HANDLE)
		ADBG_EXPECT_COMPARE_UNSIGNED(c, found[0], ==, expected);

	return count;
}

static void xtest_pkcs11_test_1065(ADBG_Case_t *c)
{
	CK_OBJECT_CLASS secret_class = CKO_SECRET_KEY;
	CK_OBJECT_CLASS public_class = CKO_PUBLIC_KEY;
	CK_KEY_TYPE aes_type = CKK_AES;
	CK_BBOOL t = CK_TRUE;
	CK_BBOOL f = CK_FALSE;
	uint8_t key_value[16] = { 0x65 };
	uint8_t id_a[100] = { };
	uint8_t id_b[100] = { };
	uint8_t id_c[8] = { 'i', 'n', 'd', 'e', 'x', ' ', 'c', 0 };
	char label_a[] = "index a";
	char label_b[] = "index b";
	char label_b2[] = "index b, changed";
	/* A CKA_LABEL longer than the 64 bytes the index keeps in full */
	char label_c[80] = { };
	CK_ATTRIBUTE key_a[] = {
		{ CKA_CLASS, &secret_class, sizeof(secret_class) },
		{ CKA_KEY_TYPE, &aes_type, sizeof(aes_type) },
		{ CKA_TOKEN, &t, sizeof(t) },
		{ CKA_PRIVATE, &t, sizeof(t) },
		{ CKA_VALUE, key_value, sizeof(key_value) },
		{ CKA_ID, id_a, sizeof(id_a) },
		{ CKA_LABEL, label_a, sizeof(label_a) - 1 },
	};
	CK_ATTRIBUTE key_b[] = {
		{ CKA_CLASS, &secret_class, sizeof(secret_class) },
		{ CKA_KEY_TYPE, &aes_type, sizeof(aes_type) },
		{ CKA_TOKEN, &t, sizeof(t) },
		{ CKA_PRIVATE, &f, sizeof(f) },
		{ CKA_VALUE, key_value, sizeof(key_value) },
		{ CKA_ID, id_b, sizeof(id_b) },
		{ CKA_LABEL, label_b, sizeof(label_b) - 1 },
	};
	CK_ATTRIBUTE key_c[] = {
		{ CKA_CLASS, &secret_class, sizeof(secret_class) },
		{ CKA_KEY_TYPE, &aes_type, sizeof(aes_type) },
		{ CKA_TOKEN, &t, sizeof(t) },
		{ CKA_PRIVATE, &f, sizeof(f) },
		{ CKA_ENCRYPT, &t, sizeof(t) },
		{ CKA_VALUE, key_value, sizeof(key_value) },
		{ CKA_ID, id_c, sizeof(id_c) },
		{ CKA_LABEL, label_c, sizeof(label_c) },
	};
	CK_ATTRIBUTE find_id_a[] = {
		{ CKA_ID, id_a, sizeof(id_a) },
	};
	CK_ATTRIBUTE find_id_b[] = {
		{ CKA_ID, id_b, sizeof(id_b) },
	};
	CK_ATTRIBUTE find_id_a_prefix[] = {
		{ CKA_ID, id_a, 64 },
	};
	CK_ATTRIBUTE find_label_c[] = {
		{ CKA_LABEL, label_c, sizeof(label_c) },
	};
	CK_ATTRIBUTE find_label_b[] = {
		{ CKA_LABEL, label_b, sizeof(label_b) - 1 },
	};
	CK_ATTRIBUTE find_label_b2[] = {
		{ CKA_LABEL, label_b2, sizeof(label_b2) - 1 },
	};
	CK_ATTRIBUTE set_label_b2[] = {
		{ CKA_LABEL, label_b2, sizeof(label_b2) - 1 },
	};
	CK_ATTRIBUTE find_c_typed[] = {
		{ CKA_CLASS, &secret_class, sizeof(secret_class) },
		{ CKA_KEY_TYPE, &aes_type, sizeof(aes_type) },
		{ CKA_TOKEN, &t, sizeof(t) },
		{ CKA_ID, id_c, sizeof(id_c) },
	};
	CK_ATTRIBUTE find_c_wrong_class[] = {
		{ CKA_CLASS, &public_class, sizeof(public_class) },
		{ CKA_ID, id_c, sizeof(id_c) },
	};
	CK_ATTRIBUTE find_c_encrypt[] = {
		{ CKA_ID, id_c, sizeof(id_c) },
		{ CKA_ENCRYPT, &t, sizeof(t) },
	};
	CK_ATTRIBUTE find_c_no_encrypt[] = {
		{ CKA_ID, id_c, sizeof(id_c) },
		{ CKA_ENCRYPT, &f, sizeof(f) },
	};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_a = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_b = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE obj_c = CK_INVALID_HANDLE;
	CK_ULONG found_count = 0;
	CK_SLOT_ID slot = 0;

	/* CKA_ID values of 100 bytes that differ only in the last one */
	memset(id_a, 0xa5, sizeof(id_a));
	memset(id_b, 0xa5, sizeof(id_b));
	id_b[sizeof(id_b) - 1] = 0x5a;
	memset(label_c, 'c', sizeof(label_c));

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, init_test_token_pin_auth(slot)) ||
	    !ADBG_EXPECT_CK_OK(c, init_user_test_token_pin_auth(slot)))
		goto out_close_lib;
	if (!ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;
	if (!ADBG_EXPECT_CK_OK(c, C_Login(session, CKU_USER,
					  test_token_user_pin,
					  sizeof(test_token_user_pin))))
		goto out_close_session;

	if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, key_a,
						 ARRAY_SIZE(key_a), &obj_a)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, key_b,
						 ARRAY_SIZE(key_b), &obj_b)) ||
	    !ADBG_EXPECT_CK_OK(c, C_CreateObject(session, key_c,
						 ARRAY_SIZE(key_c), &obj_c)))
		goto out;

	Do_ADBG_BeginSubCase(c, "Search by CKA_ID longer than 64 bytes");
	ADBG_EXPECT_COMPARE_UNSIGNED(c, search_count(c, session, find_id_a,
						     ARRAY_SIZE(find_id_a),
						     obj_a), ==, 1);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, search_count(c, session, find_id_b,
						     ARRAY_SIZE(find_id_b),
						     obj_b), ==, 1);
	/* The first 64 bytes of a longer CKA_ID are not the CKA_ID */
	ADBG_EXPECT_COMPARE_UNSIGNED(c,
				     search_count(c, session, find_id_a_prefix,
						  ARRAY_SIZE(find_id_a_prefix),
						  CK_INVALID_HANDLE), ==, 0);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Search by CKA_LABEL longer than 64 bytes");
	ADBG_EXPECT_COMPARE_UNSIGNED(c, search_count(c, session, find_label_c,
						     ARRAY_SIZE(find_label_c),
						     obj_c), ==, 1);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Search by class, key type and other attributes");
	ADBG_EXPECT_COMPARE_UNSIGNED(c, search_count(c, session, find_c_typed,
						     ARRAY_SIZE(find_c_typed),
						     obj_c), ==, 1);
	ADBG_EXPECT_COMPARE_UNSIGNED(c,
				     search_count(c, session,
						  find_c_wrong_class,
						  ARRAY_SIZE(find_c_wrong_class),
						  CK_INVALID_HANDLE), ==, 0);
	ADBG_EXPECT_COMPARE_UNSIGNED(c,
				     search_count(c, session, find_c_encrypt,
						  ARRAY_SIZE(find_c_encrypt),
						  obj_c), ==, 1);
	ADBG_EXPECT_COMPARE_UNSIGNED(c,
				     search_count(c, session,
						  find_c_no_encrypt,
						  ARRAY_SIZE(find_c_no_encrypt),
						  CK_INVALID_HANDLE), ==, 0);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Search for a private object without login");
	if (ADBG_EXPECT_CK_OK(c, C_Logout(session))) {
		ADBG_EXPECT_COMPARE_UNSIGNED(c,
					     search_count(c, session, find_id_a,
							  ARRAY_SIZE(find_id_a),
							  CK_INVALID_HANDLE),
					     ==, 0);
		ADBG_EXPECT_COMPARE_UNSIGNED(c,
					     search_count(c, session, find_id_b,
							  ARRAY_SIZE(find_id_b),
							  obj_b), ==, 1);
		/* Logout released the handle of the private object */
		obj_a = CK_INVALID_HANDLE;
		ADBG_EXPECT_CK_OK(c, C_Login(session, CKU_USER,
					     test_token_user_pin,
					     sizeof(test_token_user_pin)));
	}
	if (ADBG_EXPECT_CK_OK(c, C_FindObjectsInit(session, find_id_a,
						   ARRAY_SIZE(find_id_a)))) {
		ADBG_EXPECT_CK_OK(c, C_FindObjects(session, &obj_a, 1,
						   &found_count));
		ADBG_EXPECT_COMPARE_UNSIGNED(c, found_count, ==, 1);
		ADBG_EXPECT_CK_OK(c, C_FindObjectsFinal(session));
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Search by a CKA_LABEL changed by the client");
	if (ADBG_EXPECT_CK_OK(c, C_SetAttributeValue(session, obj_b,
						     set_label_b2,
						     ARRAY_SIZE(set_label_b2)))) {
		ADBG_EXPECT_COMPARE_UNSIGNED(c,
				search_count(c, session, find_label_b,
					     ARRAY_SIZE(find_label_b),
					     CK_INVALID_HANDLE), ==, 0);
		ADBG_EXPECT_COMPARE_UNSIGNED(c,
				search_count(c, session, find_label_b2,
					     ARRAY_SIZE(find_label_b2),
					     obj_b), ==, 1);
	}
	Do_ADBG_EndSubCase(c, NULL);

out:
	/*
	 * The handle of the private object A is gone after a logout: if
	 * logging in again failed, it is still on the token. Log in and
	 * find it to remove it.
	 */
	if (obj_a == CK_INVALID_HANDLE) {
		C_Login(session, CKU_USER, test_token_user_pin,
			sizeof(test_token_user_pin));
		if (C_FindObjectsInit(session, find_id_a,
				      ARRAY_SIZE(find_id_a)) == CKR_OK) {
			if (C_FindObjects(session, &obj_a, 1,
					  &found_count) != CKR_OK ||
			    !found_count)
				obj_a = CK_INVALID_HANDLE;
			C_FindObjectsFinal(session);
		}
	}
	if (obj_a != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj_a));
	if (obj_b != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj_b));
	if (obj_c != CK_INVALID_HANDLE)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj_c));
	ADBG_EXPECT_COMPARE_UNSIGNED(c, search_count(c, session, find_id_b,
						     ARRAY_SIZE(find_id_b),
						     CK_INVALID_HANDLE), ==, 0);
	ADBG_EXPECT_CK_OK(c, C_Logout(session));
out_close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1065, xtest_pkcs11_test_1065,
		 "PKCS11: search token objects by indexed attributes");

#define CACHE_TEST_OBJECTS	24
#define CACHE_TEST_VALUE_SIZE	3072

/* Check that data object @obj holds CACHE_TEST_VALUE_SIZE bytes @fill */
static bool cache_test_check(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			     CK_OBJECT_HANDLE obj, uint8_t fill)
{
	uint8_t value[CACHE_TEST_VALUE_SIZE] = { };
	uint8_t expect[CACHE_TEST_VALUE_SIZE] = { };
	CK_ATTRIBUTE get[] = {
		{ CKA_VALUE, value, sizeof(value) },
	};

	memset(expect, fill, sizeof(expect));

	return ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, obj, get,
							ARRAY_SIZE(get))) &&
	       ADBG_EXPECT_BUFFER(c, expect, sizeof(expect), value,
				  get[0].ulValueLen);
}

static void xtest_pkcs11_test_1066(ADBG_Case_t *c)
{
	CK_OBJECT_CLASS data_class = CKO_DATA;
	CK_BBOOL t = CK_TRUE;
	uint8_t value[CACHE_TEST_VALUE_SIZE] = { };
	char label[] = "cache test 00";
	CK_ATTRIBUTE create[] = {
		{ CKA_CLASS, &data_class, sizeof(data_class) },
		{ CKA_TOKEN, &t, sizeof(t) },
		{ CKA_MODIFIABLE, &t, sizeof(t) },
		{ CKA_LABEL, label, sizeof(label) - 1 },
		{ CKA_VALUE, value, sizeof(value) },
	};
	char new_label[] = "cache modi 00";
	char got_label[sizeof(new_label)] = { };
	CK_ATTRIBUTE set_label[] = {
		{ CKA_LABEL, new_label, sizeof(new_label) - 1 },
	};
	CK_ATTRIBUTE get_label[] = {
		{ CKA_LABEL, got_label, sizeof(got_label) - 1 },
	};
	CK_ATTRIBUTE find_label[] = {
		{ CKA_LABEL, label, sizeof(label) - 1 },
	};
	CK_OBJECT_HANDLE obj[CACHE_TEST_OBJECTS] = { };
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_SLOT_ID slot = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, init_test_token_pin_auth(slot)) ||
	    !ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	for (n = 0; n < ARRAY_SIZE(obj); n++)
		obj[n] = CK_INVALID_HANDLE;

	Do_ADBG_BeginSubCase(c, "Create more token objects than the cache holds");
	Do_ADBG_Log("%u objects of %u bytes", CACHE_TEST_OBJECTS,
		    CACHE_TEST_VALUE_SIZE);
	for (n = 0; n < ARRAY_SIZE(obj); n++) {
		memset(value, (int)n + 1, sizeof(value));
		snprintf(label, sizeof(label), "cache test %02zu", n);
		if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, create,
							 ARRAY_SIZE(create),
							 &obj[n])))
			break;
	}
	Do_ADBG_EndSubCase(c, NULL);
	if (n != ARRAY_SIZE(obj))
		goto out;

	Do_ADBG_BeginSubCase(c, "Read every object, twice");
	for (n = 0; n < 2 * ARRAY_SIZE(obj); n++)
		if (!cache_test_check(c, session, obj[n % ARRAY_SIZE(obj)],
				      n % ARRAY_SIZE(obj) + 1))
			break;
	Do_ADBG_EndSubCase(c, NULL);

	/* CKA_VALUE of a data object cannot be modified, CKA_LABEL can */
	Do_ADBG_BeginSubCase(c, "Relabel every third object, read all again");
	for (n = 0; n < ARRAY_SIZE(obj); n += 3) {
		snprintf(new_label, sizeof(new_label), "cache modi %02zu", n);
		ADBG_EXPECT_CK_OK(c, C_SetAttributeValue(session, obj[n],
							 set_label,
							 ARRAY_SIZE(set_label)));
	}
	for (n = 0; n < ARRAY_SIZE(obj); n++) {
		if (!cache_test_check(c, session, obj[n], n + 1))
			break;
		if (n % 3)
			continue;
		snprintf(new_label, sizeof(new_label), "cache modi %02zu", n);
		get_label[0].ulValueLen = sizeof(got_label) - 1;
		if (!ADBG_EXPECT_CK_OK(c, C_GetAttributeValue(session, obj[n],
							      get_label,
							      1)) ||
		    !ADBG_EXPECT_BUFFER(c, new_label, sizeof(new_label) - 1,
					got_label, get_label[0].ulValueLen))
			break;
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Search every object by label");
	for (n = 0; n < ARRAY_SIZE(obj); n++) {
		snprintf(label, sizeof(label), "cache %s %02zu",
			 n % 3 ? "test" : "modi", n);
		if (!ADBG_EXPECT_COMPARE_UNSIGNED(c,
				search_count(c, session, find_label,
					     ARRAY_SIZE(find_label), obj[n]),
				==, 1))
			break;
	}
	Do_ADBG_EndSubCase(c, NULL);

out:
	for (n = 0; n < ARRAY_SIZE(obj); n++)
		if (obj[n] != CK_INVALID_HANDLE)
			ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj[n]));
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1066, xtest_pkcs11_test_1066,
		 "PKCS11: more token objects than the object cache holds");

static bool get_stats(ADBG_Case_t *c, CK_OPTEE_FUNCTION_LIST_PTR fl,
		      CK_SLOT_ID slot, CK_OPTEE_TOKEN_STATS *st)
{
	return ADBG_EXPECT_CK_OK(c, fl->C_OpteeGetTokenStats(slot, st));
}

static void xtest_pkcs11_test_1067(ADBG_Case_t *c)
{
	CK_UTF8CHAR itf_name[] = CKTEEC_VENDOR_INTERFACE_NAME;
	CK_OBJECT_CLASS data_class = CKO_DATA;
	CK_BBOOL t = CK_TRUE;
	uint8_t value[CACHE_TEST_VALUE_SIZE] = { };
	CK_ATTRIBUTE create[] = {
		{ CKA_CLASS, &data_class, sizeof(data_class) },
		{ CKA_TOKEN, &t, sizeof(t) },
		{ CKA_VALUE, value, sizeof(value) },
	};
	CK_OBJECT_HANDLE obj[CACHE_TEST_OBJECTS] = { };
	CK_OPTEE_FUNCTION_LIST_PTR fl = NULL;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_INTERFACE_PTR itf = NULL;
	CK_OPTEE_TOKEN_STATS st0 = { };
	CK_OPTEE_TOKEN_STATS st1 = { };
	CK_OPTEE_TOKEN_STATS st2 = { };
	CK_TOKEN_INFO info0 = { };
	CK_TOKEN_INFO info1 = { };
	CK_SLOT_ID slot = 0;
	CK_ULONG budget = 0;
	CK_ULONG per_object = 0;
	CK_ULONG left = 0;
	size_t created = 0;
	size_t n = 0;

	Do_ADBG_BeginSubCase(c, "The OP-TEE vendor interface");
	if (!ADBG_EXPECT_CK_OK(c, C_GetInterface(itf_name, NULL, &itf, 0)) ||
	    !ADBG_EXPECT_NOT_NULL(c, itf) ||
	    !ADBG_EXPECT_NOT_NULL(c, itf->pFunctionList)) {
		Do_ADBG_EndSubCase(c, NULL);
		return;
	}
	fl = itf->pFunctionList;
	ADBG_EXPECT_COMPARE_UNSIGNED(c, fl->version.major, ==,
				     CK_OPTEE_FUNCTION_LIST_VERSION_MAJOR);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, fl->version.minor, ==,
				     CK_OPTEE_FUNCTION_LIST_VERSION_MINOR);
	ADBG_EXPECT_CK_RESULT(c, CKR_CRYPTOKI_NOT_INITIALIZED,
			      fl->C_OpteeGetTokenStats(slot, &st0));
	Do_ADBG_EndSubCase(c, NULL);

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, init_test_token_pin_auth(slot)) ||
	    !ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	Do_ADBG_BeginSubCase(c, "Statistics and memory of an empty token");
	if (get_stats(c, fl, slot, &st0) &&
	    ADBG_EXPECT_CK_OK(c, C_GetTokenInfo(slot, &info0))) {
		Do_ADBG_Log("heap %lu reserve %lu metadata %lu left %lu",
			    st0.ulHeapSize, st0.ulHeapReserve,
			    st0.ulMetadataSize, st0.ulObjectsLeft);
		Do_ADBG_Log("cache %lu used %lu keys max %lu",
			    st0.ulCacheSize, st0.ulCacheUsed,
			    st0.ulTeeKeysMax);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st0.ulTokenObjects, ==, 0);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st0.ulHeapReserve, <,
					     st0.ulHeapSize);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st0.ulObjectsLeft, >, 0);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st0.ulCacheUsed, <=,
					     st0.ulCacheSize);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info0.ulTotalPublicMemory, ==,
					     st0.ulHeapSize -
					     st0.ulHeapReserve);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info0.ulFreePublicMemory, ==,
					     info0.ulTotalPublicMemory -
					     st0.ulMetadataSize);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info0.ulTotalPrivateMemory,
					     ==, info0.ulTotalPublicMemory);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info0.ulFreePrivateMemory, ==,
					     info0.ulFreePublicMemory);
	}
	ADBG_EXPECT_CK_RESULT(c, CKR_SLOT_ID_INVALID,
			      fl->C_OpteeGetTokenStats(~0UL, &st1));
	ADBG_EXPECT_CK_RESULT(c, CKR_ARGUMENTS_BAD,
			      fl->C_OpteeGetTokenStats(slot, NULL));
	Do_ADBG_EndSubCase(c, NULL);

	for (n = 0; n < ARRAY_SIZE(obj); n++)
		obj[n] = CK_INVALID_HANDLE;

	Do_ADBG_BeginSubCase(c, "Statistics follow the objects stored");
	for (created = 0; created < ARRAY_SIZE(obj); created++) {
		memset(value, (int)created + 1, sizeof(value));
		if (!ADBG_EXPECT_CK_OK(c, C_CreateObject(session, create,
							 ARRAY_SIZE(create),
							 &obj[created])))
			break;
	}
	if (get_stats(c, fl, slot, &st1) &&
	    ADBG_EXPECT_CK_OK(c, C_GetTokenInfo(slot, &info1))) {
		Do_ADBG_Log("%zu objects: metadata %lu left %lu", created,
			    st1.ulMetadataSize, st1.ulObjectsLeft);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st1.ulTokenObjects, ==,
					     created);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st1.ulObjects, >=, created);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st1.ulMetadataSize, >,
					     st0.ulMetadataSize);
		/*
		 * The objects left are estimated at the average metadata
		 * of the objects of all tokens. Objects smaller than those
		 * other tokens hold lower the average, and the estimate
		 * need not decrease: it does when the TA held no object.
		 */
		budget = st1.ulHeapSize - st1.ulHeapReserve;
		if (st1.ulObjects)
			per_object = st1.ulMetadataSize / st1.ulObjects;
		if (per_object && st1.ulMetadataSize < budget)
			left = (budget - st1.ulMetadataSize) / per_object;
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st1.ulObjectsLeft, ==, left);
		if (!st0.ulObjects)
			ADBG_EXPECT_COMPARE_UNSIGNED(c, st1.ulObjectsLeft, <,
						     st0.ulObjectsLeft);
		else
			Do_ADBG_Log("%lu objects in other tokens",
				    st0.ulObjects);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, info1.ulFreePublicMemory, <,
					     info0.ulFreePublicMemory);
	}
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Statistics of the cache, reading the objects");
	for (n = 0; n < 2 * created; n++)
		if (!cache_test_check(c, session, obj[n % created],
				      n % created + 1))
			break;
	if (get_stats(c, fl, slot, &st2)) {
		Do_ADBG_Log("cache used %lu peak %lu hits %lu loads %lu evictions %lu keys %lu",
			    st2.ulCacheUsed, st2.ulCachePeak, st2.ulCacheHits,
			    st2.ulCacheLoads, st2.ulCacheEvictions,
			    st2.ulTeeKeys);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st2.ulCacheUsed, <=,
					     st2.ulCacheSize);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st2.ulCachePeak, <=,
					     st2.ulCacheSize);
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st2.ulTeeKeys, <=,
					     st2.ulTeeKeysMax);
		/* The values do not all fit in the arena: some were dropped */
		if (st2.ulCacheSize &&
		    created * CACHE_TEST_VALUE_SIZE > st2.ulCacheSize) {
			ADBG_EXPECT_COMPARE_UNSIGNED(c, st2.ulCacheEvictions,
						     >, st1.ulCacheEvictions);
			ADBG_EXPECT_COMPARE_UNSIGNED(c, st2.ulCacheLoads, >,
						     st1.ulCacheLoads);
		} else {
			Do_ADBG_Log("The values fit in the cache of %lu bytes: eviction not tested",
				    st2.ulCacheSize);
		}
	}
	Do_ADBG_EndSubCase(c, NULL);

	for (n = 0; n < created; n++)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj[n]));
	if (get_stats(c, fl, slot, &st2))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st2.ulTokenObjects, ==, 0);

	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1067, xtest_pkcs11_test_1067,
		 "PKCS11: OP-TEE token statistics through the vendor interface");

/* Number of token objects found by a search for all data objects */
static bool count_data_objects(ADBG_Case_t *c, CK_SESSION_HANDLE session,
			       size_t *count)
{
	CK_OBJECT_CLASS data_class = CKO_DATA;
	CK_ATTRIBUTE find[] = {
		{ CKA_CLASS, &data_class, sizeof(data_class) },
	};
	CK_OBJECT_HANDLE found[32] = { };
	CK_ULONG n = 0;

	*count = 0;
	if (!ADBG_EXPECT_CK_OK(c, C_FindObjectsInit(session, find,
						    ARRAY_SIZE(find))))
		return false;

	do {
		if (!ADBG_EXPECT_CK_OK(c, C_FindObjects(session, found,
							ARRAY_SIZE(found),
							&n)))
			break;
		*count += n;
	} while (n);

	return ADBG_EXPECT_CK_OK(c, C_FindObjectsFinal(session)) && !n;
}

static void xtest_pkcs11_test_1068(ADBG_Case_t *c)
{
	CK_UTF8CHAR itf_name[] = CKTEEC_VENDOR_INTERFACE_NAME;
	CK_OBJECT_CLASS data_class = CKO_DATA;
	CK_BBOOL t = CK_TRUE;
	CK_BBOOL f = CK_FALSE;
	uint32_t value = 0;
	CK_ATTRIBUTE create[] = {
		{ CKA_CLASS, &data_class, sizeof(data_class) },
		{ CKA_TOKEN, &t, sizeof(t) },
		{ CKA_VALUE, &value, sizeof(value) },
	};
	CK_ATTRIBUTE create_session[] = {
		{ CKA_CLASS, &data_class, sizeof(data_class) },
		{ CKA_TOKEN, &f, sizeof(f) },
		{ CKA_VALUE, &value, sizeof(value) },
	};
	CK_OBJECT_HANDLE *obj = NULL;
	CK_OBJECT_HANDLE hdl = CK_INVALID_HANDLE;
	CK_OPTEE_FUNCTION_LIST_PTR fl = NULL;
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_INTERFACE_PTR itf = NULL;
	CK_OPTEE_TOKEN_STATS st = { };
	CK_RV rv = CKR_GENERAL_ERROR;
	CK_SLOT_ID slot = 0;
	size_t max = 0;
	size_t created = 0;
	size_t found = 0;
	size_t n = 0;

	if (!ADBG_EXPECT_CK_OK(c, C_GetInterface(itf_name, NULL, &itf, 0)) ||
	    !ADBG_EXPECT_NOT_NULL(c, itf))
		return;
	fl = itf->pFunctionList;

	if (!ADBG_EXPECT_CK_OK(c, init_lib_and_find_token_slot(&slot,
							       PIN_AUTH)))
		return;
	if (!ADBG_EXPECT_CK_OK(c, init_test_token_pin_auth(slot)) ||
	    !ADBG_EXPECT_CK_OK(c, C_OpenSession(slot, CKF_SERIAL_SESSION |
						CKF_RW_SESSION, NULL, NULL,
						&session)))
		goto out_close_lib;

	if (!get_stats(c, fl, slot, &st) ||
	    !ADBG_EXPECT_COMPARE_UNSIGNED(c, st.ulObjectsLeft, >, 0))
		goto out_close_session;

	/*
	 * The objects left are estimated at the average metadata of the
	 * objects stored, which may be larger than these: bound the loop
	 * by the record every object takes, more than 32 bytes, instead.
	 */
	max = (st.ulHeapSize - st.ulHeapReserve - st.ulMetadataSize) / 32 + 8;
	obj = calloc(max, sizeof(*obj));
	if (!ADBG_EXPECT_NOT_NULL(c, obj))
		goto out_close_session;

	Do_ADBG_BeginSubCase(c, "Token objects until the metadata budget");
	Do_ADBG_Log("objects left %lu, heap %lu reserve %lu",
		    st.ulObjectsLeft, st.ulHeapSize, st.ulHeapReserve);
	for (created = 0; created < max; created++) {
		value = created;
		rv = C_CreateObject(session, create, ARRAY_SIZE(create),
				    &obj[created]);
		if (rv)
			break;
	}
	Do_ADBG_Log("created %zu", created);
	ADBG_EXPECT_CK_RESULT(c, CKR_DEVICE_MEMORY, rv);
	ADBG_EXPECT_COMPARE_UNSIGNED(c, created, >, 0);
	/* Refused by the budget, not by a failed allocation */
	if (get_stats(c, fl, slot, &st))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st.ulObjectsLeft, ==, 0);
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "A full token keeps working");
	if (count_data_objects(c, session, &found))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, found, ==, created);
	/* Session objects are not stored: not limited */
	if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, create_session,
						ARRAY_SIZE(create_session),
						&hdl)))
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, hdl));
	Do_ADBG_EndSubCase(c, NULL);

	Do_ADBG_BeginSubCase(c, "Room again after a destruction");
	if (created &&
	    ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj[created - 1]))) {
		created--;
		if (ADBG_EXPECT_CK_OK(c, C_CreateObject(session, create,
							ARRAY_SIZE(create),
							&obj[created])))
			created++;
	}
	Do_ADBG_EndSubCase(c, NULL);

	for (n = 0; n < created; n++)
		ADBG_EXPECT_CK_OK(c, C_DestroyObject(session, obj[n]));
	if (get_stats(c, fl, slot, &st))
		ADBG_EXPECT_COMPARE_UNSIGNED(c, st.ulTokenObjects, ==, 0);
	free(obj);

out_close_session:
	ADBG_EXPECT_CK_OK(c, C_CloseSession(session));
out_close_lib:
	ADBG_EXPECT_CK_OK(c, close_lib());
}
ADBG_CASE_DEFINE(pkcs11, 1068, xtest_pkcs11_test_1068,
		 "PKCS11: a full token keeps its heap reserve");
