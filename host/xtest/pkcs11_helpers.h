/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2018, Linaro Limited
 */

#ifndef XTEST_PKCS11_HELPERS_H
#define XTEST_PKCS11_HELPERS_H

#include <pkcs11.h>

/*
 * auth_type enumerates the types of user authentication
 *
 * PIN_AUTH  Pin authentication.
 * ACL_AUTH  ACL authentication.
 */
enum auth_type { PIN_AUTH, ACL_AUTH };

/* PINs and label of the test token */
extern CK_UTF8CHAR test_token_so_pin[8];
extern CK_UTF8CHAR test_token_user_pin[5];
extern CK_UTF8CHAR test_token_label[21];

/* Initialize the library and find the slot of the test token */
CK_RV init_lib_and_find_token_slot(CK_SLOT_ID *slot, enum auth_type at);
CK_RV close_lib(void);

/* Initialize the test token with the SO PIN */
CK_RV init_test_token_pin_auth(CK_SLOT_ID slot);
/* Set the user PIN, initializing the token first if needed */
CK_RV init_user_test_token_pin_auth(CK_SLOT_ID slot);

#endif /*XTEST_PKCS11_HELPERS_H*/
