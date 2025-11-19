// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2023, 2025 NXP
 */

#include <err.h>
#include <pta_ele_test.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <tee_client_api.h>
#include <tee_client_api_extensions.h>
#include <utee_defines.h>
#include <util.h>

#include "xtest_helpers.h"
#include "xtest_test.h"

#define ELE_KEY_TYPE_ECC_KEY_PAIR_SECP_R1 0x7112

/* Signature schemes */
#define ELE_ALGO_ECDSA_SHA224 0x06000608
#define ELE_ALGO_ECDSA_SHA256 0x06000609
#define ELE_ALGO_ECDSA_SHA384 0x0600060A
#define ELE_ALGO_ECDSA_SHA512 0x0600060B

#define ECC_TC(_sz, _pub_key_size, _priv_key_size, _key_type, _sig_scheme) \
	{ \
		.key_size = (_sz), .pub_key_size = (_pub_key_size), \
		.priv_key_size = (_priv_key_size), .key_type = (_key_type), \
		.sig_scheme = (_sig_scheme), \
	}

struct ecc_test_case {
	size_t key_size;
	size_t pub_key_size;
	size_t priv_key_size;
	uint32_t key_type;
	uint32_t sig_scheme;
};

static const struct ecc_test_case ecc_tc[] = {
	ECC_TC(224, 56, 28, ELE_KEY_TYPE_ECC_KEY_PAIR_SECP_R1, ELE_ALGO_ECDSA_SHA224),
	ECC_TC(256, 64, 32, ELE_KEY_TYPE_ECC_KEY_PAIR_SECP_R1, ELE_ALGO_ECDSA_SHA256),
	ECC_TC(384, 96, 48, ELE_KEY_TYPE_ECC_KEY_PAIR_SECP_R1, ELE_ALGO_ECDSA_SHA384),
	ECC_TC(521, 132, 66, ELE_KEY_TYPE_ECC_KEY_PAIR_SECP_R1, ELE_ALGO_ECDSA_SHA512),
};

/* Data for test */
static const char test_data[] = "The quick brown fox jumps over the lazy dog";

static TEE_Result generate_plain_key(TEEC_Session *session, uint8_t *public_key,
				     uint8_t *priv_key,
				     const struct ecc_test_case *tc)
{
	TEEC_Operation op = TEEC_OPERATION_INITIALIZER;
	TEEC_Result res = TEEC_ERROR_GENERIC;
	uint32_t ret_orig = 0;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE);

	op.params[0].value.a = tc->key_size;
	op.params[1].tmpref.size = tc->pub_key_size;
	op.params[1].tmpref.buffer = public_key;
	op.params[2].tmpref.size = tc->priv_key_size;
	op.params[2].tmpref.buffer = priv_key;

	res = TEEC_InvokeCommand(session, PTA_ELE_CMD_TEST_PLAINKEY_GENERATE, &op,
				 &ret_orig);
	return res;
}

static TEE_Result plain_key_signing(TEEC_Session *session, uint8_t *priv_key,
				    uint8_t *signature,
				    const struct ecc_test_case *tc)
{

	TEEC_Operation op = TEEC_OPERATION_INITIALIZER;
	TEEC_Result res = TEEC_ERROR_GENERIC;
	uint32_t ret_orig = 0;
	size_t signature_size = tc->pub_key_size;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_VALUE_INPUT);

	op.params[0].tmpref.size = tc->priv_key_size;
	op.params[0].tmpref.buffer = priv_key;
	op.params[1].tmpref.size = sizeof(test_data) - 1;
	op.params[1].tmpref.buffer = (uint8_t *)test_data;
	op.params[2].tmpref.size = signature_size;
	op.params[2].tmpref.buffer = signature;
	op.params[3].value.a = tc->sig_scheme;
	op.params[3].value.b = tc->key_size;

	res = TEEC_InvokeCommand(session, PTA_ELE_CMD_TEST_SIGN_GENERATE, &op,
				 &ret_orig);
	return res;
}

static TEE_Result plain_key_verification(TEEC_Session *session, uint8_t *public_key,
					 uint8_t *signature,
					 const struct ecc_test_case *tc)
{

	TEEC_Operation op = TEEC_OPERATION_INITIALIZER;
	TEEC_Result res = TEEC_ERROR_GENERIC;
	uint32_t ret_orig = 0;
	size_t signature_size = tc->pub_key_size;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_INPUT,
					 TEEC_VALUE_INPUT);

	op.params[0].tmpref.size = tc->pub_key_size;
	op.params[0].tmpref.buffer = public_key;
	op.params[1].tmpref.size = sizeof(test_data) - 1;
	op.params[1].tmpref.buffer = (uint8_t *)test_data;
	op.params[2].tmpref.size = signature_size;
	op.params[2].tmpref.buffer = signature;
	op.params[3].value.a = tc->sig_scheme;
	op.params[3].value.b = tc->key_size;

	res = TEEC_InvokeCommand(session, PTA_ELE_CMD_TEST_VERIFICATION, &op,
				 &ret_orig);
	return res;
}

static void nxp_crypto_0024(ADBG_Case_t *c)
{
	TEEC_Result res = TEEC_ERROR_GENERIC;
	TEEC_UUID uuid = PTA_ELE_TEST_UUID;
	TEEC_Session session = {};
	uint32_t ret_orig = 0;
	unsigned int i = 0;

	Do_ADBG_BeginSubCase(c, "Test i.MX Plain Key Generation/Sign/Verify test");

	res = xtest_teec_open_session(&session, &uuid, NULL, &ret_orig);
	if (res == TEEC_ERROR_ITEM_NOT_FOUND) {
		Do_ADBG_Log("Skip test, PTA for ELE crypto testing not found");
		goto exit;
	}

	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res)) {
		Do_ADBG_Log("Failed to open TA for Plain Key generation");
		goto exit;
	}

	for (i = 0; i < ARRAY_SIZE(ecc_tc); i++) {
		const struct ecc_test_case *tc = &ecc_tc[i];
		size_t pub_key_size = tc->pub_key_size;
		size_t priv_key_size = tc->priv_key_size;
		uint8_t *public_key = NULL;
		uint8_t *priv_key = NULL;
		uint8_t *signature = NULL;

		public_key = calloc(1, pub_key_size);
		if (!ADBG_EXPECT_NOT_NULL(c, public_key))
			goto err;

		priv_key = calloc(1, priv_key_size);
		if (!ADBG_EXPECT_NOT_NULL(c, priv_key))
			goto err;

		/* Plain Key Generation */
		Do_ADBG_BeginSubCase(c, "ECC %zu key generation", tc->key_size);
		res = generate_plain_key(&session, public_key, priv_key, tc);
		if (!ADBG_EXPECT_TEEC_RESULT(c, TEEC_SUCCESS, res))
			goto err;
		else
			Do_ADBG_EndSubCase(c, "ECC %zu key generation", tc->key_size);

		/* Signature with plain key */
		Do_ADBG_BeginSubCase(c, "Signing with %zu key and %x signature scheme",
				     tc->key_size, tc->sig_scheme);
		size_t signature_size = pub_key_size;

		signature = calloc(1, signature_size);
		if (!ADBG_EXPECT_NOT_NULL(c, signature))
			goto err;

		res = plain_key_signing(&session, priv_key, signature, tc);
		if (!ADBG_EXPECT_TEEC_RESULT(c, TEEC_SUCCESS, res))
			goto err;
		else
			Do_ADBG_EndSubCase(c, "Signing with %zu key and %x signature scheme",
					   tc->key_size, tc->sig_scheme);

		/* Verification */
		Do_ADBG_BeginSubCase(c, "Verification with %zu key and %x signature scheme",
				     tc->key_size, tc->sig_scheme);

		res = plain_key_verification(&session, public_key, signature, tc);
		if (!ADBG_EXPECT_TEEC_RESULT(c, TEEC_SUCCESS, res))
			goto err;
		else
			Do_ADBG_EndSubCase(c, "Verification with %zu key and %x signature scheme",
					   tc->key_size, tc->sig_scheme);
err:
		free(signature);
		free(priv_key);
		free(public_key);
	}

exit:
	Do_ADBG_EndSubCase(c, "Test i.MX Plain Key Generation/Sign/Verify test");
	TEEC_CloseSession(&session);

}
ADBG_CASE_DEFINE(regression_nxp, 0024, nxp_crypto_0024,
		 "ELE ECC Plain Key Generation with sign/verify ");

static void nxp_crypto_0023(ADBG_Case_t *const c)
{
	TEEC_Result res = TEEC_ERROR_GENERIC;
	TEEC_Session sess = {};
	TEEC_UUID uuid = PTA_ELE_TEST_UUID;
	uint32_t err_origin = 0;
	TEEC_Operation op = TEEC_OPERATION_INITIALIZER;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE,
					 TEEC_NONE, TEEC_NONE);

	res = xtest_teec_open_session(&sess, &uuid, NULL, &err_origin);
	if (res == TEEC_ERROR_ITEM_NOT_FOUND) {
		Do_ADBG_Log("Skip test, ELE Test PTA not found");
		return;
	}

	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res)) {
		Do_ADBG_Log("Failed to open ELE Test PTA ");
		return;
	}

	Do_ADBG_BeginSubCase(c, "Generate/Delete Key with Sign/Verify");

	res = TEEC_InvokeCommand(&sess, PTA_ELE_CMD_TEST_SIGN_VERIFY,
				 &op, &err_origin);
	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res))
		goto out;

	Do_ADBG_EndSubCase(c, "Generate/Delete Key with Sign/Verify");

out:
	TEEC_CloseSession(&sess);
}

ADBG_CASE_DEFINE(regression_nxp, 0023, nxp_crypto_0023,
		 "ELE ECC Key Generation/Deletion with sign/verify ");

static void nxp_crypto_0022(ADBG_Case_t *const c)
{
	TEEC_Result res = TEEC_ERROR_GENERIC;
	TEEC_Session sess = {};
	TEEC_UUID uuid = PTA_ELE_TEST_UUID;
	uint32_t err_origin = 0;
	TEEC_Operation op = TEEC_OPERATION_INITIALIZER;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE,
					 TEEC_NONE, TEEC_NONE);

	res = xtest_teec_open_session(&sess, &uuid, NULL, &err_origin);
	if (res == TEEC_ERROR_ITEM_NOT_FOUND) {
		Do_ADBG_Log("Skip test, ELE Test PTA not found");
		return;
	}

	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res)) {
		Do_ADBG_Log("Failed to open ELE Test PTA ");
		return;
	}

	Do_ADBG_BeginSubCase(c, "Generate Key/Delete Key");

	res = TEEC_InvokeCommand(&sess, PTA_ELE_CMD_TEST_KEY_GENERATE_DELETE,
				 &op, &err_origin);
	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res))
		goto out;

	Do_ADBG_EndSubCase(c, "Generate Key/Delete Key");

out:
	TEEC_CloseSession(&sess);
}

ADBG_CASE_DEFINE(regression_nxp, 0022, nxp_crypto_0022,
		 "ELE ECC Key Generation/Deletion ");
