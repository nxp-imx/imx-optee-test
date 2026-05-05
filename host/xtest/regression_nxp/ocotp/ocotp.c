// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright 2021, 2025-2026 NXP
 */
#include <stdlib.h>
#include <stdio.h>
#include "xtest_helpers.h"
#include "xtest_test.h"
#include <utee_defines.h>
#include <util.h>
#include <string.h>

#include <pta_imx_ocotp.h>

#define UID_TC(_sz, _exp_res) \
	{ \
		.uid_size = (_sz), .exp_res = (_exp_res), \
	}

struct chip_uid_test_case {
	size_t uid_size;
	TEEC_Result exp_res;
};

static const struct chip_uid_test_case chip_uid_tc[] = {
	UID_TC(0, TEEC_ERROR_BAD_PARAMETERS),
	UID_TC(-1, TEEC_ERROR_OUT_OF_MEMORY),
	UID_TC(1, TEEC_ERROR_BAD_PARAMETERS),
	UID_TC(7, TEEC_ERROR_BAD_PARAMETERS),
	UID_TC(9, TEEC_ERROR_BAD_PARAMETERS),
	UID_TC(16, TEEC_ERROR_BAD_PARAMETERS),
	UID_TC(255, TEEC_ERROR_BAD_PARAMETERS),
	UID_TC(8, TEEC_SUCCESS),
};

static TEEC_Result chip_uid(ADBG_Case_t *c)
{
	TEEC_Result res = TEEC_ERROR_GENERIC;
	TEEC_UUID uuid = PTA_OCOTP_UUID;
	TEEC_Session session = {};
	uint32_t ret_orig = 0;
	unsigned int i = 0;
	unsigned int j = 0;

	Do_ADBG_BeginSubCase(c, "Test i.MX Chip IUD read");

	res = xtest_teec_open_session(&session, &uuid, NULL, &ret_orig);
	if (res == TEEC_ERROR_ITEM_NOT_FOUND) {
		Do_ADBG_Log("Skip test, PTA for OCOTP not found");
		goto err;
	}

	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res)) {
		Do_ADBG_Log("Failed to open TA for OCOTP");
		goto err;
	}

	for (i = 0; i < ARRAY_SIZE(chip_uid_tc); i++) {
		TEEC_Operation op = TEEC_OPERATION_INITIALIZER;
		const struct chip_uid_test_case *tc = &chip_uid_tc[i];
		uint8_t val[8] = {};

		Do_ADBG_BeginSubCase(c, "Request UID size %zu", tc->uid_size);

		op.params[0].tmpref.size = tc->uid_size;
		op.params[0].tmpref.buffer = val;

		op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
						 TEEC_NONE, TEEC_NONE,
						 TEEC_NONE);

		res = TEEC_InvokeCommand(&session, PTA_OCOTP_CMD_CHIP_UID, &op,
					 &ret_orig);

		if (!ADBG_EXPECT_TEEC_RESULT(c, tc->exp_res, res))
			goto err;

		if (res == TEEC_SUCCESS) {
			printf("Chip UID: ");
			for (j = 0; j < ARRAY_SIZE(val); j++)
				printf("%02x", val[j]);
			printf("\n");
		}

		Do_ADBG_EndSubCase(c, "Request UID size %zu", tc->uid_size);
	}

err:
	Do_ADBG_EndSubCase(c, "Test i.MX Chip IUD read");
	TEEC_CloseSession(&session);

	return res;
}

#define READ_COMMON_FUSE 1
#define READ_SHADOW_FUSE 0
#ifdef CFG_IMX_ELE
#define FUSE_READ_TC(_b, _w, _read_fuse, _exp_res) \
	{ \
		.bank = (_b), .word = (_w), .read_fuse = (_read_fuse), .exp_res = (_exp_res), \
	}
#else
#define FUSE_READ_TC(_b, _w, _exp_res) \
	{ \
		.bank = (_b), .word = (_w), .exp_res = (_exp_res), \
	}
#endif
struct fuse_read_test_case {
	unsigned int bank;
	unsigned int word;
#ifdef CFG_IMX_ELE
	bool read_fuse;
#endif
	TEEC_Result exp_res;
};

#ifdef CFG_IMX_ELE
static const struct fuse_read_test_case fuse_read_tc[] = {
#ifndef CFG_MX8ULP
	FUSE_READ_TC(0, 0, READ_COMMON_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(0, 7, READ_COMMON_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(0, 0, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(0, 7, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(4, 34, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(4, 38, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(5, 42, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(6, 51, READ_SHADOW_FUSE, TEEC_SUCCESS),
#endif
	FUSE_READ_TC(-1, -1, READ_COMMON_FUSE, TEEC_ERROR_BAD_PARAMETERS),
	FUSE_READ_TC(1, 9, READ_COMMON_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(1, 10, READ_COMMON_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(1, 11, READ_COMMON_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(-1, -1, READ_SHADOW_FUSE, TEEC_ERROR_BAD_PARAMETERS),
	FUSE_READ_TC(1, 9, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(1, 10, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(1, 11, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(2, 20, READ_SHADOW_FUSE, TEEC_SUCCESS),
	FUSE_READ_TC(2, 23, READ_SHADOW_FUSE, TEEC_SUCCESS),
};
#else
static const struct fuse_read_test_case fuse_read_tc[] = {
	FUSE_READ_TC(0, 1, TEEC_SUCCESS),
	FUSE_READ_TC(0, 2, TEEC_SUCCESS),
	FUSE_READ_TC(-1, -1, TEEC_ERROR_BAD_PARAMETERS),
	FUSE_READ_TC(1, 128, TEEC_ERROR_BAD_PARAMETERS),
	FUSE_READ_TC(128, 1, TEEC_ERROR_BAD_PARAMETERS),
};
#endif

static void fuse_read(ADBG_Case_t *c)
{
	TEEC_Result res = TEEC_ERROR_GENERIC;
	TEEC_UUID uuid = PTA_OCOTP_UUID;
	TEEC_Session session = {};
	uint32_t ret_orig = 0;
	unsigned int i = 0;

	Do_ADBG_BeginSubCase(c, "Test i.MX OCOTP fuse read");

	res = xtest_teec_open_session(&session, &uuid, NULL, &ret_orig);
	if (res == TEEC_ERROR_ITEM_NOT_FOUND) {
		Do_ADBG_Log("Skip test, PTA for OCOTP not found");
		goto err;
	}

	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res)) {
		Do_ADBG_Log("Failed to open TA for OCOTP");
		goto err;
	}

	for (i = 0; i < ARRAY_SIZE(fuse_read_tc); i++) {
		TEEC_Operation op = TEEC_OPERATION_INITIALIZER;
		const struct fuse_read_test_case *tc = &fuse_read_tc[i];

		Do_ADBG_BeginSubCase(c, "Request fuse read bank %d word %d",
				     tc->bank, tc->word);

		#ifdef CFG_IMX_ELE
			op.params[0].value.a = tc->read_fuse;
		#else
			op.params[0].value.a = tc->bank;
		#endif

		op.params[0].value.b = tc->word;
		op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT,
						 TEEC_VALUE_OUTPUT, TEEC_NONE,
						 TEEC_NONE);

		res = TEEC_InvokeCommand(&session, PTA_OCOTP_CMD_READ_FUSE, &op,
					 &ret_orig);

		if (res == TEEC_ERROR_ACCESS_DENIED) {
			Do_ADBG_Log("Shadow Fuse reading is only permitted in Open lifecycle");
			ADBG_EXPECT_TEEC_RESULT(c, TEEC_ERROR_ACCESS_DENIED, res);
		} else {
			ADBG_EXPECT_TEEC_RESULT(c, tc->exp_res, res);
		}

		if (res == TEEC_SUCCESS)
			Do_ADBG_Log("Fuse: 0x%X", op.params[1].value.a);

		Do_ADBG_EndSubCase(c, "Request fuse read bank %d word %d",
				   tc->bank, tc->word);
	}

err:
	Do_ADBG_EndSubCase(c, "Test i.MX OCOTP fuse read");
	TEEC_CloseSession(&session);
}

static void ocotp_pta(ADBG_Case_t *c)
{
	TEEC_Result res = TEEC_ERROR_GENERIC;
	TEEC_UUID uuid = PTA_OCOTP_UUID;
	TEEC_Session session = {};
	uint32_t ret_orig = 0;

	Do_ADBG_BeginSubCase(c, "Open OCOTP PTA");

	res = xtest_teec_open_session(&session, &uuid, NULL, &ret_orig);
	if (res == TEEC_ERROR_ITEM_NOT_FOUND) {
		Do_ADBG_Log("Skip test, PTA for OCOTP not found");
		return;
	}

	if (!ADBG_EXPECT_TEEC_SUCCESS(c, res)) {
		Do_ADBG_Log("Failed to open TA for OCOTP");
		return;
	}

	TEEC_CloseSession(&session);

	Do_ADBG_EndSubCase(c, "Open OCOTP PTA");

	if (chip_uid(c))
		return;

	fuse_read(c);
}
ADBG_CASE_DEFINE(regression_nxp, 0010, ocotp_pta, "Test i.MX OCOTP PTA");
