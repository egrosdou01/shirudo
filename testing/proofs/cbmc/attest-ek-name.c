// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * attest_parse_ek_name() of util/attest.c, which reads --ek-name and an
 * evidence document's endorsement key name, on every string of LEN
 * bytes: accepted exactly when it is 68 or 100 hex digits, into the 34
 * or 50 bytes they spell.
 */

#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/hex.c"
#include "../../../util/attest.c"

static int digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

void harness(void)
{
	__u8 name[TPM_EK_NAME_LEN];
	bool hex = true, ok;
	size_t len, i;
	char *s;
	int ret;

	s = any_bytes(LEN + 1);
	__CPROVER_assume(!s[LEN] && strnlen(s, LEN) == LEN);
	ret = attest_parse_ek_name(s, name, &len);
	for (i = 0; i < LEN; i++)
		if (digit(s[i]) < 0)
			hex = false;
	ok = (LEN == 2 * TPM_NAME_LEN || LEN == 2 * TPM_EK_NAME_LEN) && hex;
	__CPROVER_assert(!ret == ok, "68 or 100 hex digits");
	if (ret)
		return;
	__CPROVER_assert(len == LEN / 2, "the length of the name");
	for (i = 0; i < len; i++)
		__CPROVER_assert(name[i] == digit(s[2 * i]) * 16 +
					    digit(s[2 * i + 1]),
				 "the value of the digits");
}
