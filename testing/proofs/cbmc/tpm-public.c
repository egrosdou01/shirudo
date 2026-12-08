// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tpm_public_parse() and tpm_ecc_public_parse() of util/tpm_wire.c, on the
 * key public areas of evidence, for inputs of every size: they read nothing
 * outside the input and accept only the three keys they name, a SHA-384
 * name on the P-384 endorsement key alone, spanning the whole input.
 */

#include "proof.h"
#include "../../../util/tpm_wire.c"

/*
 * The longest the parser reads to its end: a policy of SHA-384, a
 * protector, a scheme and an RSA modulus, which it then refuses.
 */
#define PUBLIC_MAX	(14 + 48 + 4 + 2 + 8 + 256)

/*
 * LEN picks the parser: 0 tpm_public_parse(), 1 tpm_ecc_public_parse(),
 * which calls it. Both in one run peak at 4.3 GB, twice either alone.
 */
#define ECC_PARSE	(LEN == 1)

static bool cipher_is(const struct tpm_public *p, __u16 bits)
{
	return p->sym_alg == TPM_ALG_AES && p->sym_bits == bits &&
	       p->sym_mode == TPM_ALG_CFB;
}

/* The one key with a SHA-384 name: P-384, AES-256-CFB and no scheme. */
static bool ek_p384_shape(const struct tpm_public *p)
{
	return p->name_alg == TPM_ALG_SHA384 &&
	       (p->policy_len == 0 || p->policy_len == 48) &&
	       p->type == TPM_ALG_ECC && p->curve == TPM_ECC_NIST_P384 &&
	       cipher_is(p, 256) && p->scheme == TPM_ALG_NULL;
}

/* On a curve with a SHA-256 name: P-384, to sign with SHA-384. */
static bool ak_shape(const struct tpm_public *p)
{
	return p->type == TPM_ALG_ECC && p->curve == TPM_ECC_NIST_P384 &&
	       p->sym_alg == TPM_ALG_NULL && p->scheme == TPM_ALG_ECDSA &&
	       p->scheme_hash == TPM_ALG_SHA384;
}

static bool ek_rsa_shape(const struct tpm_public *p)
{
	return p->type == TPM_ALG_RSA && cipher_is(p, 128) &&
	       p->scheme == TPM_ALG_NULL && p->rsa_bits == 2048 &&
	       p->n_len == 256 &&
	       (!p->rsa_exponent || p->rsa_exponent == 65537);
}

static bool shape(const struct tpm_public *p)
{
	return ek_p384_shape(p) ||
	       (p->name_alg == TPM_ALG_SHA256 &&
		(p->policy_len == 0 || p->policy_len == 32) &&
		(ak_shape(p) || ek_rsa_shape(p)));
}

static size_t wire_len(const struct tpm_public *p)
{
	return 14 + p->policy_len +
	       (p->sym_alg != TPM_ALG_NULL ? 4 : 0) +
	       (p->scheme != TPM_ALG_NULL ? 2 : 0) +
	       (p->type == TPM_ALG_ECC ?
		8 + 2 * tpm_ecc_point_len(p->curve) : 8 + p->n_len);
}

void harness(void)
{
	struct tpm_ecc_public ecc;
	struct tpm_public p;
	const __u8 *buf;
	size_t len;

	buf = any_input(len, PUBLIC_MAX);
	if (!ECC_PARSE) {
		if (!tpm_public_parse(buf, len, &p))
			__CPROVER_assert(shape(&p) && len == wire_len(&p),
					 "one of the three keys it names, the whole input");
		return;
	}
	if (!tpm_ecc_public_parse(buf, len, &ecc))
		__CPROVER_assert(ecc.curve == TPM_ECC_NIST_P384 &&
				 ecc.scheme == TPM_ALG_ECDSA &&
				 ecc.hash == TPM_ALG_SHA384 &&
				 get_be16(buf + 2) == TPM_ALG_SHA256,
				 "a P-384 ECDSA key over SHA-384, named with SHA-256");
}
