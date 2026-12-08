// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The TPM structures in a target's evidence: key public areas and their
 * names, quote and certification attestations and their signatures.
 */

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include <shirudo/byteorder.h>

#include "fuzz.h"
#include "tpm_wire.h"

static bool within(const __u8 *p, size_t n, const __u8 *data, size_t size)
{
	return p >= data && n <= size && (size_t)(p - data) <= size - n;
}

/*
 * Whether data has the name of an endorsement key, which it has exactly
 * when its name algorithm is SHA-256 or SHA-384: of that hash's size,
 * and with SHA-256 the name tpm_object_name() gives.
 */
static bool has_ek_name(const __u8 *data, size_t size)
{
	__u8 name[TPM_NAME_LEN], ek_name[TPM_EK_NAME_LEN];
	__u16 alg = size >= 4 ? get_be16(data + 2) : 0;
	bool sha256 = alg == TPM_ALG_SHA256;
	bool sha384 = alg == TPM_ALG_SHA384;
	size_t ek_name_len = 0;
	bool named;

	if (!tpm_object_name(data, size, name) != sha256)
		abort();
	named = !tpm_ek_name(data, size, ek_name, &ek_name_len);
	if (named != (sha256 || sha384))
		abort();
	if (sha256 && (ek_name_len != TPM_NAME_LEN ||
		       memcmp(name, ek_name, sizeof(name))))
		abort();
	if (sha384 && ek_name_len != TPM_EK_NAME_LEN)
		abort();
	return named;
}

/* The three keys of evidence, and none between them. */
static bool key_of_evidence(const struct tpm_public *pub)
{
	if (pub->name_alg == TPM_ALG_SHA384)
		return pub->type == TPM_ALG_ECC &&
		       pub->sym_alg == TPM_ALG_AES && pub->sym_bits == 256 &&
		       pub->scheme == TPM_ALG_NULL;
	if (pub->type == TPM_ALG_ECC)
		return pub->sym_alg == TPM_ALG_NULL &&
		       pub->scheme == TPM_ALG_ECDSA;
	return pub->sym_alg == TPM_ALG_AES && pub->sym_bits == 128 &&
	       pub->scheme == TPM_ALG_NULL;
}

/*
 * What parses holds to what the parsers promise: a public area is one
 * of the keys of evidence, has a name and marshals back to the bytes it
 * came from, the ECC parser takes a subset of it, a signature is the
 * one fixed size, and an attestation points only into the input.
 */
int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	__u8 r[TPM_P384_BYTES], s[TPM_P384_BYTES];
	struct tpm_ecc_public ecc;
	struct tpm_public pub;
	struct tpm_attest at;
	bool parsed, named;
	__u8 again[1024];
	size_t len;

	parsed = !tpm_public_parse(data, size, &pub);
	named = has_ek_name(data, size);
	if (parsed &&
	    (!named || !key_of_evidence(&pub) ||
	     tpm_public_marshal(&pub, again, sizeof(again), &len) ||
	     len != size || memcmp(again, data, size)))
		abort();
	if (!tpm_ecc_public_parse(data, size, &ecc) &&
	    (!parsed || pub.type != TPM_ALG_ECC))
		abort();
	if (!tpm_ecdsa_signature_parse(data, size, r, s) &&
	    size != TPM_ECDSA_SIGNATURE_LEN)
		abort();
	if (!tpm_attest_parse(data, size, &at) &&
	    (at.signer_len > TPM_NAME_LEN ||
	     !within(at.extra, at.extra_len, data, size) ||
	     (at.type == TPM_ST_ATTEST_NV &&
	      (at.index_name_len > TPM_NAME_LEN ||
	       !within(at.nv_data, at.nv_len, data, size)))))
		abort();
	return 0;
}
