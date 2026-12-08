// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The key derivations of util/tpm_wire.c that attest challenge protects a
 * credential with, with SHA-256, SHA-384, HMAC and AES modelled as any
 * result: for every label of up to LABEL_MAX bytes and every length, KDFa,
 * KDFe and credential protection hash only whole inputs and refuse longer
 * ones. For every hash, KDFa and credential protection refuse one other
 * than the two and write what the hash they are given makes.
 */

#include "proof.h"
#include "../../../util/tpm_wire.c"

static int any_result(void)
{
	int ret;

	return ret;
}

int sha256_init(struct sha256_ctx *ctx)
{
	return any_result();
}

int sha256_update(struct sha256_ctx *ctx, const void *data, size_t len)
{
	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	return any_result();
}

int sha256_final(struct sha256_ctx *ctx, __u8 out[32])
{
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a digest's room");
	__CPROVER_havoc_slice(out, 32);
	return any_result();
}

void sha256_free(struct sha256_ctx *ctx)
{
}

int sha256_buffer(const void *data, size_t len, __u8 out[32])
{
	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a digest's room");
	__CPROVER_havoc_slice(out, 32);
	return any_result();
}

int sha384_buffer(const void *data, size_t len, __u8 out[48])
{
	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 48), "a SHA-384 digest's room");
	__CPROVER_havoc_slice(out, 48);
	return any_result();
}

int hmac_sha256(const __u8 *key, size_t key_len, const void *data,
		size_t len, __u8 out[32])
{
	__CPROVER_assert(__CPROVER_r_ok(key, key_len) &&
			 __CPROVER_r_ok(data, len), "MACs only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a MAC's room");
	__CPROVER_havoc_slice(out, 32);
	return any_result();
}

int hmac_sha384(const __u8 *key, size_t key_len, const void *data,
		size_t len, __u8 out[48])
{
	__CPROVER_assert(__CPROVER_r_ok(key, key_len) &&
			 __CPROVER_r_ok(data, len), "MACs only its input");
	__CPROVER_assert(__CPROVER_w_ok(out, 48), "a SHA-384 MAC's room");
	__CPROVER_havoc_slice(out, 48);
	return any_result();
}

int aes128_cfb_encrypt(const __u8 key[16], const __u8 *in, size_t len,
		       __u8 *out)
{
	__CPROVER_assert(__CPROVER_r_ok(key, 16) && __CPROVER_r_ok(in, len) &&
			 __CPROVER_w_ok(out, len), "encrypts only its input");
	__CPROVER_havoc_slice(out, len);
	return any_result();
}

int aes256_cfb_encrypt(const __u8 key[32], const __u8 *in, size_t len,
		       __u8 *out)
{
	__CPROVER_assert(__CPROVER_r_ok(key, 32) && __CPROVER_r_ok(in, len) &&
			 __CPROVER_w_ok(out, len), "encrypts only its input");
	__CPROVER_havoc_slice(out, len);
	return any_result();
}

/*
 * LEN picks what runs: 0 tpm_kdfa(), 1 tpm_kdfe(), 2 credential
 * protection. All in one run peak at 5.1 GB, the largest alone at 2.9 GB.
 */
static char *label(void)
{
	char *s = any_bytes(LABEL_MAX + 1);

	s[LABEL_MAX] = '\0';
	return s;
}

/*
 * The seed and the blob of a credential are objects of exactly what the
 * hash makes: a read or a write past one fails the proof.
 */
void harness(void)
{
	size_t key_len, u_len, v_len, out_len, blob_len;
	__u16 hash, aes_bits;
	size_t digest_len;
	__u8 *out;

	digest_len = hash_len(hash);
	__CPROVER_assert(digest_len == (hash == TPM_ALG_SHA256 ? 32 :
					hash == TPM_ALG_SHA384 ? 48 : 0),
			 "the two hashes and their digests");
	__CPROVER_assume(key_len <= 64 && out_len <= OUT_MAX);
	out = any_bytes(OUT_MAX);
	if (LEN == 0 &&
	    !tpm_kdfa(hash, any_bytes(64), key_len, label(),
		      any_bytes(TPM_NAME_LEN), u_len,
		      any_bytes(TPM_NAME_LEN), v_len, out, out_len))
		__CPROVER_assert(digest_len && u_len <= TPM_NAME_LEN &&
				 v_len <= TPM_NAME_LEN,
				 "KDFa with a hash of the two, contexts of names");
	if (LEN == 1 &&
	    !tpm_kdfe(any_bytes(TPM_P384_BYTES), label(),
		      any_bytes(TPM_P384_BYTES), u_len,
		      any_bytes(TPM_P384_BYTES), v_len,
		      any_bytes(TPM_SHA384_LEN)))
		__CPROVER_assert(u_len <= TPM_P384_BYTES &&
				 v_len <= TPM_P384_BYTES,
				 "KDFe parties of coordinates");
	if (LEN != 2)
		return;
	if (tpm_credential_protect(hash, aes_bits, any_bytes(digest_len),
				   any_bytes(TPM_NAME_LEN),
				   any_bytes(TPM_CREDENTIAL_LEN),
				   any_bytes(2 + digest_len + 2 +
					     TPM_CREDENTIAL_LEN), &blob_len))
		return;
	__CPROVER_assert(digest_len && (aes_bits == 128 || aes_bits == 256),
			 "a credential under a hash of the two and AES-128 or AES-256");
	__CPROVER_assert(blob_len == 2 + digest_len + 2 + TPM_CREDENTIAL_LEN,
			 "an ID object of the MAC and the encrypted credential");
	__CPROVER_assert(blob_len <= TPM_ID_OBJECT_SHA384_LEN,
			 "which fits the room a caller gives it");
}
