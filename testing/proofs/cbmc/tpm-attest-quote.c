// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tpm-attest on the inputs it leaves out, those whose type is a quote's:
 * what tpm_attest_parse() accepts of them is a quote that spans the
 * whole input, with the PCRs its selection names and the SHA-384 digest
 * as the TPM wrote it.
 */

#define PROOF_QUOTE

#include "tpm-attest.c"
