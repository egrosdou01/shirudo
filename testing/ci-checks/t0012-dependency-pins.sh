#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck disable=SC2016,SC2329 # test_expect_success evaluates the body.
#
# t0012 -- the CI scripts that build OpenSSL, curl or tpm2-tss have
# their own copy of the versions and pins in Makefile.target-deps. Check
# that the copies match, so that a version bump cannot miss one of them.

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=testing/test-lib.sh
. ./test-lib.sh

scripts=../.github/scripts

pin() {
	sed -n "s/^$1 ?= //p" ../Makefile.target-deps
}

# names <file> <value>...: succeed if the file contains every value.
names() {
	file=$1
	shift
	for value; do
		grep -F -q -e "$value" "$file" || {
			printf '%s lacks %s\n' "$file" "$value" >&2
			return 1
		}
	done
}

openssl_v=$(pin OPENSSL_VERSION)
openssl_sum=$(pin OPENSSL_SHA256)
curl_v=$(pin CURL_VERSION)
curl_sum=$(pin CURL_SHA256)
tss_v=$(pin TSS_VERSION)
tss_sum=$(pin TSS_SHA256)
tss_fingerprint=$(pin TSS_SIGNER_FINGERPRINT)

test_expect_success 'Makefile.target-deps records a version and a pin for each source' '
	test -n "$openssl_v" && test -n "$curl_v" && test -n "$tss_v" &&
	printf "%s\n" "$openssl_sum" "$curl_sum" "$tss_sum" |
		grep -c -E "^[0-9a-f]{64}$" | grep -q -x 3 &&
	test "$tss_fingerprint" = DF46949295D2AA0F3479BF4A965B305B2BFAB54E
'

test_expect_success 'the LVH guest builds the three sources at those pins' '
	names "$scripts/lvh-target-deps.sh" "openssl-$openssl_v.tar.gz" \
		"$openssl_sum" "curl-$curl_v.tar.xz" "$curl_sum" \
		"tpm2-tss-\$TSS_VERSION.tar.gz" "TSS_VERSION=$tss_v" \
		"TSS_SHA256=$tss_sum" \
		"TSS_SIGNER_FINGERPRINT=$tss_fingerprint"
'

test_expect_success 'the MemorySanitizer libraries are built at those pins' '
	names "$scripts/msan-deps.sh" "OPENSSL_VERSION=$openssl_v" \
		"$openssl_sum" "CURL_VERSION=$curl_v" "$curl_sum" \
		"tpm2-tss-\$TSS_VERSION.tar.gz" "TSS_VERSION=$tss_v" \
		"TSS_SHA256=$tss_sum" \
		"TSS_SIGNER_FINGERPRINT=$tss_fingerprint"
'

test_expect_success 'every other OpenSSL build takes the same tarball' '
	names "$scripts/sanitizer-openssl-deps.sh" \
		"OPENSSL_VERSION=$openssl_v" "$openssl_sum" &&
	names "$scripts/vm-toolchain.sh" \
		"OPENSSL_VERSION=$openssl_v" "$openssl_sum" &&
	names ../.github/workflows/coverity.yml \
		"openssl-$openssl_v.tar.gz" "$openssl_sum"
'

test_done
