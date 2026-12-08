#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-pqc-tls/fetch-libs.sh -- fetch the libraries the agent
# carries from Maven Central, and refuse any file whose SHA-256 is not the
# one libs.sha256 pins.
#
#   upatches/java-pqc-tls/fetch-libs.sh [<dir>]
#
# The default directory is target/libs next to this script. build.sh reads
# the jars from there and checks the same digests again.

set -eu

pkg=$(cd "$(dirname "$0")" && pwd)
dir=${1:-$pkg/target/libs}
base=https://repo1.maven.org/maven2

mkdir -p "$dir"
while read -r sum file; do
	case $file in
	asm-*.jar)
		ver=${file#asm-}; ver=${ver%.jar}
		url=$base/org/ow2/asm/asm/$ver/$file ;;
	*-jdk18on-*.jar)
		name=${file%%-jdk18on-*}
		ver=${file#*-jdk18on-}; ver=${ver%.jar}
		url=$base/org/bouncycastle/$name-jdk18on/$ver/$file ;;
	*) echo "fetch-libs: no source for $file" >&2; exit 1 ;;
	esac
	[ -f "$dir/$file" ] || curl -sSf -o "$dir/$file" "$url"
	got=$(shasum -a 256 "$dir/$file" | cut -d' ' -f1)
	if [ "$got" != "$sum" ]; then
		rm -f "$dir/$file"
		echo "fetch-libs: $file has SHA-256 $got, expected $sum" >&2
		exit 1
	fi
	echo "ok $file"
done < "$pkg/libs.sha256"
