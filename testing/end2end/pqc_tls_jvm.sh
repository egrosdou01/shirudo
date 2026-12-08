#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/end2end/pqc_tls_jvm.sh <jar> [<groups>] -- run pqcTlsProbe.jar
# in a JVM a user manager of this node starts now, as guarded-jvm.sh does,
# against an OpenSSL server on 127.0.0.1:14433 that offers <groups>,
# X25519MLKEM768:X25519 by default. Print what the JVM printed, its exit
# status, and a line "group <n> <group>" for each handshake the server
# saw, which the JVM cannot tell. t9113 runs it on the edge node, as root.

set -eu

[ $# -eq 1 ] || [ $# -eq 2 ] || { echo "usage: $0 <jar> [<groups>]" >&2; exit 2; }
groups=${2:-X25519MLKEM768:X25519}
port=14433
work=
spid=
cleanup() {
	[ -z "$spid" ] || kill "$spid" 2>/dev/null || true
	[ -z "$work" ] || rm -rf "$work" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$work/key.pem" -out "$work/cert.pem" -days 1 \
	-subj /CN=localhost 2>/dev/null
# The one certificate the probe trusts, readable by the JVM's user.
install -d -m 0755 /tmp/shirudo-pqc-tls
install -m 0644 "$work/cert.pem" /tmp/shirudo-pqc-tls/cert.pem
# Two handshakes, the probe's, then the server exits and its log is
# whole.
openssl s_server -accept "$port" -cert "$work/cert.pem" \
	-key "$work/key.pem" -groups "$groups" -naccept 2 -brief \
	-rev >"$work/server.log" 2>&1 </dev/null &
spid=$!
i=0
until ss -ltn | grep -q ":$port "; do
	i=$((i + 1))
	[ $i -lt 50 ] || { echo "pqc_tls_jvm: no server on $port" >&2; exit 1; }
	sleep 0.1
done

sh "$(dirname "$0")/guarded-jvm.sh" "$1"

i=0
while kill -0 "$spid" 2>/dev/null; do
	i=$((i + 1))
	[ $i -lt 50 ] || break
	sleep 0.1
done
grep 'Peer Temp Key' "$work/server.log" |
	sed 's/^Peer Temp Key: \([^,]*\).*/\1/' |
	awk '{ print "group " NR " " $0 }'
