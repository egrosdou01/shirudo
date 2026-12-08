#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9113 -- a shield rolled out and taken back, as an operator does it for
# an advisory against a platform: the java-base64 shield is published to
# a namespace and listed by the backend as available, a new tree takes it
# by its reference and digest, the node pulls it and a JVM a user manager
# starts refuses the crafted input by the guard. The operator then
# deletes it from the tree, as once the platform is fixed, and the node
# retires it: a JVM started after that runs without the guard.
#
# The java-pqc-tls shield then takes the same way on the same node, as
# the tree's third and fourth operations, checked against the peers t9115
# checks tls-pqc-kex with: OpenSSL servers and clients that offer hybrid
# and classical groups, X25519 alone, P-384 alone, or TLS 1.2 at most.
# Without the shield a JVM, as a client on the context any code gets and
# on one pinned to SunJSSE, and as a server, takes each of them. Once the
# node has it, a JVM a user manager starts does its TLS on BouncyCastle
# and completes a handshake only in TLS 1.3 with X25519MLKEM768, while a
# JVM that ran before the load still takes every peer. Once the node
# retires it, a JVM is back on SunJSSE and takes every peer again. The
# JDK of the node negotiates X25519MLKEM768 itself, so the class of the
# socket, not the group, says whether the shield ran.
#
# end2end/host.sh runs it on the host after t9111, as root, against a
# third fresh edge node and a registry that holds no tree, with the
# jars the operator VM built in $E2E/shield.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
NAMESPACE=oci://$REGISTRY/shields
REPOSITORY=shirudo/pipeline-tree
TREE=oci://$REGISTRY/$REPOSITORY
TREE_ID=pipeline-tree
SHIELD=java-base64
VERSION=1.0.0
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
AGENT=/run/shirudo-java/$SHIELD.jar
PQC=java-pqc-tls
PQC_AGENT=/run/shirudo-java/$PQC.jar
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9111, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
for jar in "$SHIELD.jar" "$PQC.jar" badDecoder.jar pqcTlsProbe.jar pqcTlsServer.jar; do
	[ -s "$E2E/shield/$jar" ] ||
		test_skip_all "the operator VM built no $jar in $E2E/shield"
done
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
# The node mounts the checkout, and E2E with it.
NODE_JAR=/mnt/shirudo-src/${E2E#"$REPO"/}/shield/badDecoder.jar
NODE_PROBE=/mnt/shirudo-src/${E2E#"$REPO"/}/shield/pqcTlsProbe.jar
NODE_SERVER=/mnt/shirudo-src/${E2E#"$REPO"/}/shield/pqcTlsServer.jar

# The SHA-256 of the jar the node has installed for the shield $1, by
# default java-base64.
agent_sha256() {
	on edge "sha256sum ${1:-$AGENT}" | cut -d " " -f 1
}

# Run badDecoder in a JVM a user manager of the node starts now, and
# write what it printed to $W/jvm.
jvm() {
	on edge "sh /workspace/shirudo/testing/end2end/guarded-jvm.sh $NODE_JAR" \
		>"$W/jvm"
}

# Make the handshakes of pqc_tls_jvm.sh $1 on the node and write its
# lines to $W/tls: client runs pqcTlsProbe in a JVM a user manager starts
# now, server runs pqcTlsServer that way, and resident has the probe that
# resident-start started before the load make them again.
tls() {
	case $1 in
	client) set -- client "$NODE_PROBE" ;;
	server) set -- server "$NODE_SERVER" ;;
	resident-start) set -- resident-start "$NODE_PROBE" ;;
	esac
	on edge "sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh $*" >"$W/tls"
}

# What a JVM on SunJSSE makes of every peer, as a client: each handshake
# goes through. A server of TLS 1.2 does not print the group.
sun_client() {
	cat <<-\EOT
	default any sun TLSv1.3 X25519MLKEM768
	default pinned sun TLSv1.3 X25519MLKEM768
	x25519 any sun TLSv1.3 X25519
	x25519 pinned sun TLSv1.3 X25519
	p384 any sun TLSv1.3 secp384r1
	p384 pinned sun TLSv1.3 secp384r1
	tls12 any sun TLSv1.2 -
	tls12 pinned sun TLSv1.2 -
	EOT
}

# And as a server.
sun_server() {
	cat <<-\EOT
	default server sun TLSv1.3 X25519MLKEM768
	x25519 server sun TLSv1.3 X25519
	p384 server sun TLSv1.3 secp384r1
	tls12 server sun TLSv1.2 X25519
	EOT
}

test_expect_success 'the node has followed no tree, and the registry holds no tree and no shield' '
	on edge "[ ! -e $STATE/state.json ] && [ ! -e $STATE/outcomes ]" &&
	on edge "[ ! -e $AGENT ] && [ ! -e $PQC_AGENT ]" &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 404 &&
	test "$(manifest_status shields/bpm-index/manifests/stable)" = 404
'

test_expect_success 'the backend starts empty' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	ch "INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window)
		VALUES (600, 3600, 7)" &&
	version=$(on edge "$RUNTIME version --version-id") &&
	ch "INSERT INTO shirudo.expected_builds (version_id, note)
		VALUES ('\''$version'\'', '\''t9113'\'')" &&
	test "$(ch "SELECT count() FROM shirudo.shield_catalog")" = 0
'

test_expect_success 'the node trusts the CA and reaches the registry' '
	node_reach edge
'

test_expect_success 'without the shield, the JDK refuses the crafted input itself' '
	jvm &&
	grep -q "^badDecoder: no guard, the JDK refused: " "$W/jvm" &&
	grep -qx "status 1" "$W/jvm"
'

test_expect_success 'without java-pqc-tls, a JVM client takes every peer, on SunJSSE' '
	tls client &&
	sun_client | diff -u - "$W/tls" >&2
'

test_expect_success 'without it, a JVM server takes every client, on SunJSSE' '
	tls server &&
	sun_server | diff -u - "$W/tls" >&2
'

test_expect_success 'a JVM that keeps running starts before java-pqc-tls, and takes every peer' '
	tls resident-start &&
	tls resident &&
	sun_client | diff -u - "$W/tls" >&2
'

# The package is staged without its build.sh, so that put-shields signs
# the jar the operator VM built: the host needs no JDK.
test_expect_success 'the operator publishes the shield, and the backend lists it as available' '
	mkdir -p "$W/pkg/$SHIELD" &&
	cp "$REPO/upatches/$SHIELD/Beefile" "$E2E/shield/$SHIELD.jar" "$W/pkg/$SHIELD/" &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$VERSION" --keys-dir "$KEYS" \
		--catalog "$W/shields.json" --new-index "$NAMESPACE" "$W/pkg/$SHIELD" \
		>"$W/append" &&
	read -r _shirudo _bpm _tree _append reference _option digest _rest \
		<"$W/append" &&
	test "$reference" = "$NAMESPACE/$SHIELD:$VERSION" &&
	"$BACKEND/jobs/shields-put" "$W/shields.json" >&2 &&
	printf "%s\t%s\t%s\t%s\n" "$reference" "$SHIELD" "${digest#sha256:}" \
		"['\''CVE-2026-114938'\'']" >"$W/catalog" &&
	ch_cmp "SELECT reference, id, manifest_digest, fixes
		FROM shirudo.shield_catalog FINAL" "$W/catalog" &&
	test "$(ch "SELECT count() FROM shirudo.tree_ops")" = 0
'

test_expect_success 'the operator creates the tree with the shield' '
	tree_append_pushed &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 200 &&
	tree_ingest &&
	printf "%s\t1\tadd\t%s\n" "$TREE_ID" "$SHIELD" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls the tree and installs the agent' '
	sync_to 1 1 &&
	sha256sum "$E2E/shield/$SHIELD.jar" | cut -d " " -f 1 >"$W/jar" &&
	test "$(agent_sha256)" = "$(cat "$W/jar")" &&
	on edge "grep -qF -- -javaagent:$AGENT /run/environment.d/shirudo.conf"
'

test_expect_success 'a JVM a user manager starts refuses the crafted input by the guard' '
	jvm &&
	grep -qx "Picked up JAVA_TOOL_OPTIONS: -javaagent:$AGENT" "$W/jvm" &&
	grep -qx "badDecoder: refused by the guard" "$W/jvm" &&
	grep -qx "status 0" "$W/jvm"
'

test_expect_success 'the backend sees the node at the head of the tree, the shield loaded' '
	head_report 1 1
'

test_expect_success 'the operator deletes the shield from the tree' '
	tree_append_pushed delete &&
	tree_ingest &&
	printf "%s\t1\tadd\t%s\n%s\t2\tdelete\t%s\n" "$TREE_ID" "$SHIELD" \
		"$TREE_ID" "$SHIELD" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

# An unload leaves a jar whose agent does nothing in the place of the
# shield's, for the JVMs that still name it.
test_expect_success 'the node pulls the delete and retires the agent' '
	sync_to 2 "1 2" &&
	sha256sum "$E2E/shield/$SHIELD.jar" | cut -d " " -f 1 >"$W/jar" &&
	retired=$(agent_sha256) &&
	test -n "$retired" && test "$retired" != "$(cat "$W/jar")" &&
	on edge "! grep -qsF -- $AGENT /run/environment.d/shirudo.conf"
'

test_expect_success 'a JVM started after it runs without the guard' '
	jvm &&
	! grep -q "JAVA_TOOL_OPTIONS" "$W/jvm" &&
	grep -q "^badDecoder: no guard, the JDK refused: " "$W/jvm" &&
	grep -qx "status 1" "$W/jvm"
'

test_expect_success 'the backend sees the node at the delete, nothing loaded' '
	head_report 2 0
'

# The second shield has no [upatches.tree] entry in the tree, whose
# put-shields would run its build.sh, which needs the network. The test
# gives it one.
test_expect_success 'the operator publishes java-pqc-tls, and the backend lists both shields' '
	mkdir -p "$W/pkg/$PQC" &&
	cp "$REPO/upatches/$PQC/Beefile" "$E2E/shield/$PQC.jar" "$W/pkg/$PQC/" &&
	printf "\n[upatches.tree]\nid = \"%s\"\n" "$PQC" >>"$W/pkg/$PQC/Beefile" &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$VERSION" --keys-dir "$KEYS" \
		--catalog "$W/shields.json" "$NAMESPACE" "$W/pkg/$PQC" >"$W/append" &&
	read -r _shirudo _bpm _tree _append reference _option digest _rest \
		<"$W/append" &&
	test "$reference" = "$NAMESPACE/$PQC:$VERSION" &&
	"$BACKEND/jobs/shields-put" "$W/shields.json" >&2 &&
	printf "%s\t%s\t%s\t%s\n" "$reference" "$PQC" "${digest#sha256:}" "[]" \
		>>"$W/catalog" &&
	LC_ALL=C sort "$W/catalog" >"$W/catalog.sorted" &&
	ch_cmp "SELECT reference, id, manifest_digest, fixes
		FROM shirudo.shield_catalog FINAL ORDER BY reference" "$W/catalog.sorted"
'

test_expect_success 'the operator adds java-pqc-tls to the tree' '
	tree_append_pushed &&
	tree_ingest &&
	printf "%s\t1\tadd\t%s\n%s\t2\tdelete\t%s\n%s\t3\tadd\t%s\n" \
		"$TREE_ID" "$SHIELD" "$TREE_ID" "$SHIELD" "$TREE_ID" "$PQC" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls it and installs the agent' '
	sync_to 3 "1 2 3" &&
	sha256sum "$E2E/shield/$PQC.jar" | cut -d " " -f 1 >"$W/jar" &&
	test "$(agent_sha256 "$PQC_AGENT")" = "$(cat "$W/jar")" &&
	on edge "grep -qF -- -javaagent:$PQC_AGENT /run/environment.d/shirudo.conf"
'

test_expect_success 'a JVM client a user manager starts completes a handshake only in TLS 1.3 with ML-KEM' '
	tls client &&
	cat >"$W/expected" <<-EOT &&
	Picked up JAVA_TOOL_OPTIONS: -javaagent:$PQC_AGENT
	default any bc TLSv1.3 X25519MLKEM768
	default pinned bc TLSv1.3 X25519MLKEM768
	x25519 any refused
	x25519 pinned refused
	p384 any refused
	p384 pinned refused
	tls12 any refused
	tls12 pinned refused
	EOT
	diff -u "$W/expected" "$W/tls" >&2
'

test_expect_success 'and a JVM server too' '
	tls server &&
	cat >"$W/expected" <<-EOT &&
	Picked up JAVA_TOOL_OPTIONS: -javaagent:$PQC_AGENT
	default server bc TLSv1.3 X25519MLKEM768
	x25519 server refused
	p384 server refused
	tls12 server refused
	EOT
	diff -u "$W/expected" "$W/tls" >&2
'

# Its user manager read environment.d before the load.
test_expect_success 'the JVM that ran at the load still takes every peer' '
	tls resident &&
	sun_client | diff -u - "$W/tls" >&2
'

test_expect_success 'the backend sees the node at the head of the tree, java-pqc-tls loaded' '
	head_report 3 1
'

test_expect_success 'the operator deletes java-pqc-tls from the tree' '
	tree_append_pushed delete &&
	tree_ingest &&
	printf "%s\t4\tdelete\t%s\n" "$TREE_ID" "$PQC" >>"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls the delete and retires the agent' '
	sync_to 4 "1 2 3 4" &&
	retired=$(agent_sha256 "$PQC_AGENT") &&
	test -n "$retired" && test "$retired" != "$(cat "$W/jar")" &&
	on edge "! grep -qsF -- $PQC_AGENT /run/environment.d/shirudo.conf"
'

test_expect_success 'a JVM started after it takes every peer again, on SunJSSE' '
	tls client &&
	sun_client | diff -u - "$W/tls" >&2 &&
	tls server &&
	sun_server | diff -u - "$W/tls" >&2
'

test_expect_success 'the JVM that ran through the load and the delete still takes every peer' '
	tls resident &&
	sun_client | diff -u - "$W/tls" >&2 &&
	tls resident-stop
'

test_expect_success 'the backend sees the node at the second delete, nothing loaded' '
	head_report 4 0
'

test_done
