#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-pqc-tls/test/run-tests.sh -- test the java-pqc-tls agent
# against OpenSSL as the peer, on one JDK or several.
#
#   upatches/java-pqc-tls/test/run-tests.sh
#
# OpenSSL prints the key exchange it negotiated, which a JVM cannot tell,
# so every case reads it from OpenSSL's side. The agent reaches each JVM
# the way shirudo delivers it, through JAVA_TOOL_OPTIONS=-javaagent.
# Run build.sh --jar-only and fetch-libs.sh first. Needs keytool, nc and
# zip.
#
#   JDKS     JAVA_HOME directories, space separated. Default: Homebrew's
#            openjdk@21 and openjdk@25
#   OPENSSL  an OpenSSL 3.5 or newer, the peer. Default: openssl
#   JAR      the agent jar. Default: java-pqc-tls.jar of the package
#   LIBS     the directory of the jars fetch-libs.sh fetched, which the
#            test application takes its own BouncyCastle from
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
jar=${JAR:-$pkg/java-pqc-tls.jar}
libs=${LIBS:-$pkg/target/libs}
openssl=${OPENSSL:-openssl}
jdks=${JDKS:-"/opt/homebrew/opt/openjdk@21 /opt/homebrew/opt/openjdk@25"}

hybrid="Negotiated TLS1.3 group: X25519MLKEM768"
pass=0
nfail=0
port=14600
rc=0
spid=
work=

cleanup() {
	[ -z "$spid" ] || kill "$spid" 2>/dev/null || true
	[ -z "$work" ] || rm -rf "$work" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

die() {
	printf 'run-tests: %s\n' "$1" >&2
	exit 2
}

ok() {
	pass=$((pass + 1))
	printf '  ok   %s\n' "$*"
}

bad() {
	nfail=$((nfail + 1))
	printf '  FAIL %s\n' "$*"
}

work=$(mktemp -d "${TMPDIR:-/tmp}/pqctls-test.XXXXXX")

[ -f "$jar" ] || die "no agent jar at $jar: run build.sh --jar-only"
"$openssl" list -kem-algorithms 2>/dev/null | grep -qi mlkem ||
	die "$openssl has no ML-KEM: need OpenSSL 3.5 or newer"
command -v nc >/dev/null || die "nc not found"

# A self-signed certificate for the OpenSSL server, a key store for the
# JVM server, a trust store for the JVM clients, and a second key store
# with an EC key.
"$openssl" req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -days 2 \
	-subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null ||
	die "cannot make a certificate"
"$openssl" pkcs12 -export -inkey "$work/key.pem" -in "$work/cert.pem" -out "$work/server.p12" \
	-passout pass:changeit 2>/dev/null || die "cannot make a key store"
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/eckey.pem" \
	-out "$work/eccert.pem" -days 2 -subj /CN=localhost 2>/dev/null || die "cannot make an EC certificate"
"$openssl" pkcs12 -export -inkey "$work/eckey.pem" -in "$work/eccert.pem" -out "$work/ec.p12" \
	-passout pass:changeit 2>/dev/null || die "cannot make an EC key store"

first=
for jdk in $jdks; do
	first=${first:-$jdk}
done
[ -n "$first" ] || die "JDKS names no JDK"
"$first/bin/keytool" -importcert -noprompt -alias t -file "$work/cert.pem" -keystore "$work/trust.p12" \
	-storetype PKCS12 -storepass changeit >/dev/null 2>&1 || die "cannot make a trust store"

appcp="$libs/bcprov-jdk18on-1.87.jar:$libs/bcutil-jdk18on-1.87.jar:$libs/bctls-jdk18on-1.87.jar"
mkdir -p "$work/cls"
"$first/bin/javac" --release 11 -cp "$appcp" -d "$work/cls" "$here/Probe.java" "$here/ServerProbe.java" \
	"$here/Retransformer.java" || die "cannot compile the test programs; run fetch-libs.sh"
# The agent without bctls.jar, as a jar that lost BouncyCastle would be.
command -v zip >/dev/null || die "zip not found"
cp "$jar" "$work/broken.jar"
zip -q -d "$work/broken.jar" com/shirudo/pqctls/lib/bctls.jar || die "cannot build the broken agent"
printf 'Agent-Class: Retransformer\nCan-Retransform-Classes: true\n' >"$work/retransformer.mf"
"$first/bin/jar" cfm "$work/retransformer.jar" "$work/retransformer.mf" -C "$work/cls" Retransformer.class ||
	die "cannot build the second agent"

# serve <groups> <connections> [s_server options]: an OpenSSL server
# that serves that many connections and exits, which flushes the log we
# read. The readiness check below is one connection more.
serve() {
	groups=$1
	naccept=$(($2 + 1))
	shift 2
	port=$((port + 1))
	"$openssl" s_server -accept "$port" -cert "$work/cert.pem" -key "$work/key.pem" -groups "$groups" \
		-naccept "$naccept" -brief -rev "$@" >"$work/server.log" 2>&1 </dev/null &
	spid=$!
	i=0
	while ! nc -z 127.0.0.1 "$port" 2>/dev/null; do
		i=$((i + 1))
		[ $i -lt 50 ] || break
		sleep 0.1
	done
}

# reap: wait for the server to exit by itself, then give up on it.
reap() {
	i=0
	while kill -0 "$spid" 2>/dev/null; do
		i=$((i + 1))
		if [ $i -ge 30 ]; then
			kill "$spid" 2>/dev/null || true
			break
		fi
		sleep 0.1
	done
	wait "$spid" 2>/dev/null || true
	spid=
}

# probe <jdk> <tool-options> <mode> [args]: the client. Its output is in
# $work/probe.out and $work/probe.err, its exit status in rc.
probe() {
	jdk=$1
	opts=$2
	mode=$3
	shift 3
	rc=0
	JAVA_TOOL_OPTIONS=$opts "$jdk/bin/java" \
		-Djavax.net.ssl.trustStore="$work/trust.p12" -Djavax.net.ssl.trustStoreType=PKCS12 \
		-Djavax.net.ssl.trustStorePassword=changeit -Djdk.attach.allowAttachSelf=true \
		-cp "$work/cls:$appcp" Probe "$port" "$mode" "$@" >"$work/probe.out" 2>"$work/probe.err" || rc=$?
}

# The key exchange of the n-th handshake the server saw.
peer_key() {
	grep 'Peer Temp Key' "$work/server.log" | sed -n "${1}p" | sed 's/Peer Temp Key: //'
}

# refused <what>: the client failed, and the server saw no handshake
# through.
refused() {
	if [ "$rc" -ne 0 ] && grep -q FAIL "$work/probe.out" && ! grep -q 'Protocol version' "$work/server.log"; then
		ok "$1: refused"
	else
		bad "$1: rc=$rc $(tr '\n' ' ' <"$work/probe.out") $(grep -E 'Protocol version|Peer Temp Key' "$work/server.log" | tr '\n' ' ')"
	fi
}

# jserve <jdk> <tool-options> [key store]: a JVM as the server, on the
# next port, which serves one handshake, on the default context when no
# key store is named. Its output is in $work/jserver.out.
jserve() {
	jhome=$1
	jopts=$2
	shift 2
	port=$((port + 1))
	JAVA_TOOL_OPTIONS=$jopts "$jhome/bin/java" -cp "$work/cls:$appcp" ServerProbe "$port" "$@" \
		>"$work/jserver.out" 2>"$work/jserver.err" &
	spid=$!
	i=0
	until grep -q READY "$work/jserver.out" 2>/dev/null; do
		i=$((i + 1))
		[ $i -lt 100 ] || break
		sleep 0.1
	done
}

for jdk in $jdks; do
	ver=$("$jdk/bin/java" -version 2>&1 | sed -n '1s/.*"\(.*\)".*/\1/p')
	printf '== JDK %s (%s)\n' "$ver" "$jdk"
	agent="-javaagent:$jar"
	strict="-javaagent:$jar -Dshirudo.pqctls.mode=strict"
	prefer="-javaagent:$jar -Dshirudo.pqctls.mode=prefer"
	keystore="-Djavax.net.ssl.keyStore=$work/server.p12 -Djavax.net.ssl.keyStoreType=PKCS12"
	keystore="$keystore -Djavax.net.ssl.keyStorePassword=changeit"

	# 1. Without the agent: what this JDK does by itself.
	serve X25519MLKEM768:X25519 1
	probe "$jdk" "" tls
	reap
	base=$(peer_key 1)
	printf '  info baseline, no agent: provider %s, key exchange %s\n' \
		"$(sed -n 's/.*provider=\([A-Za-z]*\).*/\1/p' "$work/probe.out")" "$base"

	# 2. A JDK of release 24 or newer rewrites SSLContext with its own
	# Class-File API, which reads its class files whatever ASM knows.
	case $ver in
	1.*) feature=${ver#1.} ;;
	*) feature=$ver ;;
	esac
	feature=${feature%%[!0-9]*}
	if [ "$feature" -ge 24 ]; then
		with="the Class-File API"
	else
		with=ASM
	fi
	JAVA_TOOL_OPTIONS=$agent "$jdk/bin/java" -version >"$work/version.out" 2>&1 || true
	if grep -q "SSLContext rewritten with $with\$" "$work/version.out"; then
		ok "agent, release $feature: SSLContext rewritten with $with"
	else
		bad "agent, release $feature: not rewritten with $with: $(grep java-pqc-tls "$work/version.out")"
	fi

	# 3. With the agent, every way to reach TLS ends on BCJSSE and the hybrid group.
	for mode in default tls pinned pinned-obj; do
		serve X25519MLKEM768:X25519 1
		probe "$jdk" "$agent" "$mode"
		reap
		k=$(peer_key 1)
		if [ "$rc" -eq 0 ] && [ "$k" = X25519MLKEM768 ]; then
			ok "agent, $mode: X25519MLKEM768"
		else
			bad "agent, $mode: rc=$rc key exchange '$k' $(tr '\n' ' ' <"$work/probe.out")"
		fi
		case $mode in
		tls|pinned|pinned-obj)
			if grep -q 'provider=BCJSSE.*socket=org\.bouncycastle\.' "$work/probe.out"; then
				ok "agent, $mode: served by BCJSSE"
			else
				bad "agent, $mode: not BCJSSE: $(cat "$work/probe.out")"
			fi
			;;
		default)
			if grep -q 'factory=org.bouncycastle' "$work/probe.out"; then
				ok "agent, default: HttpsURLConnection uses BC's socket factory"
			else
				bad "agent, default: $(cat "$work/probe.out")"
			fi
			;;
		esac
	done

	# 4. Prefer mode, asked for, keeps working against a peer with no
	# hybrid group.
	serve X25519 1
	probe "$jdk" "$prefer" tls
	reap
	k=$(peer_key 1)
	case $k in
	X25519*)
		if [ "$rc" -eq 0 ]; then
			ok "prefer, classical-only server: falls back to $k"
		else
			bad "prefer fallback rc=$rc"
		fi
		;;
	*)
		bad "prefer, classical-only server: key exchange '$k'"
		;;
	esac

	# 5. Strict mode, the default, refuses it, and still takes a hybrid
	# server.
	serve X25519 1
	probe "$jdk" "$agent" tls
	reap
	if [ "$rc" -ne 0 ] && grep -q FAIL "$work/probe.out" && grep -q 'mode strict' "$work/probe.err"; then
		ok "strict by default, classical-only server: refused"
	else
		bad "strict by default, classical-only server: rc=$rc $(cat "$work/probe.out")"
	fi
	serve X25519MLKEM768 1
	probe "$jdk" "$strict" pinned
	reap
	if [ "$rc" -eq 0 ] && [ "$(peer_key 1)" = X25519MLKEM768 ]; then
		ok "strict, hybrid-only server, pinned to SunJSSE: X25519MLKEM768"
	else
		bad "strict, hybrid-only server: rc=$rc key '$(peer_key 1)' $(cat "$work/probe.out")"
	fi

	# 6. Attach to a JVM that runs: new handshakes change, the earlier one did not.
	serve X25519MLKEM768:X25519 2
	probe "$jdk" "" late "$jar"
	reap
	b=$(peer_key 1)
	a=$(peer_key 2)
	if [ "$rc" -eq 0 ] && [ "$b" = "$base" ] && [ "$a" = X25519MLKEM768 ] &&
	   grep -q 'after provider=BCJSSE' "$work/probe.out"; then
		ok "late attach: $b before, $a after, provider BCJSSE"
	else
		bad "late attach: rc=$rc before '$b' after '$a' $(tr '\n' ' ' <"$work/probe.out") $(head -c 300 "$work/probe.err")"
	fi

	# 7. Another agent retransforms SSLContext: the pin rewrite must survive it.
	serve X25519MLKEM768:X25519 1
	probe "$jdk" "$agent" retransform "$work/retransformer.jar"
	reap
	if [ "$rc" -eq 0 ] && grep -q 'retransform provider=BCJSSE' "$work/probe.out" &&
	   [ "$(peer_key 1)" = X25519MLKEM768 ]; then
		ok "another agent retransforms SSLContext: pin still on BCJSSE"
	else
		bad "retransform: rc=$rc key '$(peer_key 1)' $(tr '\n' ' ' <"$work/probe.out")"
	fi

	# 8. An application with its own BouncyCastle on the class path is left alone.
	serve X25519MLKEM768:X25519 1
	probe "$jdk" "$agent" app-bc
	reap
	if [ "$rc" -eq 0 ] && grep -q 'activeIsApp=false' "$work/probe.out" &&
	   grep -q 'addProvider=-1' "$work/probe.out" && [ "$(peer_key 1)" = X25519MLKEM768 ]; then
		ok "app registers its own BCJSSE: refused, the agent's stays first, handshake stays hybrid"
	else
		bad "app-bc: rc=$rc $(tr '\n' ' ' <"$work/probe.out")"
	fi

	# 9. BouncyCastle that cannot load: the JVM starts, and TLS fails
	# rather than fall back to SunJSSE's classical groups.
	for mode in tls pinned; do
		serve X25519MLKEM768:X25519 1
		probe "$jdk" "-javaagent:$work/broken.jar" "$mode"
		reap
		if [ "$rc" -ne 0 ] && grep -q 'FAIL ProviderException: java-pqc-tls cannot load BouncyCastle' \
			"$work/probe.out" && [ -z "$(peer_key 1)" ]; then
			ok "BouncyCastle missing, $mode: TLS refused, no handshake"
		else
			bad "BouncyCastle missing, $mode: rc=$rc key '$(peer_key 1)' $(tr '\n' ' ' <"$work/probe.out")"
		fi
	done

	# 10. A JVM as the server: OpenSSL is the client.
	for want in X25519MLKEM768 X25519; do
		jserve "$jdk" "$strict" "$work/server.p12"
		"$openssl" s_client -connect "127.0.0.1:$port" -groups "$want" -brief </dev/null \
			>"$work/client.out" 2>&1 || true
		reap
		if [ "$want" = X25519MLKEM768 ]; then
			if grep -q "$hybrid" "$work/client.out" && grep -q 'SERVED provider=BCJSSE' "$work/jserver.out"; then
				ok "JVM server, strict, client offers hybrid: $want"
			else
				bad "JVM server, hybrid client: $(tr '\n' ' ' <"$work/jserver.out") $(tail -3 "$work/client.out" | tr '\n' ' ')"
			fi
		else
			if grep -q 'SERVED FAIL' "$work/jserver.out" && ! grep -q 'CONNECTION ESTABLISHED' "$work/client.out"; then
				ok "JVM server, strict, client offers only X25519: refused"
			else
				bad "JVM server, classical client: $(tr '\n' ' ' <"$work/jserver.out") $(tail -3 "$work/client.out" | tr '\n' ' ')"
			fi
		fi
	done

	# 11. The default context has the key of javax.net.ssl.keyStore, as the
	# JDK's own has. A client sends its certificate to a server that
	# requires one, which a TLS 1.3 client learns only after its handshake:
	# read it off the server.
	serve X25519MLKEM768:X25519 1 -Verify 1 -CAfile "$work/cert.pem"
	probe "$jdk" "$agent $keystore" default-context
	reap
	if [ "$rc" -eq 0 ] && grep -q 'provider=BCJSSE' "$work/probe.out" &&
	   grep -q 'Peer certificate' "$work/server.log" && [ "$(peer_key 1)" = X25519MLKEM768 ]; then
		ok "default context, key store: BCJSSE sends the client certificate"
	else
		bad "default context, client certificate: rc=$rc $(tr '\n' ' ' <"$work/probe.out") $(tail -2 "$work/server.log" | tr '\n' ' ')"
	fi

	# A server on it serves with that key.
	jserve "$jdk" "$agent $keystore"
	"$openssl" s_client -connect "127.0.0.1:$port" -groups X25519MLKEM768 -brief </dev/null \
		>"$work/client.out" 2>&1 || true
	reap
	if grep -q "$hybrid" "$work/client.out" && grep -q 'SERVED provider=BCJSSE' "$work/jserver.out"; then
		ok "default context, key store: a JVM server serves on BCJSSE"
	else
		bad "default context, JVM server: $(tr '\n' ' ' <"$work/jserver.out") $(tail -3 "$work/client.out" | tr '\n' ' ')"
	fi

	# 12. Attach after SunJSSE built the default context: the agent builds
	# it again on BCJSSE, with the key store.
	serve X25519MLKEM768:X25519 2 -Verify 1 -CAfile "$work/cert.pem"
	probe "$jdk" "$keystore" late-default "$jar"
	reap
	if [ "$rc" -eq 0 ] && grep -q 'before provider=SunJSSE' "$work/probe.out" &&
	   grep -q 'after provider=BCJSSE' "$work/probe.out" && [ "$(peer_key 2)" = X25519MLKEM768 ] &&
	   [ "$(grep -c 'Peer certificate' "$work/server.log")" -eq 2 ]; then
		ok "late attach, default context: SunJSSE before, BCJSSE and its client certificate after"
	else
		bad "late attach, default context: rc=$rc after '$(peer_key 2)' $(tr '\n' ' ' <"$work/probe.out") $(head -c 300 "$work/probe.err")"
	fi

	# A default the application set holds its own key and trust managers:
	# the attach leaves it.
	probe "$jdk" "" late-own "$jar"
	if [ "$rc" -eq 0 ] && grep -q 'late-own kept=true' "$work/probe.out"; then
		ok "late attach, the application's own default context: kept"
	else
		bad "late attach, own default context: rc=$rc $(tr '\n' ' ' <"$work/probe.out") $(head -c 300 "$work/probe.err")"
	fi

	# HttpsURLConnection keeps the socket factory of its first use. The
	# attach replaces the one of SunJSSE's default context, and leaves one
	# that the application set.
	serve X25519MLKEM768:X25519 2
	probe "$jdk" "" late-https "$jar"
	reap
	if [ "$rc" -eq 0 ] && grep -q 'before .*factory=sun.security.ssl' "$work/probe.out" &&
	   grep -q 'after .*factory=org.bouncycastle' "$work/probe.out" && [ "$(peer_key 2)" = X25519MLKEM768 ]; then
		ok "late attach, HttpsURLConnection: SunJSSE before, BCJSSE and X25519MLKEM768 after"
	else
		bad "late attach, HttpsURLConnection: rc=$rc after '$(peer_key 2)' $(tr '\n' ' ' <"$work/probe.out") $(head -c 300 "$work/probe.err")"
	fi

	probe "$jdk" "" late-https-own "$jar"
	if [ "$rc" -eq 0 ] && grep -q 'late-https-own kept=true' "$work/probe.out"; then
		ok "late attach, the application's own HttpsURLConnection socket factory: kept"
	else
		bad "late attach, own HttpsURLConnection socket factory: rc=$rc $(tr '\n' ' ' <"$work/probe.out") $(head -c 300 "$work/probe.err")"
	fi

	# A context made before the attach is SunJSSE's and stays so: the JVM
	# restarts to take the policy there.
	serve X25519MLKEM768:X25519 2
	probe "$jdk" "" late-held "$jar"
	reap
	if [ "$rc" -eq 0 ] && [ "$(grep -c 'provider=SunJSSE' "$work/probe.out")" -eq 2 ] && [ "$(peer_key 2)" = "$base" ]; then
		ok "late attach, a context made before it: stays on SunJSSE, $base"
	else
		bad "late attach, held context: rc=$rc after '$(peer_key 2)' $(tr '\n' ' ' <"$work/probe.out")"
	fi

	# Strict mode binds what the attach reaches.
	serve X25519 2
	probe "$jdk" "-Dshirudo.pqctls.mode=strict" late "$jar"
	reap
	if [ "$rc" -ne 0 ] && grep -q 'before provider=SunJSSE' "$work/probe.out" &&
	   grep -q 'after FAIL' "$work/probe.out" && [ "$(grep -c 'Protocol version' "$work/server.log")" -eq 1 ]; then
		ok "late attach, strict: a classical-only server is refused after it"
	else
		bad "late attach, strict: rc=$rc $(tr '\n' ' ' <"$work/probe.out") $(head -c 300 "$work/probe.err")"
	fi

	# 13. Strict mode holds against what the application asks for: TLS 1.2
	# by the name of the context or on the socket, and a classical group in
	# the property or in the socket's parameters.
	serve X25519MLKEM768:X25519 1
	probe "$jdk" "$strict" tls12
	reap
	refused 'strict, SSLContext.getInstance("TLSv1.2")'

	serve X25519MLKEM768:X25519 1 -tls1_2
	probe "$jdk" "$strict" protocols TLSv1.3,TLSv1.2
	reap
	refused "strict, TLS 1.3 and 1.2 enabled on the socket, server with TLS 1.2 alone"

	serve X25519MLKEM768:X25519 1
	probe "$jdk" "$strict" groups-property x25519
	reap
	refused "strict, the application sets jdk.tls.namedGroups=x25519"

	if "$jdk/bin/javap" javax.net.ssl.SSLParameters | grep -q setNamedGroups; then
		serve X25519MLKEM768:X25519 1
		probe "$jdk" "$strict" groups-parameters x25519
		reap
		refused "strict, SSLParameters.setNamedGroups(x25519)"
	else
		printf '  info this JDK has no SSLParameters.setNamedGroups()\n'
	fi

	# Properties the JVM starts with are replaced, and the agent says so.
	serve X25519MLKEM768:X25519 1
	probe "$jdk" "$strict -Djdk.tls.namedGroups=x25519 -Djdk.tls.client.protocols=TLSv1.2" tls
	reap
	if [ "$rc" -eq 0 ] && [ "$(peer_key 1)" = X25519MLKEM768 ] &&
	   grep -q 'Protocol version: TLSv1.3' "$work/server.log" &&
	   [ "$(grep -c 'strict mode replaces' "$work/probe.err")" -eq 2 ]; then
		ok "strict, jdk.tls.namedGroups=x25519 and jdk.tls.client.protocols=TLSv1.2 at the start: replaced"
	else
		bad "strict, properties at the start: rc=$rc key '$(peer_key 1)' $(tr '\n' ' ' <"$work/probe.out") $(grep replaces "$work/probe.err" | tr '\n' ' ')"
	fi

	jserve "$jdk" "$strict" "$work/server.p12"
	"$openssl" s_client -connect "127.0.0.1:$port" -tls1_2 -brief </dev/null >"$work/client.out" 2>&1 || true
	reap
	if grep -q 'SERVED FAIL' "$work/jserver.out" && ! grep -q 'CONNECTION ESTABLISHED' "$work/client.out"; then
		ok "JVM server, strict, client with TLS 1.2 alone: refused"
	else
		bad "JVM server, TLS 1.2 client: $(tr '\n' ' ' <"$work/jserver.out") $(tail -3 "$work/client.out" | tr '\n' ' ')"
	fi

	# None of that reaches prefer mode.
	serve X25519MLKEM768:X25519 1 -tls1_2
	probe "$jdk" "$prefer" tls
	reap
	if [ "$rc" -eq 0 ] && grep -q 'provider=BCJSSE protocol=TLSv1.2' "$work/probe.out"; then
		ok "prefer, server with TLS 1.2 alone: TLS 1.2"
	else
		bad "prefer, TLS 1.2 server: rc=$rc $(tr '\n' ' ' <"$work/probe.out")"
	fi

	# 14. An EC key in a key manager of the JDK's default algorithm,
	# SunX509, as applications make one. BCJSSE asks for a TLS 1.3 key as
	# "EC/secp256r1", which SunJSSE's key manager does not know.
	jserve "$jdk" "$agent" "$work/ec.p12"
	"$openssl" s_client -connect "127.0.0.1:$port" -groups X25519MLKEM768 -brief </dev/null \
		>"$work/client.out" 2>&1 || true
	reap
	if grep -q "$hybrid" "$work/client.out" && grep -q 'Signature type: ecdsa_secp256r1_sha256' "$work/client.out" &&
	   grep -q 'SERVED provider=BCJSSE' "$work/jserver.out"; then
		ok "JVM server, EC key in a SunX509 key manager: serves on TLS 1.3"
	else
		bad "JVM server, EC key: $(tr '\n' ' ' <"$work/jserver.out" | head -c 300) $(tail -3 "$work/client.out" | tr '\n' ' ')"
	fi

	serve X25519MLKEM768:X25519 1 -Verify 1 -CAfile "$work/eccert.pem"
	probe "$jdk" "$agent" client-key "$work/ec.p12"
	reap
	if [ "$rc" -eq 0 ] && grep -q 'provider=BCJSSE' "$work/probe.out" &&
	   grep -q 'Peer certificate' "$work/server.log" && [ "$(peer_key 1)" = X25519MLKEM768 ]; then
		ok "client, EC key in a SunX509 key manager: sends its certificate"
	else
		bad "client, EC key: rc=$rc $(tr '\n' ' ' <"$work/probe.out") $(tail -2 "$work/server.log" | tr '\n' ' ')"
	fi
done

printf '\n%s passed, %s failed\n' "$pass" "$nfail"
[ "$nfail" -eq 0 ]
