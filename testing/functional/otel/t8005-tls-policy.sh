#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t8005 -- outbound TLS policy: every libcurl client shirudo opens requires
# TLS 1.3 and a hybrid ML-KEM key exchange, nothing classical. Drives the
# OTLP log exporter, as the keepalive of `shirudo status --otel` uses it,
# through `test-otel-map send-keepalive` against local servers: a
# TLS 1.2-only HTTPS server, which must be refused before any request
# reaches it; an `openssl s_server` limited to X25519, which must also be
# refused; an `openssl s_server` with default groups and handshake
# tracing, which must see key shares for SecP384r1MLKEM1024 and
# X25519MLKEM768 and select X25519MLKEM768; and an `openssl s_server`
# with both groups, which must select SecP384r1MLKEM1024. A host that
# tls.classical_hosts names also gets a key share for secp384r1, which
# decides where the server ends up: on a hybrid group before secp384r1,
# on secp384r1 before X25519, and on secp521r1 or X25519 where it has
# nothing else. A server with secp256r1 alone must be refused, as must
# the listed name's address. The s_server cases need an OpenSSL >= 3.5
# (skipped otherwise) and the classical ones a mount namespace besides;
# the first runs everywhere.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

H=helper/test-otel-map

command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$H" ] || test_skip_all "test-otel-map not built"

WORK=$(mktemp -d)
# s_server has usually exited on its own by now; under set -e a failed
# kill must not abort the loop before the TLS 1.2 server is reached.
cleanup() {
	for p in "$WORK"/*.pid; do
		[ -e "$p" ] || continue
		kill "$(cat "$p")" 2>/dev/null || :
	done
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM
printf '{"schema":"shirudo.keepalive/1"}' >"$WORK/body"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
	-subj /CN=localhost -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' \
	-days 2 -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1 ||
	test_skip_all "openssl could not mint a test certificate"

cat >"$WORK/tls12-server.py" <<'PY'
import http.server, ssl, sys
port, cert, key, seen = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        open(seen, "w").write("request\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(cert, key)
srv = http.server.HTTPServer(("127.0.0.1", port), Handler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY

free_port() {
	python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

wait_for_port() {
	i=0
	while ! python3 -c 'import socket, sys
s = socket.socket()
s.settimeout(0.2)
sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)' "$1" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || return 1
		sleep .05
	done
}

# The exporter is the TLS client under test; the test certificate is its
# trust anchor so the policy, not certificate verification, decides.
export_status() {
	OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE="$WORK/cert.pem" \
	OTEL_EXPORTER_OTLP_LOGS_TIMEOUT=3000 \
		timeout 60 "$H" send-keepalive "https://127.0.0.1:$1/v1/logs" ok \
		"$WORK/body" quote >/dev/null 2>"$WORK/client.err"
}

port12=$(free_port)
python3 "$WORK/tls12-server.py" "$port12" "$WORK/cert.pem" "$WORK/key.pem" \
	"$WORK/seen" >"$WORK/tls12.log" 2>&1 &
echo $! >"$WORK/tls12.pid"
wait_for_port "$port12" || test_skip_all "TLS 1.2 test server did not start"

test_expect_success 'a TLS 1.2-only collector is refused before any request is sent' '
	! export_status "$port12" &&
	! test -e "$WORK/seen"
'

if openssl list -tls1_3 -tls-groups 2>/dev/null | grep -qi 'X25519MLKEM768'; then
	portx=$(free_port)
	openssl s_server -accept "$portx" -cert "$WORK/cert.pem" -key "$WORK/key.pem" \
		-tls1_3 -groups X25519 -naccept 1 -www -trace >"$WORK/trace-x25519.log" 2>&1 &
	echo $! >"$WORK/s_server_x.pid"
	i=0
	while ! grep -q '^ACCEPT' "$WORK/trace-x25519.log" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || test_skip_all "openssl s_server did not start"
		sleep .05
	done

	test_expect_success 'a TLS 1.3 server offering only classical X25519 is refused' '
		! export_status "$portx" &&
		! grep -q "ServerHello, Length" "$WORK/trace-x25519.log"
	'

	port13=$(free_port)
	openssl s_server -accept "$port13" -cert "$WORK/cert.pem" -key "$WORK/key.pem" \
		-tls1_3 -naccept 1 -www -trace >"$WORK/trace.log" 2>&1 &
	echo $! >"$WORK/s_server.pid"
	# s_server serves exactly one connection, so poll its own ACCEPT line
	# rather than connecting to it.
	i=0
	while ! grep -q '^ACCEPT' "$WORK/trace.log" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || test_skip_all "openssl s_server did not start"
		sleep .05
	done
	export_status "$port13" || :

	test_expect_success 'the client sends key shares for SecP384r1MLKEM1024, then X25519MLKEM768' '
		awk "/ClientHello, Length/{c=1} /ServerHello, Length/{c=0} c" "$WORK/trace.log" |
			grep "NamedGroup:" >"$WORK/shares" &&
		test "$(wc -l <"$WORK/shares")" -eq 2 &&
		sed -n 1p "$WORK/shares" | grep -q "SecP384r1MLKEM1024" &&
		sed -n 2p "$WORK/shares" | grep -q "X25519MLKEM768"
	'

	test_expect_success 'a server with its default groups selects X25519MLKEM768' '
		awk "/ServerHello, Length/{s=1} s" "$WORK/trace.log" |
			grep -q "NamedGroup: X25519MLKEM768"
	'

	test_expect_success 'the handshake is TLS 1.3' '
		awk "/ServerHello, Length/{s=1} s" "$WORK/trace.log" |
			grep -q "supported_versions"
	'

	port1024=$(free_port)
	openssl s_server -accept "$port1024" -cert "$WORK/cert.pem" -key "$WORK/key.pem" \
		-tls1_3 -groups X25519MLKEM768:SecP384r1MLKEM1024 -naccept 1 -www \
		-trace >"$WORK/trace-1024.log" 2>&1 &
	echo $! >"$WORK/s_server_1024.pid"
	i=0
	while ! grep -q '^ACCEPT' "$WORK/trace-1024.log" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || test_skip_all "openssl s_server did not start"
		sleep .05
	done
	export_status "$port1024" || :

	test_expect_success 'a server that also has SecP384r1MLKEM1024 selects it' '
		awk "/ServerHello, Length/{s=1} s" "$WORK/trace-1024.log" |
			grep -q "NamedGroup: SecP384r1MLKEM1024"
	'

	# Sets $port, and traces the one handshake to trace-<name>.log.
	classical_server() {
		port=$(free_port)
		openssl s_server -accept "$port" -cert "$WORK/cert.pem" \
			-key "$WORK/key.pem" -tls1_3 -groups "$2" -naccept 1 -www \
			-trace >"$WORK/trace-$1.log" 2>&1 &
		echo $! >"$WORK/s_server_$1.pid"
		i=0
		while ! grep -q '^ACCEPT' "$WORK/trace-$1.log" 2>/dev/null; do
			i=$((i + 1))
			[ "$i" -lt 100 ] || return 1
			sleep .05
		done
	}

	# tls.classical_hosts is read from /etc/shirudo/shirudo.conf, so the
	# client runs with a directory of the test bound over /etc.
	classical_export() {
		unshare --mount --propagation private sh -c '
			mount --bind "$1/etc" /etc &&
			OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE="$1/cert.pem" \
			OTEL_EXPORTER_OTLP_LOGS_TIMEOUT=3000 \
				timeout 60 "$2" send-keepalive "https://$3/v1/logs" \
				ok "$1/body" quote' sh "$WORK" "$H" "$1" \
			>/dev/null 2>"$WORK/client.err"
	}

	if unshare --mount --propagation private true 2>/dev/null; then
		mkdir -p "$WORK/etc/shirudo"
		printf 'tls.classical_hosts = localhost\n' \
			>"$WORK/etc/shirudo/shirudo.conf"
		printf '127.0.0.1 localhost\n' >"$WORK/etc/hosts"

		classical_server p384 X25519:secp384r1 ||
			test_skip_all "openssl s_server did not start"
		classical_export "localhost:$port" || :

		test_expect_success 'a host in tls.classical_hosts gets a third key share, for secp384r1' '
			awk "/ClientHello, Length/{c=1} /ServerHello, Length/{c=0} c" "$WORK/trace-p384.log" |
				grep "NamedGroup:" >"$WORK/shares" &&
			test "$(wc -l <"$WORK/shares")" -eq 3 &&
			sed -n 3p "$WORK/shares" | grep -q "secp384r1"
		'

		test_expect_success 'a server with X25519 and secp384r1 selects secp384r1, and the client warns' '
			awk "/ServerHello, Length/{s=1} s" "$WORK/trace-p384.log" |
				grep -q "NamedGroup: secp384r1" &&
			grep -q "TLS non-hybrid key exchange with localhost: secp384r1" \
				"$WORK/client.err"
		'

		classical_server hybrid secp384r1:X25519:X25519MLKEM768 ||
			test_skip_all "openssl s_server did not start"
		classical_export "localhost:$port" || :

		test_expect_success 'a listed host with a hybrid group gets it, before secp384r1 and X25519' '
			awk "/ServerHello, Length/{s=1} s" "$WORK/trace-hybrid.log" |
				grep -q "NamedGroup: X25519MLKEM768" &&
			! grep -q "TLS non-hybrid key exchange" "$WORK/client.err"
		'

		classical_server x25519 X25519 ||
			test_skip_all "openssl s_server did not start"
		classical_export "localhost:$port" || :

		test_expect_success 'a server with X25519 alone falls back to X25519, after a second ClientHello' '
			awk "/ServerHello, Length/{s=1} s" "$WORK/trace-x25519.log" |
				grep -q "NamedGroup: ecdh_x25519" &&
			test "$(grep -c "ClientHello, Length" "$WORK/trace-x25519.log")" -eq 2 &&
			grep -q "TLS non-hybrid key exchange with localhost: x25519" \
				"$WORK/client.err"
		'

		classical_server p521 secp521r1 ||
			test_skip_all "openssl s_server did not start"
		classical_export "localhost:$port" || :

		test_expect_success 'a server with secp521r1 alone gets it, after a second ClientHello' '
			awk "/ServerHello, Length/{s=1} s" "$WORK/trace-p521.log" |
				grep -q "NamedGroup: secp521r1" &&
			test "$(grep -c "ClientHello, Length" "$WORK/trace-p521.log")" -eq 2 &&
			grep -q "TLS non-hybrid key exchange with localhost: secp521r1" \
				"$WORK/client.err"
		'

		classical_server p256 secp256r1 ||
			test_skip_all "openssl s_server did not start"

		test_expect_success 'a server with secp256r1 alone is refused' '
			! classical_export "localhost:$port" &&
			! grep -q "ServerHello, Length" "$WORK/trace-p256.log"
		'

		classical_server address X25519:secp384r1 ||
			test_skip_all "openssl s_server did not start"

		test_expect_success 'the address of a listed name gets no classical group' '
			! classical_export "127.0.0.1:$port" &&
			! grep -q "ServerHello, Length" "$WORK/trace-address.log"
		'
	else
		printf '# no private mount namespace; classical host cases not run\n'
	fi
else
	printf '# openssl lacks X25519MLKEM768 (needs OpenSSL >= 3.5); hybrid key exchange case not run\n'
fi

test_done
