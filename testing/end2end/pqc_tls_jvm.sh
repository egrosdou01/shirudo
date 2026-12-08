#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/end2end/pqc_tls_jvm.sh -- the TLS handshakes t9113 reads the
# java-pqc-tls shield by, run on the edge node as root: a JVM against
# OpenSSL peers of the four kinds t9115 probes tls-pqc-kex with, default
# (hybrid and classical groups), x25519, p384 and tls12 (TLS 1.2 at most).
#
#   pqc_tls_jvm.sh client <pqcTlsProbe.jar>
#   pqc_tls_jvm.sh server <pqcTlsServer.jar>
#   pqc_tls_jvm.sh resident-start <pqcTlsProbe.jar>
#   pqc_tls_jvm.sh resident
#   pqc_tls_jvm.sh resident-stop
#
# client runs the probe in a JVM a user manager starts now, as
# guarded-jvm.sh does, against four OpenSSL servers, and server runs
# PqcTlsServer that way for four OpenSSL clients. resident-start starts
# the probe as a service of a user manager of its own, a JVM that keeps
# running, resident has it make the handshakes again, and resident-stop
# stops it.
#
# Each handshake prints one line, in the order above:
#   <kind> <any|pinned|server> <bc|sun> <protocol> <group>
#   <kind> <any|pinned|server> refused
# bc or sun says whose TLS ran it, BouncyCastle's or SunJSSE, by the
# class of the JVM's socket; the group is OpenSSL's, which the JVM cannot
# tell, or "-" where OpenSSL does not print it, as a server of TLS 1.2
# does not. A JVM that got an agent through JAVA_TOOL_OPTIONS prints its
# "Picked up JAVA_TOOL_OPTIONS:" line first.

set -eu

KINDS="default x25519 p384 tls12"
FIRST_PORT=14431
SERVER_PORT=14435
RESIDENT_PORT=14440
RESIDENT_USER=shirudo-e2e-resident
DIR=/tmp/shirudo-pqc-tls
here=$(cd "$(dirname "$0")" && pwd)
work=
pids=

cleanup() {
	for pid in $pids; do
		kill "$pid" 2>/dev/null || true
	done
	[ -z "$work" ] || rm -rf "$work" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

die() {
	printf 'pqc_tls_jvm: %s\n' "$1" >&2
	exit 1
}

# wait_port <port>: until something listens on it, for up to 30 s.
wait_port() {
	i=0
	until ss -ltn | grep -q ":$1 "; do
		i=$((i + 1))
		[ $i -lt 300 ] || die "nothing listens on $1"
		sleep 0.1
	done
}

# The group in an OpenSSL log, as s_server and s_client print it.
groups_of() {
	sed -n -e 's/^Negotiated TLS1.3 group: \(.*\)$/\1/p' \
		-e 's/^Peer Temp Key: ECDH, \([^,]*\),.*/\1/p' \
		-e '/^Peer Temp Key: ECDH, /d' \
		-e 's/^Peer Temp Key: \([^,]*\).*/\1/p' "$1"
}

stack_of() {
	case $1 in
	*socket=org.bouncycastle.*) echo bc ;;
	*socket=sun.security.ssl.*) echo sun ;;
	*) echo other ;;
	esac
}

key() {
	work=$(mktemp -d)
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$work/key.pem" -out "$work/cert.pem" -days 1 \
		-subj /CN=localhost 2>/dev/null || die "cannot make a key"
	# The one certificate pqcTlsProbe trusts, readable by the JVM's user.
	install -d -m 0755 "$DIR"
	install -m 0644 "$work/cert.pem" "$DIR/cert.pem"
}

# The four OpenSSL servers of the probe, two handshakes each.
servers() {
	port=$FIRST_PORT
	for kind in $KINDS; do
		case $kind in
		default) set -- -groups X25519MLKEM768:X25519 ;;
		x25519) set -- -groups X25519 ;;
		p384) set -- -groups P-384 ;;
		tls12) set -- -groups X25519MLKEM768:X25519 -tls1_2 ;;
		esac
		openssl s_server -accept "$port" -cert "$work/cert.pem" \
			-key "$work/key.pem" "$@" -naccept 2 -brief -rev \
			>"$work/$kind.log" 2>&1 </dev/null &
		pids="$pids $!"
		wait_port "$port"
		port=$((port + 1))
	done
}

# Wait for the servers to exit, which flushes their logs, then give up
# on them.
reap() {
	i=0
	for pid in $pids; do
		while kill -0 "$pid" 2>/dev/null; do
			i=$((i + 1))
			[ $i -lt 50 ] || break 2
			sleep 0.1
		done
	done
}

# report <probe output>: a line per handshake of the probe, the group the
# n-th that went through taken from the n-th the server logged.
report() {
	grep '^Picked up JAVA_TOOL_OPTIONS:' "$1" || true
	for kind in $KINDS; do
		groups_of "$work/$kind.log" >"$work/$kind.groups"
		n=0
		for label in any pinned; do
			line=$(grep "^pqcTlsProbe: $kind $label " "$1" || true)
			case $line in
			*socket=*)
				n=$((n + 1))
				group=$(sed -n "${n}p" "$work/$kind.groups")
				protocol=${line##*protocol=}
				printf '%s %s %s %s %s\n' "$kind" "$label" "$(stack_of "$line")" \
					"$protocol" "${group:--}"
				;;
			*)
				printf '%s %s refused\n' "$kind" "$label"
				;;
			esac
		done
	done
}

client() {
	key
	servers
	sh "$here/guarded-jvm.sh" "$1" >"$work/jvm"
	reap
	report "$work/jvm"
}

server() {
	key
	openssl pkcs12 -export -inkey "$work/key.pem" -in "$work/cert.pem" \
		-out "$DIR/server.p12" -passout pass:changeit || die "cannot make a key store"
	chmod 0644 "$DIR/server.p12"
	sh "$here/guarded-jvm.sh" "$1" >"$work/jvm" &
	jvm=$!
	wait_port "$SERVER_PORT"
	for kind in $KINDS; do
		case $kind in
		default) set -- ;;
		x25519) set -- -groups X25519 ;;
		p384) set -- -groups P-384 ;;
		tls12) set -- -tls1_2 ;;
		esac
		openssl s_client -connect "127.0.0.1:$SERVER_PORT" -brief "$@" \
			</dev/null >"$work/$kind.log" 2>&1 || true
	done
	wait "$jvm" || die "the JVM server did not run"
	grep '^Picked up JAVA_TOOL_OPTIONS:' "$work/jvm" || true
	n=0
	for kind in $KINDS; do
		n=$((n + 1))
		line=$(grep "^pqcTlsServer: $n " "$work/jvm" || true)
		case $line in
		*socket=*)
			group=$(groups_of "$work/$kind.log" | head -n 1)
			printf '%s server %s %s %s\n' "$kind" "$(stack_of "$line")" \
				"${line##*protocol=}" "${group:--}"
			;;
		*)
			printf '%s server refused\n' "$kind"
			;;
		esac
	done
}

resident_systemctl() {
	runuser -u "$RESIDENT_USER" -- env \
		XDG_RUNTIME_DIR="/run/user/$(id -u "$RESIDENT_USER")" systemctl --user "$@"
}

resident_start() {
	id -u "$RESIDENT_USER" >/dev/null 2>&1 ||
		useradd --create-home --user-group "$RESIDENT_USER"
	home=/home/$RESIDENT_USER
	unit=$home/.config/systemd/user
	install -o "$RESIDENT_USER" -m 0644 "$1" "$home/resident.jar"
	install -d -o "$RESIDENT_USER" -g "$RESIDENT_USER" "$home/.config" \
		"$home/.config/systemd" "$unit"
	cat >"$unit/pqc-tls-resident.service" <<-UNIT
	[Service]
	ExecStart=java -jar %h/resident.jar resident $RESIDENT_PORT
	StandardOutput=truncate:%h/resident.out
	UNIT
	chown "$RESIDENT_USER:" "$unit/pqc-tls-resident.service"
	# Its own user manager, which no other step restarts, as
	# guarded-jvm.sh restarts its user's.
	loginctl enable-linger "$RESIDENT_USER"
	systemctl start "user@$(id -u "$RESIDENT_USER").service"
	resident_systemctl daemon-reload
	resident_systemctl start pqc-tls-resident.service
	wait_port "$RESIDENT_PORT"
}

resident() {
	key
	servers
	python3 - "$RESIDENT_PORT" >"$work/jvm" <<-'PY' || die "the resident JVM did not answer"
	import socket, sys
	with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=60) as s:
	    sys.stdout.write(s.makefile(encoding="utf-8").read())
	PY
	reap
	report "$work/jvm"
}

resident_stop() {
	resident_systemctl stop pqc-tls-resident.service || true
	loginctl disable-linger "$RESIDENT_USER" || true
}

case ${1:-} in
client|server|resident-start)
	[ $# -eq 2 ] || die "usage: $0 $1 <jar>"
	case $1 in
	client) client "$2" ;;
	server) server "$2" ;;
	resident-start) resident_start "$2" ;;
	esac
	;;
resident) resident ;;
resident-stop) resident_stop ;;
*) echo "usage: $0 client|server|resident-start <jar> | resident | resident-stop" >&2; exit 2 ;;
esac
