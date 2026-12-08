#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Build badDecoder.jar, the program that shows whether the java-base64
# guard is in a JVM, and pqcTlsProbe.jar and pqcTlsServer.jar, which show
# whose TLS a JVM runs as a client and as a server, and so whether the
# java-pqc-tls shield is in it:
#   upatches/test/build.sh
#   java -jar upatches/test/badDecoder.jar
#   java -jar upatches/test/pqcTlsProbe.jar
#   java -jar upatches/test/pqcTlsServer.jar
#
# Needs javac and jar on PATH. The jars run on a JRE of release 17 or
# newer, which is all a test VM has.

set -eu

cd "$(dirname "$0")"
rm -rf target
mkdir -p target
javac --release 17 -d target BadDecoder.java
jar cfe badDecoder.jar BadDecoder -C target .
javac --release 17 -d target/probe PqcTlsProbe.java
jar cfe pqcTlsProbe.jar PqcTlsProbe -C target/probe .
javac --release 17 -d target/server PqcTlsServer.java
jar cfe pqcTlsServer.jar PqcTlsServer -C target/server .
