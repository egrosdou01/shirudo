// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Makes the TLS handshakes t9113 reads the java-pqc-tls shield by, as a
// client: against four OpenSSL servers on 127.0.0.1, one for each kind of
// peer t9115 probes tls-pqc-kex with, it makes one handshake on the
// context any code gets and one on a context pinned to SunJSSE:
//
//   default  14431  hybrid and classical groups
//   x25519   14432  X25519 alone
//   p384     14433  P-384 alone
//   tls12    14434  TLS 1.2 at most
//
// It prints "pqcTlsProbe: <kind> <any|pinned> socket=<class>
// protocol=<protocol>" for each handshake, or "... failed: <exception>".
// The class of the socket says whose TLS ran it; the group is read from
// the server, which the JVM cannot tell. It trusts the certificate of
// /tmp/shirudo-pqc-tls/cert.pem, which pqc_tls_jvm.sh gives the servers,
// and reads it for each handshake, as each run makes a new one.
//
//   java -jar pqcTlsProbe.jar                  the handshakes, once
//   java -jar pqcTlsProbe.jar resident <port>  a JVM that keeps running
//       and makes them for each connection to 127.0.0.1:<port>, writing
//       the lines to it: one that ran before the shield loaded

import java.io.FileInputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

public class PqcTlsProbe {
    private static final String[] KINDS = { "default", "x25519", "p384", "tls12" };
    private static final int FIRST_PORT = 14431;
    private static final String CERT = "/tmp/shirudo-pqc-tls/cert.pem";

    // The trust managers of the JVM's default algorithm, with the servers'
    // certificate as the one trust anchor.
    private static TrustManager[] servers() throws Exception {
        KeyStore anchors = KeyStore.getInstance(KeyStore.getDefaultType());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());

        anchors.load(null, null);
        try (InputStream in = new FileInputStream(CERT)) {
            anchors.setCertificateEntry("servers", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        tmf.init(anchors);
        return tmf.getTrustManagers();
    }

    private static void handshake(PrintStream out, String kind, int port, String label, boolean pinned) {
        String line = "pqcTlsProbe: " + kind + " " + label + " ";

        try {
            SSLContext ctx = pinned ? SSLContext.getInstance("TLS", "SunJSSE") : SSLContext.getInstance("TLS");

            ctx.init(null, servers(), null);
            try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", port)) {
                s.setSoTimeout(5000);
                s.startHandshake();
                line += "socket=" + s.getClass().getName() + " protocol=" + s.getSession().getProtocol();
            }
        } catch (Exception e) {
            line += "failed: " + e;
        }
        out.println(line);
        out.flush();
    }

    private static void all(PrintStream out) {
        for (int i = 0; i < KINDS.length; i++) {
            handshake(out, KINDS[i], FIRST_PORT + i, "any", false);
            handshake(out, KINDS[i], FIRST_PORT + i, "pinned", true);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            all(System.out);
            return;
        }
        if (args.length != 2 || !args[0].equals("resident"))
            throw new IllegalArgumentException("usage: pqcTlsProbe [resident <port>]");
        try (ServerSocket control = new ServerSocket(Integer.parseInt(args[1]), 1,
                                                     InetAddress.getByName("127.0.0.1"))) {
            for (;;) {
                try (Socket c = control.accept();
                     PrintStream out = new PrintStream(c.getOutputStream(), true, "UTF-8")) {
                    all(out);
                }
            }
        }
    }
}
