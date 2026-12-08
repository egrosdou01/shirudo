// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Makes the TLS handshakes t9113 reads the java-pqc-tls shield by: one on
// the context any code gets, one on a context pinned to SunJSSE, each to
// 127.0.0.1:14433. It prints a line per handshake with the class of the
// socket, which says whose TLS ran it; the group is read from the server,
// which the JVM cannot tell. Exit status 0 when both handshakes succeed.
// It trusts the certificate of /tmp/shirudo-pqc-tls/cert.pem, which
// pqc_tls_jvm.sh gives the server.

import java.io.FileInputStream;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

public class PqcTlsProbe {
    private static final int PORT = 14433;
    private static final String CERT = "/tmp/shirudo-pqc-tls/cert.pem";

    // The trust managers of the JVM's default algorithm, with the server's
    // certificate as the one trust anchor.
    private static TrustManager[] server() throws Exception {
        KeyStore anchors = KeyStore.getInstance(KeyStore.getDefaultType());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());

        anchors.load(null, null);
        try (InputStream in = new FileInputStream(CERT)) {
            anchors.setCertificateEntry("server", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        tmf.init(anchors);
        return tmf.getTrustManagers();
    }

    private static boolean handshake(String label, SSLContext ctx) {
        try {
            ctx.init(null, server(), null);
            try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", PORT)) {
                s.startHandshake();
                System.out.println("pqcTlsProbe: " + label + " socket=" + s.getClass().getName()
                                   + " protocol=" + s.getSession().getProtocol());
                return true;
            }
        } catch (Exception e) {
            System.out.println("pqcTlsProbe: " + label + " failed: " + e);
            return false;
        }
    }

    public static void main(String[] args) throws Exception {
        boolean ok = handshake("any", SSLContext.getInstance("TLS"));

        ok &= handshake("pinned", SSLContext.getInstance("TLS", "SunJSSE"));
        System.exit(ok ? 0 : 1);
    }
}
