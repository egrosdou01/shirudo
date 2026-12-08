// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// The TLS server t9113 reads the java-pqc-tls shield by: it listens on
// 127.0.0.1:14435 with the key of /tmp/shirudo-pqc-tls/server.p12,
// password changeit, on the context any code gets, and serves four
// handshakes, one for each OpenSSL client t9113 connects with. It prints
// "pqcTlsServer: <n> socket=<class> protocol=<protocol>" for each, or
// "pqcTlsServer: <n> failed: <exception>", the class of the socket saying
// whose TLS served it.

import java.io.FileInputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public class PqcTlsServer {
    private static final String STORE = "/tmp/shirudo-pqc-tls/server.p12";
    private static final char[] PASSWORD = "changeit".toCharArray();
    private static final int PORT = 14435;
    private static final int HANDSHAKES = 4;

    public static void main(String[] args) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");

        try (FileInputStream in = new FileInputStream(STORE)) {
            ks.load(in, PASSWORD);
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());

        kmf.init(ks, PASSWORD);

        SSLContext ctx = SSLContext.getInstance("TLS");

        ctx.init(kmf.getKeyManagers(), null, null);
        try (SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory()
                .createServerSocket(PORT, 1, InetAddress.getByName("127.0.0.1"))) {
            ss.setSoTimeout(30000);
            for (int n = 1; n <= HANDSHAKES; n++) {
                String line = "pqcTlsServer: " + n + " ";

                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    s.setSoTimeout(5000);
                    s.startHandshake();

                    OutputStream out = s.getOutputStream();

                    out.write("ok\n".getBytes("UTF-8"));
                    out.flush();
                    line += "socket=" + s.getClass().getName() + " protocol=" + s.getSession().getProtocol();
                } catch (Exception e) {
                    line += "failed: " + e;
                }
                System.out.println(line);
                System.out.flush();
            }
        }
    }
}
