// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

import java.io.FileInputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/*
 * A TLS server in a JVM, for OpenSSL's s_client to call:
 *
 *   ServerProbe <port> <keystore.p12>
 *
 * It prints "READY", serves one handshake and prints "SERVED
 * provider=... protocol=..." or "SERVED FAIL <exception>".
 */
public final class ServerProbe {
	public static void main(String[] args) throws Exception {
		KeyStore ks = KeyStore.getInstance("PKCS12");

		try (FileInputStream in = new FileInputStream(args[1])) {
			ks.load(in, "changeit".toCharArray());
		}

		KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());

		kmf.init(ks, "changeit".toCharArray());

		SSLContext ctx = SSLContext.getInstance("TLS");

		ctx.init(kmf.getKeyManagers(), null, null);
		try (SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory()
				.createServerSocket(Integer.parseInt(args[0]), 1, java.net.InetAddress.getByName("127.0.0.1"))) {
			System.out.println("READY");
			System.out.flush();
			try (SSLSocket s = (SSLSocket) ss.accept()) {
				s.setSoTimeout(5000);
				s.startHandshake();
				OutputStream out = s.getOutputStream();

				out.write("ok\n".getBytes());
				out.flush();
				System.out.println("SERVED provider=" + ctx.getProvider().getName() + " protocol="
						   + s.getSession().getProtocol());
			}
		} catch (Exception e) {
			System.out.println("SERVED FAIL " + e.getClass().getSimpleName() + ": " + e.getMessage());
		}
		System.out.flush();
	}
}
