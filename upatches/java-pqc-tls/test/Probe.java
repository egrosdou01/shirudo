// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

import com.sun.tools.attach.VirtualMachine;
import java.io.FileInputStream;
import java.lang.management.ManagementFactory;
import java.net.URI;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/*
 * A TLS client that reaches TLS the ways applications do, and says which
 * provider served it. The key exchange is read off the server, which is
 * OpenSSL: the JVM cannot tell it.
 *
 *   Probe <port> <mode> [argument]
 *
 * default     HttpsURLConnection, on the JDK's default SSLContext, connected only
 * default-context  SSLContext.getDefault()
 * tls         SSLContext.getInstance("TLS")
 * tls12       SSLContext.getInstance("TLSv1.2")
 * protocols   "TLS", with the protocols of args[2] enabled on the socket
 * groups-property    "TLS", after the application set jdk.tls.namedGroups to args[2]
 * groups-parameters  "TLS", with the groups of args[2] in the socket's SSLParameters
 * client-key  "TLS", with the key of the key store args[2] in a key manager of the JDK's default algorithm
 * pinned      SSLContext.getInstance("TLS", "SunJSSE")
 * pinned-obj  SSLContext.getInstance("TLS", <the SunJSSE Provider>)
 * late        a handshake, then the agent, args[2], attached to this JVM, then a handshake
 * late-default  the same on SSLContext.getDefault(), which SunJSSE built before the attach
 * late-own    the application sets a default context of its own, then the agent is attached
 * late-held   a context made before the attach, used before and after it
 * late-https  HttpsURLConnection before and after the attach
 * late-https-own  the same, after the application set its own default socket factory
 * retransform another agent, args[2], retransforms SSLContext, then a pinned handshake
 * app-bc      the application brings its own BouncyCastle and registers BCJSSE
 *
 * It prints "RESULT <label> provider=... protocol=... cipher=..." for each
 * handshake, or "RESULT <label> FAIL <exception>", and exits 1 on a failure.
 */
public final class Probe {
	private static boolean failed;

	private static void report(String label, String provider, SSLSocket s) {
		System.out.println("RESULT " + label + " provider=" + provider + " protocol="
				   + s.getSession().getProtocol() + " cipher=" + s.getSession().getCipherSuite()
				   + " socket=" + s.getClass().getName());
	}

	private static void fail(String label, Throwable t) {
		failed = true;
		System.out.println("RESULT " + label + " FAIL " + t.getClass().getSimpleName() + ": " + t.getMessage());
	}

	private interface Setup {
		void apply(SSLSocket s) throws Exception;
	}

	private static void handshake(String label, SSLContext ctx, int port, Setup setup) {
		try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", port)) {
			if (setup != null)
				setup.apply(s);
			s.startHandshake();
			report(label, ctx.getProvider().getName(), s);
		} catch (Exception e) {
			fail(label, e);
		}
	}

	private static void handshake(String label, SSLContext ctx, int port) {
		handshake(label, ctx, port, null);
	}

	/* Loads an agent into this JVM, as an attach from outside would. */
	private static void loadAgent(String jar) throws Exception {
		String pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
		VirtualMachine vm = VirtualMachine.attach(pid);

		vm.loadAgent(jar);
		vm.detach();
	}

	private static void https(String label, int port) throws Exception {
		HttpsURLConnection c = (HttpsURLConnection) URI.create("https://localhost:" + port + "/").toURL().openConnection();

		c.setConnectTimeout(5000);
		c.setReadTimeout(5000);
		c.connect();
		System.out.println("RESULT " + label + " cipher=" + c.getCipherSuite() + " factory="
				   + c.getSSLSocketFactory().getClass().getName());
		c.disconnect();
	}

	private static SSLContext context(String protocol, Object provider) throws Exception {
		SSLContext ctx;

		if (provider == null)
			ctx = SSLContext.getInstance(protocol);
		else if (provider instanceof String)
			ctx = SSLContext.getInstance(protocol, (String) provider);
		else
			ctx = SSLContext.getInstance(protocol, (Provider) provider);
		ctx.init(null, null, null);
		return ctx;
	}

	public static void main(String[] args) throws Exception {
		int port = Integer.parseInt(args[0]);
		String mode = args[1];

		try {
			switch (mode) {
			case "default":
				https("default", port);
				break;
			case "default-context":
				handshake("default-context", SSLContext.getDefault(), port);
				break;
			case "tls":
				handshake("tls", context("TLS", null), port);
				break;
			case "tls12":
				handshake("tls12", context("TLSv1.2", null), port);
				break;
			case "protocols":
				handshake("protocols", context("TLS", null), port,
					  s -> s.setEnabledProtocols(args[2].split(",")));
				break;
			case "groups-property":
				System.setProperty("jdk.tls.namedGroups", args[2]);
				handshake("groups-property", context("TLS", null), port);
				break;
			case "groups-parameters":
				handshake("groups-parameters", context("TLS", null), port, s -> {
					SSLParameters p = s.getSSLParameters();

					/* Of Java 20, and this compiles for 11. */
					SSLParameters.class.getMethod("setNamedGroups", String[].class)
						.invoke(p, (Object) args[2].split(","));
					s.setSSLParameters(p);
				});
				break;
			case "client-key": {
				KeyStore ks = KeyStore.getInstance("PKCS12");

				try (FileInputStream in = new FileInputStream(args[2])) {
					ks.load(in, "changeit".toCharArray());
				}

				KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
				SSLContext ctx = SSLContext.getInstance("TLS");

				kmf.init(ks, "changeit".toCharArray());
				ctx.init(kmf.getKeyManagers(), null, null);
				handshake("client-key", ctx, port);
				break;
			}
			case "pinned":
				handshake("pinned", context("TLS", "SunJSSE"), port);
				break;
			case "pinned-obj":
				handshake("pinned-obj", context("TLS", Security.getProvider("SunJSSE")), port);
				break;
			case "late":
				handshake("before", context("TLS", null), port);
				loadAgent(args[2]);
				handshake("after", context("TLS", null), port);
				break;
			case "late-default":
				handshake("before", SSLContext.getDefault(), port);
				loadAgent(args[2]);
				handshake("after", SSLContext.getDefault(), port);
				break;
			case "late-own": {
				SSLContext own = context("TLS", null);

				SSLContext.setDefault(own);
				loadAgent(args[2]);
				System.out.println("RESULT late-own kept=" + (SSLContext.getDefault() == own));
				break;
			}
			case "late-held": {
				SSLContext held = context("TLS", null);

				handshake("before", held, port);
				loadAgent(args[2]);
				handshake("after", held, port);
				break;
			}
			case "late-https":
				https("before", port);
				loadAgent(args[2]);
				https("after", port);
				break;
			case "late-https-own": {
				SSLSocketFactory own = context("TLS", null).getSocketFactory();

				SSLContext.getDefault();
				HttpsURLConnection.setDefaultSSLSocketFactory(own);
				loadAgent(args[2]);
				System.out.println("RESULT late-https-own kept="
						   + (HttpsURLConnection.getDefaultSSLSocketFactory() == own));
				break;
			}
			case "retransform":
				loadAgent(args[2]);
				handshake("retransform", context("TLS", "SunJSSE"), port);
				break;
			case "app-bc": {
				/* The application's own BouncyCastle, from the class path. */
				Provider bc = new org.bouncycastle.jce.provider.BouncyCastleProvider();
				Provider jsse = new org.bouncycastle.jsse.provider.BouncyCastleJsseProvider(false, bc);
				int added = Security.addProvider(jsse);

				System.out.println("RESULT app-bc addProvider=" + added + " appLoader="
						   + (jsse.getClass().getClassLoader() == Probe.class.getClassLoader())
						   + " active=" + Security.getProviders()[0].getName()
						   + " activeIsApp=" + (Security.getProviders()[0] == jsse));
				handshake("app-bc", context("TLS", null), port);
				break;
			}
			default:
				throw new IllegalArgumentException("mode " + mode);
			}
		} catch (Exception e) {
			fail(mode, e);
		}
		System.exit(failed ? 1 : 0);
	}
}
