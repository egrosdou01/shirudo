// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.lang.instrument.Instrumentation;
import java.security.Provider;
import java.security.Security;
import javax.net.ssl.SSLContext;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;

/*
 * Loaded by the agent's private class loader, which also holds
 * BouncyCastle and ASM, so nothing here can clash with the application's
 * own copies of them.
 *
 * Mode, from the system property shirudo.pqctls.mode:
 *   prefer (default)  hybrid ML-KEM groups first, classical groups when a
 *                     peer has no hybrid
 *   strict            hybrid ML-KEM groups only and TLS 1.3 only, unless
 *                     the application set jdk.tls.* itself
 */
public final class Installer {
	public static final String MODE = "shirudo.pqctls.mode";
	private static final String HYBRIDS = "X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024";

	private Installer() {
	}

	private static void setIfUnset(String key, String value) {
		if (System.getProperty(key) == null)
			System.setProperty(key, value);
	}

	public static void install(Instrumentation inst) throws Exception {
		String mode = System.getProperty(MODE, "prefer");

		if (!mode.equals("prefer") && !mode.equals("strict"))
			throw new IllegalArgumentException(MODE + " is " + mode + ", not prefer or strict");
		if (Security.getProvider(BouncyCastleJsseProvider.PROVIDER_NAME) != null)
			throw new IllegalStateException("a provider named "
							+ BouncyCastleJsseProvider.PROVIDER_NAME
							+ " is registered already; not shadowing it");
		if (!inst.isRetransformClassesSupported())
			throw new IllegalStateException("the JVM cannot retransform classes");

		if (mode.equals("strict")) {
			setIfUnset("jdk.tls.namedGroups", HYBRIDS);
			setIfUnset("jdk.tls.client.protocols", "TLSv1.3");
			setIfUnset("jdk.tls.server.protocols", "TLSv1.3");
		}

		/* BC itself stays unregistered: only BCJSSE is, which uses it by object. */
		Provider crypto = new BouncyCastleProvider();
		Provider jsse = new BouncyCastleJsseProvider(false, crypto);

		/*
		 * Pins by name or object: rewrite before any application code can reach
		 * them. The transformer stays registered: another agent that retransforms
		 * SSLContext starts from the original bytes, and this runs over them again.
		 */
		PinRewriter rewriter = new PinRewriter();

		inst.addTransformer(rewriter, true);
		inst.retransformClasses(SSLContext.class);
		if (rewriter.patched != 2)
			throw new IllegalStateException("SSLContext was not rewritten", rewriter.failure);

		if (Security.insertProviderAt(jsse, 1) != 1)
			throw new IllegalStateException("BCJSSE did not take the first place");

		/* The JDK's default context was or will be built by SunJSSE. */
		SSLContext def = SSLContext.getInstance("TLS", jsse);

		def.init(null, null, null);
		SSLContext.setDefault(def);

		System.err.println("java-pqc-tls: BCJSSE " + jsse.getInfo() + " is the first TLS provider, mode "
				   + mode);
	}
}
