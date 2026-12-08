// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.boot;

import java.security.Provider;
import java.security.Security;

/*
 * Called from the body of javax.net.ssl.SSLContext.getInstance(String,
 * String) and getInstance(String, Provider), which is java.base code, so
 * this class rides on the bootstrap class path and uses nothing but
 * java.base. An application that pins SunJSSE by name or by object gets
 * the BCJSSE provider the agent registered instead, when that provider
 * implements the protocol asked for. Every other provider is left alone.
 */
public final class Redirect {
	private static final String SUN = "SunJSSE";
	private static final String BC = "BCJSSE";

	private Redirect() {
	}

	private static Provider replacement(String protocol, String name) {
		if (!SUN.equals(name) || protocol == null)
			return null;

		Provider bc = Security.getProvider(BC);

		if (bc == null || bc.getService("SSLContext", protocol) == null)
			return null;
		return bc;
	}

	public static String name(String protocol, String provider) {
		return replacement(protocol, provider) != null ? BC : provider;
	}

	public static Provider provider(String protocol, Provider provider) {
		if (provider == null)
			return null;

		Provider bc = replacement(protocol, provider.getName());

		return bc != null ? bc : provider;
	}
}
