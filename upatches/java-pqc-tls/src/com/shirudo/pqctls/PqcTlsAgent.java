// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.jar.JarFile;

/*
 * Makes the JVM's TLS use hybrid ML-KEM key exchange: registers
 * BouncyCastle's JSSE provider ahead of the JDK's, which then builds
 * the default SSLContext too, and redirects code that pins SunJSSE.
 *
 * This class is all that sits on the system class path. BouncyCastle,
 * ASM and the installer ride as nested jars that a private class loader
 * reads, and the redirect helper that java.base calls rides on the
 * bootstrap class path. The BouncyCastle jars come out of the agent jar
 * at the JVM's first TLS use, not at its start. See README.md.
 */
public final class PqcTlsAgent {
	private static final String LIB = "/com/shirudo/pqctls/lib/";
	private static final String[] PRIVATE = { "impl.jar", "asm.jar" };
	private static final String[] BOUNCYCASTLE = { "bcprov.jar", "bcutil.jar", "bctls.jar" };
	private static boolean installed;

	private PqcTlsAgent() {
	}

	/* A URLClassLoader that takes the BouncyCastle jars once they are needed. */
	private static final class PrivateLoader extends URLClassLoader {
		PrivateLoader(URL[] urls, ClassLoader parent) {
			super(urls, parent);
		}

		void add(URL url) {
			addURL(url);
		}
	}

	/* -javaagent entry: JAVA_TOOL_OPTIONS names it for JVMs that start. */
	public static void premain(String options, Instrumentation inst) throws Exception {
		install(inst, false);
	}

	/* Attach entry: a JVM that runs already. Its open connections and the contexts it made stay as they are. */
	public static void agentmain(String options, Instrumentation inst) throws Exception {
		install(inst, true);
	}

	private static File extract(Path dir, String name) throws IOException {
		Path out = dir.resolve(name);

		try (InputStream in = PqcTlsAgent.class.getResourceAsStream(LIB + name)) {
			if (in == null)
				throw new IllegalStateException(name + " is missing from the agent jar");
			Files.copy(in, out, StandardCopyOption.REPLACE_EXISTING);
		}
		out.toFile().deleteOnExit();
		return out.toFile();
	}

	private static synchronized void install(Instrumentation inst, boolean attached) throws Exception {
		if (installed)
			return;

		Path dir = Files.createTempDirectory("shirudo-pqctls");
		URL[] urls = new URL[PRIVATE.length];

		dir.toFile().deleteOnExit();
		/* The JVM takes the path of the jar and opens it itself. */
		try (JarFile boot = new JarFile(extract(dir, "boot.jar"))) {
			inst.appendToBootstrapClassLoaderSearch(boot);
		}
		for (int i = 0; i < PRIVATE.length; i++)
			urls[i] = extract(dir, PRIVATE[i]).toURI().toURL();

		/* The platform loader as parent: java.* is visible, the application's classes are not. */
		PrivateLoader loader = new PrivateLoader(urls, ClassLoader.getSystemClassLoader().getParent());
		/* An inner class, not a lambda, which would start the lambda machinery at every start. */
		Runnable fetch = new Runnable() {
			@Override
			public void run() {
				try {
					for (String name : BOUNCYCASTLE)
						loader.add(extract(dir, name).toURI().toURL());
				} catch (IOException e) {
					throw new UncheckedIOException(e);
				}
			}
		};

		try {
			Class.forName("com.shirudo.pqctls.impl.Installer", true, loader)
				.getMethod("install", Instrumentation.class, Runnable.class, boolean.class)
				.invoke(null, inst, fetch, attached);
		} catch (InvocationTargetException e) {
			/* Fail closed: a JVM that cannot get the policy does not start, nor does an attach succeed. */
			Throwable cause = e.getCause();

			if (cause instanceof Exception)
				throw (Exception) cause;
			throw e;
		}
		installed = true;
	}
}
