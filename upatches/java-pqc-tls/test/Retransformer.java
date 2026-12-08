// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

import java.lang.instrument.Instrumentation;
import javax.net.ssl.SSLContext;

/*
 * A second agent, as another vendor's would be: it retransforms
 * SSLContext, which runs every retransformable transformer of the JVM
 * over the class's original bytes again.
 */
public final class Retransformer {
	public static void agentmain(String options, Instrumentation inst) throws Exception {
		inst.retransformClasses(SSLContext.class);
	}
}
