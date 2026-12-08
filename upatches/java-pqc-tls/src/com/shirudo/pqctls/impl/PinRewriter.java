// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/*
 * Prepends "provider = Redirect.x(protocol, provider)" to the two
 * SSLContext.getInstance overloads that take a provider. The method
 * bodies gain straight-line code at their start and nothing else, so the
 * stack map frames stay valid.
 */
final class PinRewriter implements ClassFileTransformer {
	private static final String TARGET = "javax/net/ssl/SSLContext";
	private static final String REDIRECT = "com/shirudo/pqctls/boot/Redirect";
	private static final String BY_NAME =
		"(Ljava/lang/String;Ljava/lang/String;)Ljavax/net/ssl/SSLContext;";
	private static final String BY_OBJECT =
		"(Ljava/lang/String;Ljava/security/Provider;)Ljavax/net/ssl/SSLContext;";

	volatile int patched;
	volatile Throwable failure;

	@Override
	public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
				ProtectionDomain domain, byte[] bytes) {
		if (!TARGET.equals(className))
			return null;

		try {
			final int[] count = { 0 };
			ClassReader reader = new ClassReader(bytes);
			ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);

			reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
				@Override
				public MethodVisitor visitMethod(int access, String name, String desc,
								 String sig, String[] exc) {
					MethodVisitor mv = super.visitMethod(access, name, desc, sig, exc);
					final String method;
					final String methodDesc;

					if (!name.equals("getInstance"))
						return mv;
					if (desc.equals(BY_NAME)) {
						method = "name";
						methodDesc = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
					} else if (desc.equals(BY_OBJECT)) {
						method = "provider";
						methodDesc = "(Ljava/lang/String;Ljava/security/Provider;)Ljava/security/Provider;";
					} else {
						return mv;
					}
					return new MethodVisitor(Opcodes.ASM9, mv) {
						@Override
						public void visitCode() {
							super.visitCode();
							visitVarInsn(Opcodes.ALOAD, 0);
							visitVarInsn(Opcodes.ALOAD, 1);
							visitMethodInsn(Opcodes.INVOKESTATIC, REDIRECT,
									method, methodDesc, false);
							visitVarInsn(Opcodes.ASTORE, 1);
							count[0]++;
						}
					};
				}
			}, 0);
			if (count[0] != 2)
				throw new IllegalStateException("SSLContext.getInstance: patched " + count[0]
								+ " overloads, expected 2");
			patched = count[0];
			return writer.toByteArray();
		} catch (Throwable t) {
			/* The JVM swallows what a transformer throws. */
			failure = t;
			return null;
		}
	}
}
