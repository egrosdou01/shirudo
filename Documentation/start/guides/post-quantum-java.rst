..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: Operators, upatch authors

Hold JVMs to post-quantum TLS
=============================

In this tutorial you make every JVM on a target refuse a TLS handshake
whose key exchange has no ML-KEM, as a client and as a server, without
changing an application or the JDK. A session whose key exchange rests
on an elliptic curve alone can be recorded today and decrypted once a
quantum computer breaks that curve; a group with ML-KEM closes that for
the session keys. The ``java-pqc-tls`` package of
:src:`upatches/java-pqc-tls/` is a Java agent. In each JVM that starts
with it, BouncyCastle's TLS provider takes the place of the JDK's,
code that asks for the JDK's provider by name gets BouncyCastle's too,
and the agent allows TLS 1.3 with a hybrid ML-KEM group only.

The JDK 25 of the test VM offers ``X25519MLKEM768`` first, but takes
X25519 alone, P-384 alone or TLS 1.2 from a peer that offers nothing
better. The agent refuses those peers.

Before you begin
----------------

- A shell that may lock memory, which ``shirudo`` does as it starts:

  .. code-block:: console

     operator$ sudo prlimit --pid $$ --memlock=unlimited:unlimited

  ``ulimit -l`` then prints ``unlimited``. Under a lower limit
  ``shirudo`` stops with ``hardening: cannot lock process memory``. The
  limit belongs to the shell: set it in each terminal you run the
  commands of this guide in.
- The local stack and the test VM, started from the root of your
  checkout, the settings of the stack in your operator shell and the
  target enrolled in the backend:

  .. code-block:: console

     operator$ make stack-up && make vm VM_NAME=quickstart
     operator$ . build/test-vm/stack/env
     operator$ make vm-enroll VM_NAME=quickstart

  The :doc:`set up the backend <backend>` guide explains the lines
  above, including the local Docker registry at ``127.0.0.1:15444``. To
  load the stack settings in any new operator shell, run
  ``. build/test-vm/stack/env`` again.
- A JDK of release 24 or later on the operator host, for ``javac`` and
  ``jar``, and network access from it to Maven Central, for
  BouncyCastle and ASM.
- A root shell on the target, in which ``shirudo`` runs the runtime
  binary:

  .. code-block:: console

     operator$ make vm-ssh VM_NAME=quickstart

Watch what a JVM accepts
------------------------

1. Build the programs that make the handshakes:

   .. code-block:: console

      operator$ upatches/test/build.sh

   It writes ``upatches/test/pqcTlsProbe.jar``, a TLS client, from
   :src:`upatches/test/PqcTlsProbe.java`, and
   ``upatches/test/pqcTlsServer.jar``, a TLS server, from
   :src:`upatches/test/PqcTlsServer.java`. The target mounts your
   checkout read-only at ``/workspace/shirudo``.

2. Run the client against four OpenSSL servers on the target:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh client /workspace/shirudo/upatches/test/pqcTlsProbe.jar
      default any sun TLSv1.3 X25519MLKEM768
      default pinned sun TLSv1.3 X25519MLKEM768
      x25519 any sun TLSv1.3 X25519
      x25519 pinned sun TLSv1.3 X25519
      p384 any sun TLSv1.3 secp384r1
      p384 pinned sun TLSv1.3 secp384r1
      tls12 any sun TLSv1.2 -
      tls12 pinned sun TLSv1.2 -

   :src:`testing/end2end/pqc_tls_jvm.sh` starts the JVM as a service of
   a user manager, the way a JVM on a target gets its agents. The first
   word of a line is the server: ``default`` offers ``X25519MLKEM768``
   and ``X25519``, ``x25519`` and ``p384`` offer that group alone, and
   ``tls12`` offers TLS 1.2 at most. ``any`` is a handshake on the
   context any code gets, ``pinned`` one on a context that asks for the
   JDK's provider, ``SunJSSE``, by name. ``sun`` says that the JDK's
   provider ran the handshake. The last two words are the protocol and
   the group the server saw; a server of TLS 1.2 does not print its
   group. The JVM completes all eight.

3. Run the server against four OpenSSL clients of the same kinds:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh server /workspace/shirudo/upatches/test/pqcTlsServer.jar
      default server sun TLSv1.3 X25519MLKEM768
      x25519 server sun TLSv1.3 X25519
      p384 server sun TLSv1.3 secp384r1
      tls12 server sun TLSv1.2 X25519

   The server's key is an EC P-256 key, in a key manager of the JDK's
   default algorithm, ``SunX509``.

4. Start a client that keeps running, as a service of a user manager of
   its own:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident-start /workspace/shirudo/upatches/test/pqcTlsProbe.jar

   ``pqc_tls_jvm.sh resident`` has it make the eight handshakes again.
   It stands for a service that runs through the load.

Build the package
-----------------

1. Copy the package and give it a tree entry:

   .. code-block:: console

      operator$ mkdir -p build/tutorial
      operator$ cp -R upatches/java-pqc-tls build/tutorial/
      operator$ cat >>build/tutorial/java-pqc-tls/Beefile <<'EOF'

      [upatches.tree]
      id = "java-pqc-tls"
      EOF

   :src:`upatches/java-pqc-tls/Beefile` ships without a tree entry, so
   that no tool publishes it to a tree before its operator decides to.
   The entry has no selector, so every target that follows the tree
   gets the agent.

2. Fetch BouncyCastle and ASM, and build the agent's jar:

   .. code-block:: console

      operator$ build/tutorial/java-pqc-tls/fetch-libs.sh
      ok bcprov-jdk18on-1.87.jar
      ok bcutil-jdk18on-1.87.jar
      ok bctls-jdk18on-1.87.jar
      ok asm-9.11.1.jar
      operator$ build/tutorial/java-pqc-tls/build.sh --jar-only

   ``fetch-libs.sh`` checks each jar against the digest
   :src:`upatches/java-pqc-tls/libs.sha256` pins. ``build.sh`` writes
   ``java-pqc-tls.jar``, which carries the libraries inside it.

3. Build the package:

   .. code-block:: console

      operator$ shirudo bpm build build/tutorial/java-pqc-tls --version 1.0.0 --keys-dir "$KEYS"
      wrote /tmp/shirudo-bpm-build.WRxgQR/0.upatch (java sig=4853 data=7772008 name=java-pqc-tls)
      wrote /tmp/shirudo-bpm-build.WRxgQR/0.unload.upatch (java sig=4853 data=360 name=java-pqc-tls UNLOAD)
      /home/user/shirudo/java-pqc-tls-1.0.0.bee

   A Java upatch is a signed agent jar. Its unload directive replaces
   the jar on the target with one whose agent does nothing.

Publish and deliver the agent
-----------------------------

1. Push the package to a namespace of the registry, and keep the digest
   it prints:

   .. code-block:: console

      operator$ shirudo bpm push java-pqc-tls-1.0.0.bee oci://127.0.0.1:15444/pqc/java-pqc-tls --keys-dir "$KEYS" --new-index
      oci://127.0.0.1:15444/pqc/java-pqc-tls:1.0.0 sha256:8e312f9bcdde51f052bf3212ede8b2c19c226cf189906f7f7b27e96926e39244
      operator$ PQC_DIGEST=sha256:8e312f9bcdde51f052bf3212ede8b2c19c226cf189906f7f7b27e96926e39244

   Your digest differs.

2. Append the package to the tree:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/pqc/java-pqc-tls:1.0.0 --package-digest "$PQC_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:7caafc365402cc43a8c2a4e39db22240711479f85232993b5bdf768a0b75d000

3. Wait for the target's next sync, at most 10 seconds on the test VM,
   and list its upatches:

   .. code-block:: console

      target# shirudo upatch list
      Archived upatches (/var/lib/shirudo/upatches):
        NAME                      LOADED  TYPE    KIND  PAYLOAD
        java-pqc-tls              yes     load    java  4fb08aa0493a0e74..
      target# cat /run/environment.d/shirudo.conf
      JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-javaagent:/run/shirudo-java/java-pqc-tls.jar"

   The target verified the jar as it verifies a BPF upatch, sealed it as
   ``/run/shirudo-java/java-pqc-tls.jar`` and named it in
   ``JAVA_TOOL_OPTIONS`` for the user managers that start from here on.

Run the JVMs under the policy
-----------------------------

1. Run the client and the server again:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh client /workspace/shirudo/upatches/test/pqcTlsProbe.jar
      Picked up JAVA_TOOL_OPTIONS: -javaagent:/run/shirudo-java/java-pqc-tls.jar
      default any bc TLSv1.3 X25519MLKEM768
      default pinned bc TLSv1.3 X25519MLKEM768
      x25519 any refused
      x25519 pinned refused
      p384 any refused
      p384 pinned refused
      tls12 any refused
      tls12 pinned refused
      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh server /workspace/shirudo/upatches/test/pqcTlsServer.jar
      Picked up JAVA_TOOL_OPTIONS: -javaagent:/run/shirudo-java/java-pqc-tls.jar
      default server bc TLSv1.3 X25519MLKEM768
      x25519 server refused
      p384 server refused
      tls12 server refused

   ``bc`` says that BouncyCastle's provider ran the handshake, the
   pinned one too. The JVM completes a handshake only in TLS 1.3 with
   ``X25519MLKEM768`` and refuses the three other peers, as client and
   as server. The group alone cannot tell whether the agent ran, since
   the JDK negotiates ``X25519MLKEM768`` itself with a peer that offers
   it; the provider can.

2. Read what the agent prints as the JVM starts:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/guarded-jvm.sh /workspace/shirudo/upatches/test/pqcTlsProbe.jar | head -3
      Picked up JAVA_TOOL_OPTIONS: -javaagent:/run/shirudo-java/java-pqc-tls.jar
      OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes because bootstrap classpath has been appended
      java-pqc-tls: BCJSSE is the first TLS provider, to load at the first TLS use, mode strict, SSLContext rewritten with the Class-File API

   ``strict`` is the default mode: hybrid groups and TLS 1.3 only. The
   agent loads BouncyCastle at the JVM's first TLS use, so a JVM that
   never uses TLS does not pay for it.
   :src:`upatches/java-pqc-tls/README.md` describes the modes and what
   each costs.

3. Ask the client that ran through the load:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident
      default any sun TLSv1.3 X25519MLKEM768
      default pinned sun TLSv1.3 X25519MLKEM768
      x25519 any sun TLSv1.3 X25519
      x25519 pinned sun TLSv1.3 X25519
      p384 any sun TLSv1.3 secp384r1
      p384 pinned sun TLSv1.3 secp384r1
      tls12 any sun TLSv1.2 -
      tls12 pinned sun TLSv1.2 -

   Its user manager read ``environment.d`` before the load, so the JVM
   started without the agent and still takes every server.

4. Restart it with its user manager, and ask it again:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident-stop
      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident-start /workspace/shirudo/upatches/test/pqcTlsProbe.jar
      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident
      default any bc TLSv1.3 X25519MLKEM768
      default pinned bc TLSv1.3 X25519MLKEM768
      x25519 any refused
      x25519 pinned refused
      p384 any refused
      p384 pinned refused
      tls12 any refused
      tls12 pinned refused

   ``resident-stop`` stops the service and lets its user manager exit,
   and ``resident-start`` starts a new manager, which reads the agent
   from ``environment.d``. A service restarted under a manager that
   kept running keeps the environment it had.

5. Load the tree into the backend and read the target's checks:

   .. code-block:: console

      operator$ tools/backend/jobs/tree-ingest --shirudo "$PWD/shirudo" --cert "$KEYS/cert.der" "$TREE"
      tree-ingest: loaded local-tree generation 1 (operations: 1, fixes: 0)
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SYSTEM REFRESH VIEW shirudo.node_status_mv; SYSTEM WAIT VIEW shirudo.node_status_mv"
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT arrayJoin(log) FROM shirudo.node_status"
      1 signed: pass, enrolled, 0 rejected in the last hour
      2 fresh: pass, last record 6 s ago
      3 reported: FAIL, verdict ok, cond 0x1555, flags 0, tamper +52, build dff123f1
      4 chain: pass, root 762fa29f
      5 head: pass, seq 1 of 1, generation 1
      6 set: pass, 1 loaded
      7 peers: no peers, 1 in group

   Checks 4 to 6 say that the target is at the head of the tree and runs
   the one upatch it leaves loaded. Check 3 fails here because the
   target's tamper counters rose after its first record: a user manager
   tries ``bpf()`` as it starts, which shirudo refuses and counts.
   :doc:`/operate/backend/status` says how each check reads a record.

Take the agent back
-------------------

1. Append a delete for the package:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/pqc/java-pqc-tls:1.0.0 --package-digest "$PQC_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:992438f4e18fc92d6dd89b8707fc122a52c0d5e9480c39899ea4710390ac8943

2. After the next sync, run the client again:

   .. code-block:: console

      target# shirudo upatch list
      Archived upatches (/var/lib/shirudo/upatches):
        none
      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh client /workspace/shirudo/upatches/test/pqcTlsProbe.jar
      default any sun TLSv1.3 X25519MLKEM768
      default pinned sun TLSv1.3 X25519MLKEM768
      x25519 any sun TLSv1.3 X25519
      x25519 pinned sun TLSv1.3 X25519
      p384 any sun TLSv1.3 secp384r1
      p384 pinned sun TLSv1.3 secp384r1
      tls12 any sun TLSv1.2 -
      tls12 pinned sun TLSv1.2 -

   The unload took the agent out of ``shirudo.conf``, so a JVM started
   from here on runs the JDK's TLS again.

3. Ask the client that kept running:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident
      default any bc TLSv1.3 X25519MLKEM768
      default pinned bc TLSv1.3 X25519MLKEM768
      x25519 any refused
      x25519 pinned refused
      p384 any refused
      p384 pinned refused
      tls12 any refused
      tls12 pinned refused

   A JVM keeps the agent it started with until it exits, so the policy
   leaves a running JVM only when it restarts, as it reached it. Restart
   it with ``resident-stop`` and ``resident-start`` and it takes every
   server again.

4. Stop it:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident-stop

Tear down
---------

The guides share the stack, the VM and the tree: skip this section to
go on to another one.

1. Remove the VM, the stack and the files of this guide:

   .. code-block:: console

      operator$ make vm-stop VM_NAME=quickstart
      operator$ make vm-clean VM_NAME=quickstart
      operator$ make stack-down
      operator$ rm -r build/tutorial/java-pqc-tls java-pqc-tls-1.0.0.bee

   Stopping the VM ends the target shell. The VM's disk and TPM state,
   the registry with the tree in it, the backend's tables and the CA are
   gone. The first lines of this guide start again from nothing.

Next steps
----------

- :src:`upatches/java-pqc-tls/README.md` describes how the agent takes
  the place of the JDK's provider, its modes, what it costs a JVM, the
  tests and its limits.
- :doc:`/upatches/write/java-agents` describes how a target delivers a
  Java upatch to its JVMs.
- :doc:`post-quantum-tls` holds an OpenSSL server to the same key
  exchanges with a BPF upatch.
- :doc:`/upatches/publish/publishing` describes the tree, its selectors
  and its segments.
