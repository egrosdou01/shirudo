# java-pqc-tls

The `java-pqc-tls` package installs the `java-pqc-tls` Java upatch, an
agent that gives the TLS of a JVM the hybrid ML-KEM key exchange
`X25519MLKEM768` (FIPS 203 beside X25519), through BouncyCastle's JSSE
provider. It is for JDKs whose own JSSE offers only classical groups.

A TLS session whose key exchange rests on a curve alone can be recorded
today and decrypted once a quantum computer breaks the curve. A group
with ML-KEM closes that for the session keys. The `tls-pqc-kex` upatch
does this for nginx and Apache httpd on OpenSSL; its probes never reach
a JVM, and this agent does.

Check the JDK first. In the tests below, JDK 25.0.5.1 negotiated
`X25519MLKEM768` on its own and JDK 21.0.13.1 negotiated X25519. On a
JDK that has the hybrid group, the agent adds the strict mode, its
default, and the redirect of code that pins SunJSSE.

## What it does

When a JVM starts with the agent, or the agent is attached to it:

1. It registers `BCJSSE`, BouncyCastle's JSSE provider, in the first
   place. `SSLContext.getInstance("TLS")` and every caller that names no
   provider get it. Until the first such call the agent registers a
   stand-in under that name, which offers the same `SSLContext`, key
   manager and trust manager algorithms and loads BouncyCastle when one
   is asked for, so a JVM that never uses TLS does not load it.
2. It rewrites `SSLContext.getInstance(String, String)` and
   `getInstance(String, Provider)` in `java.base`. A caller that pins
   `SunJSSE` by name or by object gets `BCJSSE` when that provider
   implements the protocol. Every other provider is left alone. The
   rewrite stays registered as a transformer, so another agent that
   retransforms `SSLContext` does not undo it. A JVM of release 24 or
   newer rewrites with its own Class-File API, which reads the class
   files of its release whatever release came after the agent's build;
   an older JVM rewrites with ASM, which reads releases 8 to 28.

The default `SSLContext`, which `HttpsURLConnection` and the default
socket factories use, then comes from BCJSSE as well. The JVM builds it
on first use, and BCJSSE reads `javax.net.ssl.keyStore` and
`javax.net.ssl.trustStore` for it as the JDK does. After an attach, the
agent builds it again when SunJSSE built it before, and gives its socket
factory to `HttpsURLConnection`, which keeps the factory of its first
use. It leaves a default context and a socket factory that the
application set itself.

The agent also gives the names `SunX509` and `NewSunX509` to BCJSSE's
key manager factory. BCJSSE asks a key manager for a TLS 1.3 key by
algorithm and curve, such as `EC/secp256r1`. SunJSSE's key managers do
not know these names, and `SunX509` is what
`KeyManagerFactory.getDefaultAlgorithm()` returns, so an application
that made its key manager that way would not find its EC key.

BouncyCastle and ASM ride as nested jars that a private class loader
reads, with the platform class loader as its parent, so they cannot
clash with a copy of either in the application. A 1.5 KB helper rides on
the bootstrap class path, because `java.base` calls it. The agent
registers BCJSSE alone and not BouncyCastle's `BC` provider, so it takes
no name the application may want.

### Modes

The system property `shirudo.pqctls.mode` selects the mode. Set it beside
the agent, in `JAVA_TOOL_OPTIONS` or in a unit.

| Mode | Behavior |
|---|---|
| `strict` (default) | The hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` on TLS 1.3, and nothing else. A peer without a hybrid group gets a `handshake_failure`. |
| `prefer` | Hybrid groups first, classical groups when the peer has no hybrid. |

A Java upatch gets no options of its own from shirudo, so the mode is a
system property, and every JVM the package reaches without one runs in
`strict` mode. A JVM that has to reach a peer without a hybrid group
sets `prefer` in its own unit or command line.

In `strict` mode the agent sets `jdk.tls.namedGroups` to the hybrid
groups the JVM started with, or to all three when it named none, and
`jdk.tls.client.protocols` and `jdk.tls.server.protocols` to `TLSv1.3`.
It prints a line for each value it replaces. These properties only say
what a context starts with, so two limits hold against what an
application asks for itself:

- The agent adds TLS 1.2 and older to the `jdk.tls.disabledAlgorithms`
  security property, which BCJSSE and SunJSSE read once.
- It rewrites `NamedGroupInfo.isActive()` in its own copy of
  BouncyCastle, so that no group but the three is active there, whatever
  `jdk.tls.namedGroups` or the `SSLParameters` of a connection name.

Strict mode refuses, it does not raise what the application asked for.
An application that enables TLS 1.2 alone, with
`SSLContext.getInstance("TLSv1.2")` or `setEnabledProtocols()`, or
classical groups alone, with `SSLParameters.setNamedGroups()` or by
setting `jdk.tls.namedGroups` while it runs, gets no connection.

The agent stops the JVM, or fails the attach, when the mode is another
value, when a provider named `BCJSSE` is registered already, or when the
rewrite of `SSLContext` fails. A JVM that cannot get the policy does not
run without it. BouncyCastle loads at the first TLS use, and at once on
an attach. When it cannot load, or in `strict` mode its `NamedGroupInfo`
was not rewritten, that call and every later one throws a
`ProviderException`; the JDK does not go on to SunJSSE and its classical
groups.

## Build

The build needs a JDK of release 24 or newer on `PATH` and the jars that
`libs.sha256` pins. `fetch-libs.sh` takes them from Maven Central and
refuses any file whose SHA-256 differs, and `build.sh` checks the
digests again:

```sh
upatches/java-pqc-tls/fetch-libs.sh
upatches/java-pqc-tls/build.sh --jar-only
upatches/java-pqc-tls/build.sh 0.1.0 --keys-dir <keys>
```

The second command writes `java-pqc-tls.jar`, 7.8 MB of the 16 MiB a
`.upatch` may have. The third builds the package, `java-pqc-tls-0.1.0.bee`.
The jar holds Java 8 bytecode, and release 24 bytecode for the rewrite
with the Class-File API, which only a JVM of release 24 or newer loads.
It was run on JDK 21 and 25.

The Beefile has no `[upatches.tree]` entry, so `tools/put-shields`
leaves the package out: its build needs the network for the libraries.
To roll the package out through a upatch tree, add an entry with a
selector for the nodes that should have it, as
`Documentation/start/guides/post-quantum-tls.rst` does for
`tls-pqc-kex`.

## Test

`test/run-tests.sh` runs the agent against OpenSSL 3.5 or newer as the
peer, on every JDK in `JDKS`, and delivers the agent through
`JAVA_TOOL_OPTIONS=-javaagent` as shirudo does. The key exchange is read
from OpenSSL's side, because a JVM cannot tell it:

```sh
JDKS="<jdk 21 home> <jdk 25 home>" upatches/java-pqc-tls/test/run-tests.sh
```

For each JDK it checks that:

- a JDK of release 24 or newer rewrites `SSLContext` with the
  Class-File API, and an older one with ASM;
- all four ways to reach TLS (`HttpsURLConnection`,
  `getInstance("TLS")`, pinned to `"SunJSSE"` by name, pinned by object)
  negotiate `X25519MLKEM768` on BCJSSE;
- `prefer` falls back to X25519 against a classical-only server, and
  `strict` is refused by it with `handshake_failure`;
- `strict` refuses an application that asks for TLS 1.2 by the name of
  its context or on its socket, or for X25519 in `jdk.tls.namedGroups`
  or in its `SSLParameters`, and replaces those properties when the JVM
  starts with them, while `prefer` still takes TLS 1.2 from a server
  that has nothing newer;
- after an attach to a running JVM, the handshake before it keeps the
  JDK's group and the one after it is hybrid, `HttpsURLConnection`
  follows unless the application set its own socket factory, a context
  made before the attach stays with SunJSSE, and `strict` refuses a
  classical-only server;
- the default context has the key of `javax.net.ssl.keyStore`: a client
  on it sends its certificate and a JVM server on it serves, also when
  SunJSSE built it before an attach, and an attach leaves a default
  that the application set;
- the pin rewrite survives another agent that retransforms
  `SSLContext`;
- an application that registers its own BCJSSE gets `-1` and the agent's
  provider stays first;
- with `bctls.jar` taken out of the agent, the JVM starts and its TLS
  calls fail without a handshake, rather than fall back to SunJSSE;
- a JVM as the server, in `strict` mode, negotiates the hybrid group
  with an OpenSSL client and refuses one that offers X25519 alone or
  TLS 1.2 alone;
- an EC key in a key manager of the JDK's default algorithm serves a JVM
  server and signs for a client certificate on TLS 1.3.

All 66 cases passed on JDK 21.0.13.1 and 25.0.5.1 on Linux x86-64, with
BouncyCastle 1.87, ASM 9.11.1 and OpenSSL 3.5.9, and the first 32 of
them on macOS arm64 with OpenSSL 3.6.1. They passed as well on the test
VM, with OpenSSL 3.5.5, on the jar that `shirudo upatch load` installed.
With the rewrite through the Class-File API and the stand-in provider,
the 36 cases of JDK 25.0.5.1 passed on Linux x86-64 with OpenSSL 3.5.5;
they were not run on JDK 21 again, where the agent still rewrites with
ASM, nor with Tomcat and Maven.

Two applications ran with the agent on both JDKs:

- Apache Tomcat 11.0.30, on the host and on the test VM, there as a
  service of a systemd user manager that started after the load. In
  `prefer` mode its connectors on an RSA key and on an EC key negotiated
  `X25519MLKEM768` with OpenSSL, and X25519 or TLS 1.2 with a client
  that had nothing else. In `strict` mode they refused such a client,
  and a connector set to `protocols="TLSv1.2"` or to `groups="x25519"`
  served nobody.
- Apache Maven 3.9.16, with the agent in `JAVA_TOOL_OPTIONS`, fetched
  its plugins and an artifact from Maven Central in both modes.

Not tested: Java 8, 11 and 17.

## Limits

- It is a mitigation inside the application, not a boundary. Root, or
  whoever starts the JVM, can start it without the agent.
- It reaches the JVMs that a systemd user manager starts after the
  upatch loads. System services, containers and logins without a user
  manager need the `-javaagent` option in their own unit or command line
  (`Documentation/upatches/write/java-agents.rst`).
- An attach reaches the contexts made after it, the JDK's default
  context and `HttpsURLConnection`. A context that the application made
  before the attach stays with SunJSSE, in `strict` mode too, and so
  does what holds one, such as an `HttpClient`, a server connector or a
  connection pool. A connection that is open keeps its keys. Restart the
  JVM to take the policy fully. An agent stays in a JVM until it exits.
  JDK 21 and 25 print a warning at an attach and announce that a later
  release allows one only with `-XX:+EnableDynamicAgentLoading`.
- It covers JSSE. A library with its own TLS, such as Netty on tcnative,
  Conscrypt or a JNI binding to OpenSSL, does not go through
  `SSLContext` and is not changed.
- It decides the key exchange. Certificates and their signatures stay as
  they are, and so do RSA, ECDSA and ECDH that an application uses
  outside TLS.
- BouncyCastle's JSSE is not the JDK's. It reads the same trust store and
  `jdk.tls.*` properties, but it ignores some `java.security` entries
  and logs a warning for each on the first handshake, and it can choose
  another cipher suite (the tests saw `TLS_CHACHA20_POLY1305_SHA256`). An
  application that depends on SunJSSE internals, `SSLContextImpl` or
  `sun.security.ssl`, does not work with it. A key manager that the
  application wrote itself, or took from SunJSSE by naming the provider,
  is asked for a TLS 1.3 key as `EC/secp256r1` and finds its EC key only
  when it knows such names. Test the application.
- The agent appends to the bootstrap class path, so the JVM prints
  `Sharing is only supported for boot loader classes` once at start and
  drops class data sharing for the application's classes.
- It does not log which key exchange a connection used. The peer can
  tell, as OpenSSL does in the tests, and so does `tls-pqc-kex` on the
  server side.
- The jar carries BouncyCastle 1.87. A BouncyCastle fix needs a new
  upatch with a new payload under the name, and a restart of the JVMs.
- `main` does not read `Shirudo-Agent-Version` or hand an agent options
  yet. The manifest names version 1, as the pull requests that add
  attach and the agent property require, and the agent ignores its
  options and does not set the `shirudo.agent.<name>` property those
  pull requests describe.
