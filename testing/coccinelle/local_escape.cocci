// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// The address of a local, stored through a pointer the caller passed in,
// stays in the caller's object when the function returns: the object then
// points into a dead frame, which whoever reads the member next takes for
// what it was told. That holds for a member at any depth, an element and
// *out alike, and for the address of a local's member or element as for
// the local's own. Hand a callback a context of the function's own
// instead, or clear the member on every path out. A pointer declared
// outside a block that keeps the address of a local of the block points
// at storage just as dead once the block ends: read it in the block only.
//
// A static local and a variable of the file outlive the frame as the
// caller's object does, and a store there is reported the same way. So is
// a call that hands a local's address to a function of the file that
// keeps the argument, in a variable of the file or in the object another
// argument points to, where that object is static, the file's or the
// caller's: give what is kept storage that lasts as long as the object
// that keeps it. The function that keeps the pointer is looked for only
// in the file that calls it. A path that ends the process in exit() or
// _exit() leaves nothing behind and is no path out.

virtual report

@initialize:python@
@@
import re

callers = set()
assigned = set()
frame = {}
filescope = set()
files = {}
seen = set()

def lines_of(path):
    if path not in files:
        with open(path) as f:
            files[path] = f.read().splitlines()
    return files[path]

# A static local outlives the call; its declaration says so ahead of its
# name, on the line of the name or on the ones the declaration began on.
def is_static(d, l):
    lines = lines_of(d[0].file)
    at = int(d[0].line) - 1
    decl = re.split(r"\b%s\b" % re.escape(l), lines[at])[0]
    while at > 0 and not re.search(r"[;{}]\s*$|^\s*$", lines[at - 1]):
        at -= 1
        decl = lines[at] + " " + decl
    return "static" in decl.split()

def is_array(d, l):
    line = lines_of(d[0].file)[int(d[0].line) - 1]
    return re.search(r"\b%s\s*\[" % re.escape(l), line) is not None

def emit(pos, msg):
    at = (pos[0].file, pos[0].line, pos[0].column, msg)
    if at not in seen:
        seen.add(at)
        coccilib.report.print_report(pos[0], msg)

def past_block(pos, q, l):
    emit(pos, "%s keeps the address of the local %s past its block" % (q, l))

# A CBMC harness leaves its input an automatic object, which CBMC takes
# for any value where it takes a static one for zeros, and its stubs reach
# that input through a variable of the file. CBMC fails the read of a dead
# object, so there the proof checks what this rule would.
def harness(path):
    return "testing/proofs/cbmc/" in path

# Whether a name is, in the function at fp, an object that outlives the
# frame: a static local, or a variable of the file that no local or
# parameter hides.
def lasting(fp, name):
    key = (fp[0].file, fp[0].current_element, name)
    if harness(key[0]):
        return False
    if key in frame:
        return frame[key]
    return (key[0], name) in filescope

# The pointer a store goes through: p of p->a.b, p->a[i], (*p).a and *p.
# The pointer itself is a variable of the frame, which dies with it. A
# store in an object that outlives the frame needs no pointer.
def escape(fp, d, pos, lhs, l):
    lhs = re.sub(r"\s+", "", lhs)
    m = re.match(r"^[*(]*(\w+)", lhs)
    if not m or is_static(d, l):
        return
    if (fp[0].file, fp[0].line, m.group(1)) in callers:
        if m.group(1) == lhs:
            return
    elif not lasting(fp, m.group(1)):
        return
    emit(pos, "%s keeps the address of the local %s past the return" % (lhs, l))

# Whether a store goes through the parameter dst, not to dst itself.
def through(lhs, dst):
    lhs = re.sub(r"\s+", "", lhs)
    return lhs != dst and re.match(r"^[*(]*%s\b" % re.escape(dst), lhs) is not None

# A call that has f() keep the address of the local l in the object dst
# names: the caller's, through a pointer it was given, a static local or
# a variable of the file.
def kept(fp, d, pos, f, dst, l):
    dst = re.sub(r"\s+", "", dst)
    m = re.match(r"^[&*(]*(\w+)", dst)
    if not m or is_static(d, l):
        return
    if (fp[0].file, fp[0].line, m.group(1)) in callers:
        if dst == "&" + m.group(1):
            return
    elif not lasting(fp, m.group(1)):
        return
    if dst.startswith("&"):
        dst = dst[1:]
    emit(pos, "%s keeps the address of the local %s past the return: %s() stores it there" % (dst, l, f))

def kept_in_file(d, pos, f, obj, l):
    if not is_static(d, l) and not harness(d[0].file):
        emit(pos, "%s keeps the address of the local %s past the return: %s() stores it there" % (re.sub(r"\s+", "", obj), l, f))

// A pointer that came in as a parameter, or was taken from one.
@owner@
attribute name SEC;
identifier f, p;
type T;
position fp;
@@
  f@fp(..., T *p, ...) { ... }

@script:python@
fp << owner.fp;
p << owner.p;
@@
callers.add((fp[0].file, fp[0].line, p))

@alias@
identifier f, p, q;
type T, T1;
position fp;
@@
  f@fp(..., T1 q, ...)
  {
  ... when any
(
  T *p = q;
|
  T *p = (T *)q;
)
  ... when any
  }

@script:python@
fp << alias.fp;
p << alias.p;
@@
callers.add((fp[0].file, fp[0].line, p))

// What the file declares at its own scope, and what a function declares,
// with whether it is static, and takes. The position of a declaration
// names the function it is in, or the variable itself outside one.
@declared@
identifier v;
type T;
position d;
@@
(
  T v@d;
|
  T v@d = ...;
|
  T v@d[...];
|
  T v@d[...] = ...;
)

@script:python@
d << declared.d;
v << declared.v;
@@
if d[0].current_element == v:
    filescope.add((d[0].file, v))
else:
    frame[(d[0].file, d[0].current_element, v)] = is_static(d, v)

@taken@
identifier f, q;
type T;
position fp;
@@
  f@fp(..., T q, ...) { ... }

@script:python@
fp << taken.fp;
q << taken.q;
@@
frame[(fp[0].file, fp[0].current_element, q)] = False

// A cast in the pattern also matches the store without one.
@array exists@
identifier f, l, m;
type T, T2;
expression LHS, E, E2;
position fp, d, pos;
@@
  f@fp(...)
  {
  ... when any
(
  T l@d[...];
|
  T l@d[...] = ...;
)
  ... when any
(
  LHS@pos = (T2)l;
|
  LHS@pos = (T2)&l[...];
|
  LHS@pos = (T2)&l[...].m;
|
  LHS@pos = l + E2;
)
  ... when != LHS = E
      when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
fp << array.fp;
d << array.d;
pos << array.pos;
lhs << array.LHS;
l << array.l;
@@
escape(fp, d, pos, lhs, l)

@scalar exists@
identifier f, l, m, m2;
type T, T2;
expression LHS, E;
position fp, d, pos;
@@
  f@fp(...)
  {
  ... when any
(
  T l@d;
|
  T l@d = ...;
)
  ... when any
(
  LHS@pos = (T2)&l;
|
  LHS@pos = (T2)&l.m;
|
  LHS@pos = (T2)&l.m.m2;
)
  ... when != LHS = E
      when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
fp << scalar.fp;
d << scalar.d;
pos << scalar.pos;
lhs << scalar.LHS;
l << scalar.l;
@@
escape(fp, d, pos, lhs, l)

// A parameter the function assigns no longer holds what the caller gave.
// Asked of the function here and not of the path to the store: with a
// condition on the path either side of the store, one function of a few
// loops takes Coccinelle half a minute.
@changed exists@
identifier f, q;
type T;
expression E;
position fp;
@@
  f@fp(..., T q, ...)
  {
  ... when any
  q = E
  ... when any
  }

@script:python@
fp << changed.fp;
q << changed.q;
@@
assigned.add((fp[0].file, fp[0].line, q))

// A function that leaves a pointer it was given in the object another
// parameter points to, and a call that gives it the address of a local
// and an object that outlives the frame. The lengths of the two lists
// place both arguments in the call.
@keep1 exists@
identifier f, dst, src, m;
type T1, T2, T3;
expression LHS, E;
parameter list[nd] pd;
parameter list[ns] ps;
position fp;
@@
  f@fp(pd, T1 dst, ps, T2 src, ...)
  {
  ... when any
(
  LHS = (T3)src;
|
  LHS = &src->m;
)
  ... when != LHS = E
  }

@script:python@
fp << keep1.fp;
lhs << keep1.LHS;
dst << keep1.dst;
src << keep1.src;
@@
if (fp[0].file, fp[0].line, src) in assigned or not through(lhs, dst):
    cocci.include_match(False)

@call1a exists@
identifier keep1.f, g, l, m;
expression list[keep1.nd] ed;
expression list[keep1.ns] es;
expression D, E2;
type T, T2;
position fp, d, pos;
@@
  g@fp(...)
  {
  ... when any
(
  T l@d[...];
|
  T l@d[...] = ...;
)
  ... when any
(
  f@pos(ed, D, es, (T2)l, ...)
|
  f@pos(ed, D, es, &l[...], ...)
|
  f@pos(ed, D, es, &l[...].m, ...)
|
  f@pos(ed, D, es, l + E2, ...)
)
  ... when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
fp << call1a.fp;
d << call1a.d;
pos << call1a.pos;
f << keep1.f;
dst << call1a.D;
l << call1a.l;
@@
kept(fp, d, pos, f, dst, l)

@call1s exists@
identifier keep1.f, g, l, m, m2;
expression list[keep1.nd] ed;
expression list[keep1.ns] es;
expression D;
type T, T2;
position fp, d, pos;
@@
  g@fp(...)
  {
  ... when any
(
  T l@d;
|
  T l@d = ...;
)
  ... when any
(
  f@pos(ed, D, es, (T2)&l, ...)
|
  f@pos(ed, D, es, &l.m, ...)
|
  f@pos(ed, D, es, &l.m.m2, ...)
)
  ... when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
fp << call1s.fp;
d << call1s.d;
pos << call1s.pos;
f << keep1.f;
dst << call1s.D;
l << call1s.l;
@@
kept(fp, d, pos, f, dst, l)

// The same with the pointer ahead of the object.
@keep2 exists@
identifier f, dst, src, m;
type T1, T2, T3;
expression LHS, E;
parameter list[ns] ps;
parameter list[nd] pd;
position fp;
@@
  f@fp(ps, T2 src, pd, T1 dst, ...)
  {
  ... when any
(
  LHS = (T3)src;
|
  LHS = &src->m;
)
  ... when != LHS = E
  }

@script:python@
fp << keep2.fp;
lhs << keep2.LHS;
dst << keep2.dst;
src << keep2.src;
@@
if (fp[0].file, fp[0].line, src) in assigned or not through(lhs, dst):
    cocci.include_match(False)

@call2a exists@
identifier keep2.f, g, l, m;
expression list[keep2.ns] es;
expression list[keep2.nd] ed;
expression D, E2;
type T, T2;
position fp, d, pos;
@@
  g@fp(...)
  {
  ... when any
(
  T l@d[...];
|
  T l@d[...] = ...;
)
  ... when any
(
  f@pos(es, (T2)l, ed, D, ...)
|
  f@pos(es, &l[...], ed, D, ...)
|
  f@pos(es, &l[...].m, ed, D, ...)
|
  f@pos(es, l + E2, ed, D, ...)
)
  ... when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
fp << call2a.fp;
d << call2a.d;
pos << call2a.pos;
f << keep2.f;
dst << call2a.D;
l << call2a.l;
@@
kept(fp, d, pos, f, dst, l)

@call2s exists@
identifier keep2.f, g, l, m, m2;
expression list[keep2.ns] es;
expression list[keep2.nd] ed;
expression D;
type T, T2;
position fp, d, pos;
@@
  g@fp(...)
  {
  ... when any
(
  T l@d;
|
  T l@d = ...;
)
  ... when any
(
  f@pos(es, (T2)&l, ed, D, ...)
|
  f@pos(es, &l.m, ed, D, ...)
|
  f@pos(es, &l.m.m2, ed, D, ...)
)
  ... when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
fp << call2s.fp;
d << call2s.d;
pos << call2s.pos;
f << keep2.f;
dst << call2s.D;
l << call2s.l;
@@
kept(fp, d, pos, f, dst, l)

// A function that leaves a pointer it was given in a static local or a
// variable of the file, and a call that gives it the address of a local.
@keepg exists@
identifier f, src, m;
type T2, T3;
expression LHS, E;
parameter list[ns] ps;
position fp;
@@
  f@fp(ps, T2 src, ...)
  {
  ... when any
(
  LHS = (T3)src;
|
  LHS = &src->m;
)
  ... when != LHS = E
  }

@script:python@
fp << keepg.fp;
lhs << keepg.LHS;
src << keepg.src;
@@
m = re.match(r"^[*(]*(\w+)", re.sub(r"\s+", "", lhs))
if (not m or (fp[0].file, fp[0].line, src) in assigned or
    (fp[0].file, fp[0].line, m.group(1)) in callers or
    not lasting(fp, m.group(1))):
    cocci.include_match(False)

@callga exists@
identifier keepg.f, g, l, m;
expression list[keepg.ns] es;
expression keepg.LHS;
expression E, E2;
type T, T2;
position d, pos;
@@
  g(...)
  {
  ... when any
(
  T l@d[...];
|
  T l@d[...] = ...;
)
  ... when any
(
  f@pos(es, (T2)l, ...)
|
  f@pos(es, &l[...], ...)
|
  f@pos(es, &l[...].m, ...)
|
  f@pos(es, l + E2, ...)
)
  ... when != LHS = E
      when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
d << callga.d;
pos << callga.pos;
f << keepg.f;
obj << keepg.LHS;
l << callga.l;
@@
kept_in_file(d, pos, f, obj, l)

@callgs exists@
identifier keepg.f, g, l, m, m2;
expression list[keepg.ns] es;
expression keepg.LHS;
expression E;
type T, T2;
position d, pos;
@@
  g(...)
  {
  ... when any
(
  T l@d;
|
  T l@d = ...;
)
  ... when any
(
  f@pos(es, (T2)&l, ...)
|
  f@pos(es, &l.m, ...)
|
  f@pos(es, &l.m.m2, ...)
)
  ... when != LHS = E
      when != exit(...)
      when != _exit(...)
  }

@script:python depends on report@
d << callgs.d;
pos << callgs.pos;
f << keepg.f;
obj << keepg.LHS;
l << callgs.l;
@@
kept_in_file(d, pos, f, obj, l)

// A pointer declared outside a block, pointed at a local of the block and
// read once the block has ended, on its last pass or after a jump out.
@block exists@
identifier l, q;
type T, T1;
expression E, E0, E2;
position d, pos, pv, u;
@@
(
  T1 *q;
|
  T1 *q = E0;
|
  T1 *q[...];
|
  T1 *q[...] = E0;
)
  ... when any
  {
  ... when any
(
  T l@d[...];
|
  T l@d[...] = ...;
|
  T l@d;
|
  T l@d = ...;
)
  ... when any
(
  q@pos = &l;
|
  q[...]@pos = &l;
|
  q@pv = l;
|
  q@pv = &l[...];
|
  q[...]@pv = l;
)
  ... when != q = E
  }
  ... when != q = E
(
  q = E2
|
  q[...] = E2
|
  q@u
)

// u is bound only where q is read after the block, not set again.
@script:python depends on report@
d << block.d;
pos << block.pos;
u << block.u;
q << block.q;
l << block.l;
@@
if not is_static(d, l):
    past_block(pos, q, l)

// Only an array decays to its address.
@script:python depends on report@
d << block.d;
pv << block.pv;
u << block.u;
q << block.q;
l << block.l;
@@
if is_array(d, l) and not is_static(d, l):
    past_block(pv, q, l)
