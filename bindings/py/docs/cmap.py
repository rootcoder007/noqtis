# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""The table of each C function of noqtis.h and nqd.h and the calls that
reach it in each binding, read from the sources at build time.

    python3 cmap.py <repository root> <output .rst>

A binding's public function reaches a C function when its own body, or the
body of a private helper it calls (transitively, within the binding),
names the C function: directly (Go ``C.nq*``, Rust ``ffi::nq*``, a Java
method handle made by ``fn("nq*")``, JavaScript ``M._nq*``) or through
the binding's C shim
(Python ``_c.*`` into ``src/ext.c``, R ``.Call(C*)`` into ``src/rnq*.c``).
A call through another public function is not counted again, so a cell
names the functions that wrap that C function themselves.
"""

import ast
import os
import re
import sys


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()

NQ = re.compile(r"\b(nqd?[a-z0-9]+)\s*\(")


def strip(t, lang):
    """t with comments and the inside of string literals blanked, so that
    braces can be matched; offsets are kept."""
    o = list(t)
    i, n = 0, len(t)

    def blank(a, b):
        for k in range(a, b):
            if o[k] != "\n":
                o[k] = " "

    while i < n:
        c = t[i]
        two = t[i : i + 2]
        if lang != "r" and two == "//":
            j = t.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        if lang != "r" and two == "/*":
            j = t.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        if lang == "r" and c == "#":
            j = t.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        q = None
        if c == '"':
            q = '"'
        elif c == "'" and lang in ("js", "r", "c", "java"):
            q = "'"
        elif c == "'" and lang in ("rust", "go"):
            m = re.match(r"'(\\.|[^\\'])'", t[i : i + 4])
            if m:
                blank(i + 1, i + len(m.group(0)) - 1)
                i += len(m.group(0))
                continue
        elif c == "`" and lang in ("js", "go"):
            q = "`"
        if q:
            j = i + 1
            while j < n and t[j] != q:
                j += 2 if t[j] == "\\" and q != "`" else 1
            blank(i + 1, min(j, n))
            i = j + 1
            continue
        i += 1
    return "".join(o)


def body(s, k):
    """The span from the first "{" at or after k to its match."""
    a = s.find("{", k)
    if a < 0:
        return None
    d = 0
    for j in range(a, len(s)):
        if s[j] == "{":
            d += 1
        elif s[j] == "}":
            d -= 1
            if d == 0:
                return a, j + 1
    return a, len(s)


def cshim(paths):
    """C shim functions: name -> set of nq functions, closed over the
    shim's own helpers."""
    defs = {}
    for p in paths:
        t = _read(p)
        s = strip(t, "c")
        for m in re.finditer(
            r"^(?:static\s+)?[A-Za-z_][\w \*]*?\b(\w+)\s*\([^;{]*\)\s*\{", s, re.M
        ):
            b = body(s, m.end() - 1)
            defs[m.group(1)] = t[b[0] : b[1]]
    return closure(defs, set(), lambda x: set(NQ.findall(x)) - {"nqd"})


def closure(defs, public, direct):
    """name -> C functions reached from its body and its private helpers."""
    calls = {k: set(re.findall(r"\b(\w+)\b", v)) & set(defs) for k, v in defs.items()}
    own = {k: direct(v) for k, v in defs.items()}
    out = {}
    for k in defs:
        seen, todo, got = {k}, [k], set()
        while todo:
            x = todo.pop()
            got |= own[x]
            for y in calls[x]:
                if y not in seen and y not in public:
                    seen.add(y)
                    todo.append(y)
        out[k] = got
    return out


def clike(paths, lang, defre, direct, qual, public):
    """Public name -> C functions for Go, Rust, Java and JavaScript."""
    defs, pub, short = {}, set(), {}
    where = {}
    for p in paths:
        t = _read(p)
        s = strip(t, lang)
        ctx = qual(p, s)
        for m in defre.finditer(s):
            b = body(s, m.end() - 1)
            if b is None:
                continue
            name, ispub = public(p, s, m, ctx)
            if name.startswith("_") and name[1:] == m.group("n"):
                continue
            key = name
            while key in defs:
                key += "'"
            defs[key] = t[b[0] : b[1]]
            where[key] = p
            short.setdefault(m.group("n"), []).append(key)
            if ispub:
                pub.add(key)
    # calls by bare name resolve to every definition of that name
    calls = {}
    for k, v in defs.items():
        ns = set(re.findall(r"\b(\w+)\b", v))
        calls[k] = {d for n in ns for d in short.get(n, [])}
    own = {k: direct(v, where[k]) for k, v in defs.items()}
    res = {}
    for k in pub:
        seen, todo, got = {k}, [k], set()
        while todo:
            x = todo.pop()
            got |= own[x]
            for y in calls[x]:
                if y not in seen and y not in pub:
                    seen.add(y)
                    todo.append(y)
        res[k.rstrip("'")] = res.get(k.rstrip("'"), set()) | got
    return res


def container(s, pat):
    """(start, end, name) of each block whose header matches pat."""
    out = []
    for m in re.finditer(pat, s, re.M):
        b = body(s, m.end() - 1)
        if b:
            out.append((b[0], b[1], m.group(1)))
    return out


def inside(ctx, pos):
    best = None
    for a, b, n in ctx:
        if a < pos < b and (best is None or a > best[0]):
            best = (a, b, n)
    return best[2] if best else None


def gomap(root):
    d = os.path.join(root, "bindings/go")
    ps = sorted(
        os.path.join(d, f)
        for f in os.listdir(d)
        if f.endswith(".go") and not f.endswith("_test.go")
    )
    pat = re.compile(r"^func (?:\(\w+ \*?(?P<t>\w+)\) )?(?P<n>\w+)\([^{]*\{", re.M)

    def public(p, s, m, ctx):
        n, t = m.group("n"), m.group("t")
        name = (t + "." + n) if t else n
        return name, n[:1].isupper() and (not t or t[:1].isupper())

    return clike(
        ps,
        "go",
        pat,
        lambda x, p: set(re.findall(r"\bC\.(nq\w+)\b", x)),
        lambda p, s: None,
        public,
    )


def rustmap(root):
    d = os.path.join(root, "bindings/rust/src")
    ps = sorted(
        os.path.join(d, f) for f in os.listdir(d) if f.endswith(".rs") and f != "ffi.rs"
    )
    pat = re.compile(
        r"^\s*(?P<p>pub(?:\([^)]*\))? )?(?:const )?(?:unsafe )?"
        r"fn (?P<n>\w+)\s*(?:<[^{;]*?>)?\s*"
        r"\((?:[^{;\[]|\[[^\]]*\])*?\)(?:[^{;\[]|\[[^\]]*\])*\{",
        re.M,
    )

    def qual(p, s):
        return container(s, r"^impl(?:<[^>{]*>)?\s+(?:[\w:<>]+\s+for\s+)?(\w+)[^{]*\{")

    def public(p, s, m, ctx):
        mod = os.path.basename(p)[:-3]
        t = inside(ctx, m.start())
        pre = "" if mod == "lib" else mod + "::"
        name = pre + (t + "::" if t else "") + m.group("n")
        return name, bool(m.group("p")) and not m.group("p").startswith("pub(")

    return clike(
        ps,
        "rust",
        pat,
        lambda x, p: set(re.findall(r"\bffi::(nq\w+)\b", x)),
        qual,
        public,
    )


def javamap(root):
    d = os.path.join(root, "bindings/java/src/main/java/io/github/rootcoder007/noqtis")
    hre = r"\b([A-Z][A-Z0-9_]*)\s*=\s*(?:Native\.)?fn\(\s*\"(nq\w+)\""
    nat = dict(
        re.findall(hre, _read(os.path.join(d, "Native.java")))
    )
    loc = {
        f: dict(re.findall(hre, _read(os.path.join(d, f))))
        for f in os.listdir(d)
        if f.endswith(".java")
    }

    def jdirect(x, p):
        h = dict(nat, **loc[os.path.basename(p)])
        got = {
            h[k] for k in re.findall(r"\bNative\.([A-Z][A-Z0-9_]*)\b", x) if k in nat
        }
        got |= {
            loc[os.path.basename(p)][k]
            for k in re.findall(r"(?<!Native\.)\b([A-Z][A-Z0-9_]*)\b", x)
            if k in loc[os.path.basename(p)]
        }
        return got

    ps = sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith(".java"))
    pat = re.compile(
        r"^\s*(?P<m>(?:(?:public|private|protected|static|final|synchronized)\s+)*)"
        r"(?:<[^>]*>\s*)?[\w<>\[\],.? ]+?\s+(?P<n>\w+)\s*\([^;{)]*(?:\)[^;{]*)?\{",
        re.M,
    )

    def qual(p, s):
        return container(
            s,
            r"^\s*(?:public\s+)?(?:static\s+)?(?:final\s+)?(?:class|record|interface|enum)\s+(\w+)[^{]*\{",
        )

    def public(p, s, m, ctx):
        n = m.group("n")
        t = inside(ctx, m.start()) or os.path.basename(p)[:-5]
        m.group("m") or ""
        if n in (
            "if",
            "for",
            "while",
            "switch",
            "catch",
            "return",
            "new",
            "else",
            "try",
            "synchronized",
        ):
            return "_" + n, False
        head = m.group(0)[: m.start("n") - m.start()]
        if n == t:
            return t, "public" in head
        return t + "." + n, "public" in head

    return clike(ps, "java", pat, jdirect, qual, public)


def jsmap(root):
    p = os.path.join(root, "bindings/npm/lib/index.js")
    pat = re.compile(
        r"^(?P<i>(?:export )?(?:async )?function\*? |  (?:async )?\*?(?:static )?)"
        r"(?P<n>\w+)\s*"
        r"\((?:[^;{()]|\{\}|\[\]|\([^()]*\))*\)\s*\{",
        re.M,
    )

    def qual(p, s):
        a = container(s, r"^export const (\w+) = Object\.freeze\(\{")
        b = container(s, r"^(?:export )?class (\w+)[^{]*\{")
        return a + [(x, y, "class:" + n) for x, y, n in b]

    exported = set(
        re.findall(
            r"^export (?:async )?function (\w+)", _read(p), re.M
        )
    )
    set(re.findall(r"^export class (\w+)", _read(p), re.M))

    def public(p, s, m, ctx):
        n = m.group("n")
        if n in ("if", "for", "while", "switch", "catch", "function"):
            return "_" + n, False
        c = inside(ctx, m.start())
        if m.group("i").startswith(
            ("export", "function", "async function")
        ) and not m.group("i").startswith("  "):
            return n, n in exported and not n.startswith("_")
        if c is None:
            return "_" + n, False
        if c.startswith("class:"):
            k = c[6:]
            return k + "." + n, n != "constructor" and not n.startswith(
                "_"
            ) and not k.startswith("_")
        return c + "." + n, not n.startswith("_")

    return clike(
        [p],
        "js",
        pat,
        lambda x, p: set(re.findall(r"\bM\._(nq\w+)\b", x)),
        qual,
        public,
    )


def pymap(root):
    d = os.path.join(root, "bindings/py")
    shim = cshim([os.path.join(d, "src/ext.c")])
    t = _read(os.path.join(d, "src/ext.c"))
    meth = dict(
        re.findall(r"\{\s*\"(\w+)\"\s*,\s*\(?(?:PyCFunction\)\s*)?(\w+)\s*,", t)
    )
    via = {k: shim.get(v, set()) for k, v in meth.items()}
    defs, pub = {}, set()
    pk = os.path.join(d, "noqtis")
    ast.parse(_read(os.path.join(pk, "__init__.py")))
    for f in sorted(os.listdir(pk)):
        if not f.endswith(".py"):
            continue
        mod = f[:-3]
        tree = ast.parse(_read(os.path.join(pk, f)))
        pre = "" if mod == "__init__" else mod + "."
        for node in tree.body:
            items = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                items.append((node.name, node, not node.name.startswith("_")))
            elif isinstance(node, ast.ClassDef):
                for x in node.body:
                    if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        ok = not node.name.startswith("_") and (
                            not x.name.startswith("_") or x.name == "__init__"
                        )
                        nm = (
                            node.name
                            if x.name == "__init__"
                            else node.name + "." + x.name
                        )
                        items.append((nm, x, ok))
            for nm, x, ok in items:
                key = pre + nm
                ok = ok and (mod == "__init__" or not mod.startswith("_"))
                defs[key] = (x, mod)
                if ok:
                    pub.add(key)
    short = {}
    for k in defs:
        short.setdefault(k.split(".")[-1], []).append(k)
    own, calls = {}, {}
    for k, (x, _mod) in defs.items():
        got, cs = set(), set()
        for y in ast.walk(x):
            if (
                isinstance(y, ast.Attribute)
                and isinstance(y.value, ast.Name)
                and y.value.id == "_c"
            ):
                got |= via.get(y.attr, set())
            if isinstance(y, ast.Call):
                f = y.func
                n = (
                    f.id
                    if isinstance(f, ast.Name)
                    else f.attr
                    if isinstance(f, ast.Attribute)
                    else None
                )
                if n:
                    cs |= set(short.get(n, []))
        own[k], calls[k] = got, cs
    res = {}
    for k in pub:
        seen, todo, got = {k}, [k], set()
        while todo:
            x = todo.pop()
            got |= own[x]
            for y in calls[x]:
                if y not in seen and y not in pub:
                    seen.add(y)
                    todo.append(y)
        res[k] = got
    return res


def rmap(root):
    d = os.path.join(root, "bindings/r")
    shim = cshim([os.path.join(d, "src/rnq.c"), os.path.join(d, "src/rnqd.c")])
    ns = _read(os.path.join(d, "NAMESPACE"))
    exp = set(re.findall(r"^export\((\S+)\)", ns, re.M))
    rd = os.path.join(d, "R")
    defs, pub = {}, set()
    for f in sorted(os.listdir(rd)):
        if not f.endswith(".R"):
            continue
        t = _read(os.path.join(rd, f))
        s = strip(t, "r")
        for m in re.finditer(r"^([\w.]+)\s*<-\s*function\s*\(", s, re.M):
            k = m.start()
            # the body: from the first "{" after the argument list
            dep, j = 0, m.end() - 1
            while j < len(s):
                if s[j] == "(":
                    dep += 1
                elif s[j] == ")":
                    dep -= 1
                    if dep == 0:
                        break
                j += 1
            rest = s[j + 1 : j + 3].strip()
            if rest.startswith("{"):
                b = body(s, j + 1)
                txt = s[b[0] : b[1]]
            else:
                e = s.find("\n", j)
                txt = s[j:e]
            defs[m.group(1)] = txt
            if m.group(1) in exp:
                pub.add(m.group(1))

    def direct(x):
        got = set()
        for c in re.findall(r"\.Call\(\s*(C\w+)", x):
            got |= shim.get(c, set())
        return got

    cl = {}
    calls = {k: set(re.findall(r"([\w.]+)", v)) & set(defs) for k, v in defs.items()}
    own = {k: direct(v) for k, v in defs.items()}
    for k in pub:
        seen, todo, got = {k}, [k], set()
        while todo:
            x = todo.pop()
            got |= own[x]
            for y in calls[x]:
                if y not in seen and y not in pub:
                    seen.add(y)
                    todo.append(y)
        cl[k] = got
    return cl


def cfuncs(root):
    out = []
    for h in ("include/noqtis.h", "include/nqd.h"):
        t = _read(os.path.join(root, h)).replace("\n", " ")
        out += re.findall(r"NQD?API [^;{]*?\b(nq\w+)\s*\(", t)
    seen, res = set(), []
    for f in out:
        if f not in seen:
            seen.add(f)
            res.append(f)
    return res


def invert(m):
    r = {}
    for k, v in m.items():
        for c in v:
            r.setdefault(c, set()).add(k)
    return r


def cell(names, fmt):
    if not names:
        return ""
    ns = sorted(names, key=lambda x: (len(x), x))
    more = len(ns) - 4
    txt = ", ".join(fmt % x for x in ns[:4])
    return txt + (f", and {more} more" if more > 0 else "")


def main(argv):
    root, out = argv[1], argv[2]
    langs = [
        ("Python", invert(pymap(root)), "``noqtis.%s``"),
        ("R", invert(rmap(root)), "``%s()``"),
        ("Go", invert(gomap(root)), "``noqtis.%s``"),
        ("Rust", invert(rustmap(root)), "``noqtis::%s``"),
        ("Java", invert(javamap(root)), "``%s``"),
        ("JavaScript", invert(jsmap(root)), "``%s``"),
    ]
    fs = cfuncs(root)
    lines = [
        ".. list-table::",
        "   :header-rows: 1",
        "   :class: cmap",
        "",
        "   * - C",
        *["     - " + n for n, _, _ in langs],
    ]
    tot = {n: 0 for n, _, _ in langs}
    for f in fs:
        lines.append(f"   * - ``{f}``")
        for n, m, fmt in langs:
            c = cell(m.get(f), fmt)
            tot[n] += bool(c)
            lines.append("     - " + (c or "--"))
    head = [
        f"{len(fs)} C functions; reached from "
        + ", ".join(f"{n} {tot[n]}" for n, _, _ in langs)
        + ".",
        "",
    ]
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(head + lines) + "\n")
    print(head[0])


if __name__ == "__main__":
    main(sys.argv)
