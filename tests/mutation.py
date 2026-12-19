"""Switch off the checks of the two parts a person and a caller trust, one at a time, and see whether
the tests notice. The service is the adversary in hitl's model, so the parts under test are the
caller library (caller/hitl.py) and the recipient's page (server/public/assets/app.js).

A check is a place where the code refuses something:
  - GUARD: an `if` whose own body refuses (raise / throw, or returns a reason string, None/null or
    False). The mutant replaces the condition with false, so the code goes on as if the check passed.
  - DELETE: a raise / throw that is not the direct body of such an `if` (after a loop, in an else,
    in a catch). The mutant removes the statement.
A rethrow (`raise`, `raise e`, `throw e`) passes an error on and is not a check. A compound condition
(`a or b`) is one check: the mutant switches off all of it, not each part.

  python tests/mutation.py list                       one JSON line per mutant
  python tests/mutation.py apply <tree> <mutant id>   apply one mutant to a copy of the tree
  python tests/mutation.py run <src> <work> <suite> <results.jsonl> [--only caller|page]
      for every mutant not yet in results.jsonl: copy src to work, apply it, run `bash <suite> <side>`
      in work, and append {id, side, line, kind, code, outcome, suite, seconds}. Exit status of the
      suite: 0 = every test passed (the mutant SURVIVED), anything else = KILLED; the suite prints
      "KILLED_BY <name>" to say which test caught it (tests/mutation_suite.sh is such a suite). Resumable: rerun to continue.
Stdlib only, like the caller."""
import ast
import json
import os
import shutil
import subprocess
import sys
import time

TARGETS = {"caller": "caller/hitl.py", "page": "server/public/assets/app.js"}


# ---------------------------------------------------------------- Python (caller)

def _py_rejects(stmt: ast.stmt) -> bool:
    """A statement that refuses: raise X (not a rethrow) or return of a reason, None or False."""
    if isinstance(stmt, ast.Raise):
        return stmt.exc is not None and not isinstance(stmt.exc, ast.Name)
    if isinstance(stmt, ast.Return):
        v = stmt.value
        if v is None:
            return False  # a bare return ends a function, it rejects nothing by itself
        if isinstance(v, ast.JoinedStr):
            return True
        return isinstance(v, ast.Constant) and (isinstance(v.value, str) or v.value is None or v.value is False)
    return False


def py_mutants(src: str) -> list[dict]:
    tree = ast.parse(src)
    out, guarded = [], set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and any(_py_rejects(s) for s in node.body):
            out.append({"kind": "GUARD", "line": node.lineno,
                        "span": [node.test.lineno, node.test.col_offset, node.test.end_lineno, node.test.end_col_offset],
                        "new": "False"})
            guarded.update(id(s) for s in node.body)
    for node in ast.walk(tree):
        if isinstance(node, ast.Raise) and _py_rejects(node) and id(node) not in guarded:
            out.append({"kind": "DELETE", "line": node.lineno,
                        "span": [node.lineno, node.col_offset, node.end_lineno, node.end_col_offset], "new": "pass"})
    return out


# ---------------------------------------------------------------- JavaScript (page)

def js_tokens(src: str) -> list[tuple[str, int, int]]:
    """(kind, start, end) for words, punctuation, strings, templates and regex literals; comments
    and whitespace dropped. Enough of JavaScript for app.js, which has no build step."""
    toks, i, n = [], 0, len(src)
    regex_ok = True  # can a '/' here start a regex literal?
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
            continue
        if src.startswith("//", i):
            i = src.find("\n", i)
            i = n if i < 0 else i
            continue
        if src.startswith("/*", i):
            i = src.index("*/", i) + 2
            continue
        if c in "'\"":
            j = i + 1
            while src[j] != c:
                j += 2 if src[j] == "\\" else 1
            toks.append(("str", i, j + 1))
            i, regex_ok = j + 1, False
            continue
        if c == "`":
            j, depth = i + 1, 0
            while True:
                if src[j] == "\\":
                    j += 2
                    continue
                if src.startswith("${", j):
                    depth += 1
                    j += 2
                    continue
                if src[j] == "}" and depth:
                    depth -= 1
                elif src[j] == "`" and not depth:
                    break
                j += 1
            toks.append(("str", i, j + 1))
            i, regex_ok = j + 1, False
            continue
        if c == "/" and regex_ok:
            j, cls = i + 1, False
            while True:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == "[":
                    cls = True
                elif src[j] == "]":
                    cls = False
                elif src[j] == "/" and not cls:
                    break
                j += 1
            j += 1
            while j < n and src[j].isalpha():
                j += 1
            toks.append(("re", i, j))
            i, regex_ok = j, False
            continue
        if c.isalnum() or c in "_$":
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            word = src[i:j]
            toks.append(("word", i, j))
            i = j
            regex_ok = word in ("return", "typeof", "case", "throw", "in", "of", "new", "delete", "void", "else", "do")
            continue
        toks.append(("p", i, i + 1))
        regex_ok = c not in ")]}"
        i += 1
    return toks


def _match(toks, src, k, open_, close):
    """Index of the token closing the bracket at toks[k]."""
    depth = 0
    for m in range(k, len(toks)):
        t = src[toks[m][1]:toks[m][2]]
        if toks[m][0] == "p" and t == open_:
            depth += 1
        elif toks[m][0] == "p" and t == close:
            depth -= 1
            if depth == 0:
                return m
    raise ValueError("unbalanced")


def _js_reject_at(toks, src, k) -> int | None:
    """If a refusing statement starts at toks[k], the index of its last token (the ';'), else None."""
    word = src[toks[k][1]:toks[k][2]]
    if toks[k][0] != "word" or word not in ("throw", "return"):
        return None
    # statement end: the ';' at depth 0
    depth, m = 0, k + 1
    while True:
        t = src[toks[m][1]:toks[m][2]]
        if toks[m][0] == "p" and t in "([{":
            depth += 1
        elif toks[m][0] == "p" and t in ")]}":
            depth -= 1
        elif toks[m][0] == "p" and t == ";" and depth == 0:
            break
        m += 1
    expr = toks[k + 1:m]
    if word == "throw":
        return None if len(expr) == 1 and expr[0][0] == "word" else m  # `throw e;` is a rethrow
    if len(expr) == 1 and (expr[0][0] == "str" or src[expr[0][1]:expr[0][2]] in ("null", "false")):
        return m
    return None


def js_mutants(src: str) -> list[dict]:
    toks = js_tokens(src)
    out, guarded = [], set()
    for k, (kind, a, b) in enumerate(toks):
        if kind == "word" and src[a:b] == "if" and src[toks[k + 1][1]:toks[k + 1][2]] == "(":
            close = _match(toks, src, k + 1, "(", ")")
            nxt = close + 1
            body_rejects, starts = False, []
            if src[toks[nxt][1]:toks[nxt][2]] == "{":
                end = _match(toks, src, nxt, "{", "}")
                depth = 0
                for m in range(nxt + 1, end):
                    t = src[toks[m][1]:toks[m][2]]
                    if toks[m][0] == "p" and t in "([{":
                        depth += 1
                    elif toks[m][0] == "p" and t in ")]}":
                        depth -= 1
                    elif (depth == 0 and src[toks[m - 1][1]:toks[m - 1][2]] in (";", "{", "}")
                          and _js_reject_at(toks, src, m) is not None):
                        # a statement of this block itself, not the body of an inner `if`
                        body_rejects = True
                        starts.append(m)
            elif _js_reject_at(toks, src, nxt) is not None:
                body_rejects, starts = True, [nxt]
            if body_rejects:
                ca, cb = toks[k + 2][1], toks[close - 1][2]
                out.append({"kind": "GUARD", "line": src.count("\n", 0, a) + 1, "span": [ca, cb], "new": "false"})
                guarded.update(starts)
    for k, (kind, a, b) in enumerate(toks):
        if kind == "word" and src[a:b] == "throw" and k not in guarded:
            end = _js_reject_at(toks, src, k)
            if end is not None:
                out.append({"kind": "DELETE", "line": src.count("\n", 0, a) + 1, "span": [a, toks[end][2]], "new": ";"})
    return out


# ---------------------------------------------------------------- mutants of the tree

def mutants(tree: str) -> list[dict]:
    out = []
    for side, rel in TARGETS.items():
        src = open(os.path.join(tree, rel), encoding="utf-8").read()
        ms = py_mutants(src) if side == "caller" else js_mutants(src)
        ms.sort(key=lambda m: (m["line"], m["kind"]))
        for n, m in enumerate(ms):
            m.update(side=side, file=rel, id=f"{side}-{n:03d}-L{m['line']}")
            m["code"] = src.splitlines()[m["line"] - 1].strip()[:160]
            out.append(m)
    return out


def apply(tree: str, mid: str) -> dict:
    m = next(x for x in mutants(tree) if x["id"] == mid)
    path = os.path.join(tree, m["file"])
    src = open(path, encoding="utf-8").read()
    if m["side"] == "caller":
        lines = src.splitlines(keepends=True)
        l1, c1, l2, c2 = m["span"]
        offs = [0]
        for ln in lines:
            offs.append(offs[-1] + len(ln.encode("utf-8")))
        b = src.encode("utf-8")
        a, z = offs[l1 - 1] + c1, offs[l2 - 1] + c2  # ast offsets are in UTF-8 bytes
        b = b[:a] + m["new"].encode() + b[z:]
        new = b.decode("utf-8")
        ast.parse(new)
    else:
        a, z = m["span"]
        new = src[:a] + m["new"] + src[z:]
    open(path, "w", encoding="utf-8").write(new)
    return m


def run(src: str, work: str, suite: str, results: str, only: str | None) -> None:
    done = set()
    if os.path.exists(results):
        done = {json.loads(l)["id"] for l in open(results, encoding="utf-8") if l.strip()}
    for m in mutants(src):
        if m["id"] in done or (only and m["side"] != only):
            continue
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(src, work, ignore=shutil.ignore_patterns(".git", "node_modules"), symlinks=True)
        if os.path.isdir(os.path.join(src, "node_modules")):
            os.symlink(os.path.join(src, "node_modules"), os.path.join(work, "node_modules"))
        apply(work, m["id"])
        t0 = time.time()
        try:
            p = subprocess.run(["bash", suite, m["side"]], cwd=work, capture_output=True, text=True, timeout=2400)
            rc, log = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired as e:
            rc, log = 124, "KILLED_BY timeout\n" + (e.stdout or "" if isinstance(e.stdout, str) else "")
        by = next((l.split(None, 1)[1].strip() for l in log.splitlines() if l.startswith("KILLED_BY ")), "")
        row = {k: m[k] for k in ("id", "side", "file", "line", "kind", "code")}
        row.update(outcome="SURVIVED" if rc == 0 else "KILLED", suite=by, rc=rc, seconds=round(time.time() - t0))
        if rc != 0:
            row["first_fail"] = next((l[:300] for l in log.splitlines() if l.startswith("FAIL")), log.strip().splitlines()[-1][:300] if log.strip() else "")
        with open(results, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(json.dumps(row, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "list":
        for m in mutants(here):
            print(json.dumps({k: m[k] for k in ("id", "kind", "line", "code")}, ensure_ascii=False))
    elif cmd == "apply":
        print(json.dumps(apply(sys.argv[2], sys.argv[3])["id"]))
    elif cmd == "run":
        only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
        run(*sys.argv[2:6], only)
    else:
        print(__doc__)
        sys.exit(64)
