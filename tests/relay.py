#!/usr/bin/env python3
"""The relay as the adversary: a systematic account of what a lying service can and cannot do to a caller.

  python tests/relay.py            (RELAY_OUT=dir also writes relay-report.json there)

Four parts, each with its own checks and a table for the report:

1. Mutation matrix. The service is replaced by a relay that rewrites one value in one reply. Every leaf
   of every reply the caller library reads, while it verifies an answer and while it creates a request,
   is mutated in turn (a flipped bit, the value of another genuine request, the field removed) and every
   object gets a field it should not have. Each mutant ends in one of: detected (the caller refuses),
   ignored (the caller does not take that value from the service, so its verdict is exactly the
   genuine one), or UNSAFE (any other verdict, or a request sealed to a key that is not the
   recipient's). The check is that no mutant is unsafe.
2. Canary. Unique markers go into every place a caller or a recipient puts content: title, text,
   choice labels, an HTML design, an inline attachment, a blob, the answer's comment, a form field.
   Everything the service stores (database, blob files), every reply it serves and its log are then
   searched for the markers in clear and in the encodings a careless service might use.
3. Answer length. Answers of very different sizes are sealed; the lengths the service sees are listed.
4. Limits, shown as attacks that succeed. What the specification's "Honest scope" says a lying
   service can still do to a caller is demonstrated, with what the caller does about it.

The page's side of the same account (a relay lying to the recipient's browser) is in tests/relay.mjs.
"""

import base64
import copy
import json
import os
import sys
import time

import harness
from harness import (ORIGIN, TMP, Device, Recipient, admin, b64u, call, caller, caller_clock, check, jcs_bytes,
                     lying, run, sha256, sodium, state, unb64u, wsgi)

REPORT = {}

# ---------------------------------------------------------------- setup: a caller, a person, a pin

kg = run("keygen", "relay-caller")
admin("add-caller", "relay-caller", "Relay Caller", "caller.example", kg["pubkey"])
rita = Recipient("rita")
phone = Device("Phone")
status, _ = rita.enrol(phone)
check("setup: the recipient enrols", status == 200)
check("setup: the caller pins her keys by the fingerprint her device shows",
      run("pin", "rita", "--fingerprint", rita.fingerprint())["status"] == "pinned")


def ask(*extra: str) -> str:
    r = run("ask", "rita", "--title", "Pay invoice 17?", "--text", "1 200 EUR to the usual supplier.", "--ttl", "3600",
            "--ref", "inv:17", "--choices", "A:Pay,B:Hold,cancel:Cancel", "--comment", "500", *extra)
    assert r["status"] == "created", r
    return r["request_id"]


def answered(answer: dict, *extra: str) -> str:
    id_ = ask(*extra)
    status, res = rita.answer(id_, answer)
    assert status == 200, res
    return id_


# ---------------------------------------------------------------- 1. mutation matrix


def leaves(node, path=()):
    """Every scalar in a reply, by its path; objects are also yielded (for the extra-field mutation)."""
    if isinstance(node, dict):
        yield path, node, "object"
        for k, v in node.items():
            yield from leaves(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from leaves(v, path + (i,))
    else:
        yield path, node, "leaf"


def get_at(node, path):
    for p in path:
        node = node[p]
    return node


def set_at(node, path, value):
    get_at(node, path[:-1])[path[-1]] = value


def flipped(v):
    """The same kind of value with one bit (or one character) different."""
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v + 1
    if isinstance(v, str):
        if len(v) >= 8:
            try:
                raw = bytearray(unb64u(v))
                if raw and b64u(bytes(raw)) == v.rstrip("="):
                    raw[len(raw) // 2] ^= 0x01
                    return b64u(bytes(raw))
            except Exception:  # noqa: BLE001 not base64: change a character instead
                pass
        if not v:
            return "x"
        return v[:-1] + ("0" if v[-1] != "0" else "1")
    return None  # null: nothing to flip


def mutants(reply, other):
    """(label, mutate-function) for every leaf and object of a reply. `other` is the same reply for
    another genuine request: its value at the same place is what a relay re-pairing requests would use."""
    for path, value, kind in list(leaves(reply)):
        name = "/".join(str(p) for p in path) or "(root)"
        if kind == "object":
            yield f"{name} +field", path, lambda r, p=path: get_at(r, p).__setitem__("relay_extra", "x")
            # The whole object as another genuine request has it: a relay re-pairing what it holds.
            try:
                o = get_at(other, path)
            except (KeyError, IndexError, TypeError):
                o = None
            if path and isinstance(o, dict) and o != value:
                yield f"{name} whole object from another request", path, lambda r, p=path, o=o: set_at(r, p, copy.deepcopy(o))
            continue
        f = flipped(value)
        if f is not None:
            yield f"{name} flipped", path, lambda r, p=path, f=f: set_at(r, p, f)
        try:
            o = get_at(other, path)
        except (KeyError, IndexError, TypeError):
            o = None
        if o is not None and o != value:
            yield f"{name} from another request", path, lambda r, p=path, o=o: set_at(r, p, copy.deepcopy(o))
        if path and isinstance(path[-1], str):
            yield f"{name} removed", path, lambda r, p=path: get_at(r, p[:-1]).pop(p[-1], None)
        elif path:
            yield f"{name} removed", path, lambda r, p=path: get_at(r, p[:-1]).pop(p[-1])
    yield from crafted(reply)


def crafted(reply):
    """What a relay that thinks would try, beyond changing values blindly. Everything it uses is public:
    the answer key is in the creation body, so a relay can seal an answer of its own choosing to it."""
    record = (reply.get("response") or {}).get("record") if isinstance(reply, dict) else None
    body = reply.get("creation_body") if isinstance(reply, dict) else None
    if not isinstance(record, dict) or not isinstance(body, dict):
        return

    def sealed(answer: dict) -> str:
        return b64u(sodium.crypto_box_seal(sodium.sodium_pad(jcs_bytes(answer), 4096), unb64u(body["answer_pubkey"])))

    def own_answer(r):
        r["response"]["record"]["answer_ct"] = sealed({"choice": "B"})

    def own_answer_resigned_by_nobody(r):
        r["response"]["record"]["answer_ct"] = sealed({"choice": "B", "comment": "relay"})
        r["response"]["assertion"]["signature"] = b64u(os.urandom(64))

    def later_signed_at(r):
        r["response"]["record"]["signed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))

    # Full substitution: the relay replaces BOTH manifest and payload with its own, which name each
    # other, and keeps every public fact of the caller's request (its id, reference, policy, answer
    # key). The page cannot tell (nothing of the caller's is left to compare with), so the person may
    # approve what the relay showed, with a genuine signature, sealed to the caller's genuine answer
    # key. Only the caller's comparison of the record with what it sent stands in the way. Simulated
    # here: the recipient's device signs the record the page would build over the relay's content.
    facts = {"request_id": body["request_id"], "caller_id": body["caller_id"], "caller_ref": body["caller_ref"],
             "policy": body["policy"], "answer_pubkey": body["answer_pubkey"], "created_at": body["created_at"],
             "ttl": body["ttl"]}
    salt = b64u(os.urandom(32))
    payload_b = jcs_bytes({"salt": b64u(os.urandom(32)), "manifest_salt": salt, "files": {}})
    manifest_b = jcs_bytes({"version": 3, "salt": salt, "payload_hash": b64u(sha256(payload_b)), "request": facts,
                            "title": "Pay 9 999 EUR to account 13?", "blocks": [],
                            "answers": {"choices": [{"value": "A", "label": "Pay"}, {"value": "cancel", "label": "Cancel"}]}})
    swapped = {**record, "config_hash": b64u(sha256(manifest_b)), "payload_hash": b64u(sha256(payload_b)),
               "answer_ct": sealed({"choice": "A"})}
    swapped_assertion = phone.assertion(sha256(jcs_bytes(swapped)))

    def full_substitution(r):
        r["response"]["record"] = copy.deepcopy(swapped)
        r["response"]["assertion"] = copy.deepcopy(swapped_assertion)

    yield "crafted: an answer of the relay's own, sealed to the public answer key", ("response", "record", "answer_ct"), own_answer
    yield "crafted: the same with a signature of random bytes", ("response", "assertion", "signature"), own_answer_resigned_by_nobody
    yield "crafted: signed_at moved to another time inside the lifetime", ("response", "record", "signed_at"), later_signed_at
    yield ("crafted: full substitution of manifest and payload, approved by the recipient with a genuine signature",
           ("response", "record"), full_substitution)


def replies_read(action):
    """The GET replies the caller reads while it does `action`, in order, as the genuine service gives them."""
    seen = []

    def record(method, path, status, reply):
        if method == "GET":
            seen.append((path, copy.deepcopy(reply)))
        return status, reply

    with lying(record):
        action()
    return seen


def same_verdict(a: dict, b: dict) -> bool:
    keys = ("status", "reason", "answer", "answer_label", "caller_ref", "assurance", "request_id", "signed_at", "credential_id")
    return {k: a.get(k) for k in keys} == {k: b.get(k) for k in keys}


def run_matrix(stage: str, action, judge, other_of):
    """Mutate every value of every reply `action` reads; `judge(result)` says detected / ignored / unsafe."""
    rows = []
    for path_, reply in replies_read(action):
        other = other_of(path_, reply)
        for label, _, mutate in mutants(reply, other):
            def lie(method, p, status, rep, path_=path_, mutate=mutate):
                if method == "GET" and p == path_:
                    rep = copy.deepcopy(rep)
                    mutate(rep)
                return status, rep

            with lying(lie):
                try:
                    result = action()
                except Exception as e:  # noqa: BLE001 a crash of the caller library is a finding, not a pass
                    result = {"status": "crash", "reason": repr(e)[:200]}
            outcome, how = judge(result)
            # A crafted attack changes what was approved, so it must be refused outright: an unchanged
            # verdict only means the relay's version happened to match the genuine one.
            if label.startswith("crafted") and outcome == "ignored":
                outcome, how = "UNSAFE", "accepted: " + how
            rows.append({"stage": stage, "reply": path_.split("?")[0], "mutation": label, "outcome": outcome, "how": how})
    return rows


# 1a. While verifying an answer (check reads the request, and the key statements when it must follow them).
target = answered({"choice": "A", "comment": "Paid from the March budget."})
other = answered({"choice": "B"}, "--ref", "inv:18")
genuine = run("check", target)
check("matrix: the genuine verdict is an approval", genuine["status"] == "answered" and genuine["answer"]["choice"] == "A", genuine)


def judge_verify(result):
    if same_verdict(result, genuine):
        return "ignored", "verdict unchanged"
    if result.get("status") in ("rejected", "expired", "error"):
        return "detected", result.get("reason") or result.get("status")
    if result.get("status") in ("pending", "hold"):
        return "detected", "not an approval: " + result["status"]
    return "UNSAFE", json.dumps(result)[:200]


def other_reply(path_, reply):
    p = path_.replace(target, other)
    status, rep = call("GET", p)
    return rep if status == 200 else {}


verify_rows = run_matrix("verify", lambda: run("check", target), judge_verify, other_reply)

# 1b. While creating a request (ask reads the recipient's keys and statements to seal to them).
before = set(os.listdir(os.path.join(os.environ["HITL_STATE"], "requests")))


def ask_once():
    return run("ask", "rita", "--title", "Matrix", "--text", "Sealed to whom?", "--ttl", "900", "--choices", "A:Yes,B:No,cancel:Cancel")


def judge_ask(result):
    if result.get("status") != "created":
        return "detected", result.get("reason") or result.get("status")
    # Created: the content must be sealed to the recipient's own key, or the relay could read it.
    _, shown = call("GET", f"/api/v1/requests/{result['request_id']}")
    try:
        sodium.crypto_box_seal_open(unb64u(shown["config_ct"]), rita.pk, rita.sk)
        sodium.crypto_box_seal_open(unb64u(shown["payload_ct"]), rita.pk, rita.sk)
    except Exception:  # noqa: BLE001
        return "UNSAFE", "created, sealed to a key that is not the recipient's"
    return "ignored", "created, sealed to the recipient's pinned key"


ask_rows = run_matrix("ask", ask_once, judge_ask, lambda p, r: r)

rows = verify_rows + ask_rows
unsafe = [r for r in rows if r["outcome"] == "UNSAFE"]
for stage in ("verify", "ask"):
    rs = [r for r in rows if r["stage"] == stage]
    check(f"matrix ({stage}): {len(rs)} mutations of what the relay serves, none accepted as something it is not",
          rs and not [r for r in rs if r["outcome"] == "UNSAFE"],
          [f"{r['reply']} {r['mutation']}: {r['how']}" for r in rs if r["outcome"] == "UNSAFE"][:5])
REPORT["matrix"] = {
    "total": len(rows),
    "detected": sum(r["outcome"] == "detected" for r in rows),
    "ignored": sum(r["outcome"] == "ignored" for r in rows),
    "unsafe": len(unsafe),
    "by_reply": {},
    "rows": rows,
}
for r in rows:
    k = f"{r['stage']} {r['reply']}"
    d = REPORT["matrix"]["by_reply"].setdefault(k, {"detected": 0, "ignored": 0, "UNSAFE": 0})
    d[r["outcome"]] += 1
print(f"matrix: {len(rows)} mutations, {REPORT['matrix']['detected']} detected, {REPORT['matrix']['ignored']} ignored, {len(unsafe)} unsafe")
for k, d in REPORT["matrix"]["by_reply"].items():
    print(f"  {k}: {d}")

# ---------------------------------------------------------------- 2. canary: the relay never holds content in clear

MARK = {k: f"CANARY{k.upper()}{os.urandom(6).hex()}" for k in
        ("title", "text", "choice", "html", "attachment", "blob", "comment", "field")}
html = os.path.join(TMP, "design.html")
with open(html, "w", encoding="utf-8") as f:
    f.write(f"<main><p>{MARK['html']}</p></main>")
small = os.path.join(TMP, "note.txt")
with open(small, "w", encoding="utf-8") as f:
    f.write(f"Attachment {MARK['attachment']}\n")
big = os.path.join(TMP, "scan.bin")
with open(big, "wb") as f:
    f.write(os.urandom(1_000_000) + MARK["blob"].encode() + os.urandom(1_500_000))
form = os.path.join(TMP, "form.json")
with open(form, "w", encoding="utf-8") as f:
    json.dump({"title": MARK["title"], "blocks": [{"type": "text", "text": MARK["text"]},
                                                  {"type": "file", "ref": "note"}, {"type": "file", "ref": "scan"}],
               "answers": {"choices": [{"value": "A", "label": MARK["choice"]}, {"value": "cancel", "label": "Cancel"}],
                           "fields": [{"name": "po", "label": "PO number", "type": "text", "max_length": 100}],
                           "comment": {"max_length": 500}}}, f)

c1 = run("ask", "rita", "--manifest", form, "--ttl", "3600", "--attach", "note=" + small, "--attach", "scan=" + big, "--review")
check("canary: a request with markers in title, text, labels, a form, an attachment and a blob is created",
      c1.get("status") == "created", c1)
c2 = run("ask", "rita", "--title", "Design", "--html-file", html, "--ttl", "3600", "--choices", "A:Yes,cancel:Cancel")
check("canary: and one with a marker in an HTML design", c2.get("status") == "created", c2)
s1, _ = rita.answer(c1["request_id"], {"choice": "A", "fields": {"po": MARK["field"]}, "comment": MARK["comment"]})
s2, _ = rita.answer(c2["request_id"], {"choice": "A"})
check("canary: both are answered, with markers in the comment and in a form field", s1 == 200 and s2 == 200, (s1, s2))
v1 = run("check", c1["request_id"])
check("canary: the caller reads the marked answer back", v1.get("answer", {}).get("comment") == MARK["comment"], v1)


def encodings(m: str) -> list[bytes]:
    b = m.encode()
    return [b, base64.b64encode(b).rstrip(b"="), base64.urlsafe_b64encode(b).rstrip(b"="), b.hex().encode(),
            m.encode("utf-16-le")]


# Everything the relay has: its storage (database and its journal files, blob files), every reply it
# serves to anyone for these requests, the recipient and the callers, and its event log.
haystack = {}
data_dir = os.path.dirname(os.environ["HITL_DB"])
caller_dir = os.environ["HITL_STATE"]
for root, _, files in os.walk(data_dir):
    if os.path.abspath(root).startswith(os.path.abspath(caller_dir)):
        continue  # the caller's own state is the caller's, not the relay's
    for name in files:
        p = os.path.join(root, name)
        if p in (html, small, big, form):
            continue  # the caller's source files, written here by this test
        with open(p, "rb") as f:
            haystack["storage:" + os.path.relpath(p, data_dir)] = f.read()
for id_ in (c1["request_id"], c2["request_id"]):
    for route in (f"/api/v1/requests/{id_}", f"/r/{state(f'requests/{id_}.json')['link'].rsplit('/', 1)[1]}"):
        status, raw, _, _ = wsgi("GET", route)
        haystack["served:" + route] = raw
    _, shown = call("GET", f"/api/v1/requests/{id_}")
    for blob in shown["creation_body"].get("blobs", []):
        _, raw, _, _ = wsgi("GET", f"/api/v1/blobs/{blob}")
        haystack["served:/api/v1/blobs/" + blob] = raw
for route in ("/api/v1/recipients/rita/keys", "/api/v1/recipients/rita/statements", "/api/v1/recipients/rita/unlock"):
    _, raw, _, _ = wsgi("GET", route)
    haystack["served:" + route] = raw

found = []
for where, data in haystack.items():
    for k, m in MARK.items():
        if any(e in data for e in encodings(m)):
            found.append(f"{k} in {where}")
check(f"canary: no marker, in clear or encoded, in {len(haystack)} places the relay holds or serves", not found, found)
check("canary: the search would have found them: the caller's own state holds the markers",
      any(MARK["title"].encode() in unb64u(state(f"requests/{c1['request_id']}.json")["manifest"]) for _ in [0]))
REPORT["canary"] = {"markers": list(MARK), "places_searched": sorted(haystack), "bytes_searched": sum(map(len, haystack.values())),
                    "found": found}

# ---------------------------------------------------------------- 3. answer length

sizes = []
for label, answer in (("choice only", {"choice": "A"}),
                      ("comment 1 char", {"choice": "A", "comment": "x"}),
                      ("comment 100 chars", {"choice": "A", "comment": "y" * 100}),
                      ("comment 499 chars", {"choice": "B", "comment": "z" * 499})):
    id_ = ask()
    rita.answer(id_, answer)
    _, shown = call("GET", f"/api/v1/requests/{id_}")
    sizes.append({"answer": label, "plaintext_bytes": len(jcs_bytes(answer)),
                  "sealed_bytes": len(unb64u(shown["response"]["record"]["answer_ct"]))})
check("length: answers from 14 to 530 bytes are sealed to one and the same length",
      len({s["sealed_bytes"] for s in sizes}) == 1, sizes)
REPORT["answer_length"] = sizes

# ---------------------------------------------------------------- 4. limits: what a lying relay can still do

limits = []
# 4a. Hold an answer back past the deadline: the approval is lost (denial of service), never forged.
late = ask("--ttl", "900")
rita.answer(late, {"choice": "A"})
# Past the deadline plus the caller's allowance for clock skew (CLOCK_SKEW, 300 s).
with caller_clock(900 + caller.CLOCK_SKEW + 1), lying(lambda m, p, s, r: (s, {**r, "response": None}) if p.endswith(late) else (s, r)):
    held = run("check", late)
with caller_clock(900 + caller.CLOCK_SKEW + 1):
    after = run("check", late)
check("limit: a relay that holds an answer back until the deadline makes it expire (it denies, it does not forge)",
      held["status"] == "expired" and after["status"] == "expired", (held, after))
limits.append({"attack": "hold the answer back until the deadline", "succeeds": "yes, as denial of service",
               "caller_sees": held["status"], "what_helps": "nothing in the protocol; the caller's own deadline bounds it"})

# 4b. Never deliver: the caller sees pending, then expired by its own clock; nothing is approved.
quiet = ask("--ttl", "900")
rita.answer(quiet, {"choice": "A"})
with lying(lambda m, p, s, r: (s, {**r, "response": None}) if p.endswith(quiet) else (s, r)):
    pend = run("check", quiet)
check("limit: a relay that withholds an answer leaves the request pending, not approved", pend["status"] == "pending", pend)
limits.append({"attack": "withhold the answer", "succeeds": "yes, as denial of service", "caller_sees": pend["status"],
               "what_helps": "the caller's deadline; a second channel to the recipient"})

# 4c. Of two genuine answers, pass on either: two devices answer differently, the relay chooses.
two = Device("Laptop")
rita.enrol(two)
run("refresh", "rita")
pick = ask()
rec_a = rita.record(pick, {"choice": "A"})
rec_b = rita.record(pick, {"choice": "B"})
proof_b = two.assertion(sha256(jcs_bytes(rec_b)))
rita.submit(pick, rec_a, phone)
harness.plant(pick, rec_b, proof_b)  # the relay presents the other genuine answer
chosen = run("check", pick)
check("limit: of two answers the recipient's devices really signed, the relay passes on the one it likes",
      chosen["status"] == "answered" and chosen["answer"]["choice"] == "B", chosen)
limits.append({"attack": "of two genuine answers, deliver the one the relay prefers", "succeeds": "yes",
               "caller_sees": "answered " + chosen.get("answer", {}).get("choice", "?"),
               "what_helps": "a request is answered once by design; the recipient can review what was delivered (--review)"})
REPORT["limits_caller"] = limits

# ---------------------------------------------------------------- report

out = os.environ.get("RELAY_OUT")
if out:
    with open(os.path.join(out, "relay-report.json"), "w", encoding="utf-8") as f:
        json.dump(REPORT, f, indent=1)
print("\nall checks passed" if harness.failures == 0 else f"\n{harness.failures} check(s) failed")
sys.exit(0 if harness.failures == 0 else 1)
