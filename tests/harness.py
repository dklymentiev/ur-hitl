"""Shared harness for tests/hostile.py and tests/relay.py.

The service runs in this process (its WSGI application is called directly), the caller library is
the shipped caller/hitl.py with only its transport replaced, and the recipient's devices are simulated
with real keys and real WebAuthn-shaped assertions. Between the caller and the service sits a hook that
rewrites what the service answers: the lying service of the specification's R10.
"""

import contextlib
import importlib.util
import io
import json
import os
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TMP = tempfile.mkdtemp(prefix="hitl-hostile-")
ORIGIN = "https://hitl.test"
os.environ.update(HITL_DB=os.path.join(TMP, "hitl.sqlite"), HITL_ORIGIN=ORIGIN, HITL_URL=ORIGIN,
                  HITL_STATE=os.path.join(TMP, "caller"))
sys.path.insert(0, os.path.join(ROOT, "server"))

import nacl.bindings as sodium  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402

from hitl import lib  # noqa: E402
from hitl.app import application  # noqa: E402


def load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The caller is a file called hitl.py and the server a package called hitl: load the caller by path.
caller = load("hitl_caller", "caller/hitl.py")
admin_cli = load("hitl_admin", "server/bin/admin.py")
verifier = load("hitl_verify", "tools/verify_deployment.py")
b64u, unb64u, sha256, jcs_bytes = caller.b64u, caller.unb64u, caller.sha256, caller.jcs_bytes

failures = 0  # read it as harness.failures: an imported int would not move


def check(name: str, ok: bool, detail: object = "") -> None:
    global failures
    print(f"{'PASS' if ok else 'FAIL'}  {name}{'  ' + str(detail)[:300] if detail != '' and not ok else ''}")
    if not ok:
        failures += 1


# ---------------------------------------------------------------- the service, in process

class Body(io.BytesIO):
    """A request body that remembers whether the service read it."""
    touched = False

    def read(self, *a):
        self.touched = True
        return super().read(*a)


def wsgi(method: str, path: str, data: bytes = b"", headers: dict | None = None, length: str | None = None) -> tuple[int, bytes, dict, Body]:
    path, _, query = path.partition("?")
    body = Body(data)
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, "wsgi.input": body,
               "CONTENT_LENGTH": str(len(data)) if length is None else length, "CONTENT_TYPE": "application/json"}
    for k, v in (headers or {}).items():
        environ["HTTP_" + k.upper().replace("-", "_")] = v
    got = {}

    def start(status, response_headers):
        got["status"] = int(status.split()[0])
        got["headers"] = dict(response_headers)

    out = b"".join(application(environ, start))
    return got["status"], out, got["headers"], body


def call(method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    """A request as a browser or any other client would make it, with nothing in between."""
    status, raw, _, _ = wsgi(method, path, json.dumps(body).encode() if body is not None else b"", headers)
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, {}


LIE = None  # (method, path, status, reply) -> (status, reply): the lying service, as the caller sees it


def transport(req, timeout):
    data = req.data.read() if hasattr(req.data, "read") else (req.data or b"")
    path = req.full_url[len(ORIGIN):]
    status, raw, _, _ = wsgi(req.get_method(), path, data, dict(req.header_items()))
    if LIE is not None:
        try:
            reply = json.loads(raw)
        except ValueError:
            reply = {}
        status, reply = LIE(req.get_method(), path, status, reply)
        raw = json.dumps(reply).encode()
    return status, raw


caller._send = transport


@contextlib.contextmanager
def lying(fn):
    global LIE
    LIE = fn
    try:
        yield
    finally:
        LIE = None


def run(*args: str) -> dict:
    """One command of the caller library, as its command line runs it."""
    out = io.StringIO()
    stdin, sys.stdin = sys.stdin, io.StringIO("y\n")  # not a terminal, and a "y" for any prompt that would read one
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            caller.main(["hitl.py", *args])
    finally:
        sys.stdin = stdin
    return json.loads(out.getvalue().strip().splitlines()[-1])


def admin(*args: str) -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        admin_cli.main(list(args))
    return out.getvalue().strip()


class Clock:
    """The time module as the caller library sees it, moved by an offset."""

    def __init__(self, offset: int):
        self.offset = offset

    def time(self):
        return time.time() + self.offset

    def gmtime(self, t=None):
        return time.gmtime(self.time() if t is None else t)

    def __getattr__(self, name):
        return getattr(time, name)


@contextlib.contextmanager
def caller_clock(offset: int):
    caller.time = Clock(offset)
    try:
        yield
    finally:
        caller.time = time


# ---------------------------------------------------------------- simulated devices

RP_ID = "hitl.test"


def now(offset: int = 0) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset))


class Device:
    def __init__(self, label: str, rsa_bits: int = 0):
        self.key = rsa.generate_private_key(65537, rsa_bits) if rsa_bits else ec.generate_private_key(ec.SECP256R1())
        self.alg = -257 if rsa_bits else -7
        self.id = b64u(os.urandom(16))
        self.label = label
        self.spki = b64u(self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo))

    def cred(self) -> dict:
        return {"id": self.id, "spki": self.spki, "alg": self.alg, "label": self.label}

    def assertion(self, challenge: bytes, origin: str = ORIGIN, flags: int = 0x05, kind: str = "webauthn.get") -> dict:
        cdj = json.dumps({"type": kind, "challenge": b64u(challenge), "origin": origin, "crossOrigin": False}).encode()
        ad = sha256(RP_ID.encode()) + bytes([flags]) + b"\x00\x00\x00\x01"
        if self.alg == -7:
            sig = self.key.sign(ad + sha256(cdj), ec.ECDSA(hashes.SHA256()))
        else:
            from cryptography.hazmat.primitives.asymmetric import padding
            sig = self.key.sign(ad + sha256(cdj), padding.PKCS1v15(), hashes.SHA256())
        return {"credential_id": self.id, "client_data_json": b64u(cdj), "authenticator_data": b64u(ad), "signature": b64u(sig)}


class Session:
    """A device session: a key the device delegated to, as the page makes one at unlock."""

    def __init__(self, recipient_id: str, device: Device, issued: int = 0, hours: int = 12):
        self.key = SigningKey.generate()
        self.delegation = {"version": 1, "type": "hitl.session", "recipient_id": recipient_id,
                           "session_pubkey": b64u(bytes(self.key.verify_key)),
                           "issued_at": now(issued), "expires_at": now(issued + hours * 3600)}
        self.assertion = device.assertion(sha256(jcs_bytes(self.delegation)))

    def proof(self, record: dict) -> dict:
        return {"delegation": self.delegation, "assertion": self.assertion,
                "signature": b64u(self.key.sign(jcs_bytes(record)).signature)}


class Recipient:
    """A person with devices, doing what the page does, in Python."""

    def __init__(self, id_: str):
        self.id = id_
        self.fresh()

    def fresh(self) -> None:
        self.pk, self.sk = sodium.crypto_box_keypair()
        self.devices: list[Device] = []
        self.chain: list[dict] = []

    def enrol(self, device: Device, signer: Device | None = None, mutate=None) -> tuple[int, dict]:
        token = admin("enrol-link", self.id, "Test Person").rsplit("/", 1)[1]
        _, info = call("GET", f"/api/v1/enroll/{token}")
        statement = {
            "type": "hitl.key-statement", "version": 2, "recipient_id": self.id, "epoch": info["epoch"],
            "seq": len(self.chain) + 1, "prev": caller.statement_hash(self.chain[-1]) if self.chain else "",
            "enc_pubkey": b64u(self.pk),
            "credentials": sorted([d.cred() for d in self.devices] + [device.cred()], key=lambda c: c["id"]),
            "issued_at": now(),
        }
        if mutate:
            mutate(statement)
        signer = signer or (self.devices[0] if self.devices else device)
        a = signer.assertion(sha256(jcs_bytes(statement)))
        status, res = call("POST", f"/api/v1/enroll/{token}", {
            "credential_id": device.id, "spki": device.spki, "alg": device.alg, "prf_salt": b64u(os.urandom(32)),
            "wrapped_key": b64u(os.urandom(120)), "wrap_nonce": b64u(os.urandom(24)), "enc_pubkey": b64u(self.pk),
            "statement": statement, "statement_assertion": a})
        if status == 200:
            self.devices.append(device)
            self.chain.append(statement)
        return status, res

    def fingerprint(self) -> str:
        return caller.key_fingerprint(self.chain[-1])

    def record(self, request_id: str, answer: dict, seal_to: bytes | None = None, padded: bytes | None = None,
               signed_offset: int = 0) -> dict:
        _, req = call("GET", f"/api/v1/requests/{request_id}")
        manifest = sodium.crypto_box_seal_open(unb64u(req["config_ct"]), self.pk, self.sk)
        payload = sodium.crypto_box_seal_open(unb64u(req["payload_ct"]), self.pk, self.sk)
        facts = json.loads(manifest)["request"]
        if padded is None:
            padded = sodium.sodium_pad(jcs_bytes(answer), 4096)
        record = {
            "type": "hitl.response", "version": 2, "request_id": facts["request_id"],
            "creation_hash": b64u(sha256(jcs_bytes(req["creation_body"]))),
            "config_hash": b64u(sha256(manifest)), "payload_hash": b64u(sha256(payload)),
            "answer_ct": b64u(sodium.crypto_box_seal(padded, seal_to or unb64u(facts["answer_pubkey"]))),
            "signed_at": now(signed_offset),
        }
        if facts["policy"]["review"]:
            record["answer_self_ct"] = b64u(sodium.crypto_box_seal(padded, self.pk))
        return record

    def answer(self, request_id: str, answer: dict, device: Device | None = None, session: Session | None = None,
               **kw) -> tuple[int, dict]:
        record = self.record(request_id, answer, **kw)
        return self.submit(request_id, record, device, session)

    def submit(self, request_id: str, record: dict, device: Device | None = None, session: Session | None = None) -> tuple[int, dict]:
        if session is not None:
            message = {"record": record, "session": session.proof(record)}
        else:
            message = {"record": record, "assertion": (device or self.devices[0]).assertion(sha256(jcs_bytes(record)))}
        return call("POST", f"/api/v1/requests/{request_id}/response", message)


def plant(request_id: str, record: dict, proof: dict) -> None:
    """Puts a response into the service's storage without any of its checks: what a hostile service
    can present to a caller is whatever it likes."""
    lib.q("UPDATE requests SET response_record = ?, response_assertion = ?, signed_at = ? WHERE id = ?",
          (lib.jcs(record), json.dumps(proof), lib.now(), request_id))


def state(rel: str) -> dict:
    with open(os.path.join(os.environ["HITL_STATE"], rel), encoding="utf-8") as f:
        return json.load(f)


