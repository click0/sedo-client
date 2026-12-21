"""
Fuzz `--check` against the real run: does the report tell the truth?

Each example is a machine: which modules, tools and keys are installed and of
which bitness, PyKCS11 or not, an agent or not, zero to two tokens, each in its
own slot with its own PIN, mechanisms and certificates, and one key profile.
sedo/check.py reports on it, then SEDOClient does what the daily run does on
the same machine: picks the backend, logs in, reads the certificate, signs.

- no ✗ in the report: the run works, with the backend the report named;
- no ✗ and no !: the PIN reaches its own token and no other (every token has a
  different PIN, a wrong one is a spent attempt);
- the run works: the report has no ✗ (a false alarm sends the operator looking
  for a fault that is not there);
- --check itself never raises, never logs in, and always says where the PIN
  comes from, without the PIN.

Before 0.39 --check said OK about machines where the run then failed: backend
opensc without a module in the profile, a slot with opensc, no Key-6.dat, a pinned
mechanism the token does not have. tests/test_review_findings.py holds them.
"""
import logging
import os
import re
import struct
import subprocess
import sys
import types
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))
from common import PIN, TMP, exc_chain_text, finding, main, tb_key, trap_logs  # noqa: E402
from strategies import SET, mostly  # noqa: E402
from hypothesis import given, settings, strategies as st  # noqa: E402

import sedo.check as chk  # noqa: E402
import sedo.client as sc  # noqa: E402
import sedo.config as cfg  # noqa: E402
import sedo.iit_client as iit  # noqa: E402
import sedo.mechanism_ids as mids  # noqa: E402
import sedo.opensc_signer as osig  # noqa: E402
import sedo.pkcs11_signer as psig  # noqa: E402
import sedo.virtual_signer as vsig  # noqa: E402

trap_logs()
SIGN = 0x800
CERT, KEY = 0x1, 0x3


def _pe(bits) -> bytes:
    """The start of a PE file of that bitness; no PE at all for None."""
    if bits is None:
        return b"\x7fELF"
    return (b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40)
            + b"PE\0\0" + struct.pack("<H", 0x014C if bits == 32 else 0x8664) + bytes(20))


def _file(name: str, bits) -> str:
    path = TMP / name
    if not path.exists():
        path.write_bytes(_pe(bits))
    return str(path)


HW = {b: _file(f"hw{b}.dll", b) for b in (None, 32, 64)}
TOOLS = {(b, new): _file(f"tool{b}{new}", b) for b in (None, 32, 64) for new in (False, True)}
for (_b, _new), _path in TOOLS.items():
    if _new:                              # OpenSC 0.15+: reads the PIN from the environment
        with open(_path, "ab") as _fh:
            _fh.write(b"\0env:\0")
KEYFILE = _file("Key-6.dat", None)
MISSING = str(TMP / "not-there.dll")


class Machine:
    """What the client can touch, and what it did: logins per slot, PINs sent."""

    def __init__(self, w):
        self.w = w
        self.tokens = {t["slot"]: t for t in w["tokens"]}
        self.logins = []                       # (slot, the PIN was right)

    def _login(self, slot, pin) -> bool:
        ok = pin == self.tokens[slot]["pin"]
        self.logins.append((slot, ok))
        return ok

    # ── pkcs11-tool ──
    def run(self, cmd, **kw):
        tool, args = cmd[0], cmd[1:]
        opt = {args[i]: args[i + 1] for i in range(len(args) - 1) if args[i].startswith("--")}

        def out(text="", code=0, err=""):
            return subprocess.CompletedProcess(cmd, code, text.encode(), err.encode())
        tb, mb = chk.pe_bitness(tool), chk.pe_bitness(opt["--module"])
        if tb and mb and tb != mb:
            return out(code=1, err="sc_dlopen failed")
        if "--list-slots" in args:
            text = "Available slots:\n" + "".join(
                f"Slot {i} (0x{s:x}): reader {i}\n  token label        : T{s}\n" for i, s in enumerate(self.tokens))
            return out(text + "Slot 9 (0x63): empty reader\n  (empty)\n")
        slot = int(opt["--slot"]) if "--slot" in opt else next(iter(self.tokens), None)
        if slot not in self.tokens:
            return out(code=1, err="No slot with a token was found.")
        token = self.tokens[slot]
        if "--list-mechanisms" in args:
            return out("Supported mechanisms:\n  SHA-1, digest\n"
                       + "".join(f"  mechtype-0x{m:X}, sign, verify\n" for m in token["mechs"]))
        logged = "--login" in args
        if logged:
            # Like the real ones: 0.15 and later read env:NAME, an older tool
            # takes the same five letters and the name for the PIN.
            pin = opt["--pin"]
            with open(tool, "rb") as fh:
                new = b"env:\0" in fh.read()
            if new and pin == PIN:
                finding("the PIN is on the command line of a tool that can do without it", self.w)
            if new and pin.startswith("env:"):
                pin = kw["env"].get(pin[4:])
        if logged and not self._login(slot, pin):
            return out(code=1, err="C_Login failed: rv = CKR_PIN_INCORRECT (0xa0)")
        if "--list-objects" in args:
            text = "".join(f"Certificate Object; type = X.509 cert\n  ID:         {c}\n" for c in token["certs"])
            if logged:
                text += "".join(f"Private Key Object; EC\n  ID:         {c}\n  Usage:      sign\n" for c in token["certs"])
            return out(text)
        if opt["--id"] not in token["certs"]:
            return out(code=1, err="object not found")
        if "--sign" in args and int(opt["--mechanism"], 16) not in token["mechs"]:
            return out(code=1, err="CKR_MECHANISM_INVALID")
        with open(opt["--output-file"], "wb") as fh:
            fh.write(b"\x30\x82" + bytes(62))
        return out()

    # ── PyKCS11 ──
    def pykcs11(self):
        machine, mod = self, types.ModuleType("PyKCS11")
        mod.CKF_SIGN, mod.CKF_VERIFY, mod.CKF_RW_SESSION, mod.CKF_SERIAL_SESSION = SIGN, 0x2000, 2, 4
        mod.CKA_CLASS, mod.CKA_VALUE, mod.CKA_ID = 0x0, 0x11, 0x102
        mod.CKO_CERTIFICATE, mod.CKO_PRIVATE_KEY = CERT, KEY
        mod.CKM = {}

        class PyKCS11Error(Exception):
            pass

        def name(m):
            n = f"CKM_VENDOR_DEFINED_0x{m - 0x80000000:X}" if m >= 0x80000000 else f"CKM_UNKNOWN_0x{m:X}"
            mod.CKM[n], mod.CKM[m] = m, n
            return n

        class Session:
            def __init__(self, slot):
                self.slot, self.token = slot, machine.tokens[slot]

            def login(self, pin):
                if not machine._login(self.slot, pin):
                    raise PyKCS11Error("CKR_PIN_INCORRECT (0x000000A0)")

            def logout(self): pass
            def closeSession(self): pass

            def findObjects(self, template):
                return [(dict(template)[0x0], c) for c in self.token["certs"]]

            def getAttributeValue(self, obj, attrs):
                return [list(bytes.fromhex(obj[1])) if a == mod.CKA_ID else [0x30, 0x82] for a in attrs]

            def sign(self, key, data, mech):
                if mech.mechType not in self.token["mechs"]:
                    raise PyKCS11Error("CKR_MECHANISM_INVALID (0x00000070)")
                return [1] * 64

        class Lib:
            def load(self, path):
                bits = chk.pe_bitness(path)
                if bits and bits != chk.python_bitness():
                    raise PyKCS11Error("Load (not a valid Win32 application)")

            def unload(self): pass
            def getInfo(self): return types.SimpleNamespace(libraryDescription="L", libraryVersion=(1, 0), manufacturerID="M")
            def getSlotList(self, tokenPresent=False): return list(machine.tokens)
            def getMechanismList(self, slot): return [name(m) for m in machine._slot(slot)["mechs"]]
            def getMechanismInfo(self, slot, mech): return types.SimpleNamespace(flags=SIGN, ulMinKeySize=1, ulMaxKeySize=2)

            def getTokenInfo(self, slot):
                machine._slot(slot)
                return types.SimpleNamespace(label="T", model="m", manufacturerID="M", serialNumber="1", firmwareVersion=(1, 0))

            def openSession(self, slot, flags):
                machine._slot(slot)
                return Session(slot)

        self.error = PyKCS11Error
        mod.PyKCS11Error, mod.PyKCS11Lib = PyKCS11Error, Lib
        mod.Mechanism = lambda m, p=None: types.SimpleNamespace(mechType=m)
        return mod

    def _slot(self, slot):
        if slot not in self.tokens:
            raise self.error("CKR_SLOT_ID_INVALID (0x00000003)")
        return self.tokens[slot]


class Agent:
    """IITClient of a running agent with one device (it always takes the PIN)."""
    tls_fallback, session = None, types.SimpleNamespace(verify=True)
    host, port = "127.0.0.1", 8081

    def __init__(self, *a, **k): pass
    def get_version(self): return "1.3"
    def initialize(self): pass
    def finalize(self): pass
    def close(self): pass
    def enum_key_media_devices(self): return [{"devIndex": 0}]
    def read_private_key(self, device, pin): pass
    def enum_own_certificates(self): return [{}, {}]
    def get_own_certificate(self, i): return {"data": "3082"}
    def sign_data(self, data): return b"\x30\x82"


# ── machines ──────────────────────────────────────────────────────────────────
mechs = mostly(st.just([0x80420031, 0x80420032, 0x80420014]),
               st.lists(st.sampled_from([0x80420031, 0x80420032, 0x80420014, 0x80420015, 0x352, 0x80420021]),
                        max_size=3, unique=True), odds=4)
cert_ids = mostly(st.just(["01"]), st.lists(st.sampled_from(["01", "02", "0a2b"]), max_size=2, unique=True), odds=4)
bits = st.sampled_from([None, 32, 64])


@st.composite
def worlds(draw):
    slots = draw(mostly(st.just([0]), st.lists(st.integers(0, 3), max_size=2, unique=True), odds=2))
    return {
        "tokens": [{"slot": s, "pin": PIN if i == 0 else f"other{i}", "mechs": draw(mechs), "certs": draw(cert_ids)}
                   for i, s in enumerate(slots)],
        "mine": draw(st.integers(0, 1)),            # which token the PIN belongs to
        "tool": draw(mostly(bits, st.just("none"), odds=3)),
        "env_pin": draw(st.booleans()),             # the tool is new enough for --pin env:NAME
        "found": draw(mostly(bits, st.just("none"), odds=3)),       # what module auto-discovery finds
        "pykcs11": draw(mostly(st.just(True), st.just(False), odds=2)),
        "agent": draw(st.booleans()),
        "key": draw(mostly(st.just(True), st.just(False), odds=3)),
    }


profiles = st.fixed_dictionaries({
    "backend": st.sampled_from(["auto", "opensc", "opensc", "pkcs11", "virtual", "iit_agent"]),
    "module": st.sampled_from(["none", "none", "missing", None, 32, 64]),
    "slot": mostly(st.none(), st.integers(0, 3), odds=2),
    "cert_id": mostly(st.none(), st.sampled_from(["01", "02"]), odds=2),
    "mechanism": mostly(st.none(), st.sampled_from(["0x80420031", "0x80420032", "0x80420021", "0x352"]), odds=3),
    "key_file": mostly(st.none(), st.sampled_from([KEYFILE, MISSING]), odds=2),
})


def _profile(p, w):
    prof = cfg.KeyProfile("k", backend=p["backend"], cert_id=p["cert_id"], mechanism=p["mechanism"],
                          slot=p["slot"], key_file=p["key_file"])
    if p["module"] != "none":
        prof.module = MISSING if p["module"] == "missing" else HW[p["module"]]
    return prof


@settings(**SET)
@given(worlds(), profiles)
def fuzz_check_tells_the_truth(w, p):
    # The PIN of the profile is that of the token it means: the slot when there
    # is one, otherwise one of the tokens present.
    if len(w["tokens"]) == 2 and w["mine"] == 1:
        w["tokens"][0]["pin"], w["tokens"][1]["pin"] = w["tokens"][1]["pin"], w["tokens"][0]["pin"]
    config = cfg.default_config()
    config.keys = {"k": _profile(p, w)}
    config.roles = {"auth": "k", "sign": "k"}
    machine = Machine(w)
    mod = machine.pykcs11()
    found = [] if w["found"] == "none" else [HW[w["found"]]]

    def find_tool(cls=None):
        if w["tool"] == "none":
            raise osig.OpenSCNotFound("pkcs11-tool not found")
        return TOOLS[w["tool"], w["env_pin"]]

    import importlib.util
    real_spec = importlib.util.find_spec
    patches = [
        patch.dict(sys.modules, {"PyKCS11": mod if w["pykcs11"] else None}),
        patch.object(importlib.util, "find_spec",
                     lambda name, *a: (w["pykcs11"] or None) if name == "PyKCS11" else real_spec(name, *a)),
        patch.object(osig.OpenSCSigner, "_find_tool", classmethod(find_tool)),
        patch.object(osig.subprocess, "run", machine.run),
        patch.object(psig.PKCS11Signer, "DEFAULT_MODULE_PATHS", found),
        patch.object(vsig.VirtualSigner, "DEFAULT_VIRTUAL_PATHS", found),
        patch.object(sc, "KEY_FILE_SEARCH_PATHS", [TMP / "Key-6.dat"] if w["key"] else []),
        patch.object(iit, "discover_agent", lambda: ("127.0.0.1", 8081, False) if w["agent"] else None),
        patch.object(iit, "IITClient", type("IITClient", (Agent,), {
            "auto_discover": classmethod(lambda cls, **k: cls() if w["agent"] else _no_agent())})),
        patch.dict(os.environ, {"SEDO_PIN": PIN}),
    ]
    for x in patches:
        x.start()
    try:
        _compare(config, machine, w, p)
    finally:
        for x in reversed(patches):
            x.stop()


def _no_agent():
    raise iit.IITAgentNotFound("no agent")


def _compare(config, machine, w, p):
    try:
        rep = chk.run_checks(config)
    except Exception as e:
        finding("--check raises " + tb_key(e), (w, p), e)
        return
    text = rep.render()
    if machine.logins:
        finding("--check logs in to the token", (w, p), machine.logins)
        machine.logins.clear()
    if PIN in text:
        finding("--check prints the PIN", (w, p))
    if "PIN: " not in text:
        finding("--check does not say where the PIN comes from", (w, p), text)
    if "впала" in text:
        finding("--check: a part of the check crashed: " + re.sub(r"0x\w+|\d+", "N", text.split("впала", 1)[1][:70]), (w, p), text)
    # The note about an old pkcs11-tool is not about anything that can fail.
    levels = {level for level, line in rep.lines if "видно в списку процесів" not in line}
    m = re.search(r"буде використано (\w+)", text)
    announced = m.group(1) if m else p["backend"]

    # The run: what sedo-client does from here to the first request.
    used = error = None
    try:
        with sc.SEDOClient(sedo_url="https://sedo.mod.gov.ua", config=config) as sedo:
            used = {"OpenSCSigner": "opensc", "PKCS11Signer": "pkcs11", "VirtualSigner": "virtual",
                    "IITAgentAdapter": "iit_agent"}[type(sedo.signer).__name__]
            sedo.login("auth", PIN)
            sedo.signer.get_certificate()
            sedo.sign_document(b"data")
    except Exception as e:
        error = e
        if PIN in exc_chain_text(e):
            finding("run: the PIN is in the exception", (w, p), tb_key(e))

    # Which token the PIN means is known only to the operator; without a slot
    # and with two tokens the report must have warned.
    wrong = [slot for slot, right in machine.logins if not right]
    slot_is_mine = p["slot"] is None or machine.tokens.get(p["slot"], {}).get("pin") == PIN
    if not slot_is_mine:
        return                                      # the operator named the other token
    # Two ✗/! that are right although the run says otherwise: certificates the
    # token shows only after a login (the report says so), and a module named in
    # the profile that cannot be used, which "auto" steps over to the agent.
    unseen = "сертифікатів у публічній частині токена не видно" in text
    stepped_over = p["backend"] == "auto" and p["module"] != "none" and used == "iit_agent"
    if chk.FAIL not in levels and error is not None and not unseen and not (wrong and chk.WARN in levels):
        finding(f"--check has no ✗, the run fails: {announced}: "
                + re.sub(r"0x\w+|\d+|/\S+", "N", f"{type(error).__name__}: {error}")[:90], (w, p), text)
    if chk.FAIL not in levels and used and used != announced:
        finding(f"--check announces {announced}, the run uses {used}", (w, p), text)
    if chk.FAIL not in levels and wrong and "PIN піде на перший" not in text:
        finding("the PIN goes to another token and --check did not warn", (w, p), text)
    if error is None and chk.FAIL in levels and not stepped_over:
        why = next(t for level, t in rep.lines if level == chk.FAIL)
        finding("false alarm: the run works, --check says ✗ " + re.sub(r"0x\w+|\d+|/\S+", "N", why)[:80], (w, p), text)


if __name__ == "__main__":
    logging.raiseExceptions = False
    main(f"--check against the real run ({len(mids.NON_SIGNATURE_MECHANISMS)} MACs known)", fuzz_check_tells_the_truth)
