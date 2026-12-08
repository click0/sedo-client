"""
Fuzz the PyKCS11 backends (sedo/pkcs11_signer.py, sedo/virtual_signer.py)
with a fake PyKCS11 that behaves like the real 1.5.21:

- getMechanismList returns NAMES ('CKM_ECDSA', 'CKM_VENDOR_DEFINED_0x420031',
  'CKM_UNKNOWN_0x352'), registered in the module-level CKM both ways, and
  getMechanismInfo wants the name back (an int is a TypeError in the C layer);
- getAttributeValue gives None for an attribute the token will not show
  (CKR_ATTRIBUTE_SENSITIVE / TYPE_INVALID) and raises PyKCS11Error for the
  other CKR_* codes; byte arrays come back as lists of ints;
- every CKR_* failure is a PyKCS11Error whose text is the code, never the PIN.

Generated tokens: slots present or not, mechanism lists with and without
CKF_SIGN (MACs among them), mechanisms whose info fails, key/certificate pairs
with matching, missing, empty or unreadable CKA_ID, empty or unreadable
certificates, empty signatures, and a CKR_* error at every step. Mostly a
working Almaz-1K, so one fault is not drowned by five others.

For every token and profile (backend, cert_id, pinned mechanism, slot):
- every failure is a RuntimeError, and the PIN is in no exception and no log;
- no session is left open: after a failed login, after a re-login, after close();
- close() unloads the module, also when the constructor's getInfo fails;
- the mechanism is the pinned one, or one the slot lists with CKF_SIGN, not a MAC;
- the certificate belongs to the key (equal CKA_ID), cert_id selects that pair;
- an empty certificate or signature is never returned as a success;
- C_Sign runs on the logged-in session of the chosen slot, with the chosen mechanism.

The round before 0.38 found six bugs here; tests/test_fuzz_findings.py holds them.
"""
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))
from common import PIN, TMP, exc_chain_text, finding, main, tb_key, trap_logs  # noqa: E402
from strategies import SET, mostly  # noqa: E402
from hypothesis import given, settings, strategies as st  # noqa: E402

import sedo.mechanism_ids as mids  # noqa: E402

TRAP = trap_logs()
# An empty stand-in: the signers only check that the module path exists.
MODULE = TMP / "PKCS11_EKeyAlmaz1C.module"
MODULE.write_bytes(b"")

CKF_SIGN, CKF_VERIFY, CKF_DIGEST = 0x800, 0x2000, 0x400
CKO_CERTIFICATE, CKO_PRIVATE_KEY = 0x1, 0x3
CKA_CLASS, CKA_VALUE, CKA_ID = 0x0, 0x11, 0x102
VENDOR = 0x80000000

# Names real PyKCS11 knows from pkcs11t.h (a few; the rest come back as
# CKM_UNKNOWN_0x… or CKM_VENDOR_DEFINED_0x…).
STD_NAMES = {0x0: "CKM_RSA_PKCS_KEY_PAIR_GEN", 0x1: "CKM_RSA_PKCS", 0x220: "CKM_SHA_1",
             0x250: "CKM_SHA256", 0x1040: "CKM_EC_KEY_PAIR_GEN", 0x1041: "CKM_ECDSA",
             0x1042: "CKM_ECDSA_SHA1"}
CKR = {"CKR_SLOT_ID_INVALID": 0x3, "CKR_GENERAL_ERROR": 0x5, "CKR_DEVICE_ERROR": 0x30,
       "CKR_DEVICE_REMOVED": 0x32, "CKR_KEY_FUNCTION_NOT_PERMITTED": 0x68, "CKR_MECHANISM_INVALID": 0x70,
       "CKR_PIN_INCORRECT": 0xA0, "CKR_PIN_LOCKED": 0xA4, "CKR_SESSION_COUNT": 0xB1,
       "CKR_SESSION_HANDLE_INVALID": 0xB3, "CKR_TOKEN_NOT_PRESENT": 0xE0, "CKR_USER_ALREADY_LOGGED_IN": 0x100,
       "CKR_USER_NOT_LOGGED_IN": 0x101, "CKR_CRYPTOKI_NOT_INITIALIZED": 0x190}

DER = tuple(b"\x30\x82\x01\x0a" + bytes(range(16)))
SIG = tuple(range(64))
SIGN_FLAGS = CKF_SIGN | CKF_VERIFY


def build_module(tok):
    """A PyKCS11 module for one generated token; it records what the client did."""
    mod = types.ModuleType("PyKCS11")
    mod.CKF_SIGN, mod.CKF_VERIFY = CKF_SIGN, CKF_VERIFY
    mod.CKF_RW_SESSION, mod.CKF_SERIAL_SESSION = 0x2, 0x4
    mod.CKA_CLASS, mod.CKA_VALUE, mod.CKA_ID = CKA_CLASS, CKA_VALUE, CKA_ID
    mod.CKO_CERTIFICATE, mod.CKO_PRIVATE_KEY = CKO_CERTIFICATE, CKO_PRIVATE_KEY
    mod.CKM = {}
    for mech_id, name in STD_NAMES.items():
        mod.CKM[mech_id], mod.CKM[name] = name, mech_id
    mod.sessions, mod.signed, mod.misuse, mod.unloaded = [], [], [], False

    class PyKCS11Error(Exception):
        def __init__(self, code):
            super().__init__(CKR[code])
            self.value = CKR[code]
            self.code = code

        def __str__(self):
            return f"{self.code} (0x{self.value:08X})"

    class Mechanism:
        def __init__(self, mechanism, param=None):
            self.mechType, self.param = mechanism, param

    class Obj:
        def __init__(self, cls, spec):
            self.cls, self.spec = cls, spec

        def __repr__(self):
            return f"<{'key' if self.cls == CKO_PRIVATE_KEY else 'cert'} {self.spec}>"

    mod.keys = [Obj(CKO_PRIVATE_KEY, s) for s in tok["keys"]]
    mod.certs = [Obj(CKO_CERTIFICATE, s) for s in tok["certs"]]

    def attribute(obj, attr):
        field = {CKA_ID: "id", CKA_VALUE: "value"}.get(attr)
        value = obj.spec.get(field) if field else None
        if value == "raise":
            raise PyKCS11Error("CKR_DEVICE_ERROR")
        return None if value is None else list(value)       # None: CKR_ATTRIBUTE_SENSITIVE

    class Session:
        def __init__(self, slot):
            self.slot, self.closed, self.logged_in = slot, False, False

        def login(self, pin, user_type=1):
            if tok["login_error"]:
                raise PyKCS11Error(tok["login_error"])
            self.logged_in = True

        def logout(self):
            if tok["close_error"]:
                raise PyKCS11Error("CKR_SESSION_HANDLE_INVALID")
            self.logged_in = False

        def closeSession(self):
            self.closed = True                  # gone, even when the token says otherwise
            if tok["close_error"]:
                raise PyKCS11Error("CKR_DEVICE_REMOVED")

        def findObjects(self, template=()):
            if tok["find_error"]:
                raise PyKCS11Error(tok["find_error"])
            cls = dict(template).get(CKA_CLASS)
            return [o for o in mod.keys + mod.certs if o.cls == cls]

        def getAttributeValue(self, obj, attrs, allAsBinary=False):
            return [attribute(obj, a) for a in attrs]

        def sign(self, key, data, mecha=None):
            if self.closed or not self.logged_in:
                mod.misuse.append(("sign on a session that is closed or not logged in", self.slot))
                raise PyKCS11Error("CKR_USER_NOT_LOGGED_IN")
            if key not in mod.keys:
                mod.misuse.append(("sign with an object that is not a private key", key))
            result = tok["sign"]
            if isinstance(result, str):
                raise PyKCS11Error(result)
            mod.signed.append((self.slot, key, mecha.mechType))
            return list(result)

    class Info:
        def __init__(self, flags):
            self.flags, self.ulMinKeySize, self.ulMaxKeySize = flags, 163, 509

    class LibInfo:
        libraryDescription, libraryVersion, manufacturerID = "Fake PKCS#11 ", (1, 0), "fake "

    class TokenInfo:
        label, manufacturerID, model, serialNumber, firmwareVersion = "T ", "fake ", "fake ", "0000 ", (1, 0)

    def mech_name(mech_id):
        name = mod.CKM.get(mech_id)
        if name is None:
            name = (f"CKM_VENDOR_DEFINED_0x{mech_id - VENDOR:X}" if mech_id >= VENDOR
                    else f"CKM_UNKNOWN_0x{mech_id:X}")
            mod.CKM[mech_id], mod.CKM[name] = name, mech_id
        return name

    class PyKCS11Lib:
        def load(self, path=None):
            self.path = path

        def unload(self):
            mod.unloaded = True
            if tok["unload_error"]:
                raise PyKCS11Error("CKR_CRYPTOKI_NOT_INITIALIZED")

        def getInfo(self):
            if tok["info_error"]:
                raise PyKCS11Error(tok["info_error"])
            return LibInfo()

        def getSlotList(self, tokenPresent=False):
            return list(tok["slots"])

        @staticmethod
        def _slot(slot):
            if slot not in tok["slots"]:
                raise PyKCS11Error("CKR_SLOT_ID_INVALID")

        def getTokenInfo(self, slot):
            self._slot(slot)
            return TokenInfo()

        def getMechanismList(self, slot):
            self._slot(slot)
            if tok["mechlist_error"]:
                raise PyKCS11Error("CKR_DEVICE_ERROR")
            ids = [m for m, _ in tok["mechs"].get(slot, [])]
            if tok["extra_1d"] and 0x1D not in ids:
                ids.append(0x1D)                # PyKCS11 1.5.20 adds it to every list
            return [mech_name(m) for m in ids]

        def getMechanismInfo(self, slot, type):
            self._slot(slot)
            if not isinstance(type, str):
                raise TypeError("in method 'CPKCS11Lib_C_GetMechanismInfo', argument 3 of type 'unsigned long'")
            mech_id = mod.CKM[type]
            listed = dict(tok["mechs"].get(slot, []))
            if mech_id in tok["broken"] or mech_id not in listed:
                raise PyKCS11Error("CKR_MECHANISM_INVALID")
            return Info(listed[mech_id])

        def openSession(self, slot, flags=0):
            self._slot(slot)
            if tok["open_error"]:
                raise PyKCS11Error(tok["open_error"])
            session = Session(slot)
            mod.sessions.append(session)
            return session

    mod.PyKCS11Error, mod.Mechanism, mod.PyKCS11Lib = PyKCS11Error, Mechanism, PyKCS11Lib
    return mod


# ── tokens and profiles ───────────────────────────────────────────────────────
DSTU = [0x80420031, 0x80420032, 0x352]
MACS = sorted(mids.NON_SIGNATURE_MECHANISMS)
OTHER = [0x0, 0x1, 0x220, 0x250, 0x1040, 0x1041, 0x1042, 0x1D, 0x80420021, 0x80420042, 0x80001234]
ALMAZ = [(0x80420031, SIGN_FLAGS), (0x80420032, SIGN_FLAGS), (0x80420014, SIGN_FLAGS),
         (0x80420021, CKF_DIGEST), (0x80420042, 0x10000)]

mech_ids = st.one_of(st.sampled_from(DSTU + MACS + OTHER), st.integers(0, 0xFFFFFFFF))
flags = mostly(st.just(SIGN_FLAGS), st.sampled_from([0, CKF_SIGN, CKF_VERIFY, CKF_DIGEST, 0xFFFFFFFF]), odds=3)
mech_lists = st.lists(st.tuples(mech_ids, flags), max_size=6, unique_by=lambda t: t[0])
ids = mostly(st.sampled_from([(1,), (2,), (0x0A, 0x2B)]), st.sampled_from([(), None, "raise", (1, 0), (0,)]), odds=4)
values = mostly(st.just(DER), st.one_of(st.sampled_from([(), None, "raise"]),
                                        st.binary(max_size=3).map(tuple)), odds=4)
keys = st.fixed_dictionaries({"id": ids})
certs = st.fixed_dictionaries({"id": ids, "value": values})


def rare(*codes):
    return mostly(st.none(), st.sampled_from(codes), odds=8)


@st.composite
def tokens(draw):
    slots = draw(mostly(st.just([0]), st.lists(st.integers(0, 3), max_size=3, unique=True)))
    return {
        "slots": slots,
        "mechs": {s: draw(mostly(st.just(ALMAZ), mech_lists, odds=3)) for s in slots},
        "broken": draw(mostly(st.just(frozenset()), st.frozensets(st.sampled_from(DSTU + MACS + OTHER), max_size=2))),
        "extra_1d": draw(st.booleans()),
        "keys": draw(mostly(st.just([{"id": (1,)}]), st.lists(keys, max_size=3))),
        "certs": draw(mostly(st.just([{"id": (1,), "value": DER}]), st.lists(certs, max_size=3))),
        "sign": draw(mostly(st.just(SIG), st.one_of(
            st.sampled_from([(), "CKR_MECHANISM_INVALID", "CKR_KEY_FUNCTION_NOT_PERMITTED", "CKR_DEVICE_REMOVED"]),
            st.binary(max_size=3).map(tuple)))),
        "login_error": draw(rare("CKR_PIN_INCORRECT", "CKR_PIN_LOCKED", "CKR_USER_ALREADY_LOGGED_IN",
                                 "CKR_DEVICE_ERROR", "CKR_TOKEN_NOT_PRESENT")),
        "open_error": draw(rare("CKR_SESSION_COUNT", "CKR_TOKEN_NOT_PRESENT", "CKR_DEVICE_REMOVED")),
        "find_error": draw(rare("CKR_DEVICE_REMOVED", "CKR_DEVICE_ERROR")),
        "mechlist_error": draw(mostly(st.just(False), st.just(True), odds=10)),
        "info_error": draw(rare("CKR_GENERAL_ERROR", "CKR_DEVICE_ERROR")),
        "close_error": draw(mostly(st.just(False), st.just(True), odds=8)),
        "unload_error": draw(mostly(st.just(False), st.just(True), odds=8)),
    }


# The config refuses a MAC as a pinned mechanism (ConfigError), so none is pinned here.
profiles = st.fixed_dictionaries({
    "backend": st.sampled_from(["pkcs11", "virtual"]),
    "cert_id": mostly(st.none(), st.sampled_from(["01", "02", "0a2b", "00", "ff"]), odds=3),
    "mechanism": mostly(st.none(), st.sampled_from([0x80420031, 0x80420032, 0x352, 0x80420021]), odds=3),
    "slot": mostly(st.none(), st.integers(0, 3), odds=3),
})


def _signer(mod, prof):
    sys.modules["PyKCS11"] = mod
    if prof["backend"] == "pkcs11":
        from sedo.pkcs11_signer import PKCS11Signer
        return PKCS11Signer(str(MODULE), cert_id=prof["cert_id"], mechanism=prof["mechanism"])
    from sedo.virtual_signer import VirtualSigner
    return VirtualSigner(module_path=str(MODULE), cert_id=prof["cert_id"], mechanism=prof["mechanism"])


def _id(spec):
    v = spec.get("id")
    return bytes(v) if isinstance(v, tuple) and v else None


def _close(s, tok, prof):
    """close() never raises: it runs in finally blocks and __exit__."""
    try:
        s.close()
    except Exception as e:
        finding(f"{prof['backend']}.close raises {tb_key(e)}", (tok, prof), repr(e)[:200])


def _check_exc(where, e, tok, prof):
    text = exc_chain_text(e)
    if PIN in text:
        finding(f"{prof['backend']}.{where}: PIN in the exception", (tok, prof))
    if not isinstance(e, RuntimeError):
        finding(f"{prof['backend']}.{where} raises {tb_key(e)} (not RuntimeError)", (tok, prof), repr(e)[:200])


@settings(**SET)
@given(tokens(), profiles)
def fuzz_backend(tok, prof):
    TRAP.lines.clear()
    mod = build_module(tok)
    b = prof["backend"]
    try:
        s = _signer(mod, prof)
    except Exception as e:
        # The constructor's contract is "raises" (the auto backend catches any
        # Exception and tries the next one), but the module must not stay loaded.
        if not tok["info_error"]:
            finding(f"{b}: the constructor fails on a working module", (tok, prof), repr(e)[:200])
        elif not mod.unloaded:
            finding(f"{b}: a module whose getInfo fails stays loaded", (tok, prof))
        return
    try:
        s.login(PIN, slot=prof["slot"])
    except Exception as e:
        _check_exc("login", e, tok, prof)
        if any(not x.closed for x in mod.sessions):
            finding(f"{b}: a failed login leaves a session open", (tok, prof))
        _close(s, tok, prof)
        if not mod.unloaded:
            finding(f"{b}: close() after a failed login does not unload the module", (tok, prof))
        return
    finally:
        if PIN in TRAP.text():
            finding(f"{b}: PIN in the log", (tok, prof))

    slot = s._slot
    mech = s._sign_mechanism
    # mechanism
    if prof["mechanism"] is not None:
        if mech != prof["mechanism"]:
            finding(f"{b}: pinned mechanism not used", (tok, prof), hex(mech))
    else:
        listed = {m: f for m, f in tok["mechs"].get(slot, []) if m not in tok["broken"]}
        if mech not in listed or not listed[mech] & CKF_SIGN:
            finding(f"{b}: mechanism not listed with CKF_SIGN on the slot", (tok, prof), hex(mech))
        if mech in mids.NON_SIGNATURE_MECHANISMS:
            finding(f"{b}: a MAC chosen as the signing mechanism", (tok, prof), hex(mech))
    # the pair
    key, cert = s._priv_key, s._cert_obj
    want = bytes.fromhex(prof["cert_id"]) if prof["cert_id"] else None
    if want is not None:
        if _id(key.spec) != want or cert is None or _id(cert.spec) != want:
            finding(f"{b}: cert_id given, pair has another CKA_ID", (tok, prof), (key, cert))
    else:
        cert_ids = {}
        for c in mod.certs:
            if _id(c.spec) is not None:
                cert_ids.setdefault(_id(c.spec), c)
        paired = [k for k in mod.keys if _id(k.spec) in cert_ids]
        if paired and (cert is None or _id(key.spec) != _id(cert.spec) or _id(key.spec) is None):
            finding(f"{b}: a CKA_ID pair exists, another one chosen", (tok, prof), (key, cert))
    open_now = [x for x in mod.sessions if not x.closed]
    if len(open_now) != 1:
        finding(f"{b}: {len(open_now)} sessions open after login", (tok, prof))
    # certificate
    try:
        der = s.get_certificate()
        if not der:
            finding(f"{b}: empty certificate returned as success", (tok, prof))
    except Exception as e:
        _check_exc("get_certificate", e, tok, prof)
    # signature
    try:
        sig = s.sign(b"challenge")
        if not sig:
            finding(f"{b}: empty signature returned as success", (tok, prof))
        if mod.signed and (mod.signed[-1][0] != slot or mod.signed[-1][2] != mech):
            finding(f"{b}: signed on another slot or mechanism", (tok, prof), mod.signed[-1])
    except Exception as e:
        _check_exc("sign", e, tok, prof)
    for what, detail in mod.misuse:
        finding(f"{b}: {what}", (tok, prof), detail)
    # re-login, then close
    try:
        s.login(PIN, slot=prof["slot"])
    except Exception as e:
        _check_exc("re-login", e, tok, prof)
    open_now = [x for x in mod.sessions if not x.closed]
    if len(open_now) > 1:
        finding(f"{b}: re-login leaves {len(open_now)} sessions open", (tok, prof))
    _close(s, tok, prof)
    if any(not x.closed for x in mod.sessions):
        finding(f"{b}: close() leaves a session open", (tok, prof))
    if not mod.unloaded:
        finding(f"{b}: close() does not unload the module", (tok, prof))
    if PIN in TRAP.text():
        finding(f"{b}: PIN in the log", (tok, prof))


if __name__ == "__main__":
    main("PyKCS11 backends: a fake PyKCS11 1.5.21 → sedo/pkcs11_signer.py, sedo/virtual_signer.py", fuzz_backend)
