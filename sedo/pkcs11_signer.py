"""
Прямий PKCS#11 клієнт для PKCS11.EKeyAlmaz1C.dll через PyKCS11.

Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Phone:    +38(099)6053340
Version:  0.38
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
"""

import contextlib
import logging
import os
import re
import sys
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

__all__ = ["PKCS11Signer", "PKCS11NotAvailable", "check_almaz_mutex"]

# Mutex-и які створює PKCS11.EKeyAlmaz1C.dll (ADDENDUM v1, v2).
# HW та Virtual модулі тримають ті самі mutex-и — одночасний запуск конфліктує.
ALMAZ_MUTEX_NAMES = [
    "Global\\EKAlmaz1COpenMutex",
    "Global\\EKAlmaz1CMutex",
    "Global\\EKAlmaz1CMemory",
]


def check_almaz_mutex() -> Optional[str]:
    """
    Check whether another IIT session already holds the Almaz-1K mutex.

    Returns the name of the held mutex, or None if free.
    Only works on Windows; returns None on other platforms.
    """
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        OpenMutexW = kernel32.OpenMutexW
        OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        OpenMutexW.restype = wintypes.HANDLE
        CloseHandle = kernel32.CloseHandle

        SYNCHRONIZE = 0x00100000
        for name in ALMAZ_MUTEX_NAMES:
            handle = OpenMutexW(SYNCHRONIZE, False, name)
            if handle:
                CloseHandle(handle)
                return name
    except Exception as e:
        log.debug("Mutex check failed: %s", e)
    return None


# ═══════════════════════════════════════════════════════════════
# Session helpers shared by PKCS11Signer and VirtualSigner
# ═══════════════════════════════════════════════════════════════

def module_candidates(defaults) -> list:
    """
    Where to look for a PKCS#11 module: the directories from $SEDO_MODULE_DIRS
    first (each checked for every file name the built-in list knows), then the
    built-in paths themselves.

    The built-in lists are hard-coded and cannot cover every install layout —
    the live ST-338 had its Av337CryptokiD.dll in the IIT "Certificate
    Authority-1.3\\End User" directory, which was not on the list.
    """
    import ntpath
    from ._console import MODULE_DIRS_ENV
    names = list(dict.fromkeys(ntpath.basename(p) for p in defaults))
    raw = os.environ.get(MODULE_DIRS_ENV, "")
    dirs = [d.strip() for d in raw.split(os.pathsep) if d.strip()]
    extra = []
    for d in dirs:
        if not Path(d).is_dir():
            log.warning("%s: not a directory, skipped: %s", MODULE_DIRS_ENV, d)
            continue
        extra += [str(Path(d) / n) for n in names]
    return extra + list(defaults)


_MECH_NAME_HEX_RE = re.compile(r"_0x([0-9A-Fa-f]+)$")


def mechanism_id(P, mech) -> int:
    """
    Numeric CKM_* id for what PyKCS11 hands back from getMechanismList.

    Real PyKCS11 returns NAMES — 'CKM_ECDSA', 'CKM_VENDOR_DEFINED_0x420031',
    'CKM_UNKNOWN_0x352' — not ints; the module-level CKM dict maps them both
    ways. Both backends used to do int(mt) and crashed with ValueError at
    login() on any real token (every token exposes some standard mechanism).
    The test fake returned ints, so nothing caught it until the SoftHSM run.
    """
    if isinstance(mech, int):
        return mech
    ckm = getattr(P, "CKM", {})
    value = ckm.get(mech)
    if isinstance(value, int):
        return value
    m = _MECH_NAME_HEX_RE.search(str(mech))
    if m:
        n = int(m.group(1), 16)
        if str(mech).startswith("CKM_VENDOR_DEFINED_"):
            n += 0x80000000
        return n
    raise ValueError(f"unrecognised mechanism {mech!r}")


def iter_mechanisms(lib, P, slot: int):
    """
    (id, name, CK_MECHANISM_INFO) for every mechanism of ``slot``.

    getMechanismInfo must receive the mechanism exactly as getMechanismList
    returned it: real PyKCS11 wants the name (an int goes through CKM[int] →
    name → TypeError in the C layer).
    """
    error_cls = getattr(P, "PyKCS11Error", Exception)
    for mt in lib.getMechanismList(slot):
        try:
            info = lib.getMechanismInfo(slot, mt)
        except error_cls as e:
            # PyKCS11 1.5.20 appends 0x1D to every mechanism list regardless
            # of the token; C_GetMechanismInfo on it is CKR_MECHANISM_INVALID.
            # One bad entry must not hide the whole list (seen on SoftHSM2).
            log.debug("Skipping mechanism %s: %s", mt, e)
            continue
        mech_id = mechanism_id(P, mt)
        name = mt if isinstance(mt, str) else CKM_STANDARD.get(mech_id, f"CKM_VENDOR_0x{mech_id:08X}")
        yield mech_id, name, info


def signing_mechanism_ids(lib, P, slot: int) -> list[int]:
    """Numeric ids of the mechanisms that carry CKF_SIGN."""
    return [mech_id for mech_id, _name, info in iter_mechanisms(lib, P, slot)
            if int(info.flags) & P.CKF_SIGN]


def resolve_slot(lib, slot: Optional[int], what: str) -> int:
    """The explicit slot, or the first slot with a token present."""
    if slot is not None:
        return slot
    slots = lib.getSlotList(tokenPresent=True)
    if not slots:
        raise RuntimeError(f"No {what}")
    return slots[0]


def close_session(session) -> None:
    """Best-effort C_Logout + C_CloseSession; never raises."""
    try:
        session.logout()
    except Exception as e:
        log.debug("Session logout error (ignored): %s", e)
    try:
        session.closeSession()
    except Exception as e:
        log.debug("Session close error (ignored): %s", e)


def unload_module(lib) -> None:
    """
    Best-effort C_Finalize + unload of a PyKCS11Lib; never raises.

    logout() only closes the session: the DLL, and with it the
    Global\\EKAlmaz1C* mutexes (see check_almaz_mutex), stayed held for the
    whole process. The auto backend could then load a SECOND IIT module that
    shares that mutex — exactly the conflict the warning above describes.
    """
    unload = getattr(lib, "unload", None)  # PyKCS11 >= 1.5.x
    if unload is None:
        return
    try:
        unload()
    except Exception as e:
        log.debug("PKCS#11 module unload error (ignored): %s", e)


def _object_id(session, P, obj) -> Optional[bytes]:
    try:
        value = session.getAttributeValue(obj, [P.CKA_ID])[0]
    except Exception:
        return None
    return bytes(value) if value else None


def select_key_and_cert(session, P, preferred_id: Optional[bytes] = None):
    """
    Pick the private key and THE certificate that belongs to it.

    ``preferred_id`` (a profile's cert_id from the config) selects the pair by
    CKA_ID explicitly; a token without that key or certificate is an error,
    not a silent fallback to another pair.

    PKCS#11 links a key to its certificate through an equal CKA_ID. Taking
    keys[0] and certs[0] independently — as both signers used to — breaks on
    any token that holds more than one pair (routine for MoD-issued keys: a
    KEP signing cert plus an encryption/TLS cert). The client then sent the
    server one certificate and a signature made by a different key; the
    server rejected it and every local log still said "✓ Certificate".

    Returns (key, cert) where cert may be None when the token has none.
    Falls back to the first of each — the historical behaviour — only when no
    CKA_ID pair exists, and warns if that choice is actually ambiguous.
    """
    keys = session.findObjects([(P.CKA_CLASS, P.CKO_PRIVATE_KEY)])
    if not keys:
        return None, None
    certs = session.findObjects([(P.CKA_CLASS, P.CKO_CERTIFICATE)])

    cert_by_id = {}
    for cert in certs:
        cid = _object_id(session, P, cert)
        if cid is not None:
            cert_by_id.setdefault(cid, cert)
    if preferred_id is not None:
        key = next((k for k in keys if _object_id(session, P, k) == preferred_id), None)
        if key is None:
            raise RuntimeError(f"No private key with CKA_ID {preferred_id.hex()} on the token")
        if preferred_id not in cert_by_id:
            raise RuntimeError(f"No certificate with CKA_ID {preferred_id.hex()} on the token")
        return key, cert_by_id[preferred_id]
    for key in keys:
        kid = _object_id(session, P, key)
        if kid is not None and kid in cert_by_id:
            return key, cert_by_id[kid]

    if len(keys) > 1 or len(certs) > 1:
        log.warning(
            "Could not match a certificate to a private key by CKA_ID "
            "(%d keys, %d certificates); using the first of each — the "
            "certificate may not belong to the signing key", len(keys), len(certs))
    return keys[0], (certs[0] if certs else None)


@contextlib.contextmanager
def token_errors(P, what: str):
    """
    Re-raise a PyKCS11Error as RuntimeError — the contract every backend keeps
    for a token failure (authorize() collects those into "All auth flows
    failed"). A bare PyKCS11Error escaped past that and past the CLI's error
    handling. PyKCS11 messages name the CKR_* code, never the PIN.
    """
    try:
        yield
    except getattr(P, "PyKCS11Error", ()) as e:
        raise RuntimeError(f"{what}: {e}") from e


def open_logged_in_session(lib, P, slot: int, pin: str):
    """
    C_OpenSession + C_Login, closing the session if anything after the open
    fails. Previously a wrong PIN left an open, un-logged-in session behind,
    and each retry leaked another handle — on an Almaz-1K with a small
    session limit a few retries end in CKR_SESSION_COUNT.
    """
    # CKR_SLOT_ID_INVALID (an explicit slot that is not there),
    # CKR_TOKEN_NOT_PRESENT (the token pulled out after getSlotList).
    with token_errors(P, f"PKCS#11 cannot open a session on slot {slot}"):
        session = lib.openSession(slot, P.CKF_RW_SESSION | P.CKF_SERIAL_SESSION)
    with token_errors(P, "PKCS#11 login failed"):
        try:
            session.login(pin)
        except BaseException:
            close_session(session)
            raise
    return session


def read_certificate(session, P, cert_obj) -> bytes:
    """
    CKA_VALUE of the certificate, or RuntimeError.

    An empty value went on as a 0-byte certificate: authorize() sent it to
    SEDO and logged "Got certificate: 0 bytes" as a success. Real PyKCS11
    gives None for an attribute the token refuses to show
    (CKR_ATTRIBUTE_SENSITIVE / TYPE_INVALID), which ended in "cannot convert
    'NoneType' object to bytes"; other CKR_* codes came out as a bare
    PyKCS11Error.
    """
    with token_errors(P, "cannot read the certificate (CKA_VALUE)"):
        value = session.getAttributeValue(cert_obj, [P.CKA_VALUE])[0]
    if value is None:
        raise RuntimeError("the token does not give out the certificate (CKA_VALUE unreadable)")
    try:
        der = bytes(value)
    except (TypeError, ValueError) as e:
        raise RuntimeError(f"the certificate (CKA_VALUE) is not bytes: {type(value).__name__}") from e
    if not der:
        raise RuntimeError("the token holds an empty certificate (CKA_VALUE has 0 bytes)")
    return der


def sign_with(session, P, key, data: bytes, mechanism: int) -> bytes:
    """
    C_Sign, or RuntimeError. A 0-byte result is a failure, not a signature:
    --sign-file wrote an empty .sig and printed ✓, authorize() sent it.
    """
    with token_errors(P, f"sign failed (mechanism 0x{mechanism:08X})"):
        signature = session.sign(key, data, P.Mechanism(mechanism, None))
    if not signature:
        raise RuntimeError(f"the token returned an empty signature (mechanism 0x{mechanism:08X})")
    return bytes(signature)


class PKCS11NotAvailable(Exception):
    """PyKCS11 не встановлено або модуль не знайдено."""


# Стандартні PKCS#11 mechanisms (для identification), як у pkcs11t.h. До 0.38
# імена RSA та EC стояли на сусідніх id: 0x1042 (ECDSA_SHA1) показувався як
# CKM_ECDSA, 0x1 (RSA_PKCS) — як KEY_PAIR_GEN.
CKM_STANDARD = {
    0x00000000: "CKM_RSA_PKCS_KEY_PAIR_GEN",
    0x00000001: "CKM_RSA_PKCS",
    0x00000220: "CKM_SHA_1",
    0x00000250: "CKM_SHA256",
    0x00001040: "CKM_EC_KEY_PAIR_GEN",
    0x00001041: "CKM_ECDSA",
    0x00001042: "CKM_ECDSA_SHA1",
}

class PKCS11Signer:
    """
    Прямий PKCS#11 клієнт для DSTU 4145 токенів.

    Підтримує:
    - IIT Алмаз-1К (PKCS11.EKeyAlmaz1C.dll), mechanism 0x80420031
    - «Автор» CC-337 / SecureToken-338 (Av337CryptokiD.dll) — механізми ІІТ
      0x80420031/32 (перевірено наживо на ST-338), не 0x00000352
    - Avest AvestKey / EfitKey (avcryptokinxt.dll)

    Mechanism ID для підпису auto-discovered при першому виклику login().
    """

    # Session.sign = C_Sign: a raw DSTU 4145 value, no CMS wrapper.
    signature_format = "raw"

    DEFAULT_MODULE_PATHS = [
        # ─ IIT Алмаз-1К (підтверджений інсталером шлях) ─
        r"C:\Program Files (x86)\Institute of Informational Technologies\EKeys\Almaz1C\PKCS11.EKeyAlmaz1C.dll",
        r"C:\Program Files (x86)\Institute of Informational Technologies\ЄвроЗнак\PKCS11_EKeyAlmaz1C.dll",
        r"C:\Program Files (x86)\Institute of Informational Technologies\Користувач ЦСК\PKCS11_EKeyAlmaz1C.dll",
        r"C:\Program Files\Institute of Informational Technologies\PKCS11_EKeyAlmaz1C.dll",
        # ─ Avest CC-337 / SecureToken-338 (Av337CryptokiD.dll) ─
        r"C:\Program Files (x86)\Avest\AvestKey\Av337CryptokiD.dll",
        r"C:\Program Files (x86)\Avest\Av337CryptokiD.dll",
        r"C:\Windows\SysWOW64\Av337CryptokiD.dll",
        # копія, яку кладе «Користувач ЦСК-1» ІІТ (живий ST-338, 2026-09)
        r"C:\Program Files (x86)\Institute of Informational Technologies\Certificate Authority-1.3\End User\Av337CryptokiD.dll",
        # ─ Avest AvestKey / EfitKey / AvPassG (avcryptokinxt.dll) ─
        r"C:\Program Files (x86)\Avest\AvestKey\avcryptokinxt.dll",
        r"C:\Windows\SysWOW64\avcryptokinxt.dll",
        # ─ локальні ─
        "./PKCS11_EKeyAlmaz1C.dll",
        "./libs/PKCS11_EKeyAlmaz1C.dll",
        "./Av337CryptokiD.dll",
        "./libs/Av337CryptokiD.dll",
    ]

    def __init__(self, module_path: Optional[str] = None,
                 cert_id: Optional[str] = None, mechanism: Optional[int] = None):
        try:
            import PyKCS11
        except ImportError:
            raise PKCS11NotAvailable(
                "PyKCS11 не встановлено. Встанови: pip install PyKCS11"
            )

        # CKA_ID (hex) of the pair to use; None = pair by CKA_ID automatically.
        self._cert_id = bytes.fromhex(cert_id) if cert_id else None
        # Mechanism pinned by the profile; None = discover from the token.
        self._pinned_mechanism = mechanism
        self._pkcs11 = PyKCS11.PyKCS11Lib()
        self._PyKCS11 = PyKCS11
        self._session = None
        self._priv_key = None
        self._cert_obj = None
        self._slot = None
        self._sign_mechanism = None  # lazy discovered, per slot

        if module_path is None:
            module_path = self._find_module()
        if not Path(module_path).exists():
            raise FileNotFoundError(f"PKCS11 module not found: {module_path}")

        self.module_path = module_path
        log.info("Loading PKCS#11 module: %s", module_path)
        # A module that does not load (32-bit DLL in a 64-bit Python) or does not
        # answer: RuntimeError too, so the CLIs print it instead of a traceback.
        with token_errors(PyKCS11, f"cannot use the PKCS#11 module {module_path}"):
            self._pkcs11.load(module_path)
            try:
                info = self._pkcs11.getInfo()
            except Exception:
                # The auto backend moves on to the next candidate — don't leave
                # this module (and its token mutex) loaded behind it.
                unload_module(self._pkcs11)
                raise
        log.info("Library: %s v%d.%d, Manufacturer: %s",
                 info.libraryDescription.strip(),
                 info.libraryVersion[0], info.libraryVersion[1],
                 info.manufacturerID.strip())

    @classmethod
    def _find_module(cls) -> str:
        for path in module_candidates(cls.DEFAULT_MODULE_PATHS):
            if Path(path).exists():
                return path
        raise FileNotFoundError(
            f"PKCS#11 module not found (IIT PKCS11.EKeyAlmaz1C.dll or "
            f"Avest Av337CryptokiD.dll). Pass --module / $SEDO_MODULE, add "
            f"its directory to $SEDO_MODULE_DIRS, or place the DLL in one of: "
            f"{cls.DEFAULT_MODULE_PATHS}"
        )

    # ─── Discovery ───────────────────────────────────────────

    def list_slots(self) -> list[dict]:
        slots = self._pkcs11.getSlotList(tokenPresent=True)
        result = []
        for slot in slots:
            info = self._pkcs11.getTokenInfo(slot)
            result.append({
                "slot_id": slot,
                "label": info.label.strip(),
                "manufacturer": info.manufacturerID.strip(),
                "model": info.model.strip(),
                "serial": info.serialNumber.strip(),
                "firmware": f"{info.firmwareVersion[0]}.{info.firmwareVersion[1]}",
            })
        return result

    def list_mechanisms(self, slot: Optional[int] = None) -> list[dict]:
        """
        Повертає список mechanisms токена.
        Викликається для discovery правильних sign mechanism ID.
        """
        if slot is None:
            slots = self._pkcs11.getSlotList(tokenPresent=True)
            if not slots:
                raise RuntimeError("No token")
            slot = slots[0]

        result = []
        for mech_id, name, info in iter_mechanisms(self._pkcs11, self._PyKCS11, slot):
            # Перевірити чи має Sign flag
            flags = int(info.flags)
            can_sign = bool(flags & self._PyKCS11.CKF_SIGN)
            result.append({
                "id": mech_id,
                "name": name,
                "hex": f"0x{mech_id:08X}",
                "min_key": int(info.ulMinKeySize),
                "max_key": int(info.ulMaxKeySize),
                "flags": flags,
                "can_sign": can_sign,
                "can_verify": bool(flags & self._PyKCS11.CKF_VERIFY),
            })
        return result

    def find_sign_mechanism(self, prefer_dstu: bool = True,
                            slot: Optional[int] = None) -> int:
        """
        Знаходить правильний mechanism ID для підпису.

        Порядок:
        1. Відомий DSTU 4145 ID з реєстру (IIT 0x80420031/32 або
           Avest/стандарт 0x00000352) — найнадійніше для обох вендорів.
        2. Будь-який vendor-defined (>= 0x80000000) — для нових IIT-токенів.
        3. Перший mechanism з CKF_SIGN — останній fallback.

        Повертає numeric mechanism ID.
        """
        from .mechanism_ids import choose_sign_mechanism

        # The slot we are logged into, not slots[0]: with two tokens present,
        # login(pin, slot=1) used to discover mechanisms on slot 0 and then
        # C_SignInit an IIT vendor mechanism on, say, an Avest token.
        mechanisms = self.list_mechanisms(slot if slot is not None else self._slot)
        signing = [m for m in mechanisms if m["can_sign"]]
        if not signing:
            raise RuntimeError("No signing mechanism supported")

        log.info("Available signing mechanisms:")
        for m in signing:
            log.info("  %s  min=%d max=%d", m["hex"], m["min_key"], m["max_key"])

        if not prefer_dstu:
            mech = signing[0]["id"]
        else:
            # Shared 3-tier policy (known DSTU → vendor → first) — the same
            # helper VirtualSigner uses, so both backends behave identically.
            try:
                mech = choose_sign_mechanism(m["id"] for m in signing)
            except ValueError as e:
                # Only non-signature mechanisms (e.g. SYM_MAC) on the token.
                raise RuntimeError(f"No DSTU 4145 signing mechanism: {e}") from e
        log.info("Selected sign mechanism: 0x%08X", mech)
        return mech

    # ─── Session ─────────────────────────────────────────────

    def login(self, pin: str, slot: Optional[int] = None) -> None:
        held = check_almaz_mutex()
        if held:
            log.warning(
                "Another IIT session holds mutex %s. "
                "Concurrent access may fail or corrupt token state.", held
            )

        # Re-login must not leak the previous session handle, and must not
        # leave a stale _priv_key pointing into a session we are replacing.
        if self._session is not None:
            self.logout()

        slot = resolve_slot(self._pkcs11, slot, "token connected")
        session = open_logged_in_session(self._pkcs11, self._PyKCS11, slot, pin)
        try:
            with token_errors(self._PyKCS11, "PKCS#11 token query failed"):
                key, cert = select_key_and_cert(session, self._PyKCS11, self._cert_id)
                if key is None:
                    raise RuntimeError("No private keys on token")
                mech = self._pinned_mechanism or self._sign_mechanism
                if mech is None or (self._pinned_mechanism is None and slot != self._slot):
                    mech = self.find_sign_mechanism(slot=slot)
        except BaseException:
            close_session(session)
            raise

        self._session, self._slot = session, slot
        self._priv_key, self._cert_obj = key, cert
        self._sign_mechanism = mech
        log.info("Logged in (slot %s), private key ready, mechanism=0x%08X",
                 slot, mech)

    def get_certificate(self) -> bytes:
        if not self._session:
            raise RuntimeError("Not logged in")
        if self._cert_obj is None:
            raise RuntimeError("No certificates")
        return read_certificate(self._session, self._PyKCS11, self._cert_obj)

    def sign(self, data: bytes, mechanism: Optional[int] = None) -> bytes:
        """Підписати дані знайденим (або явно заданим) mechanism."""
        if not self._session or not self._priv_key:
            raise RuntimeError("Not logged in")
        if mechanism is None:
            mechanism = self._sign_mechanism
        if mechanism is None:
            raise RuntimeError("No sign mechanism. Use find_sign_mechanism() first")
        return sign_with(self._session, self._PyKCS11, self._priv_key, data, mechanism)

    def logout(self) -> None:
        if self._session:
            close_session(self._session)
            self._session = None
            self._priv_key = None
            self._cert_obj = None

    def close(self) -> None:
        """logout() + unload the module. The signer is unusable afterwards."""
        self.logout()
        unload_module(self._pkcs11)

    def __enter__(self): return self
    def __exit__(self, *args):
        self.close()
        return False


# ═══════════════════════════════════════════════════════════════
# CLI — discovery + testing
# ═══════════════════════════════════════════════════════════════

def main():
    import argparse
    from ._console import error_exit, force_utf8_io, module_from_env, same_file
    force_utf8_io()

    parser = argparse.ArgumentParser(
        description="PKCS#11 signer — для тестування PKCS11_EKeyAlmaz1C.dll"
    )
    parser.add_argument("--module", help="Шлях до PKCS#11 DLL (або $SEDO_MODULE; "
                                         "інакше автопошук, див. $SEDO_MODULE_DIRS)")
    parser.add_argument("--list-slots", action="store_true", help="Показати слоти")
    parser.add_argument("--list-mechanisms", action="store_true",
                        help="Показати підтримувані mechanisms (КРИТИЧНЕ для налаштування!)")
    parser.add_argument("--pin", help="Token PIN (or $SEDO_PIN, or the prompt)")
    parser.add_argument("--sign", metavar="FILE", help="Підписати файл")
    parser.add_argument("--output", help="Вивід підпису")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    # Before the PIN and the module: a typo in the file name must not cost a login.
    if args.sign:
        with error_exit(OSError):
            data = Path(args.sign).read_bytes()
        if args.output and same_file(args.sign, args.output):
            parser.error("--output is the file to sign: the signature would replace it")

    with error_exit(PKCS11NotAvailable, OSError, RuntimeError):
        signer = PKCS11Signer(module_from_env(args.module))
        with signer, token_errors(signer._PyKCS11, "PKCS#11"):
            _run_commands(signer, args, data if args.sign else b"")


def _run_commands(signer, args, data: bytes) -> None:
    from ._console import read_pin
    if args.list_slots:
        slots = signer.list_slots()
        print(f"\n{len(slots)} slot(s):")
        for s in slots:
            print(f"  [{s['slot_id']}] label={s['label']}")
            print(f"       manufacturer={s['manufacturer']}")
            print(f"       model={s['model']} serial={s['serial']}")
            print(f"       firmware={s['firmware']}")

    if args.list_mechanisms:
        mechs = signer.list_mechanisms()
        print(f"\n{len(mechs)} mechanism(s) supported by token:\n")
        print(f"  {'ID':<12} {'Name':<35} {'Sign':<5} {'Verify':<6} Min-Max keysize")
        print(f"  {'-'*12} {'-'*35} {'-'*5} {'-'*6} ---------------")
        for m in mechs:
            s = "✓" if m["can_sign"] else " "
            v = "✓" if m["can_verify"] else " "
            print(f"  {m['hex']:<12} {m['name']:<35}  {s}     {v}    "
                  f"{m['min_key']}-{m['max_key']}")

        # Підказка. Свідомо через choose_sign_mechanism, а не "перший
        # vendor-defined": на Алмазі перший vendor-defined із CKF_SIGN — це
        # 0x80420014 (SYM_MAC), і порада підписати ним спалює одну з 15
        # PIN-спроб. login() використовує саме цю політику, тож підказка
        # мусить збігатися з тим, що клієнт реально робить.
        from .mechanism_ids import choose_sign_mechanism
        signing = [m for m in mechs if m["can_sign"]]
        print()
        try:
            rec = choose_sign_mechanism(m["id"] for m in signing)
        except ValueError as e:
            print(f"⚠ Немає механізму підпису ДСТУ 4145: {e}")
        else:
            print(f"⚑ Рекомендований sign mechanism: 0x{rec:08X}")
            print("  (та сама політика, що й у login(): відомий ДСТУ 4145 →"
                  " vendor-defined → перший)")

    if args.sign:
        args.pin = read_pin(args.pin, "PIN: ")
        signer.login(args.pin)
        cert = signer.get_certificate()
        print(f"✓ Certificate: {len(cert)} bytes")
        try:
            signature = signer.sign(data)
            print(f"✓ Signature: {len(signature)} bytes (mechanism 0x{signer._sign_mechanism:08X})")
        except Exception as e:
            print(f"❌ Sign failed: {e}", file=sys.stderr)
            print("   Try --list-mechanisms to see what's supported", file=sys.stderr)
            sys.exit(2)

        output = args.output or args.sign + ".sig"
        Path(output).write_bytes(signature)
        print(f"✓ Written: {output}")


if __name__ == "__main__":
    main()
