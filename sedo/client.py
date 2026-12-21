"""
Автоматизація авторизації в СЕДО ЗСУ (sedo.mod.gov.ua).

Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Phone:    +38(099)6053340
Version:  0.38
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
"""

import base64
import binascii
import hashlib
import logging
import os
import re
import sys
from pathlib import Path
from typing import Optional, Protocol
from urllib.parse import quote, urljoin, urlsplit

import requests

log = logging.getLogger(__name__)

# Server-supplied document ids are used as a path segment and a filename —
# restrict to a safe charset so ".." / "/" / drive-letters can't escape output_dir.
# Used with fullmatch: "^…$" also matches before a trailing newline, so "a\n"
# passed and became the file name "a\n.zip".
_DOC_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")

# Windows device names. "downloads\\NUL.zip" is the NUL device, not a file —
# the extension does not help — so a document with id "NUL" or "CON" was
# silently discarded (or written to the console) while download_document()
# reported success. Checked on the part before the first dot, case-insensitive,
# as Windows does.
_WINDOWS_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + [f"COM{i}" for i in range(1, 10)] + [f"LPT{i}" for i in range(1, 10)]
)


def _safe_doc_id(doc_id) -> str:
    """Validate a document id from SEDO JSON before using it in a path/URL."""
    if not isinstance(doc_id, str) or not _DOC_ID_RE.fullmatch(doc_id) or ".." in doc_id:
        raise ValueError(f"Unsafe document id: {doc_id!r}")
    stem = doc_id.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED or doc_id.endswith("."):
        # A trailing dot is stripped by Win32, so "a." and "a" collide.
        raise ValueError(f"Unsafe document id (Windows reserved name): {doc_id!r}")
    return doc_id


# Start of an HTML page (after an optional UTF-8 BOM and whitespace).
_HTML_START_RE = re.compile(rb"^(?:\xef\xbb\xbf)?\s*<(?:!doctype\s+html|html|head|body)\b", re.I)


class SessionExpired(ValueError):
    """SEDO answers with its login page: nothing more can be fetched in this session."""


def _write_atomic(path: Path, data: bytes) -> None:
    """
    ``data`` under ``path``, whole or not at all. A run stopped in the middle of
    a write (disk full, the task killed) left a cut <id>.zip that looked like
    a downloaded document until ua-sign-verify failed on it.
    """
    part = path.with_name(path.name + ".part")
    try:
        part.write_bytes(data)
        os.replace(part, path)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def _document_body(doc_id: str, r) -> bytes:
    """
    The body of a document export, or ValueError when it is plainly not a
    document. requests follows redirects, so an expired session that bounces
    to the login page arrives as 200 text/html — and used to be saved as
    <id>.zip, for ua-sign-verify to fail on later with no hint of the cause.

    The export format is still a guess (Fiddler), so only the unambiguous is
    refused: an empty body or an HTML page. Anything else that is not a ZIP is
    saved with a warning.
    """
    body = r.content or b""
    ctype = str(r.headers.get("Content-Type", "")).lower()
    if not body:
        raise ValueError(f"document {doc_id}: empty response, nothing saved")
    if "text/html" in ctype or _HTML_START_RE.match(body[:512]):
        history = getattr(r, "history", None)
        where = f" (redirected to {r.url})" if isinstance(history, list) and history else ""
        raise SessionExpired(f"document {doc_id}: SEDO returned an HTML page instead of the "
                             f"document{where}; the session has probably expired, nothing saved")
    if not body.startswith(b"PK"):
        log.warning("document %s: response is not a ZIP (Content-Type %s), saved as is",
                    doc_id, ctype or "none")
    return body


# A login challenge is a nonce: 16–64 bytes, a few hundred for a signed token.
MAX_CHALLENGE = 1024
_DOCUMENT_STARTS = (
    (b"%PDF", "a PDF"), (b"PK\x03\x04", "a ZIP or an Office document"),
    (b"\xd0\xcf\x11\xe0", "an Office document"), (b"{\\rtf", "an RTF document"),
)


def _is_whole_der(data: bytes) -> bool:
    """One ASN.1 SEQUENCE or SET that fills ``data`` exactly."""
    if len(data) < 2 or data[0] not in (0x30, 0x31):
        return False
    if data[1] < 0x80:
        return len(data) == 2 + data[1]
    n = data[1] & 0x7F
    return 0 < n <= 4 and len(data) == 2 + n + int.from_bytes(data[2:2 + n], "big")


def _is_markup(data: bytes) -> bool:
    """XML or HTML: text from "<" to ">". Not the first byte alone: one random nonce in 256 has it."""
    try:
        text = data.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        return False
    return len(text) > 2 and text[0] == "<" and text[-1] == ">"


def _check_challenge(data: bytes) -> None:
    """
    RuntimeError for a "challenge" that is something to sign for real.

    The login signs what the server sends, with a qualified key. The same
    call on a contract, or on the signedAttributes of a CMS (a DER SET), is a
    legally valid signature of that document, made without the owner seeing
    it. A nonce is short and has no structure, so anything long, or that
    starts like a document, or is a complete ASN.1 structure, is refused.

    What this cannot tell: a bare 32-byte hash of a document looks like a
    nonce. The digest of everything signed is logged for that reason.
    """
    what = None
    if len(data) > MAX_CHALLENGE:
        what = f"{len(data)} bytes, more than {MAX_CHALLENGE}"
    elif _is_whole_der(data):
        what = "an ASN.1 structure (signed attributes, a certificate request…)"
    elif _is_markup(data):
        what = "XML or HTML"
    else:
        what = next((name for start, name in _DOCUMENT_STARTS if data.lstrip().startswith(start)), None)
    if what:
        raise RuntimeError(f"SEDO sent {what} as the login challenge; not signing it: this is not "
                           "a one-time code, and the signature would be valid for its content")


# Keys a verify endpoint may use to say "no" inside a 200 response.
_REJECTION_FLAGS = ("authenticated", "authorized", "success", "ok", "valid", "result")


def _verify_accepted(r) -> bool:
    """
    Did the verify step actually authorise us?

    ``Response.ok`` alone is true for every status below 400, including 3xx
    (a redirect back to the login page) and a 200 carrying
    ``{"authenticated": false}``. The client then printed "Авторизація
    успішна" and failed later in fetch_inbox() with an opaque 401 that points
    nowhere near the real cause.

    The real endpoint is still unknown (needs a Fiddler capture), so this only
    rejects what is unambiguous: a non-2xx status, an ``error`` member, or an
    explicit ``false`` in one of the usual flag fields. Anything else in a
    2xx is accepted, as before.
    """
    status = getattr(r, "status_code", None)
    if not isinstance(status, int) or not 200 <= status < 300:
        return False
    ctype = str(r.headers.get("Content-Type", "")).lower()
    if "json" not in ctype:
        return True
    try:
        body = r.json()
    except ValueError:
        return False  # claims JSON, isn't — not a success we can trust
    if not isinstance(body, dict):
        return True
    if body.get("error"):
        return False
    return not any(body.get(k) is False for k in _REJECTION_FLAGS)


# Re-exported for backwards compatibility; the implementation lives in
# _console.py and is shared by every CLI entry point.
from ._console import force_utf8_io, same_file  # noqa: E402
from .config import (Config, ConfigError, KeyProfile, ROLES, check_sedo_url,  # noqa: E402
                     check_since, load_config, redacted, resolve_profile_pin)


__all__ = ["SEDOClient", "Signer", "SEDO_MOD_URL", "IITAgentAdapter",
           "force_utf8_io"]

# Standard locations for Key-6.dat (virtual token auto-detect)
KEY_FILE_SEARCH_PATHS = [
    Path("./Key-6.dat"),
    Path("./libs/Key-6.dat"),
    Path.home() / ".iit" / "Key-6.dat",
    Path("/var/lib/sedo-client/Key-6.dat"),
]

# Фіксоване посилання — СЕДО ЗСУ, не старе sedo.gov.ua
SEDO_MOD_URL = "https://sedo.mod.gov.ua"

# Valid values of SEDOClient(backend=...) and of --backend.
_BACKENDS = ("auto", "opensc", "pkcs11", "virtual", "iit_agent")

# A daily run asks for one day's inbox; far more pages than this is a server
# that keeps answering "next", not a real backlog.
INBOX_MAX_PAGES = 100

# So many documents in a row with no answer at all: SEDO is unreachable, and
# waiting out the timeout for each of the rest would take hours.
MAX_OFFLINE_IN_A_ROW = 3


def _origin(url: str) -> tuple:
    """(scheme, host, port) with defaults filled in, for same-origin checks."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:                      # "host:abc" — not a usable origin
        port = -1
    return scheme, (parts.hostname or ""), port or {"https": 443, "http": 80}.get(scheme)


class Signer(Protocol):
    """
    Абстрактний підписник.

    ⚠️ ``sign()`` НЕ повертає однаковий формат у всіх backend-ах
    (атрибут ``signature_format``):

    - ``"raw"`` — opensc / pkcs11 / virtual: сирий підпис ДСТУ 4145
      (C_Sign, 64–128 байт, без сертифіката);
    - ``"cms"`` — iit_agent: CMS SignedData (CAdES-BES, DER, з сертифікатом).

    Який із них чекає СЕДО, невідомо до Fiddler-захоплення живого входу.
    Тому _flow_direct_kep логує формат: якщо вхід працює з одним backend-ом
    і не працює з іншим, причина — саме тут, а не в PIN чи токені.

    ``close()`` (необов'язковий) — остаточне звільнення ресурсів після
    ``logout()``: вивантажити PKCS#11-модуль, закрити HTTP-сесію агента.
    """
    signature_format: str

    def login(self, pin: str) -> None: ...
    def get_certificate(self) -> bytes: ...
    def sign(self, data: bytes) -> bytes: ...
    def logout(self) -> None: ...


class SEDOClient:
    """Повний цикл авторизації та роботи зі СЕДО ЗСУ."""

    def __init__(self, sedo_url: str = SEDO_MOD_URL,
                 backend: str = "auto",
                 module_path: Optional[str] = None,
                 key_file: Optional[str] = None,
                 config: Optional[Config] = None,
                 roles: Optional[tuple] = None):
        """
        Without ``config`` (library callers, old CLI): one key, described by
        backend/module_path/key_file, used for every role — exactly the
        behaviour before profiles existed.

        With ``config`` (config.toml + config_local.toml): one signer per
        distinct profile, ``self.signers[role]`` per role. The explicit
        backend/module_path/key_file arguments then override the ``auth``
        profile — that is how --backend/--module/--key-file keep working.
        ``roles`` limits which profiles are built (``("sign",)`` for
        --sign-file: the login key's module need not even be present).
        """
        self.sedo_url = sedo_url.rstrip("/")
        self.config = config
        self.profiles: dict = {}          # role → KeyProfile (None without config)
        self.signers: dict = {}           # role → Signer
        if config is None:
            signer = self._pick_backend(backend, module_path, key_file)
            self.signers = {role: signer for role in ROLES}
            self.profiles = {role: None for role in ROLES}
        else:
            auth = config.profile("auth")
            if backend != "auto":
                auth.backend = backend
            if module_path:
                auth.module = module_path
            if key_file:
                auth.key_file = key_file
            wanted = tuple(roles) if roles else ROLES
            built: dict = {}
            try:
                for role in wanted:
                    profile = config.profile(role)
                    if profile.name not in built:
                        built[profile.name] = self._build_signer(profile)
                    self.profiles[role] = profile
                    self.signers[role] = built[profile.name]
            except BaseException:
                # The second key's backend failed: the first one is built, its
                # module (and the token mutex) loaded, and no caller has an
                # object to close it with.
                for signer in built.values():
                    self._release(signer)
                raise
        # The login key — kept as the plain attribute every caller used so far
        # (None when the auth role was not requested).
        self.signer: Signer = self.signers.get("auth")

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "sedo-automation/1.0",
            "Accept-Language": "uk,en;q=0.5",
        })

    def _build_signer(self, profile: KeyProfile) -> Signer:
        """Signer for one profile; the profile's extras ride along as keywords."""
        # The PyKCS11 backends get the slot at login; pkcs11-tool needs it
        # already for the mechanism list.
        slot = profile.slot if profile.backend in ("opensc", "auto") else None
        extras = {k: v for k, v in (("cert_id", profile.cert_id),
                                    ("mechanism", profile.mechanism),
                                    ("cert_index", profile.cert_index),
                                    ("slot", slot)) if v is not None}
        if extras:
            return self._pick_backend(profile.backend, profile.module, profile.key_file,
                                      **extras)
        return self._pick_backend(profile.backend, profile.module, profile.key_file)

    def _pick_backend(self, name: str, module_path: Optional[str],
                      key_file: Optional[str] = None, *,
                      cert_id: Optional[str] = None,
                      mechanism: Optional[str] = None,
                      cert_index: Optional[int] = None,
                      slot: Optional[int] = None) -> Signer:
        """
        Вибирає backend:
        - 'opensc'    — OpenSC pkcs11-tool.exe (найпростіший, рекомендовано)
        - 'pkcs11'    — PyKCS11 + PKCS11_EKeyAlmaz1C.dll (HW token)
        - 'virtual'   — PyKCS11 + PKCS11.Virtual.EKeyAlmaz1C.dll + Key-6.dat
        - 'iit_agent' — JSON-RPC до EUSignAgent (потребує GUI)
        - 'auto'      — opensc → pkcs11 → virtual → iit_agent
        """
        # argparse `choices` guards only the CLI; a library caller passing
        # backend="pkcs12" used to fall through every branch and silently get
        # the IIT agent — which then received the PIN.
        if name not in _BACKENDS:
            raise ValueError(f"Unknown backend {name!r}; expected one of "
                             f"{', '.join(_BACKENDS)}")

        if name in ("opensc", "auto"):
            try:
                from .opensc_signer import OpenSCSigner
                from .mechanism_ids import detect_dstu4145_mechanism
                # The same search as the pkcs11 backend and --check: without
                # it --check found the module and said OK, and the run ended
                # in "OpenSC backend requires --module path" (backend opensc)
                # or went on to the IIT agent (auto).
                module = module_path
                if module is None:
                    from .pkcs11_signer import PKCS11Signer
                    module = PKCS11Signer._find_module()
                # The token's own mechanism list decides (no PIN needed);
                # the module name is only the fallback. A live ST-338 showed
                # why: Av337CryptokiD.dll exposes the IIT ids 0x80420031/32,
                # not the 0x352 the name-based table assumed.
                mech = f"0x{detect_dstu4145_mechanism(module):08X}"
                signer = OpenSCSigner(module_path=module, mechanism=mech,
                                      cert_id=cert_id, slot=slot)
                if mechanism:          # pinned in the profile: no discovery
                    mech = mechanism
                else:
                    mech = self._discover_opensc_mechanism(signer, module, mech)
                signer.set_mechanism(mech)
                log.info("Backend: OpenSC pkcs11-tool (subprocess), mechanism %s",
                         mech)
                return signer
            except Exception as e:
                if name == "opensc":
                    raise
                log.info("OpenSC unavailable (%s), trying PyKCS11", e)

        if name in ("pkcs11", "auto"):
            try:
                from .pkcs11_signer import PKCS11Signer
                signer = PKCS11Signer(module_path, cert_id=cert_id,
                                      mechanism=int(mechanism, 16) if mechanism else None)
                log.info("Backend: PKCS#11 (PyKCS11 direct)")
                return signer
            except Exception as e:
                if name == "pkcs11":
                    raise
                log.info("PyKCS11 unavailable (%s), trying Virtual", e)

        if name in ("virtual", "auto"):
            try:
                from .virtual_signer import VirtualSigner
                resolved_key = key_file or self._find_key_file()
                if name == "virtual" and not resolved_key:
                    raise FileNotFoundError(
                        "Virtual backend requires --key-file or Key-6.dat "
                        "in a standard location"
                    )
                signer = VirtualSigner(module_path=module_path,
                                       key_file=resolved_key, cert_id=cert_id,
                                       mechanism=int(mechanism, 16) if mechanism else None)
                log.info("Backend: Virtual token (Key-6.dat, no USB)")
                return signer
            except Exception as e:
                if name == "virtual":
                    raise
                log.info("Virtual unavailable (%s), falling back to IIT Agent", e)

        # Fallback: IIT Agent JSON-RPC
        from .iit_client import IITClient, IITAgentNotFound
        try:
            client = IITClient.auto_discover(origin=self.sedo_url)
            log.info("Backend: IIT Agent JSON-RPC (%s:%d)", client.host, client.port)
            return IITAgentAdapter(client, cert_index=cert_index or 0)
        except IITAgentNotFound as e:
            raise RuntimeError(f"No working backend: {e}")

    @staticmethod
    def _discover_opensc_mechanism(signer, module_path: str, default: str) -> str:
        """
        DSTU 4145 mechanism as the token itself reports it.

        --list-mechanisms needs no PIN, so this costs no attempt; the policy
        is the same choose_sign_mechanism the PyKCS11 backends use. The name
        of the module is not enough: an unknown module fell back to the IIT id,
        and Av337CryptokiD.dll (ST-338) turned out to expose IIT ids, not the
        0x352 assumed for "Avtor". ``default`` (name-based) is used only when
        the list cannot be read.
        """
        import subprocess
        from .mechanism_ids import choose_sign_mechanism
        try:
            mech = choose_sign_mechanism(signer.sign_mechanism_ids())
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
            log.warning("No usable mechanism list from %s (%s); falling back "
                        "to %s by module name", module_path, e, default)
            return default
        log.info("Mechanism 0x%08X chosen from the token's list", mech)
        return f"0x{mech:08X}"

    @staticmethod
    def _find_key_file() -> Optional[str]:
        """Search standard locations for Key-6.dat (virtual token auto-detect)."""
        wine_prefix = os.environ.get("WINEPREFIX")
        if wine_prefix:
            wine_candidate = Path(wine_prefix) / "drive_c" / "sedo-libs" / "Key-6.dat"
            if wine_candidate.exists():
                return str(wine_candidate)

        for p in KEY_FILE_SEARCH_PATHS:
            if p.exists():
                return str(p)
        return None

    # ─── Ключі за ролями ─────────────────────────────────────

    def login(self, role: str, pin: str) -> None:
        """C_Login for the profile that holds ``role`` (auth / sign)."""
        signer = self.signers[role]
        profile = self.profiles.get(role)
        name = profile.name if profile else "default"
        log.info("Logging in to token (%s key, profile %s)...", role, name)
        if profile is not None and profile.slot is not None:
            signer.login(pin, slot=profile.slot)      # the agent refuses it, before the PIN
        else:
            signer.login(pin)

    def sign_document(self, data: bytes) -> bytes:
        """
        Sign with the ``sign`` profile (the document key, as opposed to the
        login key). Requires ``login("sign", pin)`` first unless both roles
        share one profile and authorize() already logged in.

        SEDO's own document-signing endpoints are not implemented yet (they
        need a Fiddler capture); this is the primitive they will use, and what
        `--sign-file` exercises today.
        """
        return self.signers["sign"].sign(data)

    # ─── Авторизація ─────────────────────────────────────────

    def authorize(self, pin: str) -> None:
        """
        Повний flow: login у токен → challenge від СЕДО → підпис → verify.

        Повертає None при успіху, кидає RuntimeError якщо жоден flow не
        спрацював.

        Точні URL-endpoints СЕДО ЗСУ уточнюються Fiddler-ом (30 хв роботи).
        Поки що — 3 можливі flow.
        """
        self.login("auth", pin)

        cert = self.signer.get_certificate()
        log.info("Got certificate: %d bytes", len(cert))

        # Пробуємо три flow
        errors = []
        for flow_name, flow_fn in [
            ("oidc", self._flow_oidc),
            ("direct_kep", self._flow_direct_kep),
            ("cms_post", self._flow_cms_post),
        ]:
            log.info("Trying flow: %s", flow_name)
            try:
                if flow_fn(cert):
                    log.info("✓ Authorized via %s", flow_name)
                    return
            except NotImplementedError as e:
                log.debug("%s flow not implemented: %s", flow_name, e)
            except (requests.RequestException, ValueError, RuntimeError) as e:
                # RuntimeError is what every backend raises for a real token
                # failure (CKR_*, "sign failed: …", no mechanism). At DEBUG it
                # was invisible without -v, and the operator only saw "run
                # Fiddler" — pointing at the wrong root cause entirely.
                log.warning("%s flow failed: %s", flow_name, e)
                errors.append(f"{flow_name}: {e}")

        detail = f" Errors: {'; '.join(errors)}." if errors else ""
        raise RuntimeError(
            "All auth flows failed." + detail +
            " If no error above is a token/signing error, run a Fiddler "
            "capture of a live login to identify the real SEDO flow, then "
            "update the _flow_* methods."
        )

    # The flows take no PIN: login() already used it, and every frame that
    # holds it is one more place a locals-dumping tool (pytest --showlocals,
    # Sentry, cgitb) can print it from.

    def _flow_oidc(self, cert: bytes) -> bool:
        """СЕДО → redirect → id.gov.ua КЕП login → redirect назад."""
        r = self.session.get(f"{self.sedo_url}/auth/login",
                             allow_redirects=False, timeout=10)
        location = r.headers.get("Location", "")
        if "id.gov.ua" not in location:
            return False
        log.info("OIDC flow detected, IdP: %s", location)
        # TODO: implement id.gov.ua OIDC dance
        # Це окремий протокол, потребує окремої розвідки
        return False

    def _flow_direct_kep(self, cert: bytes) -> bool:
        """Сайт дає challenge, ми підписуємо, відправляємо."""
        candidates = [
            f"{self.sedo_url}/api/auth/kep/init",
            f"{self.sedo_url}/auth/kep/challenge",
            f"{self.sedo_url}/login/kep/init",
        ]
        for url in candidates:
            try:
                r = self.session.post(url, timeout=10)
                if r.status_code != 200:
                    continue
                data = r.json()
                # These are GUESSED endpoints: a generic handler answering
                # 200 [] or 200 "ok" is plausible. .get() on that raised
                # AttributeError, which no except here or in authorize()
                # caught — the remaining candidates were never tried.
                if not isinstance(data, dict):
                    log.debug("%s: 200 with non-object JSON (%s), next candidate",
                              url, type(data).__name__)
                    continue
                challenge = data.get("challenge") or data.get("nonce") or data.get("data")
                if not challenge or not isinstance(challenge, (str, bytes)):
                    continue

                log.info("Got challenge (%d %s)", len(challenge),
                         "chars" if isinstance(challenge, str) else "bytes")
                if isinstance(challenge, str):
                    # Strict decode: a plaintext nonce is NOT valid base64 and
                    # must be signed as-is, not silently mangled by b64decode.
                    try:
                        challenge_bytes = base64.b64decode(challenge, validate=True)
                    except (binascii.Error, ValueError):
                        challenge_bytes = challenge.encode()
                else:
                    challenge_bytes = challenge

                _check_challenge(challenge_bytes)
                log.info("Signing the challenge: %d bytes, sha256 %s", len(challenge_bytes),
                         hashlib.sha256(challenge_bytes).hexdigest())
                signature = self.signer.sign(challenge_bytes)
                log.info("Signature: %d bytes, format %s", len(signature),
                         getattr(self.signer, "signature_format", "unknown"))

                # Замінюємо лише останній сегмент шляху, не випадкові підрядки
                verify_url = url.rsplit("/", 1)[0] + "/verify"
                r2 = self.session.post(verify_url, json={
                    "signature": base64.b64encode(signature).decode(),
                    "certificate": base64.b64encode(cert).decode(),
                    "session_id": data.get("session_id") or data.get("id"),
                }, timeout=10)
                if _verify_accepted(r2):
                    return True
                # Verify failed on this guessed endpoint — keep probing the
                # remaining candidates instead of aborting on the first 200/init.
                log.info("verify rejected by %s: HTTP %s", verify_url,
                         getattr(r2, "status_code", "?"))
                continue
            except (requests.RequestException, ValueError):
                continue
        return False

    def _flow_cms_post(self, cert: bytes) -> bool:
        """Повний CAdES-BES підпис, який відправляється на сервер."""
        raise NotImplementedError(
            "CMS POST flow requires Fiddler capture of real SEDO auth "
            "to know exact endpoint and signed payload format"
        )

    # ─── Робота з документами ────────────────────────────────

    def fetch_inbox(self, since: Optional[str] = None) -> list:
        """
        Усі документи inbox, з усіх сторінок.

        Схема пагінації ЗДОГАДАНА (Fiddler-запису ще немає): рядок ``next`` у
        відповіді — посилання на наступну сторінку, абсолютне або відносне.
        Посилання непрозоре: воно саме несе свої параметри, ``since`` іде лише
        в перший запит. Без ``next`` поведінка та сама, що й до пагінації.

        Помилка, а не неповний список: ``next`` на інший хост чи з https на
        http (сесійний cookie туди не йде), повтор уже пройденої сторінки,
        понад ``INBOX_MAX_PAGES`` сторінок. ``next`` не рядком (номер сторінки,
        ``true``) — незнайома схема: попередження і лише вже прочитані
        сторінки, як було до пагінації. Документ, що трапився на двох
        сторінках (зсув, коли посеред обходу приходять нові), лишається один.
        """
        url = f"{self.sedo_url}/api/documents/inbox"
        params = {"since": since} if since else {}
        docs, seen_ids, visited = [], set(), {url}
        for page in range(1, INBOX_MAX_PAGES + 1):
            r = self.session.get(url, params=params, timeout=30)
            r.raise_for_status()
            try:
                data = r.json()
            except RecursionError:
                # Python 3.11's decoder on JSON nested thousands deep; the
                # message it carries says nothing about the inbox.
                raise ValueError("Unexpected inbox response: JSON nested too deep") from None
            except ValueError as e:
                # Mostly the login page of an expired session, 200 text/html;
                # the decoder's own text ("Expecting value: line 1") hid that.
                raise ValueError("Unexpected inbox response: not JSON (HTML? the session "
                                 f"has probably expired): {e}") from e
            if not isinstance(data, dict):
                raise ValueError(f"Unexpected inbox response: {type(data).__name__}, "
                                 "expected an object with 'documents'")
            # {"error": "session expired"} with status 200, or a list under
            # another key: both were "Документів: 0" and exit code 0, a daily
            # run that reports success and never fetches anything.
            if data.get("error"):
                raise ValueError(f"SEDO refused the inbox request: {str(data['error'])[:200]}")
            if "documents" not in data:
                raise ValueError("Unexpected inbox response: no 'documents' key (keys: "
                                 f"{', '.join(sorted(map(str, data))[:20]) or 'none'})")
            batch = data["documents"]
            if not isinstance(batch, list):
                raise ValueError(f"Unexpected 'documents' type: {type(batch).__name__}")
            for doc in batch:
                doc_id = doc.get("id") if isinstance(doc, dict) else None
                if isinstance(doc_id, (str, int)):
                    if doc_id in seen_ids:
                        continue
                    seen_ids.add(doc_id)
                docs.append(doc)

            nxt = data.get("next")
            if not nxt:
                return docs
            if not isinstance(nxt, str):
                log.warning("Inbox 'next' is a %s, not a link: unknown pagination "
                            "scheme, using the %d page(s) read so far",
                            type(nxt).__name__, page)
                return docs
            url = self._inbox_next_url(url, nxt)
            if url in visited:
                raise ValueError(f"Inbox pagination loops back to {url}")
            visited.add(url)
            params = {}
            log.info("Inbox page %d: %d document(s), next page", page, len(batch))
        raise ValueError(f"Inbox has more than {INBOX_MAX_PAGES} pages; "
                         "refusing to page further")

    def _inbox_next_url(self, current: str, nxt: str) -> str:
        """
        Absolute URL of ``next``; only on the SEDO origin itself.

        The origin is checked twice: on the link as urllib reads it, and on the
        URL requests will actually send. The two parse differently:
        for ``https://other.example\\@sedo.mod.gov.ua/`` urlsplit takes the
        host after "@" (the SEDO one), requests the one before the backslash —
        the check passed and the next page was fetched from another host. A link
        with credentials in it (``user@host``) is refused as well: requests
        would turn them into an Authorization header.
        """
        target = urljoin(current, nxt)
        home = _origin(self.sedo_url)
        sent = requests.Request("GET", target).prepare().url    # InvalidURL: a RequestException
        t = urlsplit(sent)
        if _origin(target) != home or _origin(sent) != home or "@" in t.netloc:
            o = urlsplit(self.sedo_url)
            raise ValueError(f"Inbox 'next' leaves {o.scheme}://{o.netloc}: "
                             f"{t.scheme}://{t.netloc}; not following it")
        return target

    def download_document(self, doc_id, output_dir: Path) -> Path:
        # A JSON API sends ids as numbers as often as strings (fetch_inbox
        # already de-duplicates both). Decimal digits are a safe file name;
        # refusing them stopped the whole run at the first document.
        if isinstance(doc_id, int) and not isinstance(doc_id, bool) and doc_id >= 0:
            doc_id = str(doc_id)
        doc_id = _safe_doc_id(doc_id)
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        r = self.session.get(
            f"{self.sedo_url}/api/documents/{quote(doc_id, safe='')}/export",
            timeout=60)
        r.raise_for_status()
        body = _document_body(doc_id, r)
        output = output_dir / f"{doc_id}.zip"
        _write_atomic(output, body)
        return output

    def download_all(self, docs: list, output_dir: Path) -> int:
        """
        Every document of ``docs``; returns how many were NOT saved.

        One document SEDO fails on (404, 500, an empty body, an id that cannot
        be a file name) no longer stops the ones after it: the daily run asks
        for a day only once or twice, so whatever came after the bad document
        was never fetched. The run goes on, and the caller exits with an error.

        Raises when going on is pointless: an expired session (SessionExpired,
        HTTP 401), SEDO unreachable MAX_OFFLINE_IN_A_ROW times in a row, a
        local error such as a full disk.
        """
        missed = offline = 0
        for doc in docs:
            doc_id = doc.get("id") if isinstance(doc, dict) else None
            if doc_id is None or doc_id == "":
                # Skipped with exit code 0 before: with the id under another
                # key every document was, and the run still reported success.
                if isinstance(doc, dict):
                    log.warning("Document without id, skipping: %s", doc.get("title", doc))
                else:
                    log.warning("Document entry is not an object, skipping: %r", doc)
                missed += 1
                continue
            try:
                path = self.download_document(doc_id, output_dir)
            except SessionExpired:
                raise
            except (requests.ConnectionError, requests.Timeout) as e:
                missed, offline = missed + 1, offline + 1
                log.error("✗ document %r: %s", doc_id, e)
                if offline >= MAX_OFFLINE_IN_A_ROW:
                    raise RuntimeError(f"SEDO does not answer: {offline} documents in a row "
                                       "failed, stopping") from e
            except (requests.RequestException, ValueError) as e:
                if getattr(getattr(e, "response", None), "status_code", None) == 401:
                    raise
                missed, offline = missed + 1, 0
                log.error("✗ document %r: %s", doc_id, e)
            else:
                offline = 0
                print(f"  ✓ {path.name}")
        return missed

    def __enter__(self):
        return self

    @staticmethod
    def _release(signer) -> Optional[Exception]:
        """logout() + close() of one backend; the error instead of raising it."""
        try:
            try:
                signer.logout()
            finally:
                close = getattr(signer, "close", None)
                if callable(close):
                    close()
        except Exception as e:
            return e
        return None

    def close(self) -> None:
        """Log out, release every backend (DLL / agent connection), close HTTP."""
        distinct = []
        for signer in self.signers.values():
            if all(signer is not s for s in distinct):
                distinct.append(signer)
        first_error = None
        for signer in distinct:
            error = self._release(signer)        # keep closing the rest, re-raise the first
            first_error = first_error or error
        self.session.close()
        if first_error is not None:
            raise first_error

    def __exit__(self, *args):
        # Close the HTTP session even if logout() raises, to avoid leaks.
        self.close()
        return False


class IITAgentAdapter:
    """Адаптер IITClient до протоколу Signer."""
    # Agent "Sign" = CAdES-BES CMS SignedData, not a raw C_Sign value.
    signature_format = "cms"

    def __init__(self, client, cert_index: int = 0):
        self._c = client
        self._cert_bytes = None
        self._device = None
        # The agent has no CKA_ID: a profile picks the certificate by its
        # index in EnumOwnCertificates (cert_index in the config).
        self._cert_index = cert_index

    def login(self, pin: str, slot: Optional[int] = None):
        if slot is not None:
            # "auto" with a slot ended up here: TypeError, "unexpected keyword
            # argument 'slot'". Refused before the PIN: the agent would read
            # the key from its first device, not from the slot asked for.
            raise RuntimeError(f"slot = {slot} is set, but the IIT agent has no slots: set "
                               "backend = \"opensc\" (or pkcs11), or remove slot")
        self._c.initialize()
        devices = self._c.enum_key_media_devices()
        if not devices:
            raise RuntimeError("No devices")
        # An object or a number here used to end in KeyError(0) / TypeError,
        # which main() printed as "❌ 0". Checked BEFORE the PIN is sent.
        if not isinstance(devices, list):
            raise RuntimeError("Unexpected EnumKeyMediaDevices result: "
                               f"{type(devices).__name__}, expected a list")
        self._device = devices[0]
        self._c.read_private_key(self._device, pin)
        certs = self._c.enum_own_certificates()
        if not certs:
            raise RuntimeError("No certificates bound to private key")
        if not isinstance(certs, list):
            raise RuntimeError("Unexpected EnumOwnCertificates result: "
                               f"{type(certs).__name__}, expected a list")
        if self._cert_index >= len(certs):
            raise RuntimeError(f"cert_index {self._cert_index} out of range: the key "
                               f"has {len(certs)} certificate(s)")
        cert_info = self._c.get_own_certificate(self._cert_index)
        # get_own_certificate повертає DER у полі 'data' (hex) — див. docs/PROTOCOL-JSON-RPC.md
        # Guard the envelope: None/str would raise TypeError on `in`/subscript.
        if not isinstance(cert_info, dict):
            raise RuntimeError(
                f"Unexpected GetOwnCertificate result: {type(cert_info).__name__}"
            )
        if "data" in cert_info:
            self._cert_bytes = self._decode_cert(cert_info["data"])
        elif "certificate" in cert_info:
            self._cert_bytes = self._decode_cert(cert_info["certificate"])
        else:
            raise RuntimeError(
                f"Unknown cert envelope; keys: {list(cert_info.keys())}"
            )

    @staticmethod
    def _decode_cert(value) -> bytes:
        """DER may arrive as hex or base64 — try hex first, then strict base64."""
        if not isinstance(value, str):
            raise RuntimeError(f"Certificate field is not a string: {type(value).__name__}")
        # "" and " " are valid hex for zero bytes: login() "succeeded" and
        # authorize() went on to send a certificate of 0 bytes.
        if not value.strip():
            raise RuntimeError("Certificate field is empty")
        try:
            return bytes.fromhex(value)
        except ValueError:
            pass
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as e:
            raise RuntimeError(f"Certificate is neither hex nor base64: {e}") from e

    def get_certificate(self) -> bytes:
        if self._cert_bytes is None:
            raise RuntimeError("Not logged in")
        return self._cert_bytes

    def sign(self, data: bytes) -> bytes:
        if self._cert_bytes is None:
            raise RuntimeError("Not logged in")
        return self._c.sign_data(data)

    def logout(self):
        # Never let teardown raise: a lost agent here would mask the real
        # error raised inside the with-block (see finalize()).
        from .iit_client import IITError
        try:
            self._c.finalize()
        except IITError as e:
            log.warning("IIT agent finalize failed (ignored): %s", e)

    def close(self) -> None:
        """Close the agent HTTP connection pool (after logout)."""
        self._c.close()


# ═══════════════════════════════════════════════════════════════

def _build_parser():
    """CLI argument parser (separate so tests can inspect real choices)."""
    import argparse

    parser = argparse.ArgumentParser(description="SEDO ЗСУ automation")
    # No defaults here for what the config can set: with default=SEDO_MOD_URL
    # and "auto" an explicit --url https://sedo.mod.gov.ua or --backend auto
    # could not be told from "not given", and the config silently won.
    parser.add_argument("--url",
                        help=f"СЕДО URL (default: [sedo].url or {SEDO_MOD_URL})")
    parser.add_argument("--backend", default=None,
                        choices=list(_BACKENDS),
                        help="Signing backend of the login key (default: from the "
                             "config, else auto)")
    parser.add_argument("--module", help="Path to PKCS#11 module DLL (or $SEDO_MODULE; "
                                         "auto-discovery also searches $SEDO_MODULE_DIRS)")
    parser.add_argument("--key-file",
                        help="Path to Key-6.dat (virtual backend). NOTE: the "
                             "virtual DLL locates Key-N.dat from its own "
                             "configured directory; this flag only validates.")
    parser.add_argument("--pin",
                        help="Token PIN. Visible in the process list — prefer "
                             "the SEDO_PIN environment variable or the prompt.")
    parser.add_argument("--config", help="config_local.toml to use instead of the one next "
                                             "to the client (or $SEDO_CONFIG)")
    parser.add_argument("--show-config", action="store_true",
                        help="Print the merged configuration (PINs redacted) and exit")
    parser.add_argument("--check", action="store_true",
                        help="Check every key profile against this machine without a PIN "
                             "(module, bitness, pkcs11-tool, token, mechanism, CKA_IDs) and exit")
    parser.add_argument("--sign-file", metavar="FILE",
                        help="Sign FILE with the 'sign' profile and exit (checks the "
                             "document key without touching SEDO)")
    parser.add_argument("--signature-out", metavar="PATH",
                        help="Where to write the signature (default: FILE.sig)")
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--since", help="Fetch docs since YYYY-MM-DD")
    parser.add_argument("--output", default=None,
                        help="Download directory (default: [sedo].output or ./downloads)")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def _pin_or_exit(profile, argv_pin, allow_generic_env: bool) -> str:
    """
    resolve_profile_pin, with a bad ``pin_file`` reported like any other
    config error (exit 2). It raised ConfigError outside every ``try``: a
    missing or unreadable PIN file ended in a traceback.
    """
    try:
        return resolve_profile_pin(profile, argv_pin, allow_generic_env=allow_generic_env)
    except ConfigError as e:
        log.error("❌ config: %s", e)
        sys.exit(2)


def _apply_flags(config: Config, args) -> None:
    """
    Command-line flags over the merged config, once, for every mode.

    --check and --sign-file never saw them: `--check --module X` checked the
    config's module, and `--sign-file F --backend opensc --module X` signed
    with whatever "auto" found, both without a word. The key flags describe
    the login key (the ``auth`` profile), as they always did.
    """
    auth = config.profile("auth")
    if args.backend:
        auth.backend = args.backend
    if args.module:
        auth.module = args.module
    if args.key_file:
        auth.key_file = args.key_file
    if args.url is not None:
        config.sedo_url = check_sedo_url(args.url, "--url")
    if args.output:
        config.output = args.output
    if args.since is not None:
        config.since = check_since(args.since, "--since")


def _sign_file(args, config: Config) -> None:
    """--sign-file: the document key alone, no SEDO, no auth login."""
    auth, sign = config.profile("auth"), config.profile("sign")
    same_key = auth.name == sign.name
    source = Path(args.sign_file)
    out = Path(args.signature_out or args.sign_file + ".sig")
    # Before the PIN: a typo in the file name cost a login to the token first.
    try:
        data = source.read_bytes()
    except OSError as e:
        log.error("❌ %s", e)
        sys.exit(1)
    if same_file(source, out):
        log.error("❌ --signature-out is the document itself (%s): the signature would "
                  "replace it", source)
        sys.exit(2)
    if not same_key and (args.backend or args.module or args.key_file):
        log.warning("--backend / --module / --key-file describe the login key (%s); the "
                    "document is signed with the profile %s from the config",
                    auth.name, sign.name)
    # The generic SEDO_PIN is the login key's PIN — it reaches this key only
    # when it IS that key.
    pin = _pin_or_exit(sign, args.pin, allow_generic_env=same_key)
    try:
        with SEDOClient(sedo_url=config.sedo_url, config=config, roles=("sign",)) as sedo:
            sedo.login("sign", pin)
            signature = sedo.sign_document(data)
            _write_atomic(out, signature)
            fmt = getattr(sedo.signers["sign"], "signature_format", "?")
            print(f"✓ Signature: {out} ({len(signature)} bytes, {fmt}, "
                  f"profile {sign.name})")
    except Exception as e:
        log.error("❌ %s", e)
        sys.exit(1)


def main():
    force_utf8_io()

    args = _build_parser().parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    try:
        config = load_config(local_path=args.config)
        _apply_flags(config, args)
    except ConfigError as e:
        log.error("❌ config: %s", e)
        sys.exit(2)
    if args.show_config:
        import json
        print(json.dumps(redacted(config), ensure_ascii=False, indent=2))
        return
    if args.check:
        from .check import run_checks
        if not args.verbose:          # the report is the output; keep INFO noise out
            logging.getLogger().setLevel(logging.WARNING)
        report = run_checks(config)
        print(report.render())
        sys.exit(0 if report.ok else 1)

    if args.sign_file:
        _sign_file(args, config)
        return

    output_dir = Path(config.output)
    if args.fetch:
        # Before the PIN: --output that is a file, or a read-only place, was a
        # traceback after the login.
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            log.error("❌ --output: %s", e)
            sys.exit(1)

    # PIN precedence: --pin (argv, least safe) → $SEDO_PIN_<PROFILE> → SEDO_PIN
    # → pin_file → prompt. An empty PIN exits here instead of costing an attempt.
    args.pin = _pin_or_exit(config.profile("auth"), args.pin, allow_generic_env=True)

    missed = total = 0
    try:
        with SEDOClient(sedo_url=config.sedo_url, config=config) as sedo:
            sedo.authorize(args.pin)
            print("✓ Авторизація успішна")

            if args.fetch:
                docs = sedo.fetch_inbox(since=config.since)
                print(f"📄 Документів: {len(docs)}")
                total = len(docs)
                missed = sedo.download_all(docs, output_dir)
    except Exception as e:
        log.error("❌ %s", e)
        sys.exit(1)
    if missed:
        # On stdout too: the Telegram report reads the counts from there.
        print(f"⚠ Не завантажено: {missed} з {total}")
        log.error("❌ %d of %d document(s) not downloaded, see above", missed, total)
        sys.exit(1)


if __name__ == "__main__":
    main()
