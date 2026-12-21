"""Fuzz sedo/client.py against a SEDO double that answers anything."""
import base64
import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import requests

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))
from common import N, PIN, exc_chain_text, finding, main, response, tb_key, trap_logs  # noqa: E402
from strategies import JSON, SET, dumps, texts  # noqa: E402
from hypothesis import given, settings, strategies as st  # noqa: E402

import sedo.client as sc  # noqa: E402

SEDO = "https://sedo.mod.gov.ua"
SAFE = re.compile(r"[A-Za-z0-9._-]{1,128}")

# ── document ids ──────────────────────────────────────────────────────────────
ids = st.one_of(
    texts, st.integers(), st.none(), st.booleans(), st.floats(), st.lists(st.integers(), max_size=2),
    st.text(alphabet="abcXYZ019._-\n\r\t /\\:\x00", max_size=10),
    st.sampled_from(["a\n", "a\r", "abc.", "con", "COM1.txt", "LPT9", "nul.zip", "a..b", ".", "..",
                     "-", "a" * 128, "a" * 129, "CONIN$", "aux.", "~", "a b", "1", "0"]),
)


@settings(**SET)
@given(ids)
def fuzz_safe_doc_id(doc_id):
    try:
        out = sc._safe_doc_id(doc_id)
    except ValueError:
        return
    except Exception as e:
        finding("_safe_doc_id: " + tb_key(e), doc_id, e)
        return
    if not isinstance(out, str) or not SAFE.fullmatch(out):
        finding("_safe_doc_id accepts an id outside [A-Za-z0-9._-]{1,128}", doc_id, repr(out))
    name = f"{out}.zip"
    if Path("/out", name).resolve().parent != Path("/out"):
        finding("_safe_doc_id: file name escapes the output dir", doc_id, name)


# ── next links ────────────────────────────────────────────────────────────────
hosts = st.sampled_from(["sedo.mod.gov.ua", "SEDO.MOD.GOV.UA", "evil.example", "sedo.mod.gov.ua.evil.example",
                         "127.0.0.1", "[::1]", "[::1", "sedo.mod.gov.ua.", "sedo.mod.gov.ua:443",
                         "sedo.mod.gov.ua:0", "sedo.mod.gov.ua:444", "sedo.mod.gov.ua:abc",
                         "sedo.mod.gov.ua:", "evil.example:443", "", "sedo。mod.gov.ua", "ѕedo.mod.gov.ua"])
seps = st.sampled_from(["@", "\\@", "#@", "?@", "/@", "\\", "%40", "%5c@", " @", "\t", "\n", ":@", ";@", "%2f@"])
schemes = st.sampled_from(["https://", "http://", "HTTPS://", "//", "https:", "https:/", "https:\\\\", "\\\\",
                           "/\\", "ftp://", "javascript:", "file://", "", " https://", "\thttps://", "ht\ntps://"])
paths = st.sampled_from(["", "/", "/api/documents/inbox?page=2", "?page=2", "page2", "../x", "/..//evil.example/",
                         "#frag", "/%2e%2e/", "/a\\b", "//", "/\n", "/ ", "/x?y=\x00", "/é"])


@st.composite
def links(draw):
    kind = draw(st.integers(0, 5))
    if kind == 0:
        return draw(paths)
    if kind == 1:
        return draw(schemes) + draw(hosts) + draw(paths)
    if kind == 2:
        return draw(schemes) + draw(hosts) + draw(seps) + draw(hosts) + draw(paths)
    if kind == 3:
        return draw(schemes) + draw(hosts) + draw(seps) + draw(hosts) + draw(seps) + draw(hosts) + draw(paths)
    if kind == 4:
        return draw(st.text(alphabet="htps:/\\@.#?[]%0a\n\t sedomgvu", max_size=40))
    return draw(texts)


def _effective_origin(url, params=None):
    """Where requests would really connect for this URL (after its own normalisation)."""
    prepared = requests.Request("GET", url, params=params).prepare()
    p = urlsplit(prepared.url)
    return (p.scheme.lower(), p.hostname or "", p.port or {"https": 443, "http": 80}.get(p.scheme.lower()))


class Session:
    """Answers GET/POST from a script of responses; records every URL asked."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []
        self.headers = {}

    def _next(self, method, url, **kw):
        self.calls.append((method, url, kw))
        if not self.replies:
            return response(404, b"")
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    def get(self, url, **kw):
        return self._next("GET", url, **kw)

    def post(self, url, **kw):
        return self._next("POST", url, **kw)

    def close(self):
        pass


docs = st.one_of(JSON, st.fixed_dictionaries({"id": ids}, optional={"title": JSON}))
pages = st.one_of(
    JSON,
    st.fixed_dictionaries({}, optional={"documents": st.one_of(JSON, st.lists(docs, max_size=4)),
                                        "next": st.one_of(JSON, links())}),
)
bodies = st.one_of(pages.map(dumps), st.binary(max_size=40),
                   st.sampled_from([b"", b"<html>", b"[" * 3000, b'{"documents":[],"next":1e999}',
                                    b"\xef\xbb\xbf{}", b"\xff\xfe{\x00}\x00", b'{"documents": NaN}']))
statuses = st.sampled_from([200, 200, 200, 200, 201, 204, 301, 302, 401, 403, 404, 500])
ctypes = st.sampled_from(["application/json", "application/json; charset=utf-8", "text/html",
                          "application/json; charset=utf-16", "application/zip", None, "", "text/plain; charset=cp1251"])
replies = st.builds(lambda s, b, c: response(s, b, c), statuses, bodies, ctypes)

ALLOWED = (ValueError, requests.RequestException)


def _client(reply_list):
    c = sc.SEDOClient.__new__(sc.SEDOClient)
    c.sedo_url = SEDO
    c.session = Session(reply_list)
    c.signers, c.profiles, c.config = {}, {}, None
    return c


@settings(**SET)
@given(st.lists(replies, min_size=1, max_size=4), st.one_of(st.none(), texts))
def fuzz_fetch_inbox(reply_list, since):
    c = _client(reply_list)
    try:
        out = c.fetch_inbox(since=since)
    except ALLOWED:
        out = None
    except RecursionError as e:
        finding("fetch_inbox: RecursionError on deeply nested JSON", "[[[[…", e)
        out = None
    except Exception as e:
        finding("fetch_inbox: " + tb_key(e), [r.content for r in reply_list], e)
        out = None
    if out is not None and not isinstance(out, list):
        finding("fetch_inbox returns a non-list", out)
    want = sc._origin(SEDO)
    for _m, url, kw in c.session.calls:
        try:
            got = _effective_origin(url, kw.get("params"))
        except (requests.RequestException, ValueError, UnicodeError):
            continue                              # requests itself would refuse to send
        if got != want:
            finding("fetch_inbox follows 'next' to another origin (URL parser differential)",
                    url, f"requests connects to {got}, SEDO is {want}")


@settings(**SET)
@given(links())
def fuzz_next_url(nxt):
    c = _client([])
    try:
        target = c._inbox_next_url(SEDO + "/api/documents/inbox", nxt)
    except ValueError:
        return
    except Exception as e:
        finding("_inbox_next_url: " + tb_key(e), nxt, e)
        return
    try:
        got = _effective_origin(target)
    except (requests.RequestException, ValueError, UnicodeError):
        return
    if got != sc._origin(SEDO):
        finding("_inbox_next_url accepts a link requests sends elsewhere", nxt,
                f"target {target!r} → requests connects to {got}")


@settings(**SET)
@given(st.binary(max_size=60), ctypes, st.booleans())
def fuzz_document_body(body, ctype, redirected):
    r = response(200, body, ctype, history=[response(302)] if redirected else [])
    try:
        out = sc._document_body("doc1", r)
    except ValueError:
        return
    except Exception as e:
        finding("_document_body: " + tb_key(e), (body, ctype), e)
        return
    if out != body or not out:
        finding("_document_body changes or accepts an empty body", (body, ctype))
    if re.match(rb"\s*<(!doctype html|html)", out[:200], re.I):
        finding("_document_body accepts an HTML page", (body, ctype))


@settings(**SET)
@given(statuses, st.one_of(JSON.map(dumps), st.binary(max_size=30)), ctypes)
def fuzz_verify_accepted(status, body, ctype):
    r = response(status, body, ctype)
    try:
        out = sc._verify_accepted(r)
    except RecursionError:
        return
    except Exception as e:
        finding("_verify_accepted: " + tb_key(e), (status, body, ctype), e)
        return
    if out is True and not 200 <= status < 300:
        finding("_verify_accepted accepts a non-2xx", (status, body))


class Signer:
    signature_format = "raw"

    def __init__(self):
        self.signed = []

    def login(self, pin):
        assert pin == PIN

    def get_certificate(self):
        return b"\x30\x03cer"

    def sign(self, data):
        if not isinstance(data, bytes):
            raise TypeError(f"sign() got {type(data).__name__}")
        self.signed.append(data)
        return b"\x01\x02sig"

    def logout(self):
        pass


kep = st.one_of(JSON, st.fixed_dictionaries({}, optional={
    "challenge": st.one_of(JSON, st.text(max_size=20), st.sampled_from(["QUJD", "====", "    ", "\ud800", "é"])),
    "nonce": JSON, "data": JSON, "session_id": JSON, "id": JSON}))
kep_replies = st.builds(lambda s, b, c: response(s, b, c), statuses,
                        st.one_of(kep.map(dumps), st.binary(max_size=20)), ctypes)


@settings(**SET)
@given(st.lists(kep_replies, max_size=7))
def fuzz_authorize(reply_list):
    c = _client(reply_list)
    signer = Signer()
    c.signers = {"auth": signer, "sign": signer}
    c.profiles = {"auth": None, "sign": None}
    c.signer = signer
    trap = trap_logs()
    try:
        c.authorize(PIN)
    except RuntimeError as e:
        if PIN in exc_chain_text(e):
            finding("authorize: PIN in the exception", str(e))
    except Exception as e:
        finding("authorize: " + tb_key(e), [r.content for r in reply_list], e)
    if PIN in trap.text():
        finding("authorize: PIN in the log", trap.text()[:300])
    if trap.broken:
        finding("authorize: broken log call", trap.broken[0][:300])
    for _m, url, kw in c.session.calls:
        if PIN in repr((url, kw)):
            finding("authorize: PIN in an HTTP request", (url, kw))
    if b"" in signer.signed:
        finding("authorize signs an EMPTY challenge", [r.content for r in reply_list])
    for data in signer.signed:
        if len(data) > sc.MAX_CHALLENGE or data[:4] in (b"%PDF", b"PK\x03\x04") or _der(data):
            finding("authorize signs a document instead of a one-time code", data[:80])


def _der(data: bytes) -> bool:
    """A whole ASN.1 SEQUENCE / SET: written apart from the client's own check."""
    try:
        tag, first, rest = data[0], data[1], data[2:]
        if tag not in (0x30, 0x31):
            return False
        n = first & 0x7F if first & 0x80 else 0
        size = int.from_bytes(rest[:n], "big") if n else first
        return first != 0x80 and n <= 4 and len(rest) == n + size
    except IndexError:
        return False


documents = st.one_of(
    st.binary(max_size=40).map(lambda b: b"%PDF-1.7" + b), st.binary(max_size=40).map(lambda b: b"PK\x03\x04" + b),
    st.binary(max_size=300).map(lambda b: b"\x31" + (bytes([len(b)]) if len(b) < 128 else
                                                     b"\x82" + len(b).to_bytes(2, "big")) + b),
    st.text(max_size=30).map(lambda t: f"<?xml version='1.0'?><наказ>{t}</наказ>".encode("utf-8", "replace")),
    st.integers(1025, 4000).map(bytes))


@settings(**{**SET, "max_examples": max(200, N // 4)})
@given(st.one_of(documents.map(lambda d: (d, True)), st.binary(min_size=16, max_size=64).map(lambda d: (d, False))),
       st.booleans())
def fuzz_challenge(case, as_text):
    """A document sent as the login challenge is not signed; a random nonce is."""
    data, is_document = case
    is_document = is_document or _der(data) or data[:4] in (b"%PDF", b"PK\x03\x04")
    text = base64.b64encode(data).decode()
    c = _client([response(302, b"", None), response(200, dumps({"nonce" if as_text else "challenge": text}).encode()),
                 response(200, b'{"ok": true}')])
    signer = Signer()
    c.signers, c.profiles, c.signer = {"auth": signer, "sign": signer}, {"auth": None, "sign": None}, signer
    try:
        c.authorize(PIN)
        accepted = True
    except RuntimeError:
        accepted = False
    if is_document and signer.signed:
        finding("a document sent as the challenge is signed", data[:60])
    if not is_document and not (accepted and signer.signed == [data]) and not sc._is_markup(data):
        finding("an ordinary nonce is refused", data)


# ── a day of documents, some of which SEDO fails on ───────────────────────────
ZIP = b"PK\x03\x04" + bytes(20)
exports = st.sampled_from(["zip"] * 6 + ["html", "empty", "404", "500", "401", "timeout", "reset"])
day = st.lists(st.tuples(st.one_of(st.sampled_from(["a", "b", "c-1", 7, 0, "NUL", "../x", "", None, True]),
                                   st.text("abc123", min_size=1, max_size=4)), exports), max_size=8)


@settings(**SET)
@given(day)
def fuzz_download_all(documents):
    """
    Nothing is lost quietly: what download_all() does not count as missed is on
    disk, whole; one bad document does not stop the others; it stops only for an
    expired session or a SEDO that does not answer.
    """
    out = Path(tempfile.mkdtemp(prefix="fzday-"))
    c = _client([])
    kinds = [kind for _, kind in documents]
    asked = []

    def get(url, **kw):
        kind = kinds[order[len(asked)]]
        asked.append(kind)
        if kind == "timeout":
            raise requests.Timeout("read timed out")
        if kind == "reset":
            raise requests.ConnectionError("reset")
        return {"zip": response(200, ZIP, "application/zip"), "empty": response(200, b"", "application/zip"),
                "html": response(200, b"<html>login</html>", "text/html")}.get(kind) or response(int(kind), b"x")

    # Only an id that can be a file name reaches the network at all.
    def safe(doc_id):
        try:
            return sc._safe_doc_id(str(doc_id) if type(doc_id) is int else doc_id)
        except ValueError:
            return None
    order = [i for i, (doc_id, _) in enumerate(documents) if safe(doc_id)]
    c.session = type("S", (), {"get": staticmethod(get)})()
    docs = [{"id": doc_id} for doc_id, _ in documents]
    stopped = None
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            missed = c.download_all(docs, out)
        except (ValueError, RuntimeError, requests.RequestException) as e:
            stopped = e
    done = order[:len(asked)]
    saved = {safe(documents[i][0]) + ".zip" for i in done if kinds[i] == "zip"}
    on_disk = {p.name for p in out.iterdir()}
    if on_disk != saved or any(p.read_bytes() != ZIP for p in out.iterdir()):
        finding("download_all: files on disk are not the documents SEDO gave", documents, (sorted(on_disk), sorted(saved)))
    if stopped is None:
        if missed != len(docs) - sum(kinds[i] == "zip" for i in order):
            finding("download_all: the count of missed documents is wrong", documents, missed)
        if {"html", "401"} & set(asked):
            finding("download_all goes on after the session has expired", documents)
    elif not ({"html", "401"} & set(asked[-1:])
              or (len(asked) >= 3 and all(k in ("timeout", "reset") for k in asked[-3:]))):
        finding("download_all stops although the session works", documents, stopped)
    shutil.rmtree(out, ignore_errors=True)


# ── the whole CLI ─────────────────────────────────────────────────────────────
@settings(**{**SET, "max_examples": max(200, N // 4)})
@given(st.lists(replies, max_size=5), st.booleans())
def fuzz_main(reply_list, with_since):
    tmp = tempfile.mkdtemp(prefix="fzmain-")
    out_dir = Path(tmp) / "out"
    cfg_dir = Path(tmp) / "cfg"
    cfg_dir.mkdir()
    signer = Signer()
    # verify + init must succeed for --fetch to be reached: script them first.
    script = [response(302, b"", None),                                 # /auth/login (oidc: not id.gov.ua)
              response(200, b'{"challenge": "QUJD"}'), response(200, b'{"ok": true}')] + list(reply_list)
    session = Session(script)
    argv = ["sedo_client.py", "--backend", "pkcs11", "--fetch", "--output", str(out_dir)]
    if with_since:
        argv += ["--since", "2026-11-23"]
    old = (sys.argv, sc.requests.Session, sc.SEDOClient._pick_backend, sc.load_config)
    sys.argv = argv
    sc.requests.Session = lambda: session
    sc.SEDOClient._pick_backend = lambda self, *a, **k: signer
    sc.load_config = lambda local_path=None: old[3](client_dir=cfg_dir, local_path=local_path, env={})
    os.environ["SEDO_PIN"] = PIN
    stdout, stderr = io.StringIO(), io.StringIO()
    trap = trap_logs()
    code = None
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            sc.main()
        code = 0
    except SystemExit as e:
        code = e.code
    except BaseException as e:
        finding("main(): uncaught " + tb_key(e), [r.content for r in reply_list], e)
    finally:
        sys.argv, sc.requests.Session, sc.SEDOClient._pick_backend, sc.load_config = old
        logging_text = trap.text()
    everything = stdout.getvalue() + stderr.getvalue() + logging_text
    if PIN in everything:
        finding("main(): PIN in output/log", everything[:300])
    if code not in (0, 1, None):
        finding(f"main(): unexpected exit code {code!r}", [r.content for r in reply_list])
    files = [p for p in Path(tmp).rglob("*") if p.is_file()]
    for p in files:
        if p.parent != out_dir or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}\.zip", p.name):
            finding("main(): file written outside <output>/<safe id>.zip", str(p.relative_to(tmp)))
        elif p.read_bytes()[:1] == b"" or p.stat().st_size == 0:
            finding("main(): empty document saved", p.name)
    m = re.search(r"Документів: (\d+)", stdout.getvalue())
    if code == 0 and not m:
        finding("main(): exit 0 without the 'Документів: N' line the playbook greps", stdout.getvalue())
    if code == 0 and m and int(m.group(1)) and not files:
        finding("main(): exit 0 with documents in the inbox and none saved", stdout.getvalue())
    if any(p.suffix == ".part" for p in files):
        finding("main(): a half-written file is left behind", [p.name for p in files])
    if code == 0 and m:
        n_ok = stdout.getvalue().count("  ✓ ")
        if n_ok != len(files):
            finding("main(): printed ✓ lines != files on disk", (stdout.getvalue(), [p.name for p in files]))
    # A numeric id is what a JSON API most plausibly sends: note when it kills the run.
    if code == 1 and "Unsafe document id" in logging_text:
        mm = re.search(r"Unsafe document id: (\d+)$", logging_text, re.M)
        if mm:
            finding("main(): a numeric document id aborts the whole run", mm.group(0))
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main("sedo/client.py", fuzz_safe_doc_id, fuzz_next_url, fuzz_fetch_inbox, fuzz_document_body,
         fuzz_verify_accepted, fuzz_authorize, fuzz_challenge, fuzz_download_all, fuzz_main)
