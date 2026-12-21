"""
Regressions for the review before 0.39.

The fuzzers were clean, so these came from asking what no harness asked: where
the bytes with the PIN really go, whether --check says what the run then does,
which flags are read and dropped, and what a daily run loses without an error.
Almost every test fails on 0.38; the rest guard what had to stay as it was.
"""
import base64
import hashlib
import http.server
import json
import os
import re
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from sedo import check as chk
from sedo import config as sc
from sedo import iit_client as ic
from sedo import telegram_report as tr
from sedo.client import IITAgentAdapter, SEDOClient, main
from sedo.opensc_signer import OpenSCSigner

ROOT = Path(__file__).resolve().parent.parent
PIN = "Zx81#pin"


# ─── the PIN on its way to the agent ────────────────────────

class _Recorder(http.server.ThreadingHTTPServer):
    """An HTTP server that keeps what it was sent; answers like the agent, or redirects."""

    def __init__(self, location=None):
        self.seen, self.location = [], location
        super().__init__(("127.0.0.1", 0), _RecorderHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.port = self.server_address[1]


class _RecorderHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.seen.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        body = b'{"jsonrpc": "2.0", "id": 1, "result": {}}'
        self.send_response(307 if self.server.location else 200)
        if self.server.location:
            self.send_header("Location", self.server.location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_OPTIONS = do_POST

    def log_message(self, *args):
        pass


@pytest.fixture
def servers():
    made = []

    def make(**kw):
        made.append(_Recorder(**kw))
        return made[-1]
    yield make
    for server in made:
        server.shutdown()
        server.server_close()


@pytest.fixture
def bare_env(monkeypatch):
    for name in list(os.environ):
        if "proxy" in name.lower() or name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
            monkeypatch.delenv(name)
    return monkeypatch


class TestThePinStaysOnTheLoopback:
    """
    requests applies HTTP_PROXY and, on Windows, the system proxy settings to
    127.0.0.1 too: ReadPrivateKey went to the proxy, PIN in clear text, and the
    agent never saw it.
    """

    @pytest.mark.parametrize("var", ["HTTP_PROXY", "http_proxy", "ALL_PROXY"])
    def test_no_proxy_for_the_agent(self, servers, bare_env, var):
        agent, proxy = servers(), servers()
        bare_env.setenv(var, f"http://127.0.0.1:{proxy.port}")
        assert ic.probe_port(port=agent.port) and ic.verify_agent(port=agent.port)
        client = ic.IITClient(port=agent.port)
        client.read_private_key({"devIndex": 0}, PIN)
        assert proxy.seen == [] and any(PIN.encode() in body for body in agent.seen)

    def test_no_redirect_is_followed(self, servers, bare_env):
        other = servers()
        agent = servers(location=f"http://127.0.0.1:{other.port}/json-rpc")
        assert not ic.verify_agent(port=agent.port)
        with pytest.raises(ic.IITRPCError, match="HTTP 307"):
            ic.IITClient(port=agent.port).read_private_key({"devIndex": 0}, PIN)
        assert other.seen == []

    def test_the_ca_bundle_of_the_environment_does_not_replace_ours(self, bare_env):
        bare_env.setenv("REQUESTS_CA_BUNDLE", "/corporate.pem")
        with patch.object(ic, "agent_ca_bundle", return_value="/agent-ca.pem"):
            session = ic.IITClient(use_https=True).session
        settings = session.merge_environment_settings("https://127.0.0.1:8083/", {}, None, None, None)
        assert settings["verify"] == "/agent-ca.pem" and not settings["proxies"]

    def test_a_remote_host_keeps_the_environment(self, bare_env):
        bare_env.setenv("HTTPS_PROXY", "http://proxy.example:3128")
        session = ic.IITClient(host="10.0.0.5", use_https=True).session
        assert session.trust_env and session.verify is True

    @pytest.mark.parametrize("host,url", [
        ("::1", "http://[::1]:8081/json-rpc"), ("[::1]", "http://[::1]:8081/json-rpc"),
        ("LOCALHOST", "http://LOCALHOST:8081/json-rpc"),
    ])
    def test_other_spellings_of_the_loopback(self, bare_env, host, url):
        client = ic.IITClient(host=host)
        assert client.base_url == url and not client.session.trust_env


# ─── two tokens on one machine ──────────────────────────────

@pytest.fixture
def opensc(tmp_path):
    """(module path, calls): an OpenSCSigner world with a recorded pkcs11-tool."""
    tool, dll = tmp_path / "pkcs11-tool", tmp_path / "token.dll"
    tool.write_bytes(b"x")
    dll.write_bytes(b"x")
    calls = []

    def run(cmd, **kw):
        calls.append(cmd[1:])
        if "--output-file" in cmd:
            Path(cmd[cmd.index("--output-file") + 1]).write_bytes(b"\x30\x82")
        out = {"--list-mechanisms": b"mechtype-0x80420031, sign\n",
               "--list-slots": b"Slot 0 (0x0): r\n  token label        : LOGIN\n"
                               b"Slot 1 (0x1): r\n  token label        : SIGN\n"}
        return MagicMock(returncode=0, stderr=b"", stdout=next((v for k, v in out.items() if k in cmd), b""))
    with patch.object(OpenSCSigner, "_find_tool", return_value=str(tool)), \
         patch("sedo.opensc_signer.subprocess.run", side_effect=run):
        yield str(dll), calls


def _config(tmp_path, text):
    (tmp_path / sc.CONFIG_LOCAL).write_text(text, encoding="utf-8")
    return sc.load_config(client_dir=tmp_path, env={})


class TestSlotWithOpenSC:
    """pkcs11-tool without --slot takes the first token: the second one's PIN cost the first an attempt."""

    def test_every_call_with_the_pin_names_the_slot(self, opensc, tmp_path):
        dll, calls = opensc
        cfg = _config(tmp_path, f"[keys.k]\nbackend = 'opensc'\nmodule = {json.dumps(dll)}\nslot = 1\ncert_id = '01'\n")
        with SEDOClient(config=cfg) as client:
            client.login("auth", PIN)
            client.signer.get_certificate()
            client.sign_document(b"x")
        assert len([c for c in calls if "--pin" in c]) == 2
        for call in calls:                              # the mechanism list too: it is that token's
            assert call[call.index("--slot") + 1] == "1", call

    def test_without_a_slot_nothing_changes(self, opensc):
        dll, calls = opensc
        OpenSCSigner(dll).sign_mechanism_ids()
        assert "--slot" not in calls[0]

    def test_the_agent_refuses_a_slot_before_the_pin(self):
        agent = MagicMock()
        with pytest.raises(RuntimeError, match="slot = 1"):
            IITAgentAdapter(agent).login(PIN, slot=1)
        assert agent.mock_calls == []

    def test_an_agent_profile_with_a_slot_is_a_config_error(self, tmp_path):
        with pytest.raises(sc.ConfigError, match=r"\[keys\.k\]\.slot"):
            _config(tmp_path, "[keys.k]\nbackend = 'iit_agent'\nslot = 0\n")


# ─── --check says what the run does ─────────────────────────

class TestCheckMatchesTheRun:
    def _report(self, tmp_path, text):
        rep = chk.run_checks(_config(tmp_path, text))
        return rep, rep.render()

    def test_opensc_finds_the_module_check_found(self, opensc):
        dll, _ = opensc
        with patch("sedo.pkcs11_signer.PKCS11Signer.DEFAULT_MODULE_PATHS", [dll]):
            for backend in ("opensc", "auto"):
                assert SEDOClient(backend=backend).signer._module == dll

    def test_two_tokens_and_no_slot_is_a_warning(self, opensc, tmp_path):
        _, text = self._report(tmp_path, f"[keys.k]\nbackend = 'opensc'\nmodule = {json.dumps(opensc[0])}\n")
        assert "видно 2 токени (слоти 0, 1), а slot не задано" in text

    def test_a_slot_without_a_token(self, opensc, tmp_path):
        rep, text = self._report(tmp_path, f"[keys.k]\nbackend = 'opensc'\nmodule = {json.dumps(opensc[0])}\nslot = 7\n")
        assert not rep.ok and "у слоті 7 токена немає" in text and "LOGIN" in text

    @pytest.mark.parametrize("mech", ["0x80420032", "0x352"])
    def test_a_pinned_mechanism_the_token_does_not_have(self, opensc, tmp_path, mech):
        rep, text = self._report(tmp_path, f"[keys.k]\nbackend = 'opensc'\nmodule = {json.dumps(opensc[0])}\n"
                                           f"mechanism = '{mech}'\n")
        assert not rep.ok and "токен не підтримує" in text

    def test_no_key_file_for_the_virtual_token(self, fake_pykcs11, tmp_path):
        fake_pykcs11.MECHS = {0x80420031: fake_pykcs11.CKF_SIGN}
        dll = tmp_path / "v.dll"
        dll.write_bytes(b"x")
        with patch.object(SEDOClient, "_find_key_file", return_value=None):
            rep, text = self._report(tmp_path, f"[keys.k]\nbackend = 'virtual'\nmodule = {json.dumps(str(dll))}\n")
        assert not rep.ok and "Key-6.dat не знайдено" in text

    def test_a_slot_with_the_agent_chosen_on_the_command_line(self, tmp_path):
        # --backend iit_agent over a profile with a slot: the config cannot refuse it.
        cfg = _config(tmp_path, "[keys.k]\nbackend = 'opensc'\nslot = 1\n")
        cfg.profile("auth").backend = "iit_agent"
        with patch.object(chk, "_check_agent"):
            rep = chk.run_checks(cfg)
        assert not rep.ok and "агент ІІТ слотів не має" in rep.render()

    def test_a_token_error_does_not_hide_the_pin_line(self, tmp_path):
        with patch.object(chk, "_check_opensc", side_effect=RuntimeError("CKR_DEVICE_ERROR")):
            dll = tmp_path / "x.dll"
            dll.write_bytes(b"x")
            _, text = self._report(tmp_path, f"[keys.k]\nbackend = 'opensc'\nmodule = {json.dumps(str(dll))}\n")
        assert "CKR_DEVICE_ERROR" in text and "PIN: " in text

    def test_a_module_that_does_not_load_is_named(self, tmp_path):
        failed = MagicMock(returncode=1, stdout=b"", stderr=b"sc_dlopen failed: wrong ELF class")
        with patch("sedo.opensc_signer.subprocess.run", return_value=failed), \
             pytest.raises(RuntimeError, match="sc_dlopen failed"):
            signer = OpenSCSigner.__new__(OpenSCSigner)
            signer._tool, signer._module, signer._slot = "t", "m", None
            signer.list_slots()


# ─── the command line ───────────────────────────────────────

@pytest.fixture
def cli(tmp_path, monkeypatch):
    """run(*argv, local=…) → exit code; run.picked holds the _pick_backend calls."""
    monkeypatch.setenv("SEDO_PIN_K", PIN)
    monkeypatch.delenv("SEDO_MODULE", raising=False)
    signer = MagicMock(signature_format="raw")
    signer.sign.return_value = b"S" * 64

    def run(*argv, local='[keys.k]\nbackend = "pkcs11"\n'):
        path = tmp_path / "local.toml"
        path.write_text(local + '[roles]\nauth = "k"\nsign = "%s"\n' % ("d" if "[keys.d]" in local else "k"),
                        encoding="utf-8")
        monkeypatch.setattr(sys, "argv", ["sedo-client", "--config", str(path), *map(str, argv)])
        run.picked.clear()

        def pick(self, *a, **k):
            run.picked.append(a)
            return signer
        with patch.object(SEDOClient, "_pick_backend", pick), \
             patch.object(SEDOClient, "authorize", lambda self, pin: run.urls.append(self.sedo_url)):
            try:
                main()
            except SystemExit as e:
                return e.code
        return 0
    run.picked, run.urls, run.signer = [], [], signer
    return run


class TestFlags:
    def test_sign_file_uses_the_key_flags(self, cli, tmp_path):
        doc = tmp_path / "order.pdf"
        doc.write_bytes(b"document")
        assert cli("--sign-file", doc, "--backend", "opensc", "--module", "m.dll") == 0
        assert cli.picked == [("opensc", "m.dll", None)]

    def test_sign_file_with_another_key_says_the_flags_are_not_for_it(self, cli, tmp_path, monkeypatch, caplog):
        monkeypatch.setenv("SEDO_PIN_D", PIN)
        doc = tmp_path / "order.pdf"
        doc.write_bytes(b"document")
        assert cli("--sign-file", doc, "--module", "m.dll",
                   local='[keys.k]\nbackend = "pkcs11"\n[keys.d]\nbackend = "virtual"\n') == 0
        assert cli.picked == [("virtual", None, None)] and "describe the login key" in caplog.text

    def test_check_uses_them_too(self, cli):
        with patch("sedo.check.run_checks", return_value=MagicMock(ok=True, render=lambda: "")) as run:
            assert cli("--check", "--backend", "opensc", "--module", "m.dll") == 0
        profile = run.call_args.args[0].profile("auth")
        assert (profile.backend, profile.module) == ("opensc", "m.dll")

    def test_an_explicit_default_beats_the_config(self, cli):
        local = '[sedo]\nurl = "https://other.example"\n[keys.k]\nbackend = "opensc"\n'
        assert cli("--url", "https://sedo.mod.gov.ua", "--backend", "auto", local=local) == 0
        assert cli.urls == ["https://sedo.mod.gov.ua"] and cli.picked[0][0] == "auto"

    def test_the_signature_never_replaces_the_document(self, cli, tmp_path):
        doc = tmp_path / "order.pdf"
        doc.write_bytes(b"document")
        (tmp_path / "x").mkdir()
        for out in (doc, os.path.join(tmp_path, "x", "..", "order.pdf")):
            assert cli("--sign-file", doc, "--signature-out", out) == 2
        assert doc.read_bytes() == b"document"
        cli.signer.login.assert_not_called()

    def test_a_missing_document_costs_no_login(self, cli, tmp_path):
        assert cli("--sign-file", tmp_path / "typo.pdf") == 1
        cli.signer.login.assert_not_called()

    def test_output_that_is_a_file(self, cli, tmp_path, caplog):
        (tmp_path / "out").write_text("x", encoding="utf-8")
        assert cli("--fetch", "--output", tmp_path / "out") == 1
        assert "--output" in caplog.text and not cli.picked


class TestUrlAndDate:
    @pytest.mark.parametrize("url,match", [
        ("sedo.mod.gov.ua", "must look like"), ("", "must look like"), ("ftp://sedo.mod.gov.ua", "must look like"),
        ("http://sedo.mod.gov.ua", "https://"), ("https://sedo.mod.gov.ua:abc", "not a valid URL"),
        ("https://user:secret@sedo.mod.gov.ua", "user name"), ("https://sedo.mod.gov.ua/?a=1", "without"),
    ])
    def test_refused_before_any_login(self, cli, tmp_path, url, match):
        with pytest.raises(sc.ConfigError, match=re.escape("[sedo].url")) as e:
            _config(tmp_path, f"[sedo]\nurl = {json.dumps(url)}\n")
        assert match in str(e.value) and "secret" not in str(e.value)
        assert cli("--url", url) == 2 and not cli.picked

    @pytest.mark.parametrize("url", ["https://sedo.mod.gov.ua/", "https://sedo.example:8443/app", "http://127.0.0.1:5000"])
    def test_accepted(self, url):
        assert sc.check_sedo_url(url, "x") == url.rstrip("/")

    @pytest.mark.parametrize("since", ["вчора", "2026-13-01", "2026-02-30", "20260101", "2026-1-1", "2026-01-01\n", ""])
    def test_a_date_the_server_would_have_to_guess(self, cli, tmp_path, since):
        with pytest.raises(sc.ConfigError, match=r"\[sedo\]\.since"):
            _config(tmp_path, f"[sedo]\nsince = {json.dumps(since)}\n")
        assert cli("--fetch", "--since", since) == 2 and not cli.picked

    def test_a_toml_date_is_fine(self, tmp_path):
        assert _config(tmp_path, "[sedo]\nsince = 2026-11-01\n").since == "2026-11-01"


class TestStandaloneTools:
    """The three signer CLIs: "❌ reason" and exit code 1, not a traceback."""

    @pytest.mark.parametrize("module,argv", [
        ("sedo.opensc_signer", ["--module", "no-such.dll", "--list-slots"]),
        ("sedo.pkcs11_signer", ["--module", "no-such.dll", "--list-slots"]),
        ("sedo.pkcs11_signer", ["--sign", "no-such-file"]),
    ])
    def test_expected_failures(self, fake_pykcs11, monkeypatch, capsys, module, argv):
        import importlib
        monkeypatch.setattr(sys, "argv", ["tool", *argv])
        with patch.object(OpenSCSigner, "_find_tool", return_value=sys.executable), pytest.raises(SystemExit) as e:
            importlib.import_module(module).main()
        assert e.value.code == 1 and "❌" in capsys.readouterr().err

    def test_a_module_pykcs11_cannot_load(self, fake_pykcs11, tmp_path):
        from sedo.pkcs11_signer import PKCS11Signer
        dll = tmp_path / "32bit.dll"
        dll.write_bytes(b"x")

        def load(self, path):
            raise fake_pykcs11.PyKCS11Error("Load (%1 is not a valid Win32 application)")
        with patch.object(fake_pykcs11.PyKCS11Lib, "load", load), pytest.raises(RuntimeError, match="32bit.dll"):
            PKCS11Signer(str(dll))


# ─── what a daily run used to lose ──────────────────────────

def _http_error(status):
    return requests.HTTPError(f"{status} Server Error", response=MagicMock(status_code=status))


class TestDownloadAll:
    def _client(self, results):
        client = SEDOClient.__new__(SEDOClient)

        def download(doc_id, output_dir):
            r = results[doc_id]
            if isinstance(r, Exception):
                raise r
            return Path(f"{doc_id}.zip")
        client.download_document = MagicMock(side_effect=download)
        return client

    def test_one_bad_document_does_not_stop_the_rest(self, capsys):
        client = self._client({"a": 1, "b": _http_error(500), "c": ValueError("empty response"), "d": 1})
        assert client.download_all([{"id": i} for i in "abcd"], Path(".")) == 2
        assert re.findall(r"✓ (\S+)", capsys.readouterr().out) == ["a.zip", "d.zip"]

    def test_ids_under_another_key_are_not_a_clean_run(self):
        client = self._client({"0": 1})
        assert client.download_all([{"docId": 1}, "junk", {"id": ""}], Path(".")) == 3
        client.download_document.assert_not_called()

    def test_id_zero_is_an_id(self):
        assert self._client({0: 1}).download_all([{"id": 0}], Path(".")) == 0

    @pytest.mark.parametrize("error", [_http_error(401), "html"])
    def test_an_expired_session_stops_at_once(self, error):
        from sedo.client import SessionExpired
        error = SessionExpired("login page") if error == "html" else error
        client = self._client({"a": error, "b": 1})
        with pytest.raises((SessionExpired, requests.HTTPError)):
            client.download_all([{"id": "a"}, {"id": "b"}], Path("."))
        assert client.download_document.call_count == 1

    def test_a_silent_server_is_given_up_after_three(self):
        client = self._client({i: requests.Timeout("read timed out") for i in range(9)})
        with pytest.raises(RuntimeError, match="does not answer"):
            client.download_all([{"id": i} for i in range(9)], Path("."))
        assert client.download_document.call_count == 3

    def test_a_cut_write_leaves_no_document(self, tmp_path):
        client = SEDOClient.__new__(SEDOClient)
        client.sedo_url, client.session = "https://sedo.example", MagicMock()
        client.session.get.return_value = MagicMock(content=b"PK\x03\x04new", headers={}, history=[])
        (tmp_path / "a.zip").write_bytes(b"PK\x03\x04old")
        with patch("sedo.client.os.replace", side_effect=OSError(28, "No space left on device")), \
             pytest.raises(OSError):
            client.download_document("a", tmp_path)
        assert [p.name for p in tmp_path.iterdir()] == ["a.zip"]
        assert (tmp_path / "a.zip").read_bytes() == b"PK\x03\x04old"

    def test_the_run_fails_and_says_how_many(self, cli, tmp_path, capsys):
        with patch.object(SEDOClient, "fetch_inbox", return_value=[{"id": 1}, {"id": 2}]), \
             patch.object(SEDOClient, "download_all", return_value=1):
            assert cli("--fetch", "--output", tmp_path / "out") == 1
        out = capsys.readouterr().out
        assert "Документів: 2" in out and "Не завантажено: 1 з 2" in out
        line = tr._worker_line({"host": "ws01", "rc": 1, "stdout": out})
        assert line == "  ✗ ws01: клієнт завершився з кодом 1 (не завантажено 1 з 2 документів)"


def test_the_first_backend_is_closed_when_the_second_cannot_start(tmp_path):
    # Its module, and with it the token mutex, stayed loaded.
    first = MagicMock()
    cfg = _config(tmp_path, '[keys.a]\n[keys.b]\n[roles]\nauth = "a"\nsign = "b"\n')
    with patch.object(SEDOClient, "_pick_backend", side_effect=[first, RuntimeError("no module")]), \
         pytest.raises(RuntimeError, match="no module"):
        SEDOClient(config=cfg)
    first.logout.assert_called_once()
    first.close.assert_called_once()


def test_close_releases_every_backend_even_after_an_error():
    client = SEDOClient.__new__(SEDOClient)
    bad, good = MagicMock(), MagicMock()
    bad.logout.side_effect = RuntimeError("gone")
    client.signers, client.session = {"auth": bad, "sign": good}, MagicMock()
    with pytest.raises(RuntimeError, match="gone"):
        client.close()
    good.close.assert_called_once()


def test_a_report_without_workers_is_not_green():
    text = tr.build_report({"date": "2026-12-21", "workers": [], "verify": []})
    assert text.startswith("⚠️") and "Жоден воркер не запускався" in text


@pytest.mark.parametrize("name,stop,fetch", [
    ("sedo_daily.yml", "Зупинити якщо клієнт завершився з помилкою", "Fetch на Linux controller"),
    ("sedo_daily_linux.yml", "Stop if the client failed", "Fetch to the controller"),
])
class TestDailyPlaybooks:
    def _text(self, name):
        return (ROOT / "ansible" / "playbooks" / name).read_text(encoding="utf-8")

    def test_since_is_not_today(self, name, stop, fetch):
        # Cron at 08:00 with --since today: whatever came after eight was never fetched.
        text = self._text(name)
        assert re.search(r"--since['\"]?,? *\"?(\{\{ )?fetch_since", text)
        assert "sedo_days_back | default(1)" in text and "* 86400" in text

    def test_what_was_downloaded_reaches_the_controller_before_the_failure(self, name, stop, fetch):
        text = self._text(name)
        assert text.index(f"- name: {fetch}\n") < text.index(f"- name: {stop}\n")


# ─── the PIN on the command line of pkcs11-tool ─────────────

class TestPinForPkcs11Tool:
    """
    OpenSC 0.15+ reads `--pin env:NAME`. 0.14 takes the same text for the PIN:
    seen on a built 0.14 with SoftHSM, CKR_PIN_INCORRECT, a spent attempt. So
    the tool is recognised by its file, and never by trying.
    """

    def _calls(self, opensc, tmp_path, tool_bytes):
        dll, _ = opensc
        tool = tmp_path / "tool"
        tool.write_bytes(tool_bytes)
        seen = []

        def run(cmd, env=None, **kw):
            seen.append((cmd, env))
            if "--output-file" in cmd:
                Path(cmd[cmd.index("--output-file") + 1]).write_bytes(b"\x30\x82")
            return MagicMock(returncode=0, stdout=b"", stderr=b"")
        with patch("sedo.opensc_signer.subprocess.run", side_effect=run):
            signer = OpenSCSigner(dll, pkcs11_tool=str(tool), cert_id="01")
            signer.login(PIN)
            signer.list_objects()
            signer.get_certificate()
            signer.sign(b"x")
            signer.list_mechanisms()
        return seen

    def test_a_new_tool_gets_it_in_its_own_environment(self, opensc, tmp_path, caplog):
        *with_pin, without = self._calls(opensc, tmp_path, b"\x7fELF...OK\0env:\0out")
        assert len(with_pin) == 3
        for cmd, env in with_pin:
            name = cmd[cmd.index("--pin") + 1].removeprefix("env:")
            assert PIN not in " ".join(cmd) and env[name] == PIN
            assert env.items() >= os.environ.items() and name not in os.environ
        assert "--pin" not in without[0] and without[1] is None
        assert "command line" not in caplog.text

    @pytest.mark.parametrize("tool", [b"\x7fELF 0.14", b"", b"#!/bin/sh\n# env: wrapper\n"])
    def test_an_old_tool_or_a_wrapper_gets_the_pin_itself(self, opensc, tmp_path, caplog, tool):
        *with_pin, _ = self._calls(opensc, tmp_path, tool)
        assert all(cmd[cmd.index("--pin") + 1] == PIN and env is None for cmd, env in with_pin)
        assert "visible to other local users" in caplog.text and PIN not in caplog.text

    def test_check_says_which_way_it_goes(self, opensc, tmp_path):
        text = f"[keys.k]\nbackend = 'opensc'\nmodule = {json.dumps(opensc[0])}\n"
        assert "PIN буде видно в списку процесів" in chk.run_checks(_config(tmp_path, text)).render()
        (tmp_path / "pkcs11-tool").write_bytes(b"\0env:\0")
        assert "через змінну середовища" in chk.run_checks(_config(tmp_path, text)).render()


# ─── what the login agrees to sign ──────────────────────────

SIGNED_ATTRIBUTES = b"\x31\x81\x90" + bytes(0x90)          # what a CMS signature is made over


class TestLoginChallenge:
    """The server chooses the bytes, the key is a qualified one: a document must not pass for a nonce."""

    def _authorize(self, challenge):
        client = SEDOClient.__new__(SEDOClient)
        client.sedo_url, client.signer = "https://sedo.example", MagicMock(signature_format="raw")
        client.signer.get_certificate.return_value = b"\x30\x01"
        client.signer.sign.return_value = b"S"
        client.signers, client.profiles, client.session = {"auth": client.signer}, {}, MagicMock()
        client.session.get.return_value = MagicMock(headers={})
        client.session.post.return_value = MagicMock(
            status_code=200, headers={"Content-Type": "application/json"},
            json=lambda: {"challenge": base64.b64encode(challenge).decode(), "ok": True})
        client.authorize(PIN)
        return client.signer.sign

    @pytest.mark.parametrize("data,what", [
        (SIGNED_ATTRIBUTES, "ASN.1"), (b"\x30\x03\x02\x01\x05", "ASN.1"),
        (b"%PDF-1.7 ...", "PDF"), (b"PK\x03\x04....", "ZIP"), (b"\xd0\xcf\x11\xe0rest", "Office"),
        ("<?xml version='1.0'?><наказ/>".encode(), "XML"), (b"\n <html>x</html>\n", "XML or HTML"),
        (bytes(1025), "more than 1024"),
    ])
    def test_a_document_is_not_signed(self, data, what, caplog):
        with pytest.raises(RuntimeError, match=re.escape(what)):
            self._authorize(data)

    @pytest.mark.parametrize("data", [
        bytes(range(32)), b"<" + bytes(range(200, 231)), b"\x30" + bytes(range(31)), b"nonce-4f1c", bytes(1024),
        b"eyJhbGciOiJSUzI1NiJ9.eyJub25jZSI6IjEifQ.c2ln",
    ])
    def test_a_nonce_is_and_leaves_its_digest_in_the_log(self, data, caplog):
        caplog.set_level("INFO")
        self._authorize(data).assert_called_once_with(data)
        assert hashlib.sha256(data).hexdigest() in caplog.text
