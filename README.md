# sedo-client

**Automation of the Ukrainian Armed Forces EDMS** (`sedo.mod.gov.ua`)
via the Almaz-1K USB token and IIT "Користувач ЦСК-1" (End User).

*Читати українською: [README_uk.md](README_uk.md).*

```
Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Phone:    +38(099)6053340
Version:  0.39
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
```

---

## Purpose

A nightly cron job driven from a Linux host that:

1. Logs into the SEDO portal of the Armed Forces of Ukraine using an Almaz-1K
   qualified electronic signature (KEP)
2. Downloads new documents from the inbox
3. Verifies signatures with [`ua-sign-verify`](https://github.com/click0)
4. Reports the result: the Ansible summary and, when `telegram.bot_token` /
   `chat_id` are filled in `vault.yml`, a Telegram message with each worker's
   state (documents fetched, or the step it stopped at) and the verification
   counts. Neither a failed nor an unreachable worker (switched off, or the
   connection dropped mid-run) stops the playbook before verification and the
   report; the run still exits non-zero

Everything runs unattended — no operator prompts.

## Current status

**What works now:**

- Cryptographic layer: PKCS#11 signing via IIT Almaz-1K (HW, virtual) and
  Автор (Avest) CC-337 / SecureToken-338. Live-verified so far: the `opensc`
  backend and the mechanism list of an ST-338; the PyKCS11 backends
  (`pkcs11`, `virtual`) are verified against a real PKCS#11 stack (SoftHSM2 +
  real PyKCS11, CI job `integration-softhsm`), not yet against a hardware token
- Four backends: `opensc`, `pkcs11`, `virtual`, `iit_agent`
- Ansible automation: Windows (WinRM) and Linux (Wine) playbooks
- CI/CD: spellcheck, pytest on Python 3.11–3.13, release with binaries

**What requires a Fiddler capture on a live SEDO session:**

- `_flow_oidc` — id.gov.ua OIDC dance not implemented (returns False)
- `_flow_direct_kep` — probes 3 guessed endpoints; real URLs unknown
- `_flow_cms_post` — raises NotImplementedError
- `fetch_inbox` / `download_document` — guessed API paths

To complete the server integration, run `scripts/fiddler_analyze.py` on a
SAZ capture of a real login session and update the `_flow_*` methods and
API paths accordingly. Its report (`--output fiddler_report.txt`) shows the
flow request by request, including the IIT agent calls, as structure only.
Values are masked, so the report can be handed over; the `.saz` itself should
not be. See [`FIDDLER-CAPTURE-GUIDE.md`](FIDDLER-CAPTURE-GUIDE.md).
The contract for those steps is already written: `tests/test_sedo_contract.py`
(unimplemented parts are `xfail(strict=True)`); the summary is
[`docs/TODO.md`](docs/TODO.md).

## Architecture

```
Linux Ansible controller
    │ WinRM (HTTPS 5986)
    ▼
Windows worker
    │
    ├── sedo/client.py (Python)
    │       │
    │       └─ sedo/opensc_signer.py  ──▶  pkcs11-tool.exe  (OpenSC 32-bit)
    │              or
    │           sedo/pkcs11_signer.py ──▶  PyKCS11  (HW token)
    │              or
    │           sedo/virtual_signer.py ──▶ PyKCS11  (Key-6.dat, no USB)
    │              or
    │           sedo/iit_client.py    ──▶  JSON-RPC to EUSignAgent
    │                                    │
    │                                    ▼
    │                         IIT "Користувач ЦСК" (GUI running)
    │
    └── PKCS11.EKeyAlmaz1C.dll + CSPBase.dll + CSPExtension.dll + PKIFormats.dll + *.cap
            │
            ▼ WinSCard (PC/SC)
        Almaz-1K USB
```

Selectable backends:

| Backend | Pros | Dependency |
|---|---|---|
| **`opensc`** | Simplest, ships with OpenSC | 32-bit OpenSC only |
| `pkcs11`    | Faster, Python-native        | PyKCS11 (no OpenSC) |
| `virtual`   | No USB token (software key)  | PyKCS11 + Key-6.dat |
| `iit_agent` | No OpenSC required           | IIT "Користувач ЦСК" GUI running |

### Supported tokens

| Token | PKCS#11 module | DSTU 4145 mechanism |
|---|---|---|
| IIT Almaz-1K (HW) | `PKCS11.EKeyAlmaz1C.dll` | `0x80420031` |
| IIT Almaz-1K (virtual) | `PKCS11.Virtual.EKeyAlmaz1C.dll` | `0x80420031` |
| Автор (Avest) CC-337 / SecureToken-338 | `Av337CryptokiD.dll` | `0x80420031` (live-verified) |
| Автор (Avest) AvestKey / EfitKey | `avcryptokinxt.dll` | `0x00000352` |

> The SecureToken-337/338 vendor is referred to as **Автор (Avtor)** or
> **Avest / AvestUA** in different sources; both name the same hardware.

Every backend picks the DSTU 4145 mechanism from the token's own mechanism
list (`opensc` asks `pkcs11-tool --list-mechanisms`, no PIN); the module name
is only a fallback. A live ST-338 exposes the IIT ids, not `0x00000352`. Pass `--module` pointing at the right DLL, e.g. for ST-338:

```
python sedo_client.py --backend pkcs11 --module "C:\...\Av337CryptokiD.dll"
```

The PIN is read from `SEDO_PIN` or asked interactively (see *Security*).

## Quick start

### Windows worker

```powershell
# 1. Install Python and dependencies
winget install Python.Python.3.12
git clone <repo> C:\sedo-client
cd C:\sedo-client
pip install -r requirements.txt

# 2. Validate the whole stack
.\opensc-test-almaz.ps1
# Expected output:
#   - Found PKCS11.EKeyAlmaz1C.dll
#   - Bitness: 32-bit, PickedTool: 32-bit OpenSC ✓
#   - Reader: IIT E.Key Almaz-1C 0
#   - 12 mechanisms, including 0x80420031 (DSTU 4145 sign)

# 3. Signing test (careful — uses real token)
.\opensc-test-almaz.ps1 -Pin XXXX -TestSign

# 4. Real run — PIN from the environment, not the command line
$env:SEDO_PIN = Read-Host "PIN"          # or leave unset and type it at the prompt
python sedo_client.py --backend opensc `
    --module "C:\Program Files (x86)\Institute of Informational Technologies\EKeys\Almaz1C\PKCS11.EKeyAlmaz1C.dll" `
    --fetch
Remove-Item Env:SEDO_PIN
```

### Linux controller

```bash
cd ansible
ansible-vault create inventory/vault.yml
# (format — see vault.yml.example; PINs must be in quotes:
#  without them YAML reads 0123 as the number 83, and the playbook stops the worker)

ansible-playbook -i inventory/hosts.yml playbooks/sedo_daily.yml --ask-vault-pass

# Daily cron at 08:00
0 8 * * * cd /opt/sedo-client/ansible && \
    ansible-playbook -i inventory/hosts.yml playbooks/sedo_daily.yml \
        --vault-password-file /opt/sedo-client/.vault_pass \
        >> /var/log/sedo-client.log 2>&1
```

Each run asks for documents since **yesterday**: with "since today" a run at
08:00 would never see what arrives after eight. A document caught by two runs is
downloaded twice. After days without a successful run add
`-e sedo_days_back=<days>` to catch up. A document that fails to download does
not stop the others: they reach the controller and are verified, and the run
ends in failure with the count.

## Layout

```
sedo-client/
├── sedo/                       — the package (pip install . / python -m sedo)
│   ├── client.py               — business logic, auto backend picker, CLI
│   ├── config.py               — config.toml / config_local.toml, key profiles, roles
│   ├── check.py                — --check: readiness report, no PIN attempt spent
│   ├── iit_client.py           — JSON-RPC client for EUSignAgent
│   ├── opensc_signer.py        — OpenSC subprocess backend (recommended)
│   ├── pkcs11_signer.py        — PyKCS11 direct backend (HW + Avest)
│   ├── virtual_signer.py       — PyKCS11 virtual backend (Key-6.dat, no USB)
│   ├── mechanism_ids.py        — PKCS#11 mechanism ID constants (DSTU 4145)
│   └── _console.py             — shared CLI helpers (UTF-8 console, PIN input)
├── sedo_client.py, iit_client.py, opensc_signer.py, pkcs11_signer.py, …
│                               — the old top-level names, kept as shims: run as
│                                 scripts they start the same program; imported,
│                                 they warn and return the sedo.* module
├── opensc-test-almaz.ps1       — PowerShell stack validator for Windows
├── pyproject.toml              — packaging (pip install .)
├── requirements.txt
├── tests/                      — pytest suite (no token, agent or network needed)
│   ├── conftest.py             — fake PyKCS11 fixture
│   ├── test_sedo_client.py, test_iit_client.py, test_opensc_signer.py,
│   │   test_virtual_signer.py, test_avest.py        — per-module tests
│   ├── test_security.py, test_pin_safety.py         — PIN / secret handling
│   ├── test_bugs_v029.py, test_coverage_gaps.py,
│   │   test_p1_*.py, test_p2_*.py                    — audit regressions
│   ├── test_iit_inventory.py, test_fiddler_analyze.py — scripts/
│   ├── test_versions.py        — Version: headers vs pyproject
│   └── test_shims.py           — the old top-level names still work
├── scripts/
│   ├── fiddler_analyze.py      — Fiddler SAZ → login flow, structure only
│   ├── smoke_test.py           — quick environment check
│   ├── build_binary.py         — PyInstaller onefile helper
│   ├── iit_unpack.sh           — unpacks an IIT installer without running it
│   ├── iit_inventory.py        — DLL inventory / diff / registry (stdlib PE parser)
│   └── check_version.py        — version gate used by CI and release.yml
├── fuzz/                       — fuzz harnesses for the code that parses foreign data
│   ├── run.py                  — run all or some of them (python fuzz/run.py)
│   ├── shared/                 — common.py, strategies.py: budget, seed, findings
│   ├── <name>/fz_<name>.py     — one directory per source of data; see fuzz/README.md
│   └── README.md               — what is checked and what to do with a finding
├── ansible/
│   ├── inventory/
│   │   ├── hosts.yml
│   │   └── vault.yml.example
│   └── playbooks/
│       ├── sedo_daily.yml       — Windows worker (WinRM)
│       └── sedo_daily_linux.yml — Linux worker (Wine)
├── docs/                       — architecture, reverse-engineering report,
│                                 JSON-RPC protocol, mechanism table, Wine deploy
├── .github/workflows/
│   ├── tests.yml               — pytest on push / PR (3.11, 3.12, 3.13)
│   ├── spellcheck.yml          — cspell on push / PR
│   ├── release.yml             — v* tag: tests → builds → one GitHub Release
│   ├── build-windows.yml       — reusable: Windows .exe (called by release.yml)
│   └── build-unix.yml          — reusable: Linux + FreeBSD binaries
├── .cspell.json
├── README.md                   — this file (English)
├── README_uk.md                — Ukrainian version
├── SETUP-WINDOWS.md            — step-by-step Windows checklist
├── OPENSC-QUICKSTART.md        — hands-on OpenSC reference
├── FIDDLER-CAPTURE-GUIDE.md    — how to capture SEDO auth flow
├── CHANGELOG.md
└── LICENSE
```

## Security

⚠️ **The Almaz-1K destroys the private key after 15 failed PIN attempts.**
- Validate the PIN by hand before enabling automation
- Store the PIN only in Ansible Vault
- Use `no_log: true` on every task that handles the PIN
- Pass the PIN via the `SEDO_PIN` environment variable (the playbooks do) or
  the interactive prompt — **not** `--pin`, which is visible in the process
  list. Every CLI (`sedo_client.py`, `opensc_signer.py`, `pkcs11_signer.py`,
  `iit_client.py`) reads `SEDO_PIN`; an empty PIN is refused before it can
  cost a token attempt
- The `opensc` backend hands the PIN to `pkcs11-tool` in an environment variable
  of that one process. A `pkcs11-tool` that cannot take it so (OpenSC older than
  0.15, or a wrapper such as a Chocolatey shim) gets it on the command line,
  visible to other local users while it runs; the client warns, and `--check`
  says which way it goes
- The login signs what the server sends. The client signs only a short one-time
  code: a "challenge" that is a document, an ASN.1 structure or longer than 1024
  bytes is refused, and the SHA-256 of what was signed is in the log

## Configuration: `config.toml` + `config_local.toml`

Two files next to the client: the repository root when run from a checkout,
the `.exe` directory for a binary. A client installed with `pip install .`
(the `sedo-client` command) reads them from `%APPDATA%\sedo-client` on Windows
or `~/.config/sedo-client` elsewhere (`$XDG_CONFIG_HOME` is honoured);
`--show-config` prints the directory as `config_dir`.

| File | In git | Holds |
|---|---|---|
| `config.toml` | yes | SEDO URL, download dir, roles, profile defaults — no secrets, no machine paths; every key is documented in comments |
| `config_local.toml` | no (`.gitignore`) | this machine: DLL paths, which token for which role, where the PIN comes from. Start from `config_local.toml.example`; Ansible renders it from `sedo_keys` (`ansible/playbooks/templates/config_local.toml.j2`) |

Precedence: `config.toml` → `config_local.toml` → `SEDO_*` variables → CLI
flags. Merging is per key, so the local file may set only `module` for a
profile. `--config PATH` (or `SEDO_CONFIG`) points at another local file.
`python sedo_client.py --show-config` prints the merged result with PINs redacted.

**Key profiles and roles.** `[keys.<name>]` describes one key (backend, module,
`cert_id`, slot, mechanism, PIN source); `[roles]` says which profile logs in
to SEDO (`auth`) and which signs documents (`sign`). Both roles on one profile
is the ordinary single-key setup — with no local file nothing changes. Two
profiles on one token (two CKA_IDs) share a session; two tokens mean two
sessions and two PINs. PINs are never stored: a profile reads
`SEDO_PIN_<NAME>` (the `auth` key also accepts plain `SEDO_PIN`), a `pin_file`,
or asks interactively. A `pin_file` is one line of UTF-8 (a BOM, and UTF-16
with a BOM as PowerShell 5 writes it, are read; a second line or an invisible
character is an error, not a PIN). A PIN from `--pin`, a variable or the prompt
is checked the same way: a space at either end (cmd keeps the one before `&&` in
`set SEDO_PIN=… && …`), a CR left by `$(cat pin.txt)` or an invisible character
stops the client with exit code 2 before the token sees it. A profile's
`mechanism` cannot be one of the MACs `0x80420014` / `0x80420015`. If two
profiles end up with the same default variable (names in Cyrillic both give
`SEDO_PIN__`), the client stops and asks
for a `pin_env`. `--sign-file FILE` signs a file with the `sign` profile
without touching SEDO — the way to check the document key today, since SEDO's
own document-signing endpoints still need a Fiddler capture.

**Checking a machine without spending a PIN attempt.** `python sedo_client.py --check`
walks every profile: module present and its bitness, `pkcs11-tool` found and of the
same bitness, token visible, which signing mechanism will be chosen, which
certificates (CKA_IDs) the token exposes and whether `cert_id` is among them,
where the PIN would come from. No `C_Login` anywhere; exit code 1 on any ✗.
`--backend`, `--module`, `--key-file` and `--url` apply to the check as they do to
a run. With two tokens plugged in set `slot` in each profile (the id in brackets
from `opensc_signer.py --module … --list-slots`): without it the PIN goes to the
first token, whichever that is.
Paste its output when asking for help.

## Environment variables

| Variable | Meaning |
|---|---|
| `SEDO_PIN` | Token PIN (instead of `--pin`, which is visible in the process list) |
| `SEDO_MODULE` | PKCS#11 module path, same as `--module` (`--module` wins) |
| `SEDO_MODULE_DIRS` | Extra directories for module auto-discovery, `;`-separated on Windows; searched before the built-in list for the known file names (`PKCS11.EKeyAlmaz1C.dll`, `Av337CryptokiD.dll`, …) |
| `SEDO_PIN_<PROFILE>` | PIN of one key profile (`[keys.<profile>]`), e.g. `SEDO_PIN_DOC` |
| `SEDO_CONFIG` | Path of the local config file, same as `--config` |
| `SEDO_AGENT_CA` | Certificate (PEM or DER `.cer`) that verifies the IIT agent's HTTPS port (8083). Without it the file named in the agent's registry key or `EUSignAgentCA.cer` under `%ProgramData%\…\End User\Sign Agent` is used; when none exists or it does not fit, the loopback connection stays unverified as before |

```powershell
$env:SEDO_MODULE_DIRS = "C:\Program Files (x86)\Institute of Informational Technologies\Certificate Authority-1.3\End User"
python sedo_client.py --backend pkcs11 --fetch     # module found there, PIN asked
```

`opensc` has no auto-discovery: it needs `--module` or `SEDO_MODULE`.

## Tests

```bash
pip install ".[test,analysis]"   # pytest + pefile (inventory cross-check)
python -m pytest tests/ -v
python scripts/check_version.py  # Version: headers match pyproject
```

The fuzz harnesses are run separately, by hand (they are not in CI): they feed
generated data to the code that parses SEDO and agent responses, `pkcs11-tool`
output, what a PKCS#11 module hands back (a fake PyKCS11), config and PIN files
and Fiddler captures. Details: `fuzz/README.md`
(in Ukrainian).

```bash
pip install ".[test,fuzz]"       # Hypothesis
python fuzz/run.py -j 4          # every harness; exit code 1 means findings
```

## CI

On every push / pull request to `main`:

- **Tests** (`tests.yml`) — `pytest` on Python 3.11, 3.12 and 3.13, plus a
  packaging check (`python -m build --wheel`, `pip install dist/*.whl`,
  run `sedo-client --help`)
- **Spellcheck** (`spellcheck.yml`) — `cspell`; Cyrillic ignored via a regex
  in `.cspell.json`, whitelist covers project jargon (DSTU, PKCS, IIT, …)

On a `v*` tag:

- **Release** (`release.yml`) — the only workflow that publishes. It runs
  tests, calls `build-windows.yml` and `build-unix.yml` as reusable
  workflows, downloads the three binaries, packages `tar.gz` + `zip`,
  writes a single `sha256sums.txt` covering **archives and binaries**,
  extracts the matching `CHANGELOG.md` section and creates **one** GitHub
  Release with all assets. A `concurrency` group serialises runs per tag.
- **build-windows.yml** — standalone `.exe` (PyInstaller), `workflow_call`
- **build-unix.yml** — Linux ELF + FreeBSD ELF, `workflow_call`

Dry-run without a tag: *Actions → Release → Run workflow* on any branch.
Everything runs except the final "Create GitHub Release" step; the assets
and checksums are uploaded as the `release-bundle` artifact for inspection.

To cut a release, bump the version + `CHANGELOG.md`, merge to `main`, then
either push a tag:

```bash
git tag v0.39
git push origin v0.39
```

or, from the web UI: *Releases → Draft a new release → Choose a tag → type
`v0.39` → Create new tag on publish* (target `main`). The tag push triggers
`release.yml`, which fills in the notes and assets.

## Related projects

- **ua-sign-verify** ([github.com/click0](https://github.com/click0)) —
  verifier for DSTU 4145 / Kupyna / GOST 34.311 KEP signatures, used on the
  Linux controller to verify documents after they are downloaded. The
  playbooks run `python3 /opt/ua-sign-verify/cli/main.py <zip> --result-dir
  <dir> --no-console`; another location goes in `ua_sign_verify_path`. Exit
  codes they rely on: 0 valid, 1 valid with a warning, anything else an error.
  If the verifier is missing, the report says the documents were not
  verified, rather than counting them as signature errors. Exit 1 with a
  Python traceback counts as a verifier crash, not a warning.

## Links

- IIT "Користувач ЦСК-1": https://iit.com.ua/download/productfiles/users
- OpenSC: https://github.com/OpenSC/OpenSC
- SEDO (Armed Forces of Ukraine): https://sedo.mod.gov.ua

---

## Documentation

Detailed documentation lives in [`docs/`](docs/):

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — architecture overview and
  data flow
- [`docs/IIT-ANALYSIS.md`](docs/IIT-ANALYSIS.md) — full reverse-engineering
  report of 36+ IIT DLLs
- [`docs/MECHANISM-IDS.md`](docs/MECHANISM-IDS.md) — 12 PKCS#11 mechanism IDs
  of Almaz-1K
- [`docs/PROTOCOL-JSON-RPC.md`](docs/PROTOCOL-JSON-RPC.md) — IIT agent
  JSON-RPC protocol reference
- [`docs/REVERSE-METHODOLOGY.md`](docs/REVERSE-METHODOLOGY.md) — DLL analysis
  methodology
- [`docs/MINIMUM-FILES-LIST.md`](docs/MINIMUM-FILES-LIST.md) — deployment
  minimum

Setup guides:

- [`SETUP-WINDOWS.md`](SETUP-WINDOWS.md) — Windows worker walkthrough
- [`OPENSC-QUICKSTART.md`](OPENSC-QUICKSTART.md) — OpenSC commands for Almaz
- [`FIDDLER-CAPTURE-GUIDE.md`](FIDDLER-CAPTURE-GUIDE.md) — capturing the SEDO
  auth flow
- [`CHANGELOG.md`](CHANGELOG.md) — version history

---

## Prior art and related work

We surveyed GitHub before building sedo-client. **No direct equivalent exists
for `sedo.mod.gov.ua` + Almaz-1K + Ansible automation** — sedo-client fills
that gap.

### Ukrainian cryptography

- **[dstucrypt](https://github.com/dstucrypt)** (Ilya Muromec) — a full
  DSTU 4145 ecosystem:
  - [`dstu-engine`](https://github.com/dstucrypt/dstu-engine) — active OpenSSL
    engine for DSTU 4145 / 7564 / 28147; an alternative to the IIT DLLs on
    Linux
  - [`agent`](https://github.com/dstucrypt/agent) — Node.js signing agent for
    `Key-6.dat`
  - [`jkurwa`](https://github.com/dstucrypt/jkurwa) — JavaScript DSTU 4145
  - [`dstu-validator`](https://github.com/dstucrypt/dstu-validator) — HTTP
    API verifier

- **[GorulkoAV/EUSignDFS](https://github.com/GorulkoAV/EUSignDFS)** — C#
  wrapper around `EUSignCP.dll` (for Ukraine's State Fiscal Service);
  demonstrates the P/Invoke approach to IIT libraries.

### Infrastructure

- **[LudovicRousseau/CCID](https://github.com/LudovicRousseau/CCID)** —
  official CCID driver. Almaz-1K (`0x03EB:0x9324`) has been supported since
  1.4.15; Linux + `pcscd` talks to the token natively.

- **[OpenSC/OpenSC](https://github.com/OpenSC/OpenSC)** — cross-platform
  PC/SC middleware. `pkcs11-tool` is the primary validation tool in
  `opensc-test-almaz.ps1`.

- **[LudovicRousseau/PyKCS11](https://github.com/LudovicRousseau/PyKCS11)** —
  Python bindings for PKCS#11, used by the `sedo/pkcs11_signer.py` backend.

### Signature verification

- **[ua-sign-verify](https://github.com/click0)** (author's own project) —
  DSTU 4145 / Kupyna / GOST 34.311 KEP signature verifier. sedo-client calls
  it on the Linux controller to verify every fetched document.

### What does not exist elsewhere

Our project is the only publicly available tool that covers all of:

- SEDO Armed Forces (`sedo.mod.gov.ua`) login automation
- Ansible playbook ↔ Windows worker ↔ Almaz-1K integration
- Four-backend architecture (opensc / pkcs11 / virtual / iit_agent)
- The full cycle: login → fetch → verify → Telegram report
