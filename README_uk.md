# sedo-client

**Автоматизація СЕДО Збройних Сил України** (`sedo.mod.gov.ua`)
через USB-токен Алмаз-1К та ІІТ "Користувач ЦСК-1".

*Read this in [English](README.md).*

```
Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Phone:    +38(099)6053340
Version:  0.39
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
```

---

## Призначення

Щоденний cron з Linux-хоста:

1. Заходить у портал СЕДО ЗСУ через Алмаз-1К та кваліфікований електронний
   підпис (КЕП)
2. Завантажує нові документи зі вхідних
3. Верифікує підписи за допомогою [`ua-sign-verify`](https://github.com/click0)
4. Звітує про результат: підсумок Ansible і, коли у `vault.yml` заповнено
   `telegram.bot_token` / `chat_id`, повідомлення в Telegram зі станом кожного
   воркера (скільки документів, або на якому кроці зупинився) і підсумком
   верифікації. Ні провал воркера, ні недосяжний воркер (вимкнений ПК,
   обрив зв'язку посеред прогону) не зупиняють плейбук до верифікації і
   звіту; прогін однаково завершується з ненульовим кодом

Все працює автоматично без втручання оператора.

## Поточний стан

**Що працює зараз:**

- Криптографічний шар: PKCS#11 підпис через IIT Алмаз-1К (HW, virtual)
  та Автор (Avest) CC-337 / SecureToken-338. Наживо перевірено: backend
  `opensc` і список механізмів ST-338; PyKCS11-бекенди (`pkcs11`, `virtual`)
  перевірені на справжньому PKCS#11-стеку (SoftHSM2 + справжній PyKCS11, CI-job
  `integration-softhsm`), на апаратному токені ще ні
- Чотири backend-и: `opensc`, `pkcs11`, `virtual`, `iit_agent`
- Ansible-автоматизація: Windows (WinRM) та Linux (Wine) playbook-и
- CI/CD: перевірка правопису, pytest на Python 3.11–3.13, реліз з бінарниками

**Що потребує Fiddler-capture живої сесії СЕДО:**

- `_flow_oidc` — OIDC-танець id.gov.ua не реалізований (повертає False)
- `_flow_direct_kep` — пробує 3 здогадані endpoint-и; реальні URL невідомі
- `_flow_cms_post` — кидає NotImplementedError
- `fetch_inbox` / `download_document` — здогадані шляхи API

Щоб завершити серверну інтеграцію, виконайте `scripts/fiddler_analyze.py`
на SAZ-capture реального логіну й оновіть `_flow_*` методи та API-шляхи. Його
звіт (`--output fiddler_report.txt`) показує хід запит за запитом, разом із
викликами агента ІІТ, але лише структуру. Значення замасковано, тож звіт
можна передавати, а сам `.saz` — ні.
Див. [`FIDDLER-CAPTURE-GUIDE.md`](FIDDLER-CAPTURE-GUIDE.md). Контракт для
цих кроків уже написано: `tests/test_sedo_contract.py` (нереалізоване —
`xfail(strict=True)`), зведення — [`docs/TODO.md`](docs/TODO.md).

## Архітектура

```
Linux Ansible controller
    │ WinRM (HTTPS 5986)
    ▼
Windows worker
    │
    ├── sedo/client.py (Python)
    │       │
    │       └─ sedo/opensc_signer.py  ──▶  pkcs11-tool.exe  (OpenSC 32-bit)
    │              або
    │           sedo/pkcs11_signer.py ──▶  PyKCS11  (HW-токен)
    │              або
    │           sedo/virtual_signer.py ──▶ PyKCS11  (Key-6.dat, без USB)
    │              або
    │           sedo/iit_client.py    ──▶  JSON-RPC до EUSignAgent
    │                                    │
    │                                    ▼
    │                         IIT "Користувач ЦСК" (GUI запущено)
    │
    └── PKCS11.EKeyAlmaz1C.dll + CSPBase.dll + CSPExtension.dll + PKIFormats.dll + *.cap
            │
            ▼ WinSCard (PC/SC)
        Almaz-1K USB
```

Backend-и на вибір:

| Backend | Переваги | Залежність |
|---|---|---|
| **`opensc`** | Найпростіший, входить до OpenSC | Тільки 32-bit OpenSC |
| `pkcs11`    | Швидший, Python-native           | PyKCS11 (без OpenSC) |
| `virtual`   | Без USB-токена (софт-ключ)       | PyKCS11 + Key-6.dat |
| `iit_agent` | Не потрібен OpenSC               | IIT "Користувач ЦСК" GUI запущено |

### Підтримувані токени

| Токен | PKCS#11 модуль | DSTU 4145 mechanism |
|---|---|---|
| IIT Алмаз-1К (HW) | `PKCS11.EKeyAlmaz1C.dll` | `0x80420031` |
| IIT Алмаз-1К (virtual) | `PKCS11.Virtual.EKeyAlmaz1C.dll` | `0x80420031` |
| Автор (Avest) CC-337 / SecureToken-338 | `Av337CryptokiD.dll` | `0x80420031` (live-verified) |
| Автор (Avest) AvestKey / EfitKey | `avcryptokinxt.dll` | `0x00000352` |

> Вендора SecureToken-337/338 у різних джерелах називають **Автор (Avtor)**
> або **Avest / AvestUA** — це те саме апаратне забезпечення.

Кожен backend бере механізм ДСТУ 4145 зі списку самого токена (`opensc` питає
`pkcs11-tool --list-mechanisms`, без PIN); ім'я модуля — лише запасний варіант.
Живий ST-338 показує ІІТ-механізми, а не `0x00000352`. Передай `--module` з потрібним DLL, напр. для ST-338:

```
python sedo_client.py --backend pkcs11 --module "C:\...\Av337CryptokiD.dll"
```

PIN читається з `SEDO_PIN` або запитується інтерактивно (див. *Безпека*).

## Швидкий старт

### Windows worker

```powershell
# 1. Встановити Python та залежності
winget install Python.Python.3.12
git clone <repo> C:\sedo-client
cd C:\sedo-client
pip install -r requirements.txt

# 2. Валідація всього стеку
.\opensc-test-almaz.ps1
# Очікуваний вивід:
#   - Знайдено PKCS11.EKeyAlmaz1C.dll
#   - Бітність: 32-bit, PickedTool: 32-bit OpenSC ✓
#   - Reader: IIT E.Key Almaz-1C 0
#   - 12 mechanisms, включно з 0x80420031 (DSTU 4145 sign)

# 3. Тест підпису (обережно — використовує реальний токен)
.\opensc-test-almaz.ps1 -Pin XXXX -TestSign

# 4. Реальний запуск — PIN через змінну оточення, не в командному рядку
$env:SEDO_PIN = Read-Host "PIN"          # або не задавати і ввести на запит
python sedo_client.py --backend opensc `
    --module "C:\Program Files (x86)\Institute of Informational Technologies\EKeys\Almaz1C\PKCS11.EKeyAlmaz1C.dll" `
    --fetch
Remove-Item Env:SEDO_PIN
```

### Linux controller

```bash
cd ansible
ansible-vault create inventory/vault.yml
# (формат — див. vault.yml.example; PIN-и обов'язково в лапках:
#  без них YAML читає 0123 як число 83, і плейбук зупинить воркера)

ansible-playbook -i inventory/hosts.yml playbooks/sedo_daily.yml --ask-vault-pass

# Cron щодня о 08:00
0 8 * * * cd /opt/sedo-client/ansible && \
    ansible-playbook -i inventory/hosts.yml playbooks/sedo_daily.yml \
        --vault-password-file /opt/sedo-client/.vault_pass \
        >> /var/log/sedo-client.log 2>&1
```

Кожен прогін бере документи **від учора**: з вибіркою «від сьогодні» прогін о
08:00 ніколи не побачив би того, що надійшло після восьмої. Документ, що
потрапив у два прогони, завантажиться двічі. Після днів без успішного прогону
додайте `-e sedo_days_back=<днів>`, щоб наздогнати. Документ, який не
завантажився, не зупиняє решту: вона доходить до контролера й верифікації, а
прогін завершується помилкою з кількістю.

## Структура

```
sedo-client/
├── sedo/                       — пакет (pip install . / python -m sedo)
│   ├── client.py               — бізнес-логіка, авто-вибір backend, CLI
│   ├── config.py               — config.toml / config_local.toml, профілі ключів, ролі
│   ├── check.py                — --check: звіт про готовність без витрати спроби PIN
│   ├── iit_client.py           — JSON-RPC клієнт до EUSignAgent
│   ├── opensc_signer.py        — OpenSC subprocess backend (рекомендовано)
│   ├── pkcs11_signer.py        — PyKCS11 direct backend (HW + Avest)
│   ├── virtual_signer.py       — PyKCS11 virtual backend (Key-6.dat, без USB)
│   ├── mechanism_ids.py        — константи PKCS#11 mechanism IDs (DSTU 4145)
│   └── _console.py             — спільні CLI-хелпери (UTF-8 консоль, введення PIN)
├── sedo_client.py, iit_client.py, opensc_signer.py, pkcs11_signer.py, …
│                               — старі імена верхнього рівня, лишені як шими: як
│                                 скрипт запускають ту саму програму, при імпорті
│                                 попереджають і віддають модуль sedo.*
├── opensc-test-almaz.ps1       — PowerShell валідація стеку на Windows
├── pyproject.toml              — пакування (pip install .)
├── requirements.txt
├── tests/                      — pytest (без токена, агента і мережі)
│   ├── conftest.py             — фейковий PyKCS11
│   ├── test_sedo_client.py, test_iit_client.py, test_opensc_signer.py,
│   │   test_virtual_signer.py, test_avest.py        — тести модулів
│   ├── test_security.py, test_pin_safety.py         — PIN і секрети
│   ├── test_bugs_v029.py, test_coverage_gaps.py,
│   │   test_p1_*.py, test_p2_*.py                    — регресії з аудитів
│   ├── test_iit_inventory.py, test_fiddler_analyze.py — scripts/
│   ├── test_versions.py        — заголовки Version: проти pyproject
│   └── test_shims.py           — старі імена верхнього рівня працюють
├── scripts/
│   ├── fiddler_analyze.py      — Fiddler SAZ → хід входу, лише структура
│   ├── smoke_test.py           — швидка перевірка середовища
│   ├── build_binary.py         — PyInstaller onefile helper
│   ├── iit_unpack.sh           — розпаковує інсталятор IIT без запуску
│   ├── iit_inventory.py        — інвентар / diff / реєстр DLL (stdlib PE-парсер)
│   └── check_version.py        — гейт версії для CI і release.yml
├── fuzz/                       — фазери для коду, що розбирає чужі дані
│   ├── run.py                  — запуск усіх або вибраних (python fuzz/run.py)
│   ├── shared/                 — common.py, strategies.py: бюджет, seed, знахідки
│   ├── <назва>/fz_<назва>.py   — тека на кожне джерело даних; див. fuzz/README.md
│   └── README.md               — що перевіряється і що робити зі знахідкою
├── ansible/
│   ├── inventory/
│   │   ├── hosts.yml
│   │   └── vault.yml.example
│   └── playbooks/
│       ├── sedo_daily.yml       — Windows worker (WinRM)
│       └── sedo_daily_linux.yml — Linux worker (Wine)
├── docs/                       — архітектура, звіт реверсу, JSON-RPC
│                                 протокол, таблиця механізмів, Wine deploy
├── .github/workflows/
│   ├── tests.yml               — pytest на push / PR (3.11, 3.12, 3.13)
│   ├── spellcheck.yml          — cspell на push / PR
│   ├── release.yml             — тег v*: тести → збірки → один GitHub Release
│   ├── build-windows.yml       — reusable: Windows .exe (викликається з release.yml)
│   └── build-unix.yml          — reusable: Linux + FreeBSD бінарники
├── .cspell.json
├── README.md                   — English
├── README_uk.md                — цей файл (українська)
├── SETUP-WINDOWS.md            — покроковий чеклист Windows
├── OPENSC-QUICKSTART.md        — довідник OpenSC команд
├── FIDDLER-CAPTURE-GUIDE.md    — як зафіксувати auth flow СЕДО
├── CHANGELOG.md
└── LICENSE
```

## Безпека

⚠️ **Алмаз-1К знищує приватний ключ після 15 невдалих спроб PIN.**
- Валідуйте PIN вручну перед автоматизацією
- Зберігайте PIN тільки в Ansible Vault
- Використовуйте `no_log: true` у кожному task-і, що працює з PIN
- Передавайте PIN через змінну оточення `SEDO_PIN` (так роблять playbook-и)
  або інтерактивний запит — **не** `--pin`, який видно у списку процесів.
  Усі CLI (`sedo_client.py`, `opensc_signer.py`, `pkcs11_signer.py`,
  `iit_client.py`) читають `SEDO_PIN`; порожній PIN відхиляється ще до того,
  як міг би коштувати спробу токена
- Backend `opensc` передає PIN утиліті `pkcs11-tool` змінною середовища лише
  цього процесу. Якщо `pkcs11-tool` так не вміє (OpenSC старіший за 0.15 або
  обгортка на кшталт Chocolatey), PIN іде командним рядком і видимий іншим
  локальним користувачам, поки утиліта працює: клієнт попереджає, а `--check`
  каже, яким шляхом піде PIN
- Під час входу клієнт підписує те, що надсилає сервер, але лише короткий
  одноразовий код: «запит», що є документом, ASN.1-структурою чи довший за 1024
  байти, відхиляється, а SHA-256 підписаного є в лозі

## Конфігурація: `config.toml` + `config_local.toml`

Два файли поруч із клієнтом: корінь репозиторію, якщо запускати з checkout,
або каталог `.exe` для бінарника. Клієнт, встановлений через `pip install .`
(команда `sedo-client`), читає їх з `%APPDATA%\sedo-client` на Windows або з
`~/.config/sedo-client` деінде (враховується `$XDG_CONFIG_HOME`);
`--show-config` показує цей каталог як `config_dir`.

| Файл | У git | Містить |
|---|---|---|
| `config.toml` | так | URL СЕДО, каталог завантажень, ролі, типові значення профілів — без секретів і машинних шляхів; усі ключі описані в коментарях |
| `config_local.toml` | ні (`.gitignore`) | ця машина: шляхи до DLL, який токен за яку роль, звідки брати PIN. Зразок — `config_local.toml.example`; Ansible генерує його з `sedo_keys` (`ansible/playbooks/templates/config_local.toml.j2`) |

Порядок перекриття: `config.toml` → `config_local.toml` → змінні `SEDO_*` →
прапорці CLI. Злиття по ключах, тож локальний файл може задати лише `module`
профілю. `--config ШЛЯХ` (або `SEDO_CONFIG`) вказує на інший локальний файл.
`python sedo_client.py --show-config` друкує результат злиття з прихованими PIN.

**Профілі ключів і ролі.** `[keys.<ім'я>]` описує один ключ (backend, module,
`cert_id`, слот, механізм, джерело PIN); `[roles]` каже, який профіль входить у
СЕДО (`auth`), а який підписує документи (`sign`). Обидві ролі на один профіль —
звичайна робота з одним ключем: без локального файлу нічого не змінюється. Два
профілі на одному токені (два CKA_ID) ділять сесію; два токени — дві сесії і два
PIN. PIN не зберігається: профіль читає `SEDO_PIN_<ІМ'Я>` (ключ `auth` приймає й
звичайний `SEDO_PIN`), `pin_file`, або запитує інтерактивно. `pin_file` — один
рядок у UTF-8 (BOM і UTF-16 з BOM, як пише PowerShell 5, читаються; другий рядок
чи невидимий символ — помилка, а не PIN). PIN з `--pin`, змінної чи запиту
перевіряється так само: пробіл на початку чи в кінці (cmd лишає той, що перед
`&&` у `set SEDO_PIN=… && …`), CR після `$(cat pin.txt)` чи невидимий символ
зупиняють клієнт з кодом 2 ще до токена. `mechanism` профілю не може бути
одним із MAC `0x80420014` / `0x80420015`. Якщо у двох профілів типова змінна
збігається (імена кирилицею дають `SEDO_PIN__`), клієнт зупиняється і просить
задати `pin_env`. `--sign-file FILE`
підписує файл профілем `sign`, не торкаючись СЕДО — так сьогодні перевіряється
ключ для документів, бо endpoint-и підпису в самому СЕДО ще потребують Fiddler.

**Перевірка машини без витрати спроби PIN.** `python sedo_client.py --check`
проходить усі профілі: чи є модуль і якої бітності, чи знайдено `pkcs11-tool`
тієї ж бітності, чи видно токен, який механізм підпису буде обрано, які
сертифікати (CKA_ID) є на токені і чи серед них `cert_id`, звідки візьметься PIN.
Прапорці `--backend`, `--module`, `--key-file` і `--url` діють на перевірку так
само, як на запуск. Коли підключено два токени, задайте `slot` у кожному профілі
(id у дужках з `opensc_signer.py --module … --list-slots`): без нього PIN піде
на перший токен, хоч який він. Жодного `C_Login`; код виходу 1 при будь-якому ✗. Вивід можна надсилати як є.

## Змінні оточення

| Змінна | Значення |
|---|---|
| `SEDO_PIN` | PIN токена (замість `--pin`, який видно у списку процесів) |
| `SEDO_MODULE` | Шлях до PKCS#11-модуля, те саме що `--module` (`--module` має пріоритет) |
| `SEDO_MODULE_DIRS` | Додаткові каталоги для автопошуку модуля, на Windows через `;`; перевіряються перед вбудованим списком за відомими іменами файлів (`PKCS11.EKeyAlmaz1C.dll`, `Av337CryptokiD.dll`, …) |
| `SEDO_PIN_<ПРОФІЛЬ>` | PIN одного профілю ключа (`[keys.<профіль>]`), напр. `SEDO_PIN_DOC` |
| `SEDO_CONFIG` | Шлях до локального конфігу, те саме що `--config` |
| `SEDO_AGENT_CA` | Сертифікат (PEM або DER `.cer`) для перевірки HTTPS-порту агента ІІТ (8083). Без нього береться файл з реєстру агента або `EUSignAgentCA.cer` з `%ProgramData%\…\End User\Sign Agent`; якщо нічого немає або сертифікат не підходить, з'єднання на loopback іде без перевірки, як раніше |

```powershell
$env:SEDO_MODULE_DIRS = "C:\Program Files (x86)\Institute of Informational Technologies\Certificate Authority-1.3\End User"
python sedo_client.py --backend pkcs11 --fetch     # модуль знайдеться там, PIN буде запитано
```

У `opensc` автопошуку немає: потрібен `--module` або `SEDO_MODULE`.

## Тести

```bash
pip install ".[test,analysis]"   # pytest + pefile (cross-check інвентаря)
python -m pytest tests/ -v
python scripts/check_version.py  # заголовки Version: збігаються з pyproject
```

Фазери запускаються окремо, руками (у CI їх немає): вони подають згенеровані
дані на код, що розбирає відповіді СЕДО й агента, вивід `pkcs11-tool`,
відповіді модуля PKCS#11 (фейковий PyKCS11), конфіг, PIN-файли та
Fiddler-записи. Докладно — `fuzz/README.md`.

```bash
pip install ".[test,fuzz]"       # Hypothesis
python fuzz/run.py -j 4          # усі фазери; код 1 — є знахідки
```

## CI

На кожен push / pull request у `main`:

- **Tests** (`tests.yml`) — `pytest` на Python 3.11, 3.12 та 3.13, плюс
  перевірка пакування (`python -m build --wheel`, `pip install dist/*.whl`,
  запуск `sedo-client --help`)
- **Spellcheck** (`spellcheck.yml`) — `cspell`; кирилиця ігнорується через
  regex у `.cspell.json`, whitelist покриває жаргон (DSTU, PKCS, IIT, …)

На тег `v*`:

- **Release** (`release.yml`) — єдиний воркфлоу, що публікує. Запускає тести,
  викликає `build-windows.yml` та `build-unix.yml` як reusable-воркфлоу,
  завантажує три бінарники, пакує `tar.gz` + `zip`, пише один
  `sha256sums.txt` на **архіви і бінарники**, витягує секцію з
  `CHANGELOG.md` і створює **один** GitHub Release з усіма файлами.
  `concurrency`-група серіалізує запуски на один тег.
- **build-windows.yml** — standalone `.exe` (PyInstaller), `workflow_call`
- **build-unix.yml** — Linux ELF + FreeBSD ELF, `workflow_call`

Сухий прогін без тега: *Actions → Release → Run workflow* на будь-якій гілці.
Виконується все, крім фінального кроку "Create GitHub Release"; файли й
checksums вивантажуються як артефакт `release-bundle` для перевірки.

Щоб зробити реліз: підняти версію + `CHANGELOG.md`, змерджити в `main`, далі
або запушити тег:

```bash
git tag v0.39
git push origin v0.39
```

або через веб: *Releases → Draft a new release → Choose a tag → ввести
`v0.39` → Create new tag on publish* (target `main`). Поява тега запускає
`release.yml`, який сам заповнює нотатки й додає файли.

## Пов'язані проекти

- **ua-sign-verify** ([github.com/click0](https://github.com/click0)) —
  верифікатор підписів КЕП ДСТУ 4145 / Kupyna / ГОСТ 34.311, використовується
  на Linux controller для перевірки завантажених документів. Плейбуки
  запускають `python3 /opt/ua-sign-verify/cli/main.py <zip> --result-dir
  <каталог> --no-console`; інше розташування задається в
  `ua_sign_verify_path`. Коди виходу, на які вони спираються: 0 — валідний,
  1 — валідний з попередженням, інше — помилка. Якщо верифікатора немає, звіт
  каже, що документи не перевірено, а не рахує їх помилками підписів. Код 1 з
  traceback Python рахується як збій верифікатора, а не попередження.

## Посилання

- IIT "Користувач ЦСК-1": https://iit.com.ua/download/productfiles/users
- OpenSC: https://github.com/OpenSC/OpenSC
- СЕДО ЗСУ: https://sedo.mod.gov.ua

---

## Документація

Детальна документація у [`docs/`](docs/):

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — огляд архітектури та
  data flow
- [`docs/IIT-ANALYSIS.md`](docs/IIT-ANALYSIS.md) — повний звіт
  реверс-інжинірингу 36+ DLL ІІТ
- [`docs/MECHANISM-IDS.md`](docs/MECHANISM-IDS.md) — 12 PKCS#11 mechanism IDs
  Алмаз-1К
- [`docs/PROTOCOL-JSON-RPC.md`](docs/PROTOCOL-JSON-RPC.md) — довідник
  JSON-RPC протоколу агента ІІТ
- [`docs/REVERSE-METHODOLOGY.md`](docs/REVERSE-METHODOLOGY.md) — методологія
  аналізу DLL
- [`docs/MINIMUM-FILES-LIST.md`](docs/MINIMUM-FILES-LIST.md) — мінімум для
  деплою

Гайди з налаштування:

- [`SETUP-WINDOWS.md`](SETUP-WINDOWS.md) — покрокове налаштування Windows worker
- [`OPENSC-QUICKSTART.md`](OPENSC-QUICKSTART.md) — команди OpenSC для Алмаз
- [`FIDDLER-CAPTURE-GUIDE.md`](FIDDLER-CAPTURE-GUIDE.md) — як зафіксувати
  auth flow СЕДО
- [`CHANGELOG.md`](CHANGELOG.md) — історія версій

---

## Prior art та пов'язані проекти

Ми дослідили GitHub перед створенням sedo-client. **Прямого аналога для
`sedo.mod.gov.ua` + Алмаз-1К + Ansible автоматизації не існує** — sedo-client
заповнює цю нішу.

### Українська криптографія

- **[dstucrypt](https://github.com/dstucrypt)** (Ilya Muromec) — повна
  екосистема DSTU 4145:
  - [`dstu-engine`](https://github.com/dstucrypt/dstu-engine) — активний
    OpenSSL engine для DSTU 4145 / 7564 / 28147; альтернатива DLL ІІТ на Linux
  - [`agent`](https://github.com/dstucrypt/agent) — Node.js agent для
    підпису через `Key-6.dat`
  - [`jkurwa`](https://github.com/dstucrypt/jkurwa) — JavaScript DSTU 4145
  - [`dstu-validator`](https://github.com/dstucrypt/dstu-validator) — HTTP
    API верифікатор

- **[GorulkoAV/EUSignDFS](https://github.com/GorulkoAV/EUSignDFS)** — C#
  обгортка навколо `EUSignCP.dll` (для Державної фіскальної служби); демонструє
  підхід P/Invoke до бібліотек ІІТ.

### Інфраструктура

- **[LudovicRousseau/CCID](https://github.com/LudovicRousseau/CCID)** —
  офіційний CCID driver. Алмаз-1К (`0x03EB:0x9324`) підтримується з версії
  1.4.15; Linux + `pcscd` спілкується з токеном нативно.

- **[OpenSC/OpenSC](https://github.com/OpenSC/OpenSC)** — крос-платформний
  PC/SC middleware. `pkcs11-tool` — основний інструмент валідації у
  `opensc-test-almaz.ps1`.

- **[LudovicRousseau/PyKCS11](https://github.com/LudovicRousseau/PyKCS11)** —
  Python-binding для PKCS#11, використовується у backend `sedo/pkcs11_signer.py`.

### Верифікація підписів

- **[ua-sign-verify](https://github.com/click0)** (проект автора) —
  верифікатор підписів КЕП ДСТУ 4145 / Kupyna / ГОСТ 34.311. sedo-client
  викликає його на Linux controller для перевірки кожного завантаженого
  документа.

### Чого НЕ існує

Наш проект — єдиний публічний інструмент, що покриває:

- Автоматизацію логіну в СЕДО ЗСУ (`sedo.mod.gov.ua`)
- Інтеграцію Ansible playbook ↔ Windows worker ↔ Алмаз-1К
- Чотирибекендну архітектуру (opensc / pkcs11 / virtual / iit_agent)
- Повний цикл: логін → завантаження → верифікація → Telegram-звіт
