# TODO — стан ТЗ і що його охороняє

```
Project:  sedo-client
Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Version:  0.38
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
```

ТЗ (README «Що робить»): щоденний прогін без оператора — вхід у СЕДО ЗСУ
через КЕП, завантаження нових вхідних, верифікація підписів
`ua-sign-verify`, звіт. Нижче кожен крок, його стан і тест, який його тримає.
Нереалізоване має тест із `xfail(strict=True)` у `tests/test_sedo_contract.py`:
коли функцію зроблять, тест стане XPASS, CI впаде, маркер знімають — і тест
далі охороняє реалізацію.

## 1. Криптографія та вхід у токен — готово

| Що | Стан | Тести |
|---|---|---|
| Backend-и `opensc`, `pkcs11`, `virtual`, `iit_agent` | працюють | `test_opensc_*`, `test_pykcs11_api`, `test_virtual_signer`, `test_iit_client` |
| Справжній PKCS#11-стек | SoftHSM2 у CI (`integration-softhsm`) | `test_integration_softhsm` |
| Апаратний токен з PyKCS11 (`pkcs11`) | **не перевірено наживо** | потрібен `python sedo_client.py --check` з машини з токеном |
| Два ключі: `auth` / `sign`, `config_local.toml` | працює | `test_config`, `test_check` |
| Агент ІІТ: порти, Origin, AutoRun, TLS за CA | працює | `test_agent_tls`, `test_pin_safety` |

## 2. Вхід у СЕДО — чекає Fiddler-capture

| Крок | Стан | Тест |
|---|---|---|
| `_flow_direct_kep`: challenge → підпис → verify | працює проти здогаданих endpoint-ів; реальні невідомі | `TestDirectKEP` (локальний двійник), `TestEndToEnd` (SoftHSM) |
| Cookie з `verify` доходить до inbox/export | тримається | `TestDirectKEP::test_authorize_then_fetch_then_download` |
| Відмова сервера ≠ успіх | тримається | `TestDirectKEP::test_rejection_is_never_a_success` |
| PIN не потрапляє в HTTP | тримається | `TestDirectKEP::test_flows_do_not_leak_the_pin` |
| `_flow_oidc`: танець id.gov.ua | **повертає False** | `TestOIDCAhead` (xfail) |
| `_flow_cms_post`: CAdES/CMS SignedData | **NotImplementedError**; потрібен ще builder CMS, бо signer-и дають сирий r‖s | `TestCMSAhead` (xfail) |

Що зняти Fiddler-ом: `FIDDLER-CAPTURE-GUIDE.md`. Після capture — заповнити
`docs/sedo-flow.md`, оновити `EXPECTED` і двійник у `test_sedo_contract.py`.

## 3. Документи — шляхи здогадані

| Крок | Стан | Тест |
|---|---|---|
| `fetch_inbox` (`/api/documents/inbox?since=`) | шлях здогаданий; `since` передається | `TestDirectKEP`, `test_sedo_client::TestFetchInbox` |
| Прострочена сесія → помилка, не «0 документів» | тримається | `TestSessionExpiry::test_inbox_without_session_raises` |
| Відповідь без `documents` або з `error` → помилка, не «0 документів» | тримається | `test_an_answer_without_documents_is_not_an_empty_inbox` |
| Пагінація (`next`) | працює за здогаданою схемою: рядок `next` (відносний чи абсолютний) лише на тому ж хості, без циклів, до 100 сторінок; без `next` — як раніше | `TestInboxPagination` (обидва файли тестів) |
| `download_document` (`/api/documents/<id>/export`) | шлях здогаданий; ZIP пишеться як `<id>.zip` | `TestDirectKEP`, `test_sedo_client::TestDownloadDocument` |
| Перевірка тіла (HTML замість ZIP при протухлій сесії) | працює: HTML і порожня відповідь відхиляються, не-ZIP зберігається з попередженням | `TestSessionExpiry::test_download_of_a_non_document_is_rejected`, `test_expired_session_redirect_to_login_is_rejected`, `test_cli_stops_on_an_html_export` |
| Підпис документа всередині СЕДО ключем `sign` | **не реалізовано**; `sign` працює лише через `--sign-file` | `TestDocumentSigningAhead` (xfail) |

## 4. Контракт з Ansible — тримається

| Що | Тест |
|---|---|
| `changed_when` обох playbook-ів шукає `Документів: [1-9]` у stdout | `TestCLIContract::test_fetch_prints_what_the_playbook_parses` |
| Playbook-и передають лише прапорці, які знає парсер | `TestCLIContract::test_playbooks_only_pass_flags_the_parser_knows` |
| `--since` — від учора (`sedo_days_back`), інакше документи після ранкового прогону не завантажив би жоден; завантажене доходить до контролера і тоді, коли клієнт завершився з помилкою | `TestDailyPlaybooks` |
| 0 документів — не `changed` | `TestCLIContract::test_zero_documents_is_not_changed` |
| PIN у `vault.yml` — рядок у лапках: без лапок YAML читає `0123` як 83, і воркер зупиняється до запуску клієнта; `config_local.toml` з шаблону читається клієнтом за будь-яких імен профілів | `TestQuotedPins`, `TestConfigTemplate` |
| Верифікація `ua-sign-verify` на контролері: виклик однаковий в обох плейбуках, код 0 — валідний, 1 — попередження, інше — помилка; відсутній верифікатор — «не перевірено», а не «помилки підписів»; падіння (код 1 + traceback) — помилка | `TestVerifierContract`, `TestBuildReport` |

## 5. Звіт — готово

| Що | Стан | Тест |
|---|---|---|
| Telegram-звіт (`telegram.bot_token` / `chat_id` у `vault.yml`) | працює: `sedo/telegram_report.py`, крок наприкінці обох плейбуків | `tests/test_telegram_report.py` |
| Провал воркера не зупиняє плейбук до верифікації і звіту | працює: `block`/`rescue` у play воркера, помилка прогону — останнім кроком | `TestPlaybookFailureFlow` |
| Недосяжний воркер теж: вимкнений на старті або обрив посеред прогону | працює: `wait_for_connection` першим у block, `localhost`-якір у play воркера, `lost_workers` у звіті | `TestUnreachableWorker` |

## 6. Мережевий шлях до СЕДО: ІІТ «Захист з'єднань-2» (SC-2) — СЕДО за шлюзом

Адреси в цьому розділі умовні: `sedo.local` — адреса СЕДО, `b1.sedo.local` —
шлюз SC-2. Справжні — у реєстрі SC-2 на робочій машині.

**Що встановлено.** На робочій машині (Windows 10) з ПЗ ІІТ Autoruns показує в
обох каталогах Winsock — `Protocol_Catalog9\Catalog_Entries` (32-bit) і
`Catalog_Entries64` (64-bit) — записи `IIT SC-2 …` з
`C:\Windows\System32\SC2WSP.dll` (підпис ІІТ, каталог змінено 2026-01-18). Це
Winsock LSP над усіма протоколами (TCP/UDP IPv4 і IPv6, RAW, RSVP, Bluetooth,
Hyper-V, AF_UNIX): бібліотека завантажується в кожен процес, що працює з
мережею.

**Як SC-2 працює** (розбір файлів без запуску; самі файли в git не кладемо):

| Файл | Що це |
|---|---|
| `SC2WSP.dll` 2.0.1.6, x64, підписаний | LSP; експорти `WSPStartup`, `DllRegisterServer`, `DllUnregisterServer` |
| `SC2ClientCP.dll`, x64, підписаний | клієнт криптопровайдера: `SCClientCPAuthStep1/2`, `SCClientCPEncryptData` / `DecryptData`, `SCClientCPEnumGates`; ключ і криптографія — у службі `SC2ClientCPService` (спільна пам'ять `Global\SC2ClientCPService*`) |
| `SC2ClientNotifier.exe`, 32-bit Delphi, **без підпису** | значок у треї з повідомленнями; його запускає `SC2WSP.dll` |

Налаштування — у `HKLM\SOFTWARE\Institute of Informational Technologies\Secure Connections-2\Client\`
(адрес у самих файлах немає):

- `Gates\<ім'я>` — `ServerAddress`, `ServerPort`, `GatewayAddress`,
  `GatewayPort`, `SendKeepAlives`, `KeepAlivePeriod`: з'єднання з
  `ServerAddress:ServerPort` SC-2 веде на свій шлюз `GatewayAddress:GatewayPort`
  з автентифікацією ключем і шифруванням;
- `Applications\<ім'я>` — `ApplicationFile` (ім'я `.exe`, напр. `msedge.exe`):
  `WSPStartup` бере шлях `.exe` процесу (`GetModuleFileNameA`) і звіряє з цим
  списком; процес не зі списку йде іншою гілкою — схоже, сокети передаються далі
  без обробки (живою перевіркою не підтверджено);
- `CryptoProvider` — ключ SC-2: `Device`, `Type`, `KeyMedia`, `RunAsProcess`,
  `Password`.

**Що налаштовано на робочій машині:**

- шлюз: `sedo.local:443` → `b1.sedo.local:443` — **СЕДО стоїть за SC-2**;
- програми: лише `msedge.exe`. Chrome, Fiddler, `curl.exe`, `python.exe` і
  `sedo-client.exe` ідуть на `sedo.local` напряму, повз SC-2;
- `Password` у `CryptoProvider` не заповнено: пароль ключа SC-2, найімовірніше,
  запитує в людини, коли відкриває сесію.

| Питання | Стан | Що від нього залежить |
|---|---|---|
| Чи працює прямий шлях повз SC-2: `curl.exe -sS -o NUL -w "%{http_code}\n" https://sedo.local/` (PowerShell, саме `curl.exe`; на тій самій машині він іде повз SC-2, як і клієнт; токен і PIN не потрібні) | **на робочій машині закрито**: з'єднання відхиляє сама машина за 13 мс (`WSAEACCES`, 10013), і для `sedo.local`, і для шлюзу; хто саме блокує (брандмауер чи захисне ПЗ), невідомо. З Linux без SC-2 не перевірено | 200/302 — клієнту SC-2 не потрібен, Linux-воркери можливі; таймаут, відмова чи помилка TLS — СЕДО лише через шлюз |
| Яким ключем входить SC-2 (`CryptoProvider`: `KeyMedia`, `Device`, `Type`; без `Password`) | **невідомо** | якщо тим самим Алмаз-1К — служба SC-2 може тримати токен під час підпису клієнта |
| Сесія SC-2 для прогону без людини | **невідомо** | пароль ключа не збережено: щоденний прогін працюватиме, лише поки сесію SC-2 хтось відкрив |
| Linux-воркери (Wine) | залежить від першого рядка | під Wine SC-2 немає: без прямого шляху Linux-воркери СЕДО не бачать (хіба що через Windows-машину з SC-2 як проксі — окрема задача) |
| Fiddler-capture | **треба налаштувати** | `Fiddler.exe` немає в `Applications`, тож через Fiddler запит до СЕДО йде повз SC-2: на час запису додати `Fiddler.exe` у список програм SC-2 (див. `FIDDLER-CAPTURE-GUIDE.md`) |

Якщо прямого шляху немає:

- клієнт додати в `Applications` — краще як `sedo-client.exe`
  (`scripts/build_binary.py`), ніж `python.exe`: той пустив би через шлюз
  будь-який скрипт Python на машині;
- описати це в `SETUP-WINDOWS.md` і `docs/LINUX-WINE-DEPLOYMENT.md`;
- `--check` на Windows може показувати, чи `sedo.local` є серед шлюзів SC-2 і
  чи є клієнт серед його програм.

Чому LSP над усім трафіком погано: Winsock LSP застарілі з Windows 8 (Microsoft
радить Windows Filtering Platform); бібліотека 2017 року сидить у кожному
мережевому процесі, і її помилка ламає чи підвішує будь-яку програму; LSP над
AF_UNIX і Hyper-V відомо ламають WSL, Docker тощо. Тримати SC-2 краще на
окремій машині чи віртуалці лише для СЕДО; спитати в ІІТ про свіжішу версію.

**Не робити:** не знімати галочки з записів `IIT SC-2` в Autoruns і не
запускати `netsh winsock reset` (типова порада «полагодити мережу») — обидва
кроки ламають SC-2, а з ним і доступ до СЕДО.

## Порядок, коли буде capture

0. Розділ 6 (SC-2): перевірити прямий шлях повз SC-2 і на час запису додати
   `Fiddler.exe` у список програм SC-2.
1. `python scripts/fiddler_analyze.py sedo_login_reference.saz --output fiddler_report.txt`
   (лише структура, значення замасковано, звіт можна передавати) → `docs/sedo-flow.md`.
2. `EXPECTED` і маршрути двійника в `tests/test_sedo_contract.py` → реальні.
3. `_flow_*` / шляхи API / схема пагінації (`fetch_inbox`) в `sedo/client.py`;
   зняти `xfail` там, де тест став XPASS.
4. `python sedo_client.py --check` і прогін з `-v` на машині з токеном.
