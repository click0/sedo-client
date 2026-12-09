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
| Пагінація (`next`) | працює за здогаданою схемою: рядок `next` (відносний чи абсолютний) лише на тому ж хості, без циклів, до 100 сторінок; без `next` — як раніше | `TestInboxPagination` (обидва файли тестів) |
| `download_document` (`/api/documents/<id>/export`) | шлях здогаданий; ZIP пишеться як `<id>.zip` | `TestDirectKEP`, `test_sedo_client::TestDownloadDocument` |
| Перевірка тіла (HTML замість ZIP при протухлій сесії) | працює: HTML і порожня відповідь відхиляються, не-ZIP зберігається з попередженням | `TestSessionExpiry::test_download_of_a_non_document_is_rejected`, `test_expired_session_redirect_to_login_is_rejected`, `test_cli_stops_on_an_html_export` |
| Підпис документа всередині СЕДО ключем `sign` | **не реалізовано**; `sign` працює лише через `--sign-file` | `TestDocumentSigningAhead` (xfail) |

## 4. Контракт з Ansible — тримається

| Що | Тест |
|---|---|
| `changed_when` обох playbook-ів шукає `Документів: [1-9]` у stdout | `TestCLIContract::test_fetch_prints_what_the_playbook_parses` |
| Playbook-и передають лише прапорці, які знає парсер | `TestCLIContract::test_playbooks_only_pass_flags_the_parser_knows` |
| 0 документів — не `changed` | `TestCLIContract::test_zero_documents_is_not_changed` |
| PIN у `vault.yml` — рядок у лапках: без лапок YAML читає `0123` як 83, і воркер зупиняється до запуску клієнта; `config_local.toml` з шаблону читається клієнтом за будь-яких імен профілів | `TestQuotedPins`, `TestConfigTemplate` |
| Верифікація `ua-sign-verify` на контролері: виклик однаковий в обох плейбуках, код 0 — валідний, 1 — попередження, інше — помилка; відсутній верифікатор — «не перевірено», а не «помилки підписів»; падіння (код 1 + traceback) — помилка | `TestVerifierContract`, `TestBuildReport` |

## 5. Звіт — готово

| Що | Стан | Тест |
|---|---|---|
| Telegram-звіт (`telegram.bot_token` / `chat_id` у `vault.yml`) | працює: `sedo/telegram_report.py`, крок наприкінці обох плейбуків | `tests/test_telegram_report.py` |
| Провал воркера не зупиняє плейбук до верифікації і звіту | працює: `block`/`rescue` у play воркера, помилка прогону — останнім кроком | `TestPlaybookFailureFlow` |
| Недосяжний воркер теж: вимкнений на старті або обрив посеред прогону | працює: `wait_for_connection` першим у block, `localhost`-якір у play воркера, `lost_workers` у звіті | `TestUnreachableWorker` |

## 6. Мережевий шлях до СЕДО: ІІТ «Захист з'єднань-2» (SC-2) — з'ясувати

На робочій машині (Windows 10) з ПЗ ІІТ Autoruns показує в обох каталогах
Winsock — `Protocol_Catalog9\Catalog_Entries` (32-bit) і `Catalog_Entries64`
(64-bit) — записи `IIT SC-2 …` з `C:\Windows\System32\SC2WSP.dll`
(«ІІТ Захист з'єднань-2. Бібліотека захисту…», підпис ІІТ перевірено, файл
2017 року, каталог змінено 2026-01-18). Це Winsock LSP: він стоїть над усіма
протоколами (TCP/UDP IPv4 і IPv6, RAW, RSVP, Bluetooth, Hyper-V, AF_UNIX) і
завантажується в кожен процес, що працює з мережею, — Python клієнта,
браузер, Fiddler, агент ІІТ. Обрати, які програми чи протоколи він
пропускає, не можна: так влаштований продукт.

| Питання | Стан | Що від нього залежить |
|---|---|---|
| Чи є `sedo.mod.gov.ua` (або його IP) у списку захищених серверів SC-2, з яким портом | **невідомо** | якщо є — СЕДО досяжне лише через SC-2 |
| Чи відкривається `https://sedo.mod.gov.ua/` з машини без SC-2 (браузер або `curl -sS -o /dev/null -w '%{http_code}\n' https://sedo.mod.gov.ua/`; токен і PIN не потрібні) | **не перевірено** | 200/302 — до входу SC-2 не потрібен; помилка з'єднання — ймовірно, потрібен SC-2 або певна мережа |
| Linux-воркери (Wine) | залежить від двох рядків вище | під Wine шару SC-2 немає: якщо СЕДО його вимагає, Linux-воркери СЕДО не побачать |
| Fiddler-capture | — | знімати з увімкненим SC-2, як у звичайній роботі, щоб у звіті був той самий шлях |

Чому SC-2 «для всього трафіку» погано: Winsock LSP застарілі з Windows 8
(Microsoft радить Windows Filtering Platform); бібліотека 2017 року сидить у
кожному мережевому процесі, і її помилка ламає чи підвішує будь-яку програму;
LSP над AF_UNIX і Hyper-V відомо ламають WSL, Docker тощо.

Рішення за відповіддю:
- **СЕДО без SC-2 працює** і він не потрібен ні для чого іншого на машині —
  видалити SC-2 його власним інсталятором («Програми та засоби»), спершу
  з'ясувавши, хто і для якої системи його ставив.
- **СЕДО вимагає SC-2** — лишити, але тримати на окремій машині чи
  віртуалці лише для СЕДО; спитати в ІІТ про свіжішу версію. Тоді описати це
  в `SETUP-WINDOWS.md` і `docs/LINUX-WINE-DEPLOYMENT.md`, а `--check` на
  Windows може показувати, чи встановлено SC-2.

**Не робити:** не знімати галочки з записів `IIT SC-2` в Autoruns і не
запускати `netsh winsock reset` (типова порада «полагодити мережу») — обидва
кроки ламають SC-2 і доступ до того, що він захищає.

## Порядок, коли буде capture

0. Відповісти на питання розділу 6 (SC-2): від нього залежить, чи можливі
   Linux-воркери і як знімати capture.
1. `python scripts/fiddler_analyze.py sedo_login_reference.saz --output fiddler_report.txt`
   (лише структура, значення замасковано, звіт можна передавати) → `docs/sedo-flow.md`.
2. `EXPECTED` і маршрути двійника в `tests/test_sedo_contract.py` → реальні.
3. `_flow_*` / шляхи API / схема пагінації (`fetch_inbox`) в `sedo/client.py`;
   зняти `xfail` там, де тест став XPASS.
4. `python sedo_client.py --check` і прогін з `-v` на машині з токеном.
