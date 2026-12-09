# Fiddler Capture Guide — SEDO ЗСУ auth flow

```
Project:  sedo-client
Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Version:  0.38
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
```

**Мета:** зафіксувати точний flow авторизації на sedo.mod.gov.ua для уточнення 
sedo/client.py (заповнити TODO у _flow_oidc / _flow_direct_kep / _flow_cms_post).

**Час:** ~30 хвилин однієї ручної сесії входу.

## Встановити Fiddler

```powershell
winget install Telerik.Fiddler.Classic
# Або онлайн: https://www.telerik.com/download/fiddler
```

## Налаштувати перехоплення HTTPS

1. Tools → Options → HTTPS
2. ✓ Capture HTTPS CONNECTs
3. ✓ Decrypt HTTPS traffic
4. Actions → Trust Root Certificate
5. Applies to → All processes

## Налаштувати перехоплення localhost (для IIT Agent)

За замовчанням Windows не роутить localhost через проксі Fiddler.

**Workaround:** використовувати `127.0.0.1.` (з крапкою в кінці) 
або налаштувати proxy явно:

```powershell
# Додати в Fiddler OnBeforeRequest (QuickExec box):
# oSession.host = "ipv4.fiddler:" + oSession.port;
```

## Якщо на машині стоїть ІІТ «Захист з'єднань-2» (SC-2)

SC-2 веде до СЕДО через свій шлюз лише з'єднання програм зі свого списку
(розділ 6 `docs/TODO.md`). Зазвичай там лише `msedge.exe`. Із Fiddler запит до
СЕДО робить уже `Fiddler.exe`, а не браузер, тож без нього в списку запис
піде повз шлюз, і вхід може не вдатися.

1. У налаштуваннях SC-2 додайте `Fiddler.exe` до списку програм — так само,
   як там записано `msedge.exe`.
2. Знімайте запис через Edge.
3. SC-2 може попросити пароль свого ключа окремим вікном: це вхід у шлюз, а не
   крок входу в СЕДО.
4. Після запису приберіть `Fiddler.exe` зі списку.

Записи `IIT SC-2` в Autoruns не вимикайте і `netsh winsock reset` не
запускайте: це ламає SC-2.

## Процедура захоплення

### Фаза 1: Звичайний логін (еталон)

1. **Clear Sessions** у Fiddler (Ctrl+X)
2. Відкрити Chrome/Edge → sedo.mod.gov.ua
3. Увійти нормально через "Користувач ЦСК" (GUI prompt)
4. Дочекатись завантаження робочого простору
5. Відкрити «Вхідні», перейти на **другу сторінку** списку і **завантажити
   один документ**. Без цього в записі немає ні шляху inbox, ні схеми
   пагінації, ні export.
6. **Зберегти sessions** (File → Save → All Sessions) як `sedo_login_reference.saz`

### Фаза 2: Аналіз

Спершу автоматичний звіт. Він показує хід входу і роботи з документами
запит за запитом, разом із викликами агента ІІТ, але **лише структуру**.
Видно методи й шляхи, назви полів, параметрів і cookie, типи й довжини,
коди відповідей. Також видно зв'язки між значеннями, без самих значень:
`params[0] ← [5] challenge` означає, що агент підписав challenge із сесії 5.
Сам підпис видно як `base64(… bytes, der cms-signed-data dstu4145)`: це CMS,
а не сирий r‖s.

```powershell
# PowerShell, у C:\sedo-client
.\venv\Scripts\python.exe scripts\fiddler_analyze.py sedo_login_reference.saz --output fiddler_report.txt
```

`--output` пише UTF-8. Перенаправлення `>` у PowerShell перекодовує вивід і
псує кирилицю.

`fiddler_report.txt` можна передавати. Cookie, токени, коди OIDC, підписи,
сертифікати, PIN, ідентифікатори й вміст документів у ньому замасковано.
Перед відправкою все одно перегляньте його. **Сам `.saz` не передавайте**:
там усе це відкритим текстом (`*.saz` у `.gitignore`).

Якщо звіту не вистачає, вручну в Fiddler виберіть в історії запити з виглядом:
- `GET https://sedo.mod.gov.ua/` — headers, cookies
- `GET https://sedo.mod.gov.ua/auth*` — початок логіну
- `POST https://127.0.0.1:<port>/json-rpc` — всі виклики до агента
- `POST https://sedo.mod.gov.ua/auth/callback` або схожі — відправка підпису назад
- `Location:` headers redirect-ів

### Ключові питання:

**1. Який flow?**
- Якщо бачимо redirect на `id.gov.ua` → **OIDC flow**
- Якщо бачимо POST на `sedo.mod.gov.ua/api/auth/...` з `challenge` у response → **Direct KEP**
- Якщо бачимо POST з повним CMS SignedData → **CMS POST**

**2. Конкретний endpoint path?**
- Може бути: `/auth/kep/init`, `/api/login/kep`, `/signon/kep/init` — різні варіанти
- Fiddler покаже точний.

**3. Що саме підписується?**
- Random challenge (16-32 байт)?
- JWT-token від сервера?
- Повний JSON об'єкт з `timestamp, nonce, cert_fingerprint`?

**4. Яка JSON-схема?**

Приклад очікуваного response від `/kep/init`:
```json
{
  "challenge": "base64...",
  "session_id": "abc123",
  "algorithm": "DSTU4145-257"
}
```

Приклад очікуваного request на `/kep/verify`:
```json
{
  "session_id": "abc123",
  "signature": "base64...",
  "certificate": "base64..."
}
```

**5. Як inbox віддає наступну сторінку?**

Клієнт зараз іде за рядком `next` у відповіді inbox (відносне чи абсолютне
посилання, лише на `sedo.mod.gov.ua`), див. `fetch_inbox`. Запис покаже,
чи це так, чи інше: `page` / `total_pages`, курсор, заголовок `Link`. Потрібні
запит першої і другої сторінки (шлях, параметри) та відповідь: де лежить
список документів, як називається поле id, чим позначено останню сторінку.

## Що записати

Створіть файл `docs/sedo-flow.md` у репозиторії sedo-client з:

```markdown
## SEDO.MOD.GOV.UA Auth Flow

### Step 1: Entry
GET https://sedo.mod.gov.ua/
→ Redirect to: <URL>

### Step 2: Challenge
POST https://<...>/api/... 
Request body: (if any)
Response body: 
```json
{ ... }
```

### Step 3: Signature
JSON-RPC call to local agent:
Method: "Sign" / "SignHash" / "SignFile" ...   (у EUSignRPC 1.3.1.109 немає "SignData")
Params: [<base64 of challenge>, { ... options }]

### Step 4: Verify
POST https://<...>/api/...
Request body:
```json
{ "signature": "...", "certificate": "..." }
```
Response: Set-Cookie + 200 OK

### Cookies set:
- `sedo_session=...` (HTTP-only, Secure)
- ...
```

Потім оновити `sedo/client.py` — замінити TODO placeholders реальними URL/JSON.

Контракт уже чекає в `tests/test_sedo_contract.py`: словник `EXPECTED` там
повторює JSON-схеми з цього гайду, а нереалізовані кроки позначено
`xfail(strict=True)`. Порядок після capture: оновити `EXPECTED` і локальний
двійник СЕДО за `docs/sedo-flow.md` → реалізувати `_flow_*` → тест стане
XPASS і CI вимагатиме зняти маркер. Зведений перелік — `docs/TODO.md`.

## Фаза 3: Повторний прогон з Python клієнтом

Після оновлення sedo/client.py, запустити з логуванням:

```powershell
python sedo_client.py `
    --url https://sedo.mod.gov.ua `
    --backend pkcs11 `
    --pin <PIN> `
    --verbose 2>&1 | Tee-Object sedo_test.log
```

Порівняти sedo_test.log з sedo_login_reference.saz (те саме?).

## Корисні фільтри в Fiddler

```javascript
// Show only SEDO + localhost IIT
oSession.HostnameIs("sedo.mod.gov.ua") || 
oSession.HostnameIs("127.0.0.1") ||
oSession.HostnameIs("id.gov.ua")
```

## Що робити якщо IIT Agent не видно

Fiddler не перехоплює localhost за замовчуванням. Альтернативи:

1. **Chrome DevTools Network tab** — бачить fetch() до localhost
2. **Wireshark + SSL key log** — якщо HTTPS:
```powershell
$env:SSLKEYLOGFILE = "C:\temp\ssl.log"
# Потім стартувати Chrome з цим env
```
3. **Проксі Fiddler на явний порт** — налаштувати в системних proxy settings

## Приклад очікуваного результату

Після 30-хв сесії у вас має бути:
- `sedo_login_reference.saz` — повний захоплений лог
- `docs/sedo-flow.md` — документація flow
- Оновлений `sedo/client.py` з правильними URL

Це дозволить повністю автоматизувати авторизацію.
