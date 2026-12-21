# OpenSC Quickstart — через IIT PKCS#11 module

```
Project:  sedo-client
Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Version:  0.38
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
```

**⚠️ Важливо:** Алмаз-1К — пропрієтарна картка IIT. OpenSC **не має вбудованого драйвера** для неї,
тому `pkcs15-tool`, `opensc-explorer` і інші tools що читають картку напряму **не працюватимуть**.

Ви бачитимете:
```
Failed to connect to card: Card is invalid or cannot be handled
```

Це **нормально**. Використовуйте тільки `pkcs11-tool --module <IIT_DLL>`.

---

## Архітектура

```
OpenSC pkcs11-tool.exe
     │
     │ --module PKCS11_EKeyAlmaz1C.dll
     ▼
[PKCS#11 API] ← стандартний C-interface
     │
     ▼
IIT PKCS11_EKeyAlmaz1C.dll ← знає внутрішню структуру Алмаза
     │ + CSPBase.dll + *.cap
     ▼
WinSCard → Алмаз-1К
```

OpenSC тут — **універсальний клієнт**, IIT DLL — **адаптер до картки**.

---

## Швидка перевірка (без PIN)

```powershell
$DLL = "C:\Program Files (x86)\Institute of Informational Technologies\EKeys\Almaz1C\PKCS11.EKeyAlmaz1C.dll"
# 32-bit OpenSC: 64-bit pkcs11-tool не завантажує 32-bit DLL ІІТ (SETUP-WINDOWS.md §2.2)
$TOOL = "C:\Program Files (x86)\OpenSC Project\OpenSC\tools\pkcs11-tool.exe"

# Reader (це OpenSC вміє — через PC/SC, без драйвера картки)
& "C:\Program Files (x86)\OpenSC Project\OpenSC\tools\opensc-tool.exe" --list-readers

# Info про модуль
& $TOOL --module $DLL --show-info
# Очікуємо: Manufacturer: JSC_IIT, Library: E.key_Almaz-1C_Library

# Слоти та токени
& $TOOL --module $DLL --list-slots
# Очікуємо: Slot 0: label=E.key_Almaz-1C_Slot

# ⭐ Механізми — має показати 0x80420031 (DSTU 4145 sign, EC F_2M).
#    ⚠️ 0x80420014 — це симетричний MAC, а НЕ підпис ДСТУ 4145: результат
#    СЕДО відкине. Сам відхилений C_Sign лічильник PIN не зменшує — його
#    зменшує лише невдалий C_Login. Але pkcs11-tool на кожен --sign робить
#    свій --login, тож із НЕПРАВИЛЬНИМ PIN кожна така спроба коштує однієї
#    з 15. Тому спершу перевірте PIN одним --list-objects.
& $TOOL --module $DLL --list-mechanisms
```

## З PIN (обережно!)

```powershell
# ⚠️ 15 невдалих спроб → Алмаз знищить ключ!

& $TOOL --module $DLL --login --pin XXXX --list-objects

# Експорт сертифіката
& $TOOL --module $DLL --login --pin XXXX `
    --read-object --type cert --id 01 `
    --output-file cert.der

# Переглянути сертифікат через стандартні Windows tools
certutil -dump cert.der
```

## Тест підпису

```powershell
"hello" | Out-File -FilePath data.txt -Encoding ASCII -NoNewline

# Спочатку спробувати IIT vendor mechanism
& $TOOL --module $DLL --login --pin XXXX `
    --sign --mechanism 0x80420031 `
    --input-file data.txt --output-file sig.bin

# Якщо не спрацювало — стандартний CKM_DSTU4145
& $TOOL --module $DLL --login --pin XXXX `
    --sign --mechanism 0x00000352 `
    --input-file data.txt --output-file sig.bin
```

## Що НЕ потрібно робити

| Команда | Чому не працює |
|---|---|
| `pkcs15-tool --list-pins` | OpenSC не має драйвера Алмаза |
| `pkcs15-tool --dump` | Те саме |
| `opensc-explorer` | Те саме |
| `eidenv` | Для eID карток, не Алмаз |
| `pkcs11-tool --list-slots` (БЕЗ --module) | OpenSC використає built-in — не знає Алмаз |

## Використання в sedo-client

Чотири backend на вибір (`--backend auto` = opensc → pkcs11 → virtual → iit_agent).
PIN — через `SEDO_PIN` або запит, не `--pin` (його видно у списку процесів). У
командах `pkcs11-tool` вище можна так само: з OpenSC 0.15 замість `--pin XXXX`
працює `--pin env:MYPIN`, коли PIN лежить у `$env:MYPIN`. Старіша версія візьме
`env:MYPIN` за сам PIN і витратить спробу, тож спершу перевірте версію OpenSC.
Клієнт розпізнає це сам:

```powershell
$env:SEDO_PIN = Read-Host "PIN"

# OpenSC (subprocess до pkcs11-tool) — простий, не потребує PyKCS11
python sedo_client.py --backend opensc `
    --module "C:\...\EKeys\Almaz1C\PKCS11.EKeyAlmaz1C.dll" `
    --fetch

# PyKCS11 (Python binding) — швидше
python sedo_client.py --backend pkcs11 `
    --module "C:\...\EKeys\Almaz1C\PKCS11.EKeyAlmaz1C.dll" `
    --fetch

# Virtual token (PyKCS11 + PKCS11.Virtual.EKeyAlmaz1C.dll + Key-6.dat) — без USB
# --key-file обов'язковий, якщо Key-6.dat не лежить у стандартному місці:
# без нього backend=virtual одразу падає з FileNotFoundError.
python sedo_client.py --backend virtual `
    --module "C:\...\EKeys\Almaz1C\PKCS11.Virtual.EKeyAlmaz1C.dll" `
    --key-file "C:\...\EKeys\Almaz1C\Key-6.dat" `
    --fetch

# IIT Agent (JSON-RPC) — fallback
python sedo_client.py --backend iit_agent --fetch

Remove-Item Env:SEDO_PIN
```

## Чому все одно варто мати OpenSC

Навіть якщо pkcs15-tool не працює, OpenSC корисний:

1. **`pkcs11-tool`** — стандартний універсальний клієнт для будь-якого PKCS#11 модуля
2. **`opensc-tool --list-readers`** — діагностика PC/SC
3. **Знайомий інструмент** — є у всіх дистрибутивах Linux, Windows admin toolkit
4. **`pkcs11-register`** — реєстрація PKCS#11 модулів у Firefox, Thunderbird, Chrome автоматично

## Reference: повна сесія тестування

```powershell
# ═══════════════════════════════════════════════════════════════
# Повна сесія валідації Алмаз-1К + IIT PKCS#11
# ═══════════════════════════════════════════════════════════════

$DLL  = "C:\Program Files (x86)\Institute of Informational Technologies\EKeys\Almaz1C\PKCS11.EKeyAlmaz1C.dll"
$PATH = "C:\Program Files (x86)\OpenSC Project\OpenSC\tools"   # 32-bit OpenSC
$PIN  = Read-Host "PIN" -AsSecureString |
        ConvertFrom-SecureString -AsPlainText

# 1. Reader видно?
& "$PATH\opensc-tool.exe" --list-readers

# 2. Module завантажується?
& "$PATH\pkcs11-tool.exe" --module $DLL --show-info

# 3. Токен є?
& "$PATH\pkcs11-tool.exe" --module $DLL --list-slots

# 4. Які mechanisms?
& "$PATH\pkcs11-tool.exe" --module $DLL --list-mechanisms

# ❗ ТОЧКА НЕПОВЕРНЕННЯ — з цього моменту використовуємо PIN
# Збережіть reference значення показу mechanisms для 0x80420031

# 5. Об'єкти
& "$PATH\pkcs11-tool.exe" --module $DLL --login --pin $PIN --list-objects

# 6. Сертифікат
& "$PATH\pkcs11-tool.exe" --module $DLL --login --pin $PIN `
    --read-object --type cert --id 01 --output-file almaz-cert.der

# 7. Підпис (ONLY щоб підтвердити що ключ реально працює)
"validation" | Out-File -FilePath val.txt -Encoding ASCII -NoNewline
& "$PATH\pkcs11-tool.exe" --module $DLL --login --pin $PIN `
    --sign --mechanism 0x80420031 `
    --input-file val.txt --output-file val.sig

# Успіх якщо:
# - val.sig існує
# - Розмір ~64 bytes (DSTU 4145-257 signature)
# - Команда завершилась без помилок
```
