# gostcp

**Открытая бесплатная реализация ГОСТ-криптографии на Rust, совместимая с КриптоПро CSP.**

`gostcp` — библиотека и кроссплатформенный CLI: ГОСТ Р 34.10-2012 (ЭП), ГОСТ Р 34.11-2012 (Стрибог),
CMS/CAdES-подписи, сертификаты X.509 и запросы PKCS#10. Всё написано на чистом Rust, без проприетарных
библиотек. Подписи, сертификаты, CSR и хеши, созданные `gostcp`, проверяются (и создаются обратно)
установленным КриптоПро CSP 5.0.

Статус: **v0.1.0 (MVP ядра)**. Лицензия: **MIT**.

---

## Что уже умеет

| Возможность | Команды |
|---|---|
| Стрибог-256 / Стрибог-512 | `gostcp hash`, `gostcp hash --512` |
| Ключи ГОСТ Р 34.10-2012 (256 и 512 бит), PKCS#8 PEM | `gostcp keygen`, `gostcp pubkey` |
| Самоподписанные сертификаты X.509 v3 (CA и leaf) | `gostcp cert self-signed` |
| Выпуск сертификата через CA, CSR (PKCS#10) | `gostcp cert issue`, `gostcp cert csr` |
| Разбор и проверка подписи сертификата | `gostcp cert info`, `gostcp cert verify` |
| CMS SignedData (CAdES-BES): вложенная и отсоединённая подпись | `gostcp cms sign`, `gostcp cms verify` |
| Атрибуты: `content-type`, `message-digest`, `signing-time`, `signingCertificateV2` (+`issuerSerial` в `--cades-strict`), обычный PKCS#7 без атрибутов (`--no-attrs`) | `gostcp cms sign` |
| Проверка подписи, поиск сертификата подписанта, проверка цепочки до доверенного CA | `gostcp cms verify --ca` |

Что проверено на реальном КриптоПро CSP 5.0 (`scripts/interop-cryptopro.ps1`, 17/17 PASS):

- КриптоПро проверяет наши самоподписанные сертификаты 256 и 512 бит, CA-сертификат и leaf, выпущенный нашим CA (`csptest -rc`), а также подпись PKCS#10 запроса (`csptest -rc -req`);
- КриптоПро проверяет наши CMS-подписи: attached/detached 256 бит, `--cades-strict`, attached/detached 512 бит, подпись с сертификатом, выпущенным CA, и plain PKCS#7 `--no-attrs` (`csptest -sfsign -verify`);
- хеши Стрибог-256 и Стрибог-512 побайтово совпадают с КриптоПро (`csptest -hash -alg GOST12_256 / GOST12_512`);
- обратная проверка: `gostcp cert verify` успешно проверил подпись реального сертификата, выпущенного УЦ ФНС (сертификат создан КриптоПро).

## Чего пока нет

Честный список, чтобы не было ложных ожиданий:

- **CMS EnvelopedData (шифрование)**: VKO, обёртка ключа, «Кузнечик»/«Магма» в CMS — следующий шаг;
- **PKCS#12 / PFX** — чтение/экспорт контейнеров УКЭП (пароли, PBES2 с ГОСТ);
- **шифрование приватных ключей паролем** (сейчас PKCS#8 PEM хранится в открытом виде — берегите файл ключа);
- ГОСТ Р 34.10-2001 / 34.11-94, Edwards-формы `paramSetA/B/C/D` (TC26 CMS-примеры из gost-engine), 256 `paramSetB/C/D`, 512 `paramSetB/C`;
- CRL/OCSP, метки времени (CAdES-T), CAdES-X/LT/A, архивы ASiC, XMLDSig, S/MIME-обвязка;
- **constant-time** арифметика: сейчас используется `num-bigint` (удобно и понятно, но не защищено от тайминг-атак);
- ГОСТ TLS, PKCS#11 (токены), Windows CNG/CryptoAPI-провайдер, браузерный плагин.

## Сборка и тесты

```powershell
cargo build --release        # бинарник: target\release\gostcp.exe
cargo test                   # 13 юнит-тестов
pwsh -File scripts\interop-cryptopro.ps1   # кросс-проверка с установленным КриптоПро CSP
```

Для скрипта нужен установленный КриптоПро CSP (`csptest.exe`, путь по умолчанию
`C:\Program Files\Crypto Pro\CSP\csptest.exe`, можно передать `-CspTest`). Скрипт использует только
файловые неинтерактивные режимы (`-rc`, `-sfsign -verify`, `-hash`): контейнеры не создаются,
окна не открываются, ключи пользователя не затрагиваются.

## Быстрый старт

```powershell
# 1. Ключ и самоподписанный сертификат
gostcp keygen -o key.pem
gostcp keygen --512 -o key512.pem
gostcp cert self-signed --key key.pem --dn "CN=Иван Петров, O=ООО Ромашка, C=RU" -o cert.pem

# 2. Подпись документа (CAdES-BES, вложенная) и проверка
gostcp cms sign doc.pdf --key key.pem --cert cert.pem -o doc.pdf.sig
gostcp cms verify doc.pdf.sig

# 3. Отсоединённая подпись
gostcp cms sign doc.pdf --key key.pem --cert cert.pem --detached -o doc.pdf.sig
gostcp cms verify doc.pdf.sig --detached doc.pdf

# 4. Хеши
gostcp hash doc.pdf
gostcp hash --512 doc.pdf
```

### Свой мини-CA и CSR

```powershell
gostcp cert self-signed --key ca.key --dn "CN=Test CA, O=Example, C=RU" --ca -o ca.pem
gostcp cert csr --key leaf.key --dn "CN=Leaf, O=Example, C=RU" -o req.pem
gostcp cert issue --ca-cert ca.pem --ca-key ca.key --subject-key leaf.key --dn "CN=Leaf, O=Example, C=RU" -o leaf.pem
gostcp cert verify --cert leaf.pem --issuer ca.pem

gostcp cms sign doc.pdf --key leaf.key --cert leaf.pem -o doc.pdf.sig
gostcp cms verify doc.pdf.sig --ca ca.pem
```

Полезные флаги:

- `cms sign`: `--detached`, `--pem`, `--no-certs`, `--no-attrs`, `--no-signing-time`, `--no-signing-cert`, `--cades-strict`, `--signing-time <unix>`.
- `cms verify`: `--detached <file>`, `--ca <cert>` (можно несколько), `--cert <cert>` (доп. сертификаты для поиска подписанта), `--ignore-expiry`, `--quiet`.
- `cert self-signed/issue/csr`: `--der` — вывести DER вместо PEM.

## Совместимость с КриптоПро: что важно знать

Детали форматов, на которых мы спотыкались при сверке с CSP (всё проверено экспериментально):

- **Ключи и подписи.** Приватный скаляр — little-endian (32/64 байта). Публичный ключ — `x_le || y_le`
  (64/128 байт). Подпись — `s_be || r_be` (по 32/64 байта, big-endian), хеш при подписи трактуется
  как little-endian целое. Это правила CryptoPro/gost-engine.
- **SubjectPublicKeyInfo.** В `subjectPublicKey` (BIT STRING) лежит DER-обёртка `OCTET STRING`,
  внутри — `x_le || y_le`. Если положить ключ «голым» в BIT STRING, КриптоПро не декодирует сертификат.
- **256-битные ключи в X.509/PKCS#8.** Для legacy-формы Вейерштрасса `paramSetA` КриптоПро ожидает OID
  параметров `1.2.643.2.2.35.1` (CryptoPro-A, та же кривая) и, как в реальных сертификатах, OID хеша
  Стрибог-256 в `GOSTKeyParams`. Если указать TC26 OID `1.2.643.7.1.2.1.1.1`, КриптоПро трактует ключ как
  Edwards-форму (`paramSetA` по RFC 7836) и не принимает координаты Вейерштрасса. Поэтому `gostcp`
  кодирует 256-битные ключи через OID CryptoPro-A, а при разборе принимает оба варианта.
  Для 512 бит используется `1.2.643.7.1.2.1.2.1` (`paramSetA`).
- **AlgorithmIdentifier.** В `signatureAlgorithm` сертификата и CSR параметры отсутствуют
  (`SEQUENCE { OID }`), как у КриптоПро. В CMS у `digestAlgorithm`/`signatureAlgorithm` — `NULL`.
- **CMS.** `SignerInfo` v1 с `IssuerAndSerialNumber`, `SignedData` v1, `eContentType = id-data`,
  `signedAttrs` DER-отсортированы (SET OF), подпись считается по полному DER `SET` атрибутов (тег `0x31`).
  `ESSCertIDv2.certHash` — Стрибог-256/512 от DER сертификата, `hashAlgorithm` задан явно.
- **Ограничение по TC26 CMS.** Сертификаты и CMS из тестов gost-engine (`tcl_tests/tc26_cms/*`, OID
  `1.2.643.7.1.2.1.1.1`) используют Edwards-представление ключа; `gostcp` их пока не читает — см. дорожную карту.

## Безопасность

Что сделано:

- случайность — только ОС (`getrandom`);
- при разборе публичного ключа проверяется, что точка лежит на кривой и в подгруппе простого порядка;
- при проверке CMS проверяются `message-digest`, `content-type`, `signingCertificateV2` (`certHash`),
  подпись по `signedAttrs` и (при `--ca`) подпись сертификата подписанта доверенным CA;
- секреты не логируются.

Чего недостаточно для продакшена (важно!):

- арифметика на `num-bigint` **не constant-time** — возможны тайминг-атаки при работе с приватным ключом;
- приватный ключ хранится в PKCS#8 PEM **без пароля**;
- независимый аудит не проводился;
- нет защиты от отзыва сертификата (CRL/OCSP).

Использовать для экспериментов, интеграций, внутренних инструментов. Для высоких требований —
после замены арифметики на constant-time бэкенд (например, `crypto-bigint`) и аудита.

## Структура проекта

```text
src/
  der.rs        минимальный DER-кодировщик/парсер
  gost/
    hash.rs     ГОСТ Р 34.11-2012 (Стрибог-256/512) — на базе RustCrypto `streebog`
    curve.rs    кривые ГОСТ Р 34.10-2012 (paramSetA 256/512), арифметика, кодирование точек
    sign.rs     подпись/проверка, генерация ключей
  x509.rs       сертификаты, CSR, расширения (BC, KU, SKI, AKI), разбор и проверка
  cms.rs        CMS SignedData (CAdES-BES), подпись и проверка
  pkcs8.rs      PKCS#8 ключи (формат CryptoPro/gost-engine)
  pem.rs        PEM
  main.rs       CLI (clap)
scripts/
  interop-cryptopro.ps1   кросс-проверка с КриптоПро CSP
```

## Дорожная карта

**M2 — шифрование и контейнеры**
CMS EnvelopedData (VKO ГОСТ Р 34.10-2012, обёртка ключа, «Кузнечик»/«Магма» в CMS), PKCS#12/PFX
(чтение контейнеров УКЭП, PBES2/ГОСТ), шифрование приватных ключей паролем, 512 paramSetB/C,
Edwards-формы 256 paramSetA/B/C/D, ГОСТ Р 34.10-2001/94.

**M3 — инфраструктура**
CAdES-T (метки времени), CAdES-X/LT, OCSP/CRL, ГОСТ TLS 1.2/1.3 (через `rustls`/собственный бэкенд),
PKCS#11 (Рутокен, JaCarta), ASiC, XMLDSig.

**M4 — «полноценная замена КриптоПро CSP»**
Windows CNG/CryptoAPI-провайдер, браузерное расширение для подписи на сайтах, constant-time
арифметика и независимый аудит, репозиторий доверенных сертификатов и тестовые векторы.

## Лицензия

MIT — см. [LICENSE](LICENSE).
