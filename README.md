# gostcp

**Открытая бесплатная реализация ГОСТ-криптографии на Rust, совместимая с КриптоПро CSP.**

`gostcp` — библиотека и кроссплатформенный CLI: ГОСТ Р 34.10-2012 (ЭП), ГОСТ Р 34.11-2012 (Стрибог),
ГОСТ 28147-89 / ГОСТ Р 34.12-2015 (блочное шифрование, MAC, key wrap), VKO, CMS-подписи (CAdES-BES),
CMS-шифрование (EnvelopedData), сертификаты X.509 и запросы PKCS#10. Всё написано на чистом Rust,
без проприетарных библиотек. Результаты проверяются (и создаются обратно) установленным
КриптоПро CSP 5.0.

Статус: **v0.2.0 (ядро + CMS-шифрование)**. Лицензия: **MIT**.

---

## Что уже умеет

| Возможность | Команды |
|---|---|
| Стрибог-256 / Стрибог-512 | `gostcp hash`, `gostcp hash --512` |
| Ключи ГОСТ Р 34.10-2012 на 5 кривых: `256a` (CryptoPro-A), `256ed` (TC26 paramSetA / Edwards), `512a`, `512b`, `512c` | `gostcp keygen [--curve 256a\|256ed\|512a\|512b\|512c]`, `gostcp pubkey` |
| Сертификаты X.509 v3: самоподписанные (CA и leaf), выпуск через CA | `gostcp cert self-signed`, `gostcp cert issue` |
| Запросы PKCS#10 (CSR) | `gostcp cert csr` |
| Разбор и проверка подписи сертификата | `gostcp cert info`, `gostcp cert verify` |
| CMS SignedData (CAdES-BES): вложенная и отсоединённая подпись | `gostcp cms sign`, `gostcp cms verify` |
| Атрибуты: `content-type`, `message-digest`, `signing-time`, `signingCertificateV2` (+`issuerSerial` в `--cades-strict`), обычный PKCS#7 без атрибутов (`--no-attrs`) | `gostcp cms sign` |
| Проверка подписи, поиск сертификата подписанта, проверка цепочки до доверенного CA | `gostcp cms verify --ca` |
| Проверка CMS по профилю TC26 (R 1323565.1.023): `signatureAlgorithm` = OID ключа, Edwards-сертификаты | `gostcp cms verify` |
| CMS EnvelopedData: шифрование на сертификат получателя и расшифровка (KeyTransRecipientInfo + GOST_KEY_TRANSPORT, VKO, key wrap, ГОСТ 28147-89 CFB) | `gostcp cms encrypt`, `gostcp cms decrypt` |

### Проверено на реальном КриптоПро CSP 5.0 — 28/28 PASS

Скрипт `scripts/interop-cryptopro.ps1 -TestCryptoProEncrypt`:

- КриптоПро проверяет наши сертификаты 256a, 512a, CA, leaf от нашего CA, **256ed, 512b, 512c** (`csptest -rc`) и подпись PKCS#10 (`csptest -rc -req`);
- КриптоПро проверяет наши CMS-подписи: attached/detached 256a, `--cades-strict`, attached/detached 512a, подпись сертификатом от CA, plain PKCS#7 `--no-attrs`, а также подписи на **256ed, 512b, 512c** (`csptest -sfsign -verify`);
- хеши Стрибог-256 и Стрибог-512 побайтово совпадают с КриптоПро (`csptest -hash -alg GOST12_256 / GOST12_512`);
- **шифрование**: КриптоПро шифрует файл на наши сертификаты 256a и 512a (`csptest -sfenc -encrypt`), а `gostcp cms decrypt` успешно расшифровывает результат; наш конверт EnvelopedData имеет ту же ASN.1-структуру, что и конверт КриптоПро (KeyTransRecipientInfo без тега CHOICE, `GOST_KEY_TRANSPORT` с определёнными длинами, content cipher `1.2.643.2.2.21` + `GOST_CIPHER_PARAMS` с CryptoPro-A);
- обратная проверка подписи: `gostcp cert verify` проверил подпись реального сертификата, выпущенного УЦ ФНС (сертификат создан КриптоПро);
- `gostcp cms verify` проверяет CMS-подписи из тестового набора gost-engine `tcl_tests/tc26_cms` (`signed_a111.pem` — 512 бит, `signed_a121.pem` — 256 бит Edwards/TC26 paramSetA).

## Чего пока нет

Честный список, чтобы не было ложных ожиданий:

- **PKCS#12 / PFX** — чтение/экспорт контейнеров УКЭП (PBES2/ГОСТ, legacy GOST PBE, MAC);
- **шифрование приватных ключей паролем** (сейчас PKCS#8 PEM хранится в открытом виде — берегите файл ключа);
- шифрование CMS для Edwards-кривых (`256ed`, `512c`): наш конверт формируется и расшифровывается `gostcp`, но побайтовая кросс-проверка с КриптоПро для них не пройдена (у КриптоПро свой вариант VKO для Edwards-форм);
- CMS-шифрование с несколькими получателями (структура поддерживает, CLI пока одного), KeyAgreeRecipientInfo / kexp15 (TC26-конверты `encrypted_*.pem` из gost-engine), ГОСТ Р 34.10-2001 / 34.11-94;
- 256 `paramSetB/C/D`; поддержка ГОСТ 28147-89 только с S-box CryptoPro-A и TC26 param Z;
- CRL/OCSP, метки времени (CAdES-T), CAdES-X/LT/A, архивы ASiC, XMLDSig, S/MIME-обвязка;
- **constant-time** арифметика: сейчас используется `num-bigint` (удобно и понятно, но не защищено от тайминг-атак);
- ГОСТ TLS, PKCS#11 (токены), Windows CNG/CryptoAPI-провайдер, браузерный плагин.

## Сборка и тесты

```powershell
cargo build --release        # бинарник: target\release\gostcp.exe
cargo test                   # 23 юнит-теста (включая векторы RFC 7836, RFC 9189, ГОСТ Р 34.12-2015)
pwsh -File scripts\interop-cryptopro.ps1 -TestCryptoProEncrypt   # 28 кросс-проверок с КриптоПро
```

Для скрипта нужен установленный КриптоПро CSP (`csptest.exe`, путь по умолчанию
`C:\Program Files\Crypto Pro\CSP\csptest.exe`, можно передать `-CspTest`). По умолчанию используются
только файловые неинтерактивные режимы (`-rc`, `-sfsign -verify`, `-hash`): контейнеры не создаются,
окна не открываются, ключи пользователя не затрагиваются. Флаг `-TestCryptoProEncrypt` дополнительно
запускает `-sfenc -encrypt`: публичные тестовые сертификаты временно импортируются в
`Cert:\CurrentUser\My` и удаляются в блоке `finally`.

## Быстрый старт

```powershell
# 1. Ключ и самоподписанный сертификат
gostcp keygen -o key.pem
gostcp keygen --512 -o key512.pem
gostcp keygen --curve 256ed -o key256ed.pem      # TC26 paramSetA (Edwards-форма); также 512b, 512c
gostcp cert self-signed --key key.pem --dn "CN=Иван Петров, O=ООО Ромашка, C=RU" -o cert.pem

# 2. Подпись документа (CAdES-BES, вложенная) и проверка
gostcp cms sign doc.pdf --key key.pem --cert cert.pem -o doc.pdf.sig
gostcp cms verify doc.pdf.sig

# 3. Отсоединённая подпись
gostcp cms sign doc.pdf --key key.pem --cert cert.pem --detached -o doc.pdf.sig
gostcp cms verify doc.pdf.sig --detached doc.pdf

# 4. Шифрование на сертификат получателя и расшифровка
gostcp cms encrypt doc.pdf --recipient cert.pem -o doc.pdf.enc
gostcp cms decrypt doc.pdf.enc --key key.pem -o doc.pdf

# 5. Хеши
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
- `cms encrypt/decrypt`: `--pem` (вывод PEM), `--recipient`, `--key`, `-o`.
- `cert self-signed/issue/csr`: `--der` — вывести DER вместо PEM.

## Совместимость с КриптоПро: что важно знать

Детали форматов, на которых мы спотыкались при сверке с CSP (всё проверено экспериментально):

- **Ключи и подписи.** Приватный скаляр — little-endian (32/64 байта). Публичный ключ — `x_le || y_le`
  (64/128 байт), уже в координатах Вейерштрасса. Подпись — `s_be || r_be` (по 32/64 байта, big-endian),
  хеш при подписи трактуется как little-endian целое.
- **SubjectPublicKeyInfo.** В `subjectPublicKey` (BIT STRING) лежит DER-обёртка `OCTET STRING`,
  внутри — `x_le || y_le`. Если положить ключ «голым» в BIT STRING, КриптоПро не декодирует.
- **Кривые и OID.** `256a` (CryptoPro-A) кодируется OID `1.2.643.2.2.35.1` — это legacy-форма
  Вейерштрасса, которую КриптоПро использует для 256-битных ключей 2012 года. `256ed` — это
  `id-tc26-gost-3410-2012-256-paramSetA` (`1.2.643.7.1.2.1.1.1`), twisted Edwards-кривая из RFC 7836,
  которую мы считаем в её бирационально эквивалентной форме Вейерштрасса (`a = C217…7335`,
  `b = 295F…9513`, `q = 4000…0C67`). 512-битные: `512a` = `1.2.643.7.1.2.1.2.1`, `512b` = `…2.2`,
  `512c` = `…2.3`.
- **AlgorithmIdentifier.** В `signatureAlgorithm` сертификата и CSR параметры отсутствуют
  (`SEQUENCE { OID }`), как у КриптоПро. В CMS у `digestAlgorithm`/`signatureAlgorithm` — `NULL`.
  В TC26 CMS `signatureAlgorithm` содержит OID ключа (`1.2.643.7.1.1.1.1/.2`) вместо combined OID —
  наш верификатор принимает оба варианта.
- **CMS-подпись.** `SignerInfo` v1 с `IssuerAndSerialNumber`, `SignedData` v1, `eContentType = id-data`,
  `signedAttrs` DER-отсортированы (SET OF), подпись считается по полному DER `SET` атрибутов (тег `0x31`).
  `ESSCertIDv2.certHash` — Стрибог-256/512 от DER сертификата, `hashAlgorithm` задан явно.
- **CMS-шифрование (EnvelopedData).** `RecipientInfo` — untagged `SEQUENCE` (KeyTransRecipientInfo
  v0, `IssuerAndSerialNumber`), `keyEncryptionAlgorithm` = OID ключа получателя + `GOSTKeyParams`
  (OID кривой + OID хеша). В `encryptedKey` (OCTET STRING) — DER `GOST_KEY_TRANSPORT`:
  `key_info { encrypted_key(32), imit(4) }` + `[0] key_agreement_info { cipher = id-tc26-gost-28147-param-Z,
  ephem_key [0] IMPLICIT SPKI, eph_iv(8) }`. Общий ключ: VKO (RFC 7836) на временном и получателе,
  Streebog-256 от `x_le || y_le`; обёртка ключа — RFC 4357 6.3 (диверсификация + ГОСТ 28147-89 ECB + MAC),
  S-box param Z. Контент: `contentEncryptionAlgorithm = GOST 28147-89 (1.2.643.2.2.21)` +
  `GOST_CIPHER_PARAMS { iv(8), id-Gost28147-89-CryptoPro-A-ParamSet }`, режим CFB с key meshing каждые
  1024 байта. Наш декодер также принимает BER с неопределёнными длинами (как у gost-engine) и S-box
  param Z в контенте.
- **Ограничение по TC26 CMS.** Сертификаты и CMS из тестов gost-engine (`tcl_tests/tc26_cms/*`,
  OID `1.2.643.7.1.2.1.1.1`) читаются и проверяются (подписи 512 и 256 Edwards). CMS-шифрование
  из того же набора (`kexp15`/`KeyAgreeRecipientInfo`) пока не поддерживается.

## Безопасность

Что сделано:

- случайность — только ОС (`getrandom`);
- при разборе публичного ключа проверяется, что точка лежит на кривой и в подгруппе простого порядка;
- при проверке CMS проверяются `message-digest`, `content-type`, `signingCertificateV2` (`certHash`),
  подпись по `signedAttrs` и (при `--ca`) подпись сертификата подписанта доверенным CA;
- при расшифровке CMS проверяется MAC обёрнутого ключа (RFC 4357), неверный ключ получателя даёт ошибку;
- ядро ГОСТ 28147-89 проверено эталонными векторами (ГОСТ Р 34.12-2015 Magma, RFC 7836 B.11, RFC 9189 A.2.2);
- секреты не логируются.

Чего недостаточно для продакшена (важно!):

- арифметика на `num-bigint` **не constant-time** — возможны тайминг-атаки при работе с приватным ключом;
- приватный ключ хранится в PKCS#8 PEM **без пароля**;
- CMS EnvelopedData не аутентифицирует шифртекст (как и стандартный CMS): изменение байтов контента
  не обнаруживается, меняется только расшифрованный текст; целостность обеспечивает подпись;
- независимый аудит не проводился;
- нет защиты от отзыва сертификата (CRL/OCSP).

Использовать для экспериментов, интеграций, внутренних инструментов. Для высоких требований —
после замены арифметики на constant-time бэкенд (например, `crypto-bigint`) и аудита.

## Структура проекта

```text
src/
  der.rs            минимальный DER-кодировщик/парсер + BER indefinite length
  gost/
    hash.rs         ГОСТ Р 34.11-2012 (Стрибог-256/512)
    curve.rs        кривые 256a/256ed/512a/512b/512c, арифметика, кодирование точек
    sign.rs         подпись/проверка, генерация ключей
    vko.rs          VKO (RFC 7836)
    gost89.rs       ГОСТ 28147-89: ECB, CFB, MAC, key meshing, диверсификация, key wrap
  x509.rs           сертификаты, CSR, расширения, разбор и проверка
  cms.rs            CMS SignedData (CAdES-BES) + EnvelopedData
  pkcs8.rs          PKCS#8 ключи (формат CryptoPro/gost-engine)
  pem.rs            PEM
  main.rs           CLI (clap)
scripts/
  interop-cryptopro.ps1   кросс-проверка с КриптоПро CSP (28 проверок)
```

## Дорожная карта

**M2 — шифрование и контейнеры (частично сделано)**
- [x] CMS EnvelopedData (KeyTransRecipientInfo + GOST_KEY_TRANSPORT, VKO, key wrap, ГОСТ 28147-89 CFB)
- [x] ГОСТ 28147-89 / param Z / CryptoPro-A, key wrap, key meshing
- [x] 256ed, 512b, 512c (сертификаты, CSR, подписи)
- [ ] PKCS#12/PFX (чтение контейнеров УКЭП, PBES2/ГОСТ, legacy GOST PBE, MAC)
- [ ] шифрование приватных ключей паролем (PBES2 + Kuznyechik + Streebog/HMAC, PBKDF2)
- [ ] CMS-шифрование для Edwards-кривых (сверка VKO с КриптоПро), несколько получателей в CLI
- [ ] KeyAgreeRecipientInfo / kexp15 (TC26-конверты), 256 paramSetB/C/D, ГОСТ Р 34.10-2001/94

**M3 — инфраструктура**
CAdES-T (метки времени), CAdES-X/LT, OCSP/CRL, ГОСТ TLS 1.2/1.3, PKCS#11 (Рутокен, JaCarta), ASiC, XMLDSig.

**M4 — «полноценная замена КриптоПро CSP»**
Windows CNG/CryptoAPI-провайдер, браузерное расширение для подписи на сайтах, constant-time
арифметика и независимый аудит, репозиторий доверенных сертификатов и тестовые векторы.

## Лицензия

MIT — см. [LICENSE](LICENSE).
