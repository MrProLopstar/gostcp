# gostcp

**Открытая бесплатная реализация ГОСТ-криптографии на Rust, совместимая с КриптоПро CSP.**

`gostcp` — библиотека и кроссплатформенный CLI: ГОСТ Р 34.10-2012 (ЭП), ГОСТ Р 34.11-2012 (Стрибог),
ГОСТ 28147-89 / ГОСТ Р 34.12-2015 (Кузнечик, блочное шифрование, MAC, key wrap), VKO, CMS-подписи
(CAdES-BES), CMS-шифрование (EnvelopedData), сертификаты X.509, запросы PKCS#10, защита ключей
паролем (PBES2/PBKDF2, RFC 9337), контейнеры PKCS#12/PFX (RFC 9548 и импорт PFX КриптоПро CSP),
TLS 1.2 с ГОСТ-шифрами (RFC 9189), работа с токенами/HSM через PKCS#11 и простой
нативный графический интерфейс для токена (Win32/GDI, написан с нуля).
Всё написано на чистом Rust, без проприетарных библиотек.

Статус: **v0.25.0 (ядро + CMS + TC26 CMS + PFX + CRL + OCSP + TSP/CAdES-T + CAdES-X Long/LT + CAdES-X Type 1/2 + CAdES-A + TLS 1.2 ГОСТ (RFC 9189, все три cipher suite) + PKCS#11 + контейнеры КриптоПро CSP (диск/реестр/токен, своя реализация без DLL КриптоПро) + GUI токена и контейнеров + отдельный `gostcp-ui.exe` без консоли (Win32/GDI, статический CRT, иконка и манифест, упаковка в zip) + все наборы параметров 256/512, фиксированный constant-time ECC-бэкенд)**. Лицензия: **MIT**.

---

## Что уже умеет

| Возможность | Команды |
|---|---|
| Стрибог-256 / Стрибог-512 | `gostcp hash`, `gostcp hash --512` |
| Все наборы параметров: ГОСТ Р 34.10-2012 — `256a` (CryptoPro-A), `256ed` (TC26 paramSetA/Edwards), `256b`, `256c`, `256d`, `512a`, `512b`, `512c`; legacy ГОСТ Р 34.10-2001 — `256a2001`, `256b2001`, `256c2001` (хеш ГОСТ Р 34.11-94) | `gostcp keygen --curve <имя>`, `gostcp pubkey` |
| Защита приватного ключа паролем: PKCS#8 `EncryptedPrivateKeyInfo`, PBES2 + Кузнечик CTR-ACPKM-OMAC + PBKDF2-HMAC-Streebog-512 | `gostcp keygen --password ...`, `gostcp key protect`, `gostcp key unprotect`, `--password` у остальных команд, `GOSTCP_PASSWORD` |
| PBES2 с Кузнечиком и Магмой в CTR-ACPKM(-OMAC), PBKDF2-HMAC-Streebog-256/512, KDF_TREE, HMAC-Стрибог, ГОСТ Р 34.11-94 | библиотека `gostcp::gost::{hmac,kuznyechik,magma}`, `gostcp::pbes2` |
| Сертификаты X.509 v3: самоподписанные (CA и leaf), выпуск через CA, CSR (PKCS#10) | `gostcp cert self-signed`, `issue`, `csr` |
| Разбор и проверка подписи сертификата | `gostcp cert info`, `gostcp cert verify` |
| CMS SignedData (CAdES-BES): вложенная и отсоединённая подпись, `--cades-strict`, `--no-attrs` | `gostcp cms sign`, `gostcp cms verify` |
| Проверка подписи, поиск сертификата подписанта, проверка цепочки до доверенного CA (в т.ч. через промежуточные из `--cert`), извлечение подписанного содержимого (`--content-out`), TC26-профиль (R 1323565.1.023) | `gostcp cms verify` |
| CMS EnvelopedData (CryptoPro key transport, VKO, key wrap, ГОСТ 28147-89 CFB), один или несколько получателей | `gostcp cms encrypt --recipient A --recipient B`, `gostcp cms decrypt` |
| CMS DigestedData (RFC 5652): создание и проверка (Стрибог-256/512, вложенный и отделённый контент); CMS EncryptedData: расшифровка с явным ключом контента (`--content-key`) | `gostcp cms digest`, `cms digest-verify`, `cms decrypt-data` |
| TC26 CMS (R 1323565.1.023/1.025): `KeyAgreeRecipientInfo` (временный или статический originator) и `KeyTransRecipientInfo` с `kexp15` (KExp15/KImp15, Магма/Кузнечик), контент `CTR-ACPKM(-OMAC)`, OMAC-тег в `unprotectedAttrs` (`1.2.643.7.1.0.6.1.1`); расшифровка примеров gost-engine `tc26_cms` (`a211`, `a221`, `a231`, `a241`, `a74`), шифрование `--tc26` (KTRI или `--tc26-kari`) | `gostcp cms encrypt --tc26 kuznyechik\|magma [--tc26-kari]`, `cms decrypt [--originator cert]` |
| PKCS#12/PFX: создание (сертификаты открыто или в `EncryptedData` по `--encrypt-certs`), просмотр, извлечение ключа и сертификатов (RFC 9548: PBES2/Кузнечик/Магма, HMAC-Streebog-512 MAC); чтение PFX КриптоПро CSP (legacy keybag `1.2.840.113549.1.12.1.80` + RC2-40-CBC cert bags) | `gostcp pfx export`, `gostcp pfx info`, `gostcp pfx extract` |
| CRL (X.509 v2, в т.ч. CRL КриптоПро): разбор, проверка подписи и срока, выпуск CRL мини-CA, проверка отзыва сертификата и подписанта CMS | `gostcp crl info`, `crl verify`, `crl issue`, `cert verify --crl`, `cms verify --crl` |
| OCSP (RFC 6960): запросы, разбор и проверка BasicOCSPResponse, выпуск ответа (good/revoked/unknown), делегированный responder с EKU `id-kp-OCSPSigning`, проверка отзыва сертификата (`cert verify --ocsp`) и подписанта CMS (`cms verify --ocsp [--responder cert]`) | `gostcp ocsp request`, `ocsp info`, `ocsp verify`, `ocsp issue`, `cert verify --ocsp`, `cms verify --ocsp` |
| CAdES-X Long / LT: `complete-certificate-references` (`...2.21`, OtherCertID), `complete-revocation-references` (`...2.22`, CrlOcspRef с ссылками на CRL/OCSP), `certificate-values` (`...2.23`, цепочка CA) и `revocation-values` (`...2.24`, CRL и BasicOCSPResponse) в `unsignedAttrs`; `cms verify` использует встроенные сертификаты для цепочки и встроенные CRL/OCSP для проверки отзыва | `gostcp cms add-validation --cert ... --crl ... --ocsp ...`, `cms verify` |
| CAdES-X Type 1/2 и CAdES-A: метки времени `escTimeStamp` (`...2.25`, значение подписи + метка подписи + ссылки) и `certCRLTimestamp` (`...2.26`, ссылки), архивная метка `archiveTimestampV2` (`...2.48`, `encapContentInfo` + внешний контент + `certificates`/`crls` + `SignerInfo` без более поздних архивных меток); `cms verify` проверяет подпись TSA и imprint каждой метки | `gostcp cms add-validation --cades-x-type1\|--cades-x-type2\|--cades-a --tsa-cert ... --tsa-key ... [--detached ...]`, `cms verify` |
| Метки времени RFC 3161 (TSP): запросы TimeStampReq, разбор и проверка TimeStampResp/токена (CMS SignedData с `id-ct-TSTInfo`), выпуск ответа TSA, проверка imprint/nonce/цепочки; CAdES-T — метка времени подписи в `unsignedAttrs` (`--tsa-cert`/`--tsa-key`) и её проверка в `cms verify` | `gostcp tsp request`, `tsp info`, `tsp verify`, `tsp issue`, `cms sign --tsa-cert ... --tsa-key ...` |
| Constant-time ECC-бэкенд: фиксированная ширина 8×64 бит, Montgomery-арифметика поля и порядка q, безветвевые формулы Якоби, равномерная лестница с фиксированным числом итераций (256/512), обращение по Ферма | `gostcp::gost::curve`, все операции с ключами, подписями, VKO, CMS, CRL, OCSP, TSP |
| TLS 1.2 с ГОСТ-шифрами (RFC 9189): `TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC` (`0xC100`), `..._MAGMA_CTR_OMAC` (`0xC101`) и `..._28147_CNT_IMIT` (`0xC102`); TLSTREE, KEG/KEG_28147 (VKO + KDF_TREE / Streebog-512 / CPDivers), KExp15/KImp15 и KExp28147/KImp28147, Streebog-256 PRF, EMS (RFC 7627), `Finished` (32/12 байт), клиентская аутентификация (`CertificateRequest`/`CertificateVerify`), записи CTR-ACPKM + OMAC и ГОСТ 28147-89 CNT + imitovstavka с key meshing; клиент и echo-сервер | `gostcp tls client`, `gostcp tls server` |
| PKCS#11 (Cryptoki) через динамическую загрузку библиотеки (`rtpkcs11ecp`, `jcPKCS11-2`, `isbc_pkcs11_main` и др.): слоты/токены/механизмы, чтение и экспорт сертификатов (`CKO_CERTIFICATE`, `CKA_VALUE`), установка сертификата на токен (`C_CreateObject`), смена PIN (`C_SetPIN`), подпись приватным ключом на токене по `CKA_ID`/`CKA_LABEL` механизмами `CKM_GOSTR3410`, `CKM_GOSTR3410_512`, `CKM_GOSTR3410_WITH_GOSTR3411_2012_256/512`; загрузчик модулей написан с нуля (`LoadLibraryW`/`GetProcAddress`, `dlopen`/`dlsym`) | `gostcp pkcs11 slots`, `pkcs11 certs`, `pkcs11 sign`, `gostcp ui --module <dll>` |
| Контейнеры КриптоПро CSP (своя реализация, без DLL КриптоПро): классические 6-файловые контейнеры на диске, в реестре Windows (`HKLM\SOFTWARE\WOW6432Node\Crypto Pro\Settings\Users\<SID>\Keys`) и на токене Рутокен Lite (PC/SC APDU через системный `winscard`); разбор `header.key` (сертификат X.509, параметры, `primaryFP`, тип ключа), CPKDF на Стрибоге-256, расшифровка ключа ГОСТ 28147-89 (param-Z), снятие маски по модулю q, проверка ключа по `primaryFP` и сертификату; список контейнеров, экспорт сертификата (PEM/DER), подпись CAdES-BES; источник «Windows» — сертификаты из хранилища «Личное» (`CurrentUser\My`) через `crypt32` с привязкой к контейнеру (`REGISTRY\...`/`SCARD\...`) и сопоставлением с доступными контейнерами по DER сертификата; копирование контейнеров: экспорт 6 файлов в папку, импорт в реестр CryptoPro и удаление из реестра (с подтверждением `--yes`) | `gostcp cpstore list [--windows]`, `cpstore export-cert`, `cpstore sign`, `cpstore export-container`, `cpstore import-registry`, `cpstore delete-registry`; вкладка «КриптоПро» в `gostcp-ui.exe` |
| Графический интерфейс (Windows, Win32/GDI с нуля, без сторонних GUI-библиотек), две вкладки как в CryptoPro CSP: «Общие» — модуль PKCS#11, токен (название, производитель, модель, серийный номер, флаги, PIN-длина, механизмы); «Операции» — единый список контейнеров и сертификатов **без разделения PKCS#11 и КриптоПро**: автоматически собирает контейнеры с диска/из реестра/с токена (PC/SC), сертификаты Windows (`CurrentUser\My`) и сертификаты PKCS#11-модуля, с деталями, экспортом (PEM/DER) и подписью CAdES-BES (вложенной/отсоединённой), поле «PIN токена» и кнопка «Папка…»; отдельный исполняемый файл `gostcp-ui.exe` без консольного окна (запуск двойным кликом, `--module` или перетаскиванием DLL на exe) | `gostcp ui [--module <dll>]`, `gostcp-ui.exe [--module <dll>]` |

### Проверено эталонными векторами и реальным КриптоПро CSP

- **RFC 9548, приложение A.2** (PFX с ключом под PBES2/Kuznyechik CTR-ACPKM-OMAC, PBKDF2-HMAC-Streebog-512 и MAC HMAC-Streebog-512)
  и **приложение A.3** (PFX с ключом под Magma CTR-ACPKM и сертификатом под Magma CTR-ACPKM-OMAC в зашифрованном `EncryptedData`):
  `gostcp pfx` восстанавливает из обоих примеров ровно тестовые ключ и сертификат; неверный пароль отклоняется по MAC.
  Тесты `pkcs12::tests::rfc9548_a2_example`, `rfc9548_a3_example_magma_pfx`.
- **RFC 9337, приложение A** (PBKDF2-HMAC-Streebog-512, c=1, 2, 4096) — совпадает.
- **RFC 7836** (HMAC-Стрибог-256/512, KDF_GOSTR3411_2012_256, KDF_TREE, VKO на 512 paramSetA) — совпадает.
- **ГОСТ Р 34.12-2015** (Кузнечик/Магма), **RFC 7836 B.11** (ECB + MAC), **RFC 9189 A.2.2** (CryptoPro key wrap) — совпадает.
- **ГОСТ Р 34.11-94** — совпадает с `csptest -hash -alg GOST94_256`.
- **Реальный CRL УЦ ФНС** (14 058 записей, CRL number 0x0CCE, подпись 2012-256): `gostcp crl info` разбирает, `gostcp crl verify` подтверждает подпись сертификатом УЦ ФНС.
- **TC26 CMS из gost-engine** (`tcl_tests/tc26_cms`): `gostcp cms decrypt` расшифровывает `encrypted_keyagree_a211.pem` (KARI + Кузнечик kexp15, 512 бит), `encrypted_keyagree_a221.pem` (KARI + Магма kexp15, 256 бит Edwards, `--originator`), `encrypted_keytrans_a231.pem`, `encrypted_keytrans_a241.pem`, `encrypted_keytrans_r1323565_a74.pem` (KTRI + kexp15, Кузнечик/Магма ACPKM(-OMAC)) — результат совпадает с `plain/text_decrypted.plain`; `cms digest-verify` проверяет `hashed_a311.pem`/`hashed_a321.pem` (Стрибог-256/512); `cms decrypt-data` расшифровывает `encrypted_kuznyechik_a421.pem` и `encrypted_magma_a411.pem` (ключ из `encryption_key.hex` — little-endian, т.е. в обратном порядке байт); KExp15/KImp15 проверены векторами R 1323565.1.017-2018 B.1/B.2.
- **КриптоПро CSP 5.0** (`scripts/interop-cryptopro.ps1 -TestCryptoProEncrypt`) — **116/116 PASS**:
  - КриптоПро проверяет наши сертификаты **всех 11 наборов параметров** (256a/256ed/256b/256c/256d/512a/512b/512c, legacy 256a2001/256b2001/256c2001), CA, leaf от нашего CA (`-rc`) и подпись PKCS#10 (`-rc -req`);
  - КриптоПро проверяет наши CMS-подписи: attached/detached 256a, `--cades-strict`, attached/detached 512a, сертификат от CA, plain PKCS#7 `--no-attrs`, а также подписи на **256ed, 256b, 256c, 256d, 512b, 512c, 256a2001, 256b2001, 256c2001** (`-sfsign -verify`);
  - хеши Стрибог-256/512 совпадают с `csptest -hash -alg GOST12_256/512`;
  - **шифрование**: КриптоПро шифрует файл на наши сертификаты **всех 11 наборов параметров** (256a/256ed/256b/256c/256d/512a/512b/512c, 256a2001/256b2001/256c2001 — `csptest -sfenc -encrypt`), `gostcp cms decrypt` расшифровывает результат; наш конверт EnvelopedData по ASN.1 совпадает с конвертом КриптоПро (для 2001 ключей — VKO на ГОСТ Р 34.11-94 и key wrap с S-box, соответствующим кривой: A/B/C; для Edwards-кривых 256ed/512c VKO учитывает кофактор 4 по RFC 7836);
  - `gostcp cms verify` проверяет TC26 CMS-примеры из gost-engine (`signed_a111.pem` 512 бит и `signed_a121.pem` 256 бит Edwards);
  - сценарии с парольной защитой ключей, `key protect/unprotect`, PFX (открытые и зашифрованные сертификаты), несколько получателей CMS, цепочка Root → Intermediate → Leaf при `cms verify --ca ... --cert ...` и `--content-out`;
  - CRL: выпуск, проверка подписи, проверка отзыва в `cms verify --crl` и `cert verify --crl` (включая отказ при отозванном сертификате и при CRL чужого издателя);
  - OCSP: запрос `ocsp request` → `ocsp info`, выпуск ответа → `ocsp verify`, `cert verify --ocsp` (good проходит, revoked отклоняется), отказ при ответе чужого CA, делегированный responder с EKU `id-kp-OCSPSigning` (без EKU отклоняется), `cms verify --ocsp` (good проходит, revoked отклоняется);
  - TSP/CAdES-T: `tsp request` → `tsp issue` → `tsp verify` (imprint, nonce, цепочка; неверный nonce отклоняется); `cms sign --tsa-cert/--tsa-key` создаёт CAdES-T-подпись, `cms verify` подтверждает метку времени; КриптоПро (`-sfsign -verify`) проверяет CAdES-T-подпись с меткой времени;
  - TC26 CMS: `cms encrypt --tc26 kuznyechik|magma` (kexp15 + CTR-ACPKM-OMAC) → `cms decrypt` (включая Edwards-кривую `256ed` и несколько получателей), отказ при подмене OMAC-тега; `--tc26-kari` (KeyAgreeRecipientInfo) — одиночный и несколько получателей;
  - DigestedData: `cms digest` (Стрибог-512) → `cms digest-verify`, отделённый контент (`--detached`), отказ при подмене дайджеста;
  - CAdES-X Long/LT: `cms add-validation` с цепочкой CA и OCSP/CRL → `cms verify --ca root` без `--cert`/`--ocsp` строит цепочку и проверяет отзыв по встроенным данным; добавлены `complete-certificate-references` и `complete-revocation-references` (2 cert refs, 3 CrlOcspRef); отказ при отозванном по встроенному OCSP; КриптоПро проверяет подпись с добавленными unsigned-атрибутами;
  - CAdES-X Type 1/2 и CAdES-A: `cms add-validation --cades-x-type1`/`--cades-x-type2`/`--cades-a` с локальным TSA → `cms verify` проверяет imprint и подпись каждой метки (включая цепочку из двух архивных меток «2 archive timestamp(s)» и отсоединённую подпись с `--detached`); КриптоПро (`-sfsign -verify`) принимает подписи с CAdES-X/CAdES-A-атрибутами.
- **RFC 9189 (TLS 1.2 с ГОСТ-шифрами)**: TLSTREE (A.1.1, Магма и Кузнечик), защита записей CTR_OMAC (A.1.2, Магма seq 0 и 4095, Кузнечик seq 0), handshake-векторы CTR_OMAC (A.1.3.1/A.1.3.2: KEG_256/KEG_512, KExp15/KImp15, EMS, PRF, key expansion, `Finished`), а также CNT_IMIT (A.2.1: записи seq 0 и seq 1 с key meshing; A.2.2: KEG_28147, KExp28147/KImp28147, `master secret` без EMS, key expansion, `Finished` 12 байт) — совпадают; локальные handshake-тесты client/server на всех трёх cipher suites (256/512-битные ключи, взаимная аутентификация) и обмен данными проходят.
- **Контейнеры КриптоПро CSP** (без DLL КриптоПро): на трёх реальных дисковых контейнерах проверены разбор `header.key` (сертификат, кривая, `primaryFP`, тип ключа), расшифровка `primary.key`/`masks.key` с пустым паролем (CPKDF + ГОСТ 28147-89 param-Z + снятие маски) и совпадение полученного открытого ключа с сертификатом; на реальном Рутокен Lite через PC/SC найдены каталоги контейнера, прочитаны `header.key` и `name.key` без PIN (сертификат и имя отображаются), а ключевые файлы корректно требуют PIN (CHV2) без попыток подбора; чтение контейнеров из реестра проверено unit-тестом с временной веткой HKCU и бинарными значениями `header.key`/`name.key`/`masks.key`/`primary.key`; синтетические контейнеры 256/512 бит (включая резервную пару `masks2`/`primary2`) покрыты unit-тестами `cpcontainer`; подпись из дискового контейнера проверена `gostcp cms verify`, экспорт сертификата и подпись — в GUI. Сверено с CryptoPro CSP 5.0 (`csptest.exe`): контейнер на Рутокен Lite виден с тем же именем, `-keyset -info` читает сертификат/параметры без PIN; дисковый контейнер, положенный в `%LOCALAPPDATA%\Crypto Pro\<числовая папка>`, виден CryptoPro как `\\.\HDIMAGE\...`; наши CMS-подписи (attached и detached) из дискового контейнера проверяются `csptest -sfsign -verify` (`Signature was verified OK`). При этом CryptoPro помечает проверенные контейнеры как «ключ обмена» (`Signature key is not available`, `-keyset -sign` отказывает), а `gostcp` может подписать таким ключом — тип ключа теперь показывается в GUI/CLI с предупреждением, подпись при этом проверяется CryptoPro.
- **Копирование контейнеров**: `cpstore export-container` сохраняет все 6 файлов байт-в-байт (`header.key`, `masks.key`, `primary.key`, `masks2.key`, `primary2.key`, `name.key`); `cpstore import-registry` записывает контейнер в `HKLM\SOFTWARE\WOW6432Node\Crypto Pro\Settings\Users\<SID>\Keys\<имя>` — CryptoPro CSP видит импортированный контейнер в `csptest -list -info -fqcn` (`\\.\REGISTRY\<имя>`), наш `cpstore list --registry` читает его и показывает сертификат; `cpstore delete-registry --name <имя> --yes` удаляет запись, после чего контейнер исчезает из списка CryptoPro.
- **Сертификаты Windows**: источник «Windows» перечисляет GOST-сертификаты из `CurrentUser\My` (на машине разработки — 17 сертификатов, включая просроченные) с полем привязки к контейнеру из `CRYPT_KEY_PROV_INFO` (`REGISTRY\...`, `SCARD\rutoken_lt_<serial>\...`); сертификат `Gostyaev_...` автоматически сопоставлен с реальным контейнером на подключённом Рутокен Lite по DER, остальные показаны с указанием отсутствующего контейнера/токена (их контейнеров на машине нет — это подтверждает и `csptest -list`); для сертификатов, привязанных к `REGISTRY\...`, контейнеры в реестре на машине отсутствуют, а их дисковые копии лежат в `Documents\sing\2560`, `Documents\__\4096`, `Downloads\sects\2560` (подхватываются при добавлении папки в GUI или `--dir`).
- **PKCS#11**: исправлен `CKO_CERTIFICATE` (0x1 по PKCS#11, ранее ошибочно 0x0) и добавлен fallback при `CKR_ATTRIBUTE_VALUE_INVALID` на непустой шаблон `C_FindObjectsInit` (некоторые версии `rtpkcs11ecp` возвращают его на токене без объектов) через перебор всех объектов с фильтрацией по атрибутам; загрузка реального модуля `rtpkcs11ecp.dll` (Aktiv Rutoken), `C_GetInfo`, список слотов/токенов (Rutoken lite); полный сценарий `slots → certs (разбор X.509) → login по PIN → поиск ключа → sign`, а также `C_CreateObject` (установка сертификата) и `C_SetPIN` проверены unit-тестом с mock-PKCS#11 модулем (`tests/fixtures/mock_pkcs11.rs`, собирается `rustc --crate-type cdylib`); GUI `gostcp ui` проверен запуском с реальным `rtpkcs11ecp.dll` (загрузка модуля, обе вкладки, состояния «токен найден» и «токен не найден») и с mock-модулем (обе вкладки, просмотр и экспорт сертификата, установка сертификата, проверка и смена PIN).

## Чего пока нет

Честный список, чтобы не было ложных ожиданий:

- **Импорт PFX КриптоПро** реализован по проверенному декодеру gost-engine (`gost_cryptopro_keybag.c`) и покрыт синтетическим тестом, но в этом репозитории ещё не проверялся на реальном PFX, экспортированном `certmgr -export -pfx`; **экспорт PFX в формате, который примет КриптоПро CSP**, не проверялся (наш экспорт — RFC 9548-стиль, читается `gostcp` и должен читаться OpenSSL+gost-engine);
- **MAC legacy-PFX** (SHA-1 / ГОСТ Р 34.11-94 в `MacData`) при импорте не проверяется — поддерживается только HMAC-Streebog-512 (RFC 9548); целостность ключа КриптоПро подтверждается только разбором PKCS#8 и MAC обёртки CEK не проверяется (как и в gost-engine);
- KeyAgreeRecipientInfo / kexp15 (TC26-конверты из gost-engine), Магма-PFX только читается (экспорт PFX использует Кузнечик); параметризованные варианты ГОСТ Р 34.11-94 (тестовый и др.) не добавлены — используется CryptoPro-набор;
- архивы ASiC, XMLDSig, S/MIME-обвязка; автоматическая загрузка CRL/OCSP/TSA по сети не реализована (используются локальные файлы и локальный TSA); встраивание во внешнюю метку времени в CMS выполняется локальным TSA (`--tsa-cert`/`--tsa-key`), отдельной команды «прикрепить готовый токен к подписи» пока нет; метки CAdES-X/CAdES-A проверяются на целостность imprint и подпись TSA, но без отдельной проверки цепочки TSA до доверенного корня;
- **constant-time**: поле и скаляры переведены на фиксированную ширину (8×64 бит, Montgomery-умножение/редукция), формулы сложения/удвоения Якоби и лестница скалярного умножения безветвевые с фиксированным числом итераций (256/512), обращение по Ферма; `num-bigint` остался только на границе API (разбор/сериализация ключей и подписей) и в публичном вспомогательном `mod_inv`, поэтому для строгих требований всё ещё нужен независимый аудит;
- TLS: не реализованы TLS 1.3 с ГОСТ (draft), возобновление сессий и session tickets; живой интероп с `csptest -tlss` не проверялся (для сервера КриптоПро нужен ключевой контейнер в хранилище), проверка — по векторам RFC 9189 (включая CNT_IMIT A.2) и собственным client/server;
- PKCS#11: поддержаны только модули, экспортирующие функции `C_*` напрямую (большинство токенов, включая Рутокен и JaCarta; модули только с `C_GetFunctionList` не загружаются); нет генерации/импорта ключей, подписи сертификатов/CRL/CMS через токен (только сырая подпись), проверки `CKA_GOSTR3410_PARAMS` и работы с атрибутами кроме перечисленных; на физическом токене с PIN подпись, установка сертификата и смена PIN не проверялись (PIN не вводился);
- GUI `gostcp ui` реализован только для Windows (нативные Win32/GDI-вызовы, без сторонних библиотек); установка сертификата и смена PIN через интерфейс проверены на mock-модуле, на физическом токене — только просмотр сведений о токене (без PIN); вендорские DLL PKCS#11 не поставляются и не копируются — пользователь указывает путь к установленному модулю сам;
- Источник «Windows» показывает сертификаты из `CurrentUser\My`; если контейнер из привязки отсутствует (удалён из реестра, другой токен не подключён), сертификат доступен только для просмотра/экспорта, кнопка подписи отключена;
- Контейнеры КриптоПро CSP: поддерживаются чтение, экспорт/копирование в папку, импорт готового контейнера в реестр и удаление из реестра; **создание новых контейнеров с нуля, смена пароля, запись на токен и удаление файлов с диска через gostcp не реализованы**; поддерживаются классические 6-файловые контейнеры (`header.key`, `masks.key`, `primary.key`, `masks2.key`, `primary2.key`, `name.key`) с ключами ГОСТ Р 34.10-2012 (256/512, CPKDF на Стрибоге-256); пароль контейнера в CLI/GUI не запрашивается (контейнеры должны быть без пароля; в API `decrypt_private_key(password)` пароль поддерживается, но сценарий с защищённым контейнером не проверялся); на токене поддержан PC/SC-доступ к файловой системе Рутокен Lite (ISO 7816, T=1) — другие токены/носители не проверялись; если файлы ключа на токене закрыты ACL (на проверенном Рутокен Lite — CHV2), без PIN доступны только `header.key`/`name.key` (сертификат и экспорт работают), а для подписи нужен PIN (CLI `--pin` или поле «PIN токена» в GUI; пустой PIN никогда не отправляется как VERIFY, при неверном PIN попытки не повторяются); чтение контейнеров реестра реализовано для `HKLM\...\Crypto Pro\Settings\Users\<SID>\Keys` и проверено на тестовой ветке HKCU (реальных контейнеров в реестре на машине разработки не было);
- Windows CNG/CryptoAPI-провайдер, браузерный плагин.

## Сборка и тесты

```powershell
cargo build --release        # target\release\gostcp.exe (CLI) и target\release\gostcp-ui.exe (GUI без консоли)
cargo test                   # 75 тестов в debug (2 теста RFC 9548 помечены ignored из-за скорости)
cargo test --release         # все 77 тестов, ~4 с
pwsh -File scripts\interop-cryptopro.ps1 -TestCryptoProEncrypt   # 116 кросс-проверок с КриптоПро
pwsh -File scripts\package-windows.ps1   # портативный zip: dist\gostcp-<версия>-windows-x64.zip
```

Для Windows MSVC в `.cargo/config.toml` включён статический CRT (`+crt-static`), поэтому
`gostcp.exe` и `gostcp-ui.exe` не требуют установленного Visual C++ Redistributable — только
системные DLL Windows. `scripts\package-windows.ps1` собирает release, кладёт в архив оба exe,
`README.md` и `LICENSE`, а рядом пишет `.sha256`.

Для скрипта нужен установленный КриптоПро CSP (`csptest.exe`, путь по умолчанию
`C:\Program Files\Crypto Pro\CSP\csptest.exe`, можно передать `-CspTest`). По умолчанию используются
только файловые неинтерактивные режимы (`-rc`, `-sfsign -verify`, `-hash`). Флаг `-TestCryptoProEncrypt`
дополнительно запускает `-sfenc -encrypt`: публичные тестовые сертификаты временно импортируются в
`Cert:\CurrentUser\My` и удаляются в блоке `finally`.

## Быстрый старт

```powershell
# 1. Ключ (в т.ч. защищённый паролем) и самоподписанный сертификат
gostcp keygen -o key.pem
gostcp keygen --password "мой пароль" -o key-enc.pem
gostcp keygen --curve 256ed -o key256ed.pem            # также 256b, 256c, 256d, 512a, 512b, 512c, 256a2001, 256b2001, 256c2001
gostcp cert self-signed --key key-enc.pem --password "мой пароль" --dn "CN=Иван Петров, O=ООО Ромашка, C=RU" -o cert.pem

# 2. Подпись документа (CAdES-BES) и проверка
gostcp cms sign doc.pdf --key key-enc.pem --password "мой пароль" --cert cert.pem -o doc.pdf.sig
gostcp cms verify doc.pdf.sig

# 3. Отсоединённая подпись
gostcp cms sign doc.pdf --key key-enc.pem --password "мой пароль" --cert cert.pem --detached -o doc.pdf.sig
gostcp cms verify doc.pdf.sig --detached doc.pdf

# 4. Шифрование на сертификат(ы) получателя и расшифровка
gostcp cms encrypt doc.pdf --recipient cert.pem -o doc.pdf.enc
gostcp cms encrypt doc.pdf --recipient alice.pem --recipient bob.pem -o doc.pdf.enc   # несколько получателей
gostcp cms decrypt doc.pdf.enc --key key-enc.pem --password "мой пароль" -o doc.pdf

# 5. PFX (PKCS#12)
gostcp pfx export --key key-enc.pem --password "мой пароль" --cert cert.pem -o bundle.pfx
gostcp pfx info bundle.pfx --password "мой пароль"
gostcp pfx extract bundle.pfx --password "мой пароль" --key-out key-out.pem --cert-out cert-out.pem
gostcp pfx export --key key-enc.pem --password "мой пароль" --cert cert.pem --encrypt-certs -o bundle-enc.pfx  # сертификаты тоже под паролем
gostcp key protect key.pem --password "мой пароль" -o key-enc2.pem     # зашифровать существующий ключ
gostcp key unprotect key-enc2.pem --password "мой пароль" -o key.pem   # снять защиту

# 6. Отзыв сертификатов (CRL)
gostcp crl info ca.crl
gostcp crl verify --crl ca.crl --issuer ca.pem
gostcp cert verify --cert leaf.pem --issuer ca.pem --crl ca.crl
gostcp cms verify doc.pdf.sig --ca ca.pem --crl ca.crl
gostcp crl issue --ca-cert ca.pem --ca-key ca.key --revoke 1A2B3C --crl-number 7 -o ca.crl

# 7. OCSP (RFC 6960)
gostcp ocsp request --issuer ca.pem --serial 1A2B3C -o ocsp-request.der
gostcp ocsp issue --issuer-cert ca.pem --issuer-key ca.key --serial 1A2B3C --status good -o ocsp-response.der
gostcp ocsp info ocsp-response.der
gostcp ocsp verify --response ocsp-response.der --issuer ca.pem --serial 1A2B3C
gostcp cert verify --cert leaf.pem --issuer ca.pem --ocsp ocsp-response.der
gostcp cms verify doc.pdf.sig --ca ca.pem --ocsp ocsp-response.der
# делегированный responder: сертификат с EKU ocspsigning
gostcp cert issue --ca-cert ca.pem --ca-key ca.key --subject-key resp.key --dn "CN=OCSP Responder, C=RU" --eku ocspsigning -o ocsp-resp.pem
gostcp ocsp issue --issuer-cert ca.pem --issuer-key ca.key --responder-cert ocsp-resp.pem --responder-key resp.key --serial 1A2B3C --status good -o ocsp-response.der

# 8. Метки времени (RFC 3161) и CAdES-T
gostcp tsp request --file doc.pdf --cert-req -o doc.tsq
gostcp tsp issue --request doc.tsq --tsa-cert tsa.pem --tsa-key tsa.key -o doc.tsr
gostcp tsp info doc.tsr
gostcp tsp verify --response doc.tsr --ca tsa.pem --file doc.pdf
gostcp cms sign doc.pdf --key key.pem --cert cert.pem --tsa-cert tsa.pem --tsa-key tsa.key -o doc.pdf.sig
gostcp cms verify doc.pdf.sig --ca ca.pem
# CAdES-X Long/LT: встроить сертификаты CA, CRL и OCSP в подпись
gostcp cms add-validation doc.pdf.sig --cert inter.pem --cert root.pem --crl ca.crl --ocsp ocsp.der -o doc.pdf-lt.sig
gostcp cms verify doc.pdf-lt.sig --ca root.pem
# CAdES-X Type 1/2 и CAdES-A (метки времени на ссылки и архивная метка)
gostcp cms add-validation doc.pdf-lt.sig --cades-x-type1 --tsa-cert tsa.pem --tsa-key tsa.key -o doc.pdf-x1.sig
gostcp cms add-validation doc.pdf-x1.sig --cades-a --tsa-cert tsa.pem --tsa-key tsa.key -o doc.pdf-a.sig
gostcp cms verify doc.pdf-a.sig --ca root.pem

# 9. TC26 CMS (kexp15 + CTR-ACPKM-OMAC)
gostcp cms encrypt doc.pdf --recipient cert.pem --tc26 kuznyechik -o doc.p7m
gostcp cms encrypt doc.pdf --recipient cert.pem --tc26 magma --tc26-kari -o doc-kari.p7m   # KeyAgreeRecipientInfo
gostcp cms decrypt doc.p7m --key key.pem -o doc.out
# KeyAgreeRecipientInfo со статическим originator (issuerAndSerialNumber)
gostcp cms decrypt doc.p7m --key key.pem --originator sender.pem -o doc.out

# 10. CMS DigestedData и EncryptedData
gostcp cms digest doc.pdf --alg streebog512 -o doc.p7d
gostcp cms digest-verify doc.p7d
gostcp cms decrypt-data doc.p7e --content-key <64 hex> -o doc.out

# 11. Хеши
gostcp hash doc.pdf
gostcp hash --512 doc.pdf

# 12. TLS 1.2 с ГОСТ-шифрами (RFC 9189)
gostcp tls server --bind 127.0.0.1:4433 --cert server.pem --key server.key
gostcp tls client --connect 127.0.0.1:4433 --ca server.pem --data doc.pdf -o echo.bin
# клиентская аутентификация (сервер требует сертификат от --client-ca)
gostcp tls server --bind 127.0.0.1:4433 --cert server.pem --key server.key --client-ca client.pem
gostcp tls client --connect 127.0.0.1:4433 --ca server.pem --cert client.pem --key client.key --data doc.pdf

# 13. PKCS#11 токены и HSM (Рутокен, JaCarta и др.)
gostcp pkcs11 slots --module "C:\Program Files\Crypto Pro\CSP\rtpkcs11ecp.dll"
gostcp pkcs11 certs --module rtPKCS11ECP.dll --slot 1 --pin 123456 --out certs
gostcp pkcs11 sign --module rtPKCS11ECP.dll --slot 1 --pin 123456 --id 0102 --data doc.pdf --mechanism gost256-hash -o doc.sig

# 14. Графический интерфейс для работы с токеном и контейнерами (Windows)
gostcp ui --module "C:\Program Files\Crypto Pro\CSP\rtpkcs11ecp.dll"
gostcp-ui.exe --module "C:\Program Files\Crypto Pro\CSP\rtpkcs11ecp.dll"   # без консольного окна
gostcp-ui.exe                                                              # автопоиск установленного PKCS#11-модуля
```

`gostcp-ui.exe` можно запускать двойным кликом: при старте без `--module` он сам ищет установленный
модуль PKCS#11 (КриптоПро CSP `rtpkcs11ecp.dll`, Рутокен, JaCarta) и сразу загружает его; если модуль
не найден или лежит в другом месте — путь выбирается кнопкой «Обзор…» либо перетаскиванием DLL на exe.

```powershell
# 15. Контейнеры КриптоПро CSP (диск, реестр, токен) — своя реализация, без DLL КриптоПро
gostcp cpstore list --dir "C:\Users\me\Documents\sing"        # дисковые контейнеры в папке
gostcp cpstore list --registry --token                        # реестр и подключённые токены (PC/SC)
gostcp cpstore list --windows                                 # сертификаты Windows (CurrentUser\My) с привязкой к контейнерам
gostcp cpstore list --dir "C:\Containers" --token             # можно комбинировать источники
gostcp cpstore export-cert --id "windows:<thumbprint>" -o cert.pem
gostcp cpstore export-cert --id "disk:C:\Containers\2560" -o cert.pem
gostcp cpstore sign --id "disk:C:\Containers\2560" doc.pdf -o doc.sig
gostcp cpstore sign --id "disk:C:\Containers\2560" doc.pdf -o doc.sig --detached
gostcp cpstore sign --id "token:1000/1003/0A00" doc.pdf -o doc.sig --pin <PIN>   # если токен требует PIN
gostcp cpstore export-container --id "disk:C:\Containers\2560" --out backup\2560
gostcp cpstore import-registry --id "disk:C:\Containers\2560" --name my-container
gostcp cpstore delete-registry --name my-container --yes
```

В `gostcp-ui.exe` две вкладки: **«Общие»** (модуль PKCS#11, токен, механизмы) и **«Операции»** —
единый список контейнеров и сертификатов без разделения на PKCS#11 и КриптоПро (как в CryptoPro CSP):
автоматически показываются контейнеры с диска (`%LOCALAPPDATA%\Crypto Pro` + добавленные кнопкой «Папка…»
папки), из реестра, с токена, сертификаты Windows (`CurrentUser\My`, с привязкой к контейнеру) и
PKCS#11-сертификаты; доступны «Обновить», «Экспортировать сертификат…», «Подписать документ…»
(вложенная или отсоединённая подпись CAdES-BES), переключатель «Отсоединённая подпись» и поле «PIN токена».
Для PKCS#11-токенов установка сертификата и смена PIN доступны в CLI: `gostcp pkcs11 install-cert`,
`gostcp pkcs11 set-pin`.

Пароль можно не указывать в командной строке (чтобы он не попал в историю), а задать переменной
окружения `GOSTCP_PASSWORD`. Команды, читающие приватный ключ и PFX, используют глобальный
`--password` / `GOSTCP_PASSWORD`.

### Свой мини-CA и CSR

```powershell
gostcp cert self-signed --key ca.key --dn "CN=Test CA, O=Example, C=RU" --ca -o ca.pem
gostcp cert csr --key leaf.key --dn "CN=Leaf, O=Example, C=RU" -o req.pem
gostcp cert issue --ca-cert ca.pem --ca-key ca.key --subject-key leaf.key --dn "CN=Leaf, O=Example, C=RU" -o leaf.pem
gostcp cert verify --cert leaf.pem --issuer ca.pem

gostcp cms sign doc.pdf --key leaf.key --cert leaf.pem -o doc.pdf.sig
gostcp cms verify doc.pdf.sig --ca ca.pem
```

Флаги:

- `cms sign`: `--detached`, `--pem`, `--no-certs`, `--no-attrs`, `--no-signing-time`, `--no-signing-cert`, `--cades-strict`, `--signing-time <unix>`.
- `cms verify`: `--detached <file>`, `--ca <cert>` (можно несколько), `--cert <cert>` (доп. сертификаты: подписант и промежуточные CA), `--content-out <file>`, `--ignore-expiry`, `--quiet`.
- `cms encrypt`: `--recipient <cert>` можно повторять (несколько получателей).
- `pfx export`: `--encrypt-certs` — шифровать и сертификаты (`EncryptedData` + PBES2).
- `cms verify`: `--crl <crl>` (можно несколько) — проверять отзыв сертификата подписанта (CRL должен быть выпущен издателем подписанта; при `--ca`/`--cert` ищется подходящий сертификат издателя).
- `crl issue`: `--revoke <hex>` (можно несколько), `--days`, `--crl-number`, `--der`.
- `cms encrypt/decrypt`: `--pem`, `--recipient`, `--key`, `-o`.
- `cert self-signed/issue/csr`: `--der` — вывести DER вместо PEM.
- `keygen`/`pfx export`: `--iterations N` (PBKDF2, по умолчанию 100 000).
- `pfx extract`: `--key-out`, `--cert-out`, `--der`.
- `tls client`: `--connect host:port`, `--ca <cert>` (можно несколько), `--insecure`, `--cert/--key` (клиентский сертификат), `--data <file>` (иначе stdin), `-o <file>` (иначе stdout), `--magma`/`--kuznyechik`/`--cnt-imit` (ограничить список шифров), `--verbose`.
- `tls server`: `--bind host:port`, `--cert`, `--key`, `--chain <cert>` (можно несколько), `--client-ca <cert>` (требовать клиентский сертификат), `--timeout <секунды>`.
- `pkcs11 slots`: `--module <dll>`, `--present-only`.
- `pkcs11 certs`: `--module`, `--slot`, `--pin` (или `GOSTCP_PKCS11_PIN`), `--out <dir>`, `--der`, `--force`.
- `pkcs11 sign`: `--module`, `--slot`, `--pin` (или `GOSTCP_PKCS11_PIN`), `--id <hex>`/`--label <name>`, `--data <file>` или `--digest <hex>` (для `gost256`/`gost512`), `--mechanism gost256|gost512|gost256-hash|gost512-hash`, `-o`, `--force`.
- `ui`: `--module <dll>` — сразу открыть указанный модуль PKCS#11 (иначе путь можно выбрать в окне).

## Совместимость с КриптоПро и форматы

Детали, проверенные экспериментально:

- **Ключи и подписи.** Приватный скаляр — little-endian (32/64 байта). Публичный ключ — `x_le || y_le`.
  Подпись — `s_be || r_be`; хеш при подписи трактуется как little-endian целое.
- **SubjectPublicKeyInfo.** В `subjectPublicKey` (BIT STRING) лежит DER-обёртка `OCTET STRING`
  с `x_le || y_le`. Алгоритм: `SEQUENCE { OID ключа, SEQUENCE { OID кривой, OID хеша } }`.
- **Кривые и OID.** `256a` — CryptoPro-A, OID `1.2.643.2.2.35.1`; `256ed` — TC26 paramSetA
  (`1.2.643.7.1.2.1.1.1`, Edwards-кривая RFC 7836 в форме Вейерштрасса); `256b/256c/256d` — TC26
  paramSetB/C/D (`1.2.643.7.1.2.1.1.2/.3/.4`, это кривые CryptoPro-A/B/C; для них `digestParamSet`
  в `GOSTKeyParams` MUST отсутствовать — КриптоПро это проверяет); `512a/b/c` —
  `1.2.643.7.1.2.1.2.1/.2/.3`; legacy 2001 — `1.2.643.2.2.35.1/.2/.3` (CryptoPro-A/B/C).
  Для 2001 ключей CryptoPro помечает в `GOST_KEY_TRANSPORT` шифр как CryptoPro-A, но для кривых
  B/C обёртка ключа фактически использует S-box B/C — декодер перебирает A/B/C (сверено с CSP).
- **AlgorithmIdentifier.** В `signatureAlgorithm` сертификата/CSR параметры отсутствуют; в CMS у
  `digestAlgorithm`/`signatureAlgorithm` — `NULL`; в TC26 CMS `signatureAlgorithm` содержит OID ключа
  (`1.2.643.7.1.1.1.1/.2`) — верификатор принимает оба варианта.
- **CMS SignedData.** `SignerInfo` v1, `IssuerAndSerialNumber`, `signedAttrs` — DER-сортированный SET OF,
  подпись по полному DER `SET` (тег `0x31`), `ESSCertIDv2.certHash` — Стрибог-256/512 от DER сертификата.
- **CMS EnvelopedData.** `RecipientInfo` — untagged `SEQUENCE` (KeyTransRecipientInfo v0), `keyEncryptionAlgorithm`
  = OID ключа + `GOSTKeyParams`; `encryptedKey` = DER `GOST_KEY_TRANSPORT` (`encrypted_key(32)`, `imit(4)`,
  `cipher = id-tc26-gost-28147-param-Z`, `ephem_key` — SPKI временного ключа, `eph_iv(8)`). Общий ключ —
  VKO (RFC 7836: `(m/q * UKM * x mod q) * Y`, где `m/q = 4` для Edwards-кривых `256ed`/`512c` и 1 для
  остальных), Streebog-256 от `x_le||y_le`; обёртка ключа — RFC 4357 6.3 (диверсификация + ГОСТ 28147-89
  ECB + MAC). Контент — ГОСТ 28147-89 CFB с key meshing каждые 1024 байта, `GOST_CIPHER_PARAMS { iv(8),
  id-Gost28147-89-CryptoPro-A-ParamSet }`. Декодер также принимает BER indefinite length и param Z.
- **Защита ключей паролем (RFC 9337).** `EncryptedPrivateKeyInfo` → PBES2: PBKDF2-HMAC-Streebog-512
  (`salt` 8–32 байта, итерации, PRF OID `1.2.643.7.1.1.4.2`), шифр `kuznyechik-ctr-acpkm-omac`
  (`1.2.643.7.1.1.5.2.2`) с `ukm` 16 байт (IV 8 байт || seed 8 байт), key = PBKDF2(..., 32),
  `K1||K2 = KDF_TREE(key, "kdf tree", seed, R=1, L=512)`, шифртекст = CTR-ACPKM(`K1`, `plaintext || OMAC(K2, plaintext)`),
  секция ACPKM 4096 байт.
- **PKCS#12/PFX (RFC 9548).** `version 3`, `authSafe` (ContentInfo data с AuthenticatedSafe),
  `MacData`: HMAC-Streebog-512 (`OID 1.2.643.7.1.1.2.3`) от `authSafe.content`, ключ = последние 32 байта
  `PBKDF2-HMAC-Streebog-512(password_utf8, salt, iters, 96)`. Сертификаты и ключ — `certBag` и
  `pkcs8ShroudedKeyBag` (PBES2/Kuznyechik).
- **PFX КриптоПро CSP (импорт).** `pkcs8ShroudedKeyBag` с `AlgorithmIdentifier = OID 1.2.840.113549.1.12.1.80`,
  params `SEQUENCE { salt(16), iters(2000) }`: K = итерированный ГОСТ Р 34.11-94 над `UTF-16LE(password) || salt || BE16(i)`;
  CFB-дешифрование (ГОСТ 28147-89, S-box CryptoPro-A, IV = salt[0..8]) → `CPBlob` (payload, magic `46 AA` = 256 бит /
  `42 AA` = 512 бит) → `CPExportBlob` (`ukm`, `cek{enc,mac}`, curve/digest OID) → `Ke = HMAC-Streebog-256(K,
  0x01 || 26 bd b8 78 || 0x00 || ukm || 0x01 0x00)` → ECB-дешифрование CEK (CryptoPro-A) → PKCS#8.
  Сертификаты в таком PFX лежат в `EncryptedData` под `pbeWithSHAAnd40BitRC2-CBC` (RFC 7292 B.2 KDF SHA-1 + RC2-40-CBC).
- **OCSP (RFC 6960).** `CertID`: `issuerNameHash` = хеш DER имени издателя, `issuerKeyHash` = хеш значения
  `subjectPublicKey` (BIT STRING без байта unused bits); хеш — по кривой издателя (Стрибог-256/512 или
  ГОСТ Р 34.11-94 для 2001). `BasicOCSPResponse`: `responderID` byName (`[1] EXPLICIT Name`) или byKey
  (`[2] IMPLICIT` SHA-1 от ключа), подпись по `tbsResponseData`, `certs [0] EXPLICIT`; делегированный
  responder должен быть выпущен издателем и иметь EKU `1.3.6.1.5.5.7.3.9` (`id-kp-OCSPSigning`).
  Время в ответе — всегда GeneralizedTime.
- **TSP (RFC 3161).** `TimeStampReq`: `version 1`, `MessageImprint { hashAlgorithm (Стрибог-256/512 или
  ГОСТ Р 34.11-94), hashedMessage }`, опционально `reqPolicy`, `nonce`, `certReq`. Ответ: `PKIStatusInfo` +
  `timeStampToken` — CMS SignedData с `eContentType = id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`),
  `signedAttrs` содержат `content-type` и `message-digest`, в `TSTInfo` — policy, imprint, serial,
  `genTime` (GeneralizedTime), nonce. Время метки проверяется на попадание в срок действия сертификата TSA.
- **CAdES-T.** После подписи в `SignerInfo.unsignedAttrs [1]` добавляется атрибут
  `id-aa-signatureTimeStampToken` (`1.2.840.113549.1.9.16.2.14`) со значением TimeStampToken (CMS
  ContentInfo); message imprint метки — хеш значения `SignerInfo.signature` (по алгоритму хеша подписанта).
  `cms verify` проверяет токен, imprint, подпись TSA и (при `--ca`) цепочку TSA; КриптоПро проверяет такую
  подпись штатно (`-sfsign -verify`).
- **TC26 CMS (R 1323565.1.023/1.025).** `KeyAgreeRecipientInfo`: `originatorKey [1]` (временный ключ) или
  `issuerAndSerialNumber` (статический ключ отправителя, публичный ключ передаётся `--originator`), `ukm` 32 байта;
  общий ключ KEG (R 1323565.1.020-2018): VKO по первым 16 байтам UKM как big-endian, затем Streebog-512 для
  512-битных ключей либо Streebog-256 + `KDF_TREE(key, "kdf tree", UKM[16..24], R=1, L=512)` для 256-битных;
  первые 32 байта — MAC-ключ, вторые 32 — ключ шифра `kexp15`, IV = `UKM[24..]` (4/8 байт).
  `KeyTransRecipientInfo` с `keyEncryptionAlgorithm = kexp15`: `encryptedKey` — `SEQUENCE { wrappedKey OCTET STRING,
  ephemeral SPKI, ukm OCTET STRING(32) }`. `kexp15`/`kimp15` (R 1323565.1.017-2018): OMAC от `iv || key`, затем
  шифр CTR (Магма/Кузнечик) по `key || OMAC`. Контент: `kuznyechik-ctr-acpkm-omac` (UKM 16 байт) или
  `magma-ctr-acpkm(-omac)` (UKM 12 байт), ключи `k1/k2 = KDF_TREE(key, "kdf tree", seed)`, OMAC-тег шифруется
  продолжающимся потоком CTR и кладётся в `EnvelopedData.unprotectedAttrs` (`1.2.643.7.1.0.6.1.1`).
- **CAdES-X Long / LT (RFC 5126 §6.2, §6.3.3–6.3.4).** В `SignerInfo.unsignedAttrs` добавляются
  `id-aa-ets-certificateRefs` (`...2.21`, `CompleteCertificateRefs ::= SEQUENCE OF OtherCertID` с `OtherHash`
  по алгоритму хеша подписанта и `IssuerSerial`), `id-aa-ets-revocationRefs` (`...2.22`,
  `CompleteRevocationRefs ::= SEQUENCE OF CrlOcspRef`: по одному на подписанта и каждый CA-сертификат,
  `crlids [0]` с хешем CRL и `CrlIdentifier {issuer, thisUpdate, crlNumber}`, `ocspids [1]` с
  `OcspIdentifier {ResponderID, producedAt}` и хешем BasicOCSPResponse),
  `id-aa-ets-certValues` (`...2.23`, `CertificateValues ::= SEQUENCE OF Certificate`) и
  `id-aa-ets-revocationValues` (`...2.24`, `RevocationValues ::= SEQUENCE { crlVals [0] EXPLICIT SEQUENCE OF
  CertificateList, ocspVals [1] EXPLICIT SEQUENCE OF BasicOCSPResponse }`; модуль RFC 5126 — EXPLICIT TAGS).
  `cms verify` извлекает встроенные значения: сертификаты CA используются как промежуточные для цепочки,
  CRL и BasicOCSPResponse — для проверки отзыва подписанта (наравне с `--crl`/`--ocsp`).
- **CAdES-X Type 1/2 и CAdES-A (RFC 5126 §6.3.5, §6.3.6, §6.4.1).**
  `id-aa-ets-escTimeStamp` (`...2.25`) — метка TSA над конкатенацией значения `SignerInfo.signature`,
  содержимого `signature-time-stamp` (без внешнего SEQUENCE, если атрибут есть),
  `complete-certificate-references` и `complete-revocation-references` (attrType + attrValues, без
  внешнего SEQUENCE); `id-aa-ets-certCRLTimestamp` (`...2.26`) — над содержимым двух атрибутов ссылок.
  Архивная метка `id-aa-ets-archiveTimestampV2` (`...2.48`) покрывает DER `encapContentInfo`, внешний
  контент отсоединённой подписи (если `eContent` отсутствует), элементы `certificates` и `crls`, а также
  все элементы `SignerInfo` с `unsignedAttrs [1]`, из которого исключены архивные метки с `genTime` не
  раньше текущей (так работает цепочка последовательных архивных меток). `cms verify` проверяет подписи
  TSA и imprint всех X- и архивных меток (для архивных принимается и legacy-вариант без тега/длины `[1]`
  SET OF из ETSI TS 101 733 1.8.3).
- **Фиксированная constant-time арифметика ECC.** Все кривые используют 8×64-битные поля в форме
  Монтгомери (`R = 2^512`, редукция SOS, безветвевое финальное вычитание), скалярные операции
  `mod q` (`q_mul`, `q_add`, `q_inv`) идут через тот же Montgomery-бэкенд. Формулы сложения и удвоения
  Якоби без ветвлений (бесконечность, `P = Q` и `P = -Q` обрабатываются масками), лестница
  double-and-add-always выполняет фиксированное число итераций (256 бит для 256-битных кривых, 512 для
  512-битных), обращение поля — по Ферма (`a^(p-2)`). `BigUint` используется только на границе API
  (разбор/сериализация ключей, подписей и точек) и в публичном вспомогательном `mod_inv`.
- **TLS 1.2 с ГОСТ-шифрами (RFC 9189).** Поддерживаются все три cipher suites:
  `TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC` (`0xC100`),
  `TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC` (`0xC101`) и
  `TLS_GOSTR341112_256_WITH_28147_CNT_IMIT` (`0xC102`).
  Запись CTR_OMAC: TLSTREE для `K_MAC_seqnum`/`K_ENC_seqnum` (три уровня
  `KDF_GOSTR3411_2012_256` с константами `C_1..C_3`), MAC OMAC по
  `seqnum || type || version || length || fragment`, шифрование `CTR-ACPKM`
  (секция 4 КБ для Кузнечика, 1 КБ для Магмы) с `IV_seqnum = sender_write_IV + seqnum`.
  Запись CNT_IMIT: непрерывный поток ГОСТ 28147-89 CNT (param Z) с CryptoPro key meshing
  каждые 1024 байта и непрерывная имитовставка `gostIMIT28147` (IV = 0, 4 байта,
  key meshing без изменения состояния MAC) по `seqnum || header || fragment`, шифрование
  `fragment || MAC` тем же потоком. Handshake: `ClientHello`/`ServerHello` с
  `signature_algorithms` `{8,64}/{8,65}`, EMS (RFC 7627) и `renegotiation_info`;
  `ClientKeyExchange` для CTR_OMAC — DER `GostKeyTransport { keyExp, ephemeralPublicKey }`,
  где `K_EXP_MAC||K_EXP_ENC = KEG(d_eph, Q_s, HASH(r_c|r_s))` (KEG_256 = VKO_256 +
  `KDF_TREE(..., "kdf tree", H[17..24], L=512)`, KEG_512 = VKO_512/Streebog-512),
  `keyExp = KExp15(PS, K_EXP_MAC, K_EXP_ENC, H[25..24+n/2])`. Для CNT_IMIT —
  `TLSGostKeyTransportBlob` с `Gost28147-89-EncryptedKey` (`CEK_ENC`, `CEK_MAC`) и
  `[0] IMPLICIT GostR3410-TransportParameters` (`OID param Z`, `[0] IMPLICIT SPKI`
  эфемерного ключа, `ukm = IV`): `R = VKO_256(d, Q, int(H[1..8]))`,
  `K_EXP = CPDivers(H[1..8], R)` (param Z), `CEK_ENC = ECB(K_EXP, PS)`,
  `CEK_MAC = gost28147IMIT(H[1..8], K_EXP, PS)`.
  Ключи: `master_secret = PRF(PS, "extended master secret"|"master secret", ...)`,
  `key_block = PRF(MS, "key expansion", r_s|r_c)`, `Finished` —
  `PRF(MS, "client/server finished", HASH(transcript))` (Стрибог-256; 32 байта для
  CTR_OMAC и 12 байт для CNT_IMIT); `CertificateVerify` подписывает `HASH(transcript)`
  в формате `str_l(r)||str_l(s)`.
  `--ca` проверяет цепочку сертификата сервера (с промежуточными из `Certificate`),
  `--client-ca` включает обязательную клиентскую аутентификацию (`CertificateRequest`
  с типами 67/68 и проверка `CertificateVerify`).
- **PKCS#11 (Cryptoki).** Модуль загружается динамически собственным загрузчиком с нуля
  (`LoadLibraryW`/`GetProcAddress`/`FreeLibrary` в Windows, `dlopen`/`dlsym`/`dlclose` в Unix);
  вызываются `C_GetInfo`,
  `C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_GetMechanismList/Info`, `C_OpenSession`,
  `C_Login`, `C_FindObjectsInit/FindObjects/Final`, `C_GetAttributeValue`, `C_SignInit`/`C_Sign`.
  Сертификаты читаются как `CKO_CERTIFICATE` с `CKA_VALUE` (DER X.509, разбирается `x509::Certificate`),
  подпись — по `CKO_PRIVATE_KEY` с выбором по `CKA_ID`/`CKA_LABEL`; механизмы `CKM_GOSTR3410`
  (`0x1201`, 32-байтный хеш), `CKM_GOSTR3410_512` (`0xD4321006`, 64-байтный хеш),
  `CKM_GOSTR3410_WITH_GOSTR3411_2012_256/512` (`0xD4321008/.9`, хеширование на токене).
  Подпись возвращается как есть от токена (для ГОСТ обычно `s||r` big-endian — совпадает с CMS/CryptoPro).
  GUI `gostcp ui` написан с нуля на Win32/GDI (без сторонних GUI-библиотек): вкладка «Общие» показывает
  сведения о модуле, токене и механизмах; вкладка «Операции» объединяет контейнеры КриптоПро (диск, реестр,
  токен PC/SC), сертификаты Windows и PKCS#11-сертификаты в одном списке с экспортом и подписью.
  PKCS#11-установка сертификата (`C_CreateObject`) и смена PIN (`C_SetPIN`) доступны через
  `gostcp pkcs11 install-cert` / `gostcp pkcs11 set-pin`. Вендорские DLL PKCS#11 не поставляются: путь к
  модулю выбирается пользователем.
- **Ограничения.** Сертификаты/CMS из gost-engine `tcl_tests/tc26_cms` с Edwards-ключами читаются и проверяются;
  TC26-шифрование (`--tc26`) создаёт `KeyTransRecipientInfo` + kexp15; с `--tc26-kari` — `KeyAgreeRecipientInfo`
  с временным `originatorKey [1]` (по одному KARI на получателя); расшифровка также поддерживает статический
  `issuerAndSerialNumber` originator (`--originator`).

## Безопасность

Что сделано:

- случайность — только ОС (`getrandom`);
- скалярное умножение: фиксированная ширина 8×64 бит, Montgomery-арифметика поля и порядка `q`, безветвевые формулы Якоби (сложение/удвоение, выбор по маскам), равномерная лестница double-and-add-always с фиксированным числом итераций (256 бит для 256-битных кривых, 512 для 512-битных), обращение по Ферма (`a^(p-2)` / `a^(q-2)`), без ветвлений по секрету в ECC-ядре;
- проверка точки на кривой и в подгруппе простого порядка при разборе публичного ключа;
- проверка `message-digest`, `content-type`, `signingCertificateV2`, подписи по `signedAttrs` и цепочки до `--ca` при проверке CMS;
- MAC обёрнутого ключа (RFC 4357) при расшифровке CMS;
- парольные ключи и PFX: PBKDF2-HMAC-Streebog-512 (по умолчанию 100 000 итераций), шифрование Kuznyechik CTR-ACPKM-OMAC (шифрование + аутентификация), MAC HMAC-Streebog-512 для PFX; неверный пароль отклоняется;
- ядро ГОСТ 28147-89 проверено эталонными векторами; секреты не логируются.

Чего недостаточно для продакшена (важно!):

- ECC-ядро работает с фиксированной шириной, но `BigUint` (`num-bigint`) используется на границе API для разбора/сериализации ключей и подписей и в публичном `mod_inv`; преобразования и выделения памяти на границе не формально constant-time, независимый аудит не проводился;
- пароль, переданный через `--password`, может попасть в историю командной строки — используйте `GOSTCP_PASSWORD`; PIN токена, переданный через `--pin`, — аналогично, используйте `GOSTCP_PKCS11_PIN`; сессии PKCS#11 открываются read-only, PIN не логируется;
- при импорте legacy-PFX КриптоПро MAC конверта не проверяется (как и в gost-engine), KEK/CEK-обёртка не аутентифицируется по `mac` полю CEK;
- CMS EnvelopedData не аутентифицирует шифртекст (как и стандартный CMS): изменение контента меняет только расшифрованный текст, целостность даёт подпись;
- независимый аудит не проводился; проверка отзыва выполняется только по явно указанным локальным файлам (`--crl` / `--ocsp`), без автоматической загрузки из сети;
- TLS 1.2 не использует PFS (схема RFC 9189 переносит PS на статическом ключе сервера), не поддерживает возобновление сессий; CNT_IMIT использует 4-байтовую имитовставку (как определено RFC 9189, вероятность подделки ~2^-32); это учебно-практическая реализация профиля RFC 9189, не проходившая внешний TLS-аудит.

Использовать для экспериментов, интеграций, внутренних инструментов. Для высоких требований —
после замены арифметики на constant-time бэкенд и аудита.

## Структура проекта

```text
src/
  der.rs                минимальный DER-кодировщик/парсер + BER indefinite length
  gost/
    hash.rs             ГОСТ Р 34.11-2012 (Стрибог-256/512)
    hmac.rs             HMAC-Стрибог, PBKDF2 (RFC 9337), KDF_TREE / KDF (RFC 7836)
    curve.rs            все наборы параметров 256/512 (2012 и 2001), constant-time арифметика Монтгомери, кодирование точек
    sign.rs             подпись/проверка, генерация ключей
    vko.rs              VKO (RFC 7836)
    gost89.rs           ГОСТ 28147-89: ECB, CFB, MAC, key meshing, диверсификация, key wrap
    kuznyechik.rs       Кузнечик CTR / CTR-ACPKM(-OMAC), RFC 8645/9337
    magma.rs            Магма CTR / CTR-ACPKM(-OMAC), RFC 8645/9337
    keyexpimp.rs        KExp15 / KImp15 (R 1323565.1.017-2018)
  x509.rs               сертификаты, CSR, расширения, разбор и проверка
  cms.rs                CMS SignedData (CAdES-BES) + EnvelopedData
  pbes2.rs              PBES2 (Kuznyechik+PBKDF2), PKCS#12 KDF (SHA-1), RC2-40-CBC
  pkcs8.rs              PKCS#8 ключи (обычные и зашифрованные паролем)
  pkcs12.rs             PFX: создание/разбор (RFC 9548), импорт PFX КриптоПро
  cryptopro_keybag.rs   декодер проприетарного keybag КриптоПро (OID 1.2.840.113549.1.12.1.80)
  cades.rs              CAdES-X Long/LT, CAdES-X Type 1/2 и CAdES-A: ссылки, значения и метки времени
  crl.rs                CRL: разбор, проверка подписи/срока, выпуск
  ocsp.rs               OCSP (RFC 6960): запросы, ответы, проверка подписи, выпуск
  tsp.rs                RFC 3161 TSP: запросы, ответы, токены меток времени, TSA
  tls.rs                TLS 1.2 с ГОСТ-шифрами (RFC 9189): handshake, TLSTREE, KEG, записи CTR-ACPKM-OMAC и CNT-IMIT
  pkcs11.rs             PKCS#11: загрузка модуля, слоты/токены/механизмы, сертификаты, подпись ГОСТ
  cpcontainer.rs        контейнеры КриптоПро: 6 файлов, header.key, CPKDF, ГОСТ 28147-89, снятие маски
  cpstore.rs            поиск контейнеров: диск, реестр Windows (advapi32), токен (через pcsc.rs)
  pcsc.rs               PC/SC (winscard.dll): обход файловой системы Рутокен Lite, чтение контейнеров
  wincerts.rs           сертификаты Windows (CurrentUser\My) и их привязки к контейнерам (crypt32.dll)
  gui.rs                графический интерфейс токена и контейнеров на Win32/GDI (Windows, с нуля)
  bin/gostcp-ui.rs      отдельный GUI-бинарник без консоли (windows_subsystem)
  pem.rs                PEM
  main.rs               CLI (clap)
assets/
  gostcp.ico            иконка приложения (нарисована с нуля)
  gostcp.manifest       манифест Windows (comctl32 v6, DPI, supportedOS)
build.rs                встраивание иконки, манифеста и версии в exe (winresource)
.cargo/config.toml      статический CRT для Windows MSVC
scripts/
  interop-cryptopro.ps1   кросс-проверка с КриптоПро CSP (116 проверок)
  package-windows.ps1     сборка портативного zip с exe, README и LICENSE
```

## Дорожная карта

**M2 — шифрование и контейнеры (почти закрыто)**
- [x] CMS EnvelopedData (CryptoPro key transport, VKO, key wrap, ГОСТ 28147-89 CFB)
- [x] ГОСТ 28147-89 / param Z / CryptoPro-A, key wrap, key meshing
- [x] 256ed, 512b, 512c (сертификаты, CSR, подписи)
- [x] PBES2 (Кузнечик CTR-ACPKM-OMAC + PBKDF2-HMAC-Streebog-512), зашифрованные PKCS#8 ключи
- [x] PKCS#12/PFX: создание/разбор (RFC 9548, проверено примерами A.2 и A.3), импорт PFX КриптоПро (legacy keybag + RC2-40)
- [x] Магма CTR-ACPKM(-OMAC), несколько получателей CMS EnvelopedData
- [x] ГОСТ Р 34.10-2001 + ГОСТ Р 34.11-94: ключи, сертификаты, CMS-подписи, CMS-шифрование (CryptoPro-A/B/C)
- [x] Все наборы параметров: 2012 256 paramSetA/B/C/D, 512 paramSetA/B/C; 2001 paramSetA/B/C
- [x] CRL: разбор и проверка (в т.ч. реальный CRL УЦ ФНС), выпуск CRL, проверка отзыва в `cert verify` и `cms verify`
- [x] OCSP (RFC 6960): запросы, разбор/проверка ответов, выпуск, делегированный responder, `cert verify --ocsp`
- [x] TSP (RFC 3161): запросы, ответы, проверка/выпуск токенов меток времени; CAdES-T (метка времени подписи)
- [ ] проверка импорта PFX на реальном файле `certmgr -export -pfx`, проверка экспорта PFX в КриптоПро CSP
- [x] CMS-шифрование для Edwards-кривых (кофактор 4 в VKO, сверено с КриптоПро: 256ed, 512c)
- [x] TC26 CMS: KExp15/KImp15, CTR-ACPKM(-OMAC), KeyTransRecipientInfo и KeyAgreeRecipientInfo (расшифровка примеров gost-engine, шифрование KTRI и KARI)
- [x] CMS DigestedData (создание/проверка) и EncryptedData (расшифровка с явным ключом)
- [x] ECC: равномерная лестница double-and-add-always, безветвевой выбор, обращение по Ферма (арифметика `num-bigint` при этом не формально constant-time)
- [x] CAdES-X Long/LT: complete-certificate-references, complete-revocation-references, certificate-values, revocation-values; использование встроенных данных в `cms verify`
- [x] CAdES-X Type 1/2 и CAdES-A: метки времени escTimeStamp/certCRLTimestamp и archiveTimestampV2, проверка imprint в `cms verify`
- [x] Фиксированный constant-time ECC-бэкенд: 8×64 бит, Montgomery-арифметика поля/порядка, безветвевые формулы Якоби, фиксированная лестница 256/512
- [x] TLS 1.2 с ГОСТ-шифрами (RFC 9189): все три cipher suite (Кузнечик/Магма CTR-OMAC и 28147 CNT-IMIT), TLSTREE, KEG/KEG_28147, KExp15/KExp28147, EMS, Finished, клиентская аутентификация; векторы RFC 9189 (A.1 и A.2) и локальные client/server-тесты
- [x] PKCS#11: динамическая загрузка модуля, слоты/токены/механизмы, сертификаты, установка сертификата, смена PIN, подпись ГОСТ R 34.10-2012 (256/512, raw и with-hash)
- [x] GUI `gostcp ui` на Win32/GDI с нуля: «Общие» (модуль/токен/механизмы), «Операции» — единый список контейнеров и сертификатов (PKCS#11 + КриптоПро + Windows) с экспортом и подписью
- [x] отдельный `gostcp-ui.exe` без консоли, иконка/манифест/версия в PE-ресурсах, статический CRT и упаковка портативного zip
- [x] контейнеры КриптоПро CSP без DLL КриптоПро: чтение с диска, из реестра и с токена Рутокен Lite (PC/SC), экспорт сертификата, подпись CAdES-BES, единая вкладка «Операции» в GUI (без разделения PKCS#11/КриптоПро)
- [x] контейнеры КриптоПро CSP: экспорт в папку, импорт в реестр CryptoPro, удаление из реестра (CryptoPro видит импортированный контейнер)
- [ ] контейнеры КриптоПро CSP: создание новых контейнеров, смена пароля, запись на токен, PIN-защищённые контейнеры на диске (пароль), другие токены помимо Рутокен Lite
- [ ] TLS 1.3 (ГОСТ)

**M3 — инфраструктура**
CAdES-X/LT/A, ГОСТ TLS 1.2/1.3, PKCS#11 (Рутокен, JaCarta), ASiC, XMLDSig.

**M4 — «полноценная замена КриптоПро CSP»**
Windows CNG/CryptoAPI-провайдер, браузерное расширение для подписи на сайтах, независимый аудит
constant-time реализации, репозиторий доверенных сертификатов и тестовые векторы.

## Лицензия

MIT — см. [LICENSE](LICENSE).
