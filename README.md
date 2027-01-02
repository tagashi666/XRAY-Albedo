# XRAY Albedo 0.13.0

**Русский** · [English](README.en.md)

> **Сборки из `main`** · [Windows и Linux](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/desktop-sdk.yml?query=branch%3Amain) · [SDK для Apple и Android](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush) · [проверка на телефоне](TESTING.md)

**Клиентское ядро на Rust с Xray-совместимым JSON-конфигом и SDK для Windows,
Linux, macOS, iOS, tvOS и Android.**

[![CI](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tagashi666/XRAY-Albedo?sort=semver)](https://github.com/tagashi666/XRAY-Albedo/releases/latest)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)
![Платформы](https://img.shields.io/badge/платформы-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20iOS%20%7C%20tvOS%20%7C%20Android-lightgrey)
![Rust](https://img.shields.io/badge/rust-1.96-orange)

> **О форке.** XRAY Albedo — открытый форк проекта
> [`aimalygin/xray-rust`](https://github.com/aimalygin/xray-rust) (база форка —
> коммит `0fdcc10`, релиз апстрима `v0.12.0`; синхронизировано с `c3a5886d`,
> PR #473, ABI 1.20). Справочник совместимости —
> **Xray-core v26.12.22** (`cb0b20ee`), см.
> [миграцию v26.12.22](docs/xray-core-v26.12.22-migration.md). Форк распространяется по Mozilla Public License 2.0;
> авторские права и уведомления апстрима сохранены. Форк не аффилирован с
> XTLS/Xray-core и автором исходного проекта.

## Какую сборку скачать

Войдите в GitHub, выберите запуск для нужного коммита `main` и откройте
**Artifacts**. Сборки хранятся 30 дней. Сверяйте полный SHA в `BUILD.json`
или `BUILD.txt` с коммитом запуска. Версия 0.13.0 общая для нескольких сборок.

| Система | Артефакт | Содержимое |
|---|---|---|
| Windows x64, Linux x64 и ARM64 | `albedo-desktop-*` | [CLI, библиотека, заголовок C, примеры C++, C# и Rust](platform/desktop/README.md) |
| macOS Intel и Apple Silicon, iOS, tvOS | `albedo-apple-*` | Универсальный CLI для Mac, [XCFramework, Swift Package и проект Xcode](platform/apple/README.md) |
| Android | `albedo-android-*` | [Release AAR](platform/android/README.md) для arm64-v8a, armeabi-v7a, x86 и x86_64 |

Для ручных испытаний на телефоне есть [отдельные APK и проект iPhone](TESTING.md).

## Управление работающим ядром

Локальный gRPC API Xray позволяет управлять обработчиками, учётными записями
SOCKS/HTTP, маршрутизацией и статистикой. Изменения действуют до остановки
процесса. API не требует пароля и по умолчанию выключен. Используйте его
только на доверенном компьютере.

[Пример конфигурации](examples/albedo-management.json) · [Команды и ограничения](docs/albedo-management.md)

## Спонсоры

[![Спонсор: xbmproject.cc](https://img.shields.io/badge/sponsor-xbmproject.cc-2ea44f?style=for-the-badge)](https://xbmproject.cc)
[![Спонсор: krak.host](https://img.shields.io/badge/sponsor-krak.host-1e90ff?style=for-the-badge)](https://krak.host)

Развитие форка поддерживают **[xbmproject.cc](https://xbmproject.cc)** и
**[krak.host](https://krak.host)**.

## Почему XRAY Albedo

- **Rust-ядро с ограниченными ресурсами.** Бюджеты потоков, ограниченные
  очереди, тайм-ауты и обратное давление для TUN-пути и ретрансляторов;
  конфигурация, wire-форматы и жизненный цикл FFI покрыты fuzz-целями.
- **Xray-совместимые конфигурации.** VLESS с REALITY, `xtls-rprx-vision`,
  XHTTP и Mux, а также VMess AEAD, Trojan, Shadowsocks (2022 и классический
  AEAD), Hysteria 2 и WireGuard. Парсер принимает
  [документированное подмножество](docs/config-compatibility.md), а
  неподдерживаемые поля отклоняет с указанием JSON-пути.
- **Для мобильных устройств.** Стабильный [C ABI](docs/ffi.md) со статическим
  `XrayRust.xcframework`, Swift Package и Android AAR, эталонные
  `XrayPacketTunnelProvider` и `XrayVpnService`, импорт ссылок, живой список
  соединений, счётчики трафика и диагностика.
- **Сверка с эталоном.** CI воспроизводит Go-oracle фикстуры и запускает
  интероперабельность с закреплённым Xray-core (см.
  [verification](docs/verification.md)).
- **Измеримые характеристики.** Опубликованы воспроизводимые бенчмарки
  апстрима; см. раздел [Бенчмарки](#бенчмарки).

> [!NOTE]
> XRAY Albedo — клиентское ядро. Независимого аудита безопасности не было;
> «поддерживается» означает «реализовано и покрыто тестами», а не полную
> поведенческую совместимость с каждым релизом Xray-core. См.
> [status](docs/status.md) и [отличия от Xray-core](docs/xray-core-differences.md).

## Поддерживаемые протоколы

| Исходящий | Транспорты | TLS | REALITY | Vision | UDP | Mux / XUDP |
| --- | --- | :---: | :---: | :---: | :---: | :---: |
| **VLESS** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP (H1/H2/H3) | ✅ | ✅ RAW, gRPC, XHTTP | ✅ RAW¹ | ✅ | ✅² |
| **VMess AEAD** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ✅² |
| **Trojan** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ❌ |
| **Shadowsocks** 2022, classic AEAD³ | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ❌ |
| **Hysteria 2** | Собственный QUIC, Salamander, port hopping | QUIC | ➖ | ➖ | ✅ | ➖ |
| **WireGuard** | Собственный UDP | ➖ | ➖ | ➖ | ✅ | ➖ |
| **SOCKS5** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ❌ |
| **HTTP `CONNECT`** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ❌ | ❌ |
| **Freedom, blackhole, DNS** | Direct | ➖ | ➖ | ➖ | ✅ | ➖ |

✅ поддерживается · ❌ не поддерживается · ➖ неприменимо.

¹ В прямом режиме по RAW с TLS или REALITY; на остальных транспортах Vision
требует VLESS-шифрования, как в Xray. ² Включается через `settings.multiplex`
у исходящих VLESS и VMess; устаревший верхнеуровневый `mux` принимается с
предупреждением и игнорируется, как в Xray-core v26.12.22. ³ `aes-128-gcm`, `aes-256-gcm`,
`chacha20-poly1305` и `xchacha20-poly1305` с алиасами Xray; потоковых шифров
и `none` нет.

**Входы:** SOCKS5 (без авторизации или RFC 1929, `CONNECT` и `UDP ASSOCIATE`),
HTTP `CONNECT`, TUN через API пакетов или файловый дескриптор с
пользовательским TCP/UDP-стеком, Linux TPROXY.

**Маршрутизация и DNS:** правила Xray с `geosite`/`geoip`, балансировщики с
проверками `observatory`, DoT/DoH/DoQ, fake IP и горячая замена политики
маршрутизации.

**Дополнительные возможности безопасности:** uTLS-подобные ClientHello, VLESS-шифрование
(ML-KEM-768/X25519), фрагментация ClientHello, UDP-шум и port hopping для
Hysteria 2 и XHTTP over HTTP/3.

### Чего пока нет

- Потоковых шифров Shadowsocks и `none`, устаревшей аутентификации VMess и
  серверных прокси-протоколов.
- Общих HTTP/2, QUIC и KCP-транспортов помимо заявленных, а также потоковых
  транспортов вне raw, WebSocket, HTTPUpgrade, gRPC, XHTTP и mKCP.
- Серверной стороны reverse-прокси, сервисов `observatory` command/API,
  regex-стоимости `leastLoad` и цепочек исходящих вне документированного
  TCP-подмножества.
- Прозрачного HTTP-прокси во входе.
- Полной семантики Xray DNS, policy/statistics, sniffing и routing.

## Быстрый старт

### CLI

Собрать бинарь `xray-rust`, экспортировать пример профиля, проверить его и
запустить:

```sh
cargo build --locked -p xray-cli          # создаёт target/debug/xray-rust
target/debug/xray-rust config example vless-tls > client.json
target/debug/xray-rust config check --config client.json --json
target/debug/xray-rust run -config client.json
```

`config check` разбирает профиль без запуска ядра и обращения к сети и
сообщает об ошибках с JSON-путём. Примеры (`socks-direct`, `vless-tls`,
`hysteria2`, `wireguard`, `xhttp-download`, `dns-routing`, …) содержат
синтетические адреса и учётные данные — подставьте свои перед запуском. См.
[config tooling](docs/config-tooling.md).

Дымовой запуск без учётных данных: пример `examples/freedom.json` поднимает
SOCKS5 на `127.0.0.1:1080`, ходит напрямую через сеть хоста и работает до
`Ctrl-C`; на Unix SIGTERM также останавливает его корректно:

```sh
cargo run --locked -p xray-cli -- run \
  -config examples/freedom.json
```

Для VLESS скопируйте синтетическую фикстуру из `tests/fixtures/configs/` за
пределы репозитория и замените все плейсхолдеры. Никогда не коммитьте живые
UUID, ключи, short ID, адреса серверов или ссылки подписок.
Локальные утилиты Xray-совместимого CLI (`version`, `uuid`, `x25519`, `wg`,
`mldsa65`, `mlkem768`, `vlessenc`, `base64`, `tls cert/hash/ping/ech`) и
локальная control-plane (`run --control-socket <path>` + `api status/stats/lsi/lso/bi/bo/...`)
описаны в [Stage 3 audit](docs/stage3-cli-control-plane-audit.md).


## Мобильные SDK

### Сборка из исходников

Требования: Rust через `rustup` (точная версия задана
[`rust-toolchain.toml`](rust-toolchain.toml)), C-компилятор, Go (только для
оракулов и интероп-тестов), Xcode для Apple-артефактов или JDK 17+ / Android
SDK 35 / CMake 3.22.1 / NDK 26.3.11579264 для Android.

Apple:

```sh
scripts/check-mobile-toolchains.sh --apple
scripts/build-apple-xcframework.sh
scripts/fetch-geodata.sh
open platform/apple/XrayClient/XrayClient.xcodeproj
```

Xcode-проект использует `target/mobile/apple/XrayRust.xcframework` через
локальный Swift Package. Схемы: `XrayClient`, `XrayClientTv`,
`XrayClientMac`. Для подписи скопируйте
`platform/apple/XrayClient/Config/Local.xcconfig.example` в `Local.xcconfig`
и укажите префикс бандлов и Team ID. Проект по умолчанию собирается без
подписи под `org.example`; для туннеля нужен entitlement
`packet-tunnel-provider`.

Swift Package (`platform/apple/Package.swift`) предоставляет продукты
`XrayMobileAdapter`, `XrayAppleShared`, `XrayAppleClient` и `XrayAppleTunnel`;
эталонный провайдер — `XrayPacketTunnelProvider`.

Android:

```sh
scripts/check-mobile-toolchains.sh --android
scripts/build-android-adapter.sh
```

Результат:
`platform/android/xraymobile/build/outputs/aar/xraymobile-debug.aar`.
Kotlin API: `XrayVpnService`, `startXrayTunnel`, `XrayTunRuntimeProfile`,
пакет `org.xrayrust.mobile`. См.
[Android integration](platform/android/README.md).

Готовых опубликованных Maven/SPM-пакетов у форка пока нет: SDK собираются из
этого репозитория. Пакеты апстрима из `aimalygin/xray-rust-mobile` и
`aimalygin/xray-rust-kmp` к форку не относятся и могут отличаться API.

## Архитектура

```mermaid
flowchart TB
    subgraph Host["Приложение-хост"]
        App["iOS / tvOS / macOS / Android"]
        SDK["SDK<br/>Swift: XrayMobileAdapter, XrayAppleTunnel<br/>Kotlin: XrayCore, XrayVpnService"]
        App --> SDK
    end

    SDK -->|"JSON-конфиг, пакеты или TUN fd,<br/>защита сокетов"| FFI["xray-ffi<br/>C ABI + Tokio"]
    CLI["xray-cli<br/>xray-rust run"]
    FFI --> Config["xray-config<br/>подмножество Xray JSON, geodata"]
    CLI --> Config
    Config --> Core
    FFI -->|"жизненный цикл, пакеты"| Core
    CLI --> Core

    subgraph Core["xray-core-rs"]
        Inbounds["Входы<br/>SOCKS5 · HTTP · TUN (smoltcp)"]
        Routing["xray-routing<br/>правила, балансировщики"]
        DNS["DNS<br/>DoT · DoH · DoQ · fake IP"]
        Outbounds["Исходящие · xray-proxy<br/>VLESS · VMess · Trojan · Shadowsocks<br/>Hysteria 2 · WireGuard"]
        Transports["xray-transport<br/>TCP · TLS/uTLS · REALITY<br/>WS · gRPC · XHTTP · QUIC"]
        Inbounds --> Routing
        Routing --> DNS
        Routing --> Outbounds
        Outbounds --> Transports
    end

    Transports --> Net(("Сеть"))
```

C ABI объявлен в
[`crates/xray-ffi/include/xray_ffi.h`](crates/xray-ffi/include/xray_ffi.h),
публичные символы имеют префиксы `xray_core_*`, `xray_tun_*`, `xray_ffi_*`,
`xray_error_*`. Типы C ABI — `XrayStatus`, `XrayError`, `XrayCoreHandle`,
`XrayTunStats` и другие с префиксом `Xray`. Контракт жизненного цикла и
потокобезопасности — в [docs/ffi.md](docs/ffi.md).

Хост владеет VPN-интерфейсом, согласием пользователя и хранением профилей.
Ядро разбирает профиль один раз на handle, маршрутизирует каждый поток и
подключает выбранный исходящий. В Android с `VpnService` каждый сокет
исходящего проходит через `VpnService.protect(fd)`. Подробности — в
[architecture](docs/architecture.md).

## Бенчмарки

Замеры ниже — опубликованные результаты апстрима `xray-rust` от 17.12.2026:
сравнение с Xray-core `v26.11.9` и sing-box `v1.14.4` на Apple M6 (32 ГБ RAM,
macOS 27.2.1), медиана пяти прогонов на localhost, память — пиковый RSS. Это
не замеры нашего форка и не замеры iOS-расширения; для мобильного клиента
нужен собственный замер `phys_footprint` на телефоне.

| Сценарий (↑ — больше лучше) | xray-rust (апстрим) | Xray-core | sing-box |
| --- | ---: | ---: | ---: |
| Idle RSS, МиБ | **5.2** | 27.9 | 30.8 |
| 1000 idle SOCKS-потоков, МиБ | **17.4** | 79.1 | 76.0 |
| RSS с реальной geodata, МиБ | **8.9** | 34.5 | не поддерживается |
| VLESS + REALITY + Vision (bulk), Гбит/с ↑ | **17.5** | 16.1 | — |
| VLESS + REALITY + Vision CPU, мс/ГиБ | **470** | 640 | — |
| UDP round trip, мкс | **28** | 40 | 29 |
| Обычный TCP bulk через SOCKS, Гбит/с ↑ | 71.6 | 57.6 | **78.4** |
| Переподключение (burst setup), мкс | 1 203 | **954** | 1 235 |

Ссылки на методику и исторические отчёты:
[benchmarks](docs/benchmarks.md),
[результаты](docs/benchmarks/results.md),
[отчёт 2026-12-17](docs/benchmarks/results/2026-12-17-v26.11.9-three-engine/README.md).
Результаты на мобильных сетях и через TUN зависят от устройства, пути и
нагрузки приложения.

## Ограничения и безопасность

- Репозиторий до `1.0`: API и поведение могут меняться без совместимости.
- Независимый аудит безопасности не проводился.
- Конфигурация — документированное подмножество Xray JSON, а не полная замена
  Xray-core; неподдерживаемые поля отклоняются.
- Память и производительность на iOS-расширении не измерялись. Цифры
  апстрима на их тестовом приложении не доказывают экономию в стороннем
  клиенте.
- Секреты (UUID, ключи, ссылки подписок) не должны попадать в репозиторий,
  журналы и отчёты.

## Структура проекта

```text
crates/
├── xray-cli               CLI: run, config check/example/contract
├── xray-config            разбор подмножества Xray JSON и geodata
├── xray-core-rs           жизненный цикл, входы, маршрутизация, DNS, TUN
├── xray-ffi               C ABI и встроенный Tokio runtime
├── xray-proxy             wire-форматы: SOCKS/HTTP, VLESS, VMess,
│                          Trojan, Shadowsocks, Hysteria 2, WireGuard, Mux
├── xray-transport         TCP, TLS, REALITY, DNS, ClientHello shaping
├── xray-routing           матчеры правил и оценка политики
├── xray-tun               ограниченные очереди пакетов и TUN
├── xray-utls              профили ClientHello uTLS
├── xray-vless-encryption  клиент VLESS-шифрования
├── xray-wireguard         WireGuard с пользовательским TCP/UDP-интерфейсом
├── xray-runtime           координация остановки
└── xray-bench             бенчмарк-харнесс против Xray-core и sing-box
platform/
├── android                Kotlin-обёртка, JNI, XrayVpnService, AAR
└── apple                  Swift Package, XrayPacketTunnelProvider, XrayClient
tools/                     Go-оракулы и эталонные сборки
tests/                     общие фикстуры и данные совместимости
fuzz/                      цели cargo-fuzz
scripts/                   сборка, интероп, бенчмарки и проверки релиза
docs/                      статус, совместимость, архитектура, доказательства
vendor/                    форки крейтов, на которых собирается workspace
website/                   исходники сайта проекта
```

## Документация

- [Статус и возможности](docs/status.md)
- [Совместимость конфигурации](docs/config-compatibility.md)
- [Отличия от Xray-core](docs/xray-core-differences.md)
- [Архитектура](docs/architecture.md)
- [C ABI и владение](docs/ffi.md)
- [Инструменты конфигурации](docs/config-tooling.md)
- [Проверка](docs/verification.md)
- [Мобильное тестирование](docs/mobile-testing.md)
- [Методика бенчмарков](docs/benchmarks.md)
- [Changelog](CHANGELOG.md)
- [Участие в разработке](CONTRIBUTING.md)
- [Политика безопасности](SECURITY.md)
- [Уведомления сторонних авторов](THIRD_PARTY_NOTICES.md)

> Исторические отчёты в `docs/device-results/`, `docs/benchmarks/results/`,
> `docs/superpowers/` и релизные записи сохранены с именами апстрима и не
> переписаны под бренд форка.

## Разработка и тесты

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- \
  -D warnings -W clippy::perf -W clippy::suspicious
cargo test --workspace --exclude xray-rust-fuzz --all-targets --locked
```

Самодостаточный тест data-path без внешнего сервера:

```sh
cargo test --locked -p xray-core-rs \
  --test runtime_data_path_tests \
  socks_client_reaches_echo_target_through_freedom_outbound
```

Перед сборкой мобильных SDK и запуском живых тестов прочитайте
[mobile testing](docs/mobile-testing.md). О проблемах безопасности сообщайте
приватно, как описано в [SECURITY.md](SECURITY.md).

## Лицензия, права на форк и сторонние компоненты

- **Исходный проект.** XRAY Albedo 26.11.9 основан на
  [`aimalygin/xray-rust`](https://github.com/aimalygin/xray-rust), который
  распространяется по [Mozilla Public License 2.0](LICENSE). Копирайты,
  лицензия и уведомления авторов апстрима сохраняются.
- **Форк.** Изменения, брендинг XRAY Albedo 26.11.9, README и организация
  репозитория форка принадлежат владельцу форка и контрибьюторам форка.
  Форк — независимый проект и не аффилирован с XTLS/Xray-core или автором
  `xray-rust`; упоминания Xray-core и XTLS нужны только для обозначения
  совместимости, товарные знаки принадлежат их владельцам.
- **MPL-2.0 — файловый копилефт.** Код под MPL-2.0 можно использовать,
  изменять, распространять и встраивать в закрытые продукты (Larger Work).
  Для Covered Software и изменённых файлов действуют обязанности MPL:
  сохранять уведомления и текст лицензии, публиковать исходный код изменённых
  MPL-файлов и сообщать получателям бинарников, где его получить; действует
  патентная лицензия контрибьюторов; товарные знаки не передаются; гарантии
  отсутствуют.
- **Исходники форка открыты.** Весь исходный код этого форка доступен в
  публичном репозитории; изменения в MPL-покрытых файлах также
  распространяются под MPL-2.0. Отдельные собственные материалы форка
  (название, README, оформление) не перелицензируются автоматически, но не
  ограничивают права на MPL-покрытый код.
- **Сторонние компоненты.** Данные профилей uTLS — BSD-3-Clause; GeoIP
  V2Fly/DB-IP — CC BY-SA 4.0 (атрибуция и share-alike для баз и производных);
  Gradle Wrapper — Apache-2.0; вендоренные h2/h3/quinn/gotatun/smoltcp и
  Rust/npm-зависимости — по лицензиям своих авторов. Полные тексты и
  атрибуция — в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). При
  распространении сборок с GeoData сохраняйте соответствующие уведомления и
  соблюдайте условия этих лицензий.
- **Без гарантий.** Программное обеспечение предоставляется «как есть», без
  явных или подразумеваемых гарантий. Это описание не является юридической
  консультацией.

## Звёзды проекта

[![График звёзд XRAY Albedo 26.11.9](https://api.star-history.com/svg?repos=tagashi666/XRAY-Albedo&type=Date)](https://star-history.com/#tagashi666/XRAY-Albedo&Date)

[English version](README.en.md)
