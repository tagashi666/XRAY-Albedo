# XRAY Albedo 26.11.9 — рабочая подсказка

Файл создан для быстрого входа в контекст проекта. Содержит только факты из
локального репозитория и публичного GitHub-репозитория; секреты и живые
профили здесь не хранятся.

## Обновление от 27 декабря 2026 года

Эталон CLI и Protobuf — Xray-core 26.12.22, `cb0b20ee`. Проверки
динамических обработчиков и gRPC описаны в
[albedo-management.md](docs/albedo-management.md). Сводка проверок кандидата
и ограничения платформ — в [albedo-release-candidate.md](docs/albedo-release-candidate.md)
и [albedo-platform-verification.md](docs/albedo-platform-verification.md).
Используйте фактический `git status` для состояния ветки. Сведения о первом
чекауте и версии 26.11.9 ниже сохранены для истории.

## Репозиторий и состояние

- Локальная папка: `C:/AlbedoXray/XRAY-Albedo-26.11.9`
- GitHub: <https://github.com/tagashi666/XRAY-Albedo-26.11.9> (публичный форк
  `aimalygin/xray-rust`, `fork: true`).
- Origin: `https://github.com/tagashi666/XRAY-Albedo-26.11.9.git`
- Ветка: `main`, локальный `HEAD` и `origin/main` на коммите
  `0fdcc10767a33eb9fcb5c1c373c422808fd27c9c` (upstream `0fdcc10`, релиз
  апстрима `v0.12.0`).
- На момент проверки в GitHub-ветке `main` лежит upstream-состояние, а
  Albedo-брендирование есть только в локальном рабочем дереве:
  - изменены `.github/FUNDING.yml`, `README.md`;
  - не отслеживается `README.en.md`.
  Не откатывать эти файлы без явной просьбы.
- Форк не аффилирован с XTLS/Xray-core и автором `xray-rust`.

## Что это за проект

- Клиентское ядро на Rust с Xray-совместимым JSON-конфигом и SDK для iOS,
  tvOS, macOS и Android.
- Версия workspace: `0.12.0`; edition `2021`; `rust-version = "1.96"`;
  toolchain из `rust-toolchain.toml`: `1.96.0` + `clippy`, `rustfmt`.
- Лицензия: MPL-2.0; сторонние уведомления — `THIRD_PARTY_NOTICES.md`.
- Эталон совместимости: Xray-core `v26.12.22`
  (`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`).
- Независимого аудита безопасности не было: «поддерживается» означает
  «реализовано и покрыто тестами», а не полную совместимость с Xray-core.

## Возможности и границы

Поддерживается (документированное подмножество):

- VLESS: REALITY, `xtls-rprx-vision`, XHTTP (H1/H2/H3), Mux/XUDP,
  VLESS-шифрование;
- VMess AEAD, Trojan, Shadowsocks 2022 и классические AEAD-методы
  (`aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`, `xchacha20-poly1305`);
- Hysteria 2 (QUIC, Salamander, port hopping), WireGuard;
- SOCKS5 и HTTP `CONNECT` outbound; Freedom, blackhole, DNS;
- входы SOCKS5, HTTP `CONNECT`, TUN (packet API / fd, userspace TCP/UDP),
  Linux TPROXY;
- маршрутизация Xray-правилами, `geosite`/`geoip`, балансировщики и
  `observatory`, DNS (DoT/DoH/DoQ, fake IP), горячая замена routing policy;
- uTLS-подобный ClientHello, фрагментация ClientHello, UDP-шум, port hopping.

Ключевые ограничения:

- парсер принимает только документированное подмножество Xray JSON
  (`docs/config-compatibility.md`) и отклоняет неподдерживаемые поля с
  JSON-путём;
- нет потоковых шифров Shadowsocks и `none`, legacy VMess, серверных
  прокси-протоколов; нет общих HTTP/2, QUIC и KCP-транспортов вне заявленных;
- нет серверной reverse-прокси, observatory command/API, regex `leastLoad`,
  полной семантики Xray DNS/policy/statistics/sniffing;
- проект до 1.0: API и поведение могут меняться.

## Структура

Workspace из 14 участников (13 крейтов + `fuzz`, подтверждено
`cargo metadata --no-deps`):

- `crates/xray-cli` — CLI `xray-rust` (`run`, `config check/example/contract`)
- `crates/xray-config` — парсер подмножества Xray JSON и geodata
- `crates/xray-core-rs` — жизненный цикл, входы, маршрутизация, DNS, TUN
- `crates/xray-ffi` — C ABI и встроенный Tokio runtime
- `crates/xray-proxy` — wire-форматы протоколов (VLESS, VMess, Trojan, SS,
  Hysteria 2, WireGuard, Mux и др.)
- `crates/xray-transport` — TCP, TLS, REALITY, DNS, ClientHello shaping
- `crates/xray-routing` — матчеры правил и оценка политики
- `crates/xray-tun` — ограниченные очереди пакетов и TUN
- `crates/xray-utls` — профили ClientHello uTLS
- `crates/xray-vless-encryption` — VLESS-шифрование
- `crates/xray-wireguard` — WireGuard с userspace TCP/UDP-стеком
- `crates/xray-runtime` — координация остановки
- `crates/xray-bench` — бенчмарк-харнесс
- `fuzz/` — цели cargo-fuzz
- `vendor/` — форки `h2`, `h3`, `h3-quinn`, `quinn`, `quinn-proto`, `smoltcp`,
  `gotatun` (и `tokio-rustls` для тестов); см. `docs/vendored-forks.md`
- `platform/android`, `platform/apple` — мобильные SDK и эталонные обёртки
- `tests/`, `scripts/`, `tools/`, `docs/`, `website/` — фикстуры, проверки,
  Go-оракулы, документация и сайт

## Команды

```sh
# форматирование и clippy
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- \
  -D warnings -W clippy::perf -W clippy::suspicious

# тесты
cargo test --workspace --exclude xray-rust-fuzz --all-targets --locked

# быстрый data-path тест
cargo test --locked -p xray-core-rs \
  --test runtime_data_path_tests \
  socks_client_reaches_echo_target_through_freedom_outbound

# CLI: сборка, пример, проверка, запуск
cargo build --locked -p xray-cli
target/debug/xray-rust config example vless-tls > client.json
target/debug/xray-rust config check --config client.json --json
target/debug/xray-rust run -config client.json

# credential-free smoke
cargo run --locked -p xray-cli -- run -config examples/freedom.json
```

Мобильные SDK: `scripts/check-mobile-toolchains.sh --apple|--android`,
`scripts/build-apple-xcframework.sh`, `scripts/build-android-adapter.sh`,
`scripts/fetch-geodata.sh` (подробности — `README.md`,
`docs/mobile-testing.md`).

## Документация

- `README.md` / `README.en.md` — описание форка и быстрый старт
- `AGENTS.md` — исходное правило апстрима: запись только в
  `aimalygin/xray-rust*`; для задач этого форка приоритет у указаний
  пользователя
- `docs/status.md` — статус, возможности, границы доказательств
- `docs/config-compatibility.md` — контракт конфигурации
- `docs/xray-core-differences.md` — отличия и пробелы совместимости
- `docs/xray-core-v26.11.9-migration.md` — миграция на эталон v26.11.9
- `docs/ffi.md` — C ABI
- `docs/architecture.md` — архитектура
- `docs/vendored-forks.md` — вендоренные форки и правила версий
- `docs/verification.md` — проверки и интероп
- `CHANGELOG.md`, `changelog.d/` — изменения

## Правила работы

- Не коммитить и не логировать секреты: UUID, ключи, short ID, адреса
  серверов, subscription URL, реальные конфиги. Фикстуры в `tests/fixtures/`
  синтетические; живые примеры копировать за пределы репозитория.
- Не обещать полную совместимость с Xray-core: сверяться с
  `docs/config-compatibility.md` и `docs/xray-core-differences.md`.
- Новые изменения и отчёты — по фактическим проверкам; тесты, которые не
  запускались, не называть пройденными.
- Сохранять копирайты, лицензию и уведомления апстрима; брендинг форка не
  отменяет обязательства MPL-2.0.
