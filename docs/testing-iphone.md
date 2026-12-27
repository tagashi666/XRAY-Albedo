# Проверка XRAY Albedo на iPhone

Для установки понадобятся Mac с полным Xcode и поддержкой версии iOS вашего телефона, iPhone с iOS 15 или новее и доступ к команде Apple Developer с правом подписывать Network Extension. В CI используется Xcode 16.4. Для проверки трафика нужен рабочий профиль VLESS или конфигурация Xray JSON, которую вам разрешено использовать.

## 1. Подготовьте проект

**Готовый архив**. Распакуйте `XRAY-Albedo-iPhone.zip` на Mac. Это проект Xcode с собранным ядром для физического устройства. Установку приложения и подпись выполнит Xcode. Откройте Terminal в папке, где лежат `scripts`, `platform` и `target`. Замените TEAM_ID на 10 символов вашей команды, а BUNDLE_PREFIX на собственный уникальный префикс вида `com.company.lab`.

```bash
bash scripts/prepare-iphone.sh --prebuilt --configure TEAM_ID BUNDLE_PREFIX
open platform/apple/XrayClient/XrayClient.xcodeproj
```

Скрипт сверяет архитектуру и заголовки ядра, а также SHA-256 файлов `geoip.dat` и `geosite.dat`. В этом режиме подготовка работает без сети, Git, Rust и CMake. Для повторной проверки используйте `bash scripts/prepare-iphone.sh --prebuilt --check`.

**Сборка из клона репозитория**. Вместо предыдущих команд установите [rustup](https://rustup.rs/) и CMake, затем в корне клона выполните следующее.

```bash
bash scripts/prepare-iphone.sh --setup --configure TEAM_ID BUNDLE_PREFIX
open platform/apple/XrayClient/XrayClient.xcodeproj
```

Первый запуск требует сети. Скрипт использует закреплённый Rust, добавляет `aarch64-apple-ios` и rustfmt, при необходимости устанавливает bindgen-cli 0.72.1 в `target/mobile/iphone-tools`, собирает релизное ядро и скачивает проверенные геоданные. После изменения Rust повторите `bash scripts/prepare-iphone.sh`. Для проверки инструментов без сборки используйте `--check`.

Оба варианта используют `target/mobile/apple/XrayRust.xcframework`. Для этого пути достаточно одной архитектуры arm64 и SDK iPhoneOS. Для симулятора, macOS, tvOS и тестов SwiftPM используйте [полную сборку](../platform/apple/README.md). Скрипт для iPhone не заменяет полную сборку.

## 2. Проверьте подпись и установите приложение

1. При первом запуске откройте Xcode, установите компоненты iOS и добавьте Apple Account в настройках Xcode. Подключите разблокированный iPhone к Mac и подтвердите доверие. На iOS 16 и новее включите [режим разработчика](https://developer.apple.com/documentation/xcode/enabling-developer-mode-on-a-device/) после сопряжения, перезапустите устройство и подтвердите включение.
2. В проекте выберите по очереди цели **XrayClient** и **Tunnel**. В **Signing & Capabilities** проверьте автоматическую подпись, одинаковую команду и разные идентификаторы. Для префикса `com.company.lab` это `com.company.lab.XrayClient` и `com.company.lab.XrayClient.Tunnel`.
3. Обе цели запрашивают **Network Extensions → Packet Tunnel** и одну группу **Keychain Sharing** — `$(AppIdentifierPrefix)org.xrayrust.apple.shared`. Если Xcode не может создать профили, попросите администратора команды проверить права, App ID обеих целей и регистрацию устройства. Список [доступных возможностей iOS](https://developer.apple.com/help/account/reference/supported-capabilities-ios) зависит от программы разработчика. Сохраните обе возможности при исправлении подписи.
4. Выберите схему **XrayClient**, укажите физический iPhone и нажмите **⌘R**. Ожидается запуск экрана **Xray** с разделом **Connection**.

Флаг `--configure` создаёт только локальный `platform/apple/XrayClient/Config/Local.xcconfig`, исключённый из Git. Повторный запуск с этим флагом остановится, если файл уже существует. В этом случае уберите флаг с двумя аргументами или исправьте локальные значения `DEVELOPMENT_TEAM` и `XRAY_BUNDLE_ID_PREFIX` вручную. Не пересылайте настроенную папку проекта целиком.

## 3. Проверьте работу туннеля

1. На Wi-Fi откройте в Safari согласованный с командой контрольный адрес. Запомните результат до запуска VPN.
2. В приложении вставьте рабочую ссылку через **Paste VLESS URL** или введите JSON в редактор конфигурации. Старую ссылку импортируйте заново — актуальный VLESS хранит `address`, `port`, `id` и `encryption` прямо в `settings`. Проверьте, что **Provider Bundle ID** совпадает с идентификатором **Tunnel**, и нажмите **Save**.
3. Нажмите **Connect**, разрешите добавление VPN и дождитесь **Connected**. Откройте контрольный адрес повторно. Проверьте ожидаемый маршрут по правилам профиля. Нажмите **Refresh** и проверьте изменение **Inbound** и **Outbound**.
4. Переключитесь с Wi-Fi на мобильную сеть, затем обратно. После каждого перехода откройте новую страницу. Отметьте разрывы и время восстановления. Заблокируйте и разблокируйте экран, повторите проверку.
5. Нажмите **Disconnect**. Проверьте отключение VPN и возврат исходного маршрута. Повторите подключение и отключение.

В отчёте укажите версию сборки или SHA, модель устройства, версии iOS и Xcode, тип сети, шаг сбоя, ожидаемый и наблюдаемый результаты. Скройте адреса, UUID, ключи, Team ID и идентификаторы устройства. Не прикладывайте профиль, ссылки, сертификаты и неочищенные логи.

## Если запуск остановился

- **Missing XrayRust.xcframework** — распакуйте архив целиком или соберите ядро из полного клона. Сохраните относительные пути из архива.
- **Missing or invalid geoip.dat / geosite.dat** — выполните `bash scripts/fetch-geodata.sh` при доступе к сети и повторите проверку. Результат должен лежать в `platform/apple/XrayClient/dat/`.
- **SDK iphoneos не найден** — проверьте `xcode-select -p` и выберите полный Xcode в Settings → Locations → Command Line Tools.
- **Ошибка VPN сразу после разрешения** — проверьте идентификатор провайдера, обе подписи и общую группу Keychain. Сообщите первый текст ошибки из Xcode после удаления личных данных.
