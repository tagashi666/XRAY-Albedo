# XRAY Albedo 0.13.0 · Android и iPhone

Войдите в GitHub и откройте [Mobile device kits для ветки main](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/mobile-testing.yml?query=branch%3Amain).
Выберите запуск для нужного коммита, затем **Artifacts**. В каждом архиве
сверьте `BUILD.txt` с полным SHA запуска и проверьте `SHA256SUMS`.
Для сравнения телефонов используйте один коммит. ABI 1.21.

## Что скачать

| Платформа | Скачать | Первый шаг |
|---|---|---|
| Android 7.0+ | `XRAY-Albedo-Android` | Распакуйте ZIP и установите `XRAY-Albedo-Android.apk`. [Инструкция для Android](docs/testing-android.md) |
| iPhone с iOS 15+ | `XRAY-Albedo-iPhone` | На Mac откройте [инструкцию для готового архива](docs/testing-iphone.md). Используйте `--prebuilt` и свою подпись. |
| Стенд Android с ADB | `XRAY-Albedo-Android-Lab` | Только для [автоматизации на выделенном телефоне](docs/testing-device-matrix.md). Для ручной проверки достаточно первого архива. |

Архивы хранятся 30 дней. Если сборка для iPhone ещё идёт, можно
собрать проект из [того же коммита](#как-зафиксировать-версию) на Mac.

## iPhone

Если у вас сохранился **собственный Swift-мост** от прошлого прогона, используйте его с [инструкцией по сборке ядра и телеметрии](docs/testing-mobile-stress.md#подготовка). Для сборки приложения из исходников в корне клона выполните команды, заменив `TEAM_ID` и `BUNDLE_PREFIX` своими значениями.

```sh
bash scripts/prepare-iphone.sh --setup --configure TEAM_ID BUNDLE_PREFIX
open platform/apple/XrayClient/XrayClient.xcodeproj
```

В Xcode выберите схему XrayClient и физический iPhone. Приложение и расширение Packet Tunnel нужно подписать командой Apple Developer с доступом к Network Extensions. [Подробная инструкция для iPhone](docs/testing-iphone.md)

## Повторная проверка памяти

В обоих ручных комплектах уже есть манифесты `*-smoke.jsonl` и `*-full.jsonl`.
При сборке из исходников создайте манифесты для iPhone в корне клона.

```sh
REV=$(git rev-parse HEAD)
python3 scripts/mobile_stress.py --commit "$REV" --manifest ios-smoke.jsonl --smoke
python3 scripts/mobile_stress.py --commit "$REV" --manifest ios-full.jsonl
```

Сначала пройдите 11 быстрых запусков, затем полную серию из 170. Для сопоставимости с исходной серией на iPhone сохраните тот же генератор нагрузки, ретранслятор и Swift-мост. [Порядок испытаний и формат отчёта](docs/testing-mobile-stress.md) · [Сборщик событий](tests/mobile/PacketTunnelTrace.swift) · [Анализатор](scripts/mobile_stress.py)

## Подготовить профиль

Получите у владельца стенда по закрытому каналу **действующую тестовую
ссылку VLESS** и способ проверить выход через сервер. Подойдёт проверенная
ссылка одного профиля для последовательных тестов на обоих устройствах.
Тестовые строки и адреса из исходников для выхода в интернет не подходят.

## Прогнать тесты

- Выделите для проверки телефон, где можно временно сменить VPN. Во время
  работы туннеля трафик других приложений тоже может уйти на тестовый сервер.
- Откройте [бланк с 12 действиями и ожидаемыми результатами](docs/mobile-report.md).
  На Android выполните его отдельно для **FileDescriptor** и **PacketPump**.
  На iPhone пройдите его для **Packet Tunnel**. На каждом устройстве
  проверьте реальный выход через сервер. Одного значка VPN недостаточно.
- Отправьте владельцу теста три заполненных отчёта. Для каждого сбоя укажите
  шаг, время, число повторений и способ восстановления. Отметьте пропуски.
  Не присылайте конфигурации, ключи, данные подписи и полные системные логи.

## Как зафиксировать версию

Укажите путь к распакованному `BUILD.txt` вместо `/path/to/kit/BUILD.txt`.
Если архива нет, подставьте полный SHA из запуска GitHub Actions в команду
`git switch --detach`.

```sh
git clone --branch main https://github.com/tagashi666/XRAY-Albedo.git
cd XRAY-Albedo
git switch --detach "$(cat /path/to/kit/BUILD.txt)"
git rev-parse HEAD
```

Сохраните отчёты по каждой платформе отдельно. Для одного и того же прогона укажите SHA приложения и скриптов, модель устройства, версию ОС, режим VPN и условия сети. Если нужна расширенная проверка, используйте [руководство по стенду](docs/testing-device-matrix.md).
