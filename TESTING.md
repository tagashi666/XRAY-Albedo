# XRAY Albedo 0.13.0 · Android и iPhone

**Для повторной проверки используйте [коммит `26ff1e20`](https://github.com/tagashi666/XRAY-Albedo/tree/26ff1e207ced95bf5502a49c8efc023dd281ab48) и ABI 1.21.**
В Android-архиве сверьте `BUILD.txt` с SHA `26ff1e207ced95bf5502a49c8efc023dd281ab48`.
Для этой серии не используйте прежние сборки `6fc3c3bc` и `cc48442f`.

## Что скачать

| Платформа | Скачать | Первый шаг |
|---|---|---|
| Android 7.0+ | [APK и инструкция](https://github.com/tagashi666/XRAY-Albedo/actions/runs/52278419520/artifacts/18043028259) | Распакуйте ZIP и установите `XRAY-Albedo-Android.apk`. [Инструкция для Android](docs/testing-android.md) |
| iPhone с iOS 15+ | [Проект Xcode и исходники ядра](https://github.com/tagashi666/XRAY-Albedo/archive/26ff1e207ced95bf5502a49c8efc023dd281ab48.zip) | На Mac соберите и подпишите приложение по шагам ниже. |
| Стенд Android с ADB | [Android Lab](https://github.com/tagashi666/XRAY-Albedo/actions/runs/52278419520/artifacts/18043439223) | Только для [автоматизации на выделенном телефоне](docs/testing-device-matrix.md). Для ручной проверки достаточно первого архива. |

Для скачивания Android-архивов войдите в GitHub. Они доступны в [Artifacts запуска 52278419520](https://github.com/tagashi666/XRAY-Albedo/actions/runs/52278419520) до 27 января 2027 года. В этом запуске задание Android прошло. GitHub не выделил машину macOS, поэтому для iPhone здесь указаны исходники.

<details>
<summary>SHA-256 архивов GitHub Actions</summary>

```text
2550e808de3b001f22fd96dc1d398adb4b065b536d47979ae20114c73e76b8eb  XRAY-Albedo-Android.zip
478acd7011cd20264dc2f2e4ee06ae941455b4b93ba33921385507f8e61f932b  XRAY-Albedo-Android-Lab.zip
```

</details>

## iPhone

Если у вас сохранился **собственный Swift-мост** от прошлого прогона, используйте его с [инструкцией по сборке ядра и телеметрии](docs/testing-mobile-stress.md#подготовка). Для приложения из репозитория распакуйте ZIP на Mac с Xcode. В корне распакованного проекта выполните команды, заменив `TEAM_ID` и `BUNDLE_PREFIX` своими значениями.

```sh
bash scripts/prepare-iphone.sh --setup --configure TEAM_ID BUNDLE_PREFIX
open platform/apple/XrayClient/XrayClient.xcodeproj
```

В Xcode выберите схему XrayClient и физический iPhone. Приложение и расширение Packet Tunnel нужно подписать командой Apple Developer с доступом к Network Extensions. [Подробная инструкция для iPhone](docs/testing-iphone.md)

## Повторная проверка памяти

В обычном Android-архиве уже есть `android-smoke.jsonl` и `android-full.jsonl`. На Mac из корня исходников создайте два манифеста для iPhone.

```sh
REV=26ff1e207ced95bf5502a49c8efc023dd281ab48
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

Для сборки из исходников и запуска скриптов на точной ревизии выполните

```sh
git clone --branch testing/mobile https://github.com/tagashi666/XRAY-Albedo.git
cd XRAY-Albedo
git switch --detach 26ff1e207ced95bf5502a49c8efc023dd281ab48
git rev-parse HEAD
```

Сохраните отчёты по каждой платформе отдельно. Для одного и того же прогона укажите SHA приложения и скриптов, модель устройства, версию ОС, режим VPN и условия сети. Если нужна расширенная проверка, используйте [руководство по стенду](docs/testing-device-matrix.md).
