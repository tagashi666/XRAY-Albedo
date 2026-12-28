# XRAY Albedo 0.13.0 · Android и iPhone

**Для повторной проверки используйте [коммит `26ff1e20`](https://github.com/tagashi666/XRAY-Albedo/tree/26ff1e207ced95bf5502a49c8efc023dd281ab48) и ABI 1.21.**
Убедитесь, что в `BUILD.txt` указан `26ff1e207ced95bf5502a49c8efc023dd281ab48`.
Сборки `6fc3c3bc` и `cc48442f` относятся к исходному замеру.

## Что скачать

[Исходники обоих клиентов и ядра одним ZIP](https://github.com/tagashi666/XRAY-Albedo/archive/26ff1e207ced95bf5502a49c8efc023dd281ab48.zip) · [Мобильные сборки GitHub Actions](https://github.com/tagashi666/XRAY-Albedo/actions/runs/52278419520)

В ZIP исходников есть проект Xcode, код Android, скрипты и тесты. Собранные комплекты публикуются по мере завершения заданий GitHub Actions. Для скачивания этих комплектов войдите в GitHub, откройте **Artifacts** выбранного запуска и распакуйте нужный ZIP целиком. GitHub хранит сборки 30 дней.

| Комплект | Скачать ZIP | С чего начать |
|---|---|---|
| Android | [APK и инструкции](https://github.com/tagashi666/XRAY-Albedo/actions/runs/52278419520/artifacts/18043028259) | Установить `XRAY-Albedo-Android.apk` |
| iPhone | [Проект и исходники ядра](https://github.com/tagashi666/XRAY-Albedo/archive/26ff1e207ced95bf5502a49c8efc023dd281ab48.zip) | На Mac [собрать и подписать](docs/testing-iphone.md) |
| Android Lab | [Стенд с ADB](https://github.com/tagashi666/XRAY-Albedo/actions/runs/52278419520/artifacts/18043439223) | Использовать только на выделенном устройстве |

<details>
<summary>SHA-256 архивов GitHub Actions</summary>

```text
2550e808de3b001f22fd96dc1d398adb4b065b536d47979ae20114c73e76b8eb  XRAY-Albedo-Android.zip
478acd7011cd20264dc2f2e4ee06ae941455b4b93ba33921385507f8e61f932b  XRAY-Albedo-Android-Lab.zip
```

</details>

## Что проверить

Манифесты испытаний входят в комплекты Actions. Если вы скачали исходники, создайте их по [инструкции по стресс-тестам](docs/testing-mobile-stress.md#набор-испытаний).
Сначала используйте `ios-smoke.jsonl` или `android-smoke.jsonl` с 11 запусками.
Для полного сравнения используйте `ios-full.jsonl` или `android-full.jsonl` с 170 запусками.
Для сопоставимости с исходной серией на iPhone сохраните тот же генератор нагрузки, ретранслятор и Swift-мост. В комплекте есть [сборщик событий](tests/mobile/PacketTunnelTrace.swift) и [анализатор](scripts/mobile_stress.py).

Для ручной проверки на телефоне пройдите шаги ниже. Лабораторные APK предназначены только для [выделенного стенда с ADB](docs/testing-device-matrix.md).

## Подготовить профиль

Получите у владельца стенда по закрытому каналу **действующую тестовую
ссылку VLESS** и способ проверить выход через сервер. Подойдёт проверенная
ссылка одного профиля для последовательных тестов на обоих устройствах.
Тестовые строки и адреса из исходников для выхода в интернет не подходят.

| Телефон | Артефакт в GitHub Actions | Первый запуск |
|---|---|---|
| Android 7.0+ | **XRAY-Albedo-Android** | Установите `XRAY-Albedo-Android.apk`, откройте XRAY Albedo, сохраните ссылку. [Инструкция для Android](docs/testing-android.md) |
| iPhone с iOS 15+ | **XRAY-Albedo-iPhone** | На Mac для исходников выполните `bash scripts/prepare-iphone.sh --setup --configure TEAM_ID BUNDLE_PREFIX`. В готовом комплекте из Actions используйте `--prebuilt` вместо `--setup`. Откройте Xcode, выберите XrayClient и физический iPhone. [Подпись и запуск](docs/testing-iphone.md) |

Готовый комплект iPhone появится в Actions после успешной сборки. Приложение и
расширение Packet Tunnel нужно подписать в Xcode с доступом к Network
Extensions. **Одного iPhone без подписанной сборки недостаточно.** При
отсутствии у тестера Mac и команды Apple Developer владелец приложения
сначала подготавливает подписанную сборку для этого устройства или TestFlight.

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
