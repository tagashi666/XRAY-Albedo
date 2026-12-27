# XRAY Albedo 0.13.0 на физических устройствах

Цель прогона — проверить один и тот же кандидат на Android и iPhone. Зафиксируйте ревизию, хеши приложений, модель, версию ОС, вид сети и время каждого прогона. Для пропущенного сценария запишите причину. Результаты симулятора, локального CLI и ручной проверки интерфейса учитывайте отдельно.

## 1. Подготовка стенда

Команды выполняются из корня репозитория в Bash на Linux или macOS. Для iPhone нужен Mac с Xcode. Потребуются Python 3.11+, OpenSSL с X25519, Go, Git и отдельная тестовая сеть. Используйте выделенные телефоны без личных профилей VPN. Задайте `LAN_IP` равным адресу сетевого интерфейса компьютера, доступному с телефона. Разрешите входящие TCP и UDP от тестовых устройств. Не открывайте стенд в интернет.

Соберите чистый Xray-core с метаданными VCS. Каталог для бинарника находится вне клона. В режиме `--albedo` параметр `--reference-sha256` добавляет проверку хеша к проверке Go. Архивная сборка без VCS-метки будет отклонена.

```bash
umask 077
export LAB="$(mktemp -d)"
export XRAY="$LAB/xray"
export LAN_IP=192.168.1.20  # замените на адрес стенда
git clone --depth 1 --branch v26.12.22 https://github.com/XTLS/Xray-core.git "$LAB/core"
test "$(git -C "$LAB/core" rev-parse HEAD)" = cb0b20ee851d7fd68a903756b0c6ae3cd6486349 || exit 1
CGO_ENABLED=0 GOWORK=off go -C "$LAB/core" build -mod=readonly -buildvcs=true -o "$XRAY" ./main
go version -m "$XRAY" | grep 'vcs\.'
mkdir "$LAB/results"
git rev-parse HEAD > "$LAB/results/candidate.txt"
shasum -a 256 "$XRAY" > "$LAB/results/reference.sha256"
python3 -B scripts/tests/test_albedo_device_profiles.py
```

Для каждой строки матрицы в первом терминале задайте **новый** идентификатор `RUN` и запустите сервер. Во втором используйте те же абсолютный путь `LAB` и `RUN`. Дождитесь сообщения `Fixture ready`. После выгрузки результата остановите сервер Ctrl+C. Через 1800 секунд он завершится сам и удалит временные ключи и профиль. Если времени мало, разделите прогон по сценариям или бэкендам и создайте новый стенд. Не сохраняйте `v07-probe.json`, `server.json`, закрытые ключи, файлы хранилищ и серверный лог в отчёте.

```bash
# Терминал 1. Задайте функцию один раз.
serve_device() {
  local script="$1"
  shift
  python3 -B "scripts/$script.py" --albedo --reference-binary "$XRAY" \
    --bind "$LAN_IP" --seconds 1800 --output "$LAB/$RUN" "$@"
}
RUN=android-base
serve_device run-v08-android-protocol-fixture --suite legacy-v010
```

Исторические названия обозначают набор сценариев. Флаг `--albedo` включает проверку v26.12.22 и плоские настройки VLESS в итоговых клиентских профилях. Без флага остаётся прежняя кампания v26.11.9.

## 2. Android

### Вручную

Включите USB-отладку, подтвердите подключение и задайте `ANDROID_SERIAL` из `adb devices -l`. Разблокируйте телефон и подтвердите системный запрос VPN при первом подключении каждой пары. Если на телефоне действует обязательный VPN или корпоративная политика, используйте отдельное тестовое устройство. Для проверки интерфейса на отдельной установке откройте приложение, импортируйте тестовый профиль, проверьте запуск, остановку, повторный запуск и отзыв разрешения VPN. Запишите наблюдения отдельно.

### Автоматизация

Артефакт **XRAY-Albedo-Android-Lab** содержит отладочные APK. Команды управления доступны другим приложениям на телефоне. Устанавливайте только на выделенный стенд, удалите после проверки. Основная пара использует суффикс `.albedo`, нагрузочная — `.v012trial`. Пользовательская сборка `.manual` блокирует команды автоматизации.

```bash
export ANDROID_SERIAL='серийный-номер-из-adb'
APK="$HOME/Downloads/XRAY-Albedo-Android-Lab"
for f in host-albedo probe-albedo host-v012trial probe-v012trial; do
  adb -s "$ANDROID_SERIAL" install -r "$APK/$f.apk" || exit 1
done
shasum -a 256 "$APK"/*.apk > "$LAB/results/android-apk.sha256"
```

Альтернативная сборка из исходников требует JDK 17, Android SDK 35, NDK 26.3.11579264 и окружения из [инструкции Android](../platform/android/README.md).

```bash
bash scripts/build-android-libs.sh
export XRAY_FFI_ANDROID_DIR="$PWD/target/mobile/android"
for suffix in .albedo .v012trial; do
  platform/android/gradlew -p platform/android -PdeviceGateApplicationIdSuffix="$suffix" \
    :devicehost:installDebug :deviceprobe:installDebug || exit 1
done
```

Терминал 2. Для первого прогона укажите `RUN=android-base`. Оба TUN-бэкенда выбраны по умолчанию. Флаг `--albedo` включает VPN только для UID Device Probe, в том числе при быстрой остановке. При необходимости запускайте по одному бэкенду через `--backend file-descriptor` или `--backend packet-pump`.

```bash
android_matrix() {
  python3 -B scripts/run-v09-android-device-matrix.py --albedo \
    --fixture "$LAB/$RUN/v07-probe.json" --work-dir "$LAB/results/$RUN" "$@"
}
RUN=android-base
android_matrix
```

Условие успеха — код выхода 0, `case-pass` для каждой ожидаемой пары и `matrix-pass` в `events.jsonl`. Для набора с импортами проверьте также `link-imports-complete` или `controls-complete`, если соответствующий список был задан. Разберите все `cleanup-warning`. Сохраните `device-logcat.log` для локального разбора.

## 3. iPhone

### Вручную

Подготовьте Mac и тестовый iPhone по [инструкции для iPhone](testing-iphone.md). Для сборки из исходников выполните `bash scripts/prepare-iphone.sh --setup`, для распакованного архива — `bash scripts/prepare-iphone.sh --prebuilt`. Настройте команду подписи, свой префикс Bundle ID, Packet Tunnel и Keychain Sharing. В Xcode выберите схему `XrayClient`, физический iPhone и Debug. Установите приложение вместе с расширением. При первом подключении подтвердите добавление VPN. Отдельно проверьте импорт, остановку, перезапуск, отзыв разрешения и повторное добавление VPN.

```bash
open platform/apple/XrayClient/XrayClient.xcodeproj
xcrun devicectl list devices
```

### Автоматизация

В терминале 1 запустите `RUN=ios-base`, затем `serve_device run-v08-apple-acceptance-fixture --suite legacy-v010`. В терминале 2 замените идентификаторы на реальные. Пробу активирует только Debug-сборка. Она считывает профиль из Documents и после завершения удаляет входной файл.

```bash
export UDID='идентификатор-из-devicectl'
export APP_ID='com.yourcompany.XrayClient'
ios_start() {
  xcrun devicectl device copy to --device "$UDID" --domain-type appDataContainer \
    --domain-identifier "$APP_ID" --source "$LAB/$RUN/v07-probe.json" \
    --destination Documents/v07-probe.json || return 1
  DEVICECTL_CHILD_XRAY_V07_DEVICE_PROBE=1 xcrun devicectl device process launch \
    --device "$UDID" --terminate-existing --console "$APP_ID" | tee "$LAB/results/$RUN.log"
}
ios_export() {
  xcrun devicectl device copy from --device "$UDID" --domain-type appDataContainer \
    --domain-identifier "$APP_ID" --source Documents/v07-result.json \
    --destination "$LAB/results/$RUN.json"
}
RUN=ios-base
ios_start
```

После события `complete` дождитесь удаления тестового VPN, закройте консоль Ctrl+C и выполните `ios_export` до следующего запуска. Проверьте время, протоколы и последнюю запись массива в JSON. Нужны `event=complete` и `result=passed`. При ошибке выгрузите неполный результат и сохраните причину. Не засчитывайте файл от предыдущего запуска.

## 4. Обязательные сценарии для сравнения

Используйте по отдельному `RUN` на платформу и набор. Аргументы в таблице передаются функции `serve_device`. Для Android скрипт всегда `run-v08-android-protocol-fixture`. Для iPhone используйте `run-v07-apple-protocol-fixture`, кроме первой строки с `run-v08-apple-acceptance-fixture`. Вторая команда — `android_matrix` либо `ios_start` и после завершения `ios_export`.

| Набор | Android | iPhone |
|---|---|---|
| 12 протоколов, включая REALITY, XHTTP H1/H2/H3, Hysteria2, WireGuard | `--suite legacy-v010` | `--suite legacy-v010` |
| Trojan, Shadowsocks 2022, VMess | `--suite v08 --protocol v08` | `--protocol v08` |
| SOCKS, HTTP, HTTPS, Shadowsocks AEAD | `--suite v09 --protocol v09` | `--protocol v09` |
| mKCP и MASQUE | `--suite v010 --protocol v010` | `--protocol v010` |
| Проверка импорта и отказов | `--suite v011 --protocol import-v011` | `--protocol import-v011` |
| Маршрутизация по первому пакету | `--suite v011 --protocol sniff-v011` | `--protocol sniff-v011` |
| WireGuard после простоя | `--suite v011 --protocol wireguard-idle` | `--protocol wireguard-idle --mode lock-wake` |

Проверяйте TCP, UDP, IPv4, IPv6 и DNS по домену. Для HTTP CONNECT ожидается отказ UDP. После закрытия активных потоков трафик должен восстановиться. На Android проверьте также быстрый старт и остановку. Для простоя WireGuard на Android передайте `android_matrix --wireguard-sources "$LAB/$RUN/wireguard-sources.jsonl"`. На iPhone после разблокировки оставьте приложение открытым на семь минут. После `ios_export` сравните время повторного рукопожатия и новый адрес источника на сервере. Часы телефона и стенда должны быть синхронизированы.

```bash
SINCE=$(python3 -c 'import json,sys; print(next(e["time"] for e in json.load(open(sys.argv[1])) if e["event"]=="idle-start"))' "$LAB/results/$RUN.json")
python3 scripts/check-v011-wireguard-restart.py "$LAB/$RUN/wireguard-sources.jsonl" "$SINCE"
```

Для сна и пробуждения на Android отдельно запустите `android_matrix --lock-wake` на тестовом телефоне, который можно разблокировать без ввода PIN. На iPhone добавьте серверу `--mode lock-wake` и следуйте подсказкам приложения. Для смены Wi-Fi → мобильная сеть → Wi-Fi нужен контролируемый стенд, доступный через обе сети. Обычный локальный адрес не подойдёт. Используйте отдельный запуск XHTTP H3 с `--suite xhttp-h3-v010` из соответствующего Android- или Apple-скрипта v08. На Android по USB выполните `android_matrix --network-change`, на iPhone добавьте серверу `--mode transitions` и вручную переключайте сеть по подсказкам. Зафиксируйте восстановление трафика.

### Нагрузка TUN

Для каждого телефона запустите отдельный сервер. Имена `v012` сохранены, поскольку их используют команды и файлы обоих приложений.

```bash
# Терминал 1
RUN=android-tun
serve_device run-v012-tun-fixture --mode resources

# Терминал 2
RUN=android-tun
python3 -B scripts/run-v012-android-trials.py --fixture "$LAB/$RUN/v07-probe.json" \
  --output "$LAB/results/$RUN"
python3 -B scripts/summarize-v012-tun-trial.py "$LAB/results/$RUN"/*.txt \
  > "$LAB/results/$RUN-summary.json"
```

Сохраните пары TXT и CSV. Полный набор включает два бэкенда и четыре комбинации MTU и числа рабочих потоков. Для отдельных повторов используйте `--setting 1500-6` и `--backend file-descriptor` с новым каталогом результата.

На iPhone запустите тот же сервер с новым `RUN=ios-tun-1500-6`. Во втором терминале выполните команды ниже. Повторите для `4000-2`, `1500-2`, `4000-6`, меняя и идентификатор запуска, и значение параметра.

```bash
RUN=ios-tun-1500-6
DEVICECTL_CHILD_XRAY_V012_TRIAL=1500-6 ios_start
# После complete и закрытия консоли
ios_export
python3 -B scripts/summarize-v012-tun-trial.py "$LAB/results/$RUN.log" \
  > "$LAB/results/$RUN-summary.json"
```

### Длительная кампания Apple

Отдельный сценарий XCTest требует настроенного тестового VPN, доступного HTTPS-ресурса и выделенного UDP-сервера. Задайте `PROBE_IP` и `PROBE_URL` для разрешённого стенда. Подробные требования к маршруту, системным разрешениям, ручным переходам и Instruments приведены в [mobile-testing.md](mobile-testing.md).

```bash
# На хосте тестового UDP-сервера
python3 scripts/run-apple-device-probe-server.py --bind-host "$PROBE_IP" --port 53053
# На Mac
python3 scripts/run-apple-device-campaign.py --device-id "$UDID" \
  --campaign-id albedo-rehearsal --campaign-dir "$LAB/results/apple-rehearsal" \
  --http-url "$PROBE_URL" --udp-host "$PROBE_IP" --udp-port 53053 \
  --rehearsal --duration-seconds 30
```

Для формальной шестичасовой проверки нужен чистый рабочий каталог. Уберите `--rehearsal --duration-seconds 30`, смените идентификатор и каталог, записывайте переходы через `scripts/mark-apple-device-transition.py`. При использовании сборки из готового архива укажите `--skip-xcframework-build`, чтобы XCTest использовал подготовленный фреймворк. Сохраните `apple-run.json`, `apple-device-samples.json` и `transition-timeline.jsonl`. Трассы и отчёты Xcode оставьте в закрытом хранилище.

## 5. Завершение

Остановите сервер и VPN, проверьте отсутствие тестового подключения и восстановление Wi-Fi. Удалите лабораторные приложения с телефона после выгрузки. Сравнивайте прогоны только при одинаковых сценариях и условиях сети. В общий отчёт перенесите ревизию, версии, длительность, число успешных и пропущенных сценариев, ошибки, задержки и память. Перед передачей файлов проверьте журналы на идентификаторы телефонов, адреса, QR-коды, ссылки импорта и секреты. Не публикуйте весь каталог `LAB`.
