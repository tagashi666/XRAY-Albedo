# XRAY Albedo и Xray-core 26.12.22

Проверка клиентского ядра на Linux x86-64 под WSL2. Исходная версия Albedo
`1800bc0f` содержит тот же код ядра, что и мобильный комплект `26ff1e20`.
Эталон Go закреплён на `cb0b20ee851d7fd68a903756b0c6ae3cd6486349`.
Проверки используют временные файлы и локальные узлы. Они не требуют профилей
пользователя. Результаты для loopback не описывают работу на LTE или в iOS Network Extension.

## Что поддерживает клиент

| Область | Проверка | Границы |
|---|---|---|
| Исходящие соединения | VLESS, VMess AEAD, Trojan, Shadowsocks, Hysteria 2, MASQUE, WireGuard, HTTP, SOCKS, DNS, Freedom, blackhole, loopback | Наличие протокола не означает поддержку всех полей. Есть ограничения на цепочки, маски, `sendThrough`, `targetStrategy` и размеры пулов. |
| Входящие соединения | SOCKS/mixed, HTTP, TUN, dokodemo-door/tunnel | Серверные входы VLESS, VMess, Trojan, Shadowsocks, Hysteria, MASQUE и WireGuard отсутствуют. |
| Транспорты | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP H1/H2/H3, mKCP, XDrive, Hysteria, MASQUE | Проверки `local_xray_interop_tests` поднимают реальный Go-сервер. Хранилища и внешние службы заменены локальными стендами. |
| TLS, REALITY, Vision, Mux/XUDP | Передача байтов, параллельные потоки, смена сети, закрытие соединений | Ограниченный набор профилей TLS, клиентские пулы Mux ограничены по числу родителей. Отдельная проверка внешнего XHTTP требует собственного сервера. |
| DNS и FakeDNS | Локальный DNS-сервер, синтетические адреса, выбор резолвера | Синтетические адреса только IPv4. Обычная выдача AAAA для синтетического имени пустая. Время удержания соответствия адреса и имени отличается от Go. Отдельные кеши по серверам и исполнение Lua не поддержаны. |
| Routing, balancer и observatory | Условия правил, порядок, `random`, `roundRobin`, `leastPing`, `leastLoad`, обычные и пакетные пробы | Лимиты на правила, регулярные выражения и интервалы проб. Неподдерживаемое условие нельзя без предупреждения исключать из правила. |
| JSON, импорт ссылок и Protobuf | Два направления конвертации, источники конфигураций, режим совместимости, 8 вариантов импорта через FFI | Профиль с расширением Albedo `dns.fakeIp` нельзя без потерь записать в Protobuf Xray. Для переноса используйте явные `dnsServers`. |
| Управление и статистика | Обе CLI вызывают gRPC другой реализации. Проверяются обновления во время сессии, откат, конфликт порта, параллельные добавления | API Albedo требует loopback и доверенного хоста. Набор RPC ограничен, ReflectionService отсутствует. |

Детальные условия перечислены в [контракте конфигурации](config-compatibility.md)
и [руководстве по управлению](albedo-management.md).

## Сверка готовых конфигураций

В [проверке](../scripts/check-desktop-parity.py) каждый пример из
`tests/fixtures/*/config-verdicts.json` передаётся обеим CLI через stdin.
Копии исполняемых файлов помещаются в пустой временный каталог, поскольку
четыре случая фильтрации GeoIP ожидают отсутствие базы.

| Группа | Приняли обе | Отклонили обе | Известная разница парсера | Ограничение запуска Albedo |
|---|---:|---:|---:|---:|
| Balancer | 5 | 4 | 0 | 0 |
| Chrome parrot | 29 | 6 | 0 | 0 |
| Filter | 59 | 55 | 3 | 0 |
| Freedom | 16 | 9 | 3 | 0 |
| MASQUE | 70 | 55 | 9 | 3 |
| Mux | 11 | 0 | 0 | 0 |
| Reverse | 23 | 21 | 1 | 2 |
| Shadowsocks | 1 | 5 | 0 | 0 |
| Strict contract | 6 | 7 | 0 | 0 |
| TURN | 4 | 5 | 2 | 0 |
| XDrive | 106 | 113 | 5 | 4 |
| **Всего** | **330** | **280** | **23** | **9** |

В сумме 642 примера. В последних двух столбцах учитываются только заранее
описанные расхождения из полей `ours` и `core`. Для `core` проверяется
и причина отказа. Любой неожиданный результат завершает проверку с ошибкой.
Совпадение решения о приёме JSON само по себе не подтверждает одинаковую
маршрутизацию, доставку байтов или полную совместимость с сервером.

## Воспроизведение

Задайте `GOXR` как абсолютный путь к Xray-core 26.12.22 и
`XRAY_CORE_CHECKOUT` как путь к чистому дереву закреплённой версии.
Для живых тестов нужны локальные Go-зависимости и утилиты из
[сценария совместимости](../scripts/check-scheduled-pinned-interop.sh).

```sh
cargo build --locked --release -p xray-cli
RSXR="$(realpath "${CARGO_TARGET_DIR:-target}/release/xray-rust")"
export GOMAXPROCS=2 TOKIO_WORKER_THREADS=2
python3 scripts/check-desktop-parity.py "$GOXR" "$RSXR" --out verdicts.json
for suite in cli-oracle cli-sources cli-grpc cli-management albedo-management; do
  python3 "scripts/check-$suite.py" "$GOXR" "$RSXR" || exit 1
done
python3 scripts/check-albedo-load.py "$GOXR" "$RSXR" --output echo.json
python3 scripts/desktop_transfer.py "$GOXR" "$RSXR" --output transfer.json
for engine in "$RSXR" "$GOXR"; do
  python3 scripts/desktop_stress.py --server "$GOXR" --engine "$engine" \
    --output "$(basename "$engine").jsonl" --connections 100 500 1000 5000
done
python3 scripts/desktop_stress.py --server "$GOXR" --engine "$RSXR" \
  --output soak.jsonl --modes direct h3 grpc ws-mux --seconds 7200
python3 scripts/desktop_stress.py --server "$GOXR" --engine "$RSXR" \
  --output idle-h3.jsonl --modes h3 --connections 200 200 200 --idle-seconds 420
```

Используйте Python 3.11+, OpenSSL и Linux с procfs. Тест ёмкости поднимает
предел файловых дескрипторов текущего процесса при достаточном жёстком лимите.
Проверка потерь требует прав для создания нового сетевого пространства имён
и `iproute2`. Добавьте `--loss 5 --connections 24` к тесту ёмкости. При
невозможности изоляции тест останавливается до настройки `tc`. Потери
распространяются на все локальные пакеты внутри стенда, включая SOCKS.
Тайм-аут в таких условиях учитывается как пропущенная попытка. После снятия
потерь обязателен новый успешный обмен.

В настольном профиле пул XHTTP/3 сохраняет до 32 свободных соединений
на ядро в течение 300 секунд. Остальные после последнего запроса могут
использоваться повторно в течение пяти секунд. Таймер
срабатывает и при полном отсутствии новых запросов. Лимит относится
только к простаивающим соединениям. При агрегации пакетов UDP (GRO)
используется один буфер на полный агрегат вместо четырёх.
