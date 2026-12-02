# USERGUIDE — работа с P2P-сетью

Практическое руководство: как запустить сеть, отправить сообщение через
туннель, воспроизвести эксперимент и остановить всё.

## Требования

- Windows 11, Python 3.12 или 3.13
- Docker Desktop (WSL2 backend) — только для развёртывания N=12 в контейнерах

## Установка (один раз)

```powershell
cd C:\dev\p2p-coursework
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```
## Проверка:

```powershell
python -m pytest -q                # 93 passed
```
## ДЕМО

### Авто

```powershell
python scripts/demo.py
```
### Ручной режим

Терминал 1:
```powershell
python scripts/node_cli.py A --port 9001
```
Запишите NodeID из вывода — понадобится как <receiver_hex>.

Терминал 2:
```powershell
python scripts/node_cli.py B --port 9002 --join 127.0.0.1:9001
```

Терминал 3:
```powershell
python scripts/node_cli.py C --port 9003 --join 127.0.0.1:9001
```
Команды в консоли (например, в узле A):
```text
[A]> state
[A]> lookup <NodeID_B>
[A]> put
[A]> tunnel <NodeID_C>
[A]> send <tunnel_hex_из_вывода> hello!
```
В узле C принять:
```text
[C]> recv <tunnel_hex>
```
### Эксперимент на N=15

```powershell
python scripts/run_experiment.py `
    --n 15 --k 3 --scheme star `
    --lookups 30 --runs 1 `
    --output ./experiment_output
```
Результат в experiment_output/run_00/

### Cравнение четырёх bootstrap-схем

```powershell
# 4 схемы × 5 прогонов = 20 прогонов, ~14 минут
python scripts/run_all_schemes.py `
    --runs 5 --n 15 --k 3 --lookups 30 `
    --output ./experiment_output_n15

# сводная таблица + 4 графика
python scripts/build_report.py `
    --input ./experiment_output_n15 `
    --output ./experiment_output_n15/report

Get-Content experiment_output_n15\report\aggregate_table.md -Encoding utf8
```

### Docker, N=12

```powershell
# запустить Docker Desktop, дождаться "Engine running"
docker compose build
docker compose up -d
docker compose ps                # 12 контейнеров Up (healthy)

# NodeID всех узлов
1..12 | ForEach-Object {
    docker exec "p2p-node-{0:D2}" -f $_ python -m scripts.docker_probe --state-dir /data --port 9000
} | Out-File -Encoding utf8 docker_node_ids.json

# остановить и очистить
docker compose down              # сохраняет volume'ы
docker compose down -v           # удаляет volume'ы с identity
```

### Специфические проверки

#### Отказ хранителя (вручную, localhost)
```powershell
python scripts/run_experiment.py --n 12 --scheme star --lookups 30 --runs 1 --skip-failures
```
Проверка отказа хранителя встроена в run_experiment.py (сценарий _test_holder_failure).

#### Запуск отдельного узла (для отладки)
```powershell
python -m scripts.docker_node `
    --name debug-node --port 9100 --host 127.0.0.1 `
    --state-dir ./debug_state
```

### Тесты

```powershell
python -m pytest -q                        # все 93
python -m pytest tests/test_e2e.py -v      # только E2E
python -m pytest tests/test_integration_tunnel.py -v
```
## Ограничения

    N=15 рекомендован для эксперимента. При N=12 критерий 80% иногда не выполняется (2/20 прогонов).

    p95 рассчитывается только при ≥20 наблюдениях (правило раздела 15.3 ТЗ). p99 не используется.

    Holder/relay recovery имеют бимодальное распределение (~10 мс или ~2020 мс) из-за случайного порядка в shortlist; оба значения в пределах нормы.

    Docker-сценарий отказов не автоматизирован в этой версии; раздел 15.1 ТЗ не требует отдельного Docker-варианта.