# P2P Coursework — Sprint 1

## Requirements
- Windows 11, Python 3.12, Docker Desktop (WSL2 backend)

## Setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Tests
```powershell

python -m pytest -q
```
## Docker check
```powershell

docker info | Select-String "Server Version"
docker run --rm hello-world
```


## Что закрыто в спринте 1

| Критерий ТЗ | Статус |
|---|---|
| Заголовок кадра 24 байта, поля по ТЗ |  `HEADER_STRUCT = !BBH16sI` |
| `MAX_FRAME_PAYLOAD = 65536` |  константа + проверка в `encode_frame` |
| Проверка `payload_length` **до** выделения буфера |  в `_try_extract_one` проверка идёт сразу после распаковки заголовка, до любых операций с payload |
| 100 кадров переменной длины, склейка и разделение |  `test_one_hundred_frames_variable_length` |
| Частичный заголовок / частичный payload |  два отдельных теста |
| Неизвестный тип не ломает декодер |  `test_unknown_type_does_not_break_decoder` |
| Неверная версия отклоняется |  `test_unsupported_version_rejected` |
