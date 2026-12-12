# honeylab — умный SSH-honeypot с ML-анализом поведения атакующих

SSH-ловушка Cowrie с конвейером данных в PostgreSQL, кластеризацией сессий (TF-IDF и эмбеддинги, HDBSCAN и K-Means), разметкой MITRE ATT&CK, LLM-ответами на незнакомые Cowrie команды и A/B-экспериментом, удерживает ли LLM атакующих дольше.

```
атакующий ──SSH:22──▶ Cowrie ◀──незнакомая команда / ответ──▶ LLM-сервис
                        │ JSON-логи
                        ▼
                     worker (каждые 10 мин) ──▶ PostgreSQL ──▶ ML-анализ ──▶ ATT&CK ──▶ дашборд
```

## Быстрый старт

```bash
docker compose up -d --build
```

Больше ничего не нужно: служба `init` при первом запуске сама создаёт пароль базы, пароль карантина и соль анонимизации. `.env` необязателен — он нужен, чтобы включить LLM и Telegram (`cp .env.example .env`).

На боевом VPS сначала подготовьте сервер (перенос админского SSH на 52222, вход только по ключу, Docker, ufw):

```bash
sudo ADMIN_SSH_PORT=52222 bash deploy/setup_vps.sh
docker compose up -d --build
bash deploy/check_isolation.sh      # все строки должны быть [OK]
bash deploy/show_secrets.sh         # сохраните секреты в менеджер паролей
```

Дашборд: `ssh -p 52222 -L 8501:127.0.0.1:8501 root@<адрес>`, затем http://localhost:8501.

| Переменная `.env` | Назначение |
|---|---|
| `AB_MODE` | `off` — без LLM, `ab` — эксперимент 50/50, `all` — LLM для всех (демонстрация) |
| `LLM_PROVIDER`, `ANTHROPIC_API_KEY`, `LLM_MODEL` | `anthropic` или `ollama` (`docker compose --profile ollama up -d`) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | уведомление, если Cowrie не пишет логи > 6 ч |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | GeoLite2; без них — DB-IP Lite |
| `VT_API_KEY` | проверка SHA-256 загруженных файлов на VirusTotal |

## Анализ

```bash
docker compose --profile analysis build analysis
docker compose run --rm analysis analyze           # ATT&CK + кластеры + A/B
docker compose run --rm analysis label sample      # 100 сессий для ручной разметки
docker compose run --rm analysis label merge
docker compose run --rm analysis label evaluate    # Cohen's kappa, precision, recall
docker compose run --rm analysis results           # results/RESULTS.md
docker compose run --rm analysis export            # data/dataset: анонимный CSV + Parquet
```

## Локально на синтетических данных (Windows)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu
.venv\Scripts\python -m pip install -r requirements.txt
$env:DATABASE_URL = "sqlite:///demo.db"
.venv\Scripts\python -m honeylab synth
.venv\Scripts\python -m honeylab ingest --logs data/synthetic
.venv\Scripts\python -m honeylab analyze
.venv\Scripts\python -m streamlit run dashboard/app.py
.venv\Scripts\python -m pytest
```

Синтетические данные помечены (`sensor = synthetic-demo`, поле `synthetic` в датасете, плашка на дашборде) и **не являются результатами исследования**.

## Структура

| Путь | Содержимое |
|---|---|
| `cowrie/` | образ ловушки, легенда (`etc/`, `fakefs/`), плагин A/B и LLM (`plugin/honeylab.py`) |
| `honeylab/` | конвейер (`ingest`, `normalize`, `geo`, `db`), ML (`features`, `cluster`), ATT&CK (`attack`, `labeling`, `data/rules.yaml`), LLM-сервис (`llm/`), статистика (`abtest`), выгрузка (`export`, `report`) |
| `dashboard/` | дашборд Streamlit |
| `notebooks/` | ноутбуки: кластеризация, ATT&CK, A/B-тест |
| `deploy/` | подготовка сервера, файрвол, секреты, проверка изоляции, бэкап, удаление |
| `tests/` | автотесты (`python -m pytest`) |
| `docs/` | документация проекта |

## Документация

| Файл | О чём |
|---|---|
| [`docs/TZ_COMPLIANCE.md`](docs/TZ_COMPLIANCE.md) | каждое требование ТЗ: где и как реализовано |
| [`docs/SUMMARY.md`](docs/SUMMARY.md) | сводка по проекту за срок ТЗ: календарный план, контрольные точки, статус |
| [`docs/RESULTS_SYNTHETIC.md`](docs/RESULTS_SYNTHETIC.md) | прогон всего конвейера на синтетике (проверка, не результаты) |
| [`docs/DATASET.md`](docs/DATASET.md) | поля анонимизированного датасета |
| [`docs/SECURITY_CHECKLIST.md`](docs/SECURITY_CHECKLIST.md) | чек-лист безопасности и этики для руководителя |
| [`docs/LABELING_GUIDE.md`](docs/LABELING_GUIDE.md) | правила ручной разметки ATT&CK |
| [`docs/REPORT.docx`](docs/REPORT.docx) | отчёт |
| [`docs/PRESENTATION.md`](docs/PRESENTATION.md) | сценарий презентации и демонстрации |
| [`docs/TZ.pdf`](docs/TZ.pdf) | техническое задание |

## Воспроизводимость и безопасность

- Все версии закреплены в `requirements*.txt`, `SEED = 42` (`honeylab/__init__.py`).
- Секреты — только в `.env` (в `.gitignore`) или в томе Docker `secrets`; в репозитории их нет.
- Исходящий трафик из сети ловушки заблокирован службой `firewall`; загруженные файлы — в AES-архивах и не запускаются; IP в датасете заменены HMAC-псевдонимами.
- После защиты: `bash deploy/teardown.sh` и удаление VPS.
