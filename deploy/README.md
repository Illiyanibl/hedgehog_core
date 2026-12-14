# Развёртывание Ёжика (контейнер + деплой приложений)

Ёжик едет в контейнере на базе **Debian 12**. Образ собирается один раз в
GitHub Actions и публикуется в `ghcr.io/illiyanibl/hedgehog:latest` — на
сервере он **только скачивается** (`docker pull`), без сборки. Агент внутри
поднимает приложения (FastAPI, сайты) **соседними контейнерами** через
socket-proxy; наружу они торчат по `IP:port`, а при наличии домена — по
HTTPS через Caddy.

```
Хост
├─ firewall: WS/FILE (8765/8767) + 8000–8099 (приложения) + 80/443 (Caddy)
├─ [socket-proxy] ── whitelist ──▶ /var/run/docker.sock
├─ [hedgehog]  Debian 12, DOCKER_HOST=tcp://hedgehog-socket-proxy:2375
│              тома: hedgehog-data (/data), hedgehog-apps (/apps)
├─ [caddy]     :80/:443   on-demand TLS (простаивает без домена)
└─ [app-контейнеры]  создаёт агент:  -p 80XX:PORT  →  http://SERVER_IP:80XX
```

## Установка (обычно делает клиент по SSH)

```bash
apt-get update && apt-get install -y git
git clone --depth 1 https://github.com/Illiyanibl/hedgehog_core /opt/hedgehog
bash /opt/hedgehog/deploy/bootstrap.sh
```

`bootstrap.sh` идемпотентен и работает на любом docker (включая старый
`docker.io` 20.10, где нет compose): ставит Docker (если нет), открывает
firewall, **тянет готовый образ** (`docker pull`), поднимает три контейнера
обычным `docker run` (socket-proxy + hedgehog + caddy), генерит bearer-токен
и печатает JSON коннекта для клиента.

Переопределяется env-переменными:
`HEDGEHOG_WS_PORT`, `HEDGEHOG_FILE_PORT`, `CADDY_HTTP_PORT`, `CADDY_HTTPS_PORT`,
`HEDGEHOG_IMAGE` (напр. свой образ из форка).

> Требования к серверу: диск **20+ ГБ** (образ ~1 ГБ + место под образы
> приложений, которые поднимает агент), root-доступ, интернет.

## Как агент разворачивает приложение

Код кладётся в общий том `hedgehog-apps` (`/apps/<name>/`), приложение
поднимается отдельным контейнером с монтированием того же тома по имени:

```bash
docker run -d --name hh-app-<name> -p 8001:8000 \
  -v hedgehog-apps:/apps -w /apps/<name> \
  python:3.12-slim \
  sh -c "pip install -r requirements.txt && uvicorn app:app --host 0.0.0.0 --port 8000"
```

Доступно на `http://SERVER_IP:8001`. Рестарт Ёжика приложение не трогает.

## Образ

Собирается автоматически (`.github/workflows/docker-publish.yml`) при
изменении кода Ёжика / Dockerfile и пушится в
`ghcr.io/illiyanibl/hedgehog:latest` (пакет публичный — pull без логина).
Локально: `docker build -f deploy/Dockerfile -t hedgehog:local .`

## Безопасность

`POST=1` на socket-proxy даёт агенту create/build/exec — технически позволяет
создать контейнер с произвольным bind-mount и выйти на root хоста. Осознанный
компромисс ради «делать сайты»; сужение до собственного deploy-API —
следующий виток. Сокет смонтирован ro, whitelist ресурсов точечный.

## Режим «в контейнер» (`install-in-container.sh`)

Ёжик ставится **процессом** в уже существующий контейнер пользователя (без
systemd и без собственного docker): репо в `/opt/hedgehog-src`, процесс держит
`run-loop.sh` (while-loop, запущен через `setsid nohup`). Порты наружу
пробрасывает пользователь. `run-loop.sh` берёт лок (`flock` на
`<data>/run-loop.lock`, без flock — mkdir-лок с pid), поэтому второй экземпляр
(ручной запуск, сторож) сразу выходит.

### Автозапуск после рестарта контейнера/хоста

В контейнере нет init, его CMD (например, `sshd`) Ёжика не запускает. Поэтому
установщик (шаг `autostart`) пытается поставить **сторож-контейнер на хосте**:

- условия: в контейнере есть `docker` CLI; `DOCKER_HOST` не задан или
  `unix://…` (tcp / socket-proxy — пропуск); сокет смонтирован с хоста
  (источник берётся из `docker container inspect` своего контейнера);
  свой контейнер найден (id из `/proc/self/mountinfo` / `cgroup`, иначе
  `hostname` со сверкой `.Config.Hostname`);
- создаётся `hh-autostart-<имя контейнера>`: `--restart unless-stopped`,
  логи `max-size=1m`/`max-file=2`, `--network none --read-only --cap-drop ALL
  --security-opt no-new-privileges`; образ — образ самого контейнера, если в
  нём есть docker CLI, иначе `docker:27-cli`. После старта проверяется
  `docker exec <сторож> docker version`, при неудаче сторож удаляется;
- раз в 60 с: если цель запущена, в ней есть исполняемый `run-loop.sh` и
  процесс **точно** не найден — `docker exec -d -u 0 <цель> setsid …/run-loop.sh`,
  через 5 с перепроверка. Любая иная ошибка проверки — только строка в логе;
- переустановка сначала удаляет прежнего сторожа (до перезапуска run-loop).

Проверить: `docker logs hh-autostart-<имя>` (UTC-время, смены состояния цели).
Отключить: `docker rm -f hh-autostart-<имя>`.

Если условия не выполнены (нет docker, rootless/tcp `DOCKER_HOST`,
socket-proxy, сокет не с хоста) — в лог пишется `autostart: manual …` с
подсказкой: после рестарта запустите
`setsid nohup /opt/hedgehog-src/run-loop.sh >/dev/null 2>&1 &` или добавьте
это в entrypoint/CMD контейнера. Маркер шага в обоих случаях `ok` (контракт
прогресса — `begin|ok|fail`; автозапуск установку не валит). Формат
`HEDGEHOG_CONNECT` не меняется.

Требования к цели: она сама должна подниматься после ребута хоста —
restart-policy `unless-stopped`/`always` (установщик лишь предупреждает и
подсказывает `docker update --restart unless-stopped <имя>`); контейнер с
`--rm` удалится при остановке. Если контейнер **пересоздан** под тем же
именем, сторож продолжит следить за ним, но `run-loop.sh` в новом контейнере
не будет (если `/opt` не на томе) — в логе «нет исполняемого run-loop.sh»;
нужна переустановка.

**Безопасность:** сторож получает docker-сокет хоста — это root-эквивалент
на хосте; столько же уже имеет контейнер установки, раз в нём доступен сокет.
Сторож не читает и не печатает токен: он лишь запускает `run-loop.sh`
(токен внутри него, права `700`).
