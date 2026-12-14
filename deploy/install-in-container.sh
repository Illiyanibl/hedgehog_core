#!/usr/bin/env bash
# Ёжик ПРЯМО в готовый контейнер — процессом, БЕЗ docker внутри.
# (Режим «В контейнер»: у пользователя уже есть контейнер, порты он
# пробрасывает сам. Приложения соседними контейнерами тут недоступны —
# нет docker; это осознанное ограничение режима.)
#
# Запускается по SSH внутрь контейнера:
#   apt-get update && apt-get install -y git
#   git clone --depth 1 https://github.com/Illiyanibl/hedgehog_core /opt/hedgehog-src
#   bash /opt/hedgehog-src/deploy/install-in-container.sh
#
# Порты (Ёжик слушает их ВНУТРИ контейнера; наружу пробрасывает пользователь):
#   HEDGEHOG_WS_PORT (8765) HEDGEHOG_FILE_PORT (8767)
set -euo pipefail

WS_PORT="${HEDGEHOG_WS_PORT:-8765}"
FILE_PORT="${HEDGEHOG_FILE_PORT:-8767}"
DATA_DIR="${HEDGEHOG_DATA_DIR:-/opt/hedgehog-data}"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"   # корень клонированного репо

log(){ echo "[install] $*"; }

# --- прогресс установки (§install-progress) --------------------------------
# Пишем ход в файлы, чтобы клиент опрашивал установку даже после разрыва SSH.
# Каталог состояния задаёт loader через HEDGEHOG_INSTALL_STATE.
STATE="${HEDGEHOG_INSTALL_STATE:-}"
CURSTEP=""
mark(){ CURSTEP="$1"; [ -n "$STATE" ] && echo "STEP:$1:$2" >> "$STATE/progress" 2>/dev/null || true; }
on_err(){
  [ -n "$STATE" ] && { echo "STEP:${CURSTEP}:fail" >> "$STATE/progress" 2>/dev/null; echo fail > "$STATE/status" 2>/dev/null; }
  log "ошибка на шаге '${CURSTEP}'"
  return 0
}
trap on_err ERR

# 0) DNS (§install-dns) — в контейнере правим только хост-резолвер ------------
mark dns begin
log "DNS: 8.8.8.8, 8.8.4.4, 1.1.1.1"
for ns in 8.8.8.8 8.8.4.4 1.1.1.1; do
  grep -q "$ns" /etc/resolv.conf 2>/dev/null || echo "nameserver $ns" >> /etc/resolv.conf 2>/dev/null || true
done
if systemctl is-active systemd-resolved >/dev/null 2>&1; then
  mkdir -p /etc/systemd/resolved.conf.d
  printf '[Resolve]\nDNS=8.8.8.8 1.1.1.1 8.8.4.4\nFallbackDNS=8.8.4.4\n' \
    > /etc/systemd/resolved.conf.d/hedgehog.conf
  systemctl restart systemd-resolved >/dev/null 2>&1 || true
fi
mark dns ok

# 1) зависимости --------------------------------------------------------------
mark packages begin
export DEBIAN_FRONTEND=noninteractive
log "apt: python3, git, curl, openssl"
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip git curl ca-certificates openssl >/dev/null
mark packages ok

# 2) claude CLI ---------------------------------------------------------------
mark claude begin
if ! command -v claude >/dev/null 2>&1; then
  log "установка claude CLI"
  curl -fsSL https://claude.ai/install.sh | bash >/dev/null
  ln -sf "$HOME/.local/bin/claude" /usr/local/bin/claude 2>/dev/null || true
fi
mark claude ok

# 3) venv + зависимости Ёжика -------------------------------------------------
mark venv begin
log "venv + pip"
python3 -m venv "$SRC_DIR/.venv"
"$SRC_DIR/.venv/bin/pip" install -q -r "$SRC_DIR/requirements.txt"
mark venv ok

# 4) IP + токен ---------------------------------------------------------------
mkdir -p "$DATA_DIR"
PUBLIC_IP="${SERVER_IP:-$(curl -fsS https://api.ipify.org 2>/dev/null || true)}"
[ -n "$PUBLIC_IP" ] || PUBLIC_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
TOKEN="${HEDGEHOG_TOKEN:-$(openssl rand -hex 32)}"

mark hedgehog begin
# 5) supervisor-loop (respawn процесса) --------------------------------------
# Нет systemd в контейнере — держим Ёжика простым while-loop через nohup.
# При РЕСТАРТЕ контейнера процесс сам не поднимется (нет init) — это лечит
# шаг 5b (сторож-контейнер на хосте), если доступен docker-сокет хоста;
# иначе — добавь запуск run-loop.sh в entrypoint/CMD контейнера.
cat > "$SRC_DIR/run-loop.sh" <<EOF
#!/usr/bin/env bash
export HEDGEHOG_HOST=0.0.0.0
export HEDGEHOG_PORT=$WS_PORT
export HEDGEHOG_FILE_PORT=$FILE_PORT
export HEDGEHOG_DATA_DIR=$DATA_DIR
export HEDGEHOG_TOKEN=$TOKEN
export HEDGEHOG_TLS=1
cd "$SRC_DIR"
while true; do
  .venv/bin/python -m hedgehog.main >> "$DATA_DIR/hedgehog.log" 2>&1 || true
  sleep 3
done
EOF
chmod 700 "$SRC_DIR/run-loop.sh"   # D5: внутри Bearer-токен → не 755 (не читаем others); x-бит нужен (запуск напрямую ниже)

log "запуск Ёжика (WS=$WS_PORT FILE=$FILE_PORT)"
pkill -f "hedgehog.main" 2>/dev/null || true
pkill -f "run-loop.sh"   2>/dev/null || true
sleep 1
setsid nohup "$SRC_DIR/run-loop.sh" >/dev/null 2>&1 &
sleep 4
mark hedgehog ok

# 5b) автозапуск после рестарта контейнера/хоста (§container-autostart) -------
# Если в контейнере есть docker CLI и сокет хоста, ставим на ХОСТЕ сторож-
# контейнер hh-autostart-<имя> (--restart unless-stopped): раз в 60 с он
# проверяет, что целевой контейнер запущен и в нём жив run-loop.sh, иначе
# поднимает его через `docker exec -d`. Цель и путь передаются сторожу
# позиционными аргументами ($1/$2) — без подстановки в текст скрипта.
# Шаг НИКОГДА не валит установку: всё внутри вызывается под `|| true`.
AUTOSTART_WATCH_IMAGE="docker:cli"

# Скрипт сторожа (sh, выполняется на хосте в отдельном контейнере).
# $1 — имя целевого контейнера, $2 — SRC_DIR внутри него. Токен не печатает.
hh_watchdog_script(){
  cat <<'WATCH'
t="$1"; src="$2"
log(){ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [hh-autostart] $*"; }
log "старт: цель=$t run-loop=$src/run-loop.sh"
while true; do
  if [ "$(docker inspect -f '{{.State.Running}}' "$t" 2>/dev/null)" = "true" ]; then
    if ! docker exec "$t" sh -c 'grep -qs "run-loo[p]\.sh" /proc/[0-9]*/cmdline' >/dev/null 2>&1; then
      log "run-loop не найден — запускаю"
      if docker exec -d "$t" setsid "$src/run-loop.sh"; then log "запущен"; else log "ОШИБКА запуска"; fi
    fi
  fi
  sleep 60
done
WATCH
}

# Свой контейнер на хосте: hostname (= короткий id) или id из cgroup/mountinfo.
hh_self_container(){
  local c id
  for c in "$(hostname 2>/dev/null)" \
           "$(grep -oE '[0-9a-f]{64}' /proc/self/cgroup 2>/dev/null | head -n1)" \
           "$(grep -oE 'containers/[0-9a-f]{64}' /proc/self/mountinfo 2>/dev/null | head -n1 | cut -d/ -f2)"; do
    [ -n "$c" ] || continue
    id="$(docker inspect -f '{{.Id}}' "$c" 2>/dev/null)" || continue
    [ -n "$id" ] && { echo "$id"; return 0; }
  done
  return 1
}

# Полный argv `docker run` для сторожа (NUL-разделённый — для проверки/запуска).
hh_watchdog_argv(){ # $1 имя сторожа, $2 образ, $3 цель, $4 SRC_DIR
  printf '%s\0' docker run -d --name "$1" --restart unless-stopped \
    --log-opt max-size=1m --log-opt max-file=2 \
    -v /var/run/docker.sock:/var/run/docker.sock \
    --user 0:0 --entrypoint sh "$2" \
    -c "$(hh_watchdog_script)" hh-autostart "$3" "$4"
}

hh_setup_autostart(){
  local self name img wname a
  command -v docker >/dev/null 2>&1 || { AUTOSTART_WHY="нет docker CLI в контейнере"; return 1; }
  timeout 20 docker info >/dev/null 2>&1 || { AUTOSTART_WHY="недоступен docker-сокет хоста"; return 1; }
  self="$(hh_self_container)" || { AUTOSTART_WHY="не удалось определить свой контейнер на хосте"; return 1; }
  name="$(docker inspect -f '{{.Name}}' "$self" 2>/dev/null)"; name="${name#/}"
  [ -n "$name" ] || { AUTOSTART_WHY="не удалось получить имя своего контейнера"; return 1; }
  img="$(docker inspect -f '{{.Config.Image}}' "$self" 2>/dev/null)"
  if [ -n "$img" ] && timeout 60 docker run --rm --entrypoint sh "$img" -c 'command -v docker' >/dev/null 2>&1; then
    log "автозапуск: образ сторожа = образ контейнера ($img)"
  else
    img="$AUTOSTART_WATCH_IMAGE"
    log "автозапуск: скачиваю образ сторожа $img"
    timeout 180 docker pull -q "$img" >/dev/null 2>&1 || { AUTOSTART_WHY="не удалось скачать $img"; return 1; }
  fi
  wname="hh-autostart-$name"
  docker rm -f "$wname" >/dev/null 2>&1 || true
  local argv=()
  while IFS= read -r -d '' a; do argv+=("$a"); done < <(hh_watchdog_argv "$wname" "$img" "$name" "$SRC_DIR")
  "${argv[@]}" >/dev/null 2>&1 || { AUTOSTART_WHY="не удалось создать контейнер $wname"; return 1; }
  AUTOSTART_WATCH="$wname"
  return 0
}

mark autostart begin
AUTOSTART_WHY=""; AUTOSTART_WATCH=""
if hh_setup_autostart; then
  log "автозапуск: сторож $AUTOSTART_WATCH на хосте (логи: docker logs $AUTOSTART_WATCH; отключить: docker rm -f $AUTOSTART_WATCH)"
  mark autostart ok
else
  log "Автозапуск не настроен (${AUTOSTART_WHY:-причина неизвестна}): при рестарте контейнера запустите \`setsid nohup $SRC_DIR/run-loop.sh >/dev/null 2>&1 &\` или добавьте его в entrypoint/CMD контейнера"
  mark autostart skip
fi

# 6) ждём старт и считаем TLS-отпечаток ---------------------------------------
mark tls begin
FP=""
for _ in $(seq 1 30); do
  if [ -f "$DATA_DIR/tls/cert.pem" ]; then
    # cd в репо — иначе `import hedgehog` не найдётся (пакет в $SRC_DIR).
    FP="$(cd "$SRC_DIR" && HEDGEHOG_DATA_DIR="$DATA_DIR" .venv/bin/python -c \
          'from hedgehog import tls; from hedgehog.config import Config; print(tls.fingerprint(Config().tls_cert_file))' \
          2>/dev/null | tr -d '\r\n')"
    if [ -n "$FP" ]; then break; fi
  fi
  sleep 2
done
# D6: TLS здесь всегда включён (tls:true в CONNECT_JSON) — пустой отпечаток значит
# сервер не поднялся. НЕ рапортуем успех: клиент получил бы tls:true без пиннинга.
if [ -z "$FP" ]; then
  log "ОШИБКА: TLS-отпечаток не получен — сервер не поднялся? (см. $DATA_DIR/hedgehog.log)"
  mark tls fail
  [ -n "$STATE" ] && echo fail > "$STATE/status" 2>/dev/null || true
  exit 1
fi
mark tls ok

# 7) JSON коннекта ------------------------------------------------------------
CONNECT_JSON="{\"host\":\"$PUBLIC_IP\",\"ws_port\":$WS_PORT,\"file_port\":$FILE_PORT,\"token\":\"$TOKEN\",\"tls\":true,\"file_fingerprint\":\"$FP\"}"
# §install-progress: результат + финальный статус для опроса клиентом.
if [ -n "$STATE" ]; then
  printf '%s\n' "$CONNECT_JSON" > "$STATE/result.json" 2>/dev/null || true
  echo ok > "$STATE/status" 2>/dev/null || true
fi
echo "===HEDGEHOG_CONNECT_BEGIN==="
echo "$CONNECT_JSON"
echo "===HEDGEHOG_CONNECT_END==="
log "готово. Проброс портов $WS_PORT/$FILE_PORT наружу — на твоей стороне."
