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

# --- автозапуск после рестарта контейнера/хоста (§container-autostart) -------
# В контейнере нет init — при его рестарте run-loop.sh сам не поднимется. Если
# есть docker CLI и unix-сокет хоста, ставим на ХОСТЕ сторож-контейнер
# hh-autostart-<имя> (--restart unless-stopped): раз в 60 с он проверяет, что
# цель запущена и в ней жив run-loop.sh, иначе поднимает его `docker exec -d`.
# Цель и путь передаются сторожу позиционными аргументами ($1/$2) — без
# подстановки в текст скрипта. Функции вызываются только в if/|| — ни set -e,
# ни ERR-trap их не задевают: шаг НИКОГДА не валит установку.
# TODO(digest): запинить docker:27-cli@sha256:… (дайджест нужно снять с сети).
AUTOSTART_WATCH_IMAGE="docker:27-cli"

# Скрипт сторожа (POSIX sh, крутится на хосте в отдельном контейнере).
# $1 — имя целевого контейнера, $2 — SRC_DIR внутри него. Токен не печатает.
hh_watchdog_script(){
  cat <<'WATCH'
t="$1"; src="$2"; rl="$src/run-loop.sh"
log(){ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [hh-autostart] $*"; }
# Шаблон поиска: путь как регэксп, последний символ в [] — чтобы не совпасть
# с командной строкой самой проверки (там шаблон записан буквально).
pre="${rl%?}"; last="${rl#"$pre"}"
pat="$(printf '%s' "$pre" | sed 's/[][\.*^$]/\\&/g')[$last]"
# Проверка внутри цели. Коды: 0 — run-loop жив, 42 — точно нет процесса,
# 43 — нет исполняемого run-loop.sh, 44 — нет grep; прочее — ошибка exec.
# Передаём каталог, а не полный путь: иначе argv самой проверки совпал бы с $pat.
probe(){
  docker exec -u 0 "$t" sh -c '
    [ -x "$2/run-loop.sh" ] || exit 43
    command -v grep >/dev/null 2>&1 || exit 44
    for f in /proc/[0-9]*/cmdline; do grep -qs -- "$1" "$f" && exit 0; done
    exit 42' hh-probe "$pat" "$src" >/dev/null 2>&1
}
st=""; say(){ [ "$1" = "$st" ] || log "$2"; st="$1"; }
log "старт: цель=$t run-loop=$rl"
while true; do
  r="$(docker container inspect -f '{{.State.Running}}' "$t" 2>/dev/null)"
  if [ -z "$r" ]; then
    say gone "цель $t не найдена (удалена/пересоздана?) — жду"
  elif [ "$r" != "true" ]; then
    say down "цель $t не запущена — жду"
  else
    probe; rc=$?
    case "$rc" in
      0)  say ok "run-loop работает" ;;
      42) log "run-loop не найден — запускаю"
          if docker exec -d -u 0 "$t" setsid "$rl" >/dev/null 2>&1; then
            sleep 5; probe; rc=$?
            if [ "$rc" -eq 0 ]; then log "run-loop поднят"; st=ok
            else log "run-loop не появился после запуска (rc=$rc)"; st=""; fi
          else log "ОШИБКА docker exec -d"; st=""; fi ;;
      43) say norl "в цели нет исполняемого $rl (контейнер пересоздан?) — пропуск" ;;
      *)  log "проверка не удалась (rc=$rc) — пропуск"; st="" ;;
    esac
  fi
  sleep 60
done
WATCH
}

# Свой контейнер на хосте: сначала id из mountinfo/cgroup, затем hostname со
# сверкой .Config.Hostname. Печатает полный id.
hh_self_container(){
  local c id hn
  for c in "$(grep -oE 'containers/[0-9a-f]{64}' /proc/self/mountinfo 2>/dev/null | head -n1 | cut -d/ -f2)" \
           "$(grep -oE '[0-9a-f]{64}' /proc/self/cgroup 2>/dev/null | head -n1)"; do
    [ -n "$c" ] || continue
    id="$(docker container inspect -f '{{.Id}}' "$c" 2>/dev/null)" || continue
    [ "$id" = "$c" ] && { echo "$id"; return 0; }
  done
  hn="$(hostname 2>/dev/null)"
  [ -n "$hn" ] || return 1
  [ "$(docker container inspect -f '{{.Config.Hostname}}' "$hn" 2>/dev/null)" = "$hn" ] || return 1
  docker container inspect -f '{{.Id}}' "$hn" 2>/dev/null
}

# Разведка (до перезапуска run-loop): AS_SELF, AS_NAME, AS_SOCK (путь сокета на
# хосте). При неудаче — AS_WHY и код 1.
AS_SELF=""; AS_NAME=""; AS_SOCK=""; AS_WHY=""
hh_autostart_probe(){
  local sock_in dh n
  command -v docker >/dev/null 2>&1 || { AS_WHY="нет docker CLI в контейнере"; return 1; }
  dh="${DOCKER_HOST:-unix:///var/run/docker.sock}"
  case "$dh" in
    unix://*) sock_in="${dh#unix://}" ;;
    *) AS_WHY="DOCKER_HOST=$dh — не unix-сокет (socket-proxy/tcp/rootless?)"; return 1 ;;
  esac
  [ -S "$sock_in" ] || { AS_WHY="нет unix-сокета $sock_in"; return 1; }
  timeout 20 docker info >/dev/null 2>&1 || { AS_WHY="недоступен docker-сокет хоста"; return 1; }
  AS_SELF="$(hh_self_container)" && [ -n "$AS_SELF" ] || { AS_SELF=""; AS_WHY="не удалось определить свой контейнер на хосте"; return 1; }
  n="$(docker container inspect -f '{{.Name}}' "$AS_SELF" 2>/dev/null)"; AS_NAME="${n#/}"
  [ -n "$AS_NAME" ] || { AS_WHY="не удалось получить имя своего контейнера"; return 1; }
  # Источник bind-mount сокета на хосте (/var/run и /run — одно и то же).
  local d
  for d in "$sock_in" "${sock_in/#\/var\/run\//\/run\/}" "${sock_in/#\/run\//\/var\/run\/}"; do
    AS_SOCK="$(docker container inspect -f "{{range .Mounts}}{{if eq .Destination \"$d\"}}{{.Source}}{{end}}{{end}}" "$AS_SELF" 2>/dev/null)"
    [ -n "$AS_SOCK" ] && break
  done
  [ -n "$AS_SOCK" ] || { AS_WHY="сокет $sock_in не смонтирован с хоста (mount не найден)"; return 1; }
  return 0
}

# argv `docker run` для сторожа → массив WATCH_ARGV.
# $1 имя сторожа, $2 образ, $3 цель, $4 SRC_DIR, $5 сокет на хосте, $6 "1" = есть --pull
hh_watchdog_argv(){
  WATCH_ARGV=(docker run -d --name "$1" --restart unless-stopped
    --log-opt max-size=1m --log-opt max-file=2
    --mount "type=bind,src=$5,dst=/var/run/docker.sock"
    --network none --read-only --tmpfs /tmp -e DOCKER_CONFIG=/tmp/.docker
    --cap-drop ALL --security-opt no-new-privileges --no-healthcheck)
  [ "${6:-}" = 1 ] && WATCH_ARGV+=(--pull never)
  WATCH_ARGV+=(--user 0:0 --entrypoint sh "$2" -c "$(hh_watchdog_script)" hh-autostart "$3" "$4")
}

hh_setup_autostart(){
  local img wname haspull="" pol
  [ -n "$AS_SOCK" ] || return 1          # разведка не удалась — AS_WHY уже есть
  img="$(docker container inspect -f '{{.Config.Image}}' "$AS_SELF" 2>/dev/null)"
  if [ -n "$img" ] && timeout 60 docker run --rm --network none --entrypoint sh "$img" -c 'command -v docker' >/dev/null 2>&1; then
    log "автозапуск: образ сторожа = образ контейнера ($img)"
  else
    img="$AUTOSTART_WATCH_IMAGE"
    log "автозапуск: скачиваю образ сторожа $img"
    timeout 180 docker pull -q "$img" >/dev/null 2>&1 || { AS_WHY="не удалось скачать $img"; return 1; }
  fi
  docker run --help 2>/dev/null | grep -q -- '--pull' && haspull=1
  wname="hh-autostart-$AS_NAME"
  docker rm -f -v "$wname" >/dev/null 2>&1 || true
  hh_watchdog_argv "$wname" "$img" "$AS_NAME" "$SRC_DIR" "$AS_SOCK" "$haspull"
  "${WATCH_ARGV[@]}" >/dev/null 2>&1 || { AS_WHY="не удалось создать контейнер $wname"; return 1; }
  if ! timeout 30 docker exec "$wname" docker version >/dev/null 2>&1; then
    docker rm -f -v "$wname" >/dev/null 2>&1 || true
    AS_WHY="сторож не достучался до docker внутри себя — удалён"; return 1
  fi
  AUTOSTART_WATCH="$wname"
  # Цель сама должна подниматься после ребута хоста — проверяем, не меняем.
  pol="$(docker container inspect -f '{{.HostConfig.RestartPolicy.Name}} {{.HostConfig.AutoRemove}}' "$AS_SELF" 2>/dev/null)"
  case "$pol" in
    *" true") log "ВНИМАНИЕ: контейнер $AS_NAME создан с --rm — после остановки он удалится вместе с Ёжиком; сторож его не вернёт" ;;
    "no "*|" "*|"") log "ВНИМАНИЕ: у контейнера $AS_NAME restart-policy='${pol%% *}' — после ребута хоста он не стартует. Исправить: docker update --restart unless-stopped $AS_NAME" ;;
  esac
  return 0
}

mark hedgehog begin
# 5) supervisor-loop (respawn процесса) --------------------------------------
# Нет systemd в контейнере — держим Ёжика простым while-loop через nohup.
# Рестарт контейнера — см. шаг 5b (сторож) ниже.
cat > "$SRC_DIR/run-loop.sh" <<EOF
#!/usr/bin/env bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HEDGEHOG_HOST=0.0.0.0
export HEDGEHOG_PORT=$WS_PORT
export HEDGEHOG_FILE_PORT=$FILE_PORT
export HEDGEHOG_DATA_DIR=$DATA_DIR
export HEDGEHOG_TOKEN=$TOKEN
export HEDGEHOG_TLS=1
# Взаимное исключение: второй run-loop (сторож/ручной запуск) сразу выходит.
LOCK="$DATA_DIR/run-loop.lock"
if command -v flock >/dev/null 2>&1; then
  exec 9>"\$LOCK"; flock -n 9 || exit 0
else
  # fallback: mkdir-lock с pid и проверкой, что владелец жив и это run-loop
  if ! mkdir "\$LOCK.d" 2>/dev/null; then
    op="\$(cat "\$LOCK.d/pid" 2>/dev/null)"
    if [ -n "\$op" ] && grep -qs "run-loop" "/proc/\$op/cmdline"; then exit 0; fi
    rm -rf "\$LOCK.d"; mkdir "\$LOCK.d" 2>/dev/null || exit 0
  fi
  echo \$\$ > "\$LOCK.d/pid"; trap 'rm -rf "\$LOCK.d"' EXIT
fi
cd "$SRC_DIR"
while true; do
  # 9>&- — дочерние процессы не держат лок (иначе осиротевший python заблокирует перезапуск)
  .venv/bin/python -m hedgehog.main >> "$DATA_DIR/hedgehog.log" 2>&1 9>&- || true
  sleep 3 9>&-
done
EOF
chmod 700 "$SRC_DIR/run-loop.sh"   # D5: внутри Bearer-токен → не 755 (не читаем others); x-бит нужен (запуск напрямую ниже)

# Разведка автозапуска и снос прежнего сторожа ДО перезапуска run-loop —
# иначе старый сторож может поднять второй run-loop в окне pkill→запуск.
AUTOSTART_WATCH=""
hh_autostart_probe || true
[ -n "$AS_NAME" ] && { docker rm -f -v "hh-autostart-$AS_NAME" >/dev/null 2>&1 || true; }

log "запуск Ёжика (WS=$WS_PORT FILE=$FILE_PORT)"
pkill -f "hedgehog.main" 2>/dev/null || true
pkill -f "run-loop.sh"   2>/dev/null || true
sleep 1
setsid nohup "$SRC_DIR/run-loop.sh" >/dev/null 2>&1 &
sleep 4
mark hedgehog ok

# 5b) автозапуск ---------------------------------------------------------------
# Маркер: клиентский контракт прогресса — begin|ok|fail (см. bootstrap.sh).
# «fail» здесь нельзя (клиент сочтёт установку упавшей), неизвестный «skip»
# клиент может не понять — поэтому шаг всегда завершается ok, а настроен ли
# сторож — пишем в лог («autostart: watchdog …» / «autostart: manual …»).
mark autostart begin
if hh_setup_autostart; then
  log "autostart: watchdog — сторож $AUTOSTART_WATCH на хосте (логи: docker logs $AUTOSTART_WATCH; отключить: docker rm -f $AUTOSTART_WATCH)"
else
  log "autostart: manual — Автозапуск не настроен (${AS_WHY:-причина неизвестна}): при рестарте контейнера запустите \`setsid nohup $SRC_DIR/run-loop.sh >/dev/null 2>&1 &\` или добавьте его в entrypoint/CMD контейнера"
fi
mark autostart ok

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
