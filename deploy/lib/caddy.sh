# shellcheck shell=bash
# §25: Caddyfile и каталог своих сайтов живут ВНЕ репозитория (обновление
# репозитория не должно затирать то, что администратор дописал руками).
# Только функции; вызывающий сам делает `set -euo pipefail`.

# hh_install_caddyfile SHIPPED CONF_DIR [LEGACY]
#   SHIPPED  — Caddyfile из репозитория (эталон этой версии);
#   CONF_DIR — каталог на хосте: CONF_DIR/Caddyfile (монтируется в Caddy) и
#              CONF_DIR/sites/*.caddy (свои сайты администратора);
#   LEGACY   — Caddyfile прежней установки, правленный руками (если есть).
# Правило: чужие правки не затираем. Рабочий Caddyfile заменяется эталоном,
# только если он не менялся с прошлой установки; иначе остаётся как есть, а
# эталон кладётся рядом как Caddyfile.new. Печатает одно слово-итог:
#   installed | current | updated | kept | kept-legacy
hh_install_caddyfile(){
  local shipped=$1 dir=$2 legacy=${3:-}
  local live="$dir/Caddyfile" stamp="$dir/.Caddyfile.shipped.sha256"
  local sum_new sum_live sum_old
  mkdir -p "$dir/sites"
  sum_new="$(sha256sum "$shipped" | cut -d' ' -f1)"
  if [ ! -f "$live" ]; then
    if [ -n "$legacy" ] && [ -f "$legacy" ] && ! cmp -s "$legacy" "$shipped"; then
      cp "$legacy" "$live"
      cp "$shipped" "$live.new"
      echo kept-legacy
      return 0
    fi
    cp "$shipped" "$live"
    echo "$sum_new" > "$stamp"
    echo installed
    return 0
  fi
  sum_live="$(sha256sum "$live" | cut -d' ' -f1)"
  if [ "$sum_live" = "$sum_new" ]; then
    echo "$sum_new" > "$stamp"
    rm -f "$live.new"
    echo current
    return 0
  fi
  sum_old="$(cat "$stamp" 2>/dev/null || true)"
  if [ -n "$sum_old" ] && [ "$sum_live" = "$sum_old" ]; then
    cp "$shipped" "$live"
    echo "$sum_new" > "$stamp"
    rm -f "$live.new"
    echo updated
    return 0
  fi
  cp "$shipped" "$live.new"
  echo kept
}
