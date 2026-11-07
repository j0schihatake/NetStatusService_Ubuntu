#!/usr/bin/env bash
# netwatch.sh — журнал подключений к ноутбуку на время сессии.
# Пишет в netwatch.log:
#   • новые входящие TCP-соединения и попытки (SYN-RECV);
#   • новые слушающие порты (с адресом и протоколом);
#   • соединения с адресами локальной сети и Docker-DNS 172.17.0.1:53 / 172.18.0.1:53;
#   • Wi-Fi: смена ассоциации/состояния адаптера;
#   • Bluetooth: подключение/отключение/сопряжение устройств, состояние адаптера;
#   • USB: подключение/отключение устройств (включая мыши, клавиатуры, накопители);
#   • HID/input: появление/исчезновение устройств ввода (/sys/class/input);
#   • сетевые интерфейсы: поднятие/опускание линка.
# Всё «новое и заметное» дублируется в alerts.log.
# Только наблюдение: ничего не блокирует и не меняет в системе.
set -uo pipefail

OUT_DIR="${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)}"
INTERVAL="${2:-5}"
MAX_ITER="${MAX_ITER:-0}"

mkdir -p "$OUT_DIR"
LOG="$OUT_DIR/netwatch.log"
ALERTS="$OUT_DIR/alerts.log"
: >>"$LOG"; : >>"$ALERTS"

ts() { date '+%Y-%m-%dT%H:%M:%S%:z'; }
log() { printf '%s %s\n' "$(ts)" "$*" >>"$LOG"; }
alert() {
  printf "%s %s\n" "$(ts)" "$*" | tee -a "$ALERTS" >>"$LOG"
  notify_line "$*"
}
report() { if (( hb == 1 )); then log "BASELINE $*"; else alert "$*"; fi }

# ── месячная ротация: в начале нового месяца старый журнал уезжает в archive/
LOG_KEEP_MONTHS="${LOG_KEEP_MONTHS:-3}"

rotate_logs() {
  local fm="$1" arch="$OUT_DIR/archive" f base old f2
  mkdir -p "$arch"
  for f in "$LOG" "$ALERTS"; do
    [[ -s "$f" ]] || continue
    base="$(basename "$f" .log)"
    if mv -f "$f" "$arch/${base}-${fm}.log" 2>/dev/null; then
      gzip -f "$arch/${base}-${fm}.log" 2>/dev/null || true
      mapfile -t old < <(ls -1 "$arch/${base}"-*.log.gz 2>/dev/null | sort -r | tail -n +$((LOG_KEEP_MONTHS + 1)))
      for f2 in "${old[@]:-}"; do
        [[ -n "$f2" ]] && rm -f "$f2"
      done
    fi
  done
}

maybe_rotate() {
  local cm fm
  cm=$(date +%Y-%m)
  [[ -f "$LOG" ]] || return 0
  fm=$(date -d "@$(stat -c %Y "$LOG" 2>/dev/null || echo 0)" +%Y-%m 2>/dev/null || echo "$cm")
  if [[ "$fm" != "$cm" ]]; then
    rotate_logs "$fm"
    log "ROTATE  logs for ${fm} -> archive (keep ${LOG_KEEP_MONTHS} months)"
  fi
}

# ── уведомления в GNOME/Ubuntu ───────────────────────────────────────
NOTIFY="${NOTIFY:-1}"
NOTIFY_LAST=0

if [[ -z "${DISPLAY:-}" ]]; then
  for _x in /tmp/.X11-unix/X*; do
    [[ -e "$_x" ]] && DISPLAY=":${_x##*/X}" && break
  done
fi

# Не беспокоить: включён DND или активное окно в полноэкранном режиме (игра/видео).
notify_suppressed() {
  local banners win state
  banners=$(gsettings get org.gnome.desktop.notifications show-banners 2>/dev/null || echo true)
  [[ "$banners" == "false" ]] && return 0
  if [[ -n "${DISPLAY:-}" ]] && command -v xprop >/dev/null 2>&1; then
    win=$(xprop -root _NET_ACTIVE_WINDOW 2>/dev/null | sed -n 's/.*# //p')
    if [[ -n "$win" && "$win" != "0x0" ]]; then
      state=$(xprop -id "$win" _NET_WM_STATE 2>/dev/null || true)
      [[ "$state" == *FULLSCREEN* ]] && return 0
    fi
  fi
  return 1
}

desktop_notify() {
  local title="$1" body="$2" urgency="${3:-normal}" now
  (( NOTIFY )) || return 0
  command -v notify-send >/dev/null 2>&1 || return 0
  notify_suppressed && return 0
  now=$(date +%s)
  (( now - NOTIFY_LAST < 5 )) && return 0
  NOTIFY_LAST=$now
  notify-send -a "netwatch" -u "$urgency" -i dialog-information "$title" "$body" >/dev/null 2>&1 || true
}

# Превращает строку журнала в человекочитаемое уведомление.
notify_line() {
  local line="$*"
  case "$line" in
    "INBOUND tcp"*)
      local rest="${line#INBOUND tcp  }"
      desktop_notify "Входящее подключение" "$rest" critical ;;
    "SYN-RECV"*)
      desktop_notify "Попытка подключения" "${line#SYN-RECV    }" critical ;;
    "NEW LISTEN tcp "*|"NEW LISTEN udp "*)
      local proto="${line#NEW LISTEN }"; proto="${proto%% *}"
      local addr="${line#NEW LISTEN $proto }"; addr="${addr%% *}"
      local cg="${line##*cgroup=}"
      desktop_notify "Открыт новый порт" "$proto $addr" normal ;;
    "BT CONNECT"*)
      desktop_notify "Bluetooth: устройство подключено" "${line#BT CONNECT    }" normal ;;
    "BT DISCONNECT"*)
      desktop_notify "Bluetooth: устройство отключено" "${line#BT DISCONNECT }" normal ;;
    "BT ADAPTER"*)
      desktop_notify "Bluetooth: состояние адаптера" "${line#BT ADAPTER    }" low ;;
    "WIFI"*)
      local body="${line#WIFI   }"
      case "$body" in
        *connected:* ) desktop_notify "Wi-Fi: подключено" "${body#*connected:}" normal ;;
        *disconnected:* ) desktop_notify "Wi-Fi: отключено" "$body" normal ;;
        *unavailable:* ) desktop_notify "Wi-Fi: адаптер недоступен" "$body" normal ;;
        *connecting* ) : ;;
        *) desktop_notify "Wi-Fi" "$body" low ;;
      esac ;;
    "USB ATTACH"*)
      desktop_notify "USB: устройство подключено" "${line#USB ATTACH    }" normal ;;
    "USB DETACH"*)
      desktop_notify "USB: устройство отключено" "${line#USB DETACH    }" normal ;;
  esac
}

listen_entries() {
  { ss -H -tln -e -n 2>/dev/null | awk '{cg=""; for(i=1;i<=NF;i++) if($i ~ /^cgroup:/){cg=$i; sub(/^cgroup:/,"",cg)}; print "tcp|"$4"|"$6"|"cg}'
    ss -H -uln -e -n 2>/dev/null | awk '{cg=""; for(i=1;i<=NF;i++) if($i ~ /^cgroup:/){cg=$i; sub(/^cgroup:/,"",cg)}; print "udp|"$4"|"$6"|"cg}'; } | sort -u
}

listen_addrs() {
  { ss -H -tln -n 2>/dev/null; ss -H -uln -n 2>/dev/null; } | awk '{print $4}' | sort -u | tr '\n' ' '
}

normalize_ip() {
  local a="$1"
  a="${a%\%*}"
  a="${a#[}"; a="${a%]}"
  printf '%s' "$a"
}

is_listen_endpoint() {
  local local_ep="$1"
  local lip lport e eip eport
  matched_ep=""
  lip="$(normalize_ip "${local_ep%:*}")"
  lport="${local_ep##*:}"
  for e in $listen_eps; do
    eport="${e##*:}"
    [[ "$eport" == "$lport" ]] || continue
    eip="$(normalize_ip "${e%:*}")"
    if [[ "$eip" == "$lip" || "$eip" == "0.0.0.0" || "$eip" == "::" ]]; then
      matched_ep="$e"
      return 0
    fi
  done
  return 1
}

listen_ports() {
  { ss -H -tln -n 2>/dev/null; ss -H -uln -n 2>/dev/null; } | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\n' ' '
}

bt_lines() {
  bluetoothctl devices "$1" 2>/dev/null | sed -n 's/^Device \([0-9A-F:]\{17\}\)  *\(.*\)$/\1 \2/p'
}

is_loopback() {
  local a="${1#[}"; a="${a%]}"
  case "$a" in
    127.*|::1|::ffff:127.*|::ffff:7f*) return 0;;
    *) return 1;;
  esac
}
is_lan() {
  case "$1" in
    10.*|192.168.*) return 0;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0;;
    169.254.*) return 0;;
    *) return 1;;
  esac
}

declare -A seen_conn seen_listen seen_neigh
matched_ep=""
declare -A seen_wifi seen_btc seen_btname seen_btp
declare -A seen_usb seen_input seen_link
declare -A cur_wifi cur_btc cur_btp cur_usb cur_input cur_link
prev_listen=""
prev_btprops=""

listen=$(listen_ports)
while IFS='|' read -r lproto laddr luid lcg; do [[ -n "$laddr" ]] && seen_listen["$lproto|$laddr"]=1; done < <(listen_entries)
maybe_rotate
log "START pid=$$ interval=${INTERVAL}s"
log "BASELINE listen=[${listen}]"
log "BASELINE bt=[$(bt_lines Connected | tr '\n' ';')]"
log "BASELINE wifi=[$(nmcli -t -f DEVICE,STATE,CONNECTION dev status 2>/dev/null | grep -E '^(wlp|p2p)' | tr '\n' ';')]"

hb=0
while :; do
  hb=$((hb + 1))
  maybe_rotate

  # ── новые слушающие порты (не эфемерные), с адресом и протоколом ────
  listen=$(listen_ports)
  listen_eps=$(listen_addrs)
  while IFS='|' read -r lproto laddr luid lcg; do
    [[ -z "$laddr" ]] && continue
    key="$lproto|$laddr"
    if [[ -z "${seen_listen[$key]:-}" ]]; then
      seen_listen[$key]=1
      port="${laddr##*:}"
      if [[ -n "$prev_listen" && "$port" -lt 32768 ]]; then
        report "NEW LISTEN $lproto $laddr $luid cgroup=${lcg:--}"
      fi
    fi
  done < <(listen_entries)
  prev_listen="$listen"

  # ── входящие TCP-соединения ──────────────────────────────────────────
  inbound=0
  while read -r local peer; do
    [[ -z "${local:-}" || -z "${peer:-}" ]] && continue
    paddr="${peer%:*}"
    is_loopback "$paddr" && continue
    is_listen_endpoint "$local" || continue
    lport="${local##*:}"; pport="${peer##*:}"
    # эфемерный локальный порт + «сервисный» порт у пира = это наш исходящий,
    # просто номер совпал с чьим-то временным слушателем
    [[ "$lport" -ge 32768 && "$pport" -lt 32768 ]] && continue
    inbound=$((inbound + 1))
    key="tcp|$local|$peer"
    if [[ -z "${seen_conn[$key]:-}" ]]; then
      seen_conn[$key]=1
      report "INBOUND tcp  peer=$peer  ->  local=$local  (listener $matched_ep)"
    fi
  done < <(ss -H -t state established -n 2>/dev/null | awk '{print $(NF-1), $NF}')

  # ── попытки входящих (SYN-RECV), в т.ч. отброшенные ──────────────────
  while read -r local peer; do
    [[ -z "${local:-}" || -z "${peer:-}" ]] && continue
    paddr="${peer%:*}"
    is_loopback "$paddr" && continue
    is_listen_endpoint "$local" || continue
    key="syn|$local|$peer"
    if [[ -z "${seen_conn[$key]:-}" ]]; then
      seen_conn[$key]=1
      report "SYN-RECV    peer=$peer  ->  local=$local"
    fi
  done < <(ss -H -t state syn-recv -n 2>/dev/null | awk '{print $(NF-1), $NF}')

  # ── любые соединения с адресами локальной сети (кроме шлюза) ─────────
  while read -r local peer; do
    [[ -z "${local:-}" || -z "${peer:-}" ]] && continue
    paddr="${peer%:*}"; paddr="${paddr%%%*}"
    is_loopback "$paddr" && continue
    is_lan "$paddr" || continue
    key="lan|$local|$peer"
    if [[ -z "${seen_conn[$key]:-}" ]]; then
      seen_conn[$key]=1
      log "LAN peer    $peer  <->  $local"
    fi
  done < <(ss -H -tun state established -n 2>/dev/null | awk '{print $(NF-1), $NF}')

  # ── Docker DNS на 172.17.0.1:53 / 172.18.0.1:53 ─────────────────────
  while read -r local peer; do
    [[ -z "${local:-}" || -z "${peer:-}" ]] && continue
    case "$local|$peer" in
      *"172.17.0.1:53"*|*"172.18.0.1:53"*) ;;
      *) continue;;
    esac
    [[ "$peer" == "0.0.0.0:"* || "$peer" == "*:"* ]] && continue
    key="dockerdns|$local|$peer"
    if [[ -z "${seen_conn[$key]:-}" ]]; then
      seen_conn[$key]=1
      report "DOCKER-DNS  $local <-> $peer"
    fi
  done < <(ss -H -t state all -n 2>/dev/null | awk '{print $(NF-1), $NF}')

  # ── Wi-Fi: ассоциация и состояние адаптера ───────────────────────────
  cur_wifi=()
  while IFS= read -r wline; do
    [[ -z "$wline" ]] && continue
    wdev="${wline%%:*}"
    wrest="${wline#*:}"
    cur_wifi["$wdev"]="$wrest"
    if [[ "${seen_wifi[$wdev]:-}" != "$wrest" ]]; then
      [[ -n "${seen_wifi[$wdev]:-}" ]] && report "WIFI   $wdev $wrest"
      seen_wifi["$wdev"]="$wrest"
    fi
  done < <(nmcli -t -f DEVICE,STATE,CONNECTION dev status 2>/dev/null | grep -E '^(wlp|p2p)')
  for wdev in "${!seen_wifi[@]}"; do
    if [[ -z "${cur_wifi[$wdev]:-}" ]]; then
      unset 'seen_wifi[$wdev]'
      report "WIFI   $wdev исчез"
    fi
  done

  # ── Bluetooth: подключено / отключено ────────────────────────────────
  cur_btc=()
  while read -r mac bname; do
    [[ -z "$mac" ]] && continue
    cur_btc["$mac"]=1
    if [[ -z "${seen_btc[$mac]:-}" ]]; then
      seen_btc["$mac"]=1
      seen_btname["$mac"]="$bname"
      report "BT CONNECT    $mac $bname"
    fi
  done < <(bt_lines Connected)
  for mac in "${!seen_btc[@]}"; do
    if [[ -z "${cur_btc[$mac]:-}" ]]; then
      report "BT DISCONNECT $mac ${seen_btname[$mac]:-}"
      unset 'seen_btc[$mac]' 'seen_btname[$mac]'
    fi
  done

  # ── Bluetooth: сопряжение ────────────────────────────────────────────
  cur_btp=()
  while read -r mac bname; do
    [[ -z "$mac" ]] && continue
    cur_btp["$mac"]=1
    if [[ -z "${seen_btp[$mac]:-}" ]]; then
      seen_btp["$mac"]=1
      report "BT PAIRED     $mac $bname"
    fi
  done < <(bt_lines Paired)
  for mac in "${!seen_btp[@]}"; do
    if [[ -z "${cur_btp[$mac]:-}" ]]; then
      unset 'seen_btp[$mac]'
      report "BT UNPAIRED   $mac"
    fi
  done

  # ── Bluetooth: состояние адаптера ────────────────────────────────────
  btprops=$(bluetoothctl show 2>/dev/null | awk '/Powered:|Discoverable:|Pairable:/{gsub(/^[ \t]+/, ""); printf "%s; ", $0}')
  if [[ -n "$prev_btprops" && "$btprops" != "$prev_btprops" ]]; then
    report "BT ADAPTER    $btprops"
  fi
  prev_btprops="$btprops"

  # ── USB: подключение/отключение устройств ────────────────────────────
  cur_usb=()
  while read -r uline; do
    [[ -z "$uline" ]] && continue
    cur_usb["usb|$uline"]=1
  done < <(lsusb 2>/dev/null | sed -E 's/^Bus [0-9]+ Device [0-9]+: ID //')
  if (( hb == 1 )); then
    for k in "${!cur_usb[@]}"; do seen_usb[$k]=1; done
    log "BASELINE usb=[$(printf '%s;' "${!cur_usb[@]}" | sed 's/usb|//g')]"
  else
    for k in "${!cur_usb[@]}"; do
      if [[ -z "${seen_usb[$k]:-}" ]]; then seen_usb[$k]=1; report "USB ATTACH    ${k#usb|}"; fi
    done
    for k in "${!seen_usb[@]}"; do
      if [[ -z "${cur_usb[$k]:-}" ]]; then unset 'seen_usb[$k]'; report "USB DETACH    ${k#usb|}"; fi
    done
  fi

  # ── HID/input: устройства ввода (мыши, клавиатуры, тачпады) ──────────
  cur_input=()
  while read -r iname; do
    [[ -z "$iname" ]] && continue
    cur_input["input|$iname"]=1
  done < <(for f in /sys/class/input/*/name; do cat "$f" 2>/dev/null; done)
  if (( hb == 1 )); then
    for k in "${!cur_input[@]}"; do seen_input[$k]=1; done
    log "BASELINE input=[$(printf '%s;' "${!cur_input[@]}" | sed 's/input|//g')]"
  else
    for k in "${!cur_input[@]}"; do
      if [[ -z "${seen_input[$k]:-}" ]]; then seen_input[$k]=1; report "INPUT ATTACH  ${k#input|}"; fi
    done
    for k in "${!seen_input[@]}"; do
      if [[ -z "${cur_input[$k]:-}" ]]; then unset 'seen_input[$k]'; report "INPUT DETACH  ${k#input|}"; fi
    done
  fi

  # ── сетевые интерфейсы: линк поднялся/упал/исчез ─────────────────────
  cur_link=()
  while read -r lname lstate; do
    [[ -z "$lname" ]] && continue
    case "$lname" in
      lo|veth*|br-*|docker*|virbr*) continue;;
    esac
    cur_link["$lname"]="$lstate"
  done < <(ip -brief link show 2>/dev/null | awk '{print $1, $2}')
  for lname in "${!cur_link[@]}"; do
    lst="${cur_link[$lname]}"
    if [[ "${seen_link[$lname]:-}" != "$lst" ]]; then
      [[ -n "${seen_link[$lname]:-}" ]] && report "LINK   $lname -> $lst"
      seen_link["$lname"]="$lst"
    fi
  done
  for lname in "${!seen_link[@]}"; do
    if [[ -z "${cur_link[$lname]:-}" ]]; then
      unset 'seen_link[$lname]'
      report "LINK REMOVED $lname"
    fi
  done

  # ── новые соседи в локальной сети (ARP) ──────────────────────────────
  while read -r ip dev mac st; do
    [[ -z "${ip:-}" ]] && continue
    is_loopback "$ip" && continue
    key="$ip|$mac"
    if [[ -z "${seen_neigh[$key]:-}" ]]; then
      seen_neigh[$key]=1
      log "NEIGHBOR    $ip dev=$dev mac=$mac state=$st"
    fi
  done < <(ip neigh show 2>/dev/null | awk '{print $1, $3, $5, $6}')

  if (( hb % 60 == 0 )); then
    log "HEARTBEAT   inbound_open=$inbound listen_ports=$(echo "$listen" | wc -w)"
  fi

  (( MAX_ITER > 0 && hb >= MAX_ITER )) && break
  sleep "$INTERVAL"
done

log "STOP pid=$$"
