#!/usr/bin/env bash
# Устанавливает netwatch как пользовательский systemd-сервис:
#   - генерирует unit-файл с путём к этой папке,
#   - включает автозапуск при входе в систему,
#   - сразу запускает сервис.
#
# Запускать от обычного пользователя (без sudo):
#   bash install-service.sh
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT="$UNIT_DIR/netwatch.service"

chmod +x "$HERE/netwatch.sh" 2>/dev/null || true

mkdir -p "$UNIT_DIR"
sed "s#__INSTALL_DIR__#$HERE#g" "$HERE/netwatch.service" >"$UNIT"
install -m 644 "$HERE/netwatch-keeper.timer" "$UNIT_DIR/netwatch-keeper.timer"

systemctl --user daemon-reload
systemctl --user enable --now netwatch.service
systemctl --user enable --now netwatch-keeper.timer

echo
systemctl --user --no-pager status netwatch.service | head -12 || true
echo
echo "Готово. Управление:"
echo "  systemctl --user status netwatch"
echo "  systemctl --user restart netwatch"
echo "  systemctl --user stop netwatch"
echo "  journalctl --user -u netwatch -n 50"
echo "  systemctl --user list-timers netwatch-keeper"
echo
echo "Журнал событий: $HERE/netwatch.log, тревоги: $HERE/alerts.log"
echo
echo "Чтобы сервис работал и до входа в систему (после ребута):"
echo "  sudo loginctl enable-linger $USER"
