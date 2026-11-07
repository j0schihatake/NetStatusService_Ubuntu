#!/usr/bin/env bash
# Останавливает и удаляет пользовательский сервис netwatch.
# Журналы (netwatch.log, alerts.log, archive/) не удаляются.
set -euo pipefail

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT="$UNIT_DIR/netwatch.service"

systemctl --user disable --now netwatch.service 2>/dev/null || true
rm -f "$UNIT"
systemctl --user daemon-reload
echo "Сервис netwatch удалён. Журналы остались рядом со скриптом."
