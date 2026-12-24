#!/bin/bash
# Optional privileged read-only audit. The installed code is root-owned.
set -euo pipefail
if (( EUID != 0 )); then
    echo 'Запусти: sudo bash /home/j0schi/Program/Netwatch/install-firewall-audit.sh' >&2
    exit 1
fi
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
/usr/bin/python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$base/firewall_audit.py"
if [[ -L /usr/local/lib/netwatch ]]; then
    echo 'Refusing a symlink at /usr/local/lib/netwatch' >&2
    exit 1
fi
backup="/var/backups/netwatch-firewall-audit-$(date +%Y%m%d-%H%M%S)"
install -d -m 700 "$backup"
targets=(/usr/local/lib/netwatch/firewall_audit.py /etc/systemd/system/netwatch-firewall-audit.service /etc/systemd/system/netwatch-firewall-audit.timer)
for i in "${!targets[@]}"; do
    if [[ -e ${targets[$i]} ]]; then cp -a -- "${targets[$i]}" "$backup/$i"; fi
done
old_enabled=$(systemctl is-enabled netwatch-firewall-audit.timer 2>/dev/null || true)
old_active=$(systemctl is-active netwatch-firewall-audit.timer 2>/dev/null || true)
rollback() {
    result=$?
    trap - EXIT
    if (( result != 0 )); then
        systemctl disable --now netwatch-firewall-audit.timer 2>/dev/null || true
        systemctl stop netwatch-firewall-audit.service 2>/dev/null || true
        for i in "${!targets[@]}"; do
            if [[ -e $backup/$i ]]; then cp -a -- "$backup/$i" "${targets[$i]}";
            else rm -f -- "${targets[$i]}"; fi
        done
        systemctl daemon-reload
        if [[ $old_enabled == enabled ]]; then systemctl enable netwatch-firewall-audit.timer; fi
        if [[ $old_active == active ]]; then systemctl start netwatch-firewall-audit.timer; fi
        echo "Установка не завершена. Прежние файлы восстановлены; резервная копия: $backup" >&2
    fi
    exit "$result"
}
trap rollback EXIT
install -d -o root -g root -m 755 /usr/local/lib/netwatch
install -o root -g root -m 644 "$base/firewall_audit.py" /usr/local/lib/netwatch/firewall_audit.py
install -o root -g root -m 644 "$base/systemd/netwatch-firewall-audit.service" /etc/systemd/system/netwatch-firewall-audit.service
install -o root -g root -m 644 "$base/systemd/netwatch-firewall-audit.timer" /etc/systemd/system/netwatch-firewall-audit.timer
systemd-analyze verify /etc/systemd/system/netwatch-firewall-audit.service /etc/systemd/system/netwatch-firewall-audit.timer
systemctl daemon-reload
systemctl enable --now netwatch-firewall-audit.timer
systemctl start netwatch-firewall-audit.service
echo 'Read-only firewall audit installed. Firewall rules were not changed.'
echo "Backup: $backup"
echo 'Отключить аудит: sudo systemctl disable --now netwatch-firewall-audit.timer'
cat /run/netwatch/firewall.json
