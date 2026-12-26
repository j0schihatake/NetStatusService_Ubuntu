# NetStatusService (Ubuntu)

Наблюдение за подключениями к ноутбуку: сеть, Wi-Fi, Bluetooth, USB, HID — с журналом, уведомлениями в GNOME и автозапуском через systemd.

## Что делает

`netwatch.sh` каждые 3 секунды опрашивает систему и пишет изменения в два файла:

- **`netwatch.log`** — полный журнал: новые входящие TCP-соединения и попытки (`SYN-RECV`), новые слушающие порты (с адресом, uid и cgroup владельца), соединения с локальной сетью, DNS на docker-мостах, Wi-Fi (подключение/отключение/недоступность), Bluetooth (подключение, отключение, сопряжение, состояние адаптера), USB-устройства, устройства ввода, изменения линков;
- **`alerts.log`** — только заметные события (то же, что уходит в уведомления).

Дополнительно:

- **уведомления в Ubuntu** через `notify-send` с человекочитаемым текстом;
- **не беспокоит** при включённом Do Not Disturb и когда активное окно в полноэкранном режиме (игра/видео);
- **месячная ротация**: в начале месяца журналы уезжают в `archive/*.log.gz`, хранятся 3 месяца (настраивается);
- работает как **systemd-сервис**: автозапуск при входе, перезапуск при падении;
- **автоперезапуск**: `Restart=always` в unit + таймер `netwatch-keeper.timer`, который поднимает сервис через 15 секунд после остановки.

## Требования

- Ubuntu/GNOME (проверено на Ubuntu 24.04, X11);
- `bash`, `systemd` (пользовательский менеджер);
- утилиты: `ss` (iproute2), `nmcli` (NetworkManager), `bluetoothctl` (bluez), `lsusb` (usbutils), `ip`;
- для уведомлений: `notify-send` (libnotify-bin), `gsettings` (glib), `xprop` (x11-utils) — только для проверки DND/фуллскрина.

## Установка

```bash
git clone https://github.com/j0schihatake/NetStatusService_Ubuntu.git
cd NetStatusService_Ubuntu
bash install-service.sh
```

Скрипт сам подставит путь к папке в unit-файл, включит автозапуск и запустит сервис.

Проверка:

```bash
systemctl --user status netwatch
systemctl --user restart netwatch     # после изменения скрипта
journalctl --user -u netwatch -n 50   # служебный лог
tail -f netwatch.log
```

## Автозагрузка

Сервис — пользовательский: стартует при входе в систему. Чтобы работал сразу после загрузки, до логина:

```bash
sudo loginctl enable-linger $USER
```

## Автоперезапуск

- Процесс упал — systemd поднимает его через 5 секунд (`Restart=always`, `RestartSec=5`).
- Сервис кто-то остановил вручную (`systemctl --user stop netwatch`) или убил процесс — таймер `netwatch-keeper.timer` через 15 секунд снова запускает его (`OnUnitInactiveSec=15s`).
- Остановить по-настоящему (например, на время работ) нужно вместе с таймером:

  ```bash
  systemctl --user disable --now netwatch-keeper.timer netwatch
  ```

  включить обратно:

  ```bash
  systemctl --user enable --now netwatch netwatch-keeper.timer
  ```

- Проверить таймер: `systemctl --user list-timers netwatch-keeper`.

## Уведомления

- Отправляются через `notify-send` (приложение `netwatch`).
- Не показываются, если включён **Do Not Disturb** (`org.gnome.desktop.notifications show-banners = false`) или активное окно в полноэкранном режиме.
- Не чаще одного уведомления в 5 секунд.

## Настройки

Аргументы `netwatch.sh`:

```bash
netwatch.sh [каталог_для_журналов] [интервал_сек]
```

Переменные окружения:

| Переменная | По умолчанию | Что делает |
|---|---|---|
| `NOTIFY` | `1` | `0` — выключить уведомления |
| `LOG_KEEP_MONTHS` | `3` | сколько месяцев архивов хранить (`0` — удалять сразу) |
| `INTERVAL` | `3` | период опроса |

Пример: отключить уведомления — добавить в unit `Environment=NOTIFY=0`.

## Журналы и ротация

- `netwatch.log`, `alerts.log` — текущий месяц.
- `archive/netwatch-YYYY-MM.log.gz`, `archive/alerts-YYYY-MM.log.gz` — прошлые месяцы.
- В начале нового месяца старые файлы автоматически сжимаются и переносятся в архив; лишние (сверх `LOG_KEEP_MONTHS`) удаляются.

## Удаление

```bash
bash uninstall-service.sh
```

Журналы остаются рядом со скриптом — удалите вручную, если не нужны.

## Ограничения

- Определение «игра/фуллскрин» работает через X11 (`xprop`, `_NET_WM_STATE_FULLSCREEN`); в Wayland-сессии проверка фуллскрина может не сработать — тогда поможет Do Not Disturb.
- Сторож видит сокеты, но не может атрибутировать их процессу без root; владелец показывается через `uid` и `cgroup` из `ss -e`.
- Очень короткие события (короче интервала опроса) могут быть пропущены.

## Лицензия

MIT

## Shared notification queue

See [NOTIFICATION-QUEUE.md](NOTIFICATION-QUEUE.md) for the new Python candidate and separate deployment instructions. Do not install until verified and explicitly approved.
