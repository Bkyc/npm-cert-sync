# npm-cert-sync

Легковесный CLI инструмент для синхронизации SSL сертификатов из **Nginx Proxy Manager** в локальную файловую систему.

## Зачем?

Nginx Proxy Manager централизованно управляет сертификатами и автоматически их продлевает. **npm-cert-sync** позволяет использовать эти же сертификаты на других сервисах (Asterisk, Postfix, OpenVPN и т.д.) без ручного копирования.

**Особенности:**

- Читает сертификаты через REST API
- Копирует только изменённые сертификаты (идемпотентен)
- Выполняет команды после синхронизации (перезагрузка сервисов)
- Безопасен для частого запуска через crontab

## Быстрый старт

### 1. Установка

```bash
# Установить uv (если ещё нет)
curl -LsSf https://astral.sh/uv/install.sh | sh

# Установить зависимости
cd npm-cert-sync
uv sync
chmod +x cert_sync.py
```

### 2. Настройка

```bash
# Создать конфигурацию
cp config.example.yaml config.yaml
nano config.yaml
```

Минимальный `config.yaml`:

```yaml
npm:
  url: "https://npm.example.com"

certificates:
  - id: 5
    destination: "/etc/asterisk/keys"
    post_command: "systemctl reload asterisk"
```

### 3. Первый запуск

```bash
./cert_sync.py init        # Получить токен (введи email/пароль NPM)
./cert_sync.py test        # Проверить подключение
./cert_sync.py list        # Показать доступные сертификаты
./cert_sync.py sync        # Синхронизировать
```

## Команды

```bash
./cert_sync.py init                    # Авторизация и получение токена
./cert_sync.py sync                    # Синхронизировать изменённые сертификаты
./cert_sync.py sync --force            # Синхронизировать все (принудительно)
./cert_sync.py sync --cert-id 5        # Синхронизировать только cert_id 5
./cert_sync.py list                    # Список всех сертификатов в NPM
./cert_sync.py list --verbose          # Подробный список с датами и провайдером
./cert_sync.py test                    # Проверить подключение к NPM
./cert_sync.py --debug sync            # Детальный вывод для отладки
./cert_sync.py autosync --enable       # Включить автосинхронизацию (systemd)
./cert_sync.py autosync --status       # Статус автосинхронизации
./cert_sync.py autosync --logs         # Логи автосинхронизации
./cert_sync.py autosync --disable      # Отключить автосинхронизацию
```

## Конфигурация

### Параметры certificates

| Параметр         | Обязательно | Описание                                       |
| ---------------- | ----------- | ---------------------------------------------- |
| `id`             | Да          | ID сертификата в NPM                           |
| `destination`    | Да          | Директория для копирования                     |
| `domain`         | Нет         | Домен (для информации и переименования)        |
| `rename_pattern` | Нет         | Паттерн: `{domain}`, `{cert_id}` или имя файла |
| `post_command`   | Нет         | Команда после синхронизации                    |

### Пример с несколькими сертификатами

```yaml
npm:
  url: "https://npm.example.com"

certificates:
  # Asterisk (VoIP)
  - id: 5
    domain: "voip.example.com"
    destination: "/etc/asterisk/keys"
    rename_pattern: "{domain}"
    post_command: "systemctl reload asterisk"

  # Postfix (SMTP)
  - id: 7
    domain: "mail.example.com"
    destination: "/etc/postfix/certs"
    post_command: "systemctl reload postfix"

  # OpenVPN
  - id: 10
    destination: "/etc/openvpn/certs"
```

### Типы файлов

NPM возвращает сертификаты архивом. npm-cert-sync автоматически преобразует:

- `fullchain*.pem` → `.crt` (сертификат + CA)
- `privkey*.pem` → `.key` (приватный ключ)
- `chain*.pem` → `.ca` (цепочка сертификатов)

При `rename_pattern: "{domain}"` файлы станут: `example.com.crt`, `example.com.key`, `example.com.ca`

## Автоматизация (crontab)

```bash
# Редактировать crontab
crontab -e

# Каждый час
0 * * * * /opt/npm-cert-sync/cert_sync.py sync >> /var/log/npm-cert-sync.log 2>&1

# Каждые 6 часов
0 */6 * * * /opt/npm-cert-sync/cert_sync.py sync >> /var/log/npm-cert-sync.log 2>&1

# Каждый день в 2:00
0 2 * * * /opt/npm-cert-sync/cert_sync.py sync >> /var/log/npm-cert-sync.log 2>&1
```

## Автоматизация через autosync (рекомендуется)

npm-cert-sync включает встроенную команду для управления автоматической синхронизацией через systemd timer:

### Включить автосинхронизацию

```bash
# Включить ежедневную синхронизацию в 3:00
sudo ./cert_sync.py autosync --enable

# Изменить расписание на ежечасное
sudo ./cert_sync.py autosync --enable --schedule hourly
```

### Проверить статус

```bash
./cert_sync.py autosync --status
```

### Просмотр логов

```bash
# Последние 50 строк
./cert_sync.py autosync --logs

# Следить в реальном времени
./cert_sync.py autosync --logs --follow
```

### Отключить

```bash
sudo ./cert_sync.py autosync --disable
```

**Преимущества:**

- ✓ Управление одной командой
- ✓ Интегрировано в систему (systemd)
- ✓ Автоматический запуск после перезагрузки
- ✓ Централизованные логи в journalctl

## Идемпотентность

npm-cert-sync **безопасно запускать часто**:

1. Получает метаданные сертификата с NPM API (`modified_on`)
2. Сравнивает с сохранённой датой в `.cert_metadata/{cert_id}.json`
3. Если даты совпадают - **пропускает копирование**
4. Если разные - копирует и обновляет метаданные

Флаг `--force` игнорирует проверку и всегда копирует файлы.

## Важно: post_command и перезагрузка сервисов

При синхронизации сертификата **обязательно** укажите `post_command` для перезагрузки сервиса:

```yaml
certificates:
  - id: 5
    destination: "/etc/asterisk/keys"
    post_command: "systemctl reload asterisk" # ← КРИТИЧНО!
```

**Что происходит при отсутствии `post_command`:**

```log
WARNING - Сертификат 5: post_command не указан!
          Сервис может продолжать использовать старый сертификат.
```

**Что происходит при ошибке выполнения `post_command`:**

```log
ERROR - Сертификат 5: post_command FAILED!
        Сервис НЕ перезагружен и использует старый сертификат!
```

Синхронизация вернёт код ошибки (1).

**Без перезагрузки сервис не узнает о новом сертификате!** Используйте `post_command` обязательно.

## Примеры для сервисов

### Asterisk с переименованием

```yaml
certificates:
  - id: 5
    domain: "voip.example.com"
    destination: "/etc/asterisk/keys"
    rename_pattern: "{domain}"
    post_command: "chown -R asterisk:asterisk /etc/asterisk/keys && chmod 640 /etc/asterisk/keys/* && fwconsole reload"
```

Права доступа:

```bash
chown -R asterisk:asterisk /etc/asterisk/keys
chmod 640 /etc/asterisk/keys/*
```

### Postfix + Dovecot

```yaml
certificates:
  - id: 7
    domain: "mail.example.com"
    destination: "/etc/postfix/certs"
    post_command: "systemctl reload postfix"

  - id: 8
    domain: "mail.example.com"
    destination: "/etc/dovecot/certs"
    post_command: "systemctl reload dovecot"
```

### OpenVPN без переименования

```yaml
certificates:
  - id: 10
    destination: "/etc/openvpn/certs"
    post_command: "systemctl reload openvpn@server"
```

## Решение проблем

### Ошибка 401 (токен истёк)

```bash
./cert_sync.py init
./cert_sync.py test
```

### Не найден config.yaml

```bash
cp config.example.yaml config.yaml
nano config.yaml
```

### post_command требует sudo

Если скрипт запускается не от root, добавь в `/etc/sudoers` (через `visudo`):

```bash
npmsync ALL=(ALL) NOPASSWD: /bin/systemctl reload asterisk
```

И в config.yaml:

```yaml
post_command: "sudo systemctl reload asterisk"
```

### Отладка

```bash
./cert_sync.py --debug sync        # Детальный вывод с логированием check_if_changed_via_api
tail -f /var/log/npm-cert-sync.log # Просмотр логов
rm -rf .cert_metadata/             # Сбросить кеш метаданных (пересинхронизирует ВСЕ сертификаты)
```

**Пример debug вывода:**

```log
2025-10-20 09:05:39 - DEBUG - Сертификат 5: сравнение modified_on
  API:       2025-10-17T03:58:23.000Z
  Сохранено: 2025-10-17T03:58:23.000Z
  Изменился: False
2025-10-20 09:05:39 - INFO - Сертификат 5 не изменился, пропускаем
```

Если видите `Изменился: True` - значит сертификат был обновлен в NPM.

### Автосинхронизация (autosync)

```bash
# Проверить статус autosync
./cert_sync.py autosync --status

# Посмотреть логи
./cert_sync.py autosync --logs

# Следить за логами в реальном времени
./cert_sync.py autosync --logs --follow

# Если нужна переустановка:
sudo ./cert_sync.py autosync --disable
sudo ./cert_sync.py autosync --enable
```

**Типичные проблемы:**

- Если `autosync --enable` требует пароля - это нормально (необходим sudo для systemd)
- Если логов нет - timer может еще не был запущен, подождите или проверьте `systemctl status npm-cert-sync.timer`
- Для отладки используйте: `sudo systemctl status npm-cert-sync.timer`

### Как это работает

Команда `autosync --enable` автоматически создает:

1. **`run.sh`** - wrapper-скрипт для запуска (в папке с cert_sync.py)
2. Два systemd unit файла в `/etc/systemd/system/`

**`run.sh`** - wrapper-скрипт (генерируется автоматически):

```bash
#!/bin/bash
# Auto-generated wrapper script for npm-cert-sync
set -e

# Найти uv динамически
UV_BIN=$(which uv)
if [ -z "$UV_BIN" ]; then
    echo "Ошибка: uv не найден в PATH" >&2
    exit 127
fi

cd /home/npm-cert-sync
exec "$UV_BIN" run cert_sync.py --config /home/npm-cert-sync/config.yaml sync
```

**`/etc/systemd/system/npm-cert-sync.service`** - сервис для запуска синхронизации

```ini
[Unit]
Description=npm-cert-sync: SSL Certificate Synchronization
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
WorkingDirectory=/home/npm-cert-sync
Environment="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/root/.local/bin:~/.local/bin"
ExecStart=/home/npm-cert-sync/run.sh
SuccessExitStatus=0 2
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

**Важно:** `SuccessExitStatus=0 2` означает, что systemd считает успешными оба кода выхода:

- `0` - нормальный успех (сертификаты синхронизированы)
- `2` - нет изменений (сертификаты не изменились, это тоже успех)

Без этой строки systemd выдаёт ошибку при коде выхода 2, хотя это нормальное состояние.

**`/etc/systemd/system/npm-cert-sync.timer`** - таймер для запуска сервиса по расписанию

```ini
[Unit]
Description=npm-cert-sync Timer
Requires=npm-cert-sync.service

[Timer]
# Ежедневно в 3:00
OnCalendar=*-*-* 03:00:00

# При загрузке системы
OnBootSec=5min

# Рандомизация (чтобы избежать spike нагрузки)
RandomizedDelaySec=2min

[Install]
WantedBy=timers.target
```

### Как работает динамический поиск `uv`

Так как `systemd` запускает сервис в чистом окружении, путь к `uv` может быть не виден.

**Решение состоит из двух частей:**

1. **`Environment="PATH=..."`** в service файле (определяется автоматически)
   - При запуске `autosync --enable`, PATH генерируется динамически
   - Включает `/root/.local/bin` и `~/.local/bin` пользователя, который запустил скрипт
   - Обеспечивает совместимость на разных системах и установках `uv`

2. **Динамический поиск в `run.sh`**
   - Wrapper-скрипт использует `which uv` для поиска полного пути
   - Выводит понятную ошибку, если `uv` не найден (exit code 127)
   - Работает с любой установкой `uv` (pip, apt, официальный инсталлер, uv self)

**Если проблема всё ещё есть**, проверьте где установлен `uv`:

```bash
which uv  # Узнать текущий путь к uv
```

Если `uv` находится в нестандартной директории, отредактируйте вручную `/etc/systemd/system/npm-cert-sync.service` и добавьте эту директорию в переменную `Environment=PATH=...`.

Логи доступны через `journalctl`:

```bash
# Последние 50 строк
journalctl -u npm-cert-sync -n 50

# Следить в реальном времени
journalctl -u npm-cert-sync -f

# Смотреть лог timer-а
journalctl -u npm-cert-sync.timer -f
```

## Разработка

### Окружение

```bash
uv sync --all              # Установить все зависимости (включая dev)
pre-commit install         # Установить pre-commit хуки
```

### Проверки

```bash
uv run ruff format cert_sync.py         # Форматирование
uv run ruff check --fix cert_sync.py    # Линтинг
uv run mypy cert_sync.py                # Type checking
pre-commit run --all-files              # Запуск всех проверок
```

## Коды выхода

| Код | Описание                      |
| --- | ----------------------------- |
| 0   | Успешная синхронизация        |
| 1   | Ошибка                        |
| 2   | Нет изменений (все актуально) |

## Требования

- Python 3.13+
- Доступ к API Nginx Proxy Manager
- Учётные данные NPM (email/пароль)

## Лицензия

MIT
