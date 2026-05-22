#!/usr/bin/env -S uv run
"""
npm-cert-sync: Синхронизация SSL сертификатов из Nginx Proxy Manager.

Легковесный CLI инструмент для получения и синхронизации сертификатов
из Nginx Proxy Manager в локальную файловую систему.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import requests
import yaml

# Константы
DEFAULT_TOKEN_FILE = ".token"
DEFAULT_CERT_METADATA_DIR = ".cert_metadata"
DEFAULT_CONFIG_FILE = "config.yaml"
TIMEOUT = 30

# Настройка логирования
logger = logging.getLogger(__name__)


class NPMClientError(Exception):
    """Ошибка при работе с NPM API."""

    pass


class TokenManagerError(Exception):
    """Ошибка при работе с токеном."""

    pass


class ConfigError(Exception):
    """Ошибка конфигурации."""

    pass


class NPMClient:
    """Клиент для взаимодействия с Nginx Proxy Manager API."""

    def __init__(self, base_url: str, token: str) -> None:
        """Инициализация NPM клиента.

        Args:
            base_url: URL Nginx Proxy Manager
            token: JWT токен для авторизации
        """
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {token}"})

    def get_certificates(self) -> list[dict[str, Any]]:
        """Получить список всех сертификатов.

        Returns:
            Список сертификатов с метаинформацией

        Raises:
            NPMClientError: При ошибке API
        """
        try:
            response = self.session.get(f"{self.base_url}/api/nginx/certificates", timeout=TIMEOUT)
            response.raise_for_status()
            data = response.json()
            if isinstance(data, list):
                res_list = cast(list[dict[str, Any]], data)
                return res_list
            empty_list: list[dict[str, Any]] = []
            return empty_list
        except requests.RequestException as e:
            msg = f"Ошибка получения списка сертификатов: {e}"
            raise NPMClientError(msg) from e

    def get_certificate(self, cert_id: int) -> dict[str, Any]:
        """Получить данные конкретного сертификата.

        Args:
            cert_id: ID сертификата

        Returns:
            Метаинформация о сертификате

        Raises:
            NPMClientError: При ошибке API
        """
        try:
            response = self.session.get(
                f"{self.base_url}/api/nginx/certificates/{cert_id}", timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()
            if isinstance(data, dict):
                res_dict = cast(dict[str, Any], data)
                return res_dict
            empty_dict: dict[str, Any] = {}
            return empty_dict
        except requests.RequestException as e:
            msg = f"Ошибка получения сертификата {cert_id}: {e}"
            raise NPMClientError(msg) from e

    def download_certificate(self, cert_id: int) -> tuple[str, bytes]:
        """Скачать сертификат (полный архив).

        Args:
            cert_id: ID сертификата

        Returns:
            Кортеж (имя файла, содержимое файла в байтах)

        Raises:
            NPMClientError: При ошибке API
        """
        try:
            response = self.session.get(
                f"{self.base_url}/api/nginx/certificates/{cert_id}/download",
                timeout=TIMEOUT,
            )
            response.raise_for_status()

            # Извлечь имя файла из заголовка Content-Disposition
            content_disposition = response.headers.get("Content-Disposition", "")
            filename = "certificate.tar.gz"
            if "filename=" in content_disposition:
                filename = content_disposition.split("filename=")[1].strip('"')

            return filename, response.content
        except requests.RequestException as e:
            msg = f"Ошибка скачивания сертификата {cert_id}: {e}"
            raise NPMClientError(msg) from e

    @staticmethod
    def login(base_url: str, email: str, password: str) -> str:
        """Получить JWT токен через логин.

        Args:
            base_url: URL Nginx Proxy Manager
            email: Email пользователя
            password: Пароль пользователя

        Returns:
            JWT токен

        Raises:
            NPMClientError: При ошибке авторизации
        """
        try:
            response = requests.post(
                f"{base_url.rstrip('/')}/api/tokens",
                json={"identity": email, "secret": password},
                timeout=TIMEOUT,
            )
            response.raise_for_status()
            data: dict[str, Any] = response.json()
            token: str = data.get("token", "")
            if not token:
                raise NPMClientError("Токен не получен из ответа API")
            return token
        except requests.RequestException as e:
            msg = f"Ошибка авторизации: {e}"
            raise NPMClientError(msg) from e


class TokenManager:
    """Управление JWT токеном."""

    def __init__(self, token_file: str = DEFAULT_TOKEN_FILE) -> None:
        """Инициализация менеджера токена.

        Args:
            token_file: Путь к файлу с токеном
        """
        self.token_file = Path(token_file)

    def save_token(self, token: str) -> None:
        """Сохранить токен в файл.

        Args:
            token: JWT токен для сохранения
        """
        self.token_file.write_text(token)
        # Установить права доступа 600 (только для пользователя)
        self.token_file.chmod(0o600)
        logger.info(f"Токен сохранён в {self.token_file}")

    def load_token(self) -> str | None:
        """Загрузить токен из файла.

        Returns:
            JWT токен или None если файл не существует
        """
        if self.token_file.exists():
            return self.token_file.read_text().strip()
        return None

    def is_valid(self) -> bool:
        """Проверить валидность токена (базовая проверка).

        Returns:
            True если токен существует и имеет вид JWT, иначе False
        """
        token = self.load_token()
        if not token:
            return False

        # Базовая проверка формата JWT (три части разделённые точками)
        return token.count(".") == 2


class CertSyncManager:
    """Управление синхронизацией сертификатов."""

    def __init__(self, config: dict[str, Any], npm_client: NPMClient) -> None:
        """Инициализация менеджера синхронизации.

        Args:
            config: Конфигурация из config.yaml
            npm_client: Инициализированный NPM клиент
        """
        self.config = config
        self.npm_client = npm_client
        self.metadata_dir = Path(DEFAULT_CERT_METADATA_DIR)
        self.metadata_dir.mkdir(exist_ok=True)

    def _get_metadata_file(self, cert_id: int) -> Path:
        """Получить путь к файлу метаданных для сертификата.

        Args:
            cert_id: ID сертификата

        Returns:
            Path к файлу метаданных JSON
        """
        return self.metadata_dir / f"{cert_id}.json"

    def _check_if_changed_via_api(self, cert_id: int) -> bool:
        """Проверить, изменился ли сертификат через API метаданные.

        Args:
            cert_id: ID сертификата

        Returns:
            True если сертификат изменился, иначе False

        Raises:
            NPMClientError: При ошибке получения метаданных с API
        """
        try:
            cert_info = self.npm_client.get_certificate(cert_id)
            modified_on = cert_info.get("modified_on")

            if not modified_on:
                logger.warning(f"Не удалось получить modified_on для сертификата {cert_id}")
                return True

            metadata_file = self._get_metadata_file(cert_id)

            if not metadata_file.exists():
                logger.debug(
                    f"Сертификат {cert_id}: файл метаданных не найден, будет синхронизирован"
                )
                return True

            saved_metadata = json.loads(metadata_file.read_text())
            saved_modified_on = saved_metadata.get("modified_on")

            has_changed = modified_on != saved_modified_on
            logger.debug(
                f"Сертификат {cert_id}: сравнение modified_on\n"
                f"  API:      {modified_on}\n"
                f"  Сохранено: {saved_modified_on}\n"
                f"  Изменился: {has_changed}"
            )

            return has_changed  # type: ignore[no-any-return]
        except (json.JSONDecodeError, KeyError) as e:
            logger.warning(
                f"Ошибка чтения метаданных для {cert_id}: {e}, будет пересинхронизирован"
            )
            return True

    def _save_metadata(self, cert_id: int, modified_on: str) -> None:
        """Сохранить метаданные сертификата.

        Args:
            cert_id: ID сертификата
            modified_on: Дата/время изменения с API
        """
        metadata = {
            "modified_on": modified_on,
            "last_sync_time": datetime.now(UTC).isoformat(),
        }
        metadata_file = self._get_metadata_file(cert_id)
        metadata_file.write_text(json.dumps(metadata, indent=2))

    def _copy_files(
        self,
        content: bytes,
        dest: str,
        rename_pattern: str | None,
        domain: str = "unknown",
        cert_id: int | None = None,
    ) -> None:
        """Копировать файлы сертификата в пункт назначения.

        Args:
            content: Содержимое архива сертификата (tar.gz или ZIP)
            dest: Путь к пункту назначения
            rename_pattern: Паттерн переименования ({domain}, {cert_id})
            domain: Доменное имя для подстановки в паттерн
            cert_id: ID сертификата для подстановки в паттерн

        Raises:
            OSError: Если не удалось создать директорию или распаковать архив
        """

        # Маппинг типов файлов для преобразования имён
        file_type_map = {
            "fullchain": "crt",
            "privkey": "key",
            "chain": "ca",
        }

        dest_path = Path(dest)
        dest_path.mkdir(parents=True, exist_ok=True)

        def safe_extract_zip(zf: zipfile.ZipFile, dest_dir: Path) -> None:
            for member in zf.infolist():
                member_path = Path(member.filename)
                if member_path.is_absolute() or ".." in member_path.parts:
                    logger.warning(f"Пропущен небезопасный файл в ZIP: {member.filename}")
                    continue
                try:
                    target_file = (dest_dir / member_path).resolve()
                    if not target_file.is_relative_to(dest_dir.resolve()):
                        logger.warning(f"Пропущен небезопасный путь в ZIP: {member.filename}")
                        continue
                except Exception:
                    logger.warning(f"Ошибка проверки пути ZIP: {member.filename}")
                    continue
                zf.extract(member, dest_dir)

        def safe_extract_tar(tar: tarfile.TarFile, dest_dir: Path) -> None:
            safe_members: list[tarfile.TarInfo] = []
            for member in tar.getmembers():
                if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
                    logger.warning(f"Пропущен нестандартный tar-entry: {member.name}")
                    continue
                member_path = Path(member.name)
                if member_path.is_absolute() or ".." in member_path.parts:
                    logger.warning(f"Пропущен небезопасный файл в Tar: {member.name}")
                    continue
                try:
                    target_file = (dest_dir / member_path).resolve()
                    if not target_file.is_relative_to(dest_dir.resolve()):
                        logger.warning(f"Пропущен небезопасный путь в Tar: {member.name}")
                        continue
                except Exception:
                    logger.warning(f"Ошибка проверки пути Tar: {member.name}")
                    continue
                safe_members.append(member)
            tar.extractall(dest_dir, members=safe_members)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            archive_path = tmp_path / "archive"
            archive_path.write_bytes(content)

            # Определить тип архива по магическим числам
            is_zip = content[:2] == b"PK"

            try:
                if is_zip:
                    # Распаковать ZIP архив
                    logger.debug("Обнаружен ZIP архив")
                    with zipfile.ZipFile(archive_path, "r") as zf:
                        safe_extract_zip(zf, tmp_path)
                else:
                    # Распаковать tar.gz архив
                    logger.debug("Обнаружен tar.gz архив")
                    with tarfile.open(archive_path, "r:gz") as tar:
                        safe_extract_tar(tar, tmp_path)
            except (tarfile.ReadError, zipfile.BadZipFile) as e:
                # Попробовать альтернативный формат
                try:
                    if is_zip:
                        logger.debug("Попытка открыть как tar.gz")
                        with tarfile.open(archive_path, "r:gz") as tar:
                            safe_extract_tar(tar, tmp_path)
                    else:
                        logger.debug("Попытка открыть как ZIP")
                        with zipfile.ZipFile(archive_path, "r") as zf:
                            safe_extract_zip(zf, tmp_path)
                except Exception as fallback_error:
                    msg = f"Не удалось распаковать архив: {e}, {fallback_error}"
                    raise OSError(msg) from fallback_error

            # Копировать файлы из извлеченного архива в пункт назначения
            for item in tmp_path.rglob("*"):
                if item.is_file():
                    rel_path = item.relative_to(tmp_path)

                    # Пропустить сам архив, служебные файлы и fullchain (используем отдельные файлы)
                    if (
                        rel_path.name
                        in (
                            "archive",
                            "certificate.tar.gz",
                            "cert.tar.gz",
                        )
                        or "cert" in item.stem
                    ):
                        continue

                    # Применить переименование если указан паттерн
                    target_path: Path
                    if rename_pattern:
                        # Подставить переменные в паттерн
                        base_name = rename_pattern.format(domain=domain, cert_id=cert_id)

                        # Определить тип файла для преобразования расширения
                        file_stem = item.stem  # имя без расширения (напр. cert2 -> cert)
                        # Извлечь тип файла (напр. cert2 -> cert, privkey2 -> privkey)
                        file_type = "".join([c for c in file_stem if not c.isdigit()]) or "crt"

                        # Преобразовать тип файла используя маппинг
                        new_ext = file_type_map.get(file_type, file_type)
                        target_name = f"{base_name}.{new_ext}"
                        target_path = dest_path / target_name
                    else:
                        target_path = dest_path / item.name

                    shutil.copy2(item, target_path)
                    logger.debug(f"Скопирован файл: {target_path}")

    def _execute_post_command(self, command: str | None) -> None:
        """Выполнить команду после синхронизации.

        Args:
            command: Команда для выполнения

        Raises:
            RuntimeError: При ошибке выполнения команды
        """
        if not command:
            return

        try:
            logger.debug(f"Выполнение команды: {command}")
            subprocess.run(command, shell=True, check=True, capture_output=True)
            logger.info(f"Команда выполнена: {command}")
        except subprocess.CalledProcessError as e:
            msg = f"Ошибка выполнения команды '{command}': {e}"
            raise RuntimeError(msg) from e

    def sync_certificate(self, cert_config: dict[str, Any], force: bool = False) -> dict[str, Any]:
        """Синхронизировать один сертификат.

        Args:
            cert_config: Конфигурация сертификата из config.yaml
            force: Принудительная синхронизация (игнорировать хеши)

        Returns:
            Словарь с результатом синхронизации
        """
        cert_id = cert_config.get("id")
        destination = cert_config.get("destination")
        rename_pattern = cert_config.get("rename_pattern")
        post_command = cert_config.get("post_command")
        domain = cert_config.get("domain", "unknown")

        if not cert_id or not destination:
            msg = "Отсутствуют обязательные поля: id и destination"
            logger.error(msg)
            return {"cert_id": cert_id, "status": "error", "message": msg}

        try:
            # Получить метаданные для проверки изменений
            logger.debug(f"Получение информации о сертификате {cert_id}...")
            cert_info = self.npm_client.get_certificate(cert_id)
            modified_on = cert_info.get("modified_on")

            # Проверить, изменился ли сертификат
            if not force:
                metadata_file = self._get_metadata_file(cert_id)
                if metadata_file.exists():
                    try:
                        saved_metadata = json.loads(metadata_file.read_text())
                        saved_modified_on = saved_metadata.get("modified_on")
                        if modified_on and modified_on == saved_modified_on:
                            logger.info(f"Сертификат {cert_id} не изменился, пропускаем")
                            return {
                                "cert_id": cert_id,
                                "status": "skipped",
                                "message": "No changes",
                            }
                    except Exception as e:
                        logger.warning(
                            f"Ошибка чтения метаданных для {cert_id}: {e}, будет пересинхронизирован"
                        )

            # Скачать сертификат
            logger.info(f"Загрузка сертификата {cert_id} ({domain})...")
            _, content = self.npm_client.download_certificate(cert_id)

            # Копировать файлы
            logger.info(f"Копирование сертификата {cert_id} в {destination}...")
            self._copy_files(content, destination, rename_pattern, domain=domain, cert_id=cert_id)

            # Сохранить метаданные
            if modified_on:
                self._save_metadata(cert_id, modified_on)

            # Выполнить post-sync команду
            if not post_command:
                logger.warning(
                    f"⚠️  Сертификат {cert_id}: post_command не указан! "
                    f"Сервис может продолжать использовать старый сертификат."
                )
            else:
                try:
                    self._execute_post_command(post_command)
                except RuntimeError as e:
                    logger.error(
                        f"⚠️  Сертификат {cert_id}: post_command FAILED! "
                        f"Сервис НЕ перезагружен и использует старый сертификат! "
                        f"Ошибка: {e}"
                    )
                    return {
                        "cert_id": cert_id,
                        "status": "partial_success",
                        "message": f"Синхронизирован, но перезагрузка не удалась: {e}",
                    }

            logger.info(f"Сертификат {cert_id} успешно синхронизирован")
            return {"cert_id": cert_id, "status": "success", "message": "Synchronized"}

        except (OSError, NPMClientError, RuntimeError) as e:
            logger.error(f"Ошибка синхронизации сертификата {cert_id}: {e}")
            return {"cert_id": cert_id, "status": "error", "message": str(e)}

    def sync_all(self, force: bool = False, cert_id: int | None = None) -> dict[str, Any]:
        """Синхронизировать все сертификаты или конкретный.

        Args:
            force: Принудительная синхронизация
            cert_id: ID конкретного сертификата (опционально)

        Returns:
            Словарь с результатами синхронизации
        """
        certificates = self.config.get("certificates", [])

        if cert_id is not None:
            # Фильтровать только нужный сертификат
            certificates = [c for c in certificates if c.get("id") == cert_id]
            if not certificates:
                logger.warning(f"Сертификат с ID {cert_id} не найден в конфигурации")
                return {"status": "error", "message": f"Certificate {cert_id} not found"}

        results: list[dict[str, Any]] = []
        for cert in certificates:
            result = self.sync_certificate(cert, force=force)
            results.append(result)

        return {"status": "completed", "results": results}


class AutoSyncManager:
    """Управление автоматической синхронизацией через systemd timer."""

    SERVICE_NAME = "npm-cert-sync"
    SERVICE_FILE = f"/etc/systemd/system/{SERVICE_NAME}.service"
    TIMER_FILE = f"/etc/systemd/system/{SERVICE_NAME}.timer"

    def __init__(self, script_path: str, config_file: str) -> None:
        """Инициализация менеджера автосинхронизации.

        Args:
            script_path: Путь к скрипту cert_sync.py
            config_file: Путь к файлу конфигурации
        """
        self.script_path = Path(script_path).resolve()
        self.config_file = config_file
        self.wrapper_script = self.script_path.parent / "run.sh"

        # Определить PATH для systemd (включить директорию текущего пользователя)
        user_local_bin = Path.home() / ".local" / "bin"
        self.systemd_path = f"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/root/.local/bin:{user_local_bin}"

    def _check_root(self) -> None:
        """Проверить наличие root прав.

        Raises:
            PermissionError: Если не запущен от root
        """
        if os.geteuid() != 0:
            msg = "Требуются root права. Запустите: sudo ./cert_sync.py autosync --enable"
            raise PermissionError(msg)

    def _generate_wrapper_script(self) -> str:
        """Сгенерировать содержимое wrapper-скрипта.

        Returns:
            Содержимое run.sh скрипта
        """
        return f"""#!/bin/bash
# Auto-generated wrapper script for npm-cert-sync
set -e

# Найти uv динамически
UV_BIN=$(which uv)
if [ -z "$UV_BIN" ]; then
    echo "Ошибка: uv не найден в PATH" >&2
    exit 127
fi

cd "{self.script_path.parent}"
exec "$UV_BIN" run "{self.script_path.name}" --config "{self.config_file}" sync
"""

    def _generate_service_content(self) -> str:
        """Сгенерировать содержимое .service файла.

        Returns:
            Содержимое service файла
        """
        return f"""[Unit]
Description=npm-cert-sync: SSL Certificate Synchronization
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
WorkingDirectory={self.script_path.parent}
Environment="PATH={self.systemd_path}"
ExecStart={self.wrapper_script}
SuccessExitStatus=0 2
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""

    def _generate_timer_content(self, schedule: str = "daily") -> str:
        """Сгенерировать содержимое .timer файла.

        Args:
            schedule: Тип расписания (daily, hourly)

        Returns:
            Содержимое timer файла
        """
        # Определить расписание OnCalendar
        calendar_spec = "*-*-* 03:00:00"  # По умолчанию ежедневно в 3:00
        if schedule == "hourly":
            calendar_spec = "*-*-* *:00:00"
        if schedule == "eminute":
            calendar_spec = "*-*-* *:*:00"

        return f"""[Unit]
Description=npm-cert-sync Timer
Requires={self.SERVICE_NAME}.service

[Timer]
# Ежедневно в 3:00
OnCalendar={calendar_spec}

# При загрузке системы
OnBootSec=5min

# Рандомизация (чтобы избежать spike нагрузки)
RandomizedDelaySec=2min

[Install]
WantedBy=timers.target
"""

    def enable(self, schedule: str = "daily") -> None:
        """Включить автосинхронизацию.

        Args:
            schedule: Расписание (daily, hourly)

        Raises:
            PermissionError: Если нет root прав
            RuntimeError: Если ошибка при создании unit файлов или включении timer
        """
        self._check_root()

        try:
            logger.info("Создание wrapper-скрипта...")

            # Создать wrapper скрипт
            self.wrapper_script.write_text(self._generate_wrapper_script())
            self.wrapper_script.chmod(0o755)  # Сделать исполняемым
            logger.debug(f"Wrapper скрипт создан: {self.wrapper_script}")

            logger.info("Создание systemd unit файлов...")

            # Создать service файл
            Path(self.SERVICE_FILE).write_text(self._generate_service_content())
            logger.debug(f"Service файл создан: {self.SERVICE_FILE}")

            # Создать timer файл
            Path(self.TIMER_FILE).write_text(self._generate_timer_content(schedule))
            logger.debug(f"Timer файл создан: {self.TIMER_FILE}")

            # Перезагрузить конфигурацию systemd
            logger.info("Перезагрузка systemd конфигурации...")
            subprocess.run(
                ["systemctl", "daemon-reload"],
                check=True,
                capture_output=True,
            )

            # Включить timer
            logger.info(f"Включение {self.SERVICE_NAME}.timer...")
            subprocess.run(
                ["systemctl", "enable", f"{self.SERVICE_NAME}.timer"],
                check=True,
                capture_output=True,
            )

            # Запустить timer
            logger.info(f"Запуск {self.SERVICE_NAME}.timer...")
            subprocess.run(
                ["systemctl", "start", f"{self.SERVICE_NAME}.timer"],
                check=True,
                capture_output=True,
            )

            logger.info("✓ Автосинхронизация успешно включена")

        except subprocess.CalledProcessError as e:
            msg = f"Ошибка при работе с systemctl: {e}"
            raise RuntimeError(msg) from e
        except OSError as e:
            msg = f"Ошибка при создании unit файлов: {e}"
            raise RuntimeError(msg) from e

    def disable(self) -> None:
        """Отключить автосинхронизацию.

        Raises:
            PermissionError: Если нет root прав
            RuntimeError: Если ошибка при отключении timer
        """
        self._check_root()

        try:
            logger.info(f"Остановка {self.SERVICE_NAME}.timer...")
            subprocess.run(
                ["systemctl", "stop", f"{self.SERVICE_NAME}.timer"],
                check=True,
                capture_output=True,
            )

            logger.info(f"Отключение {self.SERVICE_NAME}.timer...")
            subprocess.run(
                ["systemctl", "disable", f"{self.SERVICE_NAME}.timer"],
                check=True,
                capture_output=True,
            )

            logger.info(f"Отключение {self.SERVICE_NAME}.service...")
            subprocess.run(
                ["systemctl", "disable", f"{self.SERVICE_NAME}.service"],
                check=True,
                capture_output=True,
            )

            # Удалить unit файлы
            if Path(self.SERVICE_FILE).exists():
                Path(self.SERVICE_FILE).unlink()
                logger.debug(f"Service файл удалён: {self.SERVICE_FILE}")

            if Path(self.TIMER_FILE).exists():
                Path(self.TIMER_FILE).unlink()
                logger.debug(f"Timer файл удалён: {self.TIMER_FILE}")

            # Удалить wrapper скрипт
            if self.wrapper_script.exists():
                self.wrapper_script.unlink()
                logger.debug(f"Wrapper скрипт удалён: {self.wrapper_script}")

            # Перезагрузить конфигурацию systemd
            subprocess.run(
                ["systemctl", "daemon-reload"],
                check=True,
                capture_output=True,
            )

            logger.info("✓ Автосинхронизация успешно отключена")

        except subprocess.CalledProcessError as e:
            msg = f"Ошибка при работе с systemctl: {e}"
            raise RuntimeError(msg) from e
        except OSError as e:
            msg = f"Ошибка при удалении unit файлов: {e}"
            raise RuntimeError(msg) from e

    def status(self) -> dict[str, Any]:
        """Получить статус автосинхронизации.

        Returns:
            Словарь со статусом timer и service
        """
        try:
            # Проверить активность timer
            result = subprocess.run(
                ["systemctl", "is-active", f"{self.SERVICE_NAME}.timer"],
                capture_output=True,
                text=True,
            )
            is_active = result.returncode == 0

            # Получить информацию о timer
            timer_info = {}
            if is_active:
                try:
                    result = subprocess.run(
                        [
                            "systemctl",
                            "show",
                            f"{self.SERVICE_NAME}.timer",
                            "-p",
                            "NextElapseUSecMonotonic",
                            "-p",
                            "LastTriggerUSec",
                        ],
                        capture_output=True,
                        text=True,
                    )
                    timer_info["raw"] = result.stdout
                except Exception:
                    pass

            # Проверить существование файлов
            service_exists = Path(self.SERVICE_FILE).exists()
            timer_exists = Path(self.TIMER_FILE).exists()
            wrapper_exists = self.wrapper_script.exists()

            return {
                "is_active": is_active,
                "service_exists": service_exists,
                "timer_exists": timer_exists,
                "wrapper_exists": wrapper_exists,
                "timer_info": timer_info,
            }

        except Exception as e:
            logger.debug(f"Ошибка при получении статуса: {e}")
            return {
                "is_active": False,
                "service_exists": Path(self.SERVICE_FILE).exists(),
                "timer_exists": Path(self.TIMER_FILE).exists(),
                "wrapper_exists": self.wrapper_script.exists(),
                "timer_info": {},
            }

    def get_logs(self, lines: int = 50, follow: bool = False) -> None:
        """Показать логи из journalctl.

        Args:
            lines: Количество строк для вывода
            follow: Если True, следить за логами в реальном времени

        Raises:
            RuntimeError: Если ошибка при работе с journalctl
        """
        try:
            cmd = ["journalctl", "-u", self.SERVICE_NAME, "-n", str(lines)]

            if follow:
                cmd.append("-f")

            subprocess.run(cmd, check=True)

        except subprocess.CalledProcessError as e:
            msg = f"Ошибка при получении логов: {e}"
            raise RuntimeError(msg) from e
        except FileNotFoundError:
            msg = "journalctl не найден в системе"
            raise RuntimeError(msg) from None


def load_config(config_file: str = DEFAULT_CONFIG_FILE) -> dict[str, Any]:
    """Загрузить конфигурацию из YAML файла.

    Args:
        config_file: Путь к файлу конфигурации

    Returns:
        Словарь с конфигурацией

    Raises:
        ConfigError: При ошибке загрузки конфигурации
    """
    config_path = Path(config_file)

    if not config_path.exists():
        msg = f"Файл конфигурации не найден: {config_file}\n"
        msg += "Скопируй config.example.yaml в config.yaml и отредактируй его"
        raise ConfigError(msg)

    try:
        with open(config_path) as f:
            raw_data = yaml.safe_load(f)

        # Валидация конфигурации
        if not raw_data or not isinstance(raw_data, dict):
            raise ConfigError("Конфигурация пуста")

        config_data = cast(dict[str, Any], raw_data)

        if "npm" not in config_data or "url" not in config_data.get("npm", {}):
            raise ConfigError("Отсутствует npm.url в конфигурации")

        if "certificates" not in config_data:
            raise ConfigError("Отсутствует раздел certificates в конфигурации")

        return config_data
    except yaml.YAMLError as e:
        msg = f"Ошибка парсинга YAML: {e}"
        raise ConfigError(msg) from e


def get_npm_client(config: dict[str, Any]) -> NPMClient:
    """Получить аутентифицированный NPM клиент, обновляя токен при необходимости.

    Args:
        config: Словарь конфигурации

    Returns:
        Инициализированный NPMClient

    Raises:
        TokenManagerError: Если токен отсутствует и учетные данные не настроены
        NPMClientError: При ошибке автоматической авторизации
    """
    base_url = config["npm"]["url"]
    token_mgr = TokenManager()
    token = token_mgr.load_token()

    # Проверить срок действия токена
    token_expired = True
    if token:
        try:
            parts = token.split(".")
            if len(parts) == 3:
                payload_b64 = parts[1]
                payload_b64 += "=" * (4 - len(payload_b64) % 4)
                payload_json = base64.urlsafe_b64decode(payload_b64).decode("utf-8")
                payload = json.loads(payload_json)
                exp = payload.get("exp")
                if exp is not None:
                    # Считаем токен истекшим, если осталось менее 5 минут
                    if exp > (time.time() + 300):
                        token_expired = False
                        logger.debug("Используется существующий валидный токен")
                else:
                    # Если exp нет в токене, считаем его валидным по умолчанию
                    token_expired = False
        except Exception as e:
            logger.debug(f"Ошибка проверки срока действия токена: {e}")

    if token and not token_expired:
        return NPMClient(base_url, token)

    # Токен просрочен или отсутствует. Пробуем получить новые учетные данные.
    email = os.environ.get("NPM_EMAIL") or config["npm"].get("email")
    password = os.environ.get("NPM_PASSWORD") or config["npm"].get("password")

    if email and password:
        try:
            if token:
                logger.info("Срок действия токена истек. Выполняется автоматическое обновление...")
            else:
                logger.info("Токен не найден. Выполняется автоматический вход...")

            new_token = NPMClient.login(base_url, email, password)
            token_mgr.save_token(new_token)
            return NPMClient(base_url, new_token)
        except Exception as e:
            if token:
                logger.warning(
                    f"⚠️ Автоматическое обновление токена не удалось ({e}). "
                    f"Попытка использовать старый токен..."
                )
                return NPMClient(base_url, token)
            raise NPMClientError(f"Автоматический вход не удался: {e}") from e

    if not token:
        raise TokenManagerError(
            "Токен не найден. Укажите npm.email и npm.password в config.yaml, "
            "задайте переменные окружения NPM_EMAIL/NPM_PASSWORD или выполните './cert_sync.py init'"
        )

    logger.warning(
        "⚠️ Срок действия токена истек, но учетные данные для обновления не найдены "
        "в конфигурации или окружении. Попытка использовать старый токен..."
    )
    return NPMClient(base_url, token)


def setup_logging(debug: bool = False) -> None:
    """Настроить логирование.

    Args:
        debug: Если True, установить DEBUG уровень
    """
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def main() -> int:
    """Главная функция CLI приложения.

    Returns:
        Exit code (0 - успех, 1 - ошибка, 2 - нет изменений)
    """
    parser = argparse.ArgumentParser(
        description="Синхронизация SSL сертификатов из Nginx Proxy Manager"
    )
    parser.add_argument("--debug", action="store_true", help="Режим отладки")
    parser.add_argument("--config", default=DEFAULT_CONFIG_FILE, help="Путь к файлу конфигурации")

    subparsers = parser.add_subparsers(dest="command", help="Команда для выполнения")

    # Команда init
    subparsers.add_parser("init", help="Первичная настройка (получение токена)")

    # Команда sync
    sync_parser = subparsers.add_parser("sync", help="Синхронизировать сертификаты")
    sync_parser.add_argument(
        "--force", "-f", action="store_true", help="Принудительная синхронизация"
    )
    sync_parser.add_argument(
        "--cert-id", type=int, help="Синхронизировать только конкретный сертификат"
    )

    # Команда list
    list_parser = subparsers.add_parser("list", help="Показать доступные сертификаты")
    list_parser.add_argument(
        "--verbose", "-v", action="store_true", help="Подробный вывод с полной информацией"
    )

    # Команда test
    subparsers.add_parser("test", help="Проверить подключение к NPM")

    # Команда autosync
    autosync_parser = subparsers.add_parser("autosync", help="Управление автосинхронизацией")
    autosync_parser.add_argument("--enable", action="store_true", help="Включить автосинхронизацию")
    autosync_parser.add_argument(
        "--disable", action="store_true", help="Отключить автосинхронизацию"
    )
    autosync_parser.add_argument(
        "--status", action="store_true", help="Показать статус автосинхронизации"
    )
    autosync_parser.add_argument("--logs", action="store_true", help="Показать логи")
    autosync_parser.add_argument(
        "--follow", "-f", action="store_true", help="Следить за логами в реальном времени"
    )
    autosync_parser.add_argument(
        "--schedule",
        default="daily",
        choices=["daily", "hourly", "eminute"],
        help="Расписание: daily (3:00) или hourly",
    )

    args = parser.parse_args()
    setup_logging(args.debug)

    try:
        if args.command == "init":
            return cmd_init(args.config)

        elif args.command == "sync":
            return cmd_sync(args.config, args.force, args.cert_id)

        elif args.command == "list":
            return cmd_list(args.config, args.verbose)

        elif args.command == "test":
            return cmd_test(args.config)

        elif args.command == "autosync":
            return cmd_autosync(args)

        else:
            parser.print_help()
            return 0

    except (ConfigError, NPMClientError, TokenManagerError) as e:
        logger.error(f"Ошибка: {e}")
        return 1
    except Exception as e:
        logger.exception(f"Неожиданная ошибка: {e}")
        return 1


def cmd_init(config_file: str = DEFAULT_CONFIG_FILE) -> int:
    """Команда: инициализация (получение токена).

    Args:
        config_file: Путь к файлу конфигурации

    Returns:
        Exit code
    """
    logger.info("Инициализация npm-cert-sync")

    try:
        config = load_config(config_file)
    except ConfigError as e:
        logger.error(f"Ошибка конфигурации: {e}")
        return 1

    base_url = config["npm"]["url"]

    # Запросить учетные данные
    print("\nВведите учетные данные для Nginx Proxy Manager:")
    email = input("Email: ").strip()
    password = input("Пароль: ").strip()

    if not email or not password:
        logger.error("Email и пароль обязательны")
        return 1

    try:
        logger.info(f"Авторизация в {base_url}...")
        token = NPMClient.login(base_url, email, password)

        token_mgr = TokenManager()
        token_mgr.save_token(token)

        logger.info("✓ Токен успешно получен и сохранён")
        return 0

    except NPMClientError as e:
        logger.error(f"Ошибка авторизации: {e}")
        return 1


def cmd_sync(config_file: str, force: bool = False, cert_id: int | None = None) -> int:
    """Команда: синхронизировать сертификаты.

    Args:
        config_file: Путь к конфигурации
        force: Принудительная синхронизация
        cert_id: ID конкретного сертификата

    Returns:
        Exit code
    """
    try:
        config = load_config(config_file)
        npm_client = get_npm_client(config)
        sync_mgr = CertSyncManager(config, npm_client)

        logger.info("Начало синхронизации сертификатов...")
        result = sync_mgr.sync_all(force=force, cert_id=cert_id)

        if result["status"] == "error":
            return 1

        # Проверить результаты синхронизации
        results = result.get("results", [])

        # Подсчитать успешные, частичные и ошибки
        has_success = any(r["status"] == "success" for r in results)
        has_partial = any(r["status"] == "partial_success" for r in results)
        has_errors = any(r["status"] == "error" for r in results)

        # Если были ошибки или только частичные успехи - вернуть код ошибки
        if has_errors:
            return 1

        if has_partial and not has_success:
            return 1

        # Если нет изменений
        if not has_success and not has_partial:
            logger.info("Изменений не обнаружено")
            return 2

        logger.info("✓ Синхронизация завершена")
        return 0

    except (ConfigError, TokenManagerError) as e:
        logger.error(f"Ошибка: {e}")
        return 1


def cmd_list(config_file: str, verbose: bool = False) -> int:
    """Команда: показать доступные сертификаты.

    Args:
        config_file: Путь к конфигурации
        verbose: Флаг подробного вывода

    Returns:
        Exit code
    """
    try:
        config = load_config(config_file)
        npm_client = get_npm_client(config)

        logger.info("Получение списка сертификатов...")
        certificates = npm_client.get_certificates()

        if not certificates:
            print("\nНет доступных сертификатов в Nginx Proxy Manager\n")
            return 0

        if verbose:
            # Подробный режим
            print("\nДоступные сертификаты в Nginx Proxy Manager:\n")
            for cert in certificates:
                cert_id = cert.get("id")
                nice_name = cert.get("nice_name", "N/A")
                domain_names = cert.get("domain_names", [])
                provider = cert.get("provider", "N/A")
                expiry_date = cert.get("expires_on")
                created_on = cert.get("created_on")
                modified_on = cert.get("modified_on")
                is_renewal_due = cert.get("meta", {}).get("is_renewal_due", False)

                # Форматирование дат
                def format_date(date_str: str | None) -> str:
                    if not date_str:
                        return "N/A"
                    try:
                        # Парсить ISO формат
                        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                        return dt.strftime("%Y-%m-%d %H:%M:%S")
                    except (ValueError, AttributeError):
                        return date_str

                # Вычислить дни до истечения
                days_to_expiry = "N/A"
                if expiry_date:
                    try:
                        exp_dt = datetime.fromisoformat(expiry_date.replace("Z", "+00:00"))
                        now = datetime.now(UTC)
                        delta = exp_dt - now
                        days_to_expiry = str(delta.days)
                    except (ValueError, AttributeError):
                        pass

                renewal_status = "⚠️ Требует обновления" if is_renewal_due else "✓ OK"
                all_domains = ", ".join(domain_names) if domain_names else "N/A"

                print(f"─── Сертификат #{cert_id} ───────────────────────────────────")
                print(f"  Name:           {nice_name}")
                print(f"  Domains:        {all_domains} ({len(domain_names)} total)")
                print(f"  Provider:       {provider}")
                print(f"  Expiry:         {format_date(expiry_date)} (через {days_to_expiry} дней)")
                print(f"  Created:        {format_date(created_on)}")
                print(f"  Modified:       {format_date(modified_on)}")
                print(f"  Status:         {renewal_status}")
                print()
        else:
            # Обычный режим
            print("\nДоступные сертификаты в Nginx Proxy Manager:\n")
            print(f"{'ID':<5} {'Domain':<30} {'Expiry':<12} {'Days':<6} {'Status':<20}")
            print("-" * 75)

            for cert in certificates:
                cert_id = cert.get("id")
                domain_names = cert.get("domain_names", ["unknown"])
                domain = domain_names[0] if domain_names else "unknown"
                expiry_date = cert.get("expires_on")
                is_renewal_due = cert.get("meta", {}).get("is_renewal_due", False)

                # Форматирование даты
                expiry_str = "N/A"
                days_str = "N/A"
                if expiry_date:
                    try:
                        exp_dt = datetime.fromisoformat(expiry_date.replace("Z", "+00:00"))
                        expiry_str = exp_dt.strftime("%Y-%m-%d")
                        now = datetime.now(UTC)
                        delta = exp_dt - now
                        days_str = str(delta.days)
                    except (ValueError, AttributeError):
                        pass

                renewal_status = "⚠️ Требует обновления" if is_renewal_due else "✓ OK"

                print(
                    f"{cert_id:<5} {domain[:28]:<30} {expiry_str:<12} "
                    f"{days_str:<6} {renewal_status:<20}"
                )

            print()

        return 0

    except (ConfigError, TokenManagerError, NPMClientError) as e:
        logger.error(f"Ошибка: {e}")
        return 1


def cmd_test(config_file: str) -> int:
    """Команда: проверить подключение к NPM.

    Args:
        config_file: Путь к конфигурации

    Returns:
        Exit code
    """
    try:
        config = load_config(config_file)
        npm_client = get_npm_client(config)

        logger.info(f"Проверка подключения к {npm_client.base_url}...")
        certificates = npm_client.get_certificates()

        print("\n✓ Подключение успешно!")
        print(f"  URL: {npm_client.base_url}")
        print(f"  Доступных сертификатов: {len(certificates)}\n")
        return 0

    except (ConfigError, TokenManagerError, NPMClientError) as e:
        logger.error(f"Ошибка: {e}")
        return 1


def cmd_autosync(args: argparse.Namespace) -> int:
    """Команда: управление автосинхронизацией.

    Args:
        args: Распарсенные аргументы командной строки

    Returns:
        Exit code
    """
    script_path = sys.argv[0]
    manager = AutoSyncManager(script_path, args.config)

    try:
        if args.enable:
            logger.info(f"Включение автосинхронизации (расписание: {args.schedule})...")
            manager.enable(schedule=args.schedule)
            return 0

        elif args.disable:
            logger.info("Отключение автосинхронизации...")
            manager.disable()
            return 0

        elif args.logs:
            manager.get_logs(follow=args.follow)
            return 0

        elif args.status or (not args.enable and not args.disable and not args.logs):
            # Показать статус (по умолчанию если нет флагов)
            status = manager.status()

            if status["is_active"]:
                print("\n✓ Статус: АКТИВНА")
            else:
                print("\n✗ Статус: ОТКЛЮЧЕНА")

            print(
                f"  Service файл:  {'✓ существует' if status['service_exists'] else '✗ не найден'}"
            )
            print(f"  Timer файл:    {'✓ существует' if status['timer_exists'] else '✗ не найден'}")
            print(
                f"  Wrapper скрипт: {'✓ существует' if status['wrapper_exists'] else '✗ не найден'}"
            )

            if status["is_active"]:
                print("\n  Для просмотра логов: ./cert_sync.py autosync --logs")
                print("  Для отключения: sudo ./cert_sync.py autosync --disable\n")
            else:
                print("\n  Для включения: sudo ./cert_sync.py autosync --enable\n")

            return 0

        else:
            return 0

    except PermissionError as e:
        logger.error(str(e))
        return 1
    except Exception as e:
        logger.error(f"Ошибка: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
