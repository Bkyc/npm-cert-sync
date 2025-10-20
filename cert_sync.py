#!/usr/bin/env python3
"""
npm-cert-sync: Синхронизация SSL сертификатов из Nginx Proxy Manager.

Легковесный CLI инструмент для получения и синхронизации сертификатов
из Nginx Proxy Manager в локальную файловую систему.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import requests
import yaml

# Константы
DEFAULT_TOKEN_FILE = ".token"
DEFAULT_CERT_HASH_DIR = ".cert_hash"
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
            response = self.session.get(
                f"{self.base_url}/api/nginx/certificates", timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()
            return data if isinstance(data, list) else []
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
            return data if isinstance(data, dict) else {}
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
        self.hash_dir = Path(DEFAULT_CERT_HASH_DIR)
        self.hash_dir.mkdir(exist_ok=True)

    def _get_hash_file(self, cert_id: int) -> Path:
        """Получить путь к файлу хеша для сертификата.

        Args:
            cert_id: ID сертификата

        Returns:
            Path к файлу хеша
        """
        return self.hash_dir / f"{cert_id}.hash"

    def _compute_hash(self, content: bytes) -> str:
        """Вычислить SHA256 хеш содержимого.

        Args:
            content: Содержимое файла в байтах

        Returns:
            Хеш в формате hex строки
        """
        return hashlib.sha256(content).hexdigest()

    def _check_if_changed(self, content: bytes, cert_id: int) -> bool:
        """Проверить, изменился ли сертификат.

        Args:
            content: Новое содержимое сертификата
            cert_id: ID сертификата

        Returns:
            True если сертификат изменился, иначе False
        """
        new_hash = self._compute_hash(content)
        hash_file = self._get_hash_file(cert_id)

        if not hash_file.exists():
            return True

        old_hash = hash_file.read_text().strip()
        return new_hash != old_hash

    def _save_hash(self, content: bytes, cert_id: int) -> None:
        """Сохранить хеш сертификата.

        Args:
            content: Содержимое сертификата
            cert_id: ID сертификата
        """
        hash_value = self._compute_hash(content)
        self._get_hash_file(cert_id).write_text(hash_value)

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
        import tarfile
        import tempfile
        import zipfile

        # Маппинг типов файлов для преобразования имён
        file_type_map = {
            "fullchain": "crt",
            "privkey": "key",
            "chain": "ca",
        }

        dest_path = Path(dest)
        dest_path.mkdir(parents=True, exist_ok=True)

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
                        zf.extractall(tmp_path)
                else:
                    # Распаковать tar.gz архив
                    logger.debug("Обнаружен tar.gz архив")
                    with tarfile.open(archive_path, "r:gz") as tar:
                        tar.extractall(tmp_path)
            except (tarfile.ReadError, zipfile.BadZipFile) as e:
                # Попробовать альтернативный формат
                try:
                    if is_zip:
                        logger.debug("Попытка открыть как tar.gz")
                        with tarfile.open(archive_path, "r:gz") as tar:
                            tar.extractall(tmp_path)
                    else:
                        logger.debug("Попытка открыть как ZIP")
                        with zipfile.ZipFile(archive_path, "r") as zf:
                            zf.extractall(tmp_path)
                except Exception as fallback_error:
                    msg = f"Не удалось распаковать архив: {e}, {fallback_error}"
                    raise OSError(msg) from fallback_error

            # Копировать файлы из извлеченного архива в пункт назначения
            for item in tmp_path.rglob("*"):
                if item.is_file():
                    rel_path = item.relative_to(tmp_path)

                    # Пропустить сам архив, служебные файлы и fullchain (используем отдельные файлы)
                    if rel_path.name in (
                        "archive",
                        "certificate.tar.gz",
                        "cert.tar.gz",
                    ) or "cert" in item.stem:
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
            # Скачать сертификат
            logger.info(f"Загрузка сертификата {cert_id} ({domain})...")
            _, content = self.npm_client.download_certificate(cert_id)

            # Проверить, изменился ли сертификат
            if not force and not self._check_if_changed(content, cert_id):
                logger.info(f"Сертификат {cert_id} не изменился, пропускаем")
                return {"cert_id": cert_id, "status": "skipped", "message": "No changes"}

            # Копировать файлы
            logger.info(f"Копирование сертификата {cert_id} в {destination}...")
            self._copy_files(content, destination, rename_pattern, domain=domain, cert_id=cert_id)

            # Сохранить хеш
            self._save_hash(content, cert_id)

            # Выполнить post-sync команду
            if post_command:
                self._execute_post_command(post_command)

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

        results = []
        for cert in certificates:
            result = self.sync_certificate(cert, force=force)
            results.append(result)

        return {"status": "completed", "results": results}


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
            config_data: dict[str, Any] = yaml.safe_load(f)

        # Валидация конфигурации
        if not config_data or not isinstance(config_data, dict):
            raise ConfigError("Конфигурация пуста")

        if "npm" not in config_data or "url" not in config_data.get("npm", {}):
            raise ConfigError("Отсутствует npm.url в конфигурации")

        if "certificates" not in config_data:
            raise ConfigError("Отсутствует раздел certificates в конфигурации")

        return config_data
    except yaml.YAMLError as e:
        msg = f"Ошибка парсинга YAML: {e}"
        raise ConfigError(msg) from e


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
    subparsers.add_parser("list", help="Показать доступные сертификаты")

    # Команда test
    subparsers.add_parser("test", help="Проверить подключение к NPM")

    args = parser.parse_args()
    setup_logging(args.debug)

    try:
        if args.command == "init":
            return cmd_init()

        elif args.command == "sync":
            return cmd_sync(args.config, args.force, args.cert_id)

        elif args.command == "list":
            return cmd_list(args.config)

        elif args.command == "test":
            return cmd_test(args.config)

        else:
            parser.print_help()
            return 0

    except (ConfigError, NPMClientError, TokenManagerError) as e:
        logger.error(f"Ошибка: {e}")
        return 1
    except Exception as e:
        logger.exception(f"Неожиданная ошибка: {e}")
        return 1


def cmd_init() -> int:
    """Команда: инициализация (получение токена).

    Returns:
        Exit code
    """
    logger.info("Инициализация npm-cert-sync")

    try:
        config = load_config()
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
        token_mgr = TokenManager()
        token = token_mgr.load_token()

        if not token:
            msg = "Токен не найден. Выполните 'cert_sync.py init' для получения токена"
            raise TokenManagerError(msg)

        base_url = config["npm"]["url"]
        npm_client = NPMClient(base_url, token)
        sync_mgr = CertSyncManager(config, npm_client)

        logger.info("Начало синхронизации сертификатов...")
        result = sync_mgr.sync_all(force=force, cert_id=cert_id)

        if result["status"] == "error":
            return 1

        # Проверить, было ли хотя бы одно изменение
        results = result.get("results", [])
        has_changes = any(r["status"] in ("success", "error") for r in results)

        if not has_changes:
            logger.info("Изменений не обнаружено")
            return 2

        logger.info("✓ Синхронизация завершена")
        return 0

    except (ConfigError, TokenManagerError) as e:
        logger.error(f"Ошибка: {e}")
        return 1


def cmd_list(config_file: str) -> int:
    """Команда: показать доступные сертификаты.

    Args:
        config_file: Путь к конфигурации

    Returns:
        Exit code
    """
    try:
        config = load_config(config_file)
        token_mgr = TokenManager()
        token = token_mgr.load_token()

        if not token:
            msg = "Токен не найден. Выполните 'cert_sync.py init' для получения токена"
            raise TokenManagerError(msg)

        base_url = config["npm"]["url"]
        npm_client = NPMClient(base_url, token)

        logger.info("Получение списка сертификатов...")
        certificates = npm_client.get_certificates()

        print("\nДоступные сертификаты в Nginx Proxy Manager:\n")
        for cert in certificates:
            cert_id = cert.get("id")
            domain = cert.get("domain_names", ["unknown"])[0]
            status = cert.get("meta", {}).get("is_renewal_due", False)
            renewal_status = "⚠️ Требует обновления" if status else "✓ OK"

            print(f"  ID: {cert_id:3d} | Domain: {domain:30s} | {renewal_status}")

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
        token_mgr = TokenManager()
        token = token_mgr.load_token()

        if not token:
            msg = "Токен не найден. Выполните 'cert_sync.py init' для получения токена"
            raise TokenManagerError(msg)

        base_url = config["npm"]["url"]
        npm_client = NPMClient(base_url, token)

        logger.info(f"Проверка подключения к {base_url}...")
        certificates = npm_client.get_certificates()

        print("\n✓ Подключение успешно!")
        print(f"  URL: {base_url}")
        print(f"  Доступных сертификатов: {len(certificates)}\n")
        return 0

    except (ConfigError, TokenManagerError, NPMClientError) as e:
        logger.error(f"Ошибка: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
