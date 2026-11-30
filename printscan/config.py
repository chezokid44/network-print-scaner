"""Install-time configuration.

The setup wizard (or ``printscan init``) writes a small JSON file holding the
database URL and the two keys the app needs:

* ``secret_key`` signs login session cookies.
* ``encryption_key`` is a Fernet key used to encrypt SNMP secrets at rest.

The file lives at ``instance/config.json`` by default; set ``PRINTSCAN_CONFIG``
to put it elsewhere. ``PRINTSCAN_DATABASE_URL`` overrides the stored URL, which
is handy for containers and tests.

Keep this file safe: losing ``encryption_key`` means stored SNMP credentials
can no longer be decrypted and must be re-entered.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.fernet import Fernet

DEFAULT_CONFIG_PATH = Path("instance") / "config.json"


def config_path() -> Path:
    return Path(os.environ.get("PRINTSCAN_CONFIG", DEFAULT_CONFIG_PATH))


@dataclass
class AppConfig:
    database_url: str
    secret_key: str
    encryption_key: str
    db_type: str = "sqlite"

    @classmethod
    def new(cls, database_url: str, db_type: str) -> "AppConfig":
        return cls(
            database_url=database_url,
            db_type=db_type,
            secret_key=secrets.token_urlsafe(48),
            encryption_key=Fernet.generate_key().decode(),
        )


def load_config() -> AppConfig | None:
    path = config_path()
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    cfg = AppConfig(**data)
    override = os.environ.get("PRINTSCAN_DATABASE_URL")
    if override:
        cfg.database_url = override
    return cfg


def save_config(cfg: AppConfig) -> Path:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(cfg), indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover - e.g. Windows
        pass
    return path
