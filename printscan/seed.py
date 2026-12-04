"""Default data created at install time. Safe to run more than once."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AppSetting, Manufacturer, ScanJob

DEFAULT_MANUFACTURERS: dict[str, str] = {
    "HP": "hp, hewlett-packard, hewlett packard, laserjet, officejet, pagewide",
    "Canon": "canon, imagerunner, i-sensys",
    "Ricoh": "ricoh, savin, lanier, nrg, gestetner",
    "Konica Minolta": "konica, minolta, bizhub, develop, ineo",
    "Xerox": "xerox, fujifilm, fuji xerox",
    "Brother": "brother",
    "Kyocera": "kyocera, ecosys, taskalfa, utax, triumph-adler",
    "Lexmark": "lexmark",
    "Epson": "epson",
    "Sharp": "sharp",
    "Toshiba": "toshiba, e-studio",
    "Samsung": "samsung",
    "OKI": "oki, okidata",
    "Zebra": "zebra",
}

# Each scan part has its own schedule so cheap checks can run often and
# heavier SNMP inventory only once a day. printscan/scanner/scheduler.py runs
# these rows; what each key scans is in printscan/scanner/pipeline.py.
DEFAULT_SCAN_JOBS: list[dict] = [
    {
        "key": "reachability",
        "name": "Reachability check",
        "description": "Ping each printer (a failed ping is logged but does not stop the check), "
        "then test IPP (631) and raw print (9100). If neither port answers the printer is "
        "marked failed with the reason. New (pending) and failed printers get the full scan.",
        "interval_minutes": 15,
    },
    {
        "key": "inventory",
        "name": "Identify and SNMP inventory",
        "description": "Get the manufacturer over IPP, then query SNMP v3 using that make's "
        "settings, fall back to SNMP v2c, and if both fail collect what IPP can provide "
        "(model, serial, firmware, MAC).",
        "interval_minutes": 1440,
    },
    {
        "key": "supplies",
        "name": "Supply levels",
        "description": "Read toner, drum and other supply levels (SNMP, else IPP) from printers "
        "that are online or partial.",
        "interval_minutes": 60,
    },
    {
        "key": "counters",
        "name": "Page counters",
        "description": "Record page counts for usage reports from printers that are online "
        "or partial.",
        "interval_minutes": 1440,
    },
]

# key -> (default value, is_secret)
DEFAULT_SETTINGS: dict[str, tuple[str | None, bool]] = {
    "snmp_v2_community": (None, True),
    "snmp_timeout_seconds": ("2", False),
    "snmp_retries": ("1", False),
    "ping_timeout_seconds": ("1", False),
    "port_timeout_seconds": ("2", False),
    "ipp_timeout_seconds": ("5", False),
    "scan_history_days": ("30", False),
    "scan_concurrency": ("50", False),
    "discovery_timeout_seconds": ("1", False),
    "discovery_concurrency": ("256", False),
}


def seed_defaults(session: Session) -> None:
    existing = set(session.scalars(select(Manufacturer.name)))
    for name, patterns in DEFAULT_MANUFACTURERS.items():
        if name not in existing:
            session.add(Manufacturer(name=name, match_patterns=patterns))

    existing_jobs = {j.key: j for j in session.scalars(select(ScanJob))}
    for job in DEFAULT_SCAN_JOBS:
        if job["key"] not in existing_jobs:
            session.add(ScanJob(**job))
        else:  # keep the built-in wording current; schedules are left alone
            existing_jobs[job["key"]].description = job["description"]

    existing_settings = set(session.scalars(select(AppSetting.key)))
    for key, (value, secret) in DEFAULT_SETTINGS.items():
        if key not in existing_settings:
            session.add(AppSetting(key=key, value=value, is_secret=secret))

    session.commit()
