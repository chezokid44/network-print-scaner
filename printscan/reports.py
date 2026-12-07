"""Inventory and report data (step 4).

Every report is built from plain queries and summed here in Python: the
estate is at most a few thousand printers, and keeping the SQL simple keeps
it portable across SQL Server, PostgreSQL, MySQL and SQLite.

Reports:

* ``inventory_summary``: printer counts by status, site, manufacturer, model
  and SNMP version.
* ``attention``: printers that are failed, not reached for a number of days,
  or still waiting for their first scan.
* ``low_supplies``: supplies at or below a percentage.
* ``page_usage``: pages printed per printer between two dates, from the page
  count history the counters job keeps.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from .ip_utils import ip_sort_key
from .models import (
    PRINTER_STATUSES,
    STATUS_FAILED,
    STATUS_PENDING,
    Printer,
    PrinterCounter,
    PrinterSupply,
    utcnow,
)

NO_SITE = "(no site)"
UNKNOWN = "(unknown)"

DEFAULT_LOW_SUPPLY_PERCENT = 20
DEFAULT_STALE_DAYS = 7
DEFAULT_USAGE_DAYS = 30


def _printers(session: Session, site: str = "", enabled_only: bool = False):
    stmt = select(Printer).options(selectinload(Printer.manufacturer))
    if site == NO_SITE:
        stmt = stmt.where(Printer.site.is_(None))
    elif site:
        stmt = stmt.where(Printer.site == site)
    if enabled_only:
        stmt = stmt.where(Printer.enabled == True)  # noqa: E712 (SQL Server needs "= 1")
    return sorted(session.scalars(stmt), key=lambda p: ip_sort_key(p.ip_address))


def site_names(session: Session) -> list[str]:
    return list(session.scalars(
        select(Printer.site).where(Printer.site.is_not(None)).distinct().order_by(Printer.site)))


# --- Inventory summary -------------------------------------------------------

@dataclass
class GroupRow:
    name: str
    total: int = 0
    by_status: dict[str, int] = field(default_factory=lambda: dict.fromkeys(PRINTER_STATUSES, 0))


@dataclass
class InventorySummary:
    total: int
    by_status: dict[str, int]
    sites: list[GroupRow]
    manufacturers: list[GroupRow]
    models: list[GroupRow]
    snmp: list[tuple[str, int]]
    disabled: int


def _group(printers, key) -> list[GroupRow]:
    rows: dict[str, GroupRow] = {}
    for p in printers:
        name = key(p) or UNKNOWN
        row = rows.setdefault(name, GroupRow(name))
        row.total += 1
        row.by_status[p.status] = row.by_status.get(p.status, 0) + 1
    # Biggest groups first, then by name; the "unknown" bucket goes last.
    return sorted(rows.values(), key=lambda r: (r.name in (UNKNOWN, NO_SITE), -r.total, r.name))


def inventory_summary(session: Session, site: str = "") -> InventorySummary:
    printers = _printers(session, site)
    by_status = dict.fromkeys(PRINTER_STATUSES, 0)
    for p in printers:
        by_status[p.status] = by_status.get(p.status, 0) + 1
    snmp = Counter(p.snmp_version or "none" for p in printers)
    return InventorySummary(
        total=len(printers),
        by_status=by_status,
        sites=_group(printers, lambda p: p.site or NO_SITE),
        manufacturers=_group(printers, lambda p: p.manufacturer.name if p.manufacturer else None),
        models=_group(printers, lambda p: p.make_and_model or p.model),
        snmp=sorted(snmp.items(), key=lambda kv: (-kv[1], kv[0])),
        disabled=sum(1 for p in printers if not p.enabled),
    )


# --- Needs attention ---------------------------------------------------------

REASON_FAILED = "Failed"
REASON_STALE = "Not reached recently"
REASON_PENDING = "Never scanned"


@dataclass
class AttentionRow:
    printer: Printer
    reason: str
    days_since_success: int | None


def attention(session: Session, site: str = "", stale_days: int = DEFAULT_STALE_DAYS,
              now: datetime | None = None) -> list[AttentionRow]:
    """Enabled printers that need someone to look at them.

    * failed: neither IPP (631) nor 9100 answered on the last check.
    * not reached recently: not failed, but no successful check for
      ``stale_days`` (for example the schedules are off or keep erroring).
    * never scanned: still pending, added more than an hour ago.
    """
    now = now or utcnow()
    stale_before = now - timedelta(days=stale_days)
    rows = []
    for p in _printers(session, site, enabled_only=True):
        days = (now - p.last_success_at).days if p.last_success_at else None
        if p.status == STATUS_FAILED:
            rows.append(AttentionRow(p, REASON_FAILED, days))
        elif p.status == STATUS_PENDING:
            if p.created_at and p.created_at < now - timedelta(hours=1):
                rows.append(AttentionRow(p, REASON_PENDING, days))
        elif p.last_success_at is None or p.last_success_at < stale_before:
            rows.append(AttentionRow(p, REASON_STALE, days))
    order = {REASON_FAILED: 0, REASON_STALE: 1, REASON_PENDING: 2}
    rows.sort(key=lambda r: order[r.reason])  # stable: IP order within each reason
    return rows


# --- Low supplies ------------------------------------------------------------

@dataclass
class SupplyRow:
    printer: Printer
    supply: PrinterSupply


def low_supplies(session: Session, site: str = "",
                 threshold: int = DEFAULT_LOW_SUPPLY_PERCENT) -> list[SupplyRow]:
    """Supplies at or below ``threshold`` percent, emptiest first.

    Supplies whose level the printer does not report are left out.
    """
    stmt = (select(PrinterSupply, Printer)
            .join(Printer, PrinterSupply.printer_id == Printer.id)
            .where(PrinterSupply.percent.is_not(None), PrinterSupply.percent <= threshold)
            .options(selectinload(Printer.manufacturer)))
    if site == NO_SITE:
        stmt = stmt.where(Printer.site.is_(None))
    elif site:
        stmt = stmt.where(Printer.site == site)
    rows = [SupplyRow(printer, supply) for supply, printer in session.execute(stmt)]
    rows.sort(key=lambda r: (r.supply.percent, ip_sort_key(r.printer.ip_address), r.supply.name))
    return rows


# --- Page usage --------------------------------------------------------------

@dataclass
class UsageRow:
    printer: Printer
    pages: int | None          # None: not enough readings in the period
    first_count: int | None
    last_count: int | None
    readings: int
    reset: bool = False        # the counter went down (replaced board, reset)


@dataclass
class PageUsage:
    start: datetime
    end: datetime
    rows: list[UsageRow]
    by_site: list[tuple[str, int, int]]   # site, pages, printers with data
    total_pages: int


def pages_between(counts: list[int]) -> tuple[int, bool]:
    """Pages printed across consecutive page-count readings.

    Adds up each increase. A drop means the counter was reset or the board
    replaced; the drop is skipped rather than counted as negative pages.
    """
    pages, reset = 0, False
    for prev, cur in zip(counts, counts[1:]):
        if cur >= prev:
            pages += cur - prev
        else:
            reset = True
    return pages, reset


def page_usage(session: Session, start: datetime, end: datetime, site: str = "") -> PageUsage:
    """Pages printed per printer from ``start`` to ``end`` (naive UTC).

    Uses the last reading at or before ``start`` as the baseline, so a
    printer read once a day still shows that day's pages. Without one, the
    period starts at the first reading inside it.
    """
    printers = _printers(session, site)
    ids = [p.id for p in printers]
    history: dict[int, list[tuple[datetime, int]]] = defaultdict(list)
    baseline: dict[int, int] = {}
    for chunk in (ids[i:i + 500] for i in range(0, len(ids), 500)):
        readings = (PrinterCounter.printer_id.in_(chunk),
                    PrinterCounter.total_pages.is_not(None))
        # Baseline: each printer's last reading at or before the start.
        last = (select(PrinterCounter.printer_id, func.max(PrinterCounter.recorded_at).label("at"))
                .where(*readings, PrinterCounter.recorded_at <= start)
                .group_by(PrinterCounter.printer_id).subquery())
        stmt = (select(PrinterCounter.printer_id, PrinterCounter.total_pages)
                .join(last, (PrinterCounter.printer_id == last.c.printer_id)
                      & (PrinterCounter.recorded_at == last.c.at))
                .where(PrinterCounter.total_pages.is_not(None))
                .order_by(PrinterCounter.id))
        for pid, pages in session.execute(stmt):
            baseline[pid] = pages  # two readings at the same instant: the later row wins
        stmt = (select(PrinterCounter.printer_id, PrinterCounter.recorded_at,
                       PrinterCounter.total_pages)
                .where(*readings, PrinterCounter.recorded_at > start,
                       PrinterCounter.recorded_at <= end)
                .order_by(PrinterCounter.printer_id, PrinterCounter.recorded_at,
                          PrinterCounter.id))
        for pid, at, pages in session.execute(stmt):
            history[pid].append((at, pages))

    rows, site_pages, site_printers = [], Counter(), Counter()
    for p in printers:
        counts = ([baseline[p.id]] if p.id in baseline else []) + [c for _, c in history[p.id]]
        if len(counts) < 2:
            rows.append(UsageRow(p, None, counts[0] if counts else None,
                                 counts[-1] if counts else None, len(counts)))
            continue
        pages, reset = pages_between(counts)
        rows.append(UsageRow(p, pages, counts[0], counts[-1], len(counts), reset))
        site_name = p.site or NO_SITE
        site_pages[site_name] += pages
        site_printers[site_name] += 1

    rows.sort(key=lambda r: (r.pages is None, -(r.pages or 0), ip_sort_key(r.printer.ip_address)))
    by_site = sorted(((s, site_pages[s], site_printers[s]) for s in site_pages),
                     key=lambda t: (-t[1], t[0]))
    return PageUsage(start, end, rows, by_site, sum(site_pages.values()))
