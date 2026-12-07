"""Reports pages and their CSV exports. Every signed-in role can use them."""

from __future__ import annotations

import csv
import io
from datetime import date, datetime, time, timedelta

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from .. import reports
from ..models import PRINTER_STATUSES, User, utcnow
from ..web import current_user, get_db, render
from .printers import _csv_cell

router = APIRouter(prefix="/reports", include_in_schema=False)


def _csv(filename: str, header: list[str], rows) -> StreamingResponse:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_cell(v) for v in row])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={
        "Content-Disposition": f'attachment; filename="{filename}"'})


def _clamp(value: int, low: int, high: int) -> int:
    return min(max(value, low), high)


def _manufacturer(p) -> str:
    return p.manufacturer.name if p.manufacturer else ""


@router.get("")
def index(request: Request, user: User = Depends(current_user),
          session: Session = Depends(get_db)):
    summary = reports.inventory_summary(session)
    return render(request, "reports/index.html", user=user, summary=summary,
                  attention=len(reports.attention(session)),
                  low=len(reports.low_supplies(session)),
                  low_percent=reports.DEFAULT_LOW_SUPPLY_PERCENT,
                  stale_days=reports.DEFAULT_STALE_DAYS)


# --- Inventory summary -------------------------------------------------------

@router.get("/inventory")
def inventory(request: Request, site: str = "", user: User = Depends(current_user),
              session: Session = Depends(get_db)):
    return render(request, "reports/inventory.html", user=user, site=site,
                  sites=reports.site_names(session), no_site=reports.NO_SITE,
                  summary=reports.inventory_summary(session, site), statuses=PRINTER_STATUSES)


@router.get("/inventory.csv")
def inventory_csv(site: str = "", group: str = "model", user: User = Depends(current_user),
                  session: Session = Depends(get_db)):
    summary = reports.inventory_summary(session, site)
    groups = {"site": summary.sites, "manufacturer": summary.manufacturers,
              "model": summary.models}
    group = group if group in groups else "model"
    return _csv(f"inventory-by-{group}.csv", [group, "total", *PRINTER_STATUSES],
                ([r.name, r.total, *(r.by_status.get(s, 0) for s in PRINTER_STATUSES)]
                 for r in groups[group]))


# --- Needs attention ---------------------------------------------------------

@router.get("/attention")
def attention(request: Request, site: str = "", days: int = reports.DEFAULT_STALE_DAYS,
              user: User = Depends(current_user), session: Session = Depends(get_db)):
    days = _clamp(days, 1, 365)
    rows = reports.attention(session, site, days)
    return render(request, "reports/attention.html", user=user, site=site, days=days,
                  sites=reports.site_names(session), no_site=reports.NO_SITE, rows=rows)


@router.get("/attention.csv")
def attention_csv(site: str = "", days: int = reports.DEFAULT_STALE_DAYS,
                  user: User = Depends(current_user), session: Session = Depends(get_db)):
    rows = reports.attention(session, site, _clamp(days, 1, 365))
    return _csv("printers-needing-attention.csv",
                ["ip_address", "hostname", "site", "location", "manufacturer", "make_and_model",
                 "reason", "status", "detail", "last_scan_at", "last_success_at",
                 "days_since_success"],
                ([r.printer.ip_address, r.printer.hostname, r.printer.site, r.printer.location,
                  _manufacturer(r.printer), r.printer.make_and_model, r.reason, r.printer.status,
                  r.printer.status_detail, r.printer.last_scan_at, r.printer.last_success_at,
                  r.days_since_success] for r in rows))


# --- Low supplies ------------------------------------------------------------

@router.get("/supplies")
def supplies(request: Request, site: str = "",
             percent: int = reports.DEFAULT_LOW_SUPPLY_PERCENT,
             user: User = Depends(current_user), session: Session = Depends(get_db)):
    percent = _clamp(percent, 0, 100)
    rows = reports.low_supplies(session, site, percent)
    return render(request, "reports/supplies.html", user=user, site=site, percent=percent,
                  sites=reports.site_names(session), no_site=reports.NO_SITE, rows=rows)


@router.get("/supplies.csv")
def supplies_csv(site: str = "", percent: int = reports.DEFAULT_LOW_SUPPLY_PERCENT,
                 user: User = Depends(current_user), session: Session = Depends(get_db)):
    rows = reports.low_supplies(session, site, _clamp(percent, 0, 100))
    return _csv("low-supplies.csv",
                ["ip_address", "hostname", "site", "location", "manufacturer", "make_and_model",
                 "supply", "type", "colour", "percent", "read_at"],
                ([r.printer.ip_address, r.printer.hostname, r.printer.site, r.printer.location,
                  _manufacturer(r.printer), r.printer.make_and_model, r.supply.name,
                  r.supply.supply_type, r.supply.colour, r.supply.percent, r.supply.updated_at]
                 for r in rows))


# --- Page usage --------------------------------------------------------------

def _period(start: str, end: str) -> tuple[date, date]:
    """Parse the from/to dates (inclusive), defaulting to the last 30 days."""
    today = utcnow().date()

    def parse(value: str, default: date) -> date:
        try:
            return date.fromisoformat(value.strip()) if value.strip() else default
        except ValueError:
            return default

    to_day = parse(end, today)
    from_day = parse(start, to_day - timedelta(days=reports.DEFAULT_USAGE_DAYS))
    if from_day > to_day:
        from_day, to_day = to_day, from_day
    return from_day, to_day


def _usage(session: Session, site: str, start: str, end: str):
    from_day, to_day = _period(start, end)
    usage = reports.page_usage(session, datetime.combine(from_day, time.min),
                               datetime.combine(to_day + timedelta(days=1), time.min), site)
    return from_day, to_day, usage


@router.get("/usage")
def usage(request: Request, site: str = "", start: str = "", end: str = "",
          user: User = Depends(current_user), session: Session = Depends(get_db)):
    from_day, to_day, data = _usage(session, site, start, end)
    return render(request, "reports/usage.html", user=user, site=site,
                  sites=reports.site_names(session), no_site=reports.NO_SITE,
                  start=from_day.isoformat(), end=to_day.isoformat(), usage=data)


@router.get("/usage.csv")
def usage_csv(site: str = "", start: str = "", end: str = "",
              user: User = Depends(current_user), session: Session = Depends(get_db)):
    from_day, to_day, data = _usage(session, site, start, end)
    return _csv(f"page-usage-{from_day.isoformat()}-to-{to_day.isoformat()}.csv",
                ["ip_address", "hostname", "site", "location", "manufacturer", "make_and_model",
                 "serial_number", "pages", "first_count", "last_count", "readings",
                 "counter_reset"],
                ([r.printer.ip_address, r.printer.hostname, r.printer.site, r.printer.location,
                  _manufacturer(r.printer), r.printer.make_and_model, r.printer.serial_number,
                  r.pages, r.first_count, r.last_count, r.readings, "yes" if r.reset else ""]
                 for r in data.rows))
