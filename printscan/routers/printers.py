from __future__ import annotations

import csv
import io
import math

from fastapi import APIRouter, Depends, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from ..ip_utils import IMPORT_COLUMNS, ip_sort_key, normalise_ip, parse_printer_csv
from ..models import (
    PRINTER_STATUSES,
    Printer,
    ScanStepResult,
    Site,
    User,
)
from ..web import (
    current_user,
    flash,
    get_db,
    render,
    require_admin,
    require_editor,
    verify_csrf,
)

router = APIRouter(prefix="/printers", include_in_schema=False)

PAGE_SIZE = 50
MAX_UPLOAD_BYTES = 1_000_000
EDITABLE_FIELDS = ("hostname", "location", "site", "asset_tag", "notes")


def _clean(value: str | None, limit: int = 255) -> str | None:
    value = (value or "").strip()
    return value[:limit] or None


def _filtered_query(q: str, status: str, site: str):
    stmt = select(Printer)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(
            Printer.ip_address.like(like),
            Printer.hostname.like(like),
            Printer.location.like(like),
            Printer.make_and_model.like(like),
            Printer.serial_number.like(like),
            Printer.asset_tag.like(like),
        ))
    if status in PRINTER_STATUSES:
        stmt = stmt.where(Printer.status == status)
    if site:
        stmt = stmt.where(Printer.site == site)
    return stmt


@router.get("")
def list_printers(request: Request, q: str = "", status: str = "", site: str = "",
                  page: int = 1, added: int | None = None, user: User = Depends(current_user),
                  session: Session = Depends(get_db)):
    stmt = _filtered_query(q, status, site)
    # Sort in numeric IP order (10.0.0.2 before 10.0.0.10). Databases sort the
    # text column alphabetically, so sort the (at most a few thousand) ids here.
    ids = [pid for pid, _ in sorted(
        session.execute(stmt.with_only_columns(Printer.id, Printer.ip_address)).all(),
        key=lambda row: ip_sort_key(row[1]),
    )]
    total = len(ids)
    pages = max(1, math.ceil(total / PAGE_SIZE))
    if added in ids:
        # Just added: open the page that shows it.
        page = ids.index(added) // PAGE_SIZE + 1
    page = min(max(page, 1), pages)
    page_ids = ids[(page - 1) * PAGE_SIZE: page * PAGE_SIZE]
    by_id = {p.id: p for p in session.scalars(
        select(Printer).options(selectinload(Printer.manufacturer)).where(Printer.id.in_(page_ids))
    )} if page_ids else {}
    printers = [by_id[i] for i in page_ids]
    sites = [s for s in session.scalars(
        select(Printer.site).where(Printer.site.is_not(None)).distinct().order_by(Printer.site)
    )]
    return render(request, "printers/list.html", user=user, printers=printers, total=total,
                  page=page, pages=pages, q=q, status=status, site=site, sites=sites,
                  statuses=PRINTER_STATUSES, added=added)


@router.get("/export.csv")
def export_csv(q: str = "", status: str = "", site: str = "",
               user: User = Depends(current_user), session: Session = Depends(get_db)):
    stmt = _filtered_query(q, status, site).options(selectinload(Printer.manufacturer))
    columns = ["ip_address", "hostname", "location", "site", "asset_tag", "manufacturer",
               "make_and_model", "serial_number", "mac_address", "firmware",
               "total_page_count", "status", "status_detail", "snmp_version",
               "last_scan_at", "last_success_at", "notes"]

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for p in sorted(session.scalars(stmt), key=lambda p: ip_sort_key(p.ip_address)):
        writer.writerow([_csv_cell(v) for v in (
            p.ip_address, p.hostname, p.location, p.site, p.asset_tag,
            p.manufacturer.name if p.manufacturer else "", p.make_and_model,
            p.serial_number, p.mac_address, p.firmware, p.total_page_count, p.status,
            p.status_detail, p.snmp_version, p.last_scan_at, p.last_success_at, p.notes,
        )])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={
        "Content-Disposition": 'attachment; filename="printers.csv"'})


def _csv_cell(value):
    """Stop spreadsheet apps treating user-entered text as a formula."""
    if value is None:
        return ""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@router.get("/import/template.csv")
def import_template(user: User = Depends(require_editor)):
    body = ",".join(IMPORT_COLUMNS) + "\n10.0.0.25,PRN-FINANCE-01,Floor 2 Finance,HQ,A12345,\n"
    return StreamingResponse(iter([body]), media_type="text/csv", headers={
        "Content-Disposition": 'attachment; filename="printer-import-template.csv"'})


def _render_form(request: Request, session: Session, **ctx):
    site_names = list(session.scalars(select(Site.name).order_by(Site.name)))
    return render(request, "printers/form.html", site_names=site_names, **ctx)


@router.get("/new")
def new_printer_form(request: Request, user: User = Depends(require_editor),
                     session: Session = Depends(get_db)):
    return _render_form(request, session, user=user, printer=None, form={})


@router.post("/new", dependencies=[Depends(verify_csrf)])
def create_printer(
    request: Request,
    ip_address: str = Form(...),
    hostname: str = Form(""),
    location: str = Form(""),
    site: str = Form(""),
    asset_tag: str = Form(""),
    notes: str = Form(""),
    user: User = Depends(require_editor),
    session: Session = Depends(get_db),
):
    form = {"ip_address": ip_address, "hostname": hostname, "location": location,
            "site": site, "asset_tag": asset_tag, "notes": notes}
    try:
        ip = normalise_ip(ip_address)
    except ValueError as exc:
        return _render_form(request, session, user=user, printer=None, form=form,
                      error=str(exc), status_code=400)
    existing = session.scalar(select(Printer).where(Printer.ip_address == ip))
    if existing:
        return _render_form(request, session, user=user, printer=None, form=form,
                      error=f"{ip} is already in the inventory.", existing=existing,
                      status_code=400)
    printer = Printer(
        ip_address=ip,
        hostname=_clean(hostname),
        location=_clean(location),
        site=_clean(site, 100),
        asset_tag=_clean(asset_tag, 100),
        notes=_clean(notes, 4000),
        added_by_id=user.id,
    )
    session.add(printer)
    session.commit()
    flash(request, f"{ip} added. It will be scanned on the next scheduled run.", "success")
    return RedirectResponse(f"/printers?added={printer.id}", status_code=303)


@router.get("/import")
def import_form(request: Request, user: User = Depends(require_editor)):
    return render(request, "printers/import.html", user=user, result=None)


@router.post("/import", dependencies=[Depends(verify_csrf)])
async def import_csv(request: Request, file: UploadFile, user: User = Depends(require_editor),
                     session: Session = Depends(get_db)):
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return render(request, "printers/import.html", user=user, result=None,
                      error="File is larger than 1 MB.", status_code=400)
    parsed = parse_printer_csv(data)
    # Load all known IPs rather than a huge IN (...) (SQL Server caps parameters at 2100).
    existing = set(session.scalars(select(Printer.ip_address))) if parsed.rows else set()

    added, skipped = [], []
    for row in parsed.rows:
        if row.ip_address in existing:
            skipped.append(row.ip_address)
            continue
        session.add(Printer(
            ip_address=row.ip_address,
            hostname=row.values.get("hostname"),
            location=row.values.get("location"),
            site=(row.values.get("site") or "")[:100] or None,
            asset_tag=(row.values.get("asset_tag") or "")[:100] or None,
            notes=row.values.get("notes"),
            added_by_id=user.id,
        ))
        added.append(row.ip_address)
    session.commit()
    result = {"added": added, "skipped": skipped, "errors": parsed.errors}
    return render(request, "printers/import.html", user=user, result=result)


def _get_printer(session: Session, printer_id: int) -> Printer:
    printer = session.get(Printer, printer_id)
    if printer is None:
        raise HTTPException(status_code=404, detail="Printer not found")
    return printer


@router.get("/{printer_id}")
def printer_detail(request: Request, printer_id: int, user: User = Depends(current_user),
                   session: Session = Depends(get_db)):
    printer = _get_printer(session, printer_id)
    steps = session.scalars(
        select(ScanStepResult)
        .where(ScanStepResult.printer_id == printer.id)
        .order_by(ScanStepResult.created_at.desc(), ScanStepResult.id.desc())
        .limit(25)
    ).all()
    return render(request, "printers/detail.html", user=user, printer=printer, steps=steps)


@router.get("/{printer_id}/edit")
def edit_printer_form(request: Request, printer_id: int, user: User = Depends(require_editor),
                      session: Session = Depends(get_db)):
    printer = _get_printer(session, printer_id)
    form = {f: getattr(printer, f) or "" for f in ("ip_address", *EDITABLE_FIELDS)}
    form["enabled"] = printer.enabled
    return _render_form(request, session, user=user, printer=printer, form=form)


@router.post("/{printer_id}/edit", dependencies=[Depends(verify_csrf)])
def update_printer(
    request: Request,
    printer_id: int,
    ip_address: str = Form(...),
    hostname: str = Form(""),
    location: str = Form(""),
    site: str = Form(""),
    asset_tag: str = Form(""),
    notes: str = Form(""),
    enabled: str | None = Form(None),
    user: User = Depends(require_editor),
    session: Session = Depends(get_db),
):
    printer = _get_printer(session, printer_id)
    form = {"ip_address": ip_address, "hostname": hostname, "location": location,
            "site": site, "asset_tag": asset_tag, "notes": notes, "enabled": bool(enabled)}
    try:
        ip = normalise_ip(ip_address)
    except ValueError as exc:
        return _render_form(request, session, user=user, printer=printer, form=form,
                      error=str(exc), status_code=400)
    clash = session.scalar(select(Printer).where(Printer.ip_address == ip, Printer.id != printer.id))
    if clash:
        return _render_form(request, session, user=user, printer=printer, form=form,
                      error=f"{ip} is already used by another printer.", existing=clash,
                      status_code=400)
    if ip != printer.ip_address:
        # A new address means old scan data no longer applies.
        printer.status = "pending"
        printer.status_detail = None
    printer.ip_address = ip
    printer.hostname = _clean(hostname)
    printer.location = _clean(location)
    printer.site = _clean(site, 100)
    printer.asset_tag = _clean(asset_tag, 100)
    printer.notes = _clean(notes, 4000)
    printer.enabled = bool(enabled)
    session.commit()
    flash(request, "Printer updated.", "success")
    return RedirectResponse(f"/printers/{printer.id}", status_code=303)


@router.post("/{printer_id}/delete", dependencies=[Depends(verify_csrf)])
def delete_printer(request: Request, printer_id: int, user: User = Depends(require_admin),
                   session: Session = Depends(get_db)):
    printer = _get_printer(session, printer_id)
    ip = printer.ip_address
    session.delete(printer)
    session.commit()
    flash(request, f"{ip} removed from the inventory.", "success")
    return RedirectResponse("/printers", status_code=303)
