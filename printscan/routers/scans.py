"""Scan runs: history for everyone, "Scan all now" for admins, "Scan now" per printer."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Printer, ScanRun, User
from ..scanner import engine
from ..web import current_user, flash, get_db, render, require_admin, require_editor, verify_csrf

router = APIRouter(include_in_schema=False)


@router.get("/scans")
def scan_runs(request: Request, user: User = Depends(current_user),
              session: Session = Depends(get_db)):
    engine.running_run(session)  # closes a run left over from a restart
    runs = session.scalars(select(ScanRun).order_by(ScanRun.started_at.desc(), ScanRun.id.desc())
                           .limit(50)).all()
    return render(request, "scans/list.html", user=user, runs=runs)


@router.post("/scans/run", dependencies=[Depends(verify_csrf)])
def scan_all(request: Request, user: User = Depends(require_admin),
             session: Session = Depends(get_db)):
    try:
        run = engine.start_scan(session, request.app.state.config.encryption_key, user.username)
        flash(request, f"Scan started for {run.printers_total} printers. Results appear on each "
                       "printer as it finishes; refresh this page for progress.", "success")
    except engine.ScanBusy as exc:
        flash(request, str(exc), "error")
    return RedirectResponse("/scans", status_code=303)


@router.post("/printers/{printer_id}/scan", dependencies=[Depends(verify_csrf)])
def scan_one(request: Request, printer_id: int, user: User = Depends(require_editor),
             session: Session = Depends(get_db)):
    printer = session.get(Printer, printer_id)
    if printer is None:
        flash(request, "That printer no longer exists.", "error")
        return RedirectResponse("/printers", status_code=303)
    try:
        engine.start_scan(session, request.app.state.config.encryption_key, user.username,
                          [printer.id])
        flash(request, f"Scanning {printer.ip_address}. This takes a few seconds; refresh to see "
                       "the result.", "success")
    except engine.ScanBusy as exc:
        flash(request, str(exc), "error")
    return RedirectResponse(f"/printers/{printer.id}", status_code=303)
