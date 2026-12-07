from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import reports
from ..models import PRINTER_STATUSES, Printer, ScanJob, User
from ..web import current_user, get_db, render

router = APIRouter(include_in_schema=False)


@router.get("/")
def dashboard(request: Request, user: User = Depends(current_user),
              session: Session = Depends(get_db)):
    counts = dict.fromkeys(PRINTER_STATUSES, 0)
    for status, n in session.execute(select(Printer.status, func.count()).group_by(Printer.status)):
        counts[status] = n
    total = sum(counts.values())
    recent = session.scalars(select(Printer).order_by(Printer.created_at.desc()).limit(10)).all()
    jobs = session.scalars(select(ScanJob).order_by(ScanJob.interval_minutes)).all()
    return render(request, "dashboard.html", user=user, counts=counts, total=total,
                  recent=recent, jobs=jobs,
                  attention=len(reports.attention(session)),
                  low_supplies=len(reports.low_supplies(session)),
                  low_percent=reports.DEFAULT_LOW_SUPPLY_PERCENT)
