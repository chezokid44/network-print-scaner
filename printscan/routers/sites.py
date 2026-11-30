"""Sites: shown as folders, each holding its printers; admins set subnets and
run subnet discovery."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..ip_utils import ip_sort_key, parse_subnets, subnet_hosts
from ..models import PRINTER_STATUSES, Printer, Site, SiteDiscoveryRun, User
from ..scanner import discovery
from ..web import current_user, flash, get_db, render, require_admin, verify_csrf

router = APIRouter(prefix="/sites", include_in_schema=False)

STATUS_LABELS = {"online": "Online", "partial": "Partial", "failed": "Error",
                 "pending": "Pending"}


def sync_sites(session: Session) -> None:
    """Create a site for any name typed on a printer that has no site yet."""
    known = set(session.scalars(select(Site.name)))
    names = set(session.scalars(select(Printer.site).where(Printer.site.is_not(None)).distinct()))
    missing = sorted(n for n in names if n and n not in known)
    for name in missing:
        session.add(Site(name=name))
    if missing:
        session.commit()


def _status_counts(session: Session) -> dict[str | None, dict[str, int]]:
    counts: dict[str | None, dict[str, int]] = {}
    for site, status, n in session.execute(
        select(Printer.site, Printer.status, func.count()).group_by(Printer.site, Printer.status)
    ):
        counts.setdefault(site, dict.fromkeys(PRINTER_STATUSES, 0))[status] = n
    return counts


@router.get("")
def list_sites(request: Request, user: User = Depends(current_user),
               session: Session = Depends(get_db)):
    sync_sites(session)
    sites = session.scalars(select(Site).order_by(Site.name)).all()
    counts = _status_counts(session)
    empty = dict.fromkeys(PRINTER_STATUSES, 0)
    folders = [{"site": s, "counts": counts.get(s.name, empty),
                "total": sum(counts.get(s.name, empty).values())} for s in sites]
    unassigned = counts.get(None, empty)
    return render(request, "sites/list.html", user=user, folders=folders,
                  unassigned=unassigned, unassigned_total=sum(unassigned.values()),
                  labels=STATUS_LABELS)


def _printers_in(session: Session, site_name: str | None) -> list[Printer]:
    cond = Printer.site == site_name if site_name else Printer.site.is_(None)
    printers = session.scalars(select(Printer).where(cond)).all()
    return sorted(printers, key=lambda p: ip_sort_key(p.ip_address))


@router.get("/none")
def unassigned_folder(request: Request, user: User = Depends(current_user),
                      session: Session = Depends(get_db)):
    return render(request, "sites/folder.html", user=user, site=None,
                  printers=_printers_in(session, None), labels=STATUS_LABELS, runs=[],
                  running=None)


def _get_site(session: Session, site_id: int) -> Site:
    site = session.get(Site, site_id)
    if site is None:
        raise HTTPException(status_code=404, detail="Site not found")
    return site


@router.get("/new")
def new_site_form(request: Request, user: User = Depends(require_admin)):
    return render(request, "sites/form.html", user=user, site=None, form={})


def _validate(session: Session, name: str, subnets_raw: str, site_id: int | None):
    errors = []
    name = (name or "").strip()[:100]
    if not name:
        errors.append("Site name is required.")
    else:
        clash = session.scalar(select(Site).where(Site.name == name))
        if clash and clash.id != site_id:
            errors.append(f"There is already a site called {name}.")
    subnets, subnet_errors = parse_subnets(subnets_raw)
    errors.extend(subnet_errors)
    return name, subnets, errors


@router.post("/new", dependencies=[Depends(verify_csrf)])
def create_site(request: Request, name: str = Form(""), description: str = Form(""),
                subnets: str = Form(""), user: User = Depends(require_admin),
                session: Session = Depends(get_db)):
    form = {"name": name, "description": description, "subnets": subnets}
    clean_name, nets, errors = _validate(session, name, subnets, None)
    if errors:
        return render(request, "sites/form.html", user=user, site=None, form=form,
                      error=" ".join(errors), status_code=400)
    site = Site(name=clean_name, description=description.strip()[:4000] or None,
                subnets="\n".join(nets) or None)
    session.add(site)
    session.commit()
    flash(request, f"Site {site.name} created.", "success")
    return RedirectResponse(f"/sites/{site.id}", status_code=303)


@router.get("/{site_id}")
def site_folder(request: Request, site_id: int, user: User = Depends(current_user),
                session: Session = Depends(get_db)):
    site = _get_site(session, site_id)
    running = discovery.running_run(session, site.id)
    runs = session.scalars(
        select(SiteDiscoveryRun).where(SiteDiscoveryRun.site_id == site.id)
        .order_by(SiteDiscoveryRun.started_at.desc(), SiteDiscoveryRun.id.desc()).limit(5)
    ).all() if user.is_admin else []
    host_count = len(subnet_hosts(site.subnet_list()))
    return render(request, "sites/folder.html", user=user, site=site,
                  printers=_printers_in(session, site.name), labels=STATUS_LABELS,
                  runs=runs, running=running, host_count=host_count)


@router.get("/{site_id}/edit")
def edit_site_form(request: Request, site_id: int, user: User = Depends(require_admin),
                   session: Session = Depends(get_db)):
    site = _get_site(session, site_id)
    form = {"name": site.name, "description": site.description or "",
            "subnets": site.subnets or ""}
    return render(request, "sites/form.html", user=user, site=site, form=form)


@router.post("/{site_id}/edit", dependencies=[Depends(verify_csrf)])
def update_site(request: Request, site_id: int, name: str = Form(""),
                description: str = Form(""), subnets: str = Form(""),
                user: User = Depends(require_admin), session: Session = Depends(get_db)):
    site = _get_site(session, site_id)
    form = {"name": name, "description": description, "subnets": subnets}
    clean_name, nets, errors = _validate(session, name, subnets, site.id)
    if errors:
        return render(request, "sites/form.html", user=user, site=site, form=form,
                      error=" ".join(errors), status_code=400)
    if clean_name != site.name:
        # Printers belong to a site by name, so move them with the rename.
        session.query(Printer).filter(Printer.site == site.name).update(
            {Printer.site: clean_name}, synchronize_session=False)
        site.name = clean_name
    site.description = description.strip()[:4000] or None
    site.subnets = "\n".join(nets) or None
    session.commit()
    flash(request, "Site saved.", "success")
    return RedirectResponse(f"/sites/{site.id}", status_code=303)


@router.post("/{site_id}/delete", dependencies=[Depends(verify_csrf)])
def delete_site(request: Request, site_id: int, user: User = Depends(require_admin),
                session: Session = Depends(get_db)):
    site = _get_site(session, site_id)
    moved = session.query(Printer).filter(Printer.site == site.name).update(
        {Printer.site: None}, synchronize_session=False)
    session.delete(site)
    session.commit()
    flash(request, f"Site {site.name} deleted."
          + (f" Its {moved} printer{'s' if moved != 1 else ''} moved to No site." if moved else ""),
          "success")
    return RedirectResponse("/sites", status_code=303)


@router.post("/{site_id}/discover", dependencies=[Depends(verify_csrf)])
def discover(request: Request, site_id: int, user: User = Depends(require_admin),
             session: Session = Depends(get_db)):
    site = _get_site(session, site_id)
    try:
        run = discovery.start_discovery(session, site, user.username)
    except discovery.DiscoveryError as exc:
        flash(request, str(exc), "error")
    else:
        flash(request, f"Discovery started across {run.hosts_total:,} addresses. "
              "This page refreshes until it finishes.", "info")
    return RedirectResponse(f"/sites/{site.id}", status_code=303)
