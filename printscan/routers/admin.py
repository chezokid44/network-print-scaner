"""Admin pages: users, manufacturer SNMP settings, global SNMP settings, schedules."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import (
    ROLE_ADMIN,
    ROLES,
    SNMP_AUTH_PROTOCOLS,
    SNMP_PRIV_PROTOCOLS,
    SNMP_SECURITY_LEVELS,
    AppSetting,
    Manufacturer,
    Printer,
    ScanJob,
    ScanRun,
    User,
    utcnow,
)
from ..scanner import engine, scheduler
from ..security import SecretBox, hash_password, password_problem
from ..seed import DEFAULT_SETTINGS
from ..web import flash, get_db, render, require_admin, verify_csrf

router = APIRouter(prefix="/admin", include_in_schema=False)


def secret_box(request: Request) -> SecretBox:
    return SecretBox(request.app.state.config.encryption_key)


def _s(form, key: str, limit: int = 255) -> str:
    return str(form.get(key, "")).strip()[:limit]


# --- Users -------------------------------------------------------------------

@router.get("/users")
def users(request: Request, user: User = Depends(require_admin),
          session: Session = Depends(get_db)):
    rows = session.scalars(select(User).order_by(User.username)).all()
    return render(request, "admin/users.html", user=user, users=rows)


@router.get("/users/new")
def new_user_form(request: Request, user: User = Depends(require_admin)):
    return render(request, "admin/user_form.html", user=user, target=None, form={"role": "engineer"},
                  roles=ROLES)


@router.post("/users/new", dependencies=[Depends(verify_csrf)])
async def create_user(request: Request, user: User = Depends(require_admin),
                      session: Session = Depends(get_db)):
    data = await request.form()
    form = {k: _s(data, k) for k in ("username", "full_name", "email", "role")}
    password = str(data.get("password", ""))
    error = None
    if not form["username"]:
        error = "Username is required."
    elif form["role"] not in ROLES:
        error = "Pick a role."
    elif session.scalar(select(User).where(User.username == form["username"])):
        error = f"User '{form['username']}' already exists."
    else:
        error = password_problem(password)
    if error:
        return render(request, "admin/user_form.html", user=user, target=None, form=form,
                      roles=ROLES, error=error, status_code=400)
    session.add(User(
        username=form["username"][:100],
        full_name=form["full_name"] or None,
        email=form["email"] or None,
        role=form["role"],
        password_hash=hash_password(password),
    ))
    session.commit()
    flash(request, f"User {form['username']} created.", "success")
    return RedirectResponse("/admin/users", status_code=303)


def _get_user(session: Session, user_id: int) -> User:
    target = session.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    return target


def _other_active_admins(session: Session, target: User) -> int:
    return session.scalar(select(func.count()).select_from(User).where(
        # == True, not is_(True): SQL Server rejects "IS 1".
        User.role == ROLE_ADMIN, User.is_active == True, User.id != target.id))  # noqa: E712


@router.get("/users/{user_id}")
def edit_user_form(request: Request, user_id: int, user: User = Depends(require_admin),
                   session: Session = Depends(get_db)):
    target = _get_user(session, user_id)
    form = {"username": target.username, "full_name": target.full_name or "",
            "email": target.email or "", "role": target.role, "is_active": target.is_active}
    return render(request, "admin/user_form.html", user=user, target=target, form=form,
                  roles=ROLES)


@router.post("/users/{user_id}", dependencies=[Depends(verify_csrf)])
async def update_user(request: Request, user_id: int, user: User = Depends(require_admin),
                      session: Session = Depends(get_db)):
    target = _get_user(session, user_id)
    data = await request.form()
    form = {k: _s(data, k) for k in ("full_name", "email", "role")}
    form["username"] = target.username
    form["is_active"] = "is_active" in data
    password = str(data.get("password", ""))

    error = None
    if form["role"] not in ROLES:
        error = "Pick a role."
    elif target.role == ROLE_ADMIN and (form["role"] != ROLE_ADMIN or not form["is_active"]) \
            and _other_active_admins(session, target) == 0:
        error = "There must be at least one active admin."
    elif password:
        error = password_problem(password)
    if error:
        return render(request, "admin/user_form.html", user=user, target=target, form=form,
                      roles=ROLES, error=error, status_code=400)

    target.full_name = form["full_name"] or None
    target.email = form["email"] or None
    target.role = form["role"]
    target.is_active = form["is_active"]
    if password:
        target.password_hash = hash_password(password)
    session.commit()
    flash(request, f"User {target.username} updated.", "success")
    return RedirectResponse("/admin/users", status_code=303)


# --- Manufacturers and SNMP v3 -------------------------------------------------

@router.get("/manufacturers")
def manufacturers(request: Request, user: User = Depends(require_admin),
                  session: Session = Depends(get_db)):
    rows = session.scalars(select(Manufacturer).order_by(Manufacturer.name)).all()
    counts = dict(session.execute(
        select(Printer.manufacturer_id, func.count()).group_by(Printer.manufacturer_id)).all())
    return render(request, "admin/manufacturers.html", user=user, manufacturers=rows,
                  counts=counts)


def _manufacturer_page(request, user, m, form, error=None, status_code=200):
    return render(request, "admin/manufacturer_form.html", user=user, m=m, form=form,
                  levels=SNMP_SECURITY_LEVELS, auth_protocols=SNMP_AUTH_PROTOCOLS,
                  priv_protocols=SNMP_PRIV_PROTOCOLS, error=error, status_code=status_code)


@router.get("/manufacturers/new")
def new_manufacturer_form(request: Request, user: User = Depends(require_admin)):
    return _manufacturer_page(request, user, None, {"snmp_v3_security_level": "authPriv",
                                                    "snmp_v3_auth_protocol": "SHA",
                                                    "snmp_v3_priv_protocol": "AES128"})


@router.get("/manufacturers/{mid}")
def edit_manufacturer_form(request: Request, mid: int, user: User = Depends(require_admin),
                           session: Session = Depends(get_db)):
    m = session.get(Manufacturer, mid)
    if m is None:
        raise HTTPException(status_code=404, detail="Manufacturer not found")
    form = {
        "name": m.name, "match_patterns": m.match_patterns, "notes": m.notes or "",
        "snmp_v3_enabled": m.snmp_v3_enabled, "snmp_v3_username": m.snmp_v3_username or "",
        "snmp_v3_security_level": m.snmp_v3_security_level,
        "snmp_v3_auth_protocol": m.snmp_v3_auth_protocol or "SHA",
        "snmp_v3_priv_protocol": m.snmp_v3_priv_protocol or "AES128",
        "snmp_v3_context": m.snmp_v3_context or "",
    }
    return _manufacturer_page(request, user, m, form)


@router.post("/manufacturers/new", dependencies=[Depends(verify_csrf)])
async def create_manufacturer(request: Request, user: User = Depends(require_admin),
                              session: Session = Depends(get_db)):
    return await _save_manufacturer(request, user, session, None)


@router.post("/manufacturers/{mid}", dependencies=[Depends(verify_csrf)])
async def update_manufacturer(request: Request, mid: int, user: User = Depends(require_admin),
                              session: Session = Depends(get_db)):
    m = session.get(Manufacturer, mid)
    if m is None:
        raise HTTPException(status_code=404, detail="Manufacturer not found")
    return await _save_manufacturer(request, user, session, m)


async def _save_manufacturer(request: Request, user: User, session: Session,
                             m: Manufacturer | None):
    data = await request.form()
    box = secret_box(request)
    form = {
        "name": _s(data, "name", 100),
        "match_patterns": _s(data, "match_patterns", 500),
        "notes": _s(data, "notes", 4000),
        "snmp_v3_enabled": "snmp_v3_enabled" in data,
        "snmp_v3_username": _s(data, "snmp_v3_username", 100),
        "snmp_v3_security_level": _s(data, "snmp_v3_security_level"),
        "snmp_v3_auth_protocol": _s(data, "snmp_v3_auth_protocol"),
        "snmp_v3_priv_protocol": _s(data, "snmp_v3_priv_protocol"),
        "snmp_v3_context": _s(data, "snmp_v3_context", 100),
    }
    auth_key = str(data.get("snmp_v3_auth_key", ""))
    priv_key = str(data.get("snmp_v3_priv_key", ""))
    v2_community = str(data.get("snmp_v2_community", ""))

    level = form["snmp_v3_security_level"]
    has_auth = bool(auth_key) or bool(m and m.snmp_v3_auth_key_enc and "clear_auth_key" not in data)
    has_priv = bool(priv_key) or bool(m and m.snmp_v3_priv_key_enc and "clear_priv_key" not in data)

    error = None
    if not form["name"]:
        error = "Name is required."
    elif session.scalar(select(Manufacturer).where(
            Manufacturer.name == form["name"], Manufacturer.id != (m.id if m else -1))):
        error = f"A manufacturer called '{form['name']}' already exists."
    elif level not in SNMP_SECURITY_LEVELS:
        error = "Pick an SNMP v3 security level."
    elif form["snmp_v3_auth_protocol"] not in SNMP_AUTH_PROTOCOLS:
        error = "Pick an SNMP v3 auth protocol."
    elif form["snmp_v3_priv_protocol"] not in SNMP_PRIV_PROTOCOLS:
        error = "Pick an SNMP v3 privacy protocol."
    elif form["snmp_v3_enabled"]:
        if not form["snmp_v3_username"]:
            error = "SNMP v3 username is required when v3 is enabled."
        elif level in ("authNoPriv", "authPriv") and not has_auth:
            error = "An auth password is required for this security level."
        elif level == "authPriv" and not has_priv:
            error = "A privacy password is required for authPriv."
    if not error:
        for key, label in ((auth_key, "Auth"), (priv_key, "Privacy")):
            if key and len(key) < 8:
                error = f"{label} password must be at least 8 characters (SNMP v3 rule)."
    if error:
        return _manufacturer_page(request, user, m, form, error=error, status_code=400)

    creating = m is None
    if creating:
        m = Manufacturer(name=form["name"])
        session.add(m)
    m.name = form["name"]
    m.match_patterns = form["match_patterns"]
    m.notes = form["notes"] or None
    m.snmp_v3_enabled = form["snmp_v3_enabled"]
    m.snmp_v3_username = form["snmp_v3_username"] or None
    m.snmp_v3_security_level = level
    m.snmp_v3_auth_protocol = form["snmp_v3_auth_protocol"]
    m.snmp_v3_priv_protocol = form["snmp_v3_priv_protocol"]
    m.snmp_v3_context = form["snmp_v3_context"] or None
    # Secrets: a blank box keeps the stored value; tick "clear" to remove it.
    if auth_key:
        m.snmp_v3_auth_key_enc = box.encrypt(auth_key)
    elif "clear_auth_key" in data:
        m.snmp_v3_auth_key_enc = None
    if priv_key:
        m.snmp_v3_priv_key_enc = box.encrypt(priv_key)
    elif "clear_priv_key" in data:
        m.snmp_v3_priv_key_enc = None
    if v2_community:
        m.snmp_v2_community_enc = box.encrypt(v2_community)
    elif "clear_v2_community" in data:
        m.snmp_v2_community_enc = None
    session.commit()
    flash(request, f"{m.name} {'added' if creating else 'saved'}.", "success")
    return RedirectResponse("/admin/manufacturers", status_code=303)


@router.post("/manufacturers/{mid}/delete", dependencies=[Depends(verify_csrf)])
def delete_manufacturer(request: Request, mid: int, user: User = Depends(require_admin),
                        session: Session = Depends(get_db)):
    m = session.get(Manufacturer, mid)
    if m is None:
        raise HTTPException(status_code=404, detail="Manufacturer not found")
    session.query(Printer).filter(Printer.manufacturer_id == m.id).update(
        {Printer.manufacturer_id: None})
    session.delete(m)
    session.commit()
    flash(request, f"{m.name} deleted.", "success")
    return RedirectResponse("/admin/manufacturers", status_code=303)


# --- Global SNMP settings ------------------------------------------------------

NUMERIC_SETTINGS = {
    "snmp_timeout_seconds": ("SNMP timeout (seconds)", 1, 30),
    "snmp_retries": ("SNMP retries", 0, 5),
    "ping_timeout_seconds": ("Ping timeout (seconds)", 1, 10),
    "port_timeout_seconds": ("IPP / 9100 port timeout (seconds)", 1, 30),
    "ipp_timeout_seconds": ("IPP details request timeout (seconds)", 1, 60),
    "scan_concurrency": ("Printers scanned at once", 1, 200),
    "discovery_timeout_seconds": ("Subnet discovery port timeout (seconds)", 1, 10),
    "discovery_concurrency": ("Subnet discovery connections at once", 1, 1024),
    "scan_history_days": ("Keep scan step history for (days)", 1, 365),
}


def _settings(session: Session) -> dict[str, AppSetting]:
    return {s.key: s for s in session.scalars(select(AppSetting))}


@router.get("/snmp")
def snmp_settings(request: Request, user: User = Depends(require_admin),
                  session: Session = Depends(get_db)):
    settings = _settings(session)
    values = {k: (settings[k].value if k in settings else DEFAULT_SETTINGS[k][0])
              for k in NUMERIC_SETTINGS}
    has_community = bool(settings.get("snmp_v2_community") and settings["snmp_v2_community"].value)
    return render(request, "admin/snmp.html", user=user, values=values, fields=NUMERIC_SETTINGS,
                  has_community=has_community)


@router.post("/snmp", dependencies=[Depends(verify_csrf)])
async def save_snmp_settings(request: Request, user: User = Depends(require_admin),
                             session: Session = Depends(get_db)):
    data = await request.form()
    settings = _settings(session)
    errors = []
    new_values = {}
    for key, (label, lo, hi) in NUMERIC_SETTINGS.items():
        if key not in data:
            continue  # not on the submitted form: keep the saved value
        raw = _s(data, key)
        try:
            n = int(raw)
            if not lo <= n <= hi:
                raise ValueError
            new_values[key] = str(n)
        except ValueError:
            errors.append(f"{label} must be a whole number from {lo} to {hi}.")
    if errors:
        has_community = bool(settings.get("snmp_v2_community")
                             and settings["snmp_v2_community"].value)
        return render(request, "admin/snmp.html", user=user, values={**new_values, **{
            k: _s(data, k) for k in NUMERIC_SETTINGS if k not in new_values}},
            fields=NUMERIC_SETTINGS, has_community=has_community, error=" ".join(errors),
            status_code=400)

    def put(key, value, secret=False):
        row = settings.get(key) or AppSetting(key=key, is_secret=secret)
        row.value = value
        session.add(row)

    for key, value in new_values.items():
        put(key, value)
    community = str(data.get("snmp_v2_community", ""))
    if community:
        put("snmp_v2_community", secret_box(request).encrypt(community), True)
    elif "clear_v2_community" in data:
        put("snmp_v2_community", None, True)
    session.commit()
    flash(request, "SNMP settings saved.", "success")
    return RedirectResponse("/admin/snmp", status_code=303)


# --- Scan schedules -----------------------------------------------------------

def _schedules_page(request: Request, user: User, session: Session, **ctx):
    jobs = session.scalars(select(ScanJob).order_by(ScanJob.id)).all()
    last_runs = {}
    for job in jobs:
        last_runs[job.id] = session.scalar(
            select(ScanRun).where(ScanRun.job_id == job.id)
            .order_by(ScanRun.started_at.desc(), ScanRun.id.desc()).limit(1))
    running = engine.running_run(session)
    beat = scheduler.last_heartbeat(session)
    stale = running is None and (beat is None or utcnow() - beat > scheduler.HEARTBEAT_STALE)
    return render(request, "admin/schedules.html", user=user, jobs=jobs, last_runs=last_runs,
                  running=running, heartbeat=beat, scheduler_stale=stale, **ctx)


@router.get("/schedules")
def schedules(request: Request, user: User = Depends(require_admin),
              session: Session = Depends(get_db)):
    return _schedules_page(request, user, session)


@router.post("/schedules/{job_id}/run", dependencies=[Depends(verify_csrf)])
def run_job_now(request: Request, job_id: int, user: User = Depends(require_admin),
                session: Session = Depends(get_db)):
    job = session.get(ScanJob, job_id)
    if job is None:
        raise HTTPException(404, "That scan part no longer exists.")
    try:
        run = scheduler.start_job_now(session, request.app.state.config.encryption_key, job,
                                      user.username)
        flash(request, f"{job.name} started for {run.printers_total} printer"
                       f"{'s' if run.printers_total != 1 else ''}. Progress is on the Scans page.",
              "success")
    except engine.ScanBusy as exc:
        flash(request, f"{job.name} not started: {exc}", "error")
    return RedirectResponse("/admin/schedules", status_code=303)


@router.post("/schedules", dependencies=[Depends(verify_csrf)])
async def save_schedules(request: Request, user: User = Depends(require_admin),
                         session: Session = Depends(get_db)):
    data = await request.form()
    jobs = session.scalars(select(ScanJob).order_by(ScanJob.id)).all()
    errors = []
    for job in jobs:
        raw = _s(data, f"interval_{job.id}")
        try:
            minutes = int(raw)
            if not 5 <= minutes <= 10080:
                raise ValueError
        except ValueError:
            errors.append(f"{job.name}: interval must be 5 to 10080 minutes (one week).")
            continue
        enabled = f"enabled_{job.id}" in data
        if minutes != job.interval_minutes or (enabled and not job.enabled):
            job.interval_minutes = minutes
            job.next_run_at = None  # scheduler recalculates from the new interval
        job.enabled = enabled
    if errors:
        session.rollback()
        return _schedules_page(request, user, session, error=" ".join(errors), status_code=400)
    session.commit()
    flash(request, "Schedules saved.", "success")
    return RedirectResponse("/admin/schedules", status_code=303)
