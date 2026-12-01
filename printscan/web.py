"""Shared web helpers: templates, flash messages, auth dependencies, CSRF."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, HTTPException, Request
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from . import __version__
from .database import db
from .models import ROLE_ADMIN, ROLE_ENGINEER, User
from .security import csrf_valid, get_csrf_token

TEMPLATE_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


def _fmt_dt(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "Never"


templates.env.filters["dt"] = _fmt_dt
templates.env.globals["app_version"] = __version__
templates.env.globals["step_labels"] = {
    "ping": "1. Ping",
    "ipp_port": "2. IPP port 631",
    "port_9100": "2. Port 9100",
    "manufacturer": "3. Manufacturer (IPP)",
    "snmp_v3": "3. SNMP v3",
    "snmp_v2": "3. SNMP v2c",
    "ipp_details": "3. IPP details",
}


class LoginRequired(Exception):
    def __init__(self, next_url: str) -> None:
        self.next_url = next_url


def flash(request: Request, message: str, category: str = "info") -> None:
    request.session.setdefault("_flashes", []).append([category, message])


def pop_flashes(request: Request) -> list[list[str]]:
    return request.session.pop("_flashes", [])


def get_db():
    yield from db.session()


def optional_user(request: Request, session: Session = Depends(get_db)) -> User | None:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    user = session.get(User, user_id)
    if user is None or not user.is_active:
        request.session.pop("user_id", None)
        return None
    return user


def current_user(request: Request, user: User | None = Depends(optional_user)) -> User:
    if user is None:
        target = request.url.path
        if request.url.query:
            target += "?" + request.url.query
        raise LoginRequired(quote(target, safe="/?=&"))
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Admins only")
    return user


def require_editor(user: User = Depends(current_user)) -> User:
    if user.role not in (ROLE_ADMIN, ROLE_ENGINEER):
        raise HTTPException(status_code=403, detail="Engineers or admins only")
    return user


async def verify_csrf(request: Request) -> None:
    """Dependency for every state-changing POST."""
    form = await request.form()
    if not csrf_valid(request.session, form.get("csrf_token")):
        raise HTTPException(status_code=400, detail="Form expired, please go back and try again.")


def render(request: Request, name: str, user: User | None = None, status_code: int = 200, **ctx):
    context = {
        "user": user,
        "csrf_token": get_csrf_token(request.session),
        "flashes": pop_flashes(request),
        **ctx,
    }
    return templates.TemplateResponse(request, name, context, status_code=status_code)
