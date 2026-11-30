from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import User, utcnow
from ..security import hash_password, password_problem, verify_password
from ..web import current_user, flash, get_db, optional_user, render, verify_csrf

router = APIRouter(include_in_schema=False)


def _safe_next(value: str | None) -> str:
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return "/"


@router.get("/login")
def login_form(request: Request, next: str = "/", user: User | None = Depends(optional_user)):
    if user:
        return RedirectResponse(_safe_next(next), status_code=303)
    return render(request, "login.html", next=_safe_next(next))


@router.post("/login", dependencies=[Depends(verify_csrf)])
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form("/"),
    session: Session = Depends(get_db),
):
    user = session.scalar(select(User).where(User.username == username.strip()))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        return render(request, "login.html", next=_safe_next(next), username=username,
                      error="Wrong username or password.", status_code=401)
    user.last_login_at = utcnow()
    session.commit()
    request.session.clear()
    request.session["user_id"] = user.id
    return RedirectResponse(_safe_next(next), status_code=303)


@router.post("/logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@router.get("/account")
def account(request: Request, user: User = Depends(current_user)):
    return render(request, "account.html", user=user)


@router.post("/account", dependencies=[Depends(verify_csrf)])
def change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    user: User = Depends(current_user),
    session: Session = Depends(get_db),
):
    error = None
    if not verify_password(current_password, user.password_hash):
        error = "Current password is wrong."
    elif new_password != confirm_password:
        error = "New passwords do not match."
    else:
        error = password_problem(new_password)
    if error:
        return render(request, "account.html", user=user, error=error, status_code=400)
    user.password_hash = hash_password(new_password)
    session.commit()
    flash(request, "Password changed.", "success")
    return RedirectResponse("/account", status_code=303)
