"""Premium orders, paid by invoice.

A buyer fills in the order form. No card or bank details are asked for or kept. The seller collects the money, then marks the
order paid on the Orders page: that creates the licence key(s) and emails them as files when a mail account is set up.
Marking a paid order paid again is a renewal. Keys can only be created on the computer that holds the private signing key.
Anyone may download the desktop app; it does not scan without a key.

Mail settings, from the environment (never put the password in a file in the project):
  FALCON_SMTP_HOST, FALCON_SMTP_PORT (587, or 465), FALCON_SMTP_USER, FALCON_SMTP_PASSWORD, FALCON_SMTP_FROM
  FALCON_PUBLIC_URL   the address buyers reach this server at, used for the download link in the email

A licence key is checked without a server, so it cannot count how many computers use it. An organisation gets one key per
licence; keeping each to one computer is a condition of sale, not something the program enforces.
"""
from __future__ import annotations

import calendar
import json
import os
import pathlib
import secrets
import smtplib
import ssl
import sys
import threading
import time
from datetime import date, datetime, timezone
from email.message import EmailMessage

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import FileResponse

import audit
import make_license
import store

HERE = pathlib.Path(__file__).resolve().parent
PRICES = json.loads((HERE / "prices.json").read_text(encoding="utf-8"))
PERIODS = ("monthly", "yearly")
PRODUCTS = ("browser", "desktop")
MAX_ORDERS = 1000
PER_HOUR = 5                        # order forms accepted from one address in an hour

router = APIRouter()
_lock = threading.Lock()
_recent: dict[str, list[float]] = {}


def selling() -> bool:
    """The desktop app is what a buyer installs; it takes no orders."""
    return not getattr(sys, "frozen", False)


def download_file() -> pathlib.Path:
    return pathlib.Path(os.environ.get("FALCON_DESKTOP_ZIP") or HERE.parent / "dist-desktop" / "FalconScan-Desktop.zip")


def _orders() -> list[dict]:
    return store.get_setting("orders", []) or []


def _text(data: dict, name: str, size: int, label: str = "") -> str:
    value = " ".join(str(data.get(name) or "").split())[:size]
    if label and not value:
        raise ValueError(f"Enter the {label}.")
    return value


def create(data: dict) -> dict:
    buyer, period, product = data.get("buyer"), data.get("period"), data.get("product")
    if buyer not in PRICES["plans"] or period not in PERIODS or product not in PRODUCTS:
        raise ValueError("Choose who is buying, monthly or yearly, and browser or desktop.")
    email = _text(data, "email", 200, "email address")
    name, _, domain = email.partition("@")
    if not name or "." not in domain or " " in email:
        raise ValueError("Enter a valid email address.")
    plan = PRICES["plans"][buyer]
    order = {
        "id": "FS-" + secrets.token_hex(4).upper(),
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "buyer": buyer, "period": period, "product": product,
        "name": _text(data, "name", 100, "contact name"),
        "organisation": _text(data, "organisation", 150, "organisation name" if buyer == "organisation" else ""),
        "email": email,
        "phone": _text(data, "phone", 40),
        "address": _text(data, "address", 300, "billing address"),
        "country": _text(data, "country", 60, "country"),
        "seats": plan["seats"], "amount": plan[period], "currency": PRICES["currency"],
        "paid": None, "ends": None, "keys": [], "emailed": None, "emailError": "",
    }
    with _lock:
        orders = _orders()
        if len(orders) >= MAX_ORDERS:
            raise ValueError("Orders cannot be taken right now. Contact the seller.")
        store.set_setting("orders", orders + [order])
    return order


def _add_months(day: date, months: int) -> date:
    year, month = divmod(day.month - 1 + months, 12)
    year, month = day.year + year, month + 1
    return date(year, month, min(day.day, calendar.monthrange(year, month)[1]))


def mark_paid(order_id: str, today: date | None = None) -> dict:
    """The first payment or a renewal. A renewal paid early keeps the days that are left."""
    if not make_license.PRIVATE_KEY_FILE.exists():
        raise ValueError("Licence keys cannot be made yet. Run 'python make_license.py init' once, then try again.")
    today = today or date.today()
    with _lock:
        orders = _orders()
        order = next((o for o in orders if o["id"] == order_id), None)
        if order is None:
            raise KeyError(order_id)
        start = max(today, date.fromisoformat(order["ends"])) if order["ends"] else today
        ends = _add_months(start, 1 if order["period"] == "monthly" else 12).isoformat()
        holder = order["organisation"] or order["name"]
        seats = order["seats"]
        order.update(paid=today.isoformat(), ends=ends, emailed=None, emailError="",
                     keys=[make_license.issue("premium", holder if seats == 1 else f"{holder} ({n} of {seats})", ends)
                           for n in range(1, seats + 1)])
        store.set_setting("orders", orders)
    return order


def mail_ready() -> bool:
    return bool(os.environ.get("FALCON_SMTP_HOST") and os.environ.get("FALCON_SMTP_FROM"))


def key_mail(order: dict, base: str) -> EmailMessage:
    """The message a buyer gets after paying, with one key file for each licence."""
    many = len(order["keys"]) > 1
    download = (f"Download the desktop app: {base.rstrip('/')}/api/download/desktop\n"
                "Unzip it, save the attached key file into the FalconScan folder, next to FalconScan.exe, and start the program.\n"
                if order["product"] == "desktop" else
                "Open the Trial and Premium page and paste the text of the attached key file into the licence box.\n")
    mail = EmailMessage()
    mail["Subject"] = f"Your Falcon Scan licence, order {order['id']}"
    mail["From"] = os.environ.get("FALCON_SMTP_FROM", "")
    mail["To"] = order["email"]
    mail.set_content(f"Hello {order['name']},\n\nThank you for your payment. Your Falcon Scan Premium licence runs until {order['ends']}.\n\n"
                     f"{download}" + ("\nThere is one key file for each computer.\n" if many else ""))
    for n, key in enumerate(order["keys"], 1):
        mail.add_attachment(key + "\n", filename=f"licence-key-{n}.txt" if many else "licence-key.txt")
    return mail


def send(mail: EmailMessage) -> None:
    host, port = os.environ["FALCON_SMTP_HOST"], int(os.environ.get("FALCON_SMTP_PORT") or 587)
    context = ssl.create_default_context()                  # the server's certificate is checked
    server = (smtplib.SMTP_SSL(host, port, timeout=30, context=context) if port == 465
              else smtplib.SMTP(host, port, timeout=30))
    with server:
        if port != 465:
            server.starttls(context=context)
        if os.environ.get("FALCON_SMTP_USER"):
            server.login(os.environ["FALCON_SMTP_USER"], os.environ.get("FALCON_SMTP_PASSWORD", ""))
        server.send_message(mail)


def deliver(order: dict, base: str) -> None:
    """Email the keys and note on the order whether it went. A mail problem never undoes the payment."""
    if not mail_ready():
        return
    sent, problem = None, ""
    try:
        send(key_mail(order, base))
        sent = date.today().isoformat()
    except (OSError, smtplib.SMTPException, ValueError) as e:
        problem = f"{type(e).__name__}: {e}"[:200]
    with _lock:
        orders = _orders()
        for o in orders:
            if o["id"] == order["id"]:
                o.update(emailed=sent, emailError=problem)
        store.set_setting("orders", orders)


def remove(order_id: str) -> None:
    with _lock:
        orders = _orders()
        kept = [o for o in orders if o["id"] != order_id]
        if len(kept) == len(orders):
            raise KeyError(order_id)
        store.set_setting("orders", kept)


def listed(today: date | None = None) -> list[dict]:
    today = today or date.today()
    out = []
    for o in reversed(_orders()):
        left = (date.fromisoformat(o["ends"]) - today).days if o["ends"] else None
        state = ("Waiting for payment" if left is None else "Ended" if left < 0
                 else "Renewal due" if left <= (7 if o["period"] == "monthly" else 30) else "Active")
        out.append({**o, "daysLeft": left, "state": state})
    return out


def _limit(address: str) -> None:
    now = time.time()
    times = [t for t in _recent.get(address, []) if now - t < 3600]
    if len(times) >= PER_HOUR:
        raise HTTPException(429, "Too many orders from this address. Try again in an hour.")
    if len(_recent) > 10_000:
        _recent.clear()
    _recent[address] = times + [now]


def _seller() -> None:
    if not selling():
        raise HTTPException(404, "Orders are not taken here.")


@router.get("/plans")
def plans():
    return {**PRICES, "selling": selling(), "downloadReady": download_file().is_file()}


@router.post("/orders")
def order_create(request: Request, body: dict = Body(...)):
    _seller()
    _limit(request.client.host if request.client else "")
    try:
        o = create(body)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {k: o[k] for k in ("id", "amount", "currency", "period", "seats", "product", "email")}


@router.get("/admin/orders")
def order_list():
    _seller()
    return listed()


def _record(request: Request, action: str, order_id: str) -> None:
    user = request.state.user
    audit.log(user["username"], action, order_id, {}, request.client.host if request.client else "", user["role"])


@router.post("/admin/orders/{order_id}/paid")
def order_paid(request: Request, order_id: str):
    _seller()
    try:
        order = mark_paid(order_id)
    except KeyError:
        raise HTTPException(404, "No such order.")
    except ValueError as e:
        raise HTTPException(409, str(e))
    deliver(order, os.environ.get("FALCON_PUBLIC_URL") or str(request.base_url))
    _record(request, "order.paid", order_id)
    return listed()


@router.delete("/admin/orders/{order_id}")
def order_delete(request: Request, order_id: str):
    _seller()
    try:
        remove(order_id)
    except KeyError:
        raise HTTPException(404, "No such order.")
    _record(request, "order.delete", order_id)
    return listed()


@router.get("/download/desktop")
def download():
    """The desktop app. Open to anyone: it does not scan until it is given a licence key."""
    _seller()
    if not download_file().is_file():
        raise HTTPException(404, "The desktop download is not available yet.")
    return FileResponse(download_file(), filename="FalconScan-Desktop.zip", media_type="application/zip")
