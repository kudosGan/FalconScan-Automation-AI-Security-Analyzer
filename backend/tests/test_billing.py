from datetime import date

import pytest
from fastapi.testclient import TestClient

import billing
import desktop
import licensing
import make_license
from main import app

ORDER = {"buyer": "individual", "period": "yearly", "product": "browser", "name": "Panda Test Buyer",
         "email": "panda.test@example.com", "address": "1 Panda Test Street", "country": "Canada"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(licensing, "PUBLIC_KEY_FILE", tmp_path / "public.txt")
    monkeypatch.setattr(make_license, "PRIVATE_KEY_FILE", tmp_path / "private.pem")
    monkeypatch.setenv("FALCON_DESKTOP_ZIP", str(tmp_path / "desktop.zip"))
    billing._recent.clear()
    make_license.init()
    return TestClient(app)


def test_prices_and_order_amounts(client):
    plans = client.get("/plans").json()["plans"]
    assert (plans["individual"]["monthly"], plans["individual"]["yearly"]) == (49, 530)
    assert (plans["organisation"]["seats"], plans["organisation"]["yearly"]) == (10, 5300)
    assert client.post("/orders", json=ORDER).json()["amount"] == 530
    assert client.post("/orders", json={**ORDER, "buyer": "organisation", "period": "monthly"}).status_code == 400   # no organisation name
    big = client.post("/orders", json={**ORDER, "buyer": "organisation", "period": "monthly", "organisation": "Panda Test Company"}).json()
    assert (big["amount"], big["seats"]) == (490, 10)


def test_incomplete_or_too_many_orders_are_refused(client):
    assert client.post("/orders", json={**ORDER, "email": "nobody"}).status_code == 400
    for _ in range(billing.PER_HOUR - 1):
        assert client.post("/orders", json=ORDER).status_code == 200
    assert client.post("/orders", json=ORDER).status_code == 429


def test_paying_gives_keys_that_work_and_renewal_adds_time(client):
    oid = client.post("/orders", json={**ORDER, "buyer": "organisation", "organisation": "Panda Test Company"}).json()["id"]
    first = billing.mark_paid(oid, date(2026, 1, 31))
    assert first["ends"] == "2027-01-31" and len(set(first["keys"])) == 10
    assert licensing.read(first["keys"][9])["name"] == "Panda Test Company (10 of 10)"
    assert billing.mark_paid(oid, date(2027, 1, 1))["ends"] == "2028-01-31"
    assert billing.listed(date(2028, 1, 10))[0]["state"] == "Renewal due"
    assert billing.listed(date(2028, 2, 1))[0]["state"] == "Ended"


def test_anyone_can_download_the_desktop_app_once_it_is_built(client, tmp_path):
    assert client.get("/download/desktop").status_code == 404
    (tmp_path / "desktop.zip").write_bytes(b"PK-panda-test")
    assert client.get("/download/desktop").content == b"PK-panda-test"


def test_paying_emails_a_key_file_and_a_mail_problem_keeps_the_payment(client, monkeypatch):
    monkeypatch.setenv("FALCON_SMTP_HOST", "mail.example.com")
    monkeypatch.setenv("FALCON_SMTP_FROM", "sales@example.com")
    sent = []
    monkeypatch.setattr(billing, "send", sent.append)
    oid = client.post("/orders", json={**ORDER, "product": "desktop"}).json()["id"]
    order = client.post(f"/admin/orders/{oid}/paid").json()[0]
    assert order["emailed"] and sent[0]["To"] == ORDER["email"]
    attached = next(sent[0].iter_attachments())
    assert attached.get_filename() == "licence-key.txt" and attached.get_content().strip() == order["keys"][0]

    def broken(mail):
        raise OSError("no route")
    monkeypatch.setattr(billing, "send", broken)
    again = client.post(f"/admin/orders/{oid}/paid").json()[0]
    assert again["ends"] > order["ends"] and not again["emailed"] and "no route" in again["emailError"]


def test_a_key_file_in_the_program_folder_activates_the_desktop_app(client, tmp_path):
    assert not desktop.load_key_file(tmp_path)
    (tmp_path / "licence-key.txt").write_text(make_license.issue("premium", "Panda Test Company", "2099-01-01") + "\n")
    assert desktop.load_key_file(tmp_path) and licensing.status()["active"]
    client.put("/admin/license", json={"key": make_license.issue("premium", "Panda Test Company", "2099-06-01")})
    assert not desktop.load_key_file(tmp_path) and licensing.status()["ends"] == "2099-06-01"


def test_reminder_before_the_end_and_no_reopening_by_turning_the_clock_back(client):
    client.put("/admin/license", json={"key": make_license.issue("premium", "Panda Test Company", "2099-03-01")})
    assert licensing.status(date(2099, 1, 1))["warning"] == ""
    assert "Renew your payment" in licensing.status(date(2099, 2, 20))["warning"]
    client.put("/admin/license", json={"key": make_license.issue("premium", "Panda Test Company", date.today().isoformat())})
    assert licensing.status()["active"]
    licensing.store.set_setting("license_seen", "2099-01-01")
    assert not licensing.status()["active"]


def test_with_sign_in_on_orders_are_open_but_the_list_is_not(client, monkeypatch):
    monkeypatch.setenv("FALCON_AUTH", "on")
    assert client.post("/orders", json=ORDER, headers={"X-Falcon-CSRF": "1"}).status_code == 200
    assert client.get("/admin/orders").status_code == 401
    assert client.get("/download/desktop").status_code == 404      # open to all; nothing built here
