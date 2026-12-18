# Panda Test Python app - FIXED example. Made up for testing Falcon Scan; every value is fake.
import logging
import secrets
import sqlite3
import subprocess

import defusedxml.ElementTree as SafeET
import jwt
import requests
import yaml
from flask import Flask, abort, redirect, render_template, request, send_from_directory, url_for
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import login_required
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
CORS(app, origins=["https://shop.panda-test.example.invalid"])
limiter = Limiter(get_remote_address, app=app)
log = logging.getLogger("panda")
ALLOWED_PREVIEW = {"docs": "https://docs.panda-test.example.invalid/"}
SIGNING_KEY_FILE = "/run/secrets/jwt_key"


@app.route("/orders")
def orders():
    customer = request.args.get("customer")
    rows = sqlite3.connect("panda.db").execute("SELECT * FROM orders WHERE customer = ?", (customer,)).fetchall()
    return str(rows)


@app.route("/ping", methods=["POST"])
@login_required
def ping():
    host = request.form["host"]
    if host not in ("db.panda-test.example.invalid", "api.panda-test.example.invalid"):
        abort(400)
    return subprocess.check_output(["ping", "-c", "1", host])


@app.route("/greet")
def greet():
    return render_template("greet.html", name=request.args.get("name", ""))


@app.route("/config", methods=["POST"])
@login_required
def config():
    return str(yaml.safe_load(request.get_data()))


@app.route("/preview")
def preview():
    return requests.get(ALLOWED_PREVIEW["docs"], timeout=5).text


@app.route("/download")
def download():
    return send_from_directory("/srv/panda/files", secure_filename(request.args["file"]))


@app.route("/go")
def go():
    return redirect(url_for("orders"))


@app.route("/import", methods=["POST"])
@login_required
def import_xml():
    return SafeET.tostring(SafeET.fromstring(request.get_data()))


@app.route("/me")
def me():
    with open(SIGNING_KEY_FILE) as f:
        claims = jwt.decode(request.headers["Authorization"], f.read(), algorithms=["HS256"])
    return claims["sub"]


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    log.info("login attempt for %s", request.form.get("username"))
    stored = generate_password_hash(request.form["password"])
    return str(check_password_hash(stored, request.form["password"]))


@app.route("/reset", methods=["POST"])
def reset():
    reset_token = secrets.token_urlsafe(32)
    return reset_token


if __name__ == "__main__":
    app.run()
