# Panda Test design weaknesses - FIXED example (Python). Made up for testing Falcon Scan; every value is fake.
import datetime
import logging

import jwt
from flask import Flask, jsonify, make_response, request
from flask_limiter import Limiter
from flask_login import login_required
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2_000_000
limiter = Limiter(get_remote_address, app=app)
log = logging.getLogger("panda")
ALLOWED_EXTENSIONS = {"png", "jpg"}


@app.post("/login")
@limiter.limit("5 per minute")
def login():
    expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=15)
    response = make_response(jwt.encode({"sub": request.json["user"], "exp": expires}, app.config["KEY"]))
    response.set_cookie("session", "x", httponly=True, secure=True, samesite="Lax")
    return response


@app.post("/profile")
@login_required
def profile():
    try:
        Profile(display_name=request.json["display_name"]).save()
    except Exception:
        log.exception("profile update failed")
    return "ok"


@app.post("/avatar")
@login_required
def avatar():
    file = request.files["file"]
    if file.filename.rsplit(".", 1)[-1].lower() not in ALLOWED_EXTENSIONS:
        return "not allowed", 400
    file.save("/srv/uploads/" + secure_filename(file.filename))
    return "saved"


@app.errorhandler(Exception)
def oops(error):
    log.exception("unexpected error")
    return jsonify(error="Something went wrong"), 500
