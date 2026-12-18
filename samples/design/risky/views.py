# Panda Test design weaknesses - RISKY example (Python). Made up for testing Falcon Scan; every value is fake.
import traceback

import jwt
from flask import Flask, jsonify, make_response, request

app = Flask(__name__)


@app.post("/login")
def login():
    response = make_response(jwt.encode({"sub": request.json["user"]}, app.config["KEY"]))
    response.set_cookie("session", "x", httponly=False, secure=False)
    return response


@app.post("/profile")
def profile():
    try:
        Profile(**request.json).save()
    except Exception:
        pass
    return "ok"


@app.post("/avatar")
def avatar():
    request.files["file"].save("uploads/" + "avatar.png")
    return "saved"


@app.errorhandler(Exception)
def oops(error):
    return jsonify(error=traceback.format_exc()), 500
