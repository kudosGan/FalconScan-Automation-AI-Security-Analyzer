# Panda Test Python app - RISKY example. Made up for testing Falcon Scan; every value is fake. Do not run it.
import hashlib
import logging
import os
import pickle
import random
import sqlite3
import subprocess

import jwt
import requests
import yaml
from flask import Flask, Markup, redirect, render_template_string, request, send_file
from flask_cors import CORS
from lxml import etree

app = Flask(__name__)
CORS(app)
log = logging.getLogger("panda")


@app.route("/orders")
def orders():
    customer = request.args.get("customer")
    query = f"SELECT * FROM orders WHERE customer = '{customer}'"
    return str(sqlite3.connect("panda.db").execute(query).fetchall())


@app.route("/ping", methods=["POST"])
def ping():
    host = request.form["host"]
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/restore", methods=["POST"])
def restore():
    return str(pickle.loads(request.get_data()))


@app.route("/config", methods=["POST"])
def config():
    return str(yaml.load(request.get_data()))


@app.route("/preview")
def preview():
    return requests.get(request.args["url"], verify=False).text


@app.route("/download")
def download():
    return send_file(os.path.join("/srv/panda/files", request.args["file"]))


@app.route("/go")
def go():
    return redirect(request.args.get("next"))


@app.route("/bio")
def bio():
    return Markup(request.args.get("bio"))


@app.route("/import", methods=["POST"])
def import_xml():
    return etree.tostring(etree.fromstring(request.get_data()))


@app.route("/me")
def me():
    claims = jwt.decode(request.headers["Authorization"], options={"verify_signature": False})
    return claims["sub"]


@app.route("/login", methods=["POST"])
def login():
    password = request.form["password"]
    log.info("login attempt with password %s", password)
    if password == "PandaTestMaster1":
        return "welcome back, admin"
    stored = hashlib.md5(password.encode()).hexdigest()
    return stored


@app.route("/reset", methods=["POST"])
def reset():
    reset_token = "".join(random.choice("0123456789") for _ in range(6))
    return reset_token


@app.route("/admin/delete-user", methods=["POST"])
def delete_user():
    os.system("rm -rf /srv/panda/users/" + str(request.form.get("user_id")))
    return "deleted"


if __name__ == "__main__":
    app.run(debug=True)
