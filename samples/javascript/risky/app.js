// Panda Test Node app - RISKY example. Made up for testing Falcon Scan; every value is fake. Do not run it.
const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { exec } = require("child_process");
const serialize = require("node-serialize");
const libxml = require("libxmljs");
const errorhandler = require("errorhandler");
const bcrypt = require("bcrypt");
const app = express();
app.use(express.static(__dirname));
app.use(errorhandler());

app.get("/download", (req, res) => {
  const name = req.query.file;
  const full = path.join("/srv/panda/files", name);
  const target = full;
  res.sendFile(target);
});

app.get("/go", (req, res) => {
  const next = req.query.next;
  res.redirect(next);
});

app.post("/restore", (req, res) => {
  res.json(serialize.unserialize(req.body.data));
});

app.post("/import", (req, res) => {
  const doc = libxml.parseXml(req.body.xml, { noent: true });
  res.send(doc.toString());
});

app.post("/signup", async (req, res) => {
  const password = req.body.password;
  console.log("new signup with password", password);
  const stored = crypto.createHash("md5").update(password).digest("hex");
  const hashed = await bcrypt.hash(password, 4);
  res.json({ stored, hashed });
});

function makeResetToken() {
  return Math.random().toString(36).slice(2);
}

app.post("/report", (req, res) => {
  const host = "db.panda-test.example.invalid";
  exec(`pg_dump -h ${host} panda > /tmp/report.sql`);
  res.send(makeResetToken());
});
app.use(require("lusca").csrf({ csrf: false }));
