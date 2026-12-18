// Panda Test Node app - FIXED example. Made up for testing Falcon Scan; every value is fake.
const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFile } = require("child_process");
const libxml = require("libxmljs");
const bcrypt = require("bcrypt");
const requireAuth = require("./auth");
const app = express();
app.use(express.static(path.join(__dirname, "public")));
const FILES = "/srv/panda/files";

app.get("/download", (req, res) => {
  const name = path.basename(req.query.file);
  res.sendFile(name, { root: FILES });
});

app.get("/go", requireAuth, (req, res) => {
  const next = req.query.next;
  if (typeof next === "string" && next.startsWith("/") && !next.startsWith("//")) {
    return res.redirect(next);
  }
  res.redirect("/");
});

app.post("/import", requireAuth, (req, res) => {
  const doc = libxml.parseXml(req.body.xml, { noent: false, nonet: true });
  res.send(doc.toString());
});

app.post("/signup", async (req, res) => {
  const password = req.body.password;
  console.log("new signup for", req.body.username);
  const hashed = await bcrypt.hash(password, 12);
  res.json({ hashed });
});

function makeResetToken() {
  return crypto.randomBytes(32).toString("hex");
}

app.post("/report", requireAuth, (req, res) => {
  execFile("pg_dump", ["-h", "db.panda-test.example.invalid", "panda"], () => res.send(makeResetToken()));
});
