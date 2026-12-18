// Panda Test design weaknesses - FIXED example (JavaScript). Made up for testing Falcon Scan; every value is fake.
const express = require("express");
const session = require("express-session");
const multer = require("multer");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: true, secure: true, sameSite: "lax" } }));
const upload = multer({ dest: "/srv/uploads/", limits: { fileSize: 2_000_000 }, fileFilter: (req, f, cb) => cb(null, f.mimetype === "image/png") });

app.post("/login", rateLimit({ windowMs: 60_000, max: 5 }), (req, res) => {
  res.json({ token: jwt.sign({ sub: req.body.user }, process.env.JWT_KEY, { expiresIn: "15m" }) });
});
app.post("/profile", async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.user.id, { displayName: req.body.displayName });
  } catch (e) {
    console.error("profile update failed", e);
  }
  res.send("ok");
});
app.post("/avatar", upload.single("file"), (req, res) => res.send("saved"));
app.use((err, req, res, next) => { console.error(err); res.status(500).send("Something went wrong (ref 500)"); });
