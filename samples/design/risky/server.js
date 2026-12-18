// Panda Test design weaknesses - RISKY example (JavaScript). Made up for testing Falcon Scan; every value is fake.
const express = require("express");
const session = require("express-session");
const multer = require("multer");
const jwt = require("jsonwebtoken");
const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: false, secure: false } }));
const upload = multer({ dest: "uploads/" });

app.post("/login", (req, res) => {
  res.json({ token: jwt.sign({ sub: req.body.user }, process.env.JWT_KEY) });
});
app.post("/profile", async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.user.id, req.body);
  } catch (e) {}
  res.send("ok");
});
app.post("/avatar", upload.single("file"), (req, res) => res.send("saved"));
app.use((err, req, res, next) => res.status(500).send(err.stack));
