// OTP (one-time code) verification for MoodieFoodie registration.
//   POST /otp/send    { by: "email"|"phone", id }        -> emails / texts a 6-digit code
//   POST /otp/verify  { by, id, code }                   -> { verified: true } or { verified:false, error }
//
// Codes are random (crypto.randomInt), stored only as salted hashes, expire in 5 minutes,
// allow 5 wrong tries, and sending is rate limited (30 s between sends, 5/hour per address, 20/10 min per IP).
//
// Delivery is configured with environment variables (put them in a .env file next to this one):
//   EMAIL : SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, MAIL_FROM        (uses nodemailer)
//   SMS   : TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM  (or TWILIO_MSG_SERVICE) (uses Twilio's REST API)
// If a channel is not configured the code is printed in the server console (DEV mode),
// unless NODE_ENV=production, in which case sending fails instead of silently pretending.

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");

// Tiny .env loader (no extra dependency). Real environment variables win over the file.
try {
  fs.readFileSync(path.join(__dirname, ".env"), "utf8").split(/\r?\n/).forEach(l => {
    const m = l.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/i);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  });
} catch (e) { /* no .env file: fine */ }

const E = process.env;
const TTL = 5 * 60 * 1000, COOLDOWN = 30 * 1000, MAX_TRIES = 5, MAX_PER_HOUR = 5;
const PROD = E.NODE_ENV === "production";

let mailer = null;
if (E.SMTP_HOST && E.SMTP_USER && E.SMTP_PASS) {
  try {
    mailer = require("nodemailer").createTransport({
      host: E.SMTP_HOST, port: Number(E.SMTP_PORT || 465),
      secure: String(E.SMTP_PORT || 465) === "465", auth: { user: E.SMTP_USER, pass: E.SMTP_PASS }
    });
  } catch (e) { console.warn("nodemailer is not installed (npm i nodemailer): email OTP will use DEV mode."); }
}
const smsReady = !!(E.TWILIO_SID && E.TWILIO_TOKEN && (E.TWILIO_FROM || E.TWILIO_MSG_SERVICE));

const records = new Map();   // "email:a@b.com" / "phone:9876543210" -> { hash, salt, exp, tries, resendAt, sends[] }
const ipHits = new Map();    // ip -> [timestamps]

const h = (code, salt) => crypto.createHash("sha256").update(salt + ":" + code).digest();
const normalise = (by, id) => {
  id = String(id || "").trim();
  if (by === "email") return /^\S+@\S+\.\S+$/.test(id) && id.length <= 254 ? id.toLowerCase() : null;
  if (by === "phone") return /^[6-9]\d{9}$/.test(id) ? id : null;
  return null;
};

function ipLimited(ip) {
  const now = Date.now(), a = (ipHits.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
  a.push(now); ipHits.set(ip, a);
  return a.length > 20;
}

async function deliver(by, id, code) {
  const text = `Your MoodieFoodie verification code is ${code}. It expires in 5 minutes. If you did not request it, ignore this message.`;
  if (by === "email" && mailer) {
    await mailer.sendMail({
      from: E.MAIL_FROM || E.SMTP_USER, to: id, subject: "Your MoodieFoodie verification code", text,
      html: `<div style="font-family:Arial,sans-serif"><p>Your MoodieFoodie verification code is</p><p style="font-size:30px;font-weight:800;letter-spacing:6px">${code}</p><p>It expires in 5 minutes. If you did not request it, ignore this email.</p></div>`
    });
    return { dev: false };
  }
  if (by === "phone" && smsReady) {
    const body = new URLSearchParams({ To: "+91" + id, Body: text });
    if (E.TWILIO_MSG_SERVICE) body.set("MessagingServiceSid", E.TWILIO_MSG_SERVICE); else body.set("From", E.TWILIO_FROM);
    const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${E.TWILIO_SID}/Messages.json`, {
      method: "POST", body,
      headers: { Authorization: "Basic " + Buffer.from(E.TWILIO_SID + ":" + E.TWILIO_TOKEN).toString("base64") }
    });
    if (!r.ok) throw new Error("SMS provider error " + r.status + ": " + (await r.text()).slice(0, 200));
    return { dev: false };
  }
  if (PROD) throw new Error("No " + by + " provider configured");
  console.log(`\n[DEV OTP] ${by} ${id}  ->  ${code}\n`);   // visible only in the server console
  return { dev: true };
}

const router = express.Router();
router.use(express.json({ limit: "2kb" }));

router.status = () => ({ email: !!mailer, sms: smsReady, dev: !(mailer && smsReady) && !PROD });
router.get("/status", (req, res) => res.json({ ok: true, ...router.status() }));

router.post("/send", async (req, res) => {
  const { by, id: raw } = req.body || {}, id = normalise(by, raw);
  if (!id) return res.status(400).json({ error: by === "phone" ? "Enter a valid 10-digit mobile number." : "Enter a valid email address." });
  if (ipLimited(req.ip)) return res.status(429).json({ error: "Too many requests. Please wait a few minutes." });

  const k = by + ":" + id, now = Date.now(), rec = records.get(k);
  const sends = ((rec && rec.sends) || []).filter(t => now - t < 3600 * 1000);
  if (rec && now < rec.resendAt) return res.status(429).json({ error: "Please wait before requesting another code.", resendIn: Math.ceil((rec.resendAt - now) / 1000) });
  if (sends.length >= MAX_PER_HOUR) return res.status(429).json({ error: "Too many codes requested. Try again in an hour." });

  const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0"), salt = crypto.randomBytes(8).toString("hex");
  try {
    const { dev } = await deliver(by, id, code);
    sends.push(now);
    records.set(k, { hash: h(code, salt), salt, exp: now + TTL, tries: 0, resendAt: now + COOLDOWN, sends });
    res.json({ ok: true, dev, ttl: TTL / 1000, resendIn: COOLDOWN / 1000 });
  } catch (e) {
    console.error("OTP delivery failed:", e.message);
    res.status(502).json({ error: "Could not send the code. Please try again in a moment." });
  }
});

router.post("/verify", (req, res) => {
  const { by, id: raw, code } = req.body || {}, id = normalise(by, raw), k = by + ":" + id, rec = records.get(k);
  if (!id || !/^\d{6}$/.test(String(code || ""))) return res.status(400).json({ verified: false, error: "Enter the 6-digit code." });
  if (!rec || Date.now() > rec.exp) { records.delete(k); return res.json({ verified: false, error: "This code has expired. Request a new one." }); }
  if (rec.tries >= MAX_TRIES) { records.delete(k); return res.json({ verified: false, error: "Too many wrong attempts. Request a new code." }); }
  rec.tries++;
  if (!crypto.timingSafeEqual(h(String(code), rec.salt), rec.hash))
    return res.json({ verified: false, error: `Incorrect code. ${MAX_TRIES - rec.tries} tries left.` });
  records.delete(k);   // one-time use
  res.json({ verified: true });
});

setInterval(() => { const n = Date.now(); records.forEach((r, k) => { if (n > r.exp + 3600e3) records.delete(k); }); }, 10 * 60 * 1000).unref();

module.exports = router;

// `node otp-router.js` also works: it just starts the full server (which mounts this router).
if (require.main === module) require("./verify-server");
