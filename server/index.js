import express from "express";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import db from "./db.js";
import {
  hashPassword,
  verifyPassword,
  issueSession,
  requireAuth,
  requireOwner,
  publicUser,
  userFromToken,
} from "./auth.js";
import { sendEmail, canSendEmail } from "./email.js";
import { PAGE } from "./ui.js";
import { runTeaser } from "./teaser.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 4000;
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;

// shared client-side JS for the portal's "your scans" + "new scan" UI
const scanScript = `
function statusBadge(s){
  if(s==='done') return '<span class="badge badge-active">done</span>';
  if(s==='running') return '<span class="badge badge-pilot">running</span>';
  if(s==='failed') return '<span class="badge badge-suspended">failed</span>';
  return '<span class="badge badge-pilot">pending</span>';
}
async function loadScans(){
  const r = await fetch('/api/scans'); const j = await r.json();
  const rows = (j.scans||[]).map(s => {
    const score = s.status==='done' && s.score!=null ? (s.score + ' / ' + (s.band||'')) : (s.error ? '—' : '—');
    const link = s.status==='done' ? '<a class="btn btn-ghost" href="/api/scans/'+s.id+'/report">Report</a>' : '';
    return '<tr><td>'+s.target+'</td><td>'+statusBadge(s.status)+'</td><td>'+score+'</td><td class="small">'+(s.created_at||'').slice(0,10)+'</td><td>'+link+'</td></tr>';
  }).join('') || '<tr><td colspan="5" class="muted">No scans yet.</td></tr>';
  document.getElementById('scanRows').innerHTML = rows;
}
document.getElementById('ns').onsubmit = async e=>{
  e.preventDefault();
  const d = new FormData(e.target);
  const r = await fetch('/api/scans',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:d.get('target'),ownerConfirm:d.get('ownerConfirm')?true:false})});
  const j = await r.json();
  const el = document.getElementById('nsmsg');
  if(j.ok){ el.innerHTML='<div class="alert alert-ok">Scan queued for '+j.target+'. It will appear here when done.</div>'; e.target.reset(); loadScans(); }
  else el.innerHTML='<div class="alert alert-err">'+j.error+'</div>';
};
loadScans();
setInterval(loadScans, 8000);
`;

const app = express();
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

// report storage directory (on Render: /var/data/reports via disk mount; local: data/reports)
const reportsDir = process.env.REPORTS_DIR || path.join(__dirname, "..", "data", "reports");
fs.mkdirSync(reportsDir, { recursive: true });

// --- rate limits ---
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many attempts. Try again in a few minutes." },
});

// =================================================================
// AUTH
// =================================================================

app.post("/api/auth/signup", (req, res) => {
  const { email, password, name, business = "" } = req.body || {};
  if (!email || !password || !name) return res.status(400).json({ error: "email, password and name are required" });
  if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters" });

  const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(email.toLowerCase().trim());
  if (existing) return res.status(409).json({ error: "An account with that email already exists" });

  const info = db
    .prepare("INSERT INTO users (email, name, business, password_hash, role, plan) VALUES (?, ?, ?, ?, 'customer', 'pilot')")
    .run(email.toLowerCase().trim(), name.trim(), business.trim(), hashPassword(password));
  const session = issueSession(info.lastInsertRowid);
  res.cookie("sid", session.token, { httpOnly: true, sameSite: "lax", maxAge: 30 * 24 * 60 * 60 * 1000 });
  res.json({ ok: true, user: { id: info.lastInsertRowid, email: email.toLowerCase().trim(), name, business, role: "customer", plan: "pilot" } });
});

app.post("/api/auth/login", loginLimiter, (req, res) => {
  const { email, password } = req.body || {};
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get((email || "").toLowerCase().trim());
  if (!user) return res.status(401).json({ error: "Invalid email or password" });
  if (user.status !== "active") return res.status(403).json({ error: "Account suspended" });
  if (!verifyPassword(password, user.password_hash)) return res.status(401).json({ error: "Invalid email or password" });

  const session = issueSession(user.id);
  res.cookie("sid", session.token, { httpOnly: true, sameSite: "lax", maxAge: 30 * 24 * 60 * 60 * 1000 });
  res.json({ ok: true, user: { id: user.id, email: user.email, name: user.name, business: user.business, role: user.role, plan: user.plan } });
});

app.post("/api/auth/logout", (req, res) => {
  const token = (req.cookies || {}).sid;
  if (token) db.prepare("DELETE FROM sessions WHERE token = ?").run(token);
  res.clearCookie("sid");
  res.json({ ok: true });
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

// =================================================================
// CUSTOMER PORTAL
// =================================================================

app.get("/api/reports", requireAuth, (req, res) => {
  const rows = db.prepare("SELECT id, title, filename, created_at FROM reports WHERE user_id = ? ORDER BY created_at DESC").all(req.user.id);
  res.json({ reports: rows });
});

app.get("/api/reports/:id/download", requireAuth, (req, res) => {
  const report = db
    .prepare("SELECT * FROM reports WHERE id = ? AND user_id = ?")
    .get(Number(req.params.id), req.user.id);
  if (!report) return res.status(404).json({ error: "Report not found" });
  if (!fs.existsSync(report.stored_path)) return res.status(410).json({ error: "Report file missing" });
  res.download(report.stored_path, report.filename);
});

app.put("/api/me", requireAuth, (req, res) => {
  const { name, business } = req.body || {};
  db.prepare("UPDATE users SET name = COALESCE(?, name), business = COALESCE(?, business) WHERE id = ?")
    .run(name ? name.trim() : null, business != null ? business.trim() : null, req.user.id);
  const u = db.prepare("SELECT id, email, name, business, role, plan FROM users WHERE id = ?").get(req.user.id);
  res.json({ ok: true, user: u });
});

app.post("/api/me/password", requireAuth, (req, res) => {
  const { current, next } = req.body || {};
  if (!current || !next) return res.status(400).json({ error: "current and next passwords are required" });
  if (next.length < 8) return res.status(400).json({ error: "New password must be at least 8 characters" });
  if (!verifyPassword(current, req.user.password_hash)) return res.status(401).json({ error: "Current password is incorrect" });
  db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hashPassword(next), req.user.id);
  // invalidate every other session for this account
  const sid = (req.cookies || {}).sid;
  db.prepare("DELETE FROM sessions WHERE user_id = ? AND token != ?").run(req.user.id, sid);
  res.json({ ok: true });
});

// =================================================================
// SCANS (self-serve external assessment)
// =================================================================

// validate a target into a bare hostname (no scheme, path, userinfo, port)
function normalizeTarget(input) {
  let s = String(input || "").trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^https?:\/\//i, "");
  s = s.split(/[/?#]/)[0];              // strip path/query/fragment
  s = s.replace(/@.*$/, "");            // reject userinfo (user:pass@host)
  s = s.replace(/:\d+$/, "");           // strip a trailing port
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(s)) return null;
  if (s === "localhost" || s.endsWith(".local")) return null;
  if (!s.includes(".")) return null;    // must be a domain, not a bare label
  return s;
}

const scanLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 3,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "You've requested too many scans recently. Try again in an hour." },
});

// customer requests a scan of a domain they own (authorization-only)
app.post("/api/scans", requireAuth, scanLimiter, (req, res) => {
  const { target, ownerConfirm } = req.body || {};
  const host = normalizeTarget(target);
  if (!host) return res.status(400).json({ error: "Enter a valid domain or website (e.g. example.com.au)." });
  if (!ownerConfirm) return res.status(400).json({ error: "You must confirm you own or are authorised to test this domain." });

  // one active (pending/running) scan per user at a time
  const active = db.prepare("SELECT id FROM scans WHERE user_id = ? AND status IN ('pending','running')").get(req.user.id);
  if (active) return res.status(409).json({ error: "You already have a scan in progress. Check your scans list." });

  const consent = {
    client_name: req.user.business || req.user.name,
    scope: [host],
    authorization: `Customer self-attested ownership on ${new Date().toISOString().slice(0, 10)} ` +
      `(user id ${req.user.id}, email ${req.user.email}). Non-destructive, outside-in, authorization-only assessment.`,
    include_subdomains: false,
    notes: "Self-serve scan via SentinelID portal.",
  };

  const info = db.prepare("INSERT INTO scans (user_id, target, consent_json, status) VALUES (?, ?, ?, 'pending')")
    .run(req.user.id, host, JSON.stringify(consent));
  res.status(201).json({ ok: true, id: info.lastInsertRowid, target: host, status: "pending" });
});

// customer's own scan history
app.get("/api/scans", requireAuth, (req, res) => {
  const rows = db.prepare("SELECT id, target, status, score, band, created_at, finished_at, error FROM scans WHERE user_id = ? ORDER BY id DESC").all(req.user.id);
  res.json({ scans: rows });
});

app.get("/api/scans/:id", requireAuth, (req, res) => {
  const s = db.prepare("SELECT * FROM scans WHERE id = ? AND user_id = ?").get(Number(req.params.id), req.user.id);
  if (!s) return res.status(404).json({ error: "Scan not found" });
  res.json({ scan: { id: s.id, target: s.target, status: s.status, score: s.score, band: s.band, created_at: s.created_at, finished_at: s.finished_at, error: s.error } });
});

// customer downloads the report for a completed scan
app.get("/api/scans/:id/report", requireAuth, (req, res) => {
  const s = db.prepare("SELECT * FROM scans WHERE id = ? AND user_id = ?").get(Number(req.params.id), req.user.id);
  if (!s) return res.status(404).json({ error: "Scan not found" });
  if (s.status !== "done" || !s.report_path || !fs.existsSync(s.report_path)) return res.status(404).json({ error: "Report not ready" });
  res.download(s.report_path, `sentinelid-${s.target}-report.html`);
});

// owner: full scan queue
app.get("/api/owner/scans", requireAuth, requireOwner, (req, res) => {
  const rows = db.prepare(`
    SELECT s.id, s.target, s.status, s.score, s.band, s.error, s.created_at, s.finished_at,
           u.email, u.name, u.business
    FROM scans s JOIN users u ON u.id = s.user_id
    ORDER BY s.id DESC
  `).all();
  res.json({ scans: rows });
});

app.post("/api/owner/scans/:id/retry", requireAuth, requireOwner, (req, res) => {
  const s = db.prepare("SELECT id FROM scans WHERE id = ?").get(Number(req.params.id));
  if (!s) return res.status(404).json({ error: "Scan not found" });
  db.prepare("UPDATE scans SET status = 'pending', error = NULL, score = NULL, band = NULL, report_path = NULL, started_at = NULL, finished_at = NULL WHERE id = ?").run(Number(req.params.id));
  res.json({ ok: true });
});

// =================================================================
// PUBLIC TEASER API (lead-gen "test your score" — no login, ownership tick on the page)
// =================================================================

// CORS for the static marketing site (GitHub Pages origin) + a local fallback.
// Applies to both the teaser and the lead-capture endpoints.
const TEASER_ORIGIN = process.env.TEASER_ORIGIN || "https://shelton-burg.github.io";
app.use(["/api/teaser", "/api/leads"], (req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", TEASER_ORIGIN);
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Vary", "Origin");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const teaserLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Try again in a little while." },
});

app.get("/api/teaser", teaserLimiter, async (req, res) => {
  const host = normalizeTarget(req.query.domain);
  if (!host) return res.status(400).json({ error: "Enter a valid domain (e.g. example.com.au)." });
  const confirmed = String(req.query.confirmed || "").toLowerCase();
  if (confirmed !== "true" && confirmed !== "1") {
    return res.status(400).json({ error: "Confirmation of ownership is required (add confirmed=true after the visitor ticks the box)." });
  }
  try {
    const result = await runTeaser(host);
    res.json(result);
  } catch (e) {
    res.status(500).json({ error: "Teaser check failed. Please try again." });
  }
});

// =================================================================
// LEAD CAPTURE (score.html posts here; owner is notified by email)
// =================================================================

const leadLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Try again in a little while." },
});

app.post("/api/leads", leadLimiter, express.json(), async (req, res) => {
  const { name, email, domain, teaserScore, teaserBand } = req.body || {};
  const host = normalizeTarget(domain);
  if (!host) return res.status(400).json({ error: "A valid domain is required." });
  const emailClean = typeof email === "string" && email.includes("@") ? email.trim().toLowerCase().slice(0, 200) : null;
  const nameClean = typeof name === "string" ? name.trim().slice(0, 120) : null;
  const score = Number.isFinite(teaserScore) ? Math.round(teaserScore) : null;

  const info = db.prepare("INSERT INTO leads (name, email, domain, teaser_score, teaser_band, source) VALUES (?, ?, ?, ?, ?, ?)")
    .run(nameClean || null, emailClean, host, score, typeof teaserBand === "string" ? teaserBand.slice(0, 20) : null, "score-page");

  // notify the owner (best-effort — never fail the lead capture over email)
  const ownerEmail = process.env.OWNER_EMAIL;
  if (ownerEmail && canSendEmail()) {
    const line = (label, val) => (val ? `<strong>${label}:</strong> ${esc(val)}<br>` : "");
    await sendEmail({
      to: [ownerEmail],
      subject: `🔔 New SentinelID lead — ${host}${score != null ? ` (${score}/100)` : ""}`,
      html: `<p>A new lead ran the free instant check:</p>${line("Name", nameClean)}${line("Email", emailClean)}${line("Domain", host)}${line("Indicative score", score != null ? `${score}/100 ${teaserBand || ""}` : "")}<p>Follow up to convert them to the full $590 assessment.</p>`,
    }).catch(() => {});
  }

  res.status(201).json({ ok: true, id: info.lastInsertRowid });
});

app.get("/api/owner/leads", requireAuth, requireOwner, (req, res) => {
  const rows = db.prepare("SELECT * FROM leads ORDER BY id DESC LIMIT 200").all();
  res.json({ leads: rows });
});

// =================================================================
// INTERNAL WORKER API (token-guarded; the Python scanner service polls these)
// =================================================================

const WORKER_TOKEN = process.env.WORKER_TOKEN || "";
function requireWorker(req, res, next) {
  const tok = req.header("x-worker-token") || (req.query.t && "");
  if (!WORKER_TOKEN || tok !== WORKER_TOKEN) return res.status(401).json({ error: "worker token required" });
  next();
}

// worker pulls the next pending scan and marks it running
app.post("/api/internal/next-scan", requireWorker, (req, res) => {
  const s = db.prepare("SELECT * FROM scans WHERE status = 'pending' ORDER BY id ASC LIMIT 1").get();
  if (!s) return res.json({ scan: null });
  db.prepare("UPDATE scans SET status = 'running', started_at = datetime('now') WHERE id = ?").run(s.id);
  res.json({
    scan: {
      id: s.id,
      user_id: s.user_id,
      target: s.target,
      consent: JSON.parse(s.consent_json),
    },
  });
});

// worker posts the result of a completed (or failed) scan
app.post("/api/internal/scan-result", requireWorker, express.json({ limit: "25mb" }), (req, res) => {
  const { id, status, score, band, reportHtml, error } = req.body || {};
  const s = db.prepare("SELECT * FROM scans WHERE id = ?").get(Number(id));
  if (!s) return res.status(404).json({ error: "Scan not found" });

  if (status === "done") {
    if (!reportHtml) return res.status(400).json({ error: "reportHtml is required for done" });
    const safe = path.basename(`${s.target.replace(/[^a-z0-9.-]/gi, "_")}-${s.id}.html`);
    const storedPath = path.join(reportsDir, safe);
    fs.writeFileSync(storedPath, reportHtml, "utf-8");
    const row = db.prepare("INSERT INTO reports (user_id, title, filename, stored_path) VALUES (?, ?, ?, ?)")
      .run(s.user_id, `Security assessment — ${s.target}`, safe, storedPath);
    db.prepare("UPDATE scans SET status = 'done', score = ?, band = ?, report_path = ?, finished_at = datetime('now'), error = NULL WHERE id = ?")
      .run(score ?? null, band ?? null, storedPath, s.id);
    res.json({ ok: true, reportId: row.lastInsertRowid });
  } else if (status === "failed") {
    db.prepare("UPDATE scans SET status = 'failed', error = ?, finished_at = datetime('now') WHERE id = ?")
      .run(String(error || "scan failed").slice(0, 500), s.id);
    res.json({ ok: true });
  } else {
    res.status(400).json({ error: "status must be 'done' or 'failed'" });
  }
});

// =================================================================
// OWNER CRM (owner-only)
// =================================================================

app.get("/api/owner/customers", requireAuth, requireOwner, (req, res) => {
  const rows = db.prepare(`
    SELECT u.id, u.email, u.name, u.business, u.plan, u.status, u.created_at,
           (SELECT COUNT(*) FROM reports r WHERE r.user_id = u.id) AS report_count
    FROM users u
    WHERE u.role = 'customer'
    ORDER BY u.created_at DESC
  `).all();
  res.json({ customers: rows });
});

app.get("/api/owner/customers/:id", requireAuth, requireOwner, (req, res) => {
  const u = db.prepare("SELECT id, email, name, business, plan, status, created_at FROM users WHERE id = ? AND role = 'customer'").get(Number(req.params.id));
  if (!u) return res.status(404).json({ error: "Customer not found" });
  const reports = db.prepare("SELECT id, title, filename, created_at FROM reports WHERE user_id = ? ORDER BY created_at DESC").all(u.id);
  res.json({ customer: { ...u, reports } });
});

app.put("/api/owner/customers/:id", requireAuth, requireOwner, (req, res) => {
  const { plan, status } = req.body || {};
  const allowedPlans = ["pilot", "590", "990", "2490", "79", "199"];
  const allowedStatus = ["active", "suspended"];
  if (plan && !allowedPlans.includes(plan)) return res.status(400).json({ error: "Invalid plan" });
  if (status && !allowedStatus.includes(status)) return res.status(400).json({ error: "Invalid status" });
  const existing = db.prepare("SELECT id FROM users WHERE id = ? AND role = 'customer'").get(Number(req.params.id));
  if (!existing) return res.status(404).json({ error: "Customer not found" });
  if (plan) db.prepare("UPDATE users SET plan = ? WHERE id = ?").run(plan, Number(req.params.id));
  if (status) db.prepare("UPDATE users SET status = ? WHERE id = ?").run(status, Number(req.params.id));
  res.json({ ok: true });
});

// owner uploads a report for a customer
app.post("/api/owner/customers/:id/reports", requireAuth, requireOwner, express.json({ limit: "25mb" }), (req, res) => {
  const customer = db.prepare("SELECT id FROM users WHERE id = ? AND role = 'customer'").get(Number(req.params.id));
  if (!customer) return res.status(404).json({ error: "Customer not found" });
  const { title, filename, dataBase64 } = req.body || {};
  if (!title || !filename || !dataBase64) return res.status(400).json({ error: "title, filename and dataBase64 are required" });

  const safe = path.basename(filename);
  const storedName = `${Date.now()}-${safe}`;
  const storedPath = path.join(reportsDir, storedName);
  fs.writeFileSync(storedPath, Buffer.from(dataBase64, "base64"));

  const info = db.prepare("INSERT INTO reports (user_id, title, filename, stored_path) VALUES (?, ?, ?, ?)")
    .run(Number(req.params.id), title.trim(), safe, storedPath);
  res.json({ ok: true, id: info.lastInsertRowid });
});

// =================================================================
// NEWSLETTER
// =================================================================

app.post("/api/newsletter/subscribe", (req, res) => {
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ error: "email is required" });
  const clean = email.toLowerCase().trim();
  const existing = db.prepare("SELECT id, confirmed FROM subscribers WHERE email = ?").get(clean);
  if (existing) {
    if (existing.confirmed) return res.json({ ok: true, already: "confirmed" });
    res.json({ ok: true, already: "pending" });
    // re-send confirm if pending
    const row = db.prepare("SELECT * FROM subscribers WHERE email = ?").get(clean);
    sendEmail({
      to: clean,
      subject: "Confirm your SentinelID subscription",
      html: `<p>Click to confirm: <a href="${BASE_URL}/api/newsletter/confirm?t=${row.confirm_token}">Confirm subscription</a></p>`,
    });
    return;
  }
  const confirm_token = crypto.randomBytes(24).toString("hex");
  const unsubscribe_token = crypto.randomBytes(24).toString("hex");
  db.prepare("INSERT INTO subscribers (email, confirm_token, unsubscribe_token, source) VALUES (?, ?, ?, 'website')")
    .run(clean, confirm_token, unsubscribe_token);
  sendEmail({
    to: clean,
    subject: "Confirm your SentinelID subscription",
    html: `<p>Thanks for subscribing to SentinelID security updates.</p><p><a href="${BASE_URL}/api/newsletter/confirm?t=${confirm_token}">Click here to confirm your subscription</a></p>`,
  });
  res.json({ ok: true, pending: true });
});

app.get("/api/newsletter/confirm", (req, res) => {
  const { t } = req.query;
  const row = db.prepare("SELECT id FROM subscribers WHERE confirm_token = ?").get(t);
  if (!row) return res.status(400).send("Invalid or expired confirmation link.");
  db.prepare("UPDATE subscribers SET confirmed = 1 WHERE id = ?").run(row.id);
  res.send("<h2>Subscription confirmed.</h2><p>You're now on the SentinelID list. You can unsubscribe at any time.</p>");
});

app.get("/api/newsletter/unsubscribe", (req, res) => {
  const { t } = req.query;
  const row = db.prepare("SELECT id FROM subscribers WHERE unsubscribe_token = ?").get(t);
  if (row) db.prepare("DELETE FROM subscribers WHERE id = ?").run(row.id);
  res.send("<h2>Unsubscribed.</h2><p>You've been removed from the SentinelID list.</p>");
});

// owner: subscriber list + newsletter compose/send
app.get("/api/owner/subscribers", requireAuth, requireOwner, (req, res) => {
  const rows = db.prepare("SELECT id, email, confirmed, source, created_at FROM subscribers ORDER BY created_at DESC").all();
  res.json({ subscribers: rows, total: rows.length, confirmed: rows.filter(r => r.confirmed).length });
});

app.post("/api/owner/newsletter", requireAuth, requireOwner, async (req, res) => {
  const { subject, bodyHtml } = req.body || {};
  if (!subject || !bodyHtml) return res.status(400).json({ error: "subject and bodyHtml are required" });

  const subs = db.prepare("SELECT email, unsubscribe_token FROM subscribers WHERE confirmed = 1").all();
  if (subs.length === 0) return res.json({ ok: true, sent: 0, note: "No confirmed subscribers" });

  const info = db.prepare("INSERT INTO newsletters (subject, body_html) VALUES (?, ?)").run(subject, bodyHtml);
  let sent = 0;
  let failed = 0;
  for (const s of subs) {
    const footer = `<p style="margin-top:20px;font-size:12px;color:#888"><a href="${BASE_URL}/api/newsletter/unsubscribe?t=${s.unsubscribe_token}">Unsubscribe</a></p>`;
    const r = await sendEmail({ to: s.email, subject, html: bodyHtml + footer });
    if (r.ok) sent++; else { failed++; console.error("newsletter send fail", s.email, r.error); }
  }
  db.prepare("UPDATE newsletters SET sent_at = datetime('now') WHERE id = ?").run(info.lastInsertRowid);
  res.json({ ok: true, id: info.lastInsertRowid, sent, failed });
});

app.get("/api/owner/newsletters", requireAuth, requireOwner, (req, res) => {
  const rows = db.prepare("SELECT id, subject, sent_at, created_at FROM newsletters ORDER BY created_at DESC").all();
  res.json({ newsletters: rows });
});

// =================================================================
// health
// =================================================================
app.get("/healthz", (req, res) => res.json({ ok: true, db: db.prepare("SELECT 1 AS x").get().x === 1, email: canSendEmail() }));

// boot-time owner seed (env-gated; runs once per deploy if owner absent)
if (process.env.OWNER_EMAIL && process.env.OWNER_PASSWORD) {
  const existing = db.prepare("SELECT id, role FROM users WHERE email = ?").get(process.env.OWNER_EMAIL.toLowerCase());
  if (!existing) {
    db.prepare("INSERT INTO users (email, name, business, password_hash, role, plan) VALUES (?, ?, ?, ?, 'owner', 'pilot')")
      .run(process.env.OWNER_EMAIL.toLowerCase(), "Owner", "SentinelID", hashPassword(process.env.OWNER_PASSWORD));
    console.log(`[seed] created owner ${process.env.OWNER_EMAIL}`);
  } else if (existing.role !== "owner") {
    db.prepare("UPDATE users SET role = 'owner' WHERE id = ?").run(existing.id);
    console.log(`[seed] promoted ${process.env.OWNER_EMAIL} to owner`);
  }
}

// =================================================================
// HTML pages (plain, no build step)
// =================================================================

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

app.get("/", (req, res) => {
  const u = userFromToken((req.cookies || {}).sid);
  if (!u) return res.redirect("/login");
  if (u.role === "owner") return res.redirect("/admin");
  res.redirect("/portal");
});

app.get("/login", (req, res) => {
  res.send(PAGE("Sign in", `
    <div class="card" style="max-width:420px;margin:40px auto">
      <h1>Sign in</h1>
      <p class="muted" style="margin-bottom:18px">Access your SentinelID portal.</p>
      <div id="err"></div>
      <form id="f">
        <input name="email" type="email" placeholder="Email" required>
        <input name="password" type="password" placeholder="Password" required>
        <button class="btn btn-primary" style="width:100%">Sign in</button>
      </form>
      <p class="muted" style="margin-top:14px">No account? <a href="/signup">Create one</a></p>
    </div>
  `, { script: `document.getElementById('f').onsubmit=async e=>{e.preventDefault();const d=new FormData(e.target);const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:d.get('email'),password:d.get('password')})});const j=await r.json();if(j.ok)location.href='/';else document.getElementById('err').innerHTML='<div class="alert alert-err">'+j.error+'</div>';};` }));
});

app.get("/signup", (req, res) => {
  res.send(PAGE("Create account", `
    <div class="card" style="max-width:420px;margin:40px auto">
      <h1>Create your account</h1>
      <p class="muted" style="margin-bottom:18px">Set up your SentinelID portal.</p>
      <div id="err"></div>
      <form id="f">
        <input name="name" placeholder="Your name" required>
        <input name="business" placeholder="Business name">
        <input name="email" type="email" placeholder="Email" required>
        <input name="password" type="password" placeholder="Password (min 8 chars)" minlength="8" required>
        <button class="btn btn-primary" style="width:100%">Create account</button>
      </form>
      <p class="muted" style="margin-top:14px">Already have an account? <a href="/login">Sign in</a></p>
    </div>
  `, { script: `document.getElementById('f').onsubmit=async e=>{e.preventDefault();const d=new FormData(e.target);const r=await fetch('/api/auth/signup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:d.get('name'),business:d.get('business'),email:d.get('email'),password:d.get('password')})});const j=await r.json();if(j.ok)location.href='/portal';else document.getElementById('err').innerHTML='<div class="alert alert-err">'+j.error+'</div>';};` }));
});

app.get("/portal", (req, res) => {
  const u = userFromToken((req.cookies || {}).sid);
  if (!u) return res.redirect("/login");
  if (u.role === "owner") return res.redirect("/admin");
  const reports = db.prepare("SELECT id, title, filename, created_at FROM reports WHERE user_id = ? ORDER BY created_at DESC").all(u.id);
  const reportRows = reports.map(r => `<tr><td>${esc(r.title)}</td><td class="small">${esc(r.created_at)}</td><td><a href="/api/reports/${r.id}/download" class="btn btn-ghost">Download</a></td></tr>`).join("") || `<tr><td colspan="3" class="muted">No reports yet.</td></tr>`;
  res.send(PAGE("Your portal", `
    <h1>Welcome, ${esc(u.name)}</h1>
    <p class="muted" style="margin-bottom:22px">${esc(u.business || "Your business")} · Plan: <span class="badge badge-pilot">${esc(u.plan)}</span></p>
    <div class="card">
      <h2>New scan</h2>
      <p class="muted" style="margin-bottom:10px">Request a non-destructive external security assessment of a website you own. Scans are outside-in — no logins, no credentials.</p>
      <form id="ns">
        <div class="row">
          <input name="target" placeholder="Domain (e.g. example.com.au)" class="grow" required>
          <button class="btn btn-primary">Start scan</button>
        </div>
        <label class="muted" style="display:block;margin-top:10px;font-size:13px">
          <input type="checkbox" name="ownerConfirm" value="1" required style="width:auto">
          I confirm I own, control, or hold written authority for this domain.
        </label>
      </form>
      <div id="nsmsg"></div>
    </div>
    <div class="card">
      <h2>Your scans</h2>
      <table><thead><tr><th>Target</th><th>Status</th><th>Score</th><th>Date</th><th></th></tr></thead><tbody id="scanRows"><tr><td colspan="5" class="muted">Loading…</td></tr></tbody></table>
    </div>
    <div class="card">
      <h2>Your reports</h2>
      <table><thead><tr><th>Title</th><th>Date</th><th></th></tr></thead><tbody>${reportRows}</tbody></table>
    </div>
    <div class="card">
      <h2>Profile</h2>
      <form id="pf">
        <input name="name" value="${esc(u.name)}" placeholder="Name">
        <input name="business" value="${esc(u.business)}" placeholder="Business name">
        <button class="btn btn-primary">Save profile</button>
      </form>
      <p class="muted" style="margin-top:8px">${esc(u.email)}</p>
    </div>
    <div class="card">
      <h2>Change password</h2>
      <form id="pw">
        <input name="current" type="password" placeholder="Current password" required>
        <input name="next" type="password" placeholder="New password (min 8 chars)" minlength="8" required>
        <button class="btn btn-primary">Change password</button>
      </form>
      <div id="pwmsg"></div>
    </div>
    <a class="btn btn-ghost" href="/api/auth/logout">Sign out</a>
  `, { loggedIn: true, script: scanScript + `document.getElementById('pf').onsubmit=async e=>{e.preventDefault();const d=new FormData(e.target);await fetch('/api/me',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:d.get('name'),business:d.get('business')})});location.reload();};
document.getElementById('pw').onsubmit=async e=>{e.preventDefault();const d=new FormData(e.target);const r=await fetch('/api/me/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({current:d.get('current'),next:d.get('next')})});const j=await r.json();document.getElementById('pwmsg').innerHTML='<div class="alert '+(j.ok?'alert-ok':'alert-err')+'">'+(j.ok?'Password changed.':'Error: '+j.error)+'</div>';if(j.ok)e.target.reset();};` }));
});

app.get("/admin", (req, res) => {
  const u = userFromToken((req.cookies || {}).sid);
  if (!u) return res.redirect("/login");
  if (u.role !== "owner") return res.redirect("/portal");
  const customers = db.prepare(`SELECT u.id, u.email, u.name, u.business, u.plan, u.status, u.created_at, (SELECT COUNT(*) FROM reports r WHERE r.user_id=u.id) report_count FROM users u WHERE u.role='customer' ORDER BY u.created_at DESC`).all();
  const subs = db.prepare("SELECT COUNT(*) c, SUM(confirmed) cf FROM subscribers").get();
  const custRows = customers.map(c => `<tr>
    <td>${esc(c.name)}${c.business ? `<div class="small muted">${esc(c.business)}</div>` : ""}</td>
    <td class="small">${esc(c.email)}</td>
    <td><span class="badge badge-pilot">${esc(c.plan)}</span></td>
    <td><span class="badge badge-${c.status === "active" ? "active" : "suspended"}">${esc(c.status)}</span></td>
    <td class="small">${esc((c.created_at||"").slice(0,10))}</td>
    <td>${c.report_count}</td>
  </tr>`).join("") || `<tr><td colspan="6" class="muted">No customers yet.</td></tr>`;
  const scanRows = db.prepare(`SELECT s.id, s.target, s.status, s.score, s.band, s.error, s.created_at, u.email FROM scans s JOIN users u ON u.id = s.user_id ORDER BY s.id DESC LIMIT 40`).all();
  const scanQueueRows = scanRows.map(s => {
    const badge = s.status === "done" ? "active" : s.status === "running" ? "pilot" : s.status === "failed" ? "suspended" : "pilot";
    const score = s.status === "done" && s.score != null ? `${s.score} / ${s.band}` : (s.error ? `<div class="small muted">${esc(s.error)}</div>` : "—");
    return `<tr>
      <td>${esc(s.target)}<div class="small muted">${esc(s.email)}</div></td>
      <td><span class="badge badge-${badge}">${esc(s.status)}</span></td>
      <td>${score}</td>
      <td class="small">${esc((s.created_at||"").slice(0,10))}</td>
    </tr>`;
  }).join("") || `<tr><td colspan="4" class="muted">No scans yet.</td></tr>`;
  const leads = db.prepare("SELECT * FROM leads ORDER BY id DESC LIMIT 100").all();
  const leadRows = leads.map(l => `<tr>
      <td>${esc(l.domain)}${l.teaser_score != null ? ` <span class="badge badge-pilot">${l.teaser_score}/100 ${esc(l.teaser_band||"")}</span>` : ""}</td>
      <td>${esc(l.name || "—")}</td>
      <td>${l.email ? `<a href="mailto:${esc(l.email)}">${esc(l.email)}</a>` : "—"}</td>
      <td class="small">${esc((l.created_at||"").slice(0,16))}</td>
    </tr>`).join("") || `<tr><td colspan="4" class="muted">No leads yet.</td></tr>`;
  res.send(PAGE("Admin — customers", `
    <h1>Customers</h1>
    <p class="muted" style="margin-bottom:22px">${customers.length} customer(s) · ${subs.c || 0} subscriber(s) (${subs.cf || 0} confirmed) · ${leads.length} lead(s)</p>
    <div class="card">
      <h2>Leads (free instant check)</h2>
      <table><thead><tr><th>Domain</th><th>Name</th><th>Email</th><th>Captured</th></tr></thead><tbody>${leadRows}</tbody></table>
    </div>
    <div class="card">
      <table><thead><tr><th>Name</th><th>Email</th><th>Plan</th><th>Status</th><th>Joined</th><th>Reports</th></tr></thead><tbody>${custRows}</tbody></table>
    </div>
    <div class="card">
      <h2>Scans queue</h2>
      <table><thead><tr><th>Target</th><th>Status</th><th>Score</th><th>Requested</th></tr></thead><tbody>${scanQueueRows}</tbody></table>
    </div>
    <div class="card">
      <h2>Upload a report</h2>
      <form id="up">
        <div class="row">
          <input name="custId" placeholder="Customer ID" required style="max-width:160px">
          <input name="title" placeholder="Report title" class="grow" required>
        </div>
        <input name="file" type="file" required>
        <button class="btn btn-primary">Upload</button>
      </form>
      <div id="upmsg"></div>
    </div>
    <div class="card">
      <h2>Send a newsletter</h2>
      <form id="nl">
        <input name="subject" placeholder="Subject" required>
        <textarea name="body" rows="6" placeholder="HTML body"></textarea>
        <button class="btn btn-primary">Send to ${subs.cf || 0} confirmed subscriber(s)</button>
      </form>
      <div id="nlmsg"></div>
    </div>
    <div class="card">
      <h2>Change your password</h2>
      <form id="pw">
        <input name="current" type="password" placeholder="Current password" required>
        <input name="next" type="password" placeholder="New password (min 8 chars)" minlength="8" required>
        <button class="btn btn-primary">Change password</button>
      </form>
      <div id="pwmsg"></div>
    </div>
    <a class="btn btn-ghost" href="/api/auth/logout">Sign out</a>
  `, { topRight: `<a class="btn btn-ghost" href="/api/auth/logout">Sign out (${esc(u.email)})</a>`, script: `
document.getElementById('up').onsubmit=async e=>{e.preventDefault();const d=new FormData(e.target);const f=d.get('file');const b64=await new Promise(r=>{const rd=new FileReader();rd.onload=()=>r(rd.result.split(',')[1]);rd.readAsDataURL(f)});const r=await fetch('/api/owner/customers/'+d.get('custId')+'/reports',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:d.get('title'),filename:f.name,dataBase64:b64})});const j=await r.json();document.getElementById('upmsg').innerHTML='<div class="alert '+(j.ok?'alert-ok':'alert-err')+'">'+(j.ok?'Uploaded.':'Error: '+j.error)+'</div>';if(j.ok)setTimeout(()=>location.reload(),800);};
document.getElementById('nl').onsubmit=async e=>{e.preventDefault();const d=new FormData(e.target);const r=await fetch('/api/owner/newsletter',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({subject:d.get('subject'),bodyHtml:d.get('body')})});const j=await r.json();document.getElementById('nlmsg').innerHTML='<div class="alert '+(j.ok?'alert-ok':'alert-err')+'">'+(j.ok?'Sent to '+j.sent+' subscriber(s)'+(j.failed?', '+j.failed+' failed':'')+'.':'Error: '+j.error)+'</div>';};
document.getElementById('pw').onsubmit=async e=>{e.preventDefault();const d=new FormData(e.target);const r=await fetch('/api/me/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({current:d.get('current'),next:d.get('next')})});const j=await r.json();document.getElementById('pwmsg').innerHTML='<div class="alert '+(j.ok?'alert-ok':'alert-err')+'">'+(j.ok?'Password changed.':'Error: '+j.error)+'</div>';if(j.ok)e.target.reset();};
` }));
});

app.get("*", (req, res) => res.status(404).send(PAGE("Not found", `<div class="card"><h1>Not found</h1><p class="muted">That page doesn't exist. <a href="/">Go home</a></p></div>`)));

app.listen(PORT, () => {
  console.log(`SentinelID app listening on :${PORT}`);
});
