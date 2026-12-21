// Smoke test for the SentinelID app — run against a live instance (local or Render).
// Usage: node test/smoke.mjs <BASE_URL>
const BASE = process.argv[2] || "http://localhost:4191";
let pass = 0, fail = 0;
const ok = (name, cond, extra = "") => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name} ${extra}`); } };

const uniq = Date.now();
const email = `smoke-${uniq}@test.dev`;
const j = (r) => r.json();

// 1. health
let r = await fetch(`${BASE}/healthz`); let d = await j(r);
ok("healthz returns ok", d.ok === true && d.db === true);

// 2. signup
r = await fetch(`${BASE}/api/auth/signup`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password: "password123", name: "Smoke Test", business: "Smoke Co" }) });
d = await j(r);
ok("signup ok", d.ok === true, JSON.stringify(d));
const cookie = r.headers.get("set-cookie")?.split(";")[0] || "";

// 3. me (no hash leak)
r = await fetch(`${BASE}/api/me`, { headers: { cookie } });
d = await j(r);
ok("me returns user", d.user?.email === email);
ok("no password_hash leaked", !JSON.stringify(d).includes("password_hash"));

// 4. duplicate signup rejected
r = await fetch(`${BASE}/api/auth/signup`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password: "password123", name: "X" }) });
ok("duplicate signup 409", r.status === 409);

// 5. weak password rejected
r = await fetch(`${BASE}/api/auth/signup`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: `weak-${uniq}@test.dev`, password: "short", name: "X" }) });
ok("weak password rejected", r.status === 400);

// 6. reports list empty
r = await fetch(`${BASE}/api/reports`, { headers: { cookie } });
d = await j(r);
ok("reports list empty", Array.isArray(d.reports) && d.reports.length === 0);

// 7. newsletter subscribe
r = await fetch(`${BASE}/api/newsletter/subscribe`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: `sub-${uniq}@test.dev` }) });
d = await j(r);
ok("newsletter subscribe ok", d.ok === true && d.pending === true);

// 8. admin blocked for customer
r = await fetch(`${BASE}/api/owner/customers`, { headers: { cookie } });
ok("customer blocked from admin API (403)", r.status === 403);

// 9. request a scan with ownership attestation
r = await fetch(`${BASE}/api/scans`, { method: "POST", headers: { "Content-Type": "application/json", cookie }, body: JSON.stringify({ target: "example.org", ownerConfirm: true }) });
d = await j(r);
ok("scan request ok", d.ok === true && d.status === "pending", JSON.stringify(d));

// 10. scan without ownership attestation rejected (400, or 429 if rate-limited)
r = await fetch(`${BASE}/api/scans`, { method: "POST", headers: { "Content-Type": "application/json", cookie }, body: JSON.stringify({ target: "example.org" }) });
ok("scan without ownerConfirm rejected", [400, 429].includes(r.status), `status ${r.status}`);

// 11. invalid target rejected (400, or 429 if rate-limited)
r = await fetch(`${BASE}/api/scans`, { method: "POST", headers: { "Content-Type": "application/json", cookie }, body: JSON.stringify({ target: "not a valid domain !!!", ownerConfirm: true }) });
ok("invalid target rejected", [400, 429].includes(r.status), `status ${r.status}`);

// 12. internal worker API requires token
r = await fetch(`${BASE}/api/internal/next-scan`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) });
ok("worker API rejected without token (401)", r.status === 401);

// 13. public teaser requires ownership confirmation
r = await fetch(`${BASE}/api/teaser?domain=example.com`);
ok("teaser without confirmed rejected (400)", r.status === 400);

// 14. public teaser returns an indicative score (200/429-tolerated: rate-limited per IP)
r = await fetch(`${BASE}/api/teaser?domain=example.com&confirmed=true`);
if (r.status === 200) {
  const td = await j(r);
  ok("teaser returns indicative score", typeof td.score === "number" && td.indicative === true && Array.isArray(td.findings), JSON.stringify(td).slice(0, 120));
} else {
  ok("teaser rate-limited (429 tolerated)", r.status === 429, `status ${r.status}`);
}

// 15. lead capture stores a lead
r = await fetch(`${BASE}/api/leads`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "Smoke Test", email: "smoke@test.dev", domain: "smoketest.example", teaserScore: 50, teaserBand: "At risk" }) });
d = await j(r);
ok("lead capture stores a lead", d.ok === true && !!d.id, JSON.stringify(d));

// 16. lead capture rejects a missing/invalid domain
r = await fetch(`${BASE}/api/leads`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "x@y.z" }) });
ok("lead without domain rejected (400)", r.status === 400);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
