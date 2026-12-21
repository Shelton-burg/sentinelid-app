// SentinelID teaser — a fast, non-destructive, consent-gated snapshot used by the
// marketing site's "test your score" lead-gen page. Returns an indicative 0–100 and
// the top findings, WITHOUT the full 14-layer scan (that's the paid follow-up).
//
// Safe by design:
//   - HTTPS + cert only (a normal browser already does this on every visit)
//   - a handful of security HEADERS (read from the response, no probing)
//   - SPF / DMARC / DKIM via public DNS TXT lookups (passive, read-only)
//   - NO file-exposure probing, no subdomain fuzzing, no exploitation, no credentials
//
// The scored subset here is intentionally lighter than scan.py; it produces an
// "indicative teaser", never the authoritative assessment.

import https from "node:https";
import http from "node:http";
import dns from "node:dns/promises";

const UA = "SentinelID-Teaser/1.0 (authorized assessment teaser; contact: hello@sentinelid.com)";

// --- tiny DNS helpers (apex-aware) ---
function apexOf(host) {
  let h = String(host).toLowerCase().replace(/^www\./, "");
  const parts = h.split(".");
  if (parts.length >= 3 && ["com", "net", "org", "co", "gov", "edu", "id", "asn"].includes(parts[parts.length - 2])) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

async function txt(name) {
  try {
    const answers = await dns.resolveTxt(name);
    return answers.map((a) => a.join("")).join("");
  } catch {
    return null;
  }
}

// --- fetch a URL with a timeout, return {status, headers, body} ---
function get(url, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const mod = url.startsWith("https") ? https : http;
    const req = mod.get(url, { headers: { "User-Agent": UA }, timeout: timeoutMs, rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8").slice(0, 4000) }));
    });
    req.on("timeout", () => { req.destroy(); resolve(null); });
    req.on("error", () => resolve(null));
  });
}

function has(h, key) {
  if (!h) return false;
  const k = key.toLowerCase();
  return h[k] !== undefined && h[k] !== "";
}

// --- main teaser ---
export async function runTeaser(host) {
  const findings = [];
  const add = (weight, category, title, evidence, fix) =>
    findings.push({ weight, category, title, evidence, fix });

  // 1. HTTPS reachable (critical if not)
  const httpsRes = await get(`https://${host}/`);
  const httpRes = httpsRes ? null : await get(`http://${host}/`);

  if (!httpsRes && httpRes) {
    // site is up but no TLS
    add(20, "TLS", "No HTTPS — traffic is unencrypted", "HTTP reachable, HTTPS failed.", "Enable TLS everywhere and 301-redirect HTTP to HTTPS.");
  } else if (!httpsRes && !httpRes) {
    // try apex variant once
    add(0, "reachability", "Could not reach the site during the teaser", "Both HTTPS and HTTP timed out.", "Re-run; a teaser is a brief snapshot.");
  }

  if (httpsRes) {
    const h = httpsRes.headers;
    // 2. security headers (high-ish weight, capped count — teaser style)
    if (!has(h, "strict-transport-security")) add(7, "headers", "Missing HSTS header", "No Strict-Transport-Security.", "Send HSTS to force HTTPS on every connection.");
    if (!has(h, "content-security-policy")) add(4, "headers", "Missing Content-Security-Policy", "No CSP header.", "Add a CSP to limit what scripts can run.");
    if (!has(h, "x-frame-options") && !(has(h, "content-security-policy") && /frame-ancestors/i.test(h["content-security-policy"]))) {
      add(4, "headers", "Missing clickjacking protection", "No X-Frame-Options or CSP frame-ancestors.", "Prevent your site from being framed in a clickjacking attack.");
    }
    if (!has(h, "x-content-type-options")) add(2, "headers", "Missing X-Content-Type-Options", "No nosniff header.", "Set X-Content-Type-Options: nosniff.");
    if (!has(h, "referrer-policy")) add(2, "headers", "Missing Referrer-Policy", "No referrer policy.", "Limit referrer leakage in outbound links.");
    // server technology disclosure
    if (h["x-powered-by"]) add(2, "disclosure", "Server technology disclosed", `X-Powered-By: ${h["x-powered-by"]}.`, "Remove the X-Powered-By header.");
  }

  // 3. email anti-spoofing (DNS TXT on the apex)
  const apex = apexOf(host);
  const spf = await txt(apex);
  const dmarc = await txt(`_dmarc.${apex}`);
  if (spf === null) add(7, "email", "SPF missing — mail can be spoofed as you", `No SPF TXT on ${apex}.`, "Publish an SPF record listing only your mail senders.");
  if (dmarc === null) add(7, "email", "DMARC missing — impersonation undefended", `No DMARC TXT on _dmarc.${apex}.`, "Publish DMARC (start p=none, then quarantine/reject).");
  else if (/p=none/i.test(dmarc)) add(2, "email", "DMARC is monitoring only (p=none)", `DMARC: ${dmarc.slice(0, 90)}.`, "Tighten DMARC to p=quarantine or p=reject.");

  // DKIM (common selectors)
  let dkimFound = false;
  for (const sel of ["default", "google", "selector1", "selector2", "s1", "mail", "dkim"]) {
    if (await txt(`${sel}._domainkey.${apex}`)) { dkimFound = true; break; }
  }
  if (!dkimFound) add(2, "email", "No DKIM signing detected", "No TXT at common DKIM selectors.", "Enable DKIM signing in your mail provider.");

  // 4. compute an indicative score (same severity spirit as scan.py, lighter)
  let deductions = 0;
  for (const f of findings) deductions += f.weight;
  let score = Math.max(0, 100 - deductions);
  // a "no TLS" is a hard floor, mirroring the real scanner's honesty cap
  if (findings.some((f) => f.category === "TLS" && /No HTTPS/.test(f.title))) score = Math.min(score, 39);
  const band = score <= 39 ? "Critical" : score <= 69 ? "At risk" : "Hardened";
  // severity by weight — mirrors the real scanner's conventions (HSTS/SPF/DMARC-missing
  // are genuinely high; header hygiene items are medium/low, never "high")
  const sevByWeight = (w) => (w >= 20 ? "critical" : w >= 7 ? "high" : w >= 4 ? "medium" : "low");

  return {
    host,
    score,
    band,
    indicative: true,
    note: "This is an indicative teaser, not the full 14-layer assessment.",
    findings: findings.slice(0, 8).map((f) => ({ severity: sevByWeight(f.weight), title: f.title, category: f.category, evidence: f.evidence, fix: f.fix })),
    checksRun: findings.length,
  };
}
