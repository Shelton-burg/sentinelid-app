import { Resend } from "resend";

let resend = null;
if (process.env.RESEND_API_KEY) {
  resend = new Resend(process.env.RESEND_API_KEY);
}

export function canSendEmail() {
  return !!resend;
}

export async function sendEmail({ to, subject, html, from }) {
  if (!resend) {
    // no key — log to disk, never silently drop in silence
    console.log(`[EMAIL-DRY] to=${to} subject="${subject}"`);
    return { dry: true, ok: true };
  }
  // Must be a domain verified in the Resend account. sentinelid.com is NOT
  // verified yet — sending from hello@sentinelid.com would bounce, so default
  // to the verified tradedesk.now domain until the real inbox/domain exists.
  const fromAddr = from || process.env.FROM_EMAIL || "SentinelID <no-reply@tradedesk.now>";
  const { data, error } = await resend.emails.send({ from: fromAddr, to, subject, html });
  if (error) return { ok: false, error: error.message };
  return { ok: true, id: data?.id };
}
