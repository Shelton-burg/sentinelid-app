import { Resend } from "resend";

let resend = null;
if (process.env.RESEND_API_KEY) {
  resend = new Resend(process.env.RESEND_API_KEY);
}

export function canSendEmail() {
  return !!resend;
}

export async function sendEmail({ to, subject, html, from = "SentinelID <hello@sentinelid.com>" }) {
  if (!resend) {
    // no key — log to disk, never silently drop in silence
    console.log(`[EMAIL-DRY] to=${to} subject="${subject}"`);
    return { dry: true, ok: true };
  }
  const { data, error } = await resend.emails.send({ from, to, subject, html });
  if (error) return { ok: false, error: error.message };
  return { ok: true, id: data?.id };
}
