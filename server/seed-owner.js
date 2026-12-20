// Seed the owner account. Run: node server/seed-owner.js <email> <password>
import db from "./db.js";
import { hashPassword } from "./auth.js";

const [email, password] = process.argv.slice(2);
if (!email || !password) {
  console.error("usage: node server/seed-owner.js <email> <password>");
  process.exit(1);
}
if (password.length < 8) {
  console.error("password must be >= 8 chars");
  process.exit(1);
}

const existing = db.prepare("SELECT id, role FROM users WHERE email = ?").get(email.toLowerCase());
if (existing) {
  db.prepare("UPDATE users SET role = 'owner' WHERE id = ?").run(existing.id);
  console.log(`Upgraded existing user ${email} to owner`);
} else {
  db.prepare("INSERT INTO users (email, name, business, password_hash, role, plan) VALUES (?, ?, ?, ?, 'owner', 'pilot')")
    .run(email.toLowerCase(), "Owner", "SentinelID", hashPassword(password));
  console.log(`Created owner ${email}`);
}
