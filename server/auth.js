import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import db from "./db.js";

const JWT_SECRET = process.env.JWT_SECRET || "dev-only-secret-change-me";

export function hashPassword(plain) {
  return bcrypt.hashSync(plain, 12);
}
export function verifyPassword(plain, hash) {
  return bcrypt.compareSync(plain, hash);
}

export function issueSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  db.prepare("DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?").run(
    userId,
    new Date().toISOString()
  );
  db.prepare("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)").run(
    token,
    userId,
    expiresAt
  );
  return { token, expiresAt };
}

export function userFromToken(token) {
  if (!token) return null;
  const row = db
    .prepare("SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires_at > ?")
    .get(token, new Date().toISOString());
  if (!row) return null;
  return row;
}

// never expose the password hash to clients
export function publicUser(u) {
  return {
    id: u.id,
    email: u.email,
    name: u.name,
    business: u.business,
    role: u.role,
    plan: u.plan,
    status: u.status,
    created_at: u.created_at,
  };
}

export function requireAuth(req, res, next) {
  const token = (req.cookies || {}).sid;
  const user = userFromToken(token);
  if (!user) return res.status(401).json({ error: "Not authenticated" });
  req.user = user;
  next();
}

export function requireOwner(req, res, next) {
  if (req.user?.role !== "owner") return res.status(403).json({ error: "Owner access required" });
  next();
}

export { JWT_SECRET };
