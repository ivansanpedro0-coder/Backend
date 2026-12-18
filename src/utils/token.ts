import crypto from "crypto";
import jwt from "jsonwebtoken";
import { JWT_EXPIRES_HOURS, JWT_SECRET } from "../config/auth";

// A short fingerprint of the user's current password hash.
// It is stored inside the login token. If the password changes, the fingerprint
// changes too, so every old login token stops working automatically.
// (It is an HMAC, so the real hash can never be recovered from it.)
export const passwordFingerprint = (hash: string): string =>
  crypto.createHmac("sha256", JWT_SECRET).update(hash).digest("hex").slice(0, 32);

export const signToken = (userId: string, hash: string): string =>
  jwt.sign({ pv: passwordFingerprint(hash) }, JWT_SECRET, {
    subject: userId,
    algorithm: "HS256",
    expiresIn: `${JWT_EXPIRES_HOURS}h`,
  });
