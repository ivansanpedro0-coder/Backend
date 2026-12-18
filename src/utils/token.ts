import crypto from "crypto";
import jwt from "jsonwebtoken";
import { JWT_EXPIRES_HOURS, JWT_SECRET } from "../config/auth";

export const passwordFingerprint = (hash: string): string =>
  crypto
    .createHmac("sha256", JWT_SECRET)
    .update(hash)
    .digest("hex")
    .slice(0, 32);

export const signToken = (
  userId: string,
  hash: string,
  sessionId: string
): string =>
  jwt.sign(
    {
      pv: passwordFingerprint(hash),
      sid: sessionId,
    },
    JWT_SECRET,
    {
      subject: userId,
      algorithm: "HS256",
      expiresIn: `${JWT_EXPIRES_HOURS}h`,
    }
  );