import dotenv from "dotenv";

// Make sure the .env file is loaded before we read any variables.
dotenv.config();

const secret = process.env.JWT_SECRET;

// Fail loudly at startup if the secret is missing or weak.
// Never run an auth system with a guessable secret.
if (!secret || secret.length < 32) {
  throw new Error(
    "JWT_SECRET is missing or too short (minimum 32 characters). Check your .env file."
  );
}

export const JWT_SECRET: string = secret;

// How long a login lasts (in hours). After this the user must log in again.
export const JWT_EXPIRES_HOURS: number = Number(process.env.JWT_EXPIRES_HOURS) || 8;

// The one website allowed to talk to this API (your React app).
export const FRONTEND_ORIGIN: string = process.env.CORS_ORIGIN || "http://localhost:5173";

export const IS_PRODUCTION: boolean = process.env.NODE_ENV === "production";

export const COOKIE_NAME = "auth_token";

// HttpOnly  -> JavaScript in the browser can NOT read this cookie (blocks token theft via XSS).
// SameSite  -> the browser will not send it on cross-site requests (blocks CSRF).
// Secure    -> only sent over HTTPS (turned on automatically when NODE_ENV=production).
export const cookieOptions = {
  httpOnly: true,
  secure: IS_PRODUCTION,
  sameSite: "lax" as const,
  path: "/",
};
