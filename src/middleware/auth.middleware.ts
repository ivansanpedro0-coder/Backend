import { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { COOKIE_NAME, cookieOptions, FRONTEND_ORIGIN, JWT_SECRET } from "../config/auth";
import { pool } from "../config/database";
import { SafeUser, UserRow } from "../types/user.types";
import { passwordFingerprint } from "../utils/token";
import { HttpError } from "./error.middleware";

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Small helper so controllers can read the logged-in user in a typed way.
export const getAuthUser = (res: Response): SafeUser => res.locals.user as SafeUser;

// Runs BEFORE protected routes. It:
//  1. reads the login cookie,
//  2. checks the token signature and expiry,
//  3. loads the user from the database (so deleted users / changed roles / changed
//     passwords take effect immediately),
//  4. stores the user in res.locals.user.
export const requireAuth = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const token = req.cookies?.[COOKIE_NAME];
  if (typeof token !== "string" || token.length === 0) {
    throw new HttpError(401, "Authentication required. Please log in.");
  }

  let userId: string;
  let pv: unknown;
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] });
    if (typeof payload === "string" || typeof payload.sub !== "string" || !UUID_REGEX.test(payload.sub)) {
      throw new Error("bad payload");
    }
    userId = payload.sub;
    pv = payload.pv;
  } catch {
    res.clearCookie(COOKIE_NAME, cookieOptions);
    throw new HttpError(401, "Your session has expired or is invalid. Please log in again.");
  }

  const result = await pool.query<UserRow>(
    "SELECT id, first_name, last_name, phone_number, email, date, role, hash FROM users_info WHERE id = $1",
    [userId]
  );
  const row = result.rows[0];

  if (!row || pv !== passwordFingerprint(row.hash)) {
    res.clearCookie(COOKIE_NAME, cookieOptions);
    throw new HttpError(401, "Your session is no longer valid. Please log in again.");
  }

  // Remove the hash so it can never leak further down the chain.
  const { hash: _hash, ...safeUser } = row;
  res.locals.user = safeUser;
  next();
};

// Runs AFTER requireAuth on admin-only routes.
export const requireAdmin = (_req: Request, res: Response, next: NextFunction): void => {
  if (getAuthUser(res).role !== "admin") {
    throw new HttpError(403, "Forbidden. Administrator access is required.");
  }
  next();
};

// Extra CSRF protection: browsers always send an Origin header on cross-site
// requests. If a state-changing request comes from a different website, reject it.
// (Requests with no Origin header, like curl or Postman, carry no browser cookies, so they are fine.)
export const checkOrigin = (req: Request, _res: Response, next: NextFunction): void => {
  const safeMethods = ["GET", "HEAD", "OPTIONS"];
  const origin = req.headers.origin;
  if (!safeMethods.includes(req.method) && origin && origin !== FRONTEND_ORIGIN) {
    throw new HttpError(403, "Request origin not allowed.");
  }
  next();
};
