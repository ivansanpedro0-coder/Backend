
import { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import {
  COOKIE_NAME,
  cookieOptions,
  FRONTEND_ORIGIN,
  JWT_SECRET,
} from "../config/auth";
import { pool } from "../config/database";
import { SafeUser, UserRow } from "../types/user.types";
import { passwordFingerprint } from "../utils/token";
import { HttpError } from "./error.middleware";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const getAuthUser = (res: Response): SafeUser =>
  res.locals.user as SafeUser;

export const requireAuth = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  const authorization = req.get("Authorization");
  const token = authorization?.startsWith("Bearer ")
    ? authorization.slice(7)
    : req.cookies?.[COOKIE_NAME];

  if (typeof token !== "string" || !token) {
    throw new HttpError(401, "Authentication required. Please log in.");
  }

  let userId: string;
  let pv: unknown;
  let sessionId: string;

  try {
    const payload = jwt.verify(token, JWT_SECRET, {
      algorithms: ["HS256"],
    });

    if (
      typeof payload === "string" ||
      typeof payload.sub !== "string" ||
      !UUID_REGEX.test(payload.sub) ||
      typeof payload.sid !== "string" ||
      !UUID_REGEX.test(payload.sid)
    ) {
      throw new Error("Invalid token payload");
    }

    userId = payload.sub;
    pv = payload.pv;
    sessionId = payload.sid;
  } catch {
    res.clearCookie(COOKIE_NAME, cookieOptions);
    throw new HttpError(
      401,
      "Your session has expired. Please log in again."
    );
  }

  // Verify that this browser tab owns the session.
  const tabSessionId = req.get("X-Tab-Session");

  if (!tabSessionId || tabSessionId !== sessionId) {
    // Do not clear the shared cookie.
    throw new HttpError(
      401,
      "This tab does not have an active login session."
    );
  }

  // Accept sessions active within the last 2 minutes.
  const sessionResult = await pool.query(
    `UPDATE auth_sessions
     SET last_seen = NOW()
     WHERE id = $1
       AND user_id = $2
       AND last_seen > NOW() - INTERVAL '2 minutes'
     RETURNING id`,
    [sessionId, userId]
  );

  if (sessionResult.rowCount === 0) {
    await pool.query(
      "DELETE FROM auth_sessions WHERE id = $1",
      [sessionId]
    );

    res.clearCookie(COOKIE_NAME, cookieOptions);

    throw new HttpError(
      401,
      "Your session has expired. Please log in again."
    );
  }

  const result = await pool.query<UserRow>(
    `SELECT id, first_name, last_name, phone_number, email, date, role, hash
     FROM users_info
     WHERE id = $1`,
    [userId]
  );

  const row = result.rows[0];

  if (!row || pv !== passwordFingerprint(row.hash)) {
    await pool.query(
      "DELETE FROM auth_sessions WHERE id = $1",
      [sessionId]
    );

    res.clearCookie(COOKIE_NAME, cookieOptions);

    throw new HttpError(
      401,
      "Your session is no longer valid. Please log in again."
    );
  }

  const { hash: _hash, ...safeUser } = row;

  res.locals.user = safeUser;
  next();
};

export const requireAdmin = (
  _req: Request,
  res: Response,
  next: NextFunction
): void => {
  if (getAuthUser(res).role !== "admin") {
    throw new HttpError(
      403,
      "Forbidden. Administrator access is required."
    );
  }

  next();
};

export const checkOrigin = (
  req: Request,
  _res: Response,
  next: NextFunction
): void => {
  const safeMethods = ["GET", "HEAD", "OPTIONS"];
  const origin = req.headers.origin;

  if (
    !safeMethods.includes(req.method) &&
    origin &&
    origin !== FRONTEND_ORIGIN
  ) {
    throw new HttpError(403, "Request origin not allowed.");
  }

  next();
};
