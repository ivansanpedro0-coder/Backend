import { Request, Response } from "express";
import bcrypt from "bcrypt";
import { COOKIE_NAME, cookieOptions, JWT_EXPIRES_HOURS } from "../config/auth";
import { pool } from "../config/database";
import { getAuthUser } from "../middleware/auth.middleware";
import { HttpError } from "../middleware/error.middleware";
import { SafeUser, UserRow } from "../types/user.types";
import { signToken } from "../utils/token";

const SALT_ROUNDS = Number(process.env.BCRYPT_SALT_ROUNDS) || 10;

// Used when the email does not exist, so a failed login takes about the same time
// whether or not the email is registered (prevents "does this email exist?" probing).
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password", SALT_ROUNDS);

const INVALID_LOGIN = "Invalid email or password.";

// POST /api/auth/login
export const login = async (req: Request, res: Response): Promise<void> => {
  const { email, password } = (req.body ?? {}) as { email?: unknown; password?: unknown };

  if (typeof email !== "string" || typeof password !== "string" || !email.trim() || !password) {
    throw new HttpError(400, "Email and password are required.");
  }
  // Very long inputs are never valid and would only waste CPU.
  if (email.length > 100 || password.length > 200) {
    throw new HttpError(401, INVALID_LOGIN);
  }

  const result = await pool.query<UserRow>(
    `SELECT id, first_name, last_name, phone_number, email, date, role, hash
     FROM users_info WHERE LOWER(email) = LOWER($1) LIMIT 1`,
    [email.trim()]
  );
  const row = result.rows[0];

  const passwordOk = await bcrypt.compare(password, row ? row.hash : DUMMY_HASH);
  if (!row || !passwordOk) throw new HttpError(401, INVALID_LOGIN);

  res.cookie(COOKIE_NAME, signToken(row.id, row.hash), {
    ...cookieOptions,
    maxAge: JWT_EXPIRES_HOURS * 60 * 60 * 1000,
  });

  const { hash: _hash, ...safeUser } = row;
  res.status(200).json({ success: true, message: "Logged in.", data: safeUser as SafeUser });
};



// POST /api/auth/register
// Public registration always creates a normal user. The request cannot choose a role.
export const register = async (req: Request, res: Response): Promise<void> => {
  const body = (req.body ?? {}) as {
    first_name?: unknown;
    last_name?: unknown;
    email?: unknown;
    password?: unknown;
    phone_number?: unknown;
  };

  const errors: string[] = [];
  const validName = (value: unknown): value is string =>
    typeof value === "string" && value.trim().length >= 1 && value.trim().length <= 50;

  if (!validName(body.first_name)) errors.push("First name must be 1-50 characters.");
  if (!validName(body.last_name)) errors.push("Last name must be 1-50 characters.");
  if (
    typeof body.email !== "string" ||
    body.email.length > 100 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email.trim())
  ) errors.push("Enter a valid email address (maximum 100 characters).");
  if (typeof body.password !== "string" || body.password.length < 8 || body.password.length > 72) {
    errors.push("Password must be 8-72 characters.");
  }
  if (body.phone_number !== undefined &&
      (typeof body.phone_number !== "string" || body.phone_number.trim().length > 50)) {
    errors.push("Phone number must be 50 characters or fewer.");
  }
  if (errors.length) throw new HttpError(400, "Please check the registration details.", errors);

  const firstName = (body.first_name as string).trim();
  const lastName = (body.last_name as string).trim();
  const email = (body.email as string).trim().toLowerCase();
  const password = body.password as string;
  const phoneNumber = typeof body.phone_number === "string" && body.phone_number.trim()
    ? body.phone_number.trim()
    : null;
  const hash = await bcrypt.hash(password, SALT_ROUNDS);

  const result = await pool.query<UserRow>(
    `INSERT INTO users_info (first_name, last_name, hash, phone_number, email, date, role)
     VALUES ($1, $2, $3, $4, $5, CURRENT_DATE, 'user')
     RETURNING id, first_name, last_name, phone_number, email, date, role, hash`,
    [firstName, lastName, hash, phoneNumber, email]
  );

  const row = result.rows[0];
  res.cookie(COOKIE_NAME, signToken(row.id, row.hash), {
    ...cookieOptions,
    maxAge: JWT_EXPIRES_HOURS * 60 * 60 * 1000,
  });
  const { hash: _hash, ...safeUser } = row;
  res.status(201).json({ success: true, message: "Account created.", data: safeUser as SafeUser });
};

// POST /api/auth/logout
export const logout = async (_req: Request, res: Response): Promise<void> => {
  res.clearCookie(COOKIE_NAME, cookieOptions);
  res.status(200).json({ success: true, message: "Logged out." });
};

// GET /api/auth/me  (requireAuth runs first)
export const me = async (_req: Request, res: Response): Promise<void> => {
  res.status(200).json({ success: true, data: getAuthUser(res) });
};
