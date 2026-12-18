import { Request, Response } from "express";
import bcrypt from "bcrypt";
import { PoolClient } from "pg";
import { pool } from "../config/database";
import { getAuthUser } from "../middleware/auth.middleware";
import { HttpError } from "../middleware/error.middleware";
import { CreateUserBody, SafeUser, UpdateUserBody } from "../types/user.types";

const SALT_ROUNDS = Number(process.env.BCRYPT_SALT_ROUNDS) || 10;

// Columns we are allowed to return. "hash" is deliberately missing.
const SAFE_COLUMNS = "id, first_name, last_name, phone_number, email, date, role";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

// ---------- helpers ----------

const getId = (req: Request): string => {
  const id = req.params.id;

  if (typeof id !== "string" || !UUID_REGEX.test(id)) {
    throw new HttpError(400, "Invalid user id. It must be a valid UUID.");
  }

  return id;
};

const isNonEmptyString = (v: unknown, max: number): v is string =>
  typeof v === "string" && v.trim().length > 0 && v.trim().length <= max;

// Returns a list of problems. Empty list = valid.
// When isUpdate is true, missing fields are fine (only provided ones are checked).
const validateBody = (body: UpdateUserBody, isUpdate: boolean): string[] => {
  const errors: string[] = [];
  const check = (field: keyof CreateUserBody, ok: boolean, msg: string) => {
    const provided = body[field] !== undefined;
    if (!provided && !isUpdate) errors.push(`${field} is required.`);
    else if (provided && !ok) errors.push(msg);
  };

  check("first_name", isNonEmptyString(body.first_name, 50), "first_name must be 1-50 characters.");
  check("last_name", isNonEmptyString(body.last_name, 50), "last_name must be 1-50 characters.");
  check(
    "email",
    typeof body.email === "string" && body.email.length <= 100 && EMAIL_REGEX.test(body.email),
    "email must be a valid email address (max 100 characters)."
  );
  check(
    "password",
    typeof body.password === "string" && body.password.length >= 8 && body.password.length <= 72,
    "password must be 8-72 characters."
  );

  if (body.phone_number !== undefined && !isNonEmptyString(body.phone_number, 50)) {
    errors.push("phone_number must be 1-50 characters.");
  }
  if (
    body.date !== undefined &&
    (typeof body.date !== "string" || !DATE_REGEX.test(body.date) || isNaN(Date.parse(body.date)))
  ) {
    errors.push("date must be in YYYY-MM-DD format.");
  }
    if (
    body.role !== undefined &&
    body.role !== "admin" &&
    body.role !== "user"
  ) {
    errors.push("role must be either admin or user.");
  }
  return errors;
};

const emailExists = async (email: string, excludeId?: string): Promise<boolean> => {
  const result = await pool.query(
    "SELECT 1 FROM users_info WHERE LOWER(email) = LOWER($1) AND ($2::uuid IS NULL OR id <> $2::uuid) LIMIT 1",
    [email, excludeId ?? null]
  );
  return (result.rowCount ?? 0) > 0;
};

// Safety net: the system must always keep at least one admin, otherwise nobody could
// manage users any more. Call this inside a transaction BEFORE demoting or deleting a user.
// FOR UPDATE locks the admin rows so two simultaneous requests cannot both remove the last two admins.
const assertNotLastAdmin = async (client: PoolClient, targetId: string): Promise<void> => {
  const admins = await client.query<{ id: string }>(
    "SELECT id FROM users_info WHERE role = 'admin' FOR UPDATE"
  );
  const targetIsAdmin = admins.rows.some((a) => a.id === targetId);
  if (targetIsAdmin && admins.rows.length <= 1) {
    throw new HttpError(409, "You cannot remove the last remaining admin account.");
  }
};

// ---------- handlers ----------

// POST /api/users
export const createUser = async (req: Request, res: Response): Promise<void> => {
  const body = (req.body ?? {}) as CreateUserBody;
  const errors = validateBody(body, false);
  if (errors.length) throw new HttpError(400, "Validation failed.", errors);

  const email = body.email.trim().toLowerCase();
  if (await emailExists(email)) throw new HttpError(409, "A user with this email already exists.");

  const hash = await bcrypt.hash(body.password, SALT_ROUNDS);

  const result = await pool.query<SafeUser>(
    `INSERT INTO users_info (first_name, last_name, hash, phone_number, email, date, role)
     VALUES ($1, $2, $3, $4, $5, COALESCE($6::date, CURRENT_DATE), $7)
     RETURNING ${SAFE_COLUMNS}`,
    [
      body.first_name.trim(),
      body.last_name.trim(),
      hash,
      body.phone_number?.trim() ?? null,
      email,
      body.date ?? null,
      body.role ?? "user"
    ]
  );

  res.status(201).json({ success: true, message: "User created.", data: result.rows[0] });
};

// GET /api/users
export const getAllUsers = async (_req: Request, res: Response): Promise<void> => {
  const result = await pool.query<SafeUser>(`SELECT ${SAFE_COLUMNS} FROM users_info ORDER BY date DESC, last_name ASC`);
  res.status(200).json({ success: true, count: result.rowCount, data: result.rows });
};

// GET /api/users/:id
export const getUserById = async (req: Request, res: Response): Promise<void> => {
  const id = getId(req);
  const me = getAuthUser(res);
  // A normal user may only read their own record. Admins may read anyone.
  if (me.role !== "admin" && me.id !== id) {
    throw new HttpError(403, "Forbidden. You can only view your own account.");
  }
  const result = await pool.query<SafeUser>(`SELECT ${SAFE_COLUMNS} FROM users_info WHERE id = $1`, [id]);
  if (result.rowCount === 0) throw new HttpError(404, "User not found.");
  res.status(200).json({ success: true, data: result.rows[0] });
};

// PUT /api/users/:id
export const updateUser = async (req: Request, res: Response): Promise<void> => {
  const id = getId(req);
  const body = (req.body ?? {}) as UpdateUserBody;

  const errors = validateBody(body, true);
  if (errors.length) throw new HttpError(400, "Validation failed.", errors);

  // Build "column = $n" pieces only for fields that were sent.
  const sets: string[] = [];
  const values: unknown[] = [];
  const add = (column: string, value: unknown, cast = "") => {
    values.push(value);
    sets.push(`${column} = $${values.length}${cast}`);
  };

  if (body.first_name !== undefined) add("first_name", body.first_name.trim());
  if (body.last_name !== undefined) add("last_name", body.last_name.trim());
  if (body.phone_number !== undefined) add("phone_number", body.phone_number.trim());
  if (body.date !== undefined) add("date", body.date, "::date");
  if (body.email !== undefined) {
    const email = body.email.trim().toLowerCase();
    if (await emailExists(email, id)) throw new HttpError(409, "A user with this email already exists.");
    add("email", email);
  }
  if (body.password !== undefined) add("hash", await bcrypt.hash(body.password, SALT_ROUNDS));
  if (body.role !== undefined) add("role", body.role);

  if (sets.length === 0) throw new HttpError(400, "No fields provided to update.");

  values.push(id);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    // Demoting an admin to "user"? Make sure at least one other admin remains.
    if (body.role === "user") await assertNotLastAdmin(client, id);
    const result = await client.query<SafeUser>(
      `UPDATE users_info SET ${sets.join(", ")} WHERE id = $${values.length} RETURNING ${SAFE_COLUMNS}`,
      values
    );
    if (result.rowCount === 0) throw new HttpError(404, "User not found.");
    await client.query("COMMIT");
    res.status(200).json({ success: true, message: "User updated.", data: result.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
};

// DELETE /api/users/:id
export const deleteUser = async (req: Request, res: Response): Promise<void> => {
  const id = getId(req);
  if (getAuthUser(res).id === id) {
    throw new HttpError(400, "You cannot delete your own account.");
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await assertNotLastAdmin(client, id);
    const result = await client.query("DELETE FROM users_info WHERE id = $1", [id]);
    if (result.rowCount === 0) throw new HttpError(404, "User not found.");
    await client.query("COMMIT");
    res.status(200).json({ success: true, message: "User deleted." });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
};
