// Run with:  npm run create-admin
//
// Creates the FIRST admin account, or RECOVERS admin access: if the email already
// exists, the script can promote it to admin and set a new password.
// The password is typed into the terminal (hidden) and is never saved anywhere
// except as a bcrypt hash in the database.

import dotenv from "dotenv";
dotenv.config();

import bcrypt from "bcrypt";
import readline from "readline";
import { Writable } from "stream";
import { pool } from "../config/database";

const SALT_ROUNDS = Number(process.env.BCRYPT_SALT_ROUNDS) || 10;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// ---- tiny prompt helper (supports hidden password typing) ----
let muted = false;
const output = new Writable({
  write(chunk, _enc, cb) {
    if (!muted) process.stdout.write(chunk);
    cb();
  },
});

let queuedLines: string[] | null = null; // used when input is piped instead of typed
let rl: readline.Interface | null = null;

const init = async (): Promise<void> => {
  if (process.stdin.isTTY) {
    rl = readline.createInterface({ input: process.stdin, output, terminal: true });
  } else {
    const chunks: Buffer[] = [];
    for await (const c of process.stdin) chunks.push(c as Buffer);
    queuedLines = Buffer.concat(chunks).toString("utf8").split(/\r?\n/);
  }
};

const ask = (question: string, hidden = false): Promise<string> => {
  process.stdout.write(question);
  if (queuedLines) return Promise.resolve((queuedLines.shift() ?? "").trim());
  return new Promise((resolve) => {
    muted = hidden;
    rl!.question("", (answer) => {
      muted = false;
      if (hidden) process.stdout.write("\n");
      resolve(answer.trim());
    });
  });
};

const fail = async (message: string): Promise<never> => {
  console.error(`\nERROR: ${message}`);
  rl?.close();
  await pool.end();
  process.exit(1);
};

const main = async (): Promise<void> => {
  await init();
  console.log("\n=== Create or recover an ADMIN account ===\n");

  const email = (await ask("Admin email: ")).toLowerCase();
  if (!EMAIL_REGEX.test(email) || email.length > 100) await fail("Please enter a valid email address.");

  const existing = await pool.query<{ id: string; role: string }>(
    "SELECT id, role FROM users_info WHERE LOWER(email) = LOWER($1) LIMIT 1",
    [email]
  );
  const found = existing.rows[0];

  let firstName = "";
  let lastName = "";
  if (found) {
    console.log(`\nA user with this email already exists (current role: ${found.role}).`);
    const yes = (await ask("Make this user an admin AND set a NEW password? (yes/no): ")).toLowerCase();
    if (yes !== "yes") await fail("Cancelled. Nothing was changed.");
  } else {
    firstName = await ask("First name: ");
    lastName = await ask("Last name: ");
    if (!firstName || firstName.length > 50 || !lastName || lastName.length > 50) {
      await fail("First and last name are required (max 50 characters each).");
    }
  }

  const password = await ask("Password (min 12 characters, hidden): ", true);
  const confirm = await ask("Repeat password: ", true);
  if (password !== confirm) await fail("Passwords do not match.");
  if (password.length < 12 || password.length > 72) await fail("Password must be 12-72 characters long.");

  const hash = await bcrypt.hash(password, SALT_ROUNDS);

  if (found) {
    await pool.query("UPDATE users_info SET role = 'admin', hash = $1 WHERE id = $2", [hash, found.id]);
    console.log(`\nDone. ${email} is now an admin with the new password. All old logins for this account are signed out.`);
  } else {
    await pool.query(
      `INSERT INTO users_info (first_name, last_name, hash, email, date, role)
       VALUES ($1, $2, $3, $4, CURRENT_DATE, 'admin')`,
      [firstName, lastName, hash, email]
    );
    console.log(`\nDone. Admin account created for ${email}.`);
  }

  rl?.close();
  await pool.end();
};

main().catch(async (err) => {
  console.error("\nERROR:", err instanceof Error ? err.message : err);
  await pool.end().catch(() => undefined);
  process.exit(1);
});
