import { Pool } from "pg";
import dotenv from "dotenv";

// Load variables from the .env file into process.env
dotenv.config();

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing. Check your .env file.");
}

// A Pool keeps several database connections open and reuses them,
// which is much faster than opening a new connection per request.
export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // Supabase requires SSL (encrypted connection).
  ssl: { rejectUnauthorized: false },
});

pool.on("error", (err) => {
  console.error("Unexpected database error:", err);
});

// Used at startup to confirm the database is reachable.
export const testConnection = async (): Promise<void> => {
  const result = await pool.query("SELECT NOW() AS now");
  console.log("Database connected at:", result.rows[0].now);
};
