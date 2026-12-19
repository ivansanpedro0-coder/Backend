import dotenv from "dotenv";
dotenv.config();

import app from "./app";
import { testConnection } from "./config/database";

const PORT = Number(process.env.PORT) || 3000;

const start = async (): Promise<void> => {
  try {
    await testConnection();
    await (await import("./config/database")).pool.query(`
      CREATE TABLE IF NOT EXISTS messages (
        id BIGSERIAL PRIMARY KEY,
        user_id UUID NOT NULL REFERENCES users_info(id) ON DELETE CASCADE,
        user_name TEXT NOT NULL,
        sender_id UUID NOT NULL REFERENCES users_info(id) ON DELETE CASCADE,
        sender_name TEXT NOT NULL,
        sender_role TEXT NOT NULL CHECK (sender_role IN ('admin', 'user')),
        message_text TEXT NOT NULL CHECK (char_length(message_text) BETWEEN 1 AND 4000),
        sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        read_by UUID[] NOT NULL DEFAULT ARRAY[]::UUID[]
      );
      CREATE INDEX IF NOT EXISTS messages_user_sent_idx ON messages(user_id, sent_at);
    `);
    console.log("Messages table is ready.");
    app.listen(PORT, () => {
      console.log(`Server running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error("Failed to start server:", error);
    process.exit(1);
  }
};

start();
