import dotenv from "dotenv";
dotenv.config();

import app from "./app";
import { testConnection } from "./config/database";

const PORT = Number(process.env.PORT) || 3000;

const start = async (): Promise<void> => {
  try {
    await testConnection();
    app.listen(PORT, () => {
      console.log(`Server running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error("Failed to start server:", error);
    process.exit(1);
  }
};

start();
