import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import helmet from "helmet";
import dotenv from "dotenv";
import { FRONTEND_ORIGIN } from "./config/auth";
import authRoutes from "./routes/auth.routes";
import userRoutes from "./routes/user.routes";
import messageRoutes from "./routes/message.routes";
import { checkOrigin } from "./middleware/auth.middleware";
import { errorHandler } from "./middleware/error.middleware";
import { notFoundHandler } from "./middleware/not-found.middleware";

dotenv.config();

const app = express();

app.use(helmet()); // adds safe security headers
// credentials: true lets the browser send/receive the login cookie.
// The origin must be ONE specific website (never "*") when credentials are used.
app.use(cors({ origin: FRONTEND_ORIGIN, credentials: true }));
app.use(cookieParser()); // lets us read the login cookie
app.use(express.json({ limit: "10kb" })); // lets us read JSON request bodies
app.use(checkOrigin);

app.get("/health", (_req, res) => {
  res.status(200).json({ success: true, message: "API is running." });
});

app.use("/api/auth", authRoutes);
app.use("/api/users", userRoutes);
app.use("/api/messages", messageRoutes);

// Order matters: these two must come LAST.
app.use(notFoundHandler);
app.use(errorHandler);

export default app;
