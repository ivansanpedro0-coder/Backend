import { Router } from "express";
import { rateLimit } from "express-rate-limit";
import { login, logout, me, register } from "../controllers/auth.controller";
import { requireAuth } from "../middleware/auth.middleware";
import { asyncHandler } from "../utils/asyncHandler";

const router = Router();

// Slow down password guessing: max 10 FAILED logins per IP address every 15 minutes.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: "Too many failed login attempts. Please try again in 15 minutes." },
});

router.post("/login", loginLimiter, asyncHandler(login));
router.post("/register", loginLimiter, asyncHandler(register));
router.post("/logout", asyncHandler(logout));
router.get("/me", asyncHandler(requireAuth), asyncHandler(me));

export default router;
