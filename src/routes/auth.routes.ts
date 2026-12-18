
import { Router } from "express";
import { rateLimit } from "express-rate-limit";
import {
  login,
  logout,
  me,
  register,
} from "../controllers/auth.controller";
import { requireAuth } from "../middleware/auth.middleware";
import { asyncHandler } from "../utils/asyncHandler";

const router = Router();

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many failed login attempts. Please try again in 15 minutes.",
  },
});

router.post("/login", loginLimiter, asyncHandler(login));
router.post("/register", loginLimiter, asyncHandler(register));
router.post("/logout", asyncHandler(logout));

router.get("/me", asyncHandler(requireAuth), asyncHandler(me));

// Keep the session alive while the user is using the application.
router.post("/heartbeat", asyncHandler(requireAuth), asyncHandler(me));

export default router;
