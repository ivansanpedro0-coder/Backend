import { Router } from "express";
import {
  createUser,
  deleteUser,
  getAllUsers,
  getUserById,
  updateUser,
} from "../controllers/user.controller";
import { requireAdmin, requireAuth } from "../middleware/auth.middleware";
import { asyncHandler } from "../utils/asyncHandler";

const router = Router();

// Every route below needs a valid login.
router.use(asyncHandler(requireAuth));

// Any logged-in user may call this, but the controller only lets a normal user
// read THEIR OWN record. Admins can read anyone.
router.get("/:id", asyncHandler(getUserById));

// Everything below is ADMIN ONLY.
router.post("/", requireAdmin, asyncHandler(createUser));
router.get("/", requireAdmin, asyncHandler(getAllUsers));
router.put("/:id", requireAdmin, asyncHandler(updateUser));
router.delete("/:id", requireAdmin, asyncHandler(deleteUser));

export default router;
